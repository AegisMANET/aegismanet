#!/usr/bin/env python3
"""Run two versions of am-node together and check that messages get through.

Usage: two-versions.py OLD_AM_NODE NEW_AM_NODE [--link radio|lan|backbone] [--keep]

Three nodes stand in a row, A - B - C, so that every message between A and C is carried
by B. Each round uses one kind of link, once with the new version in the middle and once
with the old one. A third round with the old version alone shows what that can't do anyway;
those checks are skipped. Radio is a simulated channel: each pair of nodes shares a KISS TNC that
this script plays. In each round:

- A and C send each other a message, a long one and a form, and see them delivered;
- A and B send each other a message;
- a message to a channel reaches the other two;
- a person moves from A to C, and gets there what A sends to them;
- B restarts while it holds a message for C, with C stopped, and hands it over when C
  is back.

Uses only the Python standard library, and ports on 127.0.0.1 to 127.0.0.3 (on macOS, only
the first exists: leave out `--link lan`). Exits with 1 if any check
fails.
"""

import argparse
import concurrent.futures
import json
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

LINKS = ("radio", "lan", "backbone")
CHANNEL = "village"
# Seconds. On radio, a receipt can wait a minute for the next hello.
PATIENCE = 90
FORM = (
    "WELFARE REPORT\nName: Ana Garcia\nStatus: safe\nDate and time: 2026-12-19 14:30 UTC\n"
    "Where (place, shelter): Sports hall shelter\nPeople with them: 2\n"
)


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_backbone_port():
    """A UDP port whose next one, for tickets, is free too."""
    while True:
        p = free_port(socket.SOCK_DGRAM)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind(("127.0.0.1", p + 1))
                return p
        except OSError:
            continue


class Channel:
    """A radio channel: what one TNC client sends, the others receive."""

    def __init__(self):
        self.clients = []
        self.lock = threading.Lock()
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                c, _ = self.server.accept()
            except OSError:
                return
            with self.lock:
                self.clients.append(c)
            threading.Thread(target=self.relay, args=(c,), daemon=True).start()

    def relay(self, c):
        buf = b""
        try:
            while data := c.recv(4096):
                buf += data
                # Whole KISS frames only, so that two stations' frames never mix.
                end = buf.rfind(b"\xc0") + 1
                out, buf = buf[:end], buf[end:]
                if out:
                    with self.lock:
                        for o in self.clients:
                            if o is not c:
                                try:
                                    o.sendall(out)
                                except OSError:
                                    pass
        except OSError:
            pass
        with self.lock:
            self.clients.remove(c)
        c.close()

    def close(self):
        self.server.close()


class Node:
    def __init__(self, name, binary, folder, drivers):
        self.name = name
        self.binary = binary
        self.dir = folder / name
        self.dir.mkdir(parents=True)
        self.api = free_port()
        self.config = self.dir / "am-node.toml"
        self.config.write_text(
            f'[node]\nname = "{name}"\nstate_dir = {json.dumps(str(self.dir / "state"))}\n'
            f'[api]\nlisten = "127.0.0.1:{self.api}"\n'
            "[mail]\nenabled = false\n"
            '[components.forwarder]\nkind = "dtn"\n'
            f'[components.forwarder.config]\nchannels = ["{CHANNEL}"]\nhello_refresh_s = 5\n'
            + drivers
        )
        (self.dir / "state").mkdir()
        self.proc = None
        self.token = None
        self.id = None

    def start(self):
        with open(self.dir / "log.txt", "ab") as log:
            self.proc = subprocess.Popen(
                [self.binary, "--config", str(self.config), "run"],
                stdout=log,
                stderr=log,
            )
        wait(f"{self.name} to answer", lambda: self.up())
        if self.token is None:
            out = subprocess.run(
                [self.binary, "--config", str(self.config), "token"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.admin = dict(re.findall(r"^\s*(name|password)\s*:?\s+(\S+)\s*$", out, re.M))
        self.token = self.sign_in(self.admin["name"], self.admin["password"])
        self.id = self.call("GET", "status")["node_id"]

    def up(self):
        if self.proc.poll() is not None:
            raise Failed(f"{self.name} stopped with code {self.proc.returncode}")
        try:
            self.call("GET", "status")
        except urllib.error.HTTPError:
            return True
        except OSError:
            return False
        return True

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def call(self, method, path, body=None, token=None):
        r = urllib.request.Request(
            f"http://127.0.0.1:{self.api}/api/v1/{path}",
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        if token or self.token:
            r.add_header("Authorization", f"Bearer {token or self.token}")
        # No proxy for 127.0.0.1, whatever the environment says.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(r, timeout=20) as a:
            return json.load(a)

    def sign_in(self, name, password):
        return self.call("POST", "persons/sign-in", {"name": name, "password": password})["token"]

    def contacts(self):
        return {
            c["peer"] for c in self.call("GET", "router")["contacts"] if c["state"] == "open"
        }

    def send(self, destination, body, **more):
        m = {"class": "chat", "destination": destination, "body": body, **more}
        return self.call("POST", "messages", m)["id"]

    def got(self, body, token=None):
        r = self.call("GET", "messages", token=token)
        for m in r if isinstance(r, list) else r["messages"]:
            if m["flow"] == "inbound" and m["message"]["body"] == body:
                return m
        return None


class Failed(Exception):
    pass


def wait(what, f, since=None):
    """Wait until f gives something, at most PATIENCE after `since` (default: now)."""
    end = (since or time.monotonic()) + PATIENCE
    while not (v := f()):
        if time.monotonic() > end:
            raise Failed(f"waited {PATIENCE} s for {what}")
        time.sleep(0.2)
    return v


def drivers(link):
    """The [[drivers]] text of A, B and C for one kind of link, and what to close after."""
    def driver(name, kind, config):
        return (
            f'[[drivers]]\nname = "{name}"\nkind = "{kind}"\nenabled = true\n'
            f"[drivers.config]\n{config}\n"
        )

    if link == "radio":
        ab, bc = Channel(), Channel()
        tnc = lambda ch, name: driver(
            name,
            "kiss",
            f'link = {{ type = "tcp", address = "127.0.0.1:{ch.port}" }}\n'
            'profile = "reference-node"\nbitrate_bps = 9600\nkeyup_ms = 20',
        )
        return [tnc(ab, "r"), tnc(ab, "r") + tnc(bc, "s"), tnc(bc, "r")], [ab, bc]
    if link == "lan":
        # An address each: the driver tells peers on a known address apart by it.
        ip = [f"127.0.0.{i}" for i in (1, 2, 3)]
        port = free_port(socket.SOCK_DGRAM)
        lan = lambda me, peers: driver(
            "lan",
            "lan-udp",
            f'port = {port}\nbind = "{ip[me]}"\nipv6 = false\ndiscovery = false\nbeacon_s = 1\n'
            f"peers = {json.dumps([ip[i] for i in peers])}",
        )
        return [lan(0, [1]), lan(1, [0, 2]), lan(2, [1])], []
    hub = free_backbone_port()
    bb = lambda port, more: driver(
        "backbone", "backbone", f"port = {port}\nloopback_only = true\nport_mapping = false\n{more}"
    )
    peer = f'[[drivers.config.peers]]\naddress = "127.0.0.1:{hub}"'
    return [bb(free_backbone_port(), peer), bb(hub, ""), bb(free_backbone_port(), peer)], []


def play(link, outer, middle, folder):
    text, channels = drivers(link)
    a, b, c = nodes = [
        Node(n, binary, folder, d) for n, binary, d in zip("ABC", (outer, middle, outer), text)
    ]
    results = []

    def check(what, f):
        try:
            f()
            results.append((what, None))
        except Failed as e:
            results.append((what, str(e)))
        except (urllib.error.URLError, OSError) as e:
            detail = e.read().decode() if isinstance(e, urllib.error.HTTPError) else ""
            results.append((what, f"{e} {detail}"))

    def meet():
        wait("A and B to meet", lambda: b.id in a.contacts() and a.id in b.contacts())
        wait("B and C to meet", lambda: b.id in c.contacts() and c.id in b.contacts())

    def message(x, y, body, **more):
        """Send it now; what this returns waits for it and for its receipt."""
        mid = x.send({"kind": "node", "id": y.id}, body, **more)
        at = time.monotonic()

        def arrives():
            wait(f"{y.name} to get it", lambda: y.got(body), at)
            wait(
                f"{x.name} to see it delivered",
                lambda: x.call("GET", f"messages/{mid}")["state"]["state"] == "delivered",
                at,
            )

        return arrives

    def channel():
        a.send({"kind": "channel", "name": CHANNEL}, "to the village")
        for n in (b, c):
            wait(f"{n.name} to get it", lambda n=n: n.got("to the village"))

    def person():
        """Ana was made on A and then signs in on C. Word of that reaches A through B."""
        who = a.call(
            "POST",
            "persons",
            {"full_name": "Ana Lopez", "name": "ana.lopez", "password": "correct horse"},
        )
        token = c.call(
            "POST", "persons/sign-in", {"archive": who["archive"], "password": "correct horse"}
        )["token"]
        to = {"kind": "person", "address": who["address"]}

        def sent_to_c():
            mid = a.send(to, "for Ana only")
            there = a.call("GET", f"messages/{mid}")["message"]["destination"]["node"] == c.id
            return there or time.sleep(2)

        wait("A to learn where Ana is", sent_to_c)
        wait("Ana to get it", lambda: c.got("for Ana only", token))

    def carried():
        c.stop()
        # B may hold others for C, such as those of the person who moved. The list does
        # not show the text, so its length tells this one apart.
        body = "kept for later ".ljust(333, ".")
        a.send({"kind": "node", "id": c.id}, body)
        it = lambda m: m["to"] == f"node {c.id}" and m["size"] == len(body)
        wait("B to hold it", lambda: any(map(it, b.call("GET", "router")["store"]["bundles"])))
        b.stop()
        a.stop()
        b.start()
        c.start()
        wait("C to get it from B", lambda: c.got(body))

    try:
        for n in nodes:
            n.start()
        check("neighbours meet", meet)
        # All at once, so that they wait together.
        form = {"content_type": "text/vnd.aegis.form; charset=utf-8"}
        sent = [
            ("a message from A to C, and its receipt", message(a, c, "hello C")),
            ("a message from C to A, and its receipt", message(c, a, "hello A")),
            ("a long message", message(a, c, "long " * 190)),
            ("a form", message(c, a, FORM, **form)),
            ("a message from A to its neighbour", message(a, b, "hello B")),
            ("a message to A from its neighbour", message(b, a, "hello from B")),
        ]
        for what, arrives in sent:
            check(what, arrives)
        if link != "backbone":
            # The backbone carries these only between gateways, and A and C connect to
            # each other there, so that B has nothing to hold.
            check("a message to a channel", channel)
            check("mail to a person who moved", person)
            check("a message that B holds through a restart", carried)
    except Failed as e:
        results.append(("the nodes start", str(e)))
    finally:
        for n in nodes:
            n.stop()
        for ch in channels:
            ch.close()
    return results


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--link", choices=LINKS, action="append", help="only this link")
    p.add_argument("--keep", action="store_true", help="keep the nodes' folders and logs")
    o = p.parse_args()
    folder = pathlib.Path(tempfile.mkdtemp(prefix="two-versions-"))
    rounds = [
        (link, which, outer, middle)
        for link in o.link or LINKS
        for which, outer, middle in (
            ("new", o.old, o.new),
            ("old", o.new, o.old),
            ("alone", o.old, o.old),
        )
    ]
    with concurrent.futures.ThreadPoolExecutor(len(rounds)) as pool:
        played = {
            (link, which): pool.submit(play, link, outer, middle, folder / f"{link}-{which}")
            for link, which, outer, middle in rounds
        }
    failed = 0
    for (link, which), results in played.items():
        if which == "alone":
            continue
        # What the old version can't do among its own is no fault of the new one.
        never = {what for what, why in played[link, "alone"].result() if why}
        print(f"{link}, the {which} version in the middle")
        for what, why in results.result():
            if not why:
                print(f"  ok   {what}")
            elif what in never:
                print(f"  skip {what}: fails with the old version alone too")
            else:
                print(f"  FAIL {what}: {why}")
                failed += 1
    if failed or o.keep:
        print(f"logs: {folder}")
    else:
        shutil.rmtree(folder)
    print(f"{failed} checks failed" if failed else "all checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
