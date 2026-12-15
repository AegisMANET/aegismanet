#!/usr/bin/env python3
"""Fan-out experiment: how far channel messages reach, how fast, and at what cost,
across lifetimes, copy budgets, hop limits and originator cancels.

A fraction of all nodes subscribe to one channel. Members post signed-only chat to it
on top of the scenario's ordinary unicast mix, which keeps running as background load.
Cases are named `L<lifetime h>-c<copies|inf>-h<hop limit|inf>[-x<cancel h>]`.

Writes per-run JSON summaries plus `summary.csv` and `summary.md` (means with 95 %
confidence intervals over seeds).

    python3 tools/experiments/fanout.py --seeds 5 --out results/fanout
"""

import argparse
import csv
import glob
import json
import os
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cost_of_legality import ROOT, SIM, mean_ci  # noqa: E402

UNICAST = [
    '{class="sos",protection="signed-only",size=200,weight=0.05}',
    '{class="responder-ops",protection="bridge-encrypted",size=1024,weight=0.15}',
    '{class="triage",protection="end-to-end",size=1024,weight=0.05}',
    '{class="reunification",protection="end-to-end",size=512,weight=0.25}',
    '{class="chat",protection="end-to-end",size=256,weight=0.40}',
    '{class="bulletin",protection="signed-only",size=1024,weight=0.10}',
]

LIFETIMES_H = [1, 6, 24]
COPIES = [None, 32, 8]
HOPS = [0, 6]
CANCEL_H = 2


def cases():
    out = []
    for life in LIFETIMES_H:
        for copies in COPIES:
            for hops in HOPS:
                for cancel in (None, CANCEL_H):
                    if cancel is not None and cancel >= life:
                        continue
                    name = f"L{life}-c{copies or 'inf'}-h{hops or 'inf'}"
                    if cancel is not None:
                        name += f"-x{cancel}"
                    out.append((name, life, copies, hops, cancel))
    return out


def mix(weight, life, copies, hops, cancel):
    ch = (f'{{class="chat",protection="signed-only",size=256,weight={weight},'
          f'to_channel=true,lifetime_s={life * 3600},hop_limit={hops}')
    if copies is not None:
        ch += f",copies={copies}"
    if cancel is not None:
        ch += f",cancel_after_s={cancel * 3600}"
    return "[" + ",".join(UNICAST + [ch + "}"]) + "]"


def run(args, case):
    name, life, copies, hops, cancel = case
    if all(glob.glob(os.path.join(args.out, f"*-{name}-*-s{s}.json"))
           for s in range(1, args.seeds + 1)):
        return  # already done (resuming an interrupted run)
    cmd = [args.sim, args.scenario, "--seeds", str(args.seeds), "--first-seed", "1",
           "--out", args.out, "--tag", name,
           "--set", f"channel={{member_fraction={args.members}}}",
           "--set", f"traffic.mix={mix(args.weight, life, copies, hops, cancel)}",
           "--set", f"duration_s={args.duration_s}"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    print("done", name, flush=True)


FIELDS = ["reach_mean", "reach_1h", "reach_6h", "reached_half", "reached_90",
          "t50_median_s", "t90_median_s", "tx_per_reach", "transmissions",
          "copy_hours", "copies_at_end", "after_cancel_mean"]


def aggregate(out):
    groups = defaultdict(list)
    for f in glob.glob(os.path.join(out, "*.json")):
        d = json.load(open(f))
        base = os.path.basename(f)
        hits = [c[0] for c in cases() if f"-{c[0]}-" in base]
        name = max(hits, key=len) if hits else None
        if name and d.get("fanout"):
            row = dict(d["fanout"])
            row["unicast_delivery"] = d["all"]["delivery_ratio"]
            groups[name].append(row)
    keys = FIELDS + ["unicast_delivery"]
    rows = []
    for c in cases():
        runs = groups.get(c[0], [])
        if not runs:
            continue
        r = {"case": c[0], "seeds": len(runs)}
        for k in keys:
            m, ci = mean_ci([x[k] for x in runs])
            r[k], r[k + "_ci"] = m, ci
        rows.append(r)
    with open(os.path.join(out, "summary.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else ["case"])
        w.writeheader()
        w.writerows(rows)
    show = ["reach_mean", "reach_1h", "reached_90", "t50_median_s", "tx_per_reach",
            "copy_hours", "after_cancel_mean", "unicast_delivery"]
    with open(os.path.join(out, "summary.md"), "w") as fh:
        fh.write("| case | seeds | " + " | ".join(show) + " |\n")
        fh.write("|---|---|" + "---|" * len(show) + "\n")
        for r in rows:
            cells = [f"{r[k]:.3g} ± {r[k + '_ci']:.2g}" for k in show]
            fh.write(f"| {r['case']} | {r['seeds']} | " + " | ".join(cells) + " |\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario",
                    default=os.path.join(ROOT, "crates/am-scenarios/scenarios/two-towns-ham.toml"))
    ap.add_argument("--sim", default=SIM)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--members", type=float, default=0.2)
    ap.add_argument("--weight", type=float, default=0.10,
                    help="channel share of the traffic mix (unicast weights sum to 1)")
    ap.add_argument("--duration-s", type=int, default=129600,
                    help="long enough for the longest lifetime to play out")
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "fanout"))
    ap.add_argument("--aggregate-only", action="store_true")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    if not args.aggregate_only:
        with ThreadPoolExecutor(args.jobs) as ex:
            list(ex.map(lambda c: run(args, c), cases()))
    aggregate(args.out)


if __name__ == "__main__":
    main()
