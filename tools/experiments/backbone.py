#!/usr/bin/env python3
"""Backbone experiment: how much do a few internet-connected "super" nodes per town
help traffic between distant towns, and how does that hold up when uplinks fail?

Scenario `five-towns-backbone`: five towns 150 km apart, LoRa inside towns, HF
amateur between neighbouring towns, and `k` fixed sites per town with an internet
uplink. Cases are named `k<sites per town>-<uplinks>-<routing>`:

- uplinks `up`: always up; `flaky`: each uplink fails and recovers on its own (mean
  4 h up, 2 h down); `cut`: always up, but every uplink in the middle town is down from
  hour 2 to hour 14 (a regional outage).
- routing is the scenario's router or one given with `--routing`.

Writes per-run JSON summaries plus `summary.csv` and `summary.md` (means with 95 %
confidence intervals over seeds).

    python3 tools/experiments/backbone.py --seeds 5 --out results/backbone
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

LORA = '{carrier="licence-free",range_m=500.0,bitrate_bps=5470,duty_cycle_permille=10}'
HF = '{carrier="amateur",range_m=200000.0,bitrate_bps=1200}'
MIDDLE_TOWN = "[300000.0,0.0,304000.0,4000.0]"

# Router name -> (routing, backbone table or None). `bb-*` routers use the design:
# region hints, anycast toward gateways, catalog-chosen exits.
ROUTERS = {
    "prophet": ('{kind="prophet"}', None),
    "laprophet": ('{kind="law-aware-prophet"}', None),
    # Original climb rule (no longer the default).
    "bb-prophet": ('{kind="prophet"}', "{direct_only=false,exclusive=false}"),
    "bb-laprophet": ('{kind="law-aware-prophet"}', "{direct_only=false,exclusive=false}"),
    # Hand-off rules (when and how radio nodes give a bundle to the backbone).
    "bb-prophet-direct": ('{kind="prophet"}', "{direct_only=true,exclusive=false}"),
    "bb-prophet-excl": ('{kind="prophet"}', "{direct_only=false,exclusive=true}"),
    "bb-prophet-direct-excl": ('{kind="prophet"}', "{direct_only=true,exclusive=true}"),
    "bb-prophet-rings3": ('{kind="prophet"}', "{direct_only=false,exclusive=false,open_min_rings=3}"),
    "bb-prophet-rings3-excl": ('{kind="prophet"}', "{direct_only=false,open_min_rings=3,exclusive=true}"),
    "bb-prophet-wait1h": ('{kind="prophet"}', "{direct_only=false,exclusive=false,patience_s=3600}"),
    # Adversarial: one fake gateway per town claiming its whole ring, then dropping.
    "bb-prophet-fake": ('{kind="prophet"}', "{direct_only=false,exclusive=false,fake_per_group=1}"),
    "bb-prophet-fake-strict": ('{kind="prophet"}',
                               "{direct_only=false,exclusive=false,fake_per_group=1,require_credential=true}"),
    "bb-prophet-fake-cred": ('{kind="prophet"}',
                             "{direct_only=false,exclusive=false,fake_per_group=1,fake_credentialed=true}"),
    # Adversarial: 2 % of radio nodes claim to be gateways in their hellos (and lie
    # about PRoPHET predictabilities), then drop what they get.
    "bb-prophet-liar": ('{kind="prophet"}', "{direct_only=false,exclusive=false}",
                        'adversaries=[{behaviour="prophet-liar",fraction=0.02}]'),
    "prophet-liar": ('{kind="prophet"}', None,
                     'adversaries=[{behaviour="prophet-liar",fraction=0.02}]'),
    # The chosen rule (direct-only, exclusive) and its variants and attacks.
    "bb-de": ('{kind="prophet"}', "{direct_only=true,exclusive=true}"),
    "bb-de-rings3": ('{kind="prophet"}',
                     "{direct_only=true,exclusive=true,open_min_rings=3}"),
    "bb-de-fake": ('{kind="prophet"}',
                   "{direct_only=true,exclusive=true,fake_per_group=1}"),
    "bb-de-fake-strict": ('{kind="prophet"}', "{direct_only=true,exclusive=true,"
                          "fake_per_group=1,require_credential=true}"),
    "bb-de-fake-cred": ('{kind="prophet"}', "{direct_only=true,exclusive=true,"
                        "fake_per_group=1,fake_credentialed=true}"),
    "bb-de-liar": ('{kind="prophet"}', "{direct_only=true,exclusive=true}",
                   'adversaries=[{behaviour="prophet-liar",fraction=0.02}]'),
}


def radios(k, uplinks):
    out = [LORA, HF]
    if k > 0:
        net = (f'{{carrier="internet",range_m=1.0e7,bitrate_bps=1000000,'
               f'per_group={k}')
        if uplinks == "flaky":
            net += ",availability_s=[14400.0,7200.0]"
        out.append(net + "}")
    return "[" + ",".join(out) + "]"


def conditions(k, uplinks):
    if k > 0 and uplinks == "cut":
        return (f'[{{label="middle-town-cut",carrier="internet",region_m={MIDDLE_TOWN},'
                f'start_s=7200,end_s=50400,range_factor=0.0}}]')
    return "[]"


def cases(args):
    out = []
    for router in args.routers:
        for k in args.k:
            if k == 0 and ROUTERS[router][1] is not None:
                continue  # no gateways: same as the plain router
            for uplinks in (["up"] if k == 0 else args.uplinks):
                out.append((f"k{k}-{uplinks}-{router}", k, uplinks, router))
    return out


def run(args, case):
    name, k, uplinks, router = case
    if all(glob.glob(os.path.join(args.out, f"*-{name}-*-s{s}.json"))
           for s in range(1, args.seeds + 1)):
        return  # already done (resuming an interrupted run)
    cmd = [args.sim, args.scenario, "--seeds", str(args.seeds), "--first-seed", "1",
           "--out", args.out, "--tag", name,
           "--set", f"radios={radios(k, uplinks)}",
           "--set", f"conditions={conditions(k, uplinks)}",
           "--set", f"routing={ROUTERS[router][0]}"]
    if ROUTERS[router][1] is not None:
        cmd += ["--set", f"backbone={ROUTERS[router][1]}"]
    for extra in ROUTERS[router][2:]:
        cmd += ["--set", extra]
    for s in args.set:
        cmd += ["--set", s]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    print("done", name, flush=True)


def get(d, path):
    for p in path.split("."):
        if d is None:
            return float("nan")
        d = d.get(p)
    return float("nan") if d is None else d


COLUMNS = [
    ("all", "all.delivery_ratio"),
    ("local", "by_reach.local.delivery_ratio"),
    ("cross", "by_reach.cross.delivery_ratio"),
    ("cross e2e", "cross_by_protection.end-to-end.delivery_ratio"),
    ("cross signed", "cross_by_protection.signed-only.delivery_ratio"),
    ("cross p50 s", "by_reach.cross.latency_median_s"),
    ("cross via bb", "by_reach.cross.via_backbone"),
    ("bb tx", "counters.backbone_transmissions"),
    ("RF tx", "rf_tx"),
    ("refused", "counters.contacts_refused"),
]


def summarise(args):
    rows = defaultdict(list)
    for f in sorted(glob.glob(os.path.join(args.out, "*.json"))):
        with open(f) as fh:
            s = json.load(fh)
        name = os.path.basename(f).rsplit("-s", 1)[0]
        s["rf_tx"] = s["counters"]["transmissions"] - s["counters"]["backbone_transmissions"]
        delivered = get(s, "by_reach.cross.delivered")
        if delivered and delivered == delivered:
            s["by_reach"]["cross"]["via_backbone"] = (
                s["by_reach"]["cross"].get("via_backbone", 0) / delivered)
        rows[name].append(s)
    out_csv = os.path.join(args.out, "summary.csv")
    out_md = os.path.join(args.out, "summary.md")
    with open(out_csv, "w", newline="") as fc, open(out_md, "w") as fm:
        w = csv.writer(fc)
        w.writerow(["case", "seeds"] + [c for c, _ in COLUMNS for _ in (0, 1)])
        fm.write("| case | seeds | " + " | ".join(c for c, _ in COLUMNS) + " |\n")
        fm.write("|" + " --- |" * (len(COLUMNS) + 2) + "\n")
        for name in sorted(rows):
            runs = rows[name]
            cells, flat = [], []
            for _, path in COLUMNS:
                m, ci = mean_ci([get(r, path) if path != "rf_tx" else r["rf_tx"]
                                 for r in runs])
                flat += [m, ci]
                if abs(m) >= 100:
                    cells.append(f"{m:.0f}" + ("" if ci != ci else f" ± {ci:.0f}"))
                else:
                    cells.append(f"{m:.3f}" + ("" if ci != ci else f" ± {ci:.3f}"))
            w.writerow([name, len(runs)] + flat)
            fm.write(f"| {name} | {len(runs)} | " + " | ".join(cells) + " |\n")
    print(open(out_md).read())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", default=os.path.join(
        ROOT, "crates", "am-scenarios", "scenarios", "five-towns-backbone.toml"))
    ap.add_argument("--sim", default=SIM)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "backbone"))
    ap.add_argument("--k", type=int, nargs="+", default=[0, 1, 2, 4])
    ap.add_argument("--uplinks", nargs="+", default=["up", "flaky", "cut"])
    ap.add_argument("--routers", nargs="+", default=["prophet"], choices=list(ROUTERS))
    ap.add_argument("--set", action="append", default=[], help="extra --set for the sim")
    ap.add_argument("--jobs", type=int, default=3, help="cases run at once")
    ap.add_argument("--summary-only", action="store_true")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    if not args.summary_only:
        with ThreadPoolExecutor(args.jobs) as ex:
            list(ex.map(lambda c: run(args, c), cases(args)))
    summarise(args)


if __name__ == "__main__":
    main()
