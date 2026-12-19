#!/usr/bin/env python3
"""Backbone splits: how long until the gateways form one backbone again?

Scenario `five-towns-backbone` (five towns 150 km apart, LoRa inside towns, HF between
neighbours, two internet gateways per town) with `[backbone.split]` (see
`disaster_sim::split`):

- `disjoint-*`: the gateways of each town were set up separately and know only each
  other; the internet works, but nothing tells one town's gateways about another's.
- `cut-*`: every gateway has met every other; the internet between the western and
  eastern towns is cut from hour 1 to hour 3, four times the record lifetime.
- `nosplit-beacon`: no split, beacons on: what beacons cost in calm.

Suffixes: `none` (neither address book nor beacons, as before either existed),
`book` (14-day address book), `beacon` (radio beacons), `both`.

Heal time is from the end of the cut (or the start) until every gateway with an
uplink holds a record of every other. Writes per-run JSON plus `summary.csv` and
`summary.md`.

    python3 tools/experiments/splits.py --seeds 3 --out results/splits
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

CUT = "cut_from_s=3600,cut_until_s=10800"
CASES = {
    "disjoint-none": "{groups=5,book=true,beacons=false}",
    "disjoint-beacon": "{groups=5,book=true,beacons=true}",
    "cut-none": f"{{groups=2,{CUT},book=false,beacons=false}}",
    "cut-book": f"{{groups=2,{CUT},book=true,beacons=false}}",
    "cut-beacon": f"{{groups=2,{CUT},book=false,beacons=true}}",
    "cut-both": f"{{groups=2,{CUT},book=true,beacons=true}}",
    "nosplit-beacon": "{groups=1,book=true,beacons=true}",
}
# Bytes a hello gains for the view tags (count and one 4-byte tag).
TAG_BYTES = 5


def run(args, name):
    if all(glob.glob(os.path.join(args.out, f"*-{name}-*-s{s}.json"))
           for s in range(1, args.seeds + 1)):
        return
    cmd = [args.sim, args.scenario, "--seeds", str(args.seeds), "--first-seed", "1",
           "--out", args.out, "--tag", name, "--set", f"duration_s={args.hours * 3600}",
           "--set", f"backbone.split={CASES[name]}"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    print("done", name, flush=True)


def summarise(args):
    rows = defaultdict(list)
    for f in sorted(glob.glob(os.path.join(args.out, "*.json"))):
        with open(f) as fh:
            s = json.load(fh)
        name = next((c for c in CASES if f"-{c}-" in os.path.basename(f)), None)
        if name:
            rows[name].append(s)
    cols = ["seeds", "healed", "heal min", "split min", "cross delivery", "all delivery",
            "beacon kB", "beacons / hellos (bytes)", "tags / hellos (bytes)"]
    out_csv = os.path.join(args.out, "summary.csv")
    out_md = os.path.join(args.out, "summary.md")
    with open(out_csv, "w", newline="") as fc, open(out_md, "w") as fm:
        w = csv.writer(fc)
        w.writerow(["case"] + cols)
        fm.write("| case | " + " | ".join(cols) + " |\n")
        fm.write("|" + " --- |" * (len(cols) + 1) + "\n")
        for name in CASES:
            runs = rows.get(name)
            if not runs:
                continue
            c = [r["counters"] for r in runs]
            heals = [x["backbone_heal_s"] / 60 for x in c if x["backbone_heal_s"] is not None]
            hm, hci = mean_ci(heals)
            sm, _ = mean_ci([x["backbone_split_minutes"] for x in c])
            cm, cci = mean_ci([r["by_reach"]["cross"]["delivery_ratio"] for r in runs])
            am, aci = mean_ci([r["all"]["delivery_ratio"] for r in runs])
            bk, _ = mean_ci([x["beacon_bytes"] / 1000 for x in c])
            share, _ = mean_ci([x["beacon_bytes"] / max(1, x["control_bytes"]) for x in c])
            tags = [TAG_BYTES * x["hellos"] / max(1, x["control_bytes"]) for x in c
                    if "hellos" in x and "beacons=true" in CASES[name]]
            tm, _ = mean_ci(tags) if tags else (float("nan"), 0)
            cells = [
                str(len(runs)),
                f"{len(heals)}/{len(runs)}",
                "never" if not heals else f"{hm:.1f}" + ("" if hci != hci else f" ± {hci:.1f}"),
                f"{sm:.0f}",
                f"{cm:.3f}" + ("" if cci != cci else f" ± {cci:.3f}"),
                f"{am:.3f}" + ("" if aci != aci else f" ± {aci:.3f}"),
                f"{bk:.0f}",
                f"{share:.1%}",
                "" if tm != tm else f"{tm:.1%}",
            ]
            w.writerow([name] + cells)
            fm.write(f"| {name} | " + " | ".join(cells) + " |\n")
    print(open(out_md).read())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", default=os.path.join(
        ROOT, "crates", "am-scenarios", "scenarios", "five-towns-backbone.toml"))
    ap.add_argument("--sim", default=SIM)
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--hours", type=int, default=8)
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "splits"))
    ap.add_argument("--cases", nargs="+", default=list(CASES), choices=list(CASES))
    ap.add_argument("--jobs", type=int, default=1, help="cases run at once")
    ap.add_argument("--summary-only", action="store_true")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    if not args.summary_only:
        with ThreadPoolExecutor(args.jobs) as ex:
            list(ex.map(lambda c: run(args, c), args.cases))
    summarise(args)


if __name__ == "__main__":
    main()
