#!/usr/bin/env python3
"""Churn experiment: how far can people come and go before delivery degrades?

Scenario `five-towns-backbone` with two gateways per town (uplinks up), under four
kinds of membership churn (see `config::Churn` in disaster-sim):

- `trans<f>`: a fraction `f` of mobile nodes are transients who arrive at a town's
  edge during the day and stay 2 to 10 h (people moving through, as on the 2015
  Balkan route, where 2,000 to 10,000 people a day passed through Tovarnik, a village
  of about 1,900).
- `dwell<a>-<b>`: 40 % transients staying between `a` and `b` hours.
- `evac<f>`: a fraction `f` of residents leave for good between hour 1 and 12
  (Port-au-Prince lost an estimated 23 % of its population in the 19 days after the
  2010 earthquake; this compresses such an exodus into half a day).
- `batt<a>-<b>[-r<p>]`: every mobile node's battery lasts `a` to `b` hours; a
  fraction `p` (default 0.5) are recharged after 0.5 to 2 h.

Each churn case runs with plain PRoPHET and with backbone routing (direct, exclusive
hand-off). Writes per-run JSON plus `summary.csv` and `summary.md`.

    python3 tools/experiments/churn.py --seeds 5 --out results/churn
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
from backbone import HF, LORA, get  # noqa: E402

NET = '{carrier="internet",range_m=1.0e7,bitrate_bps=1000000,per_group=2}'
RADIOS = f"[{LORA},{HF},{NET}]"
H = 3600.0

ROUTERS = {
    "prophet": None,
    "bb": "{direct_only=true,exclusive=true}",
}


def churn_table(t=0.0, dwell=(2, 10), evac=0.0, batt=None, recharge=0.5):
    parts = [f"transient_fraction={t}", f"dwell_s=[{dwell[0] * H},{dwell[1] * H}]",
             f"evacuate_fraction={evac}", f"evacuate_s=[{1 * H},{12 * H}]",
             f"recharge_fraction={recharge}"]
    if batt:
        parts.append(f"battery_s=[{batt[0] * H},{batt[1] * H}]")
    return "{" + ",".join(parts) + "}"


CHURN = {"none": None}
for f in (0.2, 0.4, 0.6, 0.8):
    CHURN[f"trans{f}"] = churn_table(t=f)
for a, b in ((0.5, 1.5), (1, 3), (3, 9), (8, 24)):
    CHURN[f"dwell{a}-{b}"] = churn_table(t=0.4, dwell=(a, b))
for f in (0.1, 0.25, 0.5):
    CHURN[f"evac{f}"] = churn_table(evac=f)
for a, b in ((24, 72), (12, 36), (6, 18), (3, 9)):
    CHURN[f"batt{a}-{b}"] = churn_table(batt=(a, b))
CHURN["batt6-18-r0"] = churn_table(batt=(6, 18), recharge=0.0)


def cases(args):
    return [(f"{c}-{r}", c, r) for c in args.churn for r in args.routers]


def run(args, case):
    name, c, r = case
    if all(glob.glob(os.path.join(args.out, f"*-{name}-*-s{s}.json"))
           for s in range(1, args.seeds + 1)):
        return
    cmd = [args.sim, args.scenario, "--seeds", str(args.seeds), "--first-seed", "1",
           "--out", args.out, "--tag", name, "--set", f"radios={RADIOS}"]
    if ROUTERS[r]:
        cmd += ["--set", f"backbone={ROUTERS[r]}"]
    if CHURN[c]:
        cmd += ["--set", f"churn={CHURN[c]}"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    print("done", name, flush=True)


COLUMNS = [
    ("all", "all.delivery_ratio"),
    ("stayed", "stayed"),
    ("local", "by_reach.local.delivery_ratio"),
    ("cross", "by_reach.cross.delivery_ratio"),
    ("p50 s", "all.latency_median_s"),
    ("dst left", "left_share"),
    ("present", "present"),
    ("RF tx", "rf_tx"),
]


def summarise(args):
    rows = defaultdict(list)
    for f in sorted(glob.glob(os.path.join(args.out, "*.json"))):
        with open(f) as fh:
            s = json.load(fh)
        name = os.path.basename(f).rsplit("-s", 1)[0]
        c = s["counters"]
        s["rf_tx"] = c["transmissions"] - c["backbone_transmissions"]
        minutes = s["scenario_config"]["duration_s"] / 60
        nodes = s["scenario_config"]["nodes"]
        s["present"] = (c.get("present_node_minutes", 0) / minutes / nodes
                        if s["scenario_config"].get("churn") else 1.0)
        bp = s.get("by_presence") or {}
        s["stayed"] = bp.get("stayed", {}).get("delivery_ratio", s["all"]["delivery_ratio"])
        left = bp.get("left", {}).get("created", 0)
        s["left_share"] = left / max(1, s["all"]["created"])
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
                vals = [r[path] if path in r else get(r, path) for r in runs]
                m, ci = mean_ci(vals)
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
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "churn"))
    ap.add_argument("--churn", nargs="+", default=list(CHURN), choices=list(CHURN))
    ap.add_argument("--routers", nargs="+", default=list(ROUTERS), choices=list(ROUTERS))
    ap.add_argument("--jobs", type=int, default=4, help="cases run at once")
    ap.add_argument("--summary-only", action="store_true")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    if not args.summary_only:
        with ThreadPoolExecutor(args.jobs) as ex:
            list(ex.map(lambda c: run(args, c), cases(args)))
    summarise(args)


if __name__ == "__main__":
    main()
