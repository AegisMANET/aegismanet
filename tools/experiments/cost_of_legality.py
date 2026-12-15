#!/usr/bin/env python3
"""Cost-of-legality experiment: law-oblivious vs law-filtered vs law-aware routing.

Runs the simulator over a matrix of routers, law modes and bridge fractions, then
writes every per-run JSON summary plus `summary.csv` and `summary.md` (means with 95 %
confidence intervals over seeds) into the output directory.

    python3 tools/experiments/cost_of_legality.py --seeds 10 --out results/col
    python3 tools/experiments/cost_of_legality.py --fast       # skip slow routers

Standard library only. Build the simulator first:
    cargo build --release -p disaster-sim
"""

import argparse
import csv
import glob
import json
import math
import os
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SIM = os.path.join(ROOT, "target", "release", "disaster-sim")

ROUTERS = {
    "spray-and-wait": '{kind="spray-and-wait",copies=8}',
    "spray-focus": '{kind="spray-and-focus",copies=8}',
    "law-aware-spray-focus": '{kind="spray-and-focus",copies=8,law_aware=true}',
    "prophet": '{kind="prophet"}',
    "law-aware-prophet": '{kind="law-aware-prophet"}',
}
SLOW = {"prophet", "law-aware-prophet"}

# Student t, two-sided 95 %, by degrees of freedom.
T95 = {1: 12.71, 2: 4.30, 3: 3.18, 4: 2.78, 5: 2.57, 6: 2.45, 7: 2.36, 8: 2.31,
       9: 2.26, 10: 2.23, 14: 2.14, 19: 2.09, 29: 2.05}


def t95(df):
    if df <= 0:
        return float("nan")
    keys = sorted(k for k in T95 if k <= df)
    return T95[keys[-1]] if keys else T95[1]


def mean_ci(xs):
    xs = [x for x in xs if not math.isnan(x)]
    n = len(xs)
    if n == 0:
        return float("nan"), float("nan")
    m = sum(xs) / n
    if n == 1:
        return m, float("nan")
    sd = math.sqrt(sum((x - m) ** 2 for x in xs) / (n - 1))
    return m, t95(n - 1) * sd / math.sqrt(n)


def run(args, router, law, bridges):
    tag = f"b{bridges}"
    cmd = [SIM, args.scenario, "--seeds", str(args.seeds), "--first-seed", "1",
           "--out", args.out, "--tag", tag,
           "--set", f"law={law}", "--set", f"routing={ROUTERS[router]}",
           "--set", f"bridge_fraction={bridges}"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)


def metric(d, path):
    cur = d
    for p in path:
        if p not in cur:
            return float("nan")
        cur = cur[p]
    return cur


METRICS = [
    ("delivery", ("all", "delivery_ratio")),
    ("legal_delivery", ("all", "legal_delivery_ratio")),
    ("cross_delivery", ("by_reach", "cross", "delivery_ratio")),
    ("cross_legal_delivery", ("by_reach", "cross", "legal_delivery_ratio")),
    ("cross_e2e_legal", ("cross_by_protection", "end-to-end", "legal_delivery_ratio")),
    ("cross_bridge_legal", ("cross_by_protection", "bridge-encrypted", "legal_delivery_ratio")),
    ("cross_signed_legal", ("cross_by_protection", "signed-only", "legal_delivery_ratio")),
    ("sos_legal", ("by_tier", "sos", "legal_delivery_ratio")),
    ("latency_median_s", ("all", "latency_median_s")),
    ("overhead_ratio", ("overhead_ratio",)),
    ("violations", ("counters", "violations")),
]


def aggregate(out):
    groups = defaultdict(list)
    for f in glob.glob(os.path.join(out, "*.json")):
        with open(f) as fh:
            d = json.load(fh)
        bridges = d["scenario_config"]["bridge_fraction"]
        groups[(d["routing"], d["law"], bridges)].append(d)
    rows = []
    for (router, law, bridges), runs in sorted(groups.items()):
        row = {"router": router, "law": law, "bridges": bridges, "seeds": len(runs),
               "commits": ",".join(sorted({r.get("git_commit") or "?" for r in runs}))}
        for name, path in METRICS:
            m, ci = mean_ci([float(metric(r, path)) for r in runs])
            row[name] = m
            row[name + "_ci95"] = ci
        rows.append(row)
    with open(os.path.join(out, "summary.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(out, "summary.md"), "w") as fh:
        cols = ["legal_delivery", "cross_legal_delivery", "cross_e2e_legal",
                "cross_bridge_legal", "cross_signed_legal", "sos_legal", "violations"]
        fh.write("| router | law | bridges | " + " | ".join(cols) + " |\n")
        fh.write("|" + "---|" * (3 + len(cols)) + "\n")
        for r in rows:
            cells = []
            for c in cols:
                if c == "violations":
                    cells.append(f"{r[c]:.0f}")
                else:
                    cells.append(f"{r[c]:.3f} ± {r[c + '_ci95']:.3f}")
            fh.write(f"| {r['router']} | {r['law']} | {r['bridges']} | " + " | ".join(cells) + " |\n")
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scenario", default=os.path.join(
        ROOT, "crates", "am-scenarios", "scenarios", "two-towns-ham.toml"))
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "cost-of-legality"))
    ap.add_argument("--bridges", default="0.0,0.02,0.1")
    ap.add_argument("--fast", action="store_true", help="skip PRoPHET variants")
    ap.add_argument("--jobs", type=int, default=3, help="simulator processes at once")
    ap.add_argument("--aggregate-only", action="store_true")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    if not args.aggregate_only:
        if not os.path.exists(SIM):
            sys.exit("build first: cargo build --release -p disaster-sim")
        bridges = [float(b) for b in args.bridges.split(",")]
        jobs = []
        for router in ROUTERS:
            if args.fast and router in SLOW:
                continue
            jobs.append((router, "oblivious", 0.0))
            for b in bridges:
                jobs.append((router, "filtered", b))
        with ThreadPoolExecutor(max_workers=args.jobs) as ex:
            list(ex.map(lambda j: run(args, *j), jobs))
    for r in aggregate(args.out):
        print(f"{r['router']:22} {r['law']:9} b={r['bridges']:<5} "
              f"legal={r['legal_delivery']:.3f}±{r['legal_delivery_ci95']:.3f} "
              f"cross={r['cross_legal_delivery']:.3f}±{r['cross_legal_delivery_ci95']:.3f} "
              f"(e2e {r['cross_e2e_legal']:.3f}, bridge {r['cross_bridge_legal']:.3f}, "
              f"signed {r['cross_signed_legal']:.3f}) viol={r['violations']:.0f}")


if __name__ == "__main__":
    main()
