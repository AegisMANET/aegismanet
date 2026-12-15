#!/usr/bin/env python3
"""Adversary experiment: honest delivery under each Byzantine role, with and without
the SOS-abuse defences (policing).

Every behaviour is run at one adversary fraction, with policing on and off, plus a
no-adversary baseline. Writes per-run JSON summaries plus `summary.csv` and
`summary.md` (means with 95 % confidence intervals over seeds).

    python3 tools/experiments/adversaries.py --seeds 10 --out results/adv

Standard library only. Build the simulator first:
    cargo build --release -p disaster-sim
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
from cost_of_legality import ROOT, ROUTERS, SIM, mean_ci, metric  # noqa: E402

BEHAVIOURS = ["none", "sos-flood", "spoofed-sos", "sybil-sos", "blackhole", "greyhole",
              "prophet-liar", "summary-liar"]

METRICS = [
    ("delivery", ("all", "delivery_ratio")),
    ("legal_delivery", ("all", "legal_delivery_ratio")),
    ("sos_delivery", ("by_tier", "sos", "legal_delivery_ratio")),
    ("responder_delivery", ("by_tier", "responder", "legal_delivery_ratio")),
    ("civilian_delivery", ("by_tier", "civilian", "legal_delivery_ratio")),
    ("latency_median_s", ("all", "latency_median_s")),
    ("attack_delivery", ("attack", "delivery_ratio")),
    ("attack_bundles", ("counters", "attack_bundles")),
    ("dropped_by_adversary", ("counters", "dropped_by_adversary")),
    ("demoted_unsigned", ("counters", "demoted_unsigned")),
    ("demoted_rate", ("counters", "demoted_rate")),
    ("evictions", ("counters", "evictions")),
]


def run(args, behaviour, policing):
    tag = f"{behaviour}-{'pol' if policing else 'nopol'}"
    advs = "[]" if behaviour == "none" else \
        f'[{{behaviour="{behaviour}",fraction={args.fraction}}}]'
    if all(glob.glob(os.path.join(args.out, f"*-{tag}-*-s{s}.json"))
           for s in range(1, args.seeds + 1)):
        return  # already done (resuming an interrupted run)
    cmd = [args.sim, args.scenario, "--seeds", str(args.seeds), "--first-seed", "1",
           "--out", args.out, "--tag", tag,
           "--set", f"routing={ROUTERS[args.router]}",
           "--set", f"policing={'true' if policing else 'false'}",
           "--set", f"adversaries={advs}"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)


def aggregate(out):
    groups = defaultdict(list)
    for f in glob.glob(os.path.join(out, "*.json")):
        with open(f) as fh:
            d = json.load(fh)
        sc = d["scenario_config"]
        advs = sc.get("adversaries") or []
        behaviour = advs[0]["behaviour"] if advs else "none"
        groups[(behaviour, bool(sc.get("policing", True)))].append(d)
    order = {b: i for i, b in enumerate(BEHAVIOURS)}
    rows = []
    for (behaviour, policing), runs in sorted(
            groups.items(), key=lambda kv: (order.get(kv[0][0], 99), not kv[0][1])):
        row = {"adversary": behaviour, "policing": policing, "seeds": len(runs),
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
        cols = ["legal_delivery", "sos_delivery", "responder_delivery",
                "civilian_delivery", "attack_delivery"]
        counts = ["attack_bundles", "dropped_by_adversary", "demoted_unsigned",
                  "demoted_rate"]
        fh.write("| adversary | policing | " + " | ".join(cols + counts) + " |\n")
        fh.write("|" + "---|" * (2 + len(cols) + len(counts)) + "\n")
        for r in rows:
            cells = [f"{r[c]:.3f} ± {r[c + '_ci95']:.3f}" for c in cols]
            cells += [f"{r[c]:.0f}" for c in counts]
            fh.write(f"| {r['adversary']} | {'on' if r['policing'] else 'off'} | "
                     + " | ".join(cells) + " |\n")
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scenario", default=os.path.join(
        ROOT, "crates", "am-scenarios", "scenarios", "two-towns-ham.toml"))
    ap.add_argument("--sim", default=SIM, help="simulator binary")
    ap.add_argument("--router", default="spray-focus", choices=sorted(ROUTERS))
    ap.add_argument("--fraction", type=float, default=0.05, help="adversary share of nodes")
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "adversaries"))
    ap.add_argument("--jobs", type=int, default=2, help="simulator processes at once")
    ap.add_argument("--aggregate-only", action="store_true")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    if not args.aggregate_only:
        if not os.path.exists(args.sim):
            sys.exit("build first: cargo build --release -p disaster-sim")
        jobs = [(b, p) for b in BEHAVIOURS for p in (True, False)]
        with ThreadPoolExecutor(max_workers=args.jobs) as ex:
            list(ex.map(lambda j: run(args, *j), jobs))
    for r in aggregate(args.out):
        print(f"{r['adversary']:13} policing={'on ' if r['policing'] else 'off'} "
              f"legal={r['legal_delivery']:.3f}±{r['legal_delivery_ci95']:.3f} "
              f"sos={r['sos_delivery']:.3f}±{r['sos_delivery_ci95']:.3f} "
              f"attack_bundles={r['attack_bundles']:.0f}")


if __name__ == "__main__":
    main()
