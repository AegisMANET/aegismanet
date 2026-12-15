#!/usr/bin/env python3
"""Emergency-declaration experiment: how fast a real k-of-n declaration spreads, how
many compromised declarers a false one needs, and how often the local SOS switch
fires falsely, including under a Sybil SOS flood.

The mesh starts in normal mode. Cases:
  honest-k<K>       all n declarers sign at declare_at_s (spread over react_s)
  forged-c<C>       C compromised declarers sign a false declaration; k fixed
  auto-<case>       no declaration; local switch on distinct signed SOS senders

Writes per-run JSON summaries plus `summary.csv` and `summary.md` (means with 95 %
confidence intervals over seeds).

    python3 tools/experiments/emergency.py --seeds 10 --out results/emergency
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
from cost_of_legality import ROOT, ROUTERS, SIM, mean_ci  # noqa: E402


def cases(args):
    n, k, t0 = args.declarers, args.k, args.declare_at_s
    out = []
    for kk in range(1, n + 1):
        out.append((f"honest-k{kk}", f"{{declarers={n},k={kk},declare_at_s={t0}}}", "[]"))
    for c in range(1, k + 1):
        out.append((f"forged-c{c}",
                    f"{{declarers={n},k={k},compromised={c},forge_at_s={t0}}}", "[]"))
    auto = f"{{declarers={n},k={k},auto_sos_senders={args.auto_sos}}}"
    out.append(("auto-quiet", auto, "[]"))
    out.append(("auto-sybil", auto, f'[{{behaviour="sybil-sos",fraction={args.sybil}}}]'))
    return out


def run(args, case, emergency, adversaries):
    if all(glob.glob(os.path.join(args.out, f"*-{case}-*-s{s}.json"))
           for s in range(1, args.seeds + 1)):
        return  # already done (resuming an interrupted run)
    cmd = [args.sim, args.scenario, "--seeds", str(args.seeds), "--first-seed", "1",
           "--out", args.out, "--tag", case,
           "--set", f"routing={ROUTERS[args.router]}",
           "--set", "mesh_mode=normal",
           "--set", f"emergency={emergency}",
           "--set", f"adversaries={adversaries}"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)


def aggregate(out, declare_at_s):
    groups = defaultdict(list)
    for f in glob.glob(os.path.join(out, "*.json")):
        with open(f) as fh:
            d = json.load(fh)
        groups[tag_of(f, d)].append(d)
    rows = []
    for case, runs in sorted(groups.items()):
        c = [r["counters"] for r in runs]
        nodes = runs[0]["scenario_config"]["nodes"]
        dur_min = runs[0]["scenario_config"]["duration_s"] / 60
        reached = [x["emergency_t50_s"] is not None for x in c]
        row = {"case": case, "seeds": len(runs),
               "commits": ",".join(sorted({r.get("git_commit") or "?" for r in runs})),
               "activated_share": sum(reached) / len(reached)}
        for name, vals in [
            ("t50_after_s", [x["emergency_t50_s"] - declare_at_s for x in c
                             if x["emergency_t50_s"] is not None]),
            ("t90_after_s", [x["emergency_t90_s"] - declare_at_s for x in c
                             if x["emergency_t90_s"] is not None]),
            ("emergency_share", [x["emergency_node_minutes"] / (nodes * dur_min) for x in c]),
            ("local_sos_share", [x["local_sos_node_minutes"] / (nodes * dur_min) for x in c]),
            ("delivery", [r["all"]["delivery_ratio"] for r in runs]),
        ]:
            m, ci = mean_ci([float(v) for v in vals])
            row[name] = m
            row[name + "_ci95"] = ci
        rows.append(row)
    with open(os.path.join(out, "summary.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(out, "summary.md"), "w") as fh:
        cols = ["t50_after_s", "t90_after_s", "emergency_share", "local_sos_share",
                "delivery"]
        fh.write("| case | activated | " + " | ".join(cols) + " |\n")
        fh.write("|" + "---|" * (2 + len(cols)) + "\n")
        for r in rows:
            cells = [f"{r[c]:.3f} ± {r[c + '_ci95']:.3f}" for c in cols]
            fh.write(f"| {r['case']} | {r['activated_share']:.1f} | " + " | ".join(cells)
                     + " |\n")
    return rows


def tag_of(_path, d):
    """The case, read back from the run's own configuration."""
    cfg = d["scenario_config"]
    em = cfg.get("emergency") or {}
    if em.get("declare_at_s") is not None:
        return f"honest-k{em['k']}"
    if em.get("forge_at_s") is not None:
        return f"forged-c{em['compromised']}"
    return "auto-sybil" if cfg.get("adversaries") else "auto-quiet"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scenario", default=os.path.join(
        ROOT, "crates", "am-scenarios", "scenarios", "two-towns-ham.toml"))
    ap.add_argument("--sim", default=SIM)
    ap.add_argument("--router", default="spray-focus", choices=sorted(ROUTERS))
    ap.add_argument("--declarers", type=int, default=7)
    ap.add_argument("--k", type=int, default=3)
    ap.add_argument("--declare-at-s", type=int, default=3600)
    ap.add_argument("--auto-sos", type=int, default=3)
    ap.add_argument("--sybil", type=float, default=0.02)
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "emergency"))
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--aggregate-only", action="store_true")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    if not args.aggregate_only:
        if not os.path.exists(args.sim):
            sys.exit("build first: cargo build --release -p disaster-sim")
        with ThreadPoolExecutor(max_workers=args.jobs) as ex:
            list(ex.map(lambda c: run(args, *c), cases(args)))
    for r in aggregate(args.out, args.declare_at_s):
        print(f"{r['case']:12} activated={r['activated_share']:.1f} "
              f"t50+{r['t50_after_s']:.0f}s t90+{r['t90_after_s']:.0f}s "
              f"emergency={r['emergency_share']:.3f} local={r['local_sos_share']:.3f}")


if __name__ == "__main__":
    main()
