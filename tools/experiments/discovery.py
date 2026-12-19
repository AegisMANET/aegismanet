#!/usr/bin/env python3
"""Discovery beacons: what finding neighbours on air costs, and what it is worth.

Without `[discovery]` the simulator tells two nodes when they come into range (an
oracle). With it, each node sends a small beacon on every radio, and a pair becomes a
contact only once one side hears the other (see `disaster_sim::discovery`). Cases:

- `oracle`: today's model, the baseline.
- `fixed-<s>`: one beacon every <s> seconds on every radio.
- `budget-<pct>`: interval from an airtime budget, <pct> % of each radio's allowance
  (its duty cycle, or a 1 % share of channels with none), clamped to 10-900 s.
- `...-suppress`: skip a beacon when the node sent another frame within the interval.
- `...-em3`: interval divided by 3 (the emergency speed-up, applied throughout since
  the scenarios run in emergency mode).
- `...-direct`: the first hello to a new neighbour is a directed reply, not the shared
  broadcast.
- `lazy-h<n>`: "mail waiting" hints with <n> slots; on costly radios a heard beacon
  opens an exchange only if a hint or the hearer's store names the peer, fresh SOS
  traffic is held, or the pair has not exchanged for 30 min; idle exchanges close.

Scenarios: `smoke` (smoke-200, epidemic, LoRa plus 1200 bit/s VHF, 6 h) and `ham`
(two-towns-ham, PRoPHET, LoRa plus 9600 bd amateur packet between towns, 6 h).

Each (scenario, case, seed) is one run in its own folder; finished runs are skipped,
so the script can be re-run after an interruption. Writes `summary.csv` and
`summary.md`.

    python3 tools/experiments/discovery.py --seeds 5 --jobs 4 --out results/discovery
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

SCEN = os.path.join(ROOT, "crates", "am-scenarios", "scenarios")
SCENARIOS = {
    "smoke": (os.path.join(SCEN, "smoke-200.toml"), 1200, ["duration_s=21600"]),
    "ham": (os.path.join(SCEN, "two-towns-ham.toml"), 9600,
            ["duration_s=21600", "traffic.end_s=14400"]),
}


def cases(lazy_bps):
    c = {"oracle": None}
    for s in (30, 60, 120, 300, 900):
        c[f"fixed-{s}"] = f"{{interval_s={s}.0}}"
    for pct in (5, 10, 25):
        c[f"budget-{pct}"] = f"{{budget={pct / 100}}}"
    c["budget-10-suppress"] = "{suppress=true}"
    c["budget-10-em3"] = "{emergency_factor=0.333}"
    c["budget-10-direct"] = "{direct_hello=true}"
    c["budget-10-nooverhear"] = "{overhear=false}"
    for n in (0, 4, 16):
        c[f"lazy-h{n}"] = f"{{hint=true,hint_slots={n},lazy_bps={lazy_bps}}}"
    return c


def jobs(args):
    out = []
    for sc in args.scenarios:
        for case in cases(SCENARIOS[sc][1]):
            if args.cases and case not in args.cases:
                continue
            for seed in range(1, args.seeds + 1):
                out.append((sc, case, seed))
    return out


def run(args, job):
    sc, case, seed = job
    path, lazy_bps, sets = SCENARIOS[sc]
    d = os.path.join(args.out, sc, case)
    if glob.glob(os.path.join(d, f"*-s{seed}.json")):
        return
    os.makedirs(d, exist_ok=True)
    cmd = [args.sim, path, "--seeds", "1", "--first-seed", str(seed), "--out", d,
           "--tag", case]
    for s in sets:
        cmd += ["--set", s]
    v = cases(lazy_bps)[case]
    if v is not None:
        cmd += ["--set", f"discovery={v}"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    print("done", sc, case, seed, flush=True)


def fmt(m, ci, f):
    s = format(m, f)
    return s if ci != ci else f"{s} ± {format(ci, f)}"


def summarise(args):
    cols = ["seeds", "delivery", "SOS delivery", "median latency min", "found",
            "missed", "discovery s (mean / p90)", "beacon airtime share",
            "beacon kB", "hello kB", "beacons skipped (duty)", "lazy opens / declined"]
    out_csv = os.path.join(args.out, "summary.csv")
    out_md = os.path.join(args.out, "summary.md")
    with open(out_csv, "w", newline="") as fc, open(out_md, "w") as fm:
        w = csv.writer(fc)
        w.writerow(["scenario", "case"] + cols)
        for sc in args.scenarios:
            fm.write(f"\n### {sc}\n\n| case | " + " | ".join(cols) + " |\n")
            fm.write("|" + " --- |" * (len(cols) + 1) + "\n")
            for case in cases(SCENARIOS[sc][1]):
                runs = []
                for f in sorted(glob.glob(os.path.join(args.out, sc, case, "*.json"))):
                    with open(f) as fh:
                        runs.append(json.load(fh))
                if not runs:
                    continue
                c = [r["counters"] for r in runs]
                dm, dci = mean_ci([r["all"]["delivery_ratio"] for r in runs])
                sm, sci = mean_ci([r["by_tier"]["sos"]["delivery_ratio"] for r in runs])
                lm, lci = mean_ci([r["all"]["latency_median_s"] / 60 for r in runs])
                lat = [x["disc_latency_s"] for x in c if x.get("disc_latency_s")]
                found = sum(x.get("disc_found", 0) for x in c)
                missed = sum(x.get("disc_missed", 0) for x in c)
                share, _ = mean_ci([x.get("disc_airtime_share", 0.0) for x in c])
                bk, _ = mean_ci([x.get("disc_beacon_bytes", 0) / 1000 for x in c])
                hk, _ = mean_ci([x["control_bytes"] / 1000 for x in c])
                waits = sum(x.get("disc_waits", 0) for x in c)
                beacons = sum(x.get("disc_beacons", 0) for x in c)
                opens = sum(x.get("disc_hint_opens", 0) for x in c)
                declined = sum(x.get("disc_declined", 0) for x in c)
                cells = [
                    str(len(runs)),
                    fmt(dm, dci, ".3f"),
                    fmt(sm, sci, ".3f"),
                    fmt(lm, lci, ".0f"),
                    "all (oracle)" if case == "oracle" else str(found),
                    "" if case == "oracle" else f"{missed / max(1, found + missed):.2%}",
                    "" if not lat else
                    f"{sum(x[0] for x in lat) / len(lat):.0f} / {sum(x[2] for x in lat) / len(lat):.0f}",
                    "" if case == "oracle" else f"{share:.3%}",
                    f"{bk:.0f}",
                    f"{hk:.0f}",
                    "" if case == "oracle" else f"{waits / max(1, waits + beacons):.0%}",
                    f"{opens} / {declined}" if case.startswith("lazy") else "",
                ]
                w.writerow([sc, case] + cells)
                fm.write(f"| {case} | " + " | ".join(cells) + " |\n")
    print(open(out_md).read())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sim", default=SIM)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "discovery"))
    ap.add_argument("--scenarios", nargs="+", default=list(SCENARIOS), choices=list(SCENARIOS))
    ap.add_argument("--cases", nargs="*", help="only these cases")
    ap.add_argument("--jobs", type=int, default=1, help="runs at once")
    ap.add_argument("--summary-only", action="store_true")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    if not args.summary_only:
        with ThreadPoolExecutor(args.jobs) as ex:
            list(ex.map(lambda j: run(args, j), jobs(args)))
    summarise(args)


if __name__ == "__main__":
    main()
