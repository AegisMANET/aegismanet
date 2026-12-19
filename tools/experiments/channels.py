#!/usr/bin/env python3
"""Shared channels: collisions, carrier sense, and a calling channel with working slots.

Every case runs with beacon discovery (`[discovery]`, 5 % budget with suppression,
the default the discovery runs pointed to). Cases (see `disaster_sim::channel`):

- `ideal`: no `[air]`, links never interfere (the old model).
- `aloha`: one shared channel, collisions, no carrier sense.
- `shared`: one shared channel, collisions, carrier sense.
- `slots-<n>`: a calling channel for beacons, hellos and QSY requests, plus <n> working
  slots for data, with carrier sense.
- `ham-slots-2...`: 2 slots on radios without a duty-cycle limit only (LoRa keeps one
  channel); `-sticky` keeps a pair on its slot for the whole contact; `-sticky-hello`
  also moves the pair's hellos to the slot, after one call.

Each case runs at the scenario's traffic (`x1`) and at four times it (`x4`).
Scenarios: `smoke` (smoke-200, epidemic, LoRa plus 1200 bit/s VHF, 6 h) and `ham`
(two-towns-ham, PRoPHET, LoRa plus 9600 bd amateur packet, 6 h).

Each (scenario, case, load, seed) is one run in its own folder; finished runs are
skipped, so the script can be re-run after an interruption. Writes `summary.csv` and
`summary.md`.

    python3 tools/experiments/channels.py --seeds 5 --jobs 4 --out results/channels
"""

import argparse
import csv
import glob
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cost_of_legality import ROOT, SIM, mean_ci  # noqa: E402

SCEN = os.path.join(ROOT, "crates", "am-scenarios", "scenarios")
# Scenario file, base messages per hour, extra settings.
SCENARIOS = {
    "smoke": (os.path.join(SCEN, "smoke-200.toml"), 200, ["duration_s=21600"]),
    "ham": (os.path.join(SCEN, "two-towns-ham.toml"), 300,
            ["duration_s=21600", "traffic.end_s=14400"]),
}
DISCOVERY = "{budget=0.05,suppress=true}"
CASES = {
    "ideal": None,
    "aloha": "{carrier_sense=false}",
    "shared": "{}",
    "slots-1": "{slots=1}",
    "slots-2": "{slots=2}",
    "slots-4": "{slots=4}",
    "ham-slots-2": "{slots=2,slots_on_duty_cycled=false}",
    "ham-slots-2-sticky": "{slots=2,slots_on_duty_cycled=false,sticky=true}",
    "ham-slots-2-sticky-hello": "{slots=2,slots_on_duty_cycled=false,sticky=true,hello_on_slot=true}",
}
LOADS = {"x1": 1, "x4": 4}


def jobs(args):
    return [(sc, case, load, seed)
            for sc in args.scenarios for load in args.loads for case in CASES
            if not args.cases or case in args.cases
            for seed in range(1, args.seeds + 1)]


def run(args, job):
    sc, case, load, seed = job
    path, rate, sets = SCENARIOS[sc]
    d = os.path.join(args.out, sc, load, case)
    if glob.glob(os.path.join(d, f"*-s{seed}.json")):
        return
    os.makedirs(d, exist_ok=True)
    cmd = [args.sim, path, "--seeds", "1", "--first-seed", str(seed), "--out", d,
           "--tag", f"{case}-{load}", "--set", f"discovery={DISCOVERY}",
           "--set", f"traffic.msgs_per_hour={rate * LOADS[load]}.0"]
    for s in sets:
        cmd += ["--set", s]
    if CASES[case] is not None:
        cmd += ["--set", f"air={CASES[case]}"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    print("done", sc, load, case, seed, flush=True)


def fmt(m, ci, f):
    s = format(m, f)
    return s if ci != ci else f"{s} ± {format(ci, f)}"


def summarise(args):
    cols = ["seeds", "delivery", "SOS delivery", "median latency min", "frames lost",
            "lost: collision / deaf", "beacon receptions lost", "calling-channel share",
            "QSY per data frame", "missed contacts"]
    out_csv = os.path.join(args.out, "summary.csv")
    out_md = os.path.join(args.out, "summary.md")
    with open(out_csv, "w", newline="") as fc, open(out_md, "w") as fm:
        w = csv.writer(fc)
        w.writerow(["scenario", "load", "case"] + cols)
        for sc in args.scenarios:
            for load in args.loads:
                fm.write(f"\n### {sc}, traffic {load}\n\n| case | " + " | ".join(cols) + " |\n")
                fm.write("|" + " --- |" * (len(cols) + 1) + "\n")
                for case in CASES:
                    runs = []
                    for f in sorted(glob.glob(os.path.join(args.out, sc, load, case, "*.json"))):
                        with open(f) as fh:
                            runs.append(json.load(fh))
                    if not runs:
                        continue
                    c = [r["counters"] for r in runs]
                    dm, dci = mean_ci([r["all"]["delivery_ratio"] for r in runs])
                    sm, sci = mean_ci([r["by_tier"]["sos"]["delivery_ratio"] for r in runs])
                    lm, lci = mean_ci([r["all"]["latency_median_s"] / 60 for r in runs])
                    tx = sum(x["transmissions"] for x in c)
                    col = sum(x.get("ch_collisions", 0) for x in c)
                    deaf = sum(x.get("ch_deaf", 0) for x in c)
                    bl = sum(x.get("ch_beacon_collisions", 0) + x.get("ch_beacon_deaf", 0) for x in c)
                    found = sum(x.get("disc_found", 0) for x in c)
                    missed = sum(x.get("disc_missed", 0) for x in c)
                    calling = sum(x.get("ch_calling_airtime_ms", 0) for x in c)
                    slot = sum(x.get("ch_slot_airtime_ms", 0) for x in c)
                    qsy = sum(x.get("ch_qsy", 0) for x in c)
                    cells = [
                        str(len(runs)),
                        fmt(dm, dci, ".3f"),
                        fmt(sm, sci, ".3f"),
                        fmt(lm, lci, ".0f"),
                        f"{(col + deaf) / max(1, tx + col + deaf):.1%}",
                        f"{col} / {deaf}",
                        f"{bl / max(1, bl + found):.1%}",
                        "" if case == "ideal" else f"{calling / max(1, calling + slot):.0%}",
                        f"{qsy / max(1, tx):.2f}" if case.startswith("slots") else "",
                        f"{missed / max(1, found + missed):.1%}",
                    ]
                    w.writerow([sc, load, case] + cells)
                    fm.write(f"| {case} | " + " | ".join(cells) + " |\n")
    print(open(out_md).read())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sim", default=SIM)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "channels"))
    ap.add_argument("--scenarios", nargs="+", default=list(SCENARIOS), choices=list(SCENARIOS))
    ap.add_argument("--loads", nargs="+", default=list(LOADS), choices=list(LOADS))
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
