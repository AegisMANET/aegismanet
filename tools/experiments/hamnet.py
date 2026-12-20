#!/usr/bin/env python3
"""Ham-net density per band: how crowded can an amateur band get before it stops
helping, and do working slots push that limit out?

Scenario `ham-bands` (two towns 12 km apart, 600 people, LoRa in town), run once per
amateur band, since the simulator has one radio per carrier class:

- `2m`: 1200 bd AFSK packet, 25 km, on 70 % of licensed nodes;
- `70cm`: 9600 bd packet, 12 km, on 35 %;
- `hf`: HF NVIS OFDM data, about 600 bit/s net, 200 km, on 20 %.

`amateur_fraction` (the share of people licensed) runs from 1 % (lower bound: a
few hams among ordinary users) to 25 % (upper bound: early adopters are mostly
hams). The band's share of nodes is that times the band's share.

Channel modes (`[air]`, see `disaster_sim::channel`), all with carrier sense and
beacon discovery (5 % budget, suppression):

- `shared`: one channel;
- `slots-2`: calling channel plus 2 working slots, chosen again for every frame;
- `slots-2-sticky`: the pair keeps its slot for the whole contact;
- `slots-2-sticky-hello`: as sticky, and the pair calls once and sends its hellos on
  the slot too;
- `slots-4-sticky-hello`, `slots-8-sticky-hello`: the same with 4 or 8 slots (for
  2 m, where one wide-area channel holds the whole net).

Slots apply to the amateur band only; LoRa, with its 1 % duty cycle, keeps one
channel (see docs/testing/calling-channel-slots.md in aegis-docs).

Each (band, density, mode, seed) is one run in its own folder; finished runs are
skipped, so the script can be re-run after an interruption. Writes `summary.csv` and
`summary.md`.

    python3 tools/experiments/hamnet.py --seeds 3 --jobs 4 --out results/hamnet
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

SCENARIO = os.path.join(ROOT, "crates", "am-scenarios", "scenarios", "ham-bands.toml")
LORA = ('{carrier="licence-free",range_m=500.0,bitrate_bps=5470,'
        'duty_cycle_permille=10}')
BANDS = {
    "2m": (0.70, '{carrier="amateur",range_m=25000.0,bitrate_bps=1200,licensed_fraction=0.70}'),
    "70cm": (0.35, '{carrier="amateur",range_m=12000.0,bitrate_bps=9600,licensed_fraction=0.35}'),
    "hf": (0.20, '{carrier="amateur",range_m=200000.0,bitrate_bps=600,licensed_fraction=0.20}'),
}
DENSITIES = {"1pct": 0.01, "3pct": 0.03, "10pct": 0.10, "25pct": 0.25}
MODES = {
    "shared": "{}",
    "slots-2": "{slots=2,slots_on_duty_cycled=false}",
    "slots-2-sticky": "{slots=2,slots_on_duty_cycled=false,sticky=true}",
    "slots-2-sticky-hello": "{slots=2,slots_on_duty_cycled=false,sticky=true,hello_on_slot=true}",
    "slots-4-sticky-hello": "{slots=4,slots_on_duty_cycled=false,sticky=true,hello_on_slot=true}",
    "slots-8-sticky-hello": "{slots=8,slots_on_duty_cycled=false,sticky=true,hello_on_slot=true}",
}
DISCOVERY = "{budget=0.05,suppress=true}"


def jobs(args):
    return [(b, d, m, s) for b in args.bands for d in args.densities for m in args.modes
            for s in range(1, args.seeds + 1)]


def run(args, job):
    band, dens, mode, seed = job
    d = os.path.join(args.out, band, dens, mode)
    if glob.glob(os.path.join(d, f"*-s{seed}.json")):
        return
    os.makedirs(d, exist_ok=True)
    cmd = [args.sim, SCENARIO, "--seeds", "1", "--first-seed", str(seed), "--out", d,
           "--tag", f"{band}-{dens}-{mode}",
           "--set", f"radios=[{LORA},{BANDS[band][1]}]",
           "--set", f"amateur_fraction={DENSITIES[dens]}",
           "--set", f"discovery={DISCOVERY}", "--set", f"air={MODES[mode]}"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    print("done", band, dens, mode, seed, flush=True)


def at(v, i):
    return v[i] if v and len(v) > i else 0


def fmt(m, ci, f):
    s = format(m, f)
    return s if ci != ci else f"{s} ± {format(ci, f)}"


def summarise(args):
    cols = ["seeds", "band nodes", "delivery", "cross-town delivery", "median latency min",
            "ham frames delivered", "ham frames lost", "calling-channel share"]
    out_csv = os.path.join(args.out, "summary.csv")
    out_md = os.path.join(args.out, "summary.md")
    with open(out_csv, "w", newline="") as fc, open(out_md, "w") as fm:
        w = csv.writer(fc)
        w.writerow(["band", "density", "mode"] + cols)
        for band in args.bands:
            fm.write(f"\n### {band}\n\n| licensed | mode | " + " | ".join(cols) + " |\n")
            fm.write("|" + " --- |" * (len(cols) + 2) + "\n")
            for dens in args.densities:
                for mode in MODES:
                    runs = []
                    for f in sorted(glob.glob(os.path.join(args.out, band, dens, mode, "*.json"))):
                        with open(f) as fh:
                            runs.append(json.load(fh))
                    if not runs:
                        continue
                    c = [r["counters"] for r in runs]
                    dm, dci = mean_ci([r["all"]["delivery_ratio"] for r in runs])
                    cross = [r["by_reach"]["cross"]["delivery_ratio"] for r in runs
                             if "cross" in r.get("by_reach", {})]
                    cm, cci = mean_ci(cross) if cross else (float("nan"), float("nan"))
                    lm, lci = mean_ci([r["all"]["latency_median_s"] / 60 for r in runs])
                    ok = sum(at(x.get("frames_by_radio"), 1) for x in c)
                    lost = sum(at(x.get("ch_lost_by_radio"), 1) for x in c)
                    calling = sum(x.get("ch_calling_airtime_ms", 0) for x in c)
                    slot = sum(x.get("ch_slot_airtime_ms", 0) for x in c)
                    nodes = round(600 * DENSITIES[dens] * BANDS[band][0])
                    cells = [
                        str(len(runs)),
                        f"~{nodes}",
                        fmt(dm, dci, ".3f"),
                        "" if cm != cm else fmt(cm, cci, ".3f"),
                        fmt(lm, lci, ".0f"),
                        str(ok // len(runs)),
                        f"{lost / max(1, ok + lost):.1%}",
                        f"{calling / max(1, calling + slot):.0%}",
                    ]
                    w.writerow([band, dens, mode] + cells)
                    fm.write(f"| {DENSITIES[dens]:.0%} | {mode} | " + " | ".join(cells) + " |\n")
    print(open(out_md).read())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sim", default=SIM)
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "hamnet"))
    ap.add_argument("--bands", nargs="+", default=list(BANDS), choices=list(BANDS))
    ap.add_argument("--densities", nargs="+", default=list(DENSITIES), choices=list(DENSITIES))
    ap.add_argument("--modes", nargs="+", default=list(MODES), choices=list(MODES))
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
