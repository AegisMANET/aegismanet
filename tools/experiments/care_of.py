#!/usr/bin/env python3
"""Care-of addressing: can mail follow people who are evacuated to another town?

Scenario `five-towns-backbone` with two gateways per town (uplinks up). Every node has
about eight contacts (four drawn, made symmetric; 70 % in its own town) and writes
only to them. Half the residents are evacuated between hour 1 and 12: their own node
leaves, and 0.5 to 2 h later they sign in at a fixed node in another town (any fixed
node, or a gateway site). Mail to them is addressed to the node their correspondent
believes they are at (see `config::Relocate` in disaster-sim):

- `none`: their old node, always (today's node addressing);
- `reply`: reply-via only (a correspondent learns the new node from a message);
- `notice`: attach notices only (one to each contact on signing in);
- `both`: reply-via and notices (the design's default);
- `oracle`: everyone knows the new node from the moment the person leaves (bound);
- `directory`: on signing in, the person registers with the gateways' directory, and
  any working gateway holding mail for them re-addresses it to the new node.

`base` has contacts but no evacuation. Each case runs with plain PRoPHET and with
backbone routing (direct, exclusive hand-off). Writes per-run JSON plus
`summary.csv` and `summary.md`.

    python3 tools/experiments/care_of.py --seeds 5 --out results/care-of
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
from backbone import get  # noqa: E402

H = 3600.0
ROUTERS = {
    "prophet": None,
    "bb": "{direct_only=true,exclusive=true}",
}
MODES = {
    "none": "reply_via=false,notice=false",
    "reply": "reply_via=true,notice=false",
    "notice": "reply_via=false,notice=true",
    "both": "reply_via=true,notice=true",
    "oracle": "reply_via=false,notice=false,oracle=true",
    "directory": "reply_via=false,notice=false,directory=true",
}


def churn(mode, at_gateway):
    reloc = f"{{{MODES[mode]},at_gateway={str(at_gateway).lower()},travel_s=[{0.5 * H},{2 * H}]}}"
    return (f"{{evacuate_fraction=0.5,evacuate_s=[{1 * H},{12 * H}],"
            f"relocate={reloc}}}")


CASES = {"base": None}
for m in MODES:
    CASES[f"{m}-any"] = churn(m, False)
    CASES[f"{m}-gw"] = churn(m, True)


def cases(args):
    return [(f"{c}-{r}", c, r) for c in args.cases for r in args.routers]


def run(args, case):
    name, c, r = case
    if all(glob.glob(os.path.join(args.out, f"*-{name}-*-s{s}.json"))
           for s in range(1, args.seeds + 1)):
        return
    cmd = [args.sim, args.scenario, "--seeds", str(args.seeds), "--first-seed", "1",
           "--out", args.out, "--tag", name, "--set", "traffic.contacts=4"]
    for kv in args.set:
        cmd += ["--set", kv]
    if ROUTERS[r]:
        cmd += ["--set", f"backbone={ROUTERS[r]}"]
    if CASES[c]:
        cmd += ["--set", f"churn={CASES[c]}"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    print("done", name, flush=True)


COLUMNS = [
    ("all", "all.delivery_ratio"),
    ("stayed", "stayed"),
    ("cross", "by_reach.cross.delivery_ratio"),
    ("moved", "moved"),
    ("moved share", "moved_share"),
    ("moved p50 h", "moved_p50_h"),
    ("notices arrived", "notice_ratio"),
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
        bp = s.get("by_presence") or {}
        s["stayed"] = bp.get("stayed", {}).get("delivery_ratio", s["all"]["delivery_ratio"])
        mv = bp.get("moved", {})
        s["moved"] = mv.get("delivery_ratio", float("nan"))
        s["moved_share"] = mv.get("created", 0) / max(1, s["all"]["created"])
        p50 = mv.get("latency_median_s")
        s["moved_p50_h"] = p50 / H if p50 is not None else float("nan")
        s["notice_ratio"] = (c.get("notices_delivered", 0) / c["notices_sent"]
                             if c.get("notices_sent") else float("nan"))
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
                vals = [v for v in vals if v is not None and v == v]
                m, ci = mean_ci(vals) if vals else (float("nan"), float("nan"))
                flat += [m, ci]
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
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "care-of"))
    ap.add_argument("--cases", nargs="+", default=list(CASES), choices=list(CASES))
    ap.add_argument("--routers", nargs="+", default=list(ROUTERS), choices=list(ROUTERS))
    ap.add_argument("--jobs", type=int, default=4, help="cases run at once")
    ap.add_argument("--summary-only", action="store_true")
    ap.add_argument("--set", action="append", default=[],
                    help="extra scenario setting for every run, e.g. store_bundles=1024")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    if not args.summary_only:
        with ThreadPoolExecutor(args.jobs) as ex:
            list(ex.map(lambda c: run(args, c), cases(args)))
    summarise(args)


if __name__ == "__main__":
    main()
