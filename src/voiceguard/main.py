"""CLI: `python -m voiceguard` runs the whole evaluation end to end (target < 3 min)."""
from __future__ import annotations

import argparse
import json
import os
import platform
import sys

from .engine import run_audit
from .rules import RULE_IDS


def _strip(r):  # drop heavy / non-JSON fields
    return {k: v for k, v in r.items() if k not in ("samples", "misses")}


def _print_table(dev, held):
    print(f"\n{'rule':24} {'P(dev)':>7} {'R(dev)':>7} {'P(held)':>8} {'R(held)':>8}")
    for r in RULE_IDS:
        d, h = dev["per_rule"][r], held["per_rule"][r]
        print(f"{r:24} {d['precision']:7.3f} {d['recall']:7.3f} {h['precision']:8.3f} {h['recall']:8.3f}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="voiceguard", description=__doc__)
    ap.add_argument("--calls", type=int, default=100_000, help="calls for the throughput benchmark")
    ap.add_argument("--heldout-calls", type=int, default=20_000)
    ap.add_argument("--baseline-calls", type=int, default=10_000, help="single-worker run for scaling comparison")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--workers", type=int, default=None, help="default: all CPU cores")
    ap.add_argument("--out", default="out")
    ap.add_argument("--quick", action="store_true", help="small run (~5 s) for smoke testing")
    a = ap.parse_args(argv)
    if a.quick:
        a.calls, a.heldout_calls, a.baseline_calls = 5_000, 3_000, 2_000
    from .report import write_report

    print(f"VoiceGuard | python {platform.python_version()} | {platform.machine()} | cpus={os.cpu_count()}")
    print(f"[1/3] throughput benchmark: {a.calls:,} calls (dev phrasings)...")
    bench = run_audit(a.calls, a.seed, False, a.workers)
    print(f"[2/3] held-out generalisation: {a.heldout_calls:,} calls...")
    held = run_audit(a.heldout_calls, a.seed + 1, True, a.workers)
    print(f"[3/3] single-worker baseline: {a.baseline_calls:,} calls...")
    base = run_audit(a.baseline_calls, a.seed, False, 1, keep_samples=False)

    lat = bench["latency_us"]
    print(f"\nthroughput: {bench['calls_per_s_wall']:,.0f} calls/s end-to-end ({bench['workers']} workers) | "
          f"{bench['calls_per_s_per_core']:,.0f} calls/s/core audit-only | single-worker baseline {base['calls_per_s_wall']:,.0f}/s")
    print(f"latency per call: p50 {lat['p50']:.0f}us  p95 {lat['p95']:.0f}us  p99 {lat['p99']:.0f}us")
    print(f"dev:     call recall {bench['call_recall']:.3f} | clean calls flagged {bench['clean_fp_rate']:.4f} | critical misses {bench['critical_missed']}")
    print(f"heldout: call recall {held['call_recall']:.3f} | clean calls flagged {held['clean_fp_rate']:.4f} | critical misses {held['critical_missed']}")
    _print_table(bench, held)

    os.makedirs(a.out, exist_ok=True)
    write_report(os.path.join(a.out, "report.html"), bench, held=held, dev=bench, base=base)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump(dict(dev=_strip(bench), heldout=_strip(held), baseline=_strip(base),
                       env=dict(python=platform.python_version(), cpus=os.cpu_count(), machine=platform.machine())), f, indent=2)
    print(f"\nwrote {a.out}/report.html and {a.out}/results.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())