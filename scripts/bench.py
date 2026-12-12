#!/usr/bin/env python3
"""Time adkit's hot paths against the local index.

No network. Two modes:

    python3 scripts/bench.py                 # measure only
    python3 scripts/bench.py --save          # record a baseline
    python3 scripts/bench.py --check         # compare against the baseline

``--check`` exits 1 when any p50 regresses by more than ``--threshold`` (20%
by default). It exits 2 when it cannot compare — no baseline, or a different
OS/Python than the one the baseline was recorded on — because a comparison
across machines is noise, not a verdict. ``--allow-unverified`` turns that into
exit 0 for jobs that must not fail on an unavailable perf runner.
"""
from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import adkit  # noqa: E402

BASELINE = Path(__file__).resolve().parent / "bench_baseline.json"
DEFAULT_THRESHOLD = 0.20


def timed(fn, runs: int) -> list[float]:
    samples = []
    for _ in range(runs):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000)
    return samples


def summarize(samples: list[float]) -> dict:
    ordered = sorted(samples)
    p95 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]
    return {"p50": round(statistics.median(samples), 1),
            "p95": round(p95, 1), "n": len(samples)}


def environment() -> dict:
    return {"system": platform.system(), "python": platform.python_version()}


def compare(baseline: dict, current: dict, threshold: float = DEFAULT_THRESHOLD,
            floor_ms: float = 0.0):
    """Return (verdicts, failures).

    A verdict is ``(name, old_p50, new_p50, ratio, ok)``. A metric regresses when
    the new p50 is more than ``1 + threshold`` times the old one, unless it stays
    below ``floor_ms``: sub-millisecond-scale timings swing by 2x between runs,
    so a percentage there is noise rather than a regression.
    """
    verdicts: list[tuple] = []
    failures: list[tuple] = []
    for name, old in baseline.get("metrics", {}).items():
        if name not in current:
            failures.append((name, None, None, None))
            continue
        old_p50 = float(old["p50"])
        new_p50 = float(current[name]["p50"])
        ratio = new_p50 / old_p50 if old_p50 else 0.0
        ok = ratio <= 1.0 + threshold or new_p50 < floor_ms
        verdicts.append((name, old_p50, new_p50, ratio, ok))
        if not ok:
            failures.append((name, old_p50, new_p50, ratio))
    return verdicts, failures


def measure(runs: int, conn) -> dict:
    search = adkit.SimpleNamespace(
        query="kerberos", source=None, platform=None, kind=None,
        context=None, mitre=None, have=None, service=None, attack=None,
        exact=False, dedupe=False, sort="rank", tag=None)
    workloads = {
        "search 'kerberos'": lambda: adkit.query_rows(conn, search),
        "ladder hash -> next": lambda: adkit.print_ladder("hash", quiet=True),
        "path no_creds -> domain_admin": lambda: adkit.find_path(
            adkit.ladder_graph(), "no_creds", "domain_admin"),
    }
    return {name: summarize(timed(fn, runs)) for name, fn in workloads.items()}


def print_measurements(metrics: dict) -> None:
    for name, values in metrics.items():
        print(f"{name:<28} p50 {values['p50']:7.1f} ms   "
              f"p95 {values['p95']:7.1f} ms   n={values['n']}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--save", action="store_true",
                        help=f"write the baseline to {BASELINE}")
    parser.add_argument("--check", action="store_true",
                        help="compare against the stored baseline")
    parser.add_argument("--baseline", type=Path, default=BASELINE)
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD,
                        help="allowed p50 regression (default: 0.20 = 20%%)")
    parser.add_argument("--floor-ms", type=float, default=5.0,
                        help="ignore percentage regressions under this p50 "
                             "(default: 5 ms, where timer noise dominates)")
    parser.add_argument("--allow-unverified", action="store_true",
                        help="exit 0 instead of 2 when a comparison is impossible")
    args = parser.parse_args()
    if args.save and args.check:
        parser.error("--save and --check are different runs")
    if not adkit.DB.exists():
        print(f"no index at {adkit.DB} - run: adkit build", file=sys.stderr)
        return 1

    conn = adkit.connect()
    try:
        metrics = measure(args.runs, conn)
    finally:
        conn.close()
    print_measurements(metrics)

    if args.save:
        payload = {"environment": environment(), "runs": args.runs,
                   "threshold": args.threshold, "metrics": metrics}
        args.baseline.write_text(json.dumps(payload, indent=2) + "\n")
        print(f"\nbaseline written to {args.baseline}")
        return 0

    if not args.check:
        return 0

    if not args.baseline.exists():
        print(f"\nNOT VERIFIED: no baseline at {args.baseline} "
              f"(record one with --save on the perf runner)")
        return 0 if args.allow_unverified else 2
    baseline = json.loads(args.baseline.read_text())
    mismatch = [key for key, value in environment().items()
                if baseline.get("environment", {}).get(key) != value]
    if mismatch:
        print("\nNOT VERIFIED: baseline was recorded on a different "
              + ", ".join(mismatch) + " (" + str(baseline.get("environment")) + ")")
        return 0 if args.allow_unverified else 2

    verdicts, failures = compare(baseline, metrics, args.threshold, args.floor_ms)
    print(f"\ncompared against {args.baseline} (threshold "
          f"{args.threshold:.0%} p50)")
    for name, old, new, ratio, ok in verdicts:
        print(f"{'ok  ' if ok else 'FAIL'}  {name:<28} "
              f"{old:7.1f} -> {new:7.1f} ms  ({ratio - 1:+.0%})")
    if failures:
        print(f"\n{len(failures)} metric(s) regressed beyond "
              f"{args.threshold:.0%} p50")
        return 1
    print("\nno regression beyond the threshold")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
