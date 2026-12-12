"""The performance comparison is pure logic; the timing itself is measured by
``scripts/bench.py`` on the perf runner, not here."""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_bench():
    spec = importlib.util.spec_from_file_location(
        "bench", ROOT / "scripts" / "bench.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def baseline(p50=10.0):
    return {"metrics": {"search": {"p50": p50, "p95": p50 * 1.5, "n": 20}}}


def current(p50):
    return {"search": {"p50": p50, "p95": p50 * 1.5, "n": 20}}


def test_within_threshold_passes_and_reports_the_delta():
    bench = load_bench()
    verdicts, failures = bench.compare(baseline(10.0), current(11.9), 0.20)
    assert not failures
    name, old, new, ratio, ok = verdicts[0]
    assert name == "search" and old == 10.0 and new == 11.9
    assert ok and abs(ratio - 1.19) < 1e-9


def test_more_than_twenty_percent_slower_fails():
    bench = load_bench()
    _verdicts, failures = bench.compare(baseline(10.0), current(12.1), 0.20)
    assert failures == [("search", 10.0, 12.1, 1.21)]


def test_a_missing_metric_counts_as_a_failure():
    bench = load_bench()
    _verdicts, failures = bench.compare(baseline(), {}, 0.20)
    assert failures == [("search", None, None, None)]


def test_sub_floor_timings_are_not_judged_as_regressions():
    bench = load_bench()
    # 1.0 -> 3.0 ms is +200% but still below the 5 ms noise floor
    _v, failures = bench.compare(baseline(1.0), current(3.0), 0.20, floor_ms=5.0)
    assert not failures
    # the same relative jump above the floor does fail
    _v, failures = bench.compare(baseline(10.0), current(30.0), 0.20, floor_ms=5.0)
    assert failures


def test_faster_is_always_within_threshold():
    bench = load_bench()
    verdicts, failures = bench.compare(baseline(10.0), current(2.0), 0.20)
    assert not failures and verdicts[0][4]
