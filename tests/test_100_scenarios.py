from __future__ import annotations

from scripts.run_stress_suite import run_suite


def test_all_100_scenarios_pass() -> None:
    results, summary = run_suite(use_aws=False)
    failures = [r for r in results if not r.passed]
    assert summary["total"] == 100
    assert not failures, f"{len(failures)} scenario(s) failed: {failures[:5]}"
