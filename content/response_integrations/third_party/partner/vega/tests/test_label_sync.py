"""Unit tests for case tag ↔ Vega label sync planning."""

from __future__ import annotations

from core.label_sync import next_baseline, parse_baseline, plan_label_sync


def test_first_touch_unions_both_sides_and_skips_vega_tags() -> None:
    plan = plan_label_sync(
        ["Phish", "Vega"],
        ["phish", "Ransom", "Vega", "Vega Verdict: MALICIOUS", "x"],
        None,
    )
    assert plan.add_to_secops == []
    assert plan.add_to_vega == ["Ransom"]
    assert plan.remove_from_secops == plan.remove_from_vega == []
    assert sorted(n.casefold() for n in plan.synced) == ["phish", "ransom"]


def test_later_run_adds_and_removes_on_both_sides() -> None:
    # Baseline aa,bb,cc. Vega dropped bb and added dd; SecOps dropped cc and added ee.
    plan = plan_label_sync(["aa", "cc", "dd"], ["aa", "bb", "ee"], ["aa", "bb", "cc"])
    assert plan.add_to_secops == ["dd"]
    assert plan.remove_from_secops == ["bb"]
    assert plan.add_to_vega == ["ee"]
    assert plan.remove_from_vega == ["cc"]
    assert sorted(plan.synced) == ["aa", "dd", "ee"]


def test_removed_on_both_sides_is_a_no_op() -> None:
    plan = plan_label_sync(["aa"], ["AA"], ["aa", "bb"])
    assert (plan.add_to_secops, plan.remove_from_secops, plan.add_to_vega, plan.remove_from_vega) == ([], [], [], [])
    assert [n.casefold() for n in plan.synced] == ["aa"]


def test_failed_steps_keep_previous_baseline_so_next_run_retries() -> None:
    previous = ["aa", "bb", "cc"]
    plan = plan_label_sync(["aa", "cc", "dd"], ["aa", "bb", "ee"], previous)
    baseline = next_baseline(plan, previous, failed=["dd", "bb", "ee", "cc"])
    # Failed adds stay out (retry as add); failed removes stay in (retry as remove).
    assert sorted(baseline) == ["aa", "bb", "cc"]
    retry = plan_label_sync(["aa", "cc", "dd"], ["aa", "bb", "ee"], baseline)
    assert (retry.add_to_secops, retry.remove_from_secops, retry.add_to_vega, retry.remove_from_vega) == (
        ["dd"],
        ["bb"],
        ["ee"],
        ["cc"],
    )


def test_parse_baseline() -> None:
    assert parse_baseline(None) is None
    assert parse_baseline("") is None
    assert parse_baseline("0") is None
    assert parse_baseline("[]") == []
    assert parse_baseline('["aa","Bb"]') == ["aa", "Bb"]
