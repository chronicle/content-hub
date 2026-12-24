"""Unit tests for assignee and comment sync helpers."""

from __future__ import annotations

from core.assignee_sync import assignee_sync_direction, vega_single_assignee_email
from core.comment_sync import (
    comment_fingerprint,
    format_vega_comment_for_secops,
    iter_case_comments_to_vega,
    iter_vega_comments_to_case,
    with_comment_prefix,
)
from core.constants import (
    COMMENT_PREFIX_SECOPS,
    COMMENT_PREFIX_VEGA,
    SEVERITY_SYNC_TO_SECOPS,
    SEVERITY_SYNC_TO_VEGA,
)


def test_vega_single_assignee_ignores_multi_list() -> None:
    assert (
        vega_single_assignee_email(
            {
                "assignee": {"email": "a@vega.io"},
                "assignees": [{"email": "b@vega.io"}],
            }
        )
        == "a@vega.io"
    )
    assert vega_single_assignee_email({"assignees": [{"email": "b@vega.io"}]}) == ""


def test_first_touch_assignee_always_vega_to_secops() -> None:
    assert (
        assignee_sync_direction(
            seeded=False,
            bidirectional=True,
            vega_email="a@vega.io",
            secops_email="b@secops.io",
            vega_updated_ms=1,
            secops_updated_ms=999,
        )
        == SEVERITY_SYNC_TO_SECOPS
    )


def test_seeded_bidirectional_assignee_newer_secops() -> None:
    assert (
        assignee_sync_direction(
            seeded=True,
            bidirectional=True,
            vega_email="a@vega.io",
            secops_email="b@secops.io",
            vega_updated_ms=1,
            secops_updated_ms=999,
        )
        == SEVERITY_SYNC_TO_VEGA
    )


def test_empty_vega_assignee_allows_secops_to_vega_when_bidirectional() -> None:
    assert (
        assignee_sync_direction(
            seeded=False,
            bidirectional=True,
            vega_email="",
            secops_email="b@secops.io",
            vega_updated_ms=1,
            secops_updated_ms=999,
        )
        == SEVERITY_SYNC_TO_VEGA
    )
    assert (
        assignee_sync_direction(
            seeded=False,
            bidirectional=False,
            vega_email="",
            secops_email="b@secops.io",
            vega_updated_ms=1,
            secops_updated_ms=999,
        )
        is None
    )


def test_seeded_assignee_stops_when_bidirectional_off() -> None:
    assert (
        assignee_sync_direction(
            seeded=True,
            bidirectional=False,
            vega_email="a@vega.io",
            secops_email="b@secops.io",
            vega_updated_ms=999,
            secops_updated_ms=1,
        )
        is None
    )
    assert (
        assignee_sync_direction(
            seeded=True,
            bidirectional=False,
            vega_email="a@vega.io",
            secops_email="",
            vega_updated_ms=1,
            secops_updated_ms=1,
        )
        is None
    )


def test_comment_prefix_and_fingerprint() -> None:
    body = with_comment_prefix("hello", COMMENT_PREFIX_VEGA)
    assert body.startswith(COMMENT_PREFIX_VEGA)
    assert comment_fingerprint(body) == comment_fingerprint("hello")
    authored = format_vega_comment_for_secops("hello", "Alice")
    assert authored == f"{COMMENT_PREFIX_VEGA} Alice | hello"
    assert comment_fingerprint(authored) == comment_fingerprint("hello")


def test_iter_vega_comments_skips_secops_prefixed_and_old() -> None:
    pending = iter_vega_comments_to_case(
        [
            {"text": f"{COMMENT_PREFIX_SECOPS} from secops", "addedAt": "2026-12-02T12:00:00Z"},
            {
                "text": "new from vega",
                "addedBy": "Alice",
                "addedAt": "2026-12-02T12:00:00Z",
            },
            {"text": "old from vega", "addedAt": "2020-01-01T00:00:00Z"},
        ],
        case_fingerprints=set(),
        last_run_ms=1_700_000_000_000,
    )
    assert pending == [f"{COMMENT_PREFIX_VEGA} Alice | new from vega"]


def test_iter_vega_comments_include_all_seeds_old_comments() -> None:
    pending = iter_vega_comments_to_case(
        [
            {"text": "old from vega", "addedBy": "Bob", "addedAt": "2020-01-01T00:00:00Z"},
            {"text": "new from vega", "addedAt": "2026-12-02T12:00:00Z"},
        ],
        case_fingerprints=set(),
        last_run_ms=1_700_000_000_000,
        include_all=True,
    )
    assert pending == [
        f"{COMMENT_PREFIX_VEGA} Bob | old from vega",
        f"{COMMENT_PREFIX_VEGA} new from vega",
    ]


def test_iter_vega_comments_include_all_seeds_secops_prefixed() -> None:
    pending = iter_vega_comments_to_case(
        [
            {"text": f"{COMMENT_PREFIX_SECOPS} test msg", "addedAt": "2026-12-03T04:42:27Z"},
            {"text": "vega test msg", "addedBy": "Sumit", "addedAt": "2026-12-03T05:11:26Z"},
        ],
        case_fingerprints=set(),
        last_run_ms=0,
        include_all=True,
    )
    assert pending == [
        f"{COMMENT_PREFIX_SECOPS} test msg",
        f"{COMMENT_PREFIX_VEGA} Sumit | vega test msg",
    ]
    # Later runs still skip [SecOps].
    later = iter_vega_comments_to_case(
        [
            {"text": f"{COMMENT_PREFIX_SECOPS} test msg", "addedAt": "2026-12-03T04:42:27Z"},
            {"text": "vega test msg", "addedBy": "Sumit", "addedAt": "2026-12-03T05:11:26Z"},
        ],
        case_fingerprints=set(),
        last_run_ms=0,
        include_all=False,
    )
    assert later == [f"{COMMENT_PREFIX_VEGA} Sumit | vega test msg"]


def test_iter_vega_comments_allows_same_text_different_added_at() -> None:
    pending = iter_vega_comments_to_case(
        [
            {"text": "test msg from vega", "addedBy": "Sumit", "addedAt": "2026-12-03T04:43:12Z"},
            {"text": "test msg from vega", "addedBy": "Sumit", "addedAt": "2026-12-03T08:55:45Z"},
        ],
        case_fingerprints={comment_fingerprint("test msg from vega")},
        last_run_ms=0,
        include_all=True,
    )
    assert pending == [
        f"{COMMENT_PREFIX_VEGA} Sumit | test msg from vega",
        f"{COMMENT_PREFIX_VEGA} Sumit | test msg from vega",
    ]


def test_iter_case_comments_skips_vega_prefixed() -> None:
    pending = iter_case_comments_to_vega(
        [
            {"comment": f"{COMMENT_PREFIX_VEGA} mirrored"},
            {"comment": "analyst note"},
        ],
        vega_fingerprints=set(),
    )
    assert pending == [f"{COMMENT_PREFIX_SECOPS} analyst note"]
