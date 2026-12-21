"""attacks/ddos outside the scope (search_count, insight, scoping on page 2), the group-id hint, and no hunting
parameter on the seven default-scoped collections.
"""

from __future__ import annotations

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput

from group_ib_ti.actions import get_ti_record, search_ti

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import LOOKUP_IP, sha1
from .enrich_helpers import entity  # The /search path is behind the option
from .enrich_helpers import run_with_global_search as run

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py

PORTAL = "https://tap.group-ib.com"
DDOS = "attacks/ddos"


def _rec(n: int, **fields) -> dict:
    return {"id": f"rec-{n:04d}", "seqUpdate": 1_700_000_000_000_000 + n, **fields}


def _page(records: list[dict]) -> dict:
    return {"count": len(records), "items": records, "seqUpdate": records[-1]["seqUpdate"] if records else 0}


def _hits(*pairs: tuple[str, int]) -> list[dict]:
    return [{"apiPath": p, "count": c, "label": p, "link": f"{PORTAL}/{p}"} for p, c in pairs]


def _insight(platform: PlatformWrites) -> str:
    (message,) = [m for _, m, _ in platform.insights]
    return message


def _ddos_rows(action_output: MockActionOutput) -> list[dict]:
    return [c for c in entity(action_output)["collections"] if c["collection"] == DDOS]


def _says_ddos_or_scope(action_output: MockActionOutput) -> bool:
    notes = " | ".join(entity(action_output)["notes"])
    return DDOS in notes or "scope" in notes


# -- attacks/ddos is listed only when its scoped pull kept records; its /search count (unscoped by nature) is never
# reported; no note names it.


class TestDdosOutsideTheScope:
    def test_ddos_with_nothing_kept_is_absent_from_row_insight_and_notes(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # A ddos row with a null count and a "not reported" note would itself say that out-of-scope ddos hits exist.
        gib.set_search_result(LOOKUP_IP, _hits((DDOS, 7), ("malware/cnc", 1)))
        gib.set_updated_pages(
            DDOS, [_page([])]
        )  # the scoped pull (apply_hunting_rules=1): nothing in this account's scope
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        assert DDOS not in _insight(platform)
        assert _ddos_rows(action_output) == [] and not _says_ddos_or_scope(action_output)

    def test_ddos_only_hit_outside_the_scope_is_not_named(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits((DDOS, 3)))
        gib.set_updated_pages(DDOS, [_page([])])
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        assert DDOS not in _insight(platform)
        assert _ddos_rows(action_output) == [] and not _says_ddos_or_scope(action_output)

    def test_in_scope_ddos_records_are_listed_without_the_search_count(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The /search count is unscoped by nature - never reported for attacks/ddos.
        gib.set_search_result(LOOKUP_IP, _hits((DDOS, 7)))
        gib.set_updated_pages(DDOS, [_page([_rec(1, target={"ipv4": {"ip": LOOKUP_IP}})])])
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        assert f"{DDOS} (1 record" in _insight(platform)
        (row,) = _ddos_rows(action_output)
        assert row["search_count"] is None and row["records"] == 1

    def test_ddos_left_out_of_collections_is_not_named(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # /search names ddos, Collections excludes it - no row, no "not pulled - not in Collections" entry.
        gib.set_search_result(LOOKUP_IP, _hits((DDOS, 7), ("malware/cnc", 1)))
        gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Collections": "malware/cnc"})
        assert DDOS not in _insight(platform)
        assert _ddos_rows(action_output) == [] and not _says_ddos_or_scope(action_output)

    def test_a_token_only_scoped_ddos_page_is_not_named_and_not_blamed_on_scope(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        # The scoped pull returned a record that only matches as a token (<ip>0) - nothing kept, nothing said.
        gib.set_search_result(LOOKUP_IP, _hits((DDOS, 2)))
        gib.set_updated_pages(DDOS, [_page([_rec(1, target={"ipv4": {"ip": f"{LOOKUP_IP}0"}})])])
        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
        assert DDOS not in _insight(platform)
        assert _ddos_rows(action_output) == [] and not _says_ddos_or_scope(action_output)


# -- the ddos scoping holds on every page ------------------------------------------------------------------------------


def test_a_ddos_pull_keeps_the_scope_on_page_two(
    monkeypatch, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
) -> None:
    monkeypatch.setattr(
        "group_ib_ti.core.enrichment.FILTERED_PAGE_CAP", 10
    )  # full pages of 10: the feed is not exhausted
    gib.set_search_result(LOOKUP_IP, _hits((DDOS, 20)))
    first = _page([_rec(i, target={"ipv4": {"ip": f"{LOOKUP_IP}0"}}) for i in range(10)])
    second = _page([_rec(100 + i, target={"ipv4": {"ip": LOOKUP_IP}}) for i in range(3)])
    gib.set_updated_pages(DDOS, [first, second])
    run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Max records": "50"})
    asked = [
        query_params(r.request) for r in gib_session.request_history if r.request.url.path.endswith(f"{DDOS}/updated")
    ]
    assert len(asked) >= 2 and all(p.get("apply_hunting_rules") == "1" for p in asked)


# -- An events[] id on a group collection - say which id to give ----------------------------------------------


GROUP_HINT = "- give the group id, not an events[] id"


# Compromised/spd left out - no evidence that its events carry ids.
@pytest.mark.parametrize("collection", ["compromised/account_group", "compromised/bank_card_group"])
def test_a_group_collection_not_found_names_the_group_id(
    collection, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    rid = sha1(f"event-{collection}")
    gib.set_updated_pages(collection, [_page([])])
    run(get_ti_record, [], {"Collection": collection, "Record IDs": rid})
    (row,) = action_output.results.json_output.json_result["records"]
    assert (
        row["found"] is False
        and row["note"].startswith("not found in the feed view")
        and row["note"].endswith(GROUP_HINT)
    )


@pytest.mark.parametrize("collection", ["darkweb/forums", "compromised/spd"])
def test_other_feed_view_collections_get_no_group_hint(
    collection, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    rid = sha1(f"other-{collection}")
    gib.set_updated_pages(collection, [_page([])])
    run(get_ti_record, [], {"Collection": collection, "Record IDs": rid})
    (row,) = action_output.results.json_output.json_result["records"]
    assert row["note"].startswith("not found in the feed view") and GROUP_HINT not in row["note"]


# -- the seven default-scoped collections send no hunting parameter ---------------------------------------------------


MOVED = [
    "compromised/account_group",
    "compromised/bank_card_group",
    "compromised/masked_card",
    "compromised/access",
    "compromised/spd",
    "darkweb/forums",
    "osi/git_repository",
]


@pytest.mark.parametrize("collection", MOVED)
def test_the_moved_collections_send_no_hunting_parameter(
    collection, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
) -> None:
    rid = "123456789" if collection == "osi/git_repository" else sha1(f"moved-{collection}")
    gib.set_updated_pages(collection, [_page([{"id": rid, "seqUpdate": 1_700_000_000_000_001}])])
    run(get_ti_record, [], {"Collection": collection, "Record IDs": rid})
    (asked,) = [query_params(r.request) for r in gib_session.request_history if r.request.url.path.endswith("/updated")]
    assert "apply_hunting_rules" not in asked and asked["q"] == f"id:{rid}"
