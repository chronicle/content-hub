"""The Search TI insight: collections that refused, the lookup deadline, the length cap on the extra parts, list
ids, and what /search names beyond the pulled collections."""

from __future__ import annotations

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput

from group_ib_ti.actions import search_ti
from group_ib_ti.core import enrichment

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession
from ..fixtures.generate import LOOKUP_IP
from .enrich_helpers import FakeClock, deadline_in, entity  # The /search path is behind the option
from .enrich_helpers import run_with_global_search as run

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py

PORTAL = "https://tap.group-ib.com"


def _rec(n: int, **fields) -> dict:
    return {"id": f"rec-{n:04d}", "seqUpdate": 1_700_000_000_000_000 + n, **fields}


def _page(records: list[dict]) -> dict:
    return {"count": len(records), "items": records, "seqUpdate": records[-1]["seqUpdate"] if records else 0}


def _hits(*pairs: tuple[str, int]) -> list[dict]:
    return [{"apiPath": path, "count": count, "label": path, "link": f"{PORTAL}/{path}"} for path, count in pairs]


def _message(platform: PlatformWrites) -> str:
    (message,) = [m for w, m, _ in platform.insights if w.lower() == LOOKUP_IP.lower()]
    return message


@pytest.mark.parametrize("status", [403, 404])
def test_a_collection_that_answered_403_or_404_is_not_listed_in_the_insight(
    status: int, monkeypatch, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    # Fail closed: a pull refused before its first page is left out of the insight; the result JSON still names it.
    real = enrichment._pull_tolerant

    def refuse_tor_node(siemplify, poller, slug, *args, **kwargs):
        if slug == "suspicious_ip/tor_node":
            return f"{slug} answered HTTP {status} (refused){enrichment.NOT_SEARCHED}"
        return real(siemplify, poller, slug, *args, **kwargs)

    monkeypatch.setattr(enrichment, "_pull_tolerant", refuse_tor_node)
    gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 2), ("suspicious_ip/tor_node", 2)))
    gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])
    run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
    message = _message(platform)
    assert "malware/cnc" in message and "tor_node" not in message and f"HTTP {status}" not in message
    assert any(f"HTTP {status}" in note for note in entity(action_output)["notes"])  # still in the result


def test_the_grant_read_is_skipped_once_the_lookup_deadline_has_passed(
    monkeypatch,
    action_output: MockActionOutput,
    gib: MockGroupIBTI,
    gib_session: GroupIBTISession,
    platform: PlatformWrites,
) -> None:
    # The guard recomputed the deadline at that moment (now + 0.6 x what is left), so it
    # never fired; the lookup deadline of the run is reused instead.
    clock = FakeClock()
    monkeypatch.setattr(enrichment, "_clock", clock)
    gib.on_updated = clock.ticker(100)  # the pull alone takes longer than the lookup budget
    gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1), ("compromised/account_group", 1)))
    gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])
    run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {}, input_context=deadline_in(100))
    # The grant list is read once, before the first lookup (it proves the key and the URL), so there is no read left
    # to skip after the lookups. No request starts once the lookup deadline has passed - the grant read is the first
    # request of the run, and the only one of its kind.
    paths = [r.request.url.path for r in gib_session.request_history]
    assert (
        paths[0].endswith("/user/granted_collections")
        and sum(p.endswith("/user/granted_collections") for p in paths) == 1
    )


def test_extra_parts_over_the_length_cap_end_with_see_the_result(
    monkeypatch, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    # The length cap on the "also named" / "not searched" parts was unpinned.
    monkeypatch.setattr(enrichment, "INSIGHT_CAP", 220)
    gib.set_search_result(
        LOOKUP_IP,
        _hits(
            ("malware/cnc", 2), ("suspicious_ip/tor_node", 3), ("suspicious_ip/vpn", 3), ("suspicious_ip/scanner", 3)
        ),
    )
    gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])
    for slug in ("suspicious_ip/tor_node", "suspicious_ip/vpn", "suspicious_ip/scanner"):
        gib.set_updated_pages(slug, [_page([_rec(9, ip=f"{LOOKUP_IP}9")])])
    run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
    message = _message(platform)
    assert message.endswith("Further collections: see the result.") and len(message) <= 220


def test_a_breacheddb_list_id_shows_its_first_element(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    # breacheddb ids are lists - the insight shows the first element.
    gib.set_search_result(LOOKUP_IP, _hits(("compromised/breacheddb", 1)))
    gib.set_updated_pages(
        "compromised/breacheddb", [_page([{"id": ["c3-synthetic"], "seqUpdate": 1, "ip": LOOKUP_IP}])]
    )
    run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Collections": "compromised/breacheddb"})
    assert "c3-synthetic" in _message(platform)


def test_search_naming_only_collections_this_action_does_not_pull_is_not_a_negative(
    action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
) -> None:
    # "no collection mentions" was false when /search named only collections the
    # integration does not pull.
    gib.set_search_result(LOOKUP_IP, _hits(("some_feed/not_pulled", 4)))
    run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
    message = _message(platform)
    # One not-found sentence, counting the collections that answered; what /search named beyond the integration's
    # table stays a note in the result.
    assert "no collection mentions" not in message and message.startswith(f"Group-IB TI: IP {LOOKUP_IP} not found in ")
    assert (
        "some_feed/not_pulled named by /search is not a collection this integration pulls"
        in entity(action_output)["notes"]
    )
