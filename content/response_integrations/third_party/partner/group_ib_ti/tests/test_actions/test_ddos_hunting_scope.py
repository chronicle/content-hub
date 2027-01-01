"""On `attacks/ddos` a plain
`/updated?q=id:<id>` is NOT hunting-scoped - it returns records outside the account's default view; only an explicit
`apply_hunting_rules=1` scopes it. Fail closed: the ddos feed view sends `apply_hunting_rules=1`;
the other feed-view collections are scoped by default and send no hunting parameter; nothing ever sends 0.
"""

from __future__ import annotations

import pytest
from integration_testing.platform.script_output import MockActionOutput

from group_ib_ti.actions import get_ti_record

from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import sha1
from .enrich_helpers import run_with_global_search as run  # The /search path is behind the option

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py


def _asked(gib_session: GroupIBTISession) -> dict:
    (asked,) = [query_params(r.request) for r in gib_session.request_history if r.request.url.path.endswith("/updated")]
    return asked


def test_the_ddos_feed_view_is_explicitly_scoped(
    action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
) -> None:
    rid = sha1("ddos-1")
    gib.set_updated_pages(
        "attacks/ddos",
        [{"count": 1, "items": [{"id": rid, "seqUpdate": 1_700_000_000_000_001}], "seqUpdate": 1_700_000_000_000_001}],
    )
    run(get_ti_record, [], {"Collection": "attacks/ddos", "Record IDs": rid})
    assert _asked(gib_session).get("apply_hunting_rules") == "1"


@pytest.mark.parametrize(
    ("collection", "rid"),
    [("osi/public_leak", sha1("leak-1")), ("compromised/discord", "1100000000000000001"), ("malware/yara", "12345")],
)
def test_the_other_feed_views_send_no_hunting_parameter(
    collection, rid, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
) -> None:
    gib.set_updated_pages(
        collection,
        [{"count": 1, "items": [{"id": rid, "seqUpdate": 1_700_000_000_000_001}], "seqUpdate": 1_700_000_000_000_001}],
    )
    run(get_ti_record, [], {"Collection": collection, "Record IDs": rid})
    assert "apply_hunting_rules" not in _asked(gib_session)


# -- A value search `attacks/ddos/updated?q=<ip|domain>` without the parameter runs against the global feed.
# Every ddos pull sends apply_hunting_rules=1; other collections keep omitting it; never 0.


def test_search_ti_scopes_its_ddos_pull_and_only_that_one(
    action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
) -> None:
    from integration_testing.common import create_entity

    from group_ib_ti.actions import search_ti

    from ..common import EntityType
    from ..fixtures.generate import LOOKUP_IP

    hits = [
        {"apiPath": p, "count": 1, "label": p, "link": f"https://tap.group-ib.com/{p}"}
        for p in ("attacks/ddos", "malware/cnc")
    ]
    gib.set_search_result(LOOKUP_IP, hits)
    run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
    asked = {
        r.request.url.path: query_params(r.request)
        for r in gib_session.request_history
        if r.request.url.path.endswith("/updated")
    }
    assert asked["/api/v2/attacks/ddos/updated"].get("apply_hunting_rules") == "1"
    assert "apply_hunting_rules" not in asked["/api/v2/malware/cnc/updated"]
    assert all(p.get("apply_hunting_rules") != "0" for p in asked.values())
