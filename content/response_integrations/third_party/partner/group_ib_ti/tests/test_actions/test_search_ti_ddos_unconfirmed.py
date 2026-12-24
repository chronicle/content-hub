"""An attacks/ddos name that the scoped pull did not confirm never
reaches run history, the pending reason, a budget-cut note or a per-collection refusal note - the /search count behind
it is unscoped by nature (fail closed).
"""

from __future__ import annotations

import json

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput

from group_ib_ti.actions import search_ti

from ..common import EntityType
from ..core.product import MockGroupIBTI
from ..fixtures.generate import LOOKUP_IP
from .enrich_helpers import FakeClock, deadline_in, entity  # The /search path is behind the option
from .enrich_helpers import run_with_global_search as run

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py

PORTAL = "https://tap.group-ib.com"
DDOS = "attacks/ddos"


def _hits(*pairs: tuple[str, int]) -> list[dict]:
    return [{"apiPath": p, "count": c, "label": p, "link": f"{PORTAL}/{p}"} for p, c in pairs]


def _rec(n: int, **fields) -> dict:
    return {"id": f"rec-{n:04d}", "seqUpdate": 1_700_000_000_000_000 + n, **fields}


def _page(records: list[dict]) -> dict:
    return {"count": len(records), "items": records, "seqUpdate": records[-1]["seqUpdate"] if records else 0}


def _everything(action_output: MockActionOutput) -> str:
    results = action_output.results
    return results.output_message + json.dumps(results.json_output.json_result)


def _budget(monkeypatch, gib: MockGroupIBTI) -> None:
    clock = FakeClock()
    monkeypatch.setattr("group_ib_ti.core.enrichment._clock", clock)
    monkeypatch.setattr("group_ib_ti.core.feed._clock", clock)
    gib.on_updated = clock.ticker(70)  # every feed request costs more than the 60 s budget


def test_a_budget_cut_that_leaves_only_ddos_never_names_it(
    monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    _budget(monkeypatch, gib)
    gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1), (DDOS, 7)))
    run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], input_context=deadline_in(100))
    assert DDOS not in _everything(action_output)
    result = action_output.results.json_output.json_result
    assert result["summary"]["pending"] == []  # nothing left that may be named: done, nothing found (fail closed)
    assert entity(action_output)["found"] is False


def test_a_partial_note_counts_only_the_collections_it_names(
    monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    _budget(monkeypatch, gib)
    gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1), ("suspicious_ip/tor_node", 1), (DDOS, 1)))
    gib.set_updated_pages("malware/cnc", [_page([_rec(1, cnc=LOOKUP_IP)])])
    run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], {"Max records": "1"}, input_context=deadline_in(100))
    (note,) = [n for n in entity(action_output)["notes"] if n.startswith("partial: the time budget was spent before")]
    assert "before 1 collection(s)" in note and "suspicious_ip/tor_node" in note and DDOS not in note


def test_a_refused_ddos_pull_with_nothing_else_named_is_done_and_hidden(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    gib.set_search_result(LOOKUP_IP, _hits((DDOS, 3)))
    gib.fail("updated", 403, {"code": 403, "message": "Forbidden"}, times=1)
    run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])
    assert DDOS not in _everything(action_output)
    assert action_output.results.json_output.json_result["summary"]["pending"] == []
    assert entity(action_output)["found"] is False


# -- the per-id fault model on the feed-view route, which carries
# the seven sensitive collections.

import requests  # noqa: E402
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED  # noqa: E402

from group_ib_ti.actions import get_ti_record  # noqa: E402
from group_ib_ti.core.transport import MIB, ResponseTooLarge  # noqa: E402

from ..fixtures.generate import sha1  # noqa: E402

SPD = "compromised/spd"


def _spd(rid: str) -> dict:
    return {
        "id": rid,
        "seqUpdate": 1_700_000_000_000_001,
        "type": "IBAN",
        "value": {"value": "XX00TEST0000000000000001"},
    }


def _rows(action_output: MockActionOutput) -> list[dict]:
    return action_output.results.json_output.json_result["records"]


def test_a_401_on_the_feed_view_ends_the_run(action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
    gib.fail("updated", 401, {"code": 1, "message": "Unauthorized"})
    run(get_ti_record, [], {"Collection": SPD, "Record IDs": sha1("x")})
    assert (
        action_output.results.execution_state.value == EXECUTION_STATE_FAILED
        and "rejected the credentials" in action_output.results.output_message
    )


def test_a_403_on_the_feed_view_refuses_the_collection(action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
    gib.fail("updated", 403, {"code": 1, "message": "Forbidden"})
    run(get_ti_record, [], {"Collection": SPD, "Record IDs": f"{sha1('a')},{sha1('b')}"})
    results = action_output.results
    assert (
        results.execution_state.value == EXECUTION_STATE_FAILED
        and SPD in results.output_message
        and "granted" in results.output_message
    )
    assert gib.calls("updated") == 1 and "Forbidden" not in results.output_message


@pytest.mark.parametrize(
    "arrange",
    [
        lambda gib: gib.fail("updated", 429, {"code": 9, "message": "slow down"}, after=1),
        lambda gib: gib.raise_on("updated", requests.exceptions.ReadTimeout("synthetic read timeout"), after=1),
        lambda gib: gib.raise_on("updated", requests.exceptions.SSLError("synthetic tls failure"), after=1),
    ],
    ids=["429", "timeout", "tls"],
)
def test_a_run_level_fault_on_the_feed_view_keeps_what_was_found(
    arrange, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    first = sha1("first")
    gib.set_updated_pages(SPD, [{"count": 1, "items": [_spd(first)], "seqUpdate": 1_700_000_000_000_001}])
    arrange(gib)
    run(get_ti_record, [], {"Collection": SPD, "Record IDs": f"{first},{sha1('second')}"})
    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED
    assert _rows(action_output)[0]["found"] is True and "synthetic" not in results.output_message


@pytest.mark.parametrize(
    ("arrange", "fragment"),
    [
        (lambda gib: gib.fail("updated", 500, {"code": 500, "message": "boom"}, times=1), "HTTP 500"),
        (lambda gib: gib.drop_connection("updated", times=1), "connection"),
        (lambda gib: gib.raise_on("updated", ResponseTooLarge(SPD, 1, 32 * MIB, 32 * MIB + 1, "size"), times=1), "cap"),
        (lambda gib: gib.fail("updated", 200, [], times=1), "instead of"),
    ],
    ids=["5xx", "drop", "too-large", "wrong-shape"],
)
def test_a_per_id_fault_on_the_feed_view_is_a_note_and_the_run_goes_on(
    arrange, fragment: str, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    second = sha1("second")
    gib.set_updated_pages(SPD, [{"count": 1, "items": [_spd(second)], "seqUpdate": 1_700_000_000_000_001}])
    arrange(gib)
    run(get_ti_record, [], {"Collection": SPD, "Record IDs": f"{sha1('first')},{second}"})
    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    first_row, second_row = _rows(action_output)
    assert first_row["found"] is False and fragment in (first_row["note"] or "") and second_row["found"] is True
    assert "boom" not in json.dumps(results.json_output.json_result)
