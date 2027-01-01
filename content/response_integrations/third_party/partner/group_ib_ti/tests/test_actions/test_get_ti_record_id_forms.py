"""`Get TI Record by ID` and the Search TI insight: digit id forms, error branches, the "and K more" count."""

from __future__ import annotations

import pytest
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import get_ti_record
from group_ib_ti.core.enrichment import INSIGHT_CAP, KIND_IP, Enrichment, search_insight

from ..core.product import MockGroupIBTI
from ..core.session import GroupIBTISession
from ..fixtures.generate import sha1
from .enrich_helpers import run

PENGUIN = r"""   .--.
  |o_o |
  |:_/ |
 //   \ \
(|     | )
/'\_   _/`\
\___)=(___/
"""
HOSTS = frozenset({"tap.group-ib.com"})


def params(collection: str, ids: str, **extra: str) -> dict:
    return {"Collection": collection, "Record IDs": ids, **extra}


def rows(action_output: MockActionOutput) -> list[dict]:
    return action_output.results.json_output.json_result["records"]


def paths(gib_session: GroupIBTISession) -> list[str]:
    return [r.request.url.path for r in gib_session.request_history]


# -- Digit id forms are ASCII digits only ---------------------------------------------------------------------


@pytest.mark.parametrize("collection", ["compromised/discord", "malware/signature", "malware/yara"])
def test_non_ascii_digits_are_refused_by_position_before_any_request(
    collection: str, action_output: MockActionOutput, gib_session: GroupIBTISession
) -> None:
    # `\d` matched Arabic-Indic digits, so such an id was sent as q=id:<...>.
    arabic_indic = "١٢٣٤٥"
    run(get_ti_record, [], params(collection, arabic_indic))
    (row,) = rows(action_output)
    assert row["found"] is False and row["id"] is None and ("1" in row["note"] or "position" in row["note"])
    assert not [p for p in paths(gib_session) if "/updated" in p or collection in p]


# -- Branches no test pinned ----------------------------------------------------------------------------------


def test_a_by_id_404_whose_grant_probe_also_404s_names_the_api_url(
    action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    # The probe's own 404 on the by-id route -> LOOKUP_404 (the README's "the API URL is wrong" wording).
    gib.fail("by_id", 404, {"message": "Not Found"})
    gib.fail("granted_collections", 404, "")
    run(get_ti_record, [], params("malware/cnc", sha1("unknown")))
    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED and "API URL is wrong" in results.output_message


def test_a_by_id_body_that_is_not_json_is_a_per_id_note_and_never_echoed(
    caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, gib: MockGroupIBTI
) -> None:
    # The not-JSON branch; the penguin never escapes.
    second = sha1("second")
    gib.set_record("malware/cnc", second, {"id": second, "seqUpdate": 1})
    gib.fail("by_id", 200, PENGUIN, times=1)
    with caplog.at_level("DEBUG"):
        run(get_ti_record, [], params("malware/cnc", f"{sha1('first')},{second}"))
    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_COMPLETED
    first_row, second_row = rows(action_output)
    assert first_row["found"] is False and "not JSON" in first_row["note"] and second_row["found"] is True
    import json

    for surface in (json.dumps(results.json_output.json_result), results.output_message, caplog.text):
        assert "o_o" not in surface


def test_a_403_names_the_grant_in_the_message(action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
    # The 403 "not granted" suffix.
    gib.fail("by_id", 403, {"code": 1, "message": "Forbidden"})
    run(get_ti_record, [], params("malware/cnc", sha1("a")))
    assert "malware/cnc is not granted to this account" in action_output.results.output_message


@pytest.mark.parametrize("bad", ["12a4", "1" * 21, "12 34", "-1"])
def test_the_discord_digit_form_refuses_non_digits_and_over_length(
    bad: str, action_output: MockActionOutput, gib_session: GroupIBTISession
) -> None:
    # The discord form is 1-20 decimal digits (a `.{1,20}` mutant must fail here).
    run(get_ti_record, [], params("compromised/discord", bad))
    (row,) = rows(action_output)
    assert row["found"] is False and row["id"] is None
    assert not [p for p in paths(gib_session) if "/updated" in p]


def _item(value: str, confirmed: dict) -> Enrichment:
    item = Enrichment(entity=value, value=value, kind=KIND_IP, threshold=60)
    item.queried = True
    item.confirmed = confirmed
    item.search_counts = {slug: 1 for slug in confirmed}
    return item


def test_an_entity_value_past_the_cap_still_gives_an_insight_within_the_cap() -> None:
    # The final `text[:INSIGHT_CAP]` backstop (a mutant without it must fail).
    item = _item("x" * 2500, {"malware/cnc": (1, False, [("rec-0001", None)])})
    text = search_insight(item, granted=set(), grant_failed=False, hosts=HOSTS)
    assert text is not None and len(text) <= INSIGHT_CAP


# -- "and K more" counts the ids that are not shown -----------------------------------------------------------


def test_ids_that_fail_the_safe_form_are_counted_in_and_k_more() -> None:
    # 5 records, 2 of the 5 captured ids unsafe -> "a, b, c and 2 more".
    entries = [("rec-0001", None), ("rec-0002", None), ("bad id<1>", None), ("rec-0003", None), ("bad\nid", None)]
    item = _item("198.51.100.7", {"malware/cnc": (5, False, entries)})
    text = search_insight(item, granted=set(), grant_failed=False, hosts=HOSTS)
    assert "rec-0001, rec-0002, rec-0003 and 2 more" in text
