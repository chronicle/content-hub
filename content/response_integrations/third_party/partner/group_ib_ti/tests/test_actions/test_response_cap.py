"""The ``osi/public_leak`` byte cap as the actions see it: a response over the
cap
is one collection's (or one pointer's) condition - a note, never the run's failure, never a body byte."""

from __future__ import annotations

import json

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED

from group_ib_ti.actions import resolve_imc_matches, search_ti
from group_ib_ti.core.transport import ResponseTooLarge

from ..common import EntityType
from ..core.product import MockGroupIBTI
from ..fixtures.generate import LOOKUP_IP
from .enrich_helpers import entity  # The /search path is behind the option
from .enrich_helpers import run_with_global_search as run
from .test_resolve_imc_matches import ACC1, ACC2, arm, by_pointer, params

pytestmark = pytest.mark.usefixtures("search_path_only")  # See tests/test_actions/conftest.py

MIB = 1024 * 1024


def _hits(*pairs: tuple[str, int]) -> list[dict]:
    return [
        {"apiPath": path, "count": count, "label": path, "link": f"https://tap.group-ib.com/{path}"}
        for path, count in pairs
    ]


def _page(records: list[dict]) -> dict:
    return {"count": len(records), "items": records, "seqUpdate": records[-1]["seqUpdate"] if records else 0}


def _too_large(collection: str, params: dict) -> None:
    if collection == "osi/public_leak":
        raise ResponseTooLarge("osi/public_leak", int(params.get("limit") or 0), 32 * MIB, 33 * MIB, "size")


class TestSearchTI:
    def test_an_oversized_public_leak_page_is_a_note_and_the_other_collections_answer(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("malware/cnc", 1), ("osi/public_leak", 1)))
        gib.set_updated_pages(
            "malware/cnc", [_page([{"id": "rec-0001", "seqUpdate": 1_700_000_000_000_001, "cnc": LOOKUP_IP}])]
        )
        gib.updated_hook = _too_large

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED, results.output_message
        item = entity(action_output)
        assert item["found"] is True
        note = next(n for n in item["notes"] if n.startswith("osi/public_leak"))
        assert "32 MiB safety cap" in note and note.endswith(": not searched")

    def test_an_oversized_public_leak_page_alone_leaves_the_entity_pending(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        gib.set_search_result(LOOKUP_IP, _hits(("osi/public_leak", 1)))
        gib.updated_hook = _too_large

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        result = action_output.results.json_output.json_result
        assert result["summary"]["pending"] == [LOOKUP_IP]
        assert (
            "32 MiB safety cap" in action_output.results.output_message
            and "Traceback" not in action_output.results.output_message
        )


class TestResolveIMCMatches:
    def test_an_oversized_record_is_that_pointers_note_and_the_run_goes_on(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        arm(gib)
        gib.raise_on("by_id", ResponseTooLarge("compromised/account_group", None, 32 * MIB, 33 * MIB, "size"), times=1)

        run(resolve_imc_matches, [], params())

        rows = by_pointer(action_output)
        assert (
            rows[ACC1]["status"] == "failed"
            and "32 MiB safety cap" in rows[ACC1]["note"]
            and rows[ACC1]["record"] is None
        )
        assert rows[ACC2]["status"] == "resolved"
        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert "Traceback" not in json.dumps(action_output.results.json_output.json_result)
