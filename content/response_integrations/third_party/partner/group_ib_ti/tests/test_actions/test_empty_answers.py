"""The fixes that restore a visible failure where ciaops 3.4.0 answers quietly.

`/search` answering a 200 without a body, or a 204, is not "no hits"; a by-id read answering the same is not
"no such report". (The every-entry-point rows are in tests/test_resilience/test_error_matrix.py.)
"""

from __future__ import annotations

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_FAILED

from group_ib_ti.actions import get_report, search_compromised_email, search_ti

from ..common import EntityType
from ..conftest import PlatformWrites
from ..core.product import MockGroupIBTI
from ..fixtures.generate import LOOKUP_EMAIL, LOOKUP_IP, REPORT_IDS
from .enrich_helpers import run, run_with_global_search

EMPTY = [("a 200 without a body", 200), ("a 204", 204)]


class TestAnEmptyAnswerIsNeverNoHits:
    @pytest.mark.parametrize(("label", "status"), EMPTY, ids=[e[0] for e in EMPTY])
    def test_search_compromised_email_fails_and_writes_no_verdict(
        self, label: str, status: int, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.fail("search", status, "")

        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        # No verdict written: an earlier GIB_TI_email_found stays what it was.
        assert platform.updated_entities == []
        assert "not found" not in results.output_message.lower() and LOOKUP_EMAIL not in results.output_message

    @pytest.mark.parametrize(("label", "status"), EMPTY, ids=[e[0] for e in EMPTY])
    def test_search_ti_with_global_search_on_does_not_read_it_as_an_answer(
        self, label: str, status: int, action_output: MockActionOutput, gib: MockGroupIBTI, platform: PlatformWrites
    ) -> None:
        gib.fail("search", status, "")

        run_with_global_search(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)])

        assert action_output.results.execution_state.value == EXECUTION_STATE_FAILED
        assert platform.updated_entities == []

    def test_the_documented_null_is_still_no_hits(self, action_output: MockActionOutput, gib: MockGroupIBTI) -> None:
        run(search_compromised_email, [create_entity(LOOKUP_EMAIL, EntityType.USER)])  # the mock answers `null`
        assert action_output.results.execution_state.value != EXECUTION_STATE_FAILED

    @pytest.mark.parametrize(("label", "status"), EMPTY, ids=[e[0] for e in EMPTY])
    def test_get_report_does_not_read_it_as_no_such_report(
        self, label: str, status: int, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        from integration_testing.set_meta import set_metadata

        from ..common import CONFIG_PATH

        gib.fail("by_id", status, "")
        params = {"Report collection": "apt/threat", "Report ID": REPORT_IDS["apt/threat"]}
        set_metadata(integration_config_file_path=CONFIG_PATH, parameters=params, entities=[])(get_report.main)()

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED
        assert f"answered without a body (HTTP {status})" in results.output_message
        assert REPORT_IDS["apt/threat"] not in results.output_message
