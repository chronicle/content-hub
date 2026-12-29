from __future__ import annotations

from typing import Any

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from vectra_rux.tests.common import load_action
from vectra_rux.tests.conftest import run_action
from vectra_rux.tests.core.product import VectraProduct
from vectra_rux.tests.core.session import MockVectraSession

DEFAULT_PARAMETERS = {"Detection IDs": "101,102", "Investigation Status": "Escalated"}


class TestSetDetectionStatus:
    def test_set_detection_status_success(
        self,
        siemplify: Any,
        mock_session: MockVectraSession,
        product: VectraProduct,
    ) -> None:
        action = load_action("Set Detection Status")
        output = run_action(action, siemplify, DEFAULT_PARAMETERS)

        assert output.result_value is True
        assert output.execution_state == EXECUTION_STATE_COMPLETED
        assert "updated as escalated" in output.output_message

    def test_set_detection_status_invalid_ids(
        self,
        siemplify: Any,
        mock_session: MockVectraSession,
        product: VectraProduct,
    ) -> None:
        action = load_action("Set Detection Status")
        params = dict(DEFAULT_PARAMETERS)
        params["Detection IDs"] = "abc"
        output = run_action(action, siemplify, params)

        assert output.result_value is False
        assert output.execution_state == EXECUTION_STATE_FAILED

    def test_set_detection_status_api_error(
        self,
        siemplify: Any,
        mock_session: MockVectraSession,
        product: VectraProduct,
    ) -> None:
        product.fail("SET_DETECTION_STATUS", 400, {"detail": "invalid status"})
        action = load_action("Set Detection Status")
        output = run_action(action, siemplify, DEFAULT_PARAMETERS)

        assert output.result_value is False
        assert output.execution_state == EXECUTION_STATE_FAILED
