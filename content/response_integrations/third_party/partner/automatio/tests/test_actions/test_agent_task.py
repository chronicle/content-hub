from __future__ import annotations

import functools
import json
import sys
import time
import unittest.mock
from typing import TYPE_CHECKING

import pytest
from integration_testing.platform.input_context import get_mock_input_context
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from automatio.actions import get_agent_task, run_agent_task
from automatio.tests.common import CONFIG_PATH
from automatio.tests.core.product import TASK_ID, Automatio

if TYPE_CHECKING:
    from integration_testing.platform.script_output import MockActionOutput
    from TIPCommon.types import SingleJson

    from automatio.tests.core.session import AutomatioSession

GOAL = "Who runs example.com?"
DONE = {
    "status": "completed",
    "result": "IANA runs example.com.",
    "creditsSpent": 12,
    "model": "zai/glm-5.3-flash",
}


def in_minutes(minutes: int) -> int:
    return int((time.time() + minutes * 60) * 1000)


def poll(
    action_output: MockActionOutput,
    monkeypatch: pytest.MonkeyPatch,
    minutes_left: int = 10,
) -> None:
    """Run the action again as the platform does, with the result value of the run before."""
    context = {
        "parameters": {
            "Goal": GOAL,
            "additional_data": action_output.results.result_value,
        },
        "async_total_duration_deadline": in_minutes(minutes_left),
    }
    action_output.flush()
    monkeypatch.setattr(sys, "argv", ["", "", "False"])
    with unittest.mock.patch(
        "soar_sdk.SiemplifyBase.SiemplifyBase.get_script_context",
        functools.partial(get_mock_input_context, context=context),
    ):
        run_agent_task.main()


@pytest.fixture(autouse=True)
def first_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["", "", "True"])


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"Goal": GOAL, "Conversation ID": "case-7"},
    input_context={"async_total_duration_deadline": in_minutes(10)},
)
def test_task_is_started_once_and_followed_to_its_answer(
    action_output: MockActionOutput,
    automatio: Automatio,
    script_session: AutomatioSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    automatio.task_states = [{"status": "running"}, {"status": "running"}, DONE]

    run_agent_task.main()
    assert action_output.results.execution_state == ExecutionState.IN_PROGRESS
    assert json.loads(action_output.results.result_value) == {"task_id": TASK_ID}

    poll(action_output, monkeypatch)
    assert action_output.results.execution_state == ExecutionState.IN_PROGRESS

    poll(action_output, monkeypatch)
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert "IANA runs example.com." in action_output.results.output_message
    assert action_output.results.json_output.json_result == {
        "task_id": TASK_ID,
        "status": "completed",
        "answer": "IANA runs example.com.",
        "stopped_early": None,
        "credits_spent": 12,
        "model": "zai/glm-5.3-flash",
    }
    [body] = script_session.bodies("/api/v1/agent")
    assert body.pop("idempotencyKey")
    assert body == {"goal": GOAL, "conversationId": "case-7"}


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"Goal": GOAL},
    input_context={"async_total_duration_deadline": in_minutes(10)},
)
def test_the_task_id_survives_a_timeout(action_output: MockActionOutput, monkeypatch: pytest.MonkeyPatch) -> None:
    run_agent_task.main()
    poll(action_output, monkeypatch, minutes_left=0)

    assert action_output.results.execution_state == ExecutionState.FAILED
    assert TASK_ID in action_output.results.output_message


@pytest.mark.parametrize(
    ("state", "execution_state", "message"),
    [
        ({"status": "awaiting_input"}, ExecutionState.COMPLETED, "has a question"),
        ({"status": "failed"}, ExecutionState.FAILED, "failed"),
        ({"status": "cancelled"}, ExecutionState.FAILED, "was cancelled"),
    ],
)
@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"Goal": GOAL},
    input_context={"async_total_duration_deadline": in_minutes(10)},
)
def test_a_task_without_an_answer_is_no_success(
    action_output: MockActionOutput,
    automatio: Automatio,
    state: SingleJson,
    execution_state: ExecutionState,
    message: str,
) -> None:
    automatio.task_states = [state]

    run_agent_task.main()

    assert action_output.results.execution_state == execution_state
    assert action_output.results.result_value is False
    assert message in action_output.results.output_message


@set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Task ID": TASK_ID})
def test_get_task_says_when_the_answer_is_incomplete(action_output: MockActionOutput, automatio: Automatio) -> None:
    automatio.task_states = [{**DONE, "stoppedEarly": "credit_limit"}]

    get_agent_task.main()

    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert "reached its credit limit" in action_output.results.output_message
    assert action_output.results.json_output.json_result["stopped_early"] == "credit_limit"


@set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Task ID": "../me"})
def test_get_task_refuses_a_path(action_output: MockActionOutput, script_session: AutomatioSession) -> None:
    get_agent_task.main()

    assert action_output.results.execution_state == ExecutionState.FAILED
    assert not script_session.request_history
