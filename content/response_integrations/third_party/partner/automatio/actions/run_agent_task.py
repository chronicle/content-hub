"""Run Agent Task: hands a goal to an Automatio agent and waits for its answer."""

from __future__ import annotations

import json

from TIPCommon.base.action import ExecutionState
from TIPCommon.extraction import extract_action_param
from TIPCommon.smp_time import unix_now

from ..core.base_action import AutomatioAction
from ..core.constants import DEADLINE_MARGIN_MS, RUN_AGENT_TASK_SCRIPT_NAME
from ..core.exceptions import AutomatioError
from ..core.utils import is_waiting, task_message, task_result


class RunAgentTask(AutomatioAction):
    def _extract_action_parameters(self) -> None:
        self.params.goal = extract_action_param(self.soar_action, param_name="Goal", is_mandatory=True)
        self.params.model = extract_action_param(self.soar_action, param_name="Model", print_value=True)
        self.params.conversation_id = extract_action_param(
            self.soar_action, param_name="Conversation ID", print_value=True
        )
        # What the previous run of this action returned while the task was still running.
        self.params.state = json.loads(
            extract_action_param(self.soar_action, param_name="additional_data", default_value="{}")
        )

    def _perform_action(self, _: object = None) -> None:
        if self.is_first_run:
            task = self.api_client.start_task(
                self.params.goal,
                model=self.params.model or None,
                conversation_id=self.params.conversation_id or None,
            )
        else:
            task = self.api_client.get_task(self.params.state["task_id"])

        if is_waiting(task):
            self._wait_for(task["jobId"])
            return
        self.json_results = task_result(task)
        self.output_message = task_message(task)
        if task["status"] in {"failed", "cancelled"}:
            raise AutomatioError(self.output_message)
        self.result_value = task["status"] == "completed"

    def _wait_for(self, task_id: str) -> None:
        if self.soar_action.async_total_duration_deadline - unix_now() < DEADLINE_MARGIN_MS:
            msg = (
                f"The action ran into its timeout while Automatio still works on task {task_id}. Read the answer later "
                'with "Get Agent Task", or give this action a longer timeout.'
            )
            raise AutomatioError(msg)
        self.output_message = f"Automatio is working on task {task_id}."
        self.execution_state = ExecutionState.IN_PROGRESS
        # The platform passes this text to the next run as "additional_data". The property setter takes only a bool.
        self._result_value = json.dumps({"task_id": task_id})


def main() -> None:
    RunAgentTask(RUN_AGENT_TASK_SCRIPT_NAME).run()


if __name__ == "__main__":
    main()
