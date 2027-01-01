"""Get Agent Task: reads the state and the answer of an Automatio task."""

from __future__ import annotations

import re

from TIPCommon.extraction import extract_action_param

from ..core.base_action import AutomatioAction
from ..core.constants import GET_AGENT_TASK_SCRIPT_NAME
from ..core.exceptions import AutomatioParameterError
from ..core.utils import task_message, task_result


class GetAgentTask(AutomatioAction):
    def _extract_action_parameters(self) -> None:
        self.params.task_id = extract_action_param(
            self.soar_action, param_name="Task ID", is_mandatory=True, print_value=True
        )

    def _validate_params(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", self.params.task_id):
            msg = 'Enter the ID of a task, as "Run Agent Task" returned it.'
            raise AutomatioParameterError(msg)

    def _perform_action(self, _: object = None) -> None:
        task = self.api_client.get_task(self.params.task_id)
        self.json_results = task_result(task)
        self.output_message = task_message(task)
        self.result_value = task.get("status") == "completed"


def main() -> None:
    GetAgentTask(GET_AGENT_TASK_SCRIPT_NAME).run()


if __name__ == "__main__":
    main()
