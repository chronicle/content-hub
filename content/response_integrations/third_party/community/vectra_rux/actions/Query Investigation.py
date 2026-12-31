from __future__ import annotations

from typing import NoReturn

from ..core.base_action import VectraRUXBaseAction
from ..core.constants import QUERY_INVESTIGATION_SCRIPT_NAME


class QueryInvestigation(VectraRUXBaseAction):
    def __init__(self) -> None:
        super().__init__(QUERY_INVESTIGATION_SCRIPT_NAME)

    def _extract_action_parameters(self) -> None:
        super()._extract_action_parameters()
        self.query = self.soar_action.extract_action_param(
            param_name="Query",
            input_type=str,
            is_mandatory=True,
        )
        version = self.soar_action.extract_action_param(
            param_name="Version",
            input_type=str,
            is_mandatory=False,
        )
        self.version = version.strip() if version else None

    def _perform_action(self, _: None) -> None:
        response = self.manager.query_investigation(self.query, self.version)
        request_id = response.get("request_id")
        self.output_message = (
            f"The investigation has been started. Use RequestID {request_id} "
            f"to see the results"
        )
        self._add_json_result(response)


def main() -> NoReturn:
    QueryInvestigation().run()


if __name__ == "__main__":
    main()
