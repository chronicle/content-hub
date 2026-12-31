from __future__ import annotations

from typing import NoReturn

from TIPCommon.transformation import construct_csv

from ..core.base_action import VectraRUXBaseAction
from ..core.constants import GET_INVESTIGATION_RESULTS_SCRIPT_NAME
from ..core.UtilsManager import validate_integer, validate_limit_param


class GetInvestigationResults(VectraRUXBaseAction):
    ITEM_NOT_FOUND_MESSAGE = (
        "Failed to get investigation result for given request id. Please provide valid request id."
    )

    def __init__(self) -> None:
        super().__init__(GET_INVESTIGATION_RESULTS_SCRIPT_NAME)

    def _extract_action_parameters(self) -> None:
        super()._extract_action_parameters()
        self.request_id = self.soar_action.extract_action_param(
            param_name="Request ID",
            input_type=str,
            is_mandatory=True,
        ).strip()
        self.limit = self.soar_action.extract_action_param(
            param_name="Limit",
            input_type=str,
            is_mandatory=False,
        )

    def _validate_params(self) -> None:
        self.limit = validate_integer(
            validate_limit_param(self.limit),
            zero_allowed=True,
            field_name="Limit",
        )

    def _perform_action(self, _: None) -> None:
        investigation_results = self.manager.get_investigation_results(
            self.request_id,
            self.limit,
        )

        if not investigation_results:
            self.output_message = f"No investigation results were found for request ID {self.request_id}."
            self._add_json_result([])
            return

        self.output_message = (
            f"Retrieved {len(investigation_results)} investigation results for {self.request_id}."
        )
        self.soar_action.result.add_data_table(
            title="Get Investigation Results",
            data_table=construct_csv(
                [result.to_csv() for result in investigation_results],
            ),
        )
        self._add_json_result([result.raw_data for result in investigation_results])


def main() -> NoReturn:
    GetInvestigationResults().run()


if __name__ == "__main__":
    main()
