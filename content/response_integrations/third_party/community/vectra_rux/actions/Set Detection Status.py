from __future__ import annotations

from typing import NoReturn

from ..core.base_action import VectraRUXBaseAction
from ..core.constants import SET_DETECTION_STATUS_SCRIPT_NAME
from ..core.UtilsManager import process_action_parameter_integer


class SetDetectionStatus(VectraRUXBaseAction):
    def __init__(self) -> None:
        super().__init__(SET_DETECTION_STATUS_SCRIPT_NAME)

    def _extract_action_parameters(self) -> None:
        super()._extract_action_parameters()
        self.detection_ids = self.soar_action.extract_action_param(
            param_name="Detection IDs",
            input_type=str,
            is_mandatory=True,
        )
        self.investigation_status = self.soar_action.extract_action_param(
            param_name="Investigation Status",
            input_type=str,
            is_mandatory=True,
        ).lower()

    def _validate_params(self) -> None:
        self.detection_ids = process_action_parameter_integer(
            self.detection_ids,
            field_name="Detection IDs",
        )

    def _perform_action(self, _: None) -> None:
        detection_status = self.manager.set_detection_status(
            self.detection_ids,
            self.investigation_status,
        )
        self.output_message = (
            f"The investigation Status for provided Detection ID(s) have been "
            f"updated as {self.investigation_status}"
        )
        self._add_json_result(detection_status)


def main() -> NoReturn:
    SetDetectionStatus().run()


if __name__ == "__main__":
    main()
