from __future__ import annotations

from typing import NoReturn

from ..core.base_action import VectraRUXBaseAction
from ..core.constants import CLOSE_DETECTIONS_SCRIPT_NAME
from ..core.UtilsManager import process_action_parameter_integer


class CloseDetections(VectraRUXBaseAction):
    ITEM_NOT_FOUND_MESSAGE = "Invalid Detection IDs found. Provide existing Detection IDs."

    def __init__(self) -> None:
        super().__init__(CLOSE_DETECTIONS_SCRIPT_NAME)

    def _extract_action_parameters(self) -> None:
        super()._extract_action_parameters()
        self.detection_ids = self.soar_action.extract_action_param(
            param_name="Detection IDs",
            input_type=str,
            is_mandatory=True,
        )
        self.reason = self.soar_action.extract_action_param(
            param_name="Reason",
            input_type=str,
            is_mandatory=True,
        ).lower()

    def _validate_params(self) -> None:
        self.detection_ids = process_action_parameter_integer(
            self.detection_ids,
            field_name="Detection IDs",
        )

    def _perform_action(self, _: None) -> None:
        detection_status = self.manager.close_detections(self.detection_ids, self.reason)
        self.output_message = f"The provided detection IDs have been successfully closed as {self.reason}"
        self._add_json_result(detection_status)


def main() -> NoReturn:
    CloseDetections().run()


if __name__ == "__main__":
    main()
