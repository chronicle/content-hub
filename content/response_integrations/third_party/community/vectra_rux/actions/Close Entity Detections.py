from __future__ import annotations

from typing import NoReturn

from ..core.base_action import VectraRUXBaseAction
from ..core.constants import CLOSE_ENTITY_DETECTIONS_SCRIPT_NAME
from ..core.UtilsManager import validate_integer


class CloseEntityDetections(VectraRUXBaseAction):
    ITEM_NOT_FOUND_MESSAGE = (
        "Entity not found for the given ID: '{entity_id}'. Please verify the ID and try again."
    )

    def __init__(self) -> None:
        super().__init__(CLOSE_ENTITY_DETECTIONS_SCRIPT_NAME)

    def _extract_action_parameters(self) -> None:
        super()._extract_action_parameters()
        self.entity_id = self.soar_action.extract_action_param(
            param_name="Entity ID",
            input_type=str,
            is_mandatory=True,
        )
        self.entity_type = self.soar_action.extract_action_param(
            param_name="Entity Type",
            input_type=str,
            is_mandatory=True,
        ).lower()
        self.reason = self.soar_action.extract_action_param(
            param_name="Reason",
            input_type=str,
            is_mandatory=True,
        ).lower()

    def _validate_params(self) -> None:
        self.entity_id = validate_integer(self.entity_id, field_name="Entity ID")

    def _perform_action(self, _: None) -> None:
        # Fetching the entity to get the list of associated detection IDs
        entity = self.manager.describe_entity(self.entity_id, self.entity_type)
        close_detections = {}

        if not entity.detection_ids:
            self.output_message = f"No detections found for entity ID {self.entity_id}"
        else:
            # Closing all the detections associated with the entity
            close_detections = self.manager.close_detections(entity.detection_ids, self.reason)
            self.output_message = (
                f"The detections of the provided entity ID have been "
                f"successfully closed as {self.reason}"
            )

        self._add_json_result(close_detections)


def main() -> NoReturn:
    CloseEntityDetections().run()


if __name__ == "__main__":
    main()
