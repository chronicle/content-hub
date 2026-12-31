from __future__ import annotations

from typing import NoReturn

from ..core.base_action import VectraRUXBaseAction
from ..core.constants import SET_ENTITY_UNRESOLVED_PRIORITY_SCRIPT_NAME
from ..core.UtilsManager import validate_integer


class SetEntityUnresolvedPriority(VectraRUXBaseAction):
    ITEM_NOT_FOUND_MESSAGE = (
        "Entity not found for the given ID: '{entity_id}'. Please verify the ID and try again."
    )

    def __init__(self) -> None:
        super().__init__(SET_ENTITY_UNRESOLVED_PRIORITY_SCRIPT_NAME)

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

    def _validate_params(self) -> None:
        self.entity_id = validate_integer(self.entity_id, field_name="Entity ID")

    def _perform_action(self, _: None) -> None:
        entity_priority_status = self.manager.set_entity_unresolved_priority(
            self.entity_type,
            self.entity_id,
            False,
        )
        self.output_message = (
            "The unresolved priority of the provided entity has been "
            "successfully changed as false"
        )
        self._add_json_result(entity_priority_status)


def main() -> NoReturn:
    SetEntityUnresolvedPriority().run()


if __name__ == "__main__":
    main()
