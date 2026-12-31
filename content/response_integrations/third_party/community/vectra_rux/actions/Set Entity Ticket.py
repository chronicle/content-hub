from __future__ import annotations

from typing import NoReturn

from ..core.base_action import VectraRUXBaseAction
from ..core.constants import SET_ENTITY_TICKET_SCRIPT_NAME
from ..core.UtilsManager import validate_integer


class SetEntityTicket(VectraRUXBaseAction):
    ITEM_NOT_FOUND_MESSAGE = (
        "Entity not found for the given ID: '{entity_id}'. Please verify the ID and try again."
    )

    def __init__(self) -> None:
        super().__init__(SET_ENTITY_TICKET_SCRIPT_NAME)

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
        self.external_reference_id = self.soar_action.extract_action_param(
            param_name="External Reference ID",
            input_type=str,
            is_mandatory=True,
        ).strip()

    def _validate_params(self) -> None:
        self.entity_id = validate_integer(self.entity_id, field_name="Entity ID")

    def _perform_action(self, _: None) -> None:
        entity_ticket = self.manager.set_entity_ticket(
            self.entity_type,
            self.entity_id,
            self.external_reference_id,
        )
        self.output_message = (
            f"The external reference ID for provided Entity ID have been "
            f"updated as {self.external_reference_id}"
        )
        self._add_json_result(entity_ticket)


def main() -> NoReturn:
    SetEntityTicket().run()


if __name__ == "__main__":
    main()
