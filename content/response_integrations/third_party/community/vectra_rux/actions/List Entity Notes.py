from __future__ import annotations

from typing import NoReturn

from TIPCommon.transformation import construct_csv

from ..core.base_action import VectraRUXBaseAction
from ..core.constants import LIST_ENTITY_NOTES_SCRIPT_NAME
from ..core.UtilsManager import validate_integer


class ListEntityNotes(VectraRUXBaseAction):
    ITEM_NOT_FOUND_MESSAGE = (
        "Entity not found for the given ID: '{entity_id}'. Please verify the ID and try again."
    )

    def __init__(self) -> None:
        super().__init__(LIST_ENTITY_NOTES_SCRIPT_NAME)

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
        notes = self.manager.list_entity_notes(self.entity_type, self.entity_id)

        if not notes:
            self.output_message = f"No notes were found for entity ID {self.entity_id}"
            self._add_json_result([])
            return

        self.output_message = f"Successfully retrieved {len(notes)} entity notes"
        self.soar_action.result.add_data_table(
            title="List Entity Notes",
            data_table=construct_csv(
                [note.list_entity_notes_csv() for note in notes],
            ),
        )
        self._add_json_result([note.raw_data for note in notes])


def main() -> NoReturn:
    ListEntityNotes().run()


if __name__ == "__main__":
    main()
