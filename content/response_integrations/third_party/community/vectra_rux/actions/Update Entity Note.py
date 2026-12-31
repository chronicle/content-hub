from __future__ import annotations

from typing import NoReturn

from ..core.base_action import VectraRUXBaseAction
from ..core.constants import UPDATE_ENTITY_NOTE_SCRIPT_NAME
from ..core.UtilsManager import validate_integer
from ..core.VectraRUXExceptions import BadRequestException


class UpdateEntityNote(VectraRUXBaseAction):
    def __init__(self) -> None:
        super().__init__(UPDATE_ENTITY_NOTE_SCRIPT_NAME)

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
        self.note_id = self.soar_action.extract_action_param(
            param_name="Note ID",
            input_type=str,
            is_mandatory=True,
        )
        self.note = self.soar_action.extract_action_param(
            param_name="Note",
            input_type=str,
            is_mandatory=True,
        ).strip()

    def _validate_params(self) -> None:
        self.entity_id = validate_integer(self.entity_id, field_name="Entity ID")
        self.note_id = validate_integer(self.note_id, field_name="Note ID")
        if not self.note:
            raise BadRequestException(
                "Note cannot be empty. Please provide a valid value for the 'Note' parameter.",
            )

    def _perform_action(self, _: None) -> None:
        updated_note = self.manager.update_entity_note(
            self.entity_type,
            self.entity_id,
            self.note_id,
            self.note,
        )
        self._add_json_result(updated_note.raw_data)
        self.soar_action.result.add_data_table(
            title="Update Entity Notes",
            data_table=updated_note.update_entity_notes_csv(),
        )
        self.output_message = "The note has been successfully updated in the entity"


def main() -> NoReturn:
    UpdateEntityNote().run()


if __name__ == "__main__":
    main()
