from __future__ import annotations

from typing import NoReturn

from TIPCommon.transformation import flat_dict_to_csv

from ..core.base_action import VectraRUXBaseAction
from ..core.constants import LIST_TAGS_SCRIPT_NAME
from ..core.UtilsManager import validate_integer


class ListTags(VectraRUXBaseAction):
    ITEM_NOT_FOUND_MESSAGE = (
        "Entity not found for the given ID: '{entity_id}'. Please verify the ID and try again."
    )

    def __init__(self) -> None:
        super().__init__(LIST_TAGS_SCRIPT_NAME)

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
        entity_tags = self.manager.list_tags(self.entity_id, self.entity_type)
        tags = entity_tags.get("tags") or []

        if entity_tags.get("status") != "success":
            self._fail("Failed to Fetch the Tags")
        else:
            self.output_message = f"Fetch List of Tags: {', '.join(tags)}"
            self.soar_action.result.add_data_table(
                title="List Entity Tags",
                data_table=flat_dict_to_csv(
                    {
                        "Entity ID": self.entity_id,
                        "Entity Type": self.entity_type,
                        "Tags": " | ".join(tags),
                        "Status": entity_tags.get("status"),
                    },
                ),
            )

        self._add_json_result(entity_tags, indent=None)


def main() -> NoReturn:
    ListTags().run()


if __name__ == "__main__":
    main()
