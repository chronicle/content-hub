# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations
import unittest
from unittest.mock import patch, MagicMock

from soar_sdk.SiemplifyDataModel import EntityTypes
from soar_sdk.SiemplifyUtils import convert_dict_to_json_result_dict

# Import main from GetManagerContactDetails action script
from ..actions import GetManagerContactDetails as manager_details_action_module
from ..actions.GetManagerContactDetails import main

USER_IDENTIFIER = "USER@EXAMPLE.LOCAL"
MANAGER_RAW_DATA = {
    "displayName": ["Manager Name"],
    "name": ["Manager Name"],
    "mail": ["manager@example.local"],
    "telephoneNumber": ["+1 555 0100"],
    "memberOf": [
        "CN=Group A,OU=Groups,DC=example,DC=local",
        "CN=Group B,OU=Groups,DC=example,DC=local",
    ],
    "thumbnailPhoto": [{"encoded": "123456==", "encoding": "base64"}],
}
MANAGER_CSV = ["Manager Name,Manager Phone", "Manager Name,+1 555 0100"]


class TestGetManagerContactDetailsAction(unittest.TestCase):
    def _run_action(self, attribute_names_to_return: str | None) -> tuple[MagicMock, MagicMock, MagicMock]:
        """Run the action for one user entity whose manager is MANAGER_RAW_DATA.

        Returns:
            tuple: the mocked siemplify object, the entity and the mocked
                extract_action_param.
        """
        with (
            patch.object(
                manager_details_action_module, "SiemplifyAction"
            ) as mock_siemplify_action,
            patch.object(
                manager_details_action_module, "extract_configuration_param"
            ) as mock_extract_config_param,
            patch.object(
                manager_details_action_module, "extract_action_param"
            ) as mock_extract_action_param,
            patch.object(
                manager_details_action_module, "ActiveDirectoryManager"
            ) as mock_ad_manager,
        ):
            entity = MagicMock()
            entity.identifier = USER_IDENTIFIER
            entity.entity_type = EntityTypes.USER
            entity.additional_properties = {}

            mock_siemplify = mock_siemplify_action.return_value
            mock_siemplify.target_entities = [entity]
            mock_siemplify.execution_deadline_unix_time_ms = 99999999999999

            def extract_config_side_effect(
                siemplify, provider_name, param_name, **kwargs
            ):
                if kwargs.get("input_type") == bool or param_name == "Use SSL":
                    return False
                return "dummy_value"

            mock_extract_config_param.side_effect = extract_config_side_effect
            mock_extract_action_param.return_value = attribute_names_to_return

            entry_report = MagicMock()
            entry_report.to_json.return_value = dict(MANAGER_RAW_DATA)
            entry_report.to_csv.return_value = MANAGER_CSV
            entry_report.name = "Manager Name"
            entry_report.telephone_num = "+1 555 0100"
            mock_ad_manager.return_value.enrich_manager_details.return_value = (
                True,
                entry_report,
            )

            main()

            return mock_siemplify, entity, mock_extract_action_param

    def _assert_untouched_outputs(self, mock_siemplify: MagicMock, entity: MagicMock) -> None:
        # Entity enrichment, entity table and output message do not depend on
        # the "Specific Attribute Names To Return" parameter.
        self.assertEqual(
            entity.additional_properties,
            {"AD_Manager_Name": "Manager Name", "AD_Manager_phone": "+1 555 0100"},
        )
        mock_siemplify.result.add_entity_table.assert_called_once_with(
            f"Manager Contact: {USER_IDENTIFIER}", MANAGER_CSV
        )
        mock_siemplify.end.assert_called_once()
        output_message, result_value, _ = mock_siemplify.end.call_args[0]
        self.assertEqual(
            output_message,
            f"\nSuccessfully processed entities:\n   {USER_IDENTIFIER}",
        )
        self.assertTrue(result_value)

    def test_parameter_is_extracted_as_optional(self) -> None:
        mock_siemplify, _, mock_extract_action_param = self._run_action("")

        mock_extract_action_param.assert_called_once_with(
            mock_siemplify,
            param_name="Specific Attribute Names To Return",
            is_mandatory=False,
            print_value=True,
        )

    def test_empty_parameter_returns_all_attributes(self) -> None:
        for empty_value in ("", None, "  ", " , ,"):
            with self.subTest(parameter_value=empty_value):
                mock_siemplify, entity = self._run_action(empty_value)[:2]

                mock_siemplify.result.add_result_json.assert_called_once_with(
                    convert_dict_to_json_result_dict(
                        {USER_IDENTIFIER: MANAGER_RAW_DATA}
                    )
                )
                self._assert_untouched_outputs(mock_siemplify, entity)

    def test_parameter_returns_only_specified_attributes(self) -> None:
        mock_siemplify, entity = self._run_action(
            "displayName, mail ,telephoneNumber,,notExistingAttribute"
        )[:2]

        mock_siemplify.result.add_result_json.assert_called_once_with(
            convert_dict_to_json_result_dict(
                {
                    USER_IDENTIFIER: {
                        "displayName": ["Manager Name"],
                        "mail": ["manager@example.local"],
                        "telephoneNumber": ["+1 555 0100"],
                    }
                }
            )
        )
        self._assert_untouched_outputs(mock_siemplify, entity)

    def test_parameter_is_case_sensitive(self) -> None:
        mock_siemplify, entity = self._run_action("DISPLAYNAME,mail")[:2]

        mock_siemplify.result.add_result_json.assert_called_once_with(
            convert_dict_to_json_result_dict(
                {USER_IDENTIFIER: {"mail": ["manager@example.local"]}}
            )
        )
        self._assert_untouched_outputs(mock_siemplify, entity)


if __name__ == "__main__":
    unittest.main()
