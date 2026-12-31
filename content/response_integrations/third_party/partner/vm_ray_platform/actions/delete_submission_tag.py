# Copyright 2026 VMRay GmbH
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
"""VMRay - Delete Submission Tag

Removes one or more comma-separated tags from a VMRay submission and
reports, per tag, whether it succeeded or failed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

from soar_sdk.SiemplifyUtils import construct_csv
from TIPCommon.base.action import Action, ExecutionState

from ..core.conf import COMMON_ACTION_ERROR_MESSAGE, DELETE_TAG_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.utils_manager import csv_to_list, validate_integer_param, validate_tag
from ..core.vmray_api_manager import VMRay
from ..core.vmray_exceptions import (
    InvalidIntegerException,
    InvalidTagException,
    SubmissionNotFoundException,
    TagNotFoundException,
)

if TYPE_CHECKING:
    from TIPCommon.types import Entity, SingleJson


def _tag_result(
    tag: str, submission_id: int, status: str, *, error: str | None = None, result: object = None
) -> SingleJson:
    """Build one per-tag JSON result entry."""
    entry: SingleJson = {"Tag": tag, "SubmissionId": submission_id, "Status": status}
    if error is not None:
        entry["Error"] = error
    if result is not None:
        entry["Result"] = result
    return entry


@dataclass(frozen=True)
class _TagFailure:
    """Why one tag failed: the exception and the line shown in the action output."""

    error: Exception
    message: str


class DeleteSubmissionTag(Action):
    """Remove comma-separated tags from a VMRay submission."""

    def __init__(self) -> None:
        """Initialise the action with its script name."""
        super().__init__(DELETE_TAG_SCRIPT_NAME)
        self.submission_id_raw: str = ""
        self.tag_name_raw: str = ""
        self.json_results: list[SingleJson] = []
        self.table_rows: list[dict[str, str]] = []
        self.output_lines: list[str] = []
        self.successful_tags: list[str] = []
        self.failed_tags: list[str] = []

    def _extract_action_parameters(self) -> None:
        """Read the integration and action parameters."""
        soar = self.soar_action
        api_key = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
        )
        url = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
        )
        ssl_verify = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME,
            param_name="Verify SSL",
            input_type=bool,
            is_mandatory=True,
            print_value=True,
        )
        self.submission_id_raw = soar.extract_action_param(
            param_name="Submission ID", input_type=str, is_mandatory=True, print_value=True
        )
        self.tag_name_raw = soar.extract_action_param(
            param_name="Tag Name", input_type=str, is_mandatory=True, print_value=True
        )
        VMRayConfig.API_KEY = api_key
        VMRayConfig.URL = url
        VMRayConfig.SSL_VERIFY = ssl_verify

    def _init_api_clients(self) -> VMRay:
        """Create the VMRay API manager."""
        return VMRay(self.soar_action.LOGGER, VMRayConfig)

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Process every tag and report the outcome as the action result."""
        try:
            self._run()
        except (InvalidIntegerException, InvalidTagException) as err:
            self.execution_state = ExecutionState.FAILED
            self.result_value = False
            self.output_message = str(err)
            self.logger.error("%s action failed. Reason: %s" % (DELETE_TAG_SCRIPT_NAME, err))
        except Exception as err:
            self.execution_state = ExecutionState.FAILED
            self.result_value = False
            self.output_message = COMMON_ACTION_ERROR_MESSAGE % (DELETE_TAG_SCRIPT_NAME, err)
            self.logger.exception(err)

    def _run(self) -> None:
        """Validate the input, process each tag and publish the results."""
        submission_id = validate_integer_param(self.submission_id_raw, "Submission ID")
        tags = csv_to_list(self.tag_name_raw)
        if not tags:
            raise InvalidTagException("Please provide at least one value in 'Tag Name'.")

        self.api_client.authenticate()
        self.api_client.healthcheck()

        for tag in tags:
            self._process_tag(submission_id, tag)

        if self.table_rows:
            self.soar_action.result.add_data_table("Delete Tag Results", construct_csv(self.table_rows))
        self.soar_action.result.add_result_json(json.dumps(self.json_results))

        self.output_message = "\n".join(self.output_lines)
        self.result_value = bool(self.successful_tags)
        self.execution_state = ExecutionState.COMPLETED if self.successful_tags else ExecutionState.FAILED
        self.logger.info(
            "%s action finished. Succeeded: %s, Failed: %s"
            % (DELETE_TAG_SCRIPT_NAME, len(self.successful_tags), len(self.failed_tags))
        )

    def _record_failure(self, submission_id: int, tag: str, failure: _TagFailure) -> None:
        """Record a failed tag in the results, table and output lines."""
        self.failed_tags.append(tag)
        self.json_results.append(_tag_result(tag, submission_id, "failed", error=str(failure.error)))
        self.table_rows.append({"Tag": tag, "Status": "failed"})
        self.output_lines.append(failure.message)

    def _process_tag(self, submission_id: int, tag: str) -> None:
        """Validate and delete one tag, recording the outcome."""
        try:
            validate_tag(tag)
            response = self.api_client.delete_submission_tag(submission_id, tag)

            self.successful_tags.append(tag)
            self.json_results.append(_tag_result(tag, submission_id, "success", result=response))
            self.table_rows.append({"Tag": tag, "Status": "success"})
            self.output_lines.append("Successfully removed tag: %s from submission %s." % (tag, submission_id))
            self.logger.info("Tag '%s' removed from submission %s." % (tag, submission_id))
        except SubmissionNotFoundException as tag_err:
            self._record_failure(submission_id, tag, _TagFailure(tag_err, str(tag_err)))
            self.logger.error("Submission %s was not found while removing tag '%s'." % (submission_id, tag))
        except TagNotFoundException as tag_err:
            self._record_failure(submission_id, tag, _TagFailure(tag_err, str(tag_err)))
            self.logger.error("Tag '%s' was not found on submission %s." % (tag, submission_id))
        except Exception as tag_err:
            failure = 'Failed to remove tag: %s from submission %s. Error is "%s"' % (tag, submission_id, tag_err)
            self._record_failure(submission_id, tag, _TagFailure(tag_err, failure))
            self.logger.error("Failed to remove tag '%s' from submission %s. Error: %s" % (tag, submission_id, tag_err))


def main() -> None:
    """Run the DeleteSubmissionTag action."""
    DeleteSubmissionTag().run()


if __name__ == "__main__":
    main()
