from __future__ import annotations

import datetime as dt
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from TIPCommon.base.action import Action
from TIPCommon.extraction import extract_action_param, extract_configuration_param

from .api_client import ClickHouseCloudApiClient, IntegrationParameters
from .constants import INTEGRATION_IDENTIFIER
from .exceptions import ClickHouseCloudError

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


class ClickHouseCloudAction(Action, ABC):
    """Base class of the actions."""

    def _init_api_clients(self) -> ClickHouseCloudApiClient:
        params = IntegrationParameters(
            api_root=extract_configuration_param(
                self.soar_action, INTEGRATION_IDENTIFIER, "API Root", is_mandatory=True
            ),
            organization_id=extract_configuration_param(
                self.soar_action, INTEGRATION_IDENTIFIER, "Organization ID", is_mandatory=True
            ),
            api_key_id=extract_configuration_param(
                self.soar_action, INTEGRATION_IDENTIFIER, "API Key ID", is_mandatory=True
            ),
            api_key_secret=extract_configuration_param(
                self.soar_action, INTEGRATION_IDENTIFIER, "API Key Secret", is_mandatory=True
            ),
            verify_ssl=extract_configuration_param(
                self.soar_action,
                INTEGRATION_IDENTIFIER,
                "Verify SSL",
                default_value=True,
                input_type=bool,
            ),
        )
        return ClickHouseCloudApiClient(params)


class SearchAction(ClickHouseCloudAction, ABC):
    """Search records of the last hours and return them as a JSON result."""

    record_name: str = "records"

    @abstractmethod
    def _search(self, start: dt.datetime, end: dt.datetime, limit: int) -> list[SingleJson]:
        """Return the records between two dates."""

    def _extract_action_parameters(self) -> None:
        self.params.hours_back = extract_action_param(
            self.soar_action, "Hours Back", is_mandatory=True, input_type=int, print_value=True
        )
        self.params.limit = extract_action_param(
            self.soar_action,
            "Max Results To Return",
            is_mandatory=True,
            input_type=int,
            print_value=True,
        )

    def _validate_params(self) -> None:
        if self.params.hours_back < 1 or self.params.limit < 1:
            raise ClickHouseCloudError('"Hours Back" and "Max Results To Return" must be greater than 0.')

    def _perform_action(self, _: object = None) -> None:
        end = dt.datetime.now(dt.timezone.utc)
        start = end - dt.timedelta(hours=self.params.hours_back)
        records = self._search(start, end, self.params.limit)
        self.json_results = records
        self.output_message = (
            f"Found {len(records)} {self.record_name} in the last {self.params.hours_back} hours."
            if records
            else f"No {self.record_name} in the last {self.params.hours_back} hours."
        )
