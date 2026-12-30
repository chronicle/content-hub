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

import dataclasses
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class TemplateEngine:
    """Product simulator tracking case, alert and insight state."""

    case_metadata: SingleJson = dataclasses.field(default_factory=dict)
    alerts_full_details: list[SingleJson] = dataclasses.field(default_factory=list)
    insights: list[SingleJson] = dataclasses.field(default_factory=list)

    def get_case_metadata(self, case_id: str) -> SingleJson:
        """Retrieve simulated case metadata."""
        return self.case_metadata

    def set_case_metadata(self, metadata: SingleJson) -> None:
        """Set simulated case metadata."""
        self.case_metadata = metadata

    def get_alerts_full_details(self, case_id: str) -> list[SingleJson]:
        """Retrieve simulated full alert details for the case."""
        return self.alerts_full_details

    def set_alerts_full_details(self, alerts: list[SingleJson]) -> None:
        """Set simulated full alert details for the case."""
        self.alerts_full_details = alerts

    def add_insight(self, insight: SingleJson) -> None:
        """Record a created case insight."""
        self.insights.append(insight)
