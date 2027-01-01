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

from typing import TYPE_CHECKING

from integration_testing import router
from integration_testing.request import MockRequest
from integration_testing.requests.response import MockResponse
from integration_testing.requests.session import MockSession, Response, RouteFunction

from .product import TemplateEngine

if TYPE_CHECKING:
    from collections.abc import Iterable


class TemplateEngineSession(MockSession[MockRequest, MockResponse, TemplateEngine]):
    def get_routed_functions(self) -> Iterable[RouteFunction[Response]]:
        return [
            self.get_case_metadata,
            self.get_alerts_full_details,
            self.get_alert_full_details,
            self.create_case_insight,
        ]

    @router.get(r".*/sdk/CaseMetadata/(?P<case_id>[^/]+)")
    def get_case_metadata(self, request: MockRequest) -> MockResponse:
        """Mock case metadata REST endpoint."""
        case_id = request.url.path.split("/")[-1]
        return MockResponse(content=self._product.get_case_metadata(case_id))

    @router.get(r".*/sdk/AlertsFullDetails/(?P<case_id>[^/]+)/(?P<populate_original_file>[^/]+)")
    def get_alerts_full_details(self, request: MockRequest) -> MockResponse:
        """Mock alerts full details REST endpoint."""
        case_id = request.url.path.split("/")[-2]
        return MockResponse(content=self._product.get_alerts_full_details(case_id))

    @router.post(r".*/sdk/AlertFullDetails")
    def get_alert_full_details(self, request: MockRequest) -> MockResponse:
        """Mock current alert full details REST endpoint."""
        alerts = self._product.alerts_full_details
        return MockResponse(content=alerts[0] if alerts else {})

    @router.post(r".*/sdk/CreateCaseInsight")
    def create_case_insight(self, request: MockRequest) -> MockResponse:
        """Mock create case insight REST endpoint."""
        self._product.add_insight(request.kwargs.get("json") or {})
        return MockResponse(content=True)
