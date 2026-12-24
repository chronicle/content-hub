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

from __future__ import annotations

import io
from typing import TYPE_CHECKING

from integration_testing.request import MockRequest
from integration_testing.requests.response import MockResponse
from integration_testing.requests.session import MockSession

from .product import VMRay

if TYPE_CHECKING:
    from integration_testing.request import MockRequest as Request


class VMRaySession(MockSession[MockRequest, MockResponse, VMRay]):
    """Session that answers every request from the :class:`VMRay` route table."""

    def _do_request(self, method: str, request: Request) -> MockResponse:
        """Answer a request from the route table (404 when nothing matches)."""
        route = self._product.find(method, request.url.path)
        if route is None:
            return MockResponse(
                {"error_msg": f"No mock registered for {method} {request.url.path}"},
                status_code=404,
            )

        response = MockResponse(route.body if route.body is not None else "", status_code=route.status_code)
        if route.raw is not None:
            response.raw = io.BytesIO(route.raw)
        return response
