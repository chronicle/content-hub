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

import dataclasses
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from TIPCommon.types import JSON


@dataclasses.dataclass(slots=True)
class MockRoute:
    """One canned VMRay REST response."""

    method: str
    path_pattern: str
    body: JSON | str | None = None
    status_code: int = 200
    raw: bytes | None = None


@dataclasses.dataclass(slots=True)
class VMRay:
    """Table-driven stand-in for the VMRay REST API.

    Tests register one canned response per ``(method, path)``; the first matching route wins.
    A request that no route matches is answered with HTTP 404 so a test never reaches the network.
    """

    routes: list[MockRoute] = dataclasses.field(default_factory=list)

    def add(
        self,
        method: str,
        path_pattern: str,
        body: JSON | str | None = None,
        status_code: int = 200,
        raw: bytes | None = None,
    ) -> None:
        """Register a response for ``method`` and a path regular expression."""
        self.routes.append(MockRoute(method.upper(), path_pattern, body, status_code, raw))

    def add_ok(self, method: str, path_pattern: str, data: JSON | None = None) -> None:
        """Register a successful VMRay response, wrapped as ``{"data": ...}``."""
        self.add(method, path_pattern, {"data": data})

    def add_error(self, method: str, path_pattern: str, status_code: int = 500, message: str = "error") -> None:
        """Register a VMRay error response (``error_msg`` body)."""
        self.add(method, path_pattern, {"error_msg": message}, status_code)

    def find(self, method: str, path: str) -> MockRoute | None:
        """Return the first route matching the request, if any."""
        for route in self.routes:
            if route.method == method and re.fullmatch(route.path_pattern, path):
                return route
        return None
