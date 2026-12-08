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

"""A routing fake for `requests.Session` used by the dev-env adapter contract tests."""

from __future__ import annotations

import dataclasses
import json
from http import HTTPStatus
from typing import Any, cast

import requests


@dataclasses.dataclass(slots=True)
class FakeResponse:
    """The subset of `requests.Response` that the adapters read."""

    body: Any = None
    status_code: int = HTTPStatus.OK
    headers: dict[str, str] = dataclasses.field(default_factory=lambda: {"Content-Type": "application/json"})

    @property
    def ok(self) -> bool:
        return self.status_code < HTTPStatus.BAD_REQUEST

    @property
    def text(self) -> str:
        if self.body is None:
            return ""
        return self.body if isinstance(self.body, str) else json.dumps(self.body)

    def json(self) -> Any:  # ruff:ignore[any-type]
        if isinstance(self.body, str):
            return json.loads(self.body)
        return self.body

    def raise_for_status(self) -> None:
        if not self.ok:
            msg: str = f"{self.status_code} error"
            raise requests.HTTPError(msg, response=cast("requests.Response", self))


@dataclasses.dataclass(slots=True)
class RecordedCall:
    method: str
    url: str
    params: dict[str, Any] | None
    json: Any
    timeout: float | None


class FakeSession:
    """Answers `get` / `post` by exact `(method, url)` routes and records every call.

    Each route holds a queue of responses; the last response repeats once the
    queue is exhausted. A queued exception (such as `requests.ReadTimeout`) is
    raised instead of returned. An unrouted request fails the test loudly.
    """

    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], list[FakeResponse | Exception]] = {}
        self.calls: list[RecordedCall] = []
        self.headers: dict[str, str] = {}
        self.verify: bool = True

    def add(self, method: str, url: str, *responses: FakeResponse | Exception) -> None:
        self.routes[method, url] = list(responses)

    def get(
        self, url: str, params: dict[str, Any] | None = None, timeout: float | None = None, **_: object
    ) -> FakeResponse:
        return self._dispatch("GET", url, params=params, json_body=None, timeout=timeout)

    def post(
        self,
        url: str,
        json: object = None,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        **_: object,
    ) -> FakeResponse:
        return self._dispatch("POST", url, params=params, json_body=json, timeout=timeout)

    def calls_to(self, method: str, url: str) -> list[RecordedCall]:
        return [call for call in self.calls if call.method == method and call.url == url]

    def _dispatch(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None,
        json_body: object,
        timeout: float | None,
    ) -> FakeResponse:
        self.calls.append(RecordedCall(method, url, None if params is None else dict(params), json_body, timeout))
        queue: list[FakeResponse | Exception] | None = self.routes.get((method, url))
        if not queue:
            msg: str = f"Unexpected request: {method} {url}"
            raise AssertionError(msg)
        answer: FakeResponse | Exception = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(answer, Exception):
            raise answer
        return answer
