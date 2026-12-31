from __future__ import annotations

from typing import TYPE_CHECKING

from integration_testing import router
from integration_testing.request import MockRequest
from integration_testing.requests.response import MockResponse
from integration_testing.requests.session import MockSession, RouteFunction

from automatio.tests.core.product import IMAGE_URL, Automatio

if TYPE_CHECKING:
    from collections.abc import Iterable

    from TIPCommon.types import SingleJson


class AutomatioSession(MockSession[MockRequest, MockResponse, Automatio]):
    def get_routed_functions(self) -> Iterable[RouteFunction]:
        return [
            self.me,
            self.web_search,
            self.web_read_url,
            self.web_screenshot,
            self.start_task,
            self.get_task,
        ]

    def bodies(self, path: str) -> list[SingleJson]:
        """The JSON bodies sent to one path."""
        return [r.request.kwargs["json"] for r in self.request_history if r.request.url.path == path]

    def _answer(self, content: SingleJson) -> MockResponse:
        if self._product.refusal is not None:
            status, body = self._product.refusal
            return MockResponse(content=body, status_code=status)
        return MockResponse(content=content)

    def _tool(self, data: SingleJson) -> MockResponse:
        if self._product.tool_error is not None:
            return self._answer({"success": False, "error": self._product.tool_error})
        return self._answer({"success": True, "data": data})

    @router.get(r"/api/v1/me")
    def me(self, _: MockRequest) -> MockResponse:
        return self._answer({"key": {"name": "SecOps"}})

    @router.post(r"/api/v1/tools/web_search")
    def web_search(self, _: MockRequest) -> MockResponse:
        return self._tool({"results": self._product.search_results})

    @router.post(r"/api/v1/tools/web_read_url")
    def web_read_url(self, _: MockRequest) -> MockResponse:
        return self._tool(self._product.page)

    @router.post(r"/api/v1/tools/web_screenshot")
    def web_screenshot(self, _: MockRequest) -> MockResponse:
        return self._tool({
            **self._product.page,
            "screenshotUrl": IMAGE_URL,
            "expiresAt": "2027-01-30T07:13:57.994Z",
        })

    @router.post(r"/api/v1/agent")
    def start_task(self, _: MockRequest) -> MockResponse:
        return self._answer(self._product.next_task_state())

    @router.get(r"/api/v1/agent/[A-Za-z0-9_-]+")
    def get_task(self, _: MockRequest) -> MockResponse:
        return self._answer(self._product.next_task_state())
