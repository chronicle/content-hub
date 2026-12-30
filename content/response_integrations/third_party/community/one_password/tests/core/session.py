from __future__ import annotations

from integration_testing import router
from integration_testing.request import MockRequest
from integration_testing.requests.response import MockResponse
from integration_testing.requests.session import MockSession, RouteFunction

from .product import OnePassword


class OnePasswordSession(MockSession[MockRequest, MockResponse, OnePassword]):
    def get_routed_functions(self) -> list[RouteFunction]:
        return [self.answer]

    @router.post(r"/.*")
    def answer(self, _: MockRequest) -> MockResponse:
        status, body, headers = self._product.next_answer()
        return MockResponse(content=body, status_code=status, headers=headers)
