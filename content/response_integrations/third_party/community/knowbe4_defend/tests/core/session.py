from __future__ import annotations

from integration_testing import router
from integration_testing.request import MockRequest
from integration_testing.requests.response import MockResponse
from integration_testing.requests.session import MockSession, RouteFunction

from .product import KnowBe4Defend


class KnowBe4DefendSession(MockSession[MockRequest, MockResponse, KnowBe4Defend]):
    def get_routed_functions(self) -> list[RouteFunction]:
        return [self.answer]

    @router.get(r"/.*")
    def answer(self, _: MockRequest) -> MockResponse:
        status, body, headers = self._product.next_answer()
        return MockResponse(content=body, status_code=status, headers=headers)
