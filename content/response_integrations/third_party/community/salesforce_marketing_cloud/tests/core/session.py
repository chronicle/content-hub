from __future__ import annotations

from integration_testing import router
from integration_testing.request import MockRequest
from integration_testing.requests.response import MockResponse
from integration_testing.requests.session import MockSession, RouteFunction

from .product import MarketingCloud


class MarketingCloudSession(MockSession[MockRequest, MockResponse, MarketingCloud]):
    def get_routed_functions(self) -> list[RouteFunction]:
        return [self.token, self.answer]

    @router.post(r"/.*/token")
    def token(self, _: MockRequest) -> MockResponse:
        return MockResponse(content={"access_token": "test-token"})

    @router.get(r"/.*")
    def answer(self, _: MockRequest) -> MockResponse:
        status, body, headers = self._product.next_answer()
        return MockResponse(content=body, status_code=status, headers=headers)
