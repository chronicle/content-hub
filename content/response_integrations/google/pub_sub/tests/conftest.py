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
pytest_plugins = ("integration_testing.conftest",)
import soar_sdk  # noqa: F401

import google.auth
import google.auth.transport.requests
import google.oauth2.credentials
from integration_testing.common import use_live_api
import pytest
import requests

from pub_sub.core import PubSubAuthManager
from pub_sub.tests.core.product import Product
from pub_sub.tests.core.session import ApiSession


@pytest.fixture
def pub_sub() -> Product:
    return Product()


# pylint: disable=redefined-outer-name
@pytest.fixture(autouse=True)
def gcloud_pubsub_script_session(
        monkeypatch: pytest.MonkeyPatch,
        pub_sub: Product,
) -> ApiSession:
    """Mock Gcloud Pub/Sub session to view request history."""
    session: ApiSession = ApiSession(pub_sub)
    def __get_client_session(*_, **kwargs) -> ApiSession:
        if "credentials" in kwargs:
            session.credentials = kwargs["credentials"]
        return session

    if not use_live_api():
        monkeypatch.setattr(requests, "Session", lambda: session)
        monkeypatch.setattr(
            google.auth,
            "default",
            lambda *_, **__: (
                google.oauth2.credentials.Credentials(
                    token=None,
                    refresh_token="mock-refresh-token",
                    token_uri="https://oauth2.googleapis.com/token",
                    client_id="mock-client-id",
                    client_secret="mock-client-secret",
                ),
                "test-project",
            ),
        )
        monkeypatch.setattr(
            PubSubAuthManager,
            "get_workload_sa_email",
            lambda default_sa="": default_sa or "default@domain.com",
        )
        monkeypatch.setattr(
            google.auth.transport.requests.AuthorizedSession,
            "__new__",
            __get_client_session,
        )
        monkeypatch.setattr(
            PubSubAuthManager,
            "AuthorizedSession",
            __get_client_session,
        )

    yield session
