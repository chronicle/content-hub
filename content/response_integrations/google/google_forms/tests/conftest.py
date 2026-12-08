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

from collections import namedtuple

import cryptography.hazmat.primitives.serialization
import google
import pytest
import soar_sdk  # noqa: F401
from google.oauth2 import service_account

from google_forms.core import GoogleFormsManager
from google_forms.tests.core.product import GoogleForms
from google_forms.tests.core.session import GoogleFormsSession
from integration_testing.common import use_live_api
from integration_testing.logger import Logger

pytest_plugins = ("integration_testing.conftest",)

STATUS_CODES = {
    "SUCCESS": {"status": 200},
}

# pylint: disable=redefined-outer-name


@pytest.fixture
def google_forms() -> GoogleForms:
    return GoogleForms()


@pytest.fixture(autouse=True)
def script_session(
    monkeypatch: pytest.MonkeyPatch,
    google_forms: GoogleForms,
) -> GoogleFormsSession:
    session = GoogleFormsSession(google_forms)
    """Mock Google Form session to view request history."""

    if not use_live_api():
        monkeypatch.setattr(
            google.auth.transport.requests.AuthorizedSession,
            "__new__",
            lambda *_, **__: session,
        )
        monkeypatch.setattr(
            cryptography.hazmat.primitives.serialization,
            "load_pem_private_key",
            lambda *_, **__: "private_key",
        )
        monkeypatch.setattr(
            service_account.Credentials,
            "refresh",
            lambda *args, **kwargs: "refresh",
        )
    yield session


@pytest.fixture
def api_manager(
    script_session: GoogleFormsSession,
) -> GoogleFormsManager.GoogleFormsManager:
    """Return GoogleFormsManager instance.

    Args:
        script_session (GoogleFormsSession): A mocked session object used
            to simulate API requests and responses.

    Returns:
        GoogleFormsManager.GoogleFormsManager:
            GoogleFormsManager object.
    """
    logger = Logger()
    IntegrationParameters = namedtuple("IntegrationParameters", ["siemplify_logger"])
    return GoogleFormsManager.GoogleFormsManager(
        session=script_session, params=IntegrationParameters(siemplify_logger=logger)
    )
