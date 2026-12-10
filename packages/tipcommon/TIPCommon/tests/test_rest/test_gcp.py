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

import pytest

from TIPCommon.exceptions import NotFoundError
from TIPCommon.rest.gcp import extract_project_id_from_sa_email, retrieve_project_id

VALID_SA_EMAIL: str = "sa@my-gcp-project-123.iam.gserviceaccount.com"
VALID_PROJECT_ID: str = "my-gcp-project-123"
DEFAULT_PROJECT_ID: str = "default-project"
NOT_FOUND_MESSAGE: str = "Project name could not be found in Service Account email"


@pytest.mark.parametrize(
    ("service_account_email", "expected_project_id"),
    [
        (VALID_SA_EMAIL, VALID_PROJECT_ID),
        ("sa@project.iam.gserviceaccount.com", "project"),
        ("sa@my_project.iam.gserviceaccount.com", "my_project"),
        ("sa@My-Project-1.iam.gserviceaccount.com", "My-Project-1"),
        ("sa@my-project.example.com.iam.gserviceaccount.com", "my-project"),
        ("1234567890-compute@developer.gserviceaccount.com", "developer"),
    ],
)
def test_extract_project_id_from_sa_email_returns_project_id(
    service_account_email: str,
    expected_project_id: str,
) -> None:
    assert extract_project_id_from_sa_email(service_account_email) == expected_project_id


@pytest.mark.parametrize(
    "service_account_email",
    [
        "",
        "no-at-sign.iam.gserviceaccount.com",
        "sa@",
        "sa@.iam.gserviceaccount.com",
        # No literal dot after the project id: the dot must not match an arbitrary character.
        "sa@project",
        "sa@project/iam",
        # Characters outside the explicit [a-zA-Z0-9_-] class are not part of a project id.
        "sa@pr\u00f6ject.iam.gserviceaccount.com",
        None,
    ],
)
def test_extract_project_id_from_sa_email_invalid_input_raises_not_found(
    service_account_email: str | None,
) -> None:
    with pytest.raises(NotFoundError, match=NOT_FOUND_MESSAGE):
        extract_project_id_from_sa_email(service_account_email)


def test_retrieve_project_id_uses_service_account_email() -> None:
    project_id = retrieve_project_id(
        user_service_account=None,
        service_account_email=VALID_SA_EMAIL,
    )

    assert project_id == VALID_PROJECT_ID


def test_retrieve_project_id_invalid_email_returns_default_project_id() -> None:
    project_id = retrieve_project_id(
        user_service_account=None,
        service_account_email="sa@project",
        default_project_id=DEFAULT_PROJECT_ID,
    )

    assert project_id == DEFAULT_PROJECT_ID


def test_retrieve_project_id_invalid_email_without_default_raises_not_found() -> None:
    with pytest.raises(NotFoundError, match=NOT_FOUND_MESSAGE):
        retrieve_project_id(
            user_service_account=None,
            service_account_email="sa@project",
        )
