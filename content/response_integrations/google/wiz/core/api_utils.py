# Copyright 2025 Google LLC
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

from typing import TYPE_CHECKING
from urllib.parse import urljoin

import requests

from .constants import (
    ENDPOINTS,
    FORBIDDEN_STATUS_CODE,
    ISSUE_NOT_FOUND_ERRORS,
    PERMISSION_ERROR_CODES,
    PERMISSION_ERROR_INDICATORS,
    UNAUTHORIZED_STATUS_CODE,
)
from .exceptions import InvalidCredsError, IssueNotFoundError, WizManagerError, WizPermissionError

if TYPE_CHECKING:
    from collections.abc import Sequence

    from TIPcommon.types import SingleJson


def get_full_url(api_root: str, url_id: str, **kwargs: object) -> str:
    """Get the full URL for an API endpoint.

    Args:
        api_root: The API root URL.
        url_id: The ID of the endpoint in ENDPOINTS.
        **kwargs: Additional key-value pairs for formatting the URL.

    Returns:
        The formatted full URL string.

    """
    return urljoin(api_root, ENDPOINTS[url_id].format(**kwargs))


def validate_response(
    response: requests.Response,
    error_msg: str = "An error occurred",
) -> None:
    """Validate a GraphQL HTTP response.

    Raises:
        requests.HTTPError: For non-200 HTTP responses.
        WizManagerError: For unexpected response formats or GraphQL errors.
        WizPermissionError: For HTTP 403 or GraphQL permission/scope errors.
        InvalidCredsError: If credentials provided are invalid (401).
        IssueNotFoundError: If the requested issue wasn't found.

    """
    try:
        response.raise_for_status()

    except requests.exceptions.HTTPError as http_error:
        if response.status_code == UNAUTHORIZED_STATUS_CODE:
            msg = "Invalid credentials provided. Please check the integration configuration."
            raise InvalidCredsError(
                msg
            ) from http_error

        if response.status_code == FORBIDDEN_STATUS_CODE:
            msg = f"{error_msg}: {http_error}"
            raise WizPermissionError(msg) from http_error

        msg = f"{error_msg}: {http_error}"
        raise requests.HTTPError(msg) from http_error

    try:
        response_json = response.json()

    except ValueError as json_error:
        msg = f"{error_msg}: Response is not valid JSON."
        raise WizManagerError(msg) from json_error

    if "errors" in response_json:
        graphql_errors: Sequence[SingleJson] = response_json["errors"]
        first_error: SingleJson = graphql_errors[0]
        error_detail: str = first_error.get("message", "Unknown error")
        if error_detail.lower() in ISSUE_NOT_FOUND_ERRORS:
            raise IssueNotFoundError(error_detail)

        msg = f"{error_msg}: {error_detail}"
        if _is_permission_error(first_error, error_detail):
            raise WizPermissionError(msg)

        raise WizManagerError(msg)


def _is_permission_error(graphql_error: SingleJson, error_detail: str) -> bool:
    extensions = graphql_error.get("extensions")
    if isinstance(extensions, dict):
        error_code = str(extensions.get("code") or "").upper()
        if error_code in PERMISSION_ERROR_CODES:
            return True

    detail_lower = error_detail.lower()
    return any(token in detail_lower for token in PERMISSION_ERROR_INDICATORS)
