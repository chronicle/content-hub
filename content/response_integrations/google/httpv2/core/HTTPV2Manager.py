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

import dataclasses

import requests
from urllib3.util import parse_url

from TIPCommon.base.interfaces import ScriptLogger
from . import api_utils
from . import constants
from .exceptions import HTTPV2DomainMismatchException
from .ssrf_protection import RequestPolicy, normalize_host, send_safe_request


@dataclasses.dataclass
class ApiParameters:
    test_url: str = None
    auth_method: str = None
    restrict_domain: bool = None


class ApiManager:
    def __init__(
        self,
        session: requests.Session,
        api_params: ApiParameters,
        logger: ScriptLogger,
    ) -> None:
        """Manager for handling API interactions

        This class provides functionality for managing API interactions

        Args:
            session (requests.Session): Session object with corresponding headers
            api_params (ApiParameters): The parameters for the API
            logger (ScriptLogger): The logger object
        """
        self.session = session
        self.test_url = api_params.test_url
        self.auth_method = api_params.auth_method
        self.restrict_domain = api_params.restrict_domain
        self.logger = logger

    def _get_allowed_host(self) -> str | None:
        """Return normalized allowed host when restrict_domain is enabled."""
        if not self.restrict_domain:
            return None
        if not self.test_url:
            raise HTTPV2DomainMismatchException
        return normalize_host(parse_url(self.test_url).host)

    def test_connectivity(self) -> None:
        """Test connectivity"""
        if (
            self.test_url is not None
            and self.auth_method != constants.AUTH_METHOD.get("ACCESS_TOKEN")
        ):
            allowed_host: str | None = self._get_allowed_host()
            response = send_safe_request(
                method=constants.API_REQUEST_METHODS_MAPPING.get("GET"),
                url=self.test_url,
                session=self.session,
                policy=RequestPolicy(
                    follow_redirects=True,
                    allowed_host=allowed_host,
                    domain_mismatch_exc=HTTPV2DomainMismatchException,
                ),
            )
            api_utils.validate_response(response)

    def execute_http_request(
        self,
        method: str,
        url_path: str,
        params: dict = None,
        headers: dict = None,
        cookies: dict = None,
        body_payload: str = None,
        follow_redirects: bool = True,
        timeout: int = constants.DEFAULT_REQUEST_TIMEOUT,
    ) -> requests.Response:
        """Execute http request

        Args:
            method (str): http method for request
            url_path (str): url path to send request to
            params (dict): request params
            headers (dict): request headers
            cookies (dict): request cookies
            body_payload (str): request body payload
            follow_redirects (bool): specifies if redirects should be followed
            timeout (int): request timeout

        Returns:
            requests.Response: request response
        """
        if headers and headers.get("Cookie") and cookies:
            del headers["Cookie"]

        allowed_host: str | None = self._get_allowed_host()

        args = {
            "params": params,
            "headers": headers,
            "cookies": cookies,
            "timeout": timeout,
            **(
                api_utils.prepare_body_payload(body_payload, headers)
                if body_payload
                else {}
            ),
        }

        return send_safe_request(
            method=method,
            url=url_path,
            session=self.session,
            policy=RequestPolicy(
                follow_redirects=follow_redirects,
                allowed_host=allowed_host,
                domain_mismatch_exc=HTTPV2DomainMismatchException,
            ),
            **args,
        )
