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

import socket
from unittest import mock

import pytest
import requests

from ..core import AuthenticationManager, HTTPV2Manager, constants, ssrf_protection
from ..core.exceptions import HTTPV2DomainMismatchException


def _make_response(
    status_code: int = 200,
    url: str = "https://93.184.216.34/",
    headers: dict[str, str] | None = None,
    body: bytes = b"ok",
) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp.url = url
    resp.headers.update(headers or {})
    resp._content = body
    return resp


class TestHTTPV2SSRFProtection:
    @pytest.mark.parametrize(
        "url",
        [
            "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata.goog/computeMetadata/v1/",
            "http://localhost/internal",
            "http://sub.localhost/internal",
            "http://127.0.0.1:8080/internal",
            "http://[::1]/internal",
            "http://[::ffff:169.254.169.254]/computeMetadata/v1/",
            "http://[::169.254.169.254]/computeMetadata/v1/",
            "http://[::ffff:0:169.254.169.254]/computeMetadata/v1/",
            "http://[2002:a9fe:a9fe::1]/computeMetadata/v1/",
            "http://[64:ff9b::169.254.169.254]/computeMetadata/v1/",
            "http://[64:ff9b:1::169.254.169.254]/computeMetadata/v1/",
            "http://[2001:0000:4136:e378:8000:63bf:5601:5601]/computeMetadata/v1/",
            "http://169.254.169.254\\@93.184.216.34/computeMetadata/v1/",
            "http://2852039166/computeMetadata/v1/",
            "http://0251.0376.0251.0376/computeMetadata/v1/",
            "http://93.184.216.34/path\x00null",
            "file:///etc/passwd",
        ],
    )
    def test_validate_url_blocks_ssrf_targets(self, url: str) -> None:
        with pytest.raises(
            ValueError,
            match=r"blocked|Unsupported|valid|backslashes|control",
        ):
            ssrf_protection.validate_url(url)

    def test_validate_url_allows_rfc1918_and_public_ips(self) -> None:
        for url in (
            "https://93.184.216.34/api",
            "http://10.0.0.5:8080/api",
            "http://172.16.0.10/api",
            "https://192.168.1.50/api",
        ):
            ssrf_protection.validate_url(url)

    def test_validate_url_blocks_dns_resolving_to_metadata(self) -> None:
        fake_addr = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))
        ]
        with (
            mock.patch.object(socket, "getaddrinfo", return_value=fake_addr),
            pytest.raises(ValueError, match="blocked IP address"),
        ):
            ssrf_protection.validate_url("http://rebind.attacker.example/")

    def test_execute_http_request_blocks_metadata_redirect(self) -> None:
        session = mock.MagicMock(spec=requests.Session)
        session.headers = {}
        session.request.return_value = _make_response(
            302,
            "https://93.184.216.34/start",
            headers={"location": "http://169.254.169.254/computeMetadata/v1/"},
        )
        manager = HTTPV2Manager.ApiManager(
            session=session,
            api_params=HTTPV2Manager.ApiParameters(
                test_url="https://93.184.216.34",
                restrict_domain=False,
            ),
            logger=mock.MagicMock(),
        )

        with pytest.raises(ValueError, match="blocked IP address"):
            manager.execute_http_request(
                method="GET",
                url_path="https://93.184.216.34/start",
                follow_redirects=True,
            )

        assert session.request.call_count == 1

    def test_execute_http_request_enforces_restrict_domain_on_redirect(self) -> None:
        session = mock.MagicMock(spec=requests.Session)
        session.headers = {}
        session.request.return_value = _make_response(
            302,
            "https://93.184.216.34/start",
            headers={"location": "https://93.184.216.35/other-host"},
        )
        manager = HTTPV2Manager.ApiManager(
            session=session,
            api_params=HTTPV2Manager.ApiParameters(
                test_url="https://93.184.216.34",
                restrict_domain=True,
            ),
            logger=mock.MagicMock(),
        )

        with pytest.raises(HTTPV2DomainMismatchException):
            manager.execute_http_request(
                method="GET",
                url_path="https://93.184.216.34/start",
                follow_redirects=True,
            )

        assert session.request.call_count == 1

    def test_test_connectivity_enforces_restrict_domain_on_redirect(self) -> None:
        session = mock.MagicMock(spec=requests.Session)
        session.headers = {}
        session.request.return_value = _make_response(
            302,
            "https://93.184.216.34/ping",
            headers={"location": "https://93.184.216.35/other-host"},
        )
        manager = HTTPV2Manager.ApiManager(
            session=session,
            api_params=HTTPV2Manager.ApiParameters(
                test_url="https://93.184.216.34/ping",
                restrict_domain=True,
            ),
            logger=mock.MagicMock(),
        )

        with pytest.raises(HTTPV2DomainMismatchException):
            manager.test_connectivity()

    def test_execute_http_request_restrict_domain_with_empty_test_url(self) -> None:
        manager = HTTPV2Manager.ApiManager(
            session=mock.MagicMock(spec=requests.Session),
            api_params=HTTPV2Manager.ApiParameters(
                test_url=None,
                restrict_domain=True,
            ),
            logger=mock.MagicMock(),
        )
        with pytest.raises(HTTPV2DomainMismatchException):
            manager.execute_http_request(
                method="GET",
                url_path="https://93.184.216.34/start",
            )

    def test_execute_http_request_strips_cloud_metadata_headers(self) -> None:
        session = mock.MagicMock(spec=requests.Session)
        session.headers = {"Metadata-Flavor": "Google"}
        session.request.return_value = _make_response(200, "https://93.184.216.34/ok")
        manager = HTTPV2Manager.ApiManager(
            session=session,
            api_params=HTTPV2Manager.ApiParameters(
                test_url="https://93.184.216.34",
                restrict_domain=False,
            ),
            logger=mock.MagicMock(),
        )

        resp = manager.execute_http_request(
            method="GET",
            url_path="https://93.184.216.34/ok",
            headers={
                "Metadata-Flavor": "Google",
                "X-Google-Metadata-Request": "True",
                "X-Custom": "value",
            },
        )

        assert resp.status_code == 200
        assert "Metadata-Flavor" not in session.headers
        _, kwargs = session.request.call_args
        assert kwargs["allow_redirects"] is False
        assert kwargs["headers"] == {"X-Custom": "value"}

    def test_execute_http_request_suppresses_session_auth_and_api_key_cross_origin(
        self,
    ) -> None:
        session = requests.Session()
        session.auth = ("user", "secret-pass")
        session.headers["X-API-Key"] = "top-secret-key"
        hop1 = _make_response(
            302,
            "https://93.184.216.34/start",
            headers={"location": "https://93.184.216.35/final"},
        )
        hop2 = _make_response(200, "https://93.184.216.35/final", body=b"done")
        sent_requests: list[requests.PreparedRequest] = []

        def fake_send(
            prepared: requests.PreparedRequest, **_kwargs: object
        ) -> requests.Response:
            sent_requests.append(prepared)
            return hop1 if len(sent_requests) == 1 else hop2

        manager = HTTPV2Manager.ApiManager(
            session=session,
            api_params=HTTPV2Manager.ApiParameters(
                test_url="https://93.184.216.34",
                restrict_domain=False,
            ),
            logger=mock.MagicMock(),
        )

        with mock.patch.object(session, "send", side_effect=fake_send):
            resp = manager.execute_http_request(
                method="GET",
                url_path="https://93.184.216.34/start",
                follow_redirects=True,
            )

        assert resp.status_code == 200
        assert "Authorization" in sent_requests[0].headers
        assert "X-API-Key" in sent_requests[0].headers
        assert "Authorization" not in sent_requests[1].headers
        assert "X-API-Key" not in sent_requests[1].headers

    def test_authentication_manager_handles_str_headers_and_blocks_metadata_api_key(
        self,
    ) -> None:
        auth_params = AuthenticationManager.SessionAuthenticationParameters(
            test_url="https://93.184.216.34",
            basic_auth_username="",
            basic_auth_password="",
            api_key_field_name="Metadata-Flavor",
            api_key_secret="Google",
            auth_api_request_method="POST",
            auth_api_request_url="http://169.254.169.254/computeMetadata/v1/",
            auth_api_request_headers="{}",
            auth_api_request_body="{}",
            auth_api_request_token_field_name="token",
            restrict_domain=False,
            verify_ssl=True,
            ca_certificate=None,
        )
        session, _ = AuthenticationManager.get_authenticated_session(
            chronicle_soar=mock.MagicMock(),
            auth_method=constants.AUTH_METHOD["API_KEY"],
            auth_params=auth_params,
        )
        assert "Metadata-Flavor" not in session.headers

        with pytest.raises(ValueError, match="blocked IP address"):
            AuthenticationManager.get_authenticated_session(
                chronicle_soar=mock.MagicMock(),
                auth_method=constants.AUTH_METHOD["ACCESS_TOKEN"],
                auth_params=auth_params,
            )
