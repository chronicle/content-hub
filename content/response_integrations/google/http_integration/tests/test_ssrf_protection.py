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

from ..core import ssrf_protection


def _make_response(
    status_code: int = 200,
    url: str = "https://example.com/",
    headers: dict[str, str] | None = None,
    body: bytes = b"ok",
) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp.url = url
    resp.headers.update(headers or {})
    resp._content = body
    return resp


class TestSSRFProtection:
    @pytest.mark.parametrize(
        "url",
        [
            "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
            "http://169.254.170.2/v2/credentials",
            "http://100.100.100.200/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/computeMetadata/v1/",
            "http://[2002:a9fe:a9fe::1]/computeMetadata/v1/",
            "http://[64:ff9b::169.254.169.254]/computeMetadata/v1/",
            "http://169.254.169.254\\@93.184.216.34/computeMetadata/v1/",
            "http://2852039166/computeMetadata/v1/",
            "http://0251.0376.0251.0376/computeMetadata/v1/",
            "http://169.254.43518/computeMetadata/v1/",
            "http://0xa9fea9fe/computeMetadata/v1/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata.google.internal./computeMetadata/v1/",
            "http://sub.metadata.google.internal/computeMetadata/v1/",
            "http://metadata.goog/computeMetadata/v1/",
            "http://metadata/computeMetadata/v1/",
            "http://127.0.0.1:8080/admin",
            "http://[::1]:8080/admin",
            "http://[::ffff:127.0.0.1]/admin",
            "http://0.0.0.0/admin",
            "http://[::]/admin",
            "http://[fe80::1]/",
            "file:///etc/passwd",
            "ftp://example.com/resource",
            "gopher://127.0.0.1:6379/_INFO",
        ],
    )
    def test_validate_url_blocks_ssrf_targets(self, url: str) -> None:
        with pytest.raises(
            ValueError,
            match=r"blocked|Unsupported|valid|backslashes|control",
        ):
            ssrf_protection.validate_url(url)

    @pytest.mark.parametrize(
        "url",
        [
            "https://93.184.216.34/api",
            "http://10.0.0.5:8080/internal-api",
            "http://172.16.1.10/api",
            "https://192.168.1.50/api",
        ],
    )
    def test_validate_url_allows_public_and_rfc1918_targets(self, url: str) -> None:
        ssrf_protection.validate_url(url)

    def test_validate_url_blocks_dns_resolving_to_metadata_ip(self) -> None:
        fake_addr = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))
        ]
        with (
            mock.patch.object(socket, "getaddrinfo", return_value=fake_addr),
            pytest.raises(ValueError, match="blocked IP address"),
        ):
            ssrf_protection.validate_url("http://rebind.attacker.example/token")

    def test_sanitize_headers_strips_cloud_metadata_headers(self) -> None:
        headers = {
            "Metadata-Flavor": "Google",
            "x-google-metadata-request": "True",
            "X-Aws-Ec2-Metadata-Token": "secret",
            "Metadata": "true",
            "Authorization": "Bearer abc",
            "Content-Type": "application/json",
        }
        cleaned = ssrf_protection.sanitize_headers(headers)
        assert cleaned == {
            "Authorization": "Bearer abc",
            "Content-Type": "application/json",
        }

    def test_send_safe_request_strips_metadata_headers_and_disables_auto_redirect(
        self,
    ) -> None:
        session = mock.MagicMock(spec=requests.Session)
        session.headers = {"Metadata-Flavor": "Google", "User-Agent": "test"}
        session.request.return_value = _make_response(200, "https://93.184.216.34/ok")

        resp = ssrf_protection.send_safe_request(
            "GET",
            "https://93.184.216.34/ok",
            session=session,
            headers={"Metadata-Flavor": "Google", "X-Custom": "1"},
        )

        assert resp.status_code == 200
        assert "Metadata-Flavor" not in session.headers
        _, kwargs = session.request.call_args
        assert kwargs["allow_redirects"] is False
        assert kwargs["headers"] == {"X-Custom": "1"}

    def test_send_safe_request_blocks_redirect_to_metadata(self) -> None:
        session = mock.MagicMock(spec=requests.Session)
        session.headers = {}
        session.request.return_value = _make_response(
            302,
            "https://93.184.216.34/start",
            headers={
                "location": "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token"
            },
        )

        with pytest.raises(ValueError, match="blocked IP address"):
            ssrf_protection.send_safe_request(
                "GET",
                "https://93.184.216.34/start",
                session=session,
            )

        assert session.request.call_count == 1

    def test_send_safe_request_follows_safe_redirect_and_strips_cross_origin_auth(
        self,
    ) -> None:
        session = mock.MagicMock(spec=requests.Session)
        session.headers = {}
        hop1 = _make_response(
            302,
            "https://93.184.216.34/start",
            headers={"location": "https://93.184.216.35/final"},
        )
        hop2 = _make_response(200, "https://93.184.216.35/final", body=b"done")
        session.request.side_effect = [hop1, hop2]

        resp = ssrf_protection.send_safe_request(
            "GET",
            "https://93.184.216.34/start",
            session=session,
            headers={"Authorization": "Bearer secret", "X-Trace": "123"},
        )

        assert resp.status_code == 200
        assert len(resp.history) == 1
        assert resp.history[0].url == "https://93.184.216.34/start"
        second_call_kwargs = session.request.call_args_list[1].kwargs
        assert "Authorization" not in second_call_kwargs["headers"]
        assert second_call_kwargs["headers"] == {"X-Trace": "123"}
