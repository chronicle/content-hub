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

from ..actions import GetURLData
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
            "http://[::169.254.169.254]/computeMetadata/v1/",
            "http://[::ffff:0:169.254.169.254]/computeMetadata/v1/",
            "http://[2002:a9fe:a9fe::1]/computeMetadata/v1/",
            "http://[64:ff9b::169.254.169.254]/computeMetadata/v1/",
            "http://[64:ff9b:1::169.254.169.254]/computeMetadata/v1/",
            "http://[2001:0000:4136:e378:8000:63bf:5601:5601]/computeMetadata/v1/",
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
            "http://localhost/admin",
            "http://sub.localhost/admin",
            "http://127.0.0.1:8080/admin",
            "http://[::1]:8080/admin",
            "http://[::ffff:127.0.0.1]/admin",
            "http://0.0.0.0/admin",
            "http://[::]/admin",
            "http://[fe80::1]/",
            "http://93.184.216.34/path\x00null",
            "http://93.184.216.34/path\x7fdel",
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

    def test_send_safe_request_rejects_non_mapping_headers(self) -> None:
        with pytest.raises(ValueError, match="Headers must be a mapping"):
            ssrf_protection.send_safe_request(
                "GET",
                "https://93.184.216.34/ok",
                headers=["not-a-dict"],
            )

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
        assert kwargs["timeout"] == ssrf_protection.DEFAULT_REQUEST_TIMEOUT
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

    def test_send_safe_request_follow_redirects_false_returns_302(self) -> None:
        session = mock.MagicMock(spec=requests.Session)
        session.headers = {}
        session.request.return_value = _make_response(
            302,
            "https://93.184.216.34/start",
            headers={"location": "http://169.254.169.254/computeMetadata/v1/"},
        )

        resp = ssrf_protection.send_safe_request(
            "GET",
            "https://93.184.216.34/start",
            session=session,
            policy=ssrf_protection.RequestPolicy(follow_redirects=False),
        )

        assert resp.status_code == 302
        assert session.request.call_count == 1

    def test_send_safe_request_exceeds_max_redirects(self) -> None:
        session = mock.MagicMock(spec=requests.Session)
        session.headers = {}
        session.request.return_value = _make_response(
            302,
            "https://93.184.216.34/loop",
            headers={"location": "https://93.184.216.34/loop"},
        )

        with pytest.raises(requests.TooManyRedirects):
            ssrf_protection.send_safe_request(
                "GET",
                "https://93.184.216.34/loop",
                session=session,
                policy=ssrf_protection.RequestPolicy(max_redirects=2),
            )

    def test_send_safe_request_post_to_get_and_head_303_semantics(self) -> None:
        session = mock.MagicMock(spec=requests.Session)
        session.headers = {}
        session.request.side_effect = [
            _make_response(
                302,
                "https://93.184.216.34/submit",
                headers={"location": "/done"},
            ),
            _make_response(200, "https://93.184.216.34/done", body=b"ok"),
        ]
        ssrf_protection.send_safe_request(
            "POST",
            "https://93.184.216.34/submit",
            session=session,
            json={"a": 1},
            headers={"Content-Type": "application/json", "X-Keep": "1"},
        )
        hop2_kwargs = session.request.call_args_list[1].kwargs
        assert hop2_kwargs["method"] == "GET"
        assert "json" not in hop2_kwargs
        assert "Content-Type" not in hop2_kwargs["headers"]

        session.request.reset_mock()
        session.request.side_effect = [
            _make_response(
                303,
                "https://93.184.216.34/head",
                headers={"location": "/head-final"},
            ),
            _make_response(200, "https://93.184.216.34/head-final"),
        ]
        ssrf_protection.send_safe_request(
            "HEAD",
            "https://93.184.216.34/head",
            session=session,
        )
        assert session.request.call_args_list[1].kwargs["method"] == "HEAD"

    def test_send_safe_request_suppresses_session_auth_and_custom_headers_cross_origin(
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

        with mock.patch.object(session, "send", side_effect=fake_send):
            resp = ssrf_protection.send_safe_request(
                "GET",
                "https://93.184.216.34/start",
                session=session,
            )

        assert resp.status_code == 200
        assert len(resp.history) == 1
        assert "Authorization" in sent_requests[0].headers
        assert "X-API-Key" in sent_requests[0].headers
        assert "Authorization" not in sent_requests[1].headers
        assert "X-API-Key" not in sent_requests[1].headers

    def test_get_url_data_scheme_prefix_regex(self) -> None:
        assert not GetURLData.SCHEME_PREFIX_RE.match("example.com/path?next=http://foo")
        assert not GetURLData.SCHEME_PREFIX_RE.match("169.254.169.254/computeMetadata/v1/")
        assert GetURLData.SCHEME_PREFIX_RE.match("file:///etc/passwd")
        assert GetURLData.SCHEME_PREFIX_RE.match("https://example.com/test")
