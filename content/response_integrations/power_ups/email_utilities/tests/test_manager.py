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

import base64
import copy
import struct
from email import message_from_bytes
from unittest.mock import MagicMock

import pytest

from ..actions.ParseBase64Email import body as parse_base64_body
from ..core import EmailParserRegex
from ..core.EmailManager import EmailBody, EmailManager, EmailUtils
from ..core.EmailParser import EmlParser
from ..core.EmailUtilitiesManager import (
    fix_malformed_eml_content,
    fix_malformed_msg_content,
)
from .common import SAMPLE_EMAIL_WITH_ENTITIES

EDGE_CASE_EMAIL = b"""From: sender@example.com
To: recipient@example.com
Subject: Test Edge Case
Message-ID: <[bdef3479a5a642f28f71ce85c707eaa8-...@microsoft.com]>

This is the body of the email.
"""

COMMON_CASE_EMAIL = b"""From: sender@example.com
To: recipient@example.com
Subject: Valid Email
Message-ID: <valid-id@example.com>

This is a valid email body.
"""

SURROGATE_EMAIL = (
    "From: sender@example.com\n"
    "To: recipient@example.com\n"
    "Subject: Test Surrogate Edge Case\n"
    "Message-ID: <surrogate-id@example.com>\n"
    "Content-Type: text/plain; charset=utf-8\n"
    "\n"
    "This is the body with surrogate \ud800 and \udcff test.\n"
).encode("utf-8", errors="surrogatepass")


def test_msg_parsing_edge_case() -> None:
    """Test parsing of an email with a malformed Message-ID header."""
    result = EmailManager(
        siemplify=MagicMock(),
        logger=MagicMock(),
        custom_regex={},
    ).parse_email("sample.eml", EDGE_CASE_EMAIL)

    assert result is not None
    assert "result" in result

    headers = result["result"]["header"]
    assert headers["subject"] == "Test Edge Case"
    assert headers["from"] == "sender@example.com"
    assert headers["to"] == ["recipient@example.com"]


def test_msg_parsing_common_case() -> None:
    """Test parsing of a standard email with valid headers."""
    result = EmailManager(
        siemplify=MagicMock(),
        logger=MagicMock(),
        custom_regex={},
    ).parse_email("sample.eml", COMMON_CASE_EMAIL)

    assert result is not None
    assert "result" in result

    headers = result["result"]["header"]
    assert headers["subject"] == "Valid Email"
    assert headers["from"] == "sender@example.com"
    assert headers["to"] == ["recipient@example.com"]


def test_msg_parsing_surrogate_characters() -> None:
    """Test parsing of an email containing surrogate characters."""
    result = EmailManager(
        siemplify=MagicMock(),
        logger=MagicMock(),
        custom_regex={},
    ).parse_email("sample.eml", SURROGATE_EMAIL)

    assert result is not None
    assert "result" in result
    assert "body" in result["result"]
    assert len(result["result"]["body"]) > 0
    assert "hash" in result["result"]["body"][0]
    assert len(result["result"]["body"][0]["hash"]) == 64


def test_email_body_hash_with_surrogates() -> None:
    """Test EmailBody.body handles surrogate characters without UnicodeEncodeError."""
    body_handler = EmailBody(logger=MagicMock(), email_utils=EmailUtils({}))
    surrogate_text = "Message with lone surrogate \ud800 and \udcff content."
    result = body_handler.body(surrogate_text, "text/plain")

    assert result["content"] == surrogate_text
    assert result["content_type"] == "text/plain"
    assert len(result["hash"]) == 64


def test_eml_parser_wrap_hash_sha256_with_surrogates() -> None:
    """Test EmlParser.wrap_hash_sha256 handles surrogate characters without error."""
    surrogate_text = "String with surrogate \ud800\udcff"
    hash_output = EmlParser.wrap_hash_sha256(surrogate_text)

    assert isinstance(hash_output, str)
    assert len(hash_output) == 64


def test_eml_parser_decode_email_bytes_with_surrogates() -> None:
    """Test EmlParser.decode_email_bytes handles surrogate characters in body."""
    parser = EmlParser(include_raw_body=True)
    parsed = parser.decode_email_bytes(SURROGATE_EMAIL)

    assert parsed is not None
    assert "body" in parsed
    assert len(parsed["body"]) > 0
    first_body = parsed["body"][0]
    assert "hash" in first_body
    assert len(first_body["hash"]) == 64


def test_parse_base64_email_body_with_surrogates() -> None:
    """Test ParseBase64Email.body handles surrogate characters properly."""
    surrogate_text = "Base64 email body with \ud800 surrogate characters."
    result = parse_base64_body(surrogate_text, "text/plain")

    assert result["content"] == surrogate_text
    assert len(result["hash"]) == 64


def test_fix_malformed_eml_content_with_surrogates() -> None:
    """Test fix_malformed_eml_content handles surrogate bytes without error."""
    fixed = fix_malformed_eml_content(SURROGATE_EMAIL)

    assert isinstance(fixed, bytes)
    assert len(fixed) > 0


def test_mime_part_surrogate_encoding() -> None:
    """Test encoding MIME parts containing surrogate characters with surrogatepass."""

    msg = message_from_bytes(SURROGATE_EMAIL)
    encoded = base64.b64encode(
        msg.as_string().encode("utf-8", errors="surrogatepass"),
    ).decode("utf-8")

    assert isinstance(encoded, str)
    assert len(encoded) > 0


def test_fix_malformed_msg_content() -> None:
    """Test fix_malformed_msg_content fixes codepage 1200 to 1252 for ANSI strings."""
    tag = struct.pack("<HH", 0x0003, 0x3FFD)
    synthetic_msg = b"prefix" + tag + b"\x00\x00\x00\x00" + struct.pack("<I", 1200) + b"suffix"
    fixed = fix_malformed_msg_content(synthetic_msg)

    assert isinstance(fixed, bytes)
    expected = b"prefix" + tag + b"\x00\x00\x00\x00" + struct.pack("<I", 1252) + b"suffix"
    assert fixed == expected


@pytest.mark.parametrize(
    ("observed_types_param", "expected_created"),
    [
        (
            "URLs",
            [("https://security.microsoft.com/report", "DestinationURL")],
        ),
        (
            "Emails",
            [("support@srmbok.com", "USERUNIQNAME")],
        ),
        (
            "IPs",
            [("198.51.100.42", "ADDRESS")],
        ),
        (
            "Hashes",
            [
                (
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "FILEHASH",
                )
            ],
        ),
        (
            "URLs, Emails, and IPs",
            [
                ("198.51.100.42", "ADDRESS"),
                ("https://security.microsoft.com/report", "DestinationURL"),
                ("support@srmbok.com", "USERUNIQNAME"),
            ],
        ),
        (
            "URLs and Hashes",
            [
                ("https://security.microsoft.com/report", "DestinationURL"),
                (
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "FILEHASH",
                ),
            ],
        ),
        (
            "All",
            [
                ("198.51.100.42", "ADDRESS"),
                ("microsoft.com", "DOMAIN"),
                ("https://security.microsoft.com/report", "DestinationURL"),
                (
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "FILEHASH",
                ),
                ("support@srmbok.com", "USERUNIQNAME"),
            ],
        ),
    ],
)
def test_create_entities_observed_entity_types_filtering(
    observed_types_param: str,
    expected_created: list[tuple[str, str]],
) -> None:
    """Test EmailManager.create_entities filters observed entities using IOC_TYPES."""
    manager = EmailManager(
        siemplify=MagicMock(),
        logger=MagicMock(),
        custom_regex={},
    )
    manager.get_alert_entities = MagicMock(return_value=[])
    manager.create_entity_with_relation = MagicMock()

    manager.create_entities(
        create_base_entities=False,
        create_observed_entity_types=observed_types_param,
        exclude_regex=None,
        email=copy.deepcopy(SAMPLE_EMAIL_WITH_ENTITIES),
        fang_entities=False,
    )

    actual_created = sorted(
        (call.args[0], call.args[2])
        for call in manager.create_entity_with_relation.call_args_list
    )
    assert actual_created == sorted(expected_created)


@pytest.mark.parametrize(
    ("input_url", "expected_url"),
    [
        (
            "https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.com%2FTestPath%3FToken%3DAbC123",
            "https://example.com/TestPath?Token=AbC123",
        ),
        (
            "https://safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.com%2FCaseSensitive",
            "https://example.com/CaseSensitive",
        ),
        (
            "https://NAM12.SAFELINKS.PROTECTION.OUTLOOK.COM/?URL=https%3A%2F%2Fexample.com%2FPath",
            "https://example.com/Path",
        ),
        (
            "https://evil.example.net/safelinks.protection.outlook.com/?url=https%3A%2F%2Fbenign.example.com",
            "https://evil.example.net/safelinks.protection.outlook.com/?url=https%3A%2F%2Fbenign.example.com",
        ),
        (
            "https://evil.example.net/?q=safelinks.protection.outlook.com&url=https%3A%2F%2Fbenign.example.com",
            "https://evil.example.net/?q=safelinks.protection.outlook.com&url=https%3A%2F%2Fbenign.example.com",
        ),
        (
            "https://safelinks.protection.outlook.com.evil.net/?url=https%3A%2F%2Fbenign.example.com",
            "https://safelinks.protection.outlook.com.evil.net/?url=https%3A%2F%2Fbenign.example.com",
        ),
        (
            "https://not-safelinks.protection.outlook.com/?url=https%3A%2F%2Fbenign.example.com",
            "https://not-safelinks.protection.outlook.com/?url=https%3A%2F%2Fbenign.example.com",
        ),
        (
            "https://nam01.safelinks.protection.outlook.com/?data=abc",
            "https://nam01.safelinks.protection.outlook.com/?data=abc",
        ),
        (
            "https://[bad",
            "https://[bad",
        ),
    ],
)
def test_create_entities_safelinks_hostname_validation(
    input_url: str,
    expected_url: str,
) -> None:
    """Test SafeLinks decoding only triggers on genuine SafeLinks hostnames and preserves case."""
    manager = EmailManager(siemplify=MagicMock(), logger=MagicMock(), custom_regex={})
    manager.get_alert_entities = MagicMock(return_value=[])
    manager.get_alert_entity_identifiers_with_entity_type = MagicMock(return_value=[])
    manager.create_entity_with_relation = MagicMock()

    email_payload = copy.deepcopy(SAMPLE_EMAIL_WITH_ENTITIES)
    email_payload["body"] = [
        {
            "parsed_entities": [
                {
                    "entity_type": "DestinationURL",
                    "identifier": input_url,
                },
            ],
        },
    ]

    manager.create_entities(
        create_base_entities=False,
        create_observed_entity_types="URLs",
        exclude_regex=None,
        email=email_payload,
        fang_entities=True,
    )

    manager.create_entity_with_relation.assert_called_once()
    assert manager.create_entity_with_relation.call_args.args[0] == expected_url
    assert manager.create_entity_with_relation.call_args.args[2] == "DestinationURL"


def test_unused_url_regex_simple_removed() -> None:
    """Test unused ReDoS-vulnerable url_regex_simple is removed from EmailParserRegex."""
    assert not hasattr(EmailParserRegex, "url_regex_simple")


def test_decode_safelinks_url_empty_returns_input() -> None:
    """Test _decode_safelinks_url returns empty or None inputs unchanged."""
    assert EmailManager._decode_safelinks_url("") == ""
    assert EmailManager._decode_safelinks_url(None) is None  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "url",
    [
        "javascript://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbenign.example.com",
        "ftp://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbenign.example.com",
        r"https://evil.com\@nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbenign.example.com",
        "https://user:pass@nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbenign.example.com",
        "https://.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbenign.example.com",
        "https://nam01.safelinks.protection.outlook.com/?url=%20%20",
    ],
)
def test_decode_safelinks_url_rejects_hardened_edge_cases(url: str) -> None:
    """Test non-http(s) schemes, userinfo/backslashes, leading dots, and blank targets are not unwrapped."""
    assert EmailManager._decode_safelinks_url(url) == url
