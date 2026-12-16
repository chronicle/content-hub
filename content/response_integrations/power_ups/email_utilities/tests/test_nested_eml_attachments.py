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

"""Tests for the extraction of nested (message/rfc822) e-mails.

All fixtures in this module are synthetic.
"""

from __future__ import annotations

import base64
import email
import email.policy
from typing import TYPE_CHECKING
from unittest.mock import MagicMock

import pytest

from ..core.EmailManager import EmailManager
from ..core.EmailParser import EmlParser

if TYPE_CHECKING:
    from email.message import Message

    from TIPCommon.types import SingleJson

NESTED_FILENAME = "nested.eml"

LONG_ENCODED_SUBJECT = b"Subject: =?UTF-8?q?_Example_Corp_-_Quarterly_Policy_Review_Campaign_-_Reminder__=0A?="
BRACKETED_MESSAGE_ID = (
    b"Message-ID: <[0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef-0123456789@mail.example.com]>"
)
LONG_DKIM_SIGNATURE = (
    b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=selector1; "
    b"h=From:Date:Subject:Message-ID:Content-Type:MIME-Version; "
    b"bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; "
    b"b=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
)

DECODED_LONG_SUBJECT = "Example Corp - Quarterly Policy Review Campaign - Reminder"

SHORT_SUBJECT = b"Subject: Password reset"
SHORT_MESSAGE_ID = b"Message-ID: <synthetic-id-0001@example.com>"
RAW_8BIT_SUBJECT = "Subject: R\u00e9initialisation du mot de passe".encode()

NESTED_COMMON_HEADERS = {
    "received",
    "subject",
    "message-id",
    "from",
    "to",
    "date",
    "mime-version",
    "content-type",
}

LONG_ENCODED_SUBJECT_CASE = pytest.param(
    [LONG_ENCODED_SUBJECT, SHORT_MESSAGE_ID],
    LONG_ENCODED_SUBJECT,
    id="long_encoded_subject",
)
BRACKETED_MESSAGE_ID_CASE = pytest.param(
    [SHORT_SUBJECT, BRACKETED_MESSAGE_ID],
    BRACKETED_MESSAGE_ID,
    id="bracketed_message_id",
)
LONG_DKIM_SIGNATURE_CASE = pytest.param(
    [SHORT_SUBJECT, SHORT_MESSAGE_ID, LONG_DKIM_SIGNATURE],
    LONG_DKIM_SIGNATURE,
    id="long_dkim_signature",
)


def build_nested_eml(extra_headers: list[bytes]) -> bytes:
    """Build a synthetic e-mail which is attached to another e-mail.

    Args:
        extra_headers: Raw header lines to add to the nested e-mail.

    Returns:
        The raw nested e-mail, using LF line endings.
    """
    return b"\n".join([
        b"Received: from a.example.com by b.example.com; Wed, 2 Dec 2026 10:00:00 +0000",
        *extra_headers,
        b"From: Sender <sender@example.com>",
        b"To: victim@example.com",
        b"Date: Wed, 2 Dec 2026 10:00:00 +0000",
        b"MIME-Version: 1.0",
        b'Content-Type: text/plain; charset="utf-8"',
        b"",
        b"nested body",
    ])


def build_outer_eml(nested_eml: bytes) -> bytes:
    """Build a synthetic e-mail which carries a message/rfc822 attachment.

    Args:
        nested_eml: The raw nested e-mail, using LF line endings.

    Returns:
        The raw outer e-mail, using CRLF line endings.
    """
    lines = [
        b"From: reporter@example.com",
        b"To: soc@example.com",
        b"Subject: Phishing report",
        b"MIME-Version: 1.0",
        b'Content-Type: multipart/mixed; boundary="BOUNDARY"',
        b"",
        b"--BOUNDARY",
        b"Content-Type: text/plain",
        b"",
        b"see attached",
        b"--BOUNDARY",
        b"Content-Type: message/rfc822",
        b'Content-Disposition: attachment; filename="' + NESTED_FILENAME.encode() + b'"',
        b"",
        *nested_eml.split(b"\n"),
        b"--BOUNDARY--",
        b"",
    ]
    return b"\r\n".join(lines)


def get_rfc822_part(outer_eml: bytes, policy: email.policy.Policy) -> Message:
    """Get the message/rfc822 part of a raw e-mail.

    Args:
        outer_eml: The raw outer e-mail.
        policy: The policy to parse the e-mail with.

    Returns:
        The message/rfc822 part.
    """
    msg = email.message_from_bytes(outer_eml, policy=policy)
    return next(part for part in msg.walk() if part.get_content_type() == "message/rfc822")


def parse_with_email_manager(eml: bytes) -> SingleJson:
    """Parse a raw e-mail with the EmailManager.

    Args:
        eml: The raw e-mail.

    Returns:
        The parsed e-mail.
    """
    manager = EmailManager(siemplify=MagicMock(), logger=MagicMock(), custom_regex={})
    return manager.parse_email("outer.eml", eml)


@pytest.mark.parametrize(
    ("extra_headers", "long_header_line"),
    [LONG_ENCODED_SUBJECT_CASE, BRACKETED_MESSAGE_ID_CASE, LONG_DKIM_SIGNATURE_CASE],
)
def test_email_manager_nested_eml_keeps_original_headers(
    extra_headers: list[bytes],
    long_header_line: bytes,
) -> None:
    """Test EmailManager extracts a nested e-mail without rewriting its headers."""
    nested_eml = build_nested_eml(extra_headers)

    result = parse_with_email_manager(build_outer_eml(nested_eml))

    [attachment] = result["attachments"]
    attachment_data = base64.b64decode(attachment["raw"])
    assert attachment["filename"] == NESTED_FILENAME
    assert long_header_line in attachment_data.split(b"\n")
    assert attachment_data == nested_eml

    [nested_email] = [
        attached_email
        for attached_email in result["attached_emails"]
        if attached_email["source_file"] == NESTED_FILENAME
    ]
    long_header_name, long_header_value = long_header_line.decode().split(": ", 1)
    nested_headers = nested_email["header"]["header"]
    assert set(nested_headers) == NESTED_COMMON_HEADERS | {long_header_name.lower()}
    assert nested_headers["content-type"] == ['text/plain; charset="utf-8"']
    assert nested_email["header"]["from"] == "sender@example.com"
    assert nested_email["header"]["to"] == ["victim@example.com"]
    if long_header_line == LONG_ENCODED_SUBJECT:
        assert nested_email["header"]["subject"].strip() == DECODED_LONG_SUBJECT
    else:
        assert nested_headers[long_header_name.lower()] == [long_header_value]


@pytest.mark.parametrize(
    ("extra_headers", "long_header_line"),
    [LONG_ENCODED_SUBJECT_CASE, BRACKETED_MESSAGE_ID_CASE, LONG_DKIM_SIGNATURE_CASE],
)
def test_eml_parser_nested_eml_keeps_original_headers(
    extra_headers: list[bytes],
    long_header_line: bytes,
) -> None:
    """Test EmlParser extracts a nested e-mail without rewriting its headers."""
    nested_eml = build_nested_eml(extra_headers)

    parsed = EmlParser(include_attachment_data=True).decode_email_bytes(
        build_outer_eml(nested_eml),
    )

    [attachment] = parsed["attachment"]
    attachment_data = base64.b64decode(attachment["raw"])
    assert attachment["filename"] == NESTED_FILENAME
    assert long_header_line in attachment_data.split(b"\n")
    assert attachment_data == nested_eml

    nested_email = EmlParser().decode_email_bytes(attachment_data)
    long_header_name, long_header_value = long_header_line.decode().split(": ", 1)
    nested_headers = nested_email["header"]["header"]
    assert set(nested_headers) == NESTED_COMMON_HEADERS | {long_header_name.lower()}
    assert nested_email["header"]["from"] == "sender@example.com"
    assert nested_email["header"]["to"] == ["victim@example.com"]
    assert nested_headers["content-type"] == ['text/plain; charset="utf-8"']
    if long_header_line == LONG_ENCODED_SUBJECT:
        assert nested_email["header"]["subject"].strip() == DECODED_LONG_SUBJECT
    else:
        assert nested_headers[long_header_name.lower()] == [long_header_value]


@pytest.mark.parametrize(
    ("extra_headers", "long_header_line"),
    [LONG_ENCODED_SUBJECT_CASE, BRACKETED_MESSAGE_ID_CASE, LONG_DKIM_SIGNATURE_CASE],
)
@pytest.mark.parametrize(
    "policy",
    [
        pytest.param(email.policy.default, id="default_policy"),
        pytest.param(email.policy.compat32, id="compat32_policy"),
    ],
)
def test_eml_parser_prepare_attachment_keeps_original_headers(
    policy: email.policy.Policy,
    extra_headers: list[bytes],
    long_header_line: bytes,
) -> None:
    """Test EmlParser serializes a message/rfc822 part without refolding its headers."""
    nested_eml = build_nested_eml(extra_headers)
    rfc822_part = get_rfc822_part(build_outer_eml(nested_eml), policy)

    attachments = EmlParser(
        include_attachment_data=True,
        policy=policy,
    ).prepare_multipart_part_attachment(rfc822_part)

    [attachment] = attachments.values()
    attachment_data = base64.b64decode(attachment["raw"])
    assert attachment["filename"] == NESTED_FILENAME
    assert attachment["size"] == len(nested_eml)
    assert long_header_line in attachment_data.split(b"\n")
    assert attachment_data == nested_eml


def test_eml_parser_prepare_attachment_keeps_raw_8bit_headers_with_compat32_policy() -> None:
    """Test EmlParser keeps unencoded non-ASCII headers of a compat32 message/rfc822 part."""
    nested_eml = build_nested_eml([RAW_8BIT_SUBJECT, SHORT_MESSAGE_ID])
    rfc822_part = get_rfc822_part(build_outer_eml(nested_eml), email.policy.compat32)

    attachments = EmlParser(
        include_attachment_data=True,
        policy=email.policy.compat32,
    ).prepare_multipart_part_attachment(rfc822_part)

    [attachment] = attachments.values()
    attachment_data = base64.b64decode(attachment["raw"])
    assert RAW_8BIT_SUBJECT in attachment_data.split(b"\n")
    assert attachment_data == nested_eml
