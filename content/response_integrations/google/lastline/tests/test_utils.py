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

import re

import pytest

from ..core.exceptions import LastlineInvalidParamException
from ..core.utils import get_file_hash, is_valid_md5, is_valid_sh1

VALID_MD5 = "d41d8cd98f00b204e9800998ecf8427e"
VALID_SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
INVALID_HASH_MESSAGE = "Invalid 'submission name' parameter was provided!"

# Non-ASCII decimal digits. Python's "\d" matches them in str patterns.
NON_ASCII_DIGITS = (
    "\uff19",  # FULLWIDTH DIGIT NINE
    "\u0669",  # ARABIC-INDIC DIGIT NINE
    "\u096f",  # DEVANAGARI DIGIT NINE
    "\U0001d7d7",  # MATHEMATICAL BOLD DIGIT NINE
)


def _replace_last_char(value: str, char: str) -> str:
    return f"{value[:-1]}{char}"


@pytest.mark.parametrize(
    "file_hash",
    [VALID_SHA1, VALID_SHA1.upper(), "0123456789abcdefABCDEF0123456789abcdef01"],
)
def test_is_valid_sh1_accepts_ascii_hex(file_hash: str) -> None:
    """Verify 40-character ASCII hex strings are valid SHA1 hashes in any letter case."""
    assert is_valid_sh1(file_hash) is True
    assert is_valid_md5(file_hash) is False


@pytest.mark.parametrize(
    "file_hash",
    [VALID_MD5, VALID_MD5.upper(), "0123456789abcdefABCDEF0123456789"],
)
def test_is_valid_md5_accepts_ascii_hex(file_hash: str) -> None:
    """Verify 32-character ASCII hex strings are valid MD5 hashes in any letter case."""
    assert is_valid_md5(file_hash) is True
    assert is_valid_sh1(file_hash) is False


@pytest.mark.parametrize(
    "file_hash",
    [
        None,
        "",
        VALID_MD5[:-1],
        f"{VALID_MD5}0",
        VALID_SHA1[:-1],
        f"{VALID_SHA1}0",
        _replace_last_char(VALID_MD5, "g"),
        _replace_last_char(VALID_SHA1, "Z"),
        _replace_last_char(VALID_SHA1, "-"),
        f" {VALID_MD5[1:]}",
        f"{VALID_SHA1[:-1]}\n",
    ],
)
def test_hash_validators_reject_malformed_values(file_hash: str | None) -> None:
    """Verify wrong lengths, non-hex characters, and whitespace are rejected."""
    assert is_valid_sh1(file_hash) is False
    assert is_valid_md5(file_hash) is False


@pytest.mark.parametrize("digit", NON_ASCII_DIGITS)
@pytest.mark.parametrize("valid_hash", [VALID_MD5, VALID_SHA1])
def test_hash_validators_reject_non_ascii_digits(valid_hash: str, digit: str) -> None:
    """Verify non-ASCII Unicode digits are rejected even at the expected hash length."""
    file_hash = _replace_last_char(valid_hash, digit)

    assert len(file_hash) == len(valid_hash)
    assert is_valid_sh1(file_hash) is False
    assert is_valid_md5(file_hash) is False


@pytest.mark.parametrize(
    ("file_hash", "expected"),
    [(VALID_SHA1, (VALID_SHA1, None)), (VALID_MD5, (None, VALID_MD5))],
)
def test_get_file_hash_returns_hash_by_type(
    file_hash: str,
    expected: tuple[str | None, str | None],
) -> None:
    """Verify valid hashes are returned in the SHA1 or MD5 position."""
    assert get_file_hash(file_hash) == expected


@pytest.mark.parametrize("valid_hash", [VALID_MD5, VALID_SHA1])
def test_get_file_hash_raises_for_non_ascii_digit_hash(valid_hash: str) -> None:
    """Verify hashes with non-ASCII digits raise the invalid parameter error."""
    file_hash = _replace_last_char(valid_hash, NON_ASCII_DIGITS[0])

    with pytest.raises(LastlineInvalidParamException, match=re.escape(INVALID_HASH_MESSAGE)):
        get_file_hash(file_hash)
