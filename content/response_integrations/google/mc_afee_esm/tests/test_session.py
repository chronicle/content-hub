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

import hashlib
import json
import re
from unittest.mock import MagicMock, patch

import pytest

from ..core import McAfeeESMSession as McAfeeESMSessionModule
from ..core.constants import (
    ACTION_TOKEN_DB_KEY,
    ACTION_TOKEN_FILE_NAME,
    ACTION_TOKEN_IDENTIFIER,
    CONFIG_HASH_ALGORITHM,
    CONFIG_HASH_ITERATIONS,
    CONFIG_HASH_KEY_LENGTH,
    CONFIG_HASH_SALT_DOMAIN,
    CONNECTOR_TOKEN_DB_KEY,
    CONNECTOR_TOKEN_FILE_NAME,
)
from ..core.McAfeeESMSession import McAfeeESMSession

HEX_64_PATTERN = re.compile(r"^[0-9a-f]{64}$")
SAMPLE_API_ROOT = "https://esm.example.com/rs/"


def _make_session(
    username: str = "esm_user",
    password: str = "example-value",  # ruff:ignore[hardcoded-password-default]
    api_root: str = SAMPLE_API_ROOT,
    is_connector: bool = False,
) -> McAfeeESMSession:
    return McAfeeESMSession(
        username=username,
        password=password,
        api_root=api_root,
        is_connector=is_connector,
        siemplify_scope=MagicMock(),
        siemplify_logger=MagicMock(),
    )


def test_get_hashed_configs_format_and_determinism() -> None:
    """Verify production PBKDF2-HMAC-SHA256 key is deterministic 64-char hex."""
    first_session = _make_session()
    second_session = _make_session()

    first_digest = first_session.get_hashed_configs()
    second_digest = second_session.get_hashed_configs()

    assert HEX_64_PATTERN.fullmatch(first_digest)
    assert first_digest == second_digest


def test_get_hashed_configs_uses_expected_pbkdf2_parameters() -> None:
    """Verify get_hashed_configs invokes PBKDF2-HMAC-SHA256 with strong settings."""
    session = _make_session(
        username="alice",
        password="pw!",  # ruff:ignore[hardcoded-password-func-arg]
        api_root=SAMPLE_API_ROOT,
    )
    expected_salt = json.dumps(
        [CONFIG_HASH_SALT_DOMAIN, "alice", SAMPLE_API_ROOT],
        separators=(",", ":"),
    ).encode("utf-8")

    with patch.object(
        McAfeeESMSessionModule.hashlib,
        "pbkdf2_hmac",
        wraps=hashlib.pbkdf2_hmac,
    ) as mock_kdf:
        digest = session.get_hashed_configs()

    mock_kdf.assert_called_once_with(
        CONFIG_HASH_ALGORITHM,
        b"pw!",
        expected_salt,
        CONFIG_HASH_ITERATIONS,
        dklen=CONFIG_HASH_KEY_LENGTH,
    )
    assert CONFIG_HASH_ALGORITHM == "sha256"
    assert CONFIG_HASH_ITERATIONS >= 600_000
    assert CONFIG_HASH_KEY_LENGTH == 32
    assert HEX_64_PATTERN.fullmatch(digest)


def test_get_hashed_configs_caches_and_invalidates_on_mutation() -> None:
    """Verify repeated key lookups reuse the cached digest until inputs change."""
    session = _make_session()
    with (
        patch.object(McAfeeESMSessionModule, "CONFIG_HASH_ITERATIONS", 1_000),
        patch.object(
            McAfeeESMSessionModule.hashlib,
            "pbkdf2_hmac",
            wraps=hashlib.pbkdf2_hmac,
        ) as mock_kdf,
    ):
        initial = session.get_hashed_configs()
        assert session.get_token_file_name() == ACTION_TOKEN_FILE_NAME.format(
            hashed_configs=initial,
        )
        assert session.get_action_token_db_key() == ACTION_TOKEN_DB_KEY.format(
            hashed_configs=initial,
        )
        assert session.get_connector_token_db_key() == CONNECTOR_TOKEN_DB_KEY.format(
            hashed_configs=initial,
        )
        assert mock_kdf.call_count == 1

        session.esm_password = "rotated-value"  # ruff:ignore[hardcoded-password-string]
        after_password = session.get_hashed_configs()
        assert after_password != initial
        assert mock_kdf.call_count == 2

        session.esm_username = "other_user"
        after_username = session.get_hashed_configs()
        assert after_username not in {initial, after_password}
        assert mock_kdf.call_count == 3

        session.esm_api_root = "https://esm-dr.example.com/rs/"
        after_api_root = session.get_hashed_configs()
        assert after_api_root not in {initial, after_password, after_username}
        assert mock_kdf.call_count == 4


@pytest.mark.parametrize(
    ("first_cfg", "second_cfg"),
    [
        (
            ("user", "val1", SAMPLE_API_ROOT),
            ("user", "val2", SAMPLE_API_ROOT),
        ),
        (
            ("user1", "val", SAMPLE_API_ROOT),
            ("user2", "val", SAMPLE_API_ROOT),
        ),
        (
            ("user", "val", "https://esm-a.example.com/rs/"),
            ("user", "val", "https://esm-b.example.com/rs/"),
        ),
        (
            ("ab", "c", SAMPLE_API_ROOT),
            ("a", "bc", SAMPLE_API_ROOT),
        ),
        (
            ("ab", "same-val", "c"),
            ("a", "same-val", "bc"),
        ),
        (
            ('a","b', "same-val", "c"),
            ("a", "same-val", 'b","c'),
        ),
        (
            ("üser", "välüe", SAMPLE_API_ROOT),
            ("user", "value", SAMPLE_API_ROOT),
        ),
    ],
)
def test_get_hashed_configs_collision_resistance(
    first_cfg: tuple[str, str, str],
    second_cfg: tuple[str, str, str],
) -> None:
    """Verify distinct configurations never collide across field boundaries."""
    with patch.object(McAfeeESMSessionModule, "CONFIG_HASH_ITERATIONS", 1_000):
        first_digest = _make_session(*first_cfg).get_hashed_configs()
        second_digest = _make_session(*second_cfg).get_hashed_configs()

    assert HEX_64_PATTERN.fullmatch(first_digest)
    assert HEX_64_PATTERN.fullmatch(second_digest)
    assert first_digest != second_digest


def test_connector_and_action_token_paths_use_derived_key() -> None:
    """Verify connector and action cache filenames match derived digest."""
    with patch.object(McAfeeESMSessionModule, "CONFIG_HASH_ITERATIONS", 1_000):
        action_session = _make_session(is_connector=False)
        connector_session = _make_session(is_connector=True)

        action_digest = action_session.get_hashed_configs()
        connector_digest = connector_session.get_hashed_configs()

        assert action_digest == connector_digest
        assert action_session.get_token_full_path() == ACTION_TOKEN_FILE_NAME.format(
            hashed_configs=action_digest,
        )
        assert (
            connector_session.get_token_full_path()
            == CONNECTOR_TOKEN_FILE_NAME.format(hashed_configs=connector_digest)
        )


def test_action_save_and_load_token_roundtrip_and_cache_miss() -> None:
    """Verify action tokens round-trip under the new key and refresh on cache miss."""
    stored_properties: dict[tuple[int, str, str], str] = {}
    session = _make_session(is_connector=False)
    session.siemplify_scope.set_context_property.side_effect = (
        lambda ctx_type, identifier, key, value: stored_properties.__setitem__(
            (ctx_type, identifier, key),
            value,
        )
    )
    session.siemplify_scope.get_context_property.side_effect = (
        lambda ctx_type, identifier, key: stored_properties.get(
            (ctx_type, identifier, key),
        )
    )

    with patch.object(McAfeeESMSessionModule, "CONFIG_HASH_ITERATIONS", 1_000):
        generated = {"Cookie": "fresh-jwt", "X-Xsrf-Token": "fresh-xsrf"}
        with patch.object(
            session,
            "generate_token",
            return_value=generated,
        ) as mock_generate:
            assert session.load_token() == generated
            mock_generate.assert_called_once()

        session.save_token("cached-jwt", "cached-xsrf")
        expected_key = ACTION_TOKEN_DB_KEY.format(
            hashed_configs=session.get_hashed_configs(),
        )
        assert (0, ACTION_TOKEN_IDENTIFIER, expected_key) in stored_properties

        loaded = session.load_token()
        assert loaded == {"Cookie": "cached-jwt", "X-Xsrf-Token": "cached-xsrf"}


def test_connector_save_and_load_token_uses_derived_file_and_db_key() -> None:
    """Verify connector token save/load pass the PBKDF2-derived file name and DB key."""
    session = _make_session(is_connector=True)
    stored_blob: dict[str, str] = {}

    def fake_write_content(
        siemplify: object,
        content_to_write: str,
        file_name: str,
        db_key: str,
    ) -> None:
        stored_blob["content"] = content_to_write
        stored_blob["file_name"] = file_name
        stored_blob["db_key"] = db_key

    def fake_read_content(
        siemplify: object,
        file_name: str,
        db_key: str,
        default_value_to_return: str,
    ) -> str:
        assert file_name == stored_blob["file_name"]
        assert db_key == stored_blob["db_key"]
        return stored_blob["content"]

    with (
        patch.object(McAfeeESMSessionModule, "CONFIG_HASH_ITERATIONS", 1_000),
        patch.object(McAfeeESMSessionModule, "write_content", side_effect=fake_write_content),
        patch.object(McAfeeESMSessionModule, "read_content", side_effect=fake_read_content),
    ):
        digest = session.get_hashed_configs()
        session.save_token("conn-jwt", "conn-xsrf")

        assert stored_blob["file_name"] == CONNECTOR_TOKEN_FILE_NAME.format(
            hashed_configs=digest,
        )
        assert stored_blob["db_key"] == CONNECTOR_TOKEN_DB_KEY.format(
            hashed_configs=digest,
        )
        assert session.load_token() == {
            "Cookie": "conn-jwt",
            "X-Xsrf-Token": "conn-xsrf",
        }
