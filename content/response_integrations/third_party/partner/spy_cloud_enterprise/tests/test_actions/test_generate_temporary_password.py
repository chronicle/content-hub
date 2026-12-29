"""Tests for the SpyCloud Enterprise Generate Temporary Password action.

The action replaces a single stored password on the Entra ID reset step, so the
decisive properties are that every run yields a different value, every value meets
Entra ID complexity rules, and the value never leaks into the output message.
"""

from __future__ import annotations

import string
from typing import Any
from unittest.mock import MagicMock, patch

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from spy_cloud_enterprise.actions import GenerateTemporaryPassword

PLACEHOLDER_UNSAFE = set("[]{}()\"'\\|, <>;:/`~")


def _make_siemplify(params: dict[str, Any] | None = None) -> tuple[MagicMock, list[dict[str, Any]]]:
    params = params or {}
    siemplify = MagicMock(name="SiemplifyAction")
    siemplify.case_id = "1234"
    siemplify.result = MagicMock(name="result")

    def _extract(param_name: str, default_value: Any = None, **_: Any) -> Any:
        return params.get(param_name, default_value)

    siemplify.extract_action_param.side_effect = _extract
    end_calls: list[dict[str, Any]] = []

    def _end(message: str = "", result_value: Any = None, execution_state: Any = None) -> None:
        end_calls.append({"message": message, "result_value": result_value, "status": execution_state})

    siemplify.end.side_effect = _end
    return siemplify, end_calls


def _run(siemplify: MagicMock) -> None:
    with patch("TIPCommon.base.action.base_action.create_soar_action", return_value=siemplify):
        GenerateTemporaryPassword.main()


def _json(siemplify: MagicMock) -> dict[str, Any]:
    return siemplify.result.add_result_json.call_args.args[0]


def _assert_complex(password: str) -> None:
    assert any(c in string.ascii_lowercase for c in password)
    assert any(c in string.ascii_uppercase for c in password)
    assert any(c in string.digits for c in password)
    assert any(c in GenerateTemporaryPassword.SYMBOLS for c in password)
    assert not PLACEHOLDER_UNSAFE & set(password)


class TestGeneratePassword:
    def test_every_password_meets_complexity_rules(self) -> None:
        for _ in range(500):
            password = GenerateTemporaryPassword.generate_password(12)
            assert len(password) == 12
            _assert_complex(password)

    def test_passwords_are_not_reused(self) -> None:
        passwords = {GenerateTemporaryPassword.generate_password(20) for _ in range(200)}
        assert len(passwords) == 200


class TestGenerateTemporaryPasswordAction:
    def test_default_length_and_json_result(self) -> None:
        siemplify, end_calls = _make_siemplify()

        _run(siemplify)

        payload = _json(siemplify)
        assert end_calls[0]["status"] == EXECUTION_STATE_COMPLETED
        assert end_calls[0]["result_value"] is True
        assert payload["length"] == 20
        assert len(payload["temporary_password"]) == 20
        _assert_complex(payload["temporary_password"])

    def test_password_never_in_output_message(self) -> None:
        siemplify, end_calls = _make_siemplify()

        _run(siemplify)

        assert _json(siemplify)["temporary_password"] not in end_calls[0]["message"]

    def test_custom_length(self) -> None:
        siemplify, _ = _make_siemplify({"Password Length": "32"})

        _run(siemplify)

        assert len(_json(siemplify)["temporary_password"]) == 32

    def test_length_below_minimum_fails(self) -> None:
        siemplify, end_calls = _make_siemplify({"Password Length": "8"})

        _run(siemplify)

        assert end_calls[0]["status"] == EXECUTION_STATE_FAILED
        assert "Password Length" in end_calls[0]["message"]

    def test_non_numeric_length_fails(self) -> None:
        siemplify, end_calls = _make_siemplify({"Password Length": "long"})

        _run(siemplify)

        assert end_calls[0]["status"] == EXECUTION_STATE_FAILED
        assert end_calls[0]["result_value"] is False
