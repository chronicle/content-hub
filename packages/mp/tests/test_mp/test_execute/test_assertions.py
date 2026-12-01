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

"""Unit tests for `mp.execute.assertions` (JSONPath, SecOps RawJson unpacking, declarative checks)."""

from __future__ import annotations

import json
from typing import Any

import pydantic
import pytest

from mp.execute.assertions import (
    AssertionOutcome,
    AssertionSpec,
    JsonResultAssertion,
    evaluate_assertions,
    evaluate_jsonpath,
    parse_jsonpath,
)


def _secops_wrapped(payload: object) -> dict[str, Any]:
    return {"JsonResult": {"Title": "JsonResult", "RawJson": json.dumps(payload)}}


@pytest.mark.parametrize(
    ("expr", "expected"),
    [
        ("$", [{"a": {"b": [10, 20, 30]}, "spaced key": "ok", 'q"k': 7}]),
        ("$.a.b[0]", [10]),
        ("$.a.b[-1]", [30]),
        ("$.a.b[99]", []),
        ("$.a.b[*]", [10, 20, 30]),
        ("$.a.*", [[10, 20, 30]]),
        ("$['spaced key']", ["ok"]),
        ('$["q\\"k"]', [7]),
        ("$..b[1]", [20]),
        ("$..['spaced key']", ["ok"]),
    ],
)
def test_evaluate_jsonpath_operators(expr: str, expected: list[Any]) -> None:
    data: dict[str, Any] = {"a": {"b": [10, 20, 30]}, "spaced key": "ok", 'q"k': 7}
    assert evaluate_jsonpath(data, expr) == expected


@pytest.mark.parametrize(
    "bad_expr",
    ["", "a.b", "$.", "$..", "$[", "$[abc]", "$['unclosed", "$.[0]", "$..[0]", "$foo"],
)
def test_parse_jsonpath_rejects_invalid_syntax(bad_expr: str) -> None:
    with pytest.raises(ValueError, match="Invalid JSONPath"):
        parse_jsonpath(bad_expr)


def test_secops_raw_json_unpacking_supports_direct_and_envelope_paths() -> None:
    wrapped_list: dict[str, Any] = _secops_wrapped([
        {"Address": "8.8.8.8", "IPType": "IPV4"},
        {"Address": "2001:4860:4860::8888", "IPType": "IPV6"},
    ])
    assert evaluate_jsonpath(wrapped_list, "$[0].IPType") == ["IPV4"]
    assert evaluate_jsonpath(wrapped_list, "$[-1].Address") == ["2001:4860:4860::8888"]
    assert evaluate_jsonpath(wrapped_list, "$[*].IPType") == ["IPV4", "IPV6"]
    assert evaluate_jsonpath(wrapped_list, "$.JsonResult.RawJson[0].IPType") == ["IPV4"]
    assert evaluate_jsonpath(wrapped_list, "$.JsonResult.Title") == ["JsonResult"]
    assert evaluate_jsonpath(wrapped_list, "$..Address") == ["8.8.8.8", "2001:4860:4860::8888"]
    assert len(evaluate_jsonpath(wrapped_list, "$")[0]) == 2

    wrapped_obj: dict[str, Any] = _secops_wrapped({"domains": ["example.com"], "count": 1})
    assert evaluate_jsonpath(wrapped_obj, "$.domains[0]") == ["example.com"]
    assert evaluate_jsonpath(wrapped_obj, "$.missing") == []

    # Sibling EntityResults alongside JsonResult remains directly queryable, with nested RawJson unpacked.
    hybrid: dict[str, Any] = {
        "EntityResults": [{"Entity": "8.8.8.8", "EntityResult": {"RawJson": '{"score": 95}'}}],
        "JsonResult": {"Title": "JsonResult", "RawJson": '{"summary": "done"}'},
    }
    assert evaluate_jsonpath(hybrid, "$.EntityResults[0].Entity") == ["8.8.8.8"]
    assert evaluate_jsonpath(hybrid, "$.EntityResults[0].EntityResult.RawJson.score") == [95]
    assert evaluate_jsonpath(hybrid, "$.summary") == ["done"]

    # Non-JSON RawJson stays a string without raising.
    non_json: dict[str, Any] = {"JsonResult": {"Title": "JsonResult", "RawJson": "not-json"}}
    assert evaluate_jsonpath(non_json, "$") == ["not-json"]


def test_json_result_assertion_strict_equality_and_operators() -> None:
    doc: dict[str, Any] = {
        "status": "success",
        "result_json": _secops_wrapped({
            "flag_false": False,
            "flag_true": True,
            "zero": 0,
            "one": 1,
            "empty": "",
            "nullable": None,
            "score": 85.5,
            "tags": ["ipv4", "public"],
            "meta": {"region": "us-central1"},
        }),
    }
    spec: AssertionSpec = AssertionSpec.model_validate({
        "json_result": [
            {"path": "$.flag_false", "equals": False},
            {"path": "$.zero", "equals": 0},
            {"path": "$.empty", "equals": ""},
            {"path": "$.nullable", "equals": None},
            {"path": "$.missing", "exists": False},
            {"path": "$.score", "gt": 80, "gte": 85.5, "lt": 90, "lte": 85.5},
            {"path": "$.tags", "contains": "ipv4", "length": 2, "min_length": 1, "max_length": 5},
            {"path": "$.meta", "contains": "region", "length": 1},
            {"path": "$.meta.region", "regex": r"^us-[a-z0-9]+$"},
        ]
    })
    outcomes: list[AssertionOutcome] = evaluate_assertions(doc, spec)
    assert all(o.passed for o in outcomes), [o for o in outcomes if not o.passed]

    # Bool must never equal int (False != 0, True != 1), and numeric bounds must reject bool runtime values.
    bool_int_spec: AssertionSpec = AssertionSpec.model_validate({
        "json_result": [
            {"path": "$.flag_false", "equals": 0},
            {"path": "$.flag_true", "equals": 1},
            {"path": "$.flag_true", "gte": 1},
        ]
    })
    failed: list[AssertionOutcome] = [
        o for o in evaluate_assertions(doc, bool_int_spec) if o.name.startswith("json_result")
    ]
    assert len(failed) == 3
    assert all(not o.passed for o in failed)


def test_assertion_spec_validation_rejects_bad_rules_upfront() -> None:
    with pytest.raises(pydantic.ValidationError):
        JsonResultAssertion.model_validate({"path": "$.x"})
    with pytest.raises(pydantic.ValidationError):
        JsonResultAssertion.model_validate({"path": "$.x", "exists": False, "equals": 1})
    with pytest.raises(pydantic.ValidationError):
        JsonResultAssertion.model_validate({"path": "$.x", "gt": True})
    with pytest.raises(pydantic.ValidationError):
        JsonResultAssertion.model_validate({"path": "$.x", "min_length": -1})
    with pytest.raises(pydantic.ValidationError):
        JsonResultAssertion.model_validate({"path": "$.x", "regex": "[unclosed"})
    with pytest.raises(pydantic.ValidationError):
        JsonResultAssertion.model_validate({"path": "$.x", "exists": True, "extra_key": 1})
    with pytest.raises(pydantic.ValidationError):
        AssertionSpec.model_validate({"status": "success", "error_code": "ACTION_FAILED"})
    with pytest.raises(pydantic.ValidationError):
        AssertionSpec.model_validate({"output_regex": "[bad"})
    with pytest.raises(pydantic.ValidationError):
        AssertionSpec.model_validate({"unknown_field": True})


def test_error_code_defaults_status_and_ping_output_checks_message() -> None:
    err_spec: AssertionSpec = AssertionSpec.model_validate({"error_code": "INVALID_PARAMETER"})
    assert err_spec.status == "error"
    err_doc: dict[str, Any] = {"status": "error", "error": {"code": "INVALID_PARAMETER", "message": "Missing param"}}
    assert all(o.passed for o in evaluate_assertions(err_doc, err_spec))

    blocked_spec: AssertionSpec = AssertionSpec.model_validate({"error_code": "GUARDRAIL_BLOCKED"})
    assert blocked_spec.status == "blocked"

    ping_doc: dict[str, Any] = {"status": "success", "command": "execute_ping", "message": "Connection established"}
    ping_spec: AssertionSpec = AssertionSpec.model_validate({
        "output_contains": "established",
        "output_regex": r"^Connection",
    })
    assert all(o.passed for o in evaluate_assertions(ping_doc, ping_spec))


def test_result_value_includes_gcp_ide_hint_on_null() -> None:
    ide_doc: dict[str, Any] = {"status": "success", "engine": "ide", "result_value": None}
    spec: AssertionSpec = AssertionSpec.model_validate({"result_value": True})
    outcomes: list[AssertionOutcome] = evaluate_assertions(ide_doc, spec)
    rv: AssertionOutcome = next(o for o in outcomes if o.name == "result_value")
    assert not rv.passed
    assert "Google Cloud IDE" in rv.message

    live_doc: dict[str, Any] = {"status": "success", "engine": "live_case", "result_value": "true"}
    assert all(o.passed for o in evaluate_assertions(live_doc, spec))


def test_no_secret_leaks_detects_leaks_without_echoing_secret() -> None:
    credential_val: str = "dummy-credential-value-999"
    leaking_doc: dict[str, Any] = {
        "status": "success",
        "output": "ok",
        "debug_output": f"Authorization: Bearer {credential_val}",
        "result_json": {"safe": True},
    }
    spec: AssertionSpec = AssertionSpec()
    outcomes: list[AssertionOutcome] = evaluate_assertions(
        leaking_doc,
        spec,
        secret_params={"API Key": credential_val, "Short": "abc"},
    )
    leak_outcome: AssertionOutcome = next(o for o in outcomes if o.name == "no_secret_leaks")
    assert not leak_outcome.passed
    assert "API Key" in leak_outcome.message
    assert "debug_output" in leak_outcome.message
    assert credential_val not in leak_outcome.message

    # Clean document passes; opting out skips check.
    clean_doc: dict[str, Any] = {"status": "success", "output": "ok", "debug_output": "masked ***"}
    assert all(o.passed for o in evaluate_assertions(clean_doc, spec, secret_params={"API Key": credential_val}))

    opt_out: AssertionSpec = AssertionSpec(no_secret_leaks=False)
    assert all(o.passed for o in evaluate_assertions(leaking_doc, opt_out, secret_params={"API Key": credential_val}))
