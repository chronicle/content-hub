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

"""Declarative assertions and zero-dependency JSONPath evaluator for `mp execute suite`.

Evaluates result documents produced by `mp execute` against declarative checks:
status, error_code, result_value, output/debug_output substrings and regexes,
JSONPath queries on `result_json` (with automatic unpacking of SecOps
`JsonResult.RawJson` envelopes), and password-parameter leak detection.
"""

from __future__ import annotations

import dataclasses
import json
import math
import re
from itertools import starmap
from typing import TYPE_CHECKING, Any, Final, Literal

import pydantic

if TYPE_CHECKING:
    from collections.abc import Mapping

_UNSET: Final[object] = object()
MIN_SECRET_LEAK_LENGTH: Final[int] = 4
MAX_RAW_JSON_UNPACK_DEPTH: Final[int] = 32
_JSON_RESULT_KEY: Final[str] = "JsonResult"
_RAW_JSON_KEY: Final[str] = "RawJson"
_IDENT_CHAR_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]+$")
_ESCAPES: Final[dict[str, str]] = {"\\": "\\", "'": "'", '"': '"', "n": "\n", "t": "\t", "r": "\r"}
_GCP_IDE_RESULT_VALUE_HINT: Final[str] = (
    "Note: Google Cloud IDE runs return result_value=null; use --production --live-case "
    "or Legacy SOAR to assert result_value."
)

StrictNumber = pydantic.StrictInt | pydantic.StrictFloat


@dataclasses.dataclass(frozen=True, slots=True)
class _FieldSegment:
    name: str
    recursive: bool = False


@dataclasses.dataclass(frozen=True, slots=True)
class _IndexSegment:
    index: int


@dataclasses.dataclass(frozen=True, slots=True)
class _WildcardSegment:
    recursive: bool = False


_PathSegment = _FieldSegment | _IndexSegment | _WildcardSegment


@dataclasses.dataclass(frozen=True, slots=True)
class AssertionOutcome:
    """Result of evaluating one declarative assertion rule."""

    name: str
    passed: bool
    message: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the outcome for JSON result documents.

        Returns:
            A plain dict with `name`, `passed`, and `message`.

        """
        return {"name": self.name, "passed": self.passed, "message": self.message}


def parse_jsonpath(expr: str) -> tuple[_PathSegment, ...]:
    """Parse and validate a JSONPath expression.

    Supported syntax:
      - `$` (root)
      - `.field` and `..field` (object key and recursive descent)
      - `['key']`, `["key"]`, `..['key']`, `..["key"]` (quoted keys)
      - `[0]`, `[-1]` (list index, including negative indices)
      - `[*]`, `.*`, `..*`, `..[*]` (wildcards over list elements or dict values)

    Args:
        expr: The JSONPath expression string.

    Returns:
        The parsed path segments.

    Raises:
        ValueError: If `expr` is empty, does not start with `$`, or has invalid syntax.

    """
    text: str = expr.strip()
    if not text or not text.startswith("$"):
        msg: str = f"Invalid JSONPath {expr!r}: expression must start with '$'."
        raise ValueError(msg)

    segments: list[_PathSegment] = []
    pos: int = 1
    length: int = len(text)
    while pos < length:
        char: str = text[pos]
        if char == ".":
            recursive: bool = pos + 1 < length and text[pos + 1] == "."
            pos += 2 if recursive else 1
            if pos >= length:
                msg = f"Invalid JSONPath {expr!r}: unexpected trailing dot."
                raise ValueError(msg)
            segment, pos = _parse_after_dot(text, pos, recursive=recursive, expr=expr)
            segments.append(segment)
        elif char == "[":
            segment, pos = _parse_bracket(text, pos, recursive=False, expr=expr)
            segments.append(segment)
        else:
            msg = f"Invalid JSONPath {expr!r}: unexpected character {char!r} at position {pos}."
            raise ValueError(msg)
    return tuple(segments)


def _parse_after_dot(text: str, pos: int, *, recursive: bool, expr: str) -> tuple[_PathSegment, int]:
    char: str = text[pos]
    if char == "*":
        return _WildcardSegment(recursive=recursive), pos + 1
    if char == "[":
        if not recursive:
            msg: str = f"Invalid JSONPath {expr!r}: unexpected '.[' at position {pos - 1}; use '[' directly."
            raise ValueError(msg)
        return _parse_bracket(text, pos, recursive=True, expr=expr)
    end: int = pos
    while end < len(text) and text[end] not in {".", "["}:
        end += 1
    name: str = text[pos:end]
    if not name or not _IDENT_CHAR_RE.match(name):
        msg = (
            f"Invalid JSONPath {expr!r}: invalid field name {name!r} at position {pos}; "
            "quote special keys with ['...']."
        )
        raise ValueError(msg)
    return _FieldSegment(name=name, recursive=recursive), end


def _parse_bracket(text: str, pos: int, *, recursive: bool, expr: str) -> tuple[_PathSegment, int]:
    inner_start: int = pos + 1
    if inner_start >= len(text):
        msg: str = f"Invalid JSONPath {expr!r}: unclosed '[' at position {pos}."
        raise ValueError(msg)

    first: str = text[inner_start]
    if first in {"'", '"'}:
        key, next_pos = _parse_quoted_key(text, inner_start, quote=first, expr=expr)
        if next_pos >= len(text) or text[next_pos] != "]":
            msg = f"Invalid JSONPath {expr!r}: expected ']' after quoted key at position {next_pos}."
            raise ValueError(msg)
        return _FieldSegment(name=key, recursive=recursive), next_pos + 1

    close: int = text.find("]", inner_start)
    if close == -1:
        msg = f"Invalid JSONPath {expr!r}: unclosed '[' at position {pos}."
        raise ValueError(msg)
    bracket_text: str = text[inner_start:close].strip()
    if bracket_text == "*":
        return _WildcardSegment(recursive=recursive), close + 1
    if recursive:
        msg = f"Invalid JSONPath {expr!r}: recursive descent '..[{bracket_text}]' only supports '*' or quoted keys."
        raise ValueError(msg)
    try:
        index: int = int(bracket_text)
    except ValueError as e:
        msg = (
            f"Invalid JSONPath {expr!r}: bracket token {bracket_text!r} "
            "must be '*', an integer index, or a quoted key."
        )
        raise ValueError(msg) from e
    return _IndexSegment(index=index), close + 1


def _parse_quoted_key(text: str, start: int, *, quote: str, expr: str) -> tuple[str, int]:
    chars: list[str] = []
    pos: int = start + 1
    length: int = len(text)
    while pos < length:
        ch: str = text[pos]
        if ch == "\\":
            if pos + 1 >= length:
                msg: str = f"Invalid JSONPath {expr!r}: trailing escape in quoted key."
                raise ValueError(msg)
            nxt: str = text[pos + 1]
            chars.append(_ESCAPES.get(nxt, nxt))
            pos += 2
            continue
        if ch == quote:
            return "".join(chars), pos + 1
        chars.append(ch)
        pos += 1
    msg = f"Invalid JSONPath {expr!r}: unterminated quoted key starting at position {start}."
    raise ValueError(msg)


def _reject_non_finite_json(constant_name: str) -> object:
    msg: str = f"Non-finite JSON constant {constant_name!r}."
    raise ValueError(msg)


def unpack_secops_json(value: object, *, _depth: int = 0) -> object:
    """Recursively decode JSON strings stored inside SecOps `"RawJson"` fields.

    Args:
        value: Decoded `result_json` value.
        _depth: Internal recursion depth guard.

    Returns:
        A copy with valid JSON strings under `"RawJson"` parsed into Python
        objects. Invalid or non-JSON `"RawJson"` strings are left unchanged.

    """
    if _depth >= MAX_RAW_JSON_UNPACK_DEPTH:
        return value
    if isinstance(value, dict):
        out: dict[object, object] = {}
        for key, item in value.items():
            if key == _RAW_JSON_KEY and isinstance(item, str) and item.strip():
                try:
                    parsed: object = json.loads(item, parse_constant=_reject_non_finite_json)
                except (json.JSONDecodeError, ValueError):
                    out[key] = item
                else:
                    out[key] = unpack_secops_json(parsed, _depth=_depth + 1)
            else:
                out[key] = unpack_secops_json(item, _depth=_depth + 1)
        return out
    if isinstance(value, list):
        return [unpack_secops_json(item, _depth=_depth + 1) for item in value]
    return value


def evaluate_jsonpath(data: object, expr: str) -> list[Any]:
    """Evaluate a JSONPath expression against `data`, unpacking SecOps `JsonResult.RawJson`.

    When `data` is a SecOps wrapper (`{"JsonResult": {"RawJson": ...}}`):
      - Paths starting with `$.JsonResult` or recursive descent (`$..`) query the full wrapper.
      - Paths starting with another top-level key present on the wrapper (e.g. `$.EntityResults`)
        query the full wrapper.
      - All other paths (e.g. `$[0].IPType`, `$.domains[0]`, `$[*].Address`, `$`) query the
        unwrapped `JsonResult.RawJson` payload directly.

    Args:
        data: The parsed `result_json` object.
        expr: A valid JSONPath expression.

    Returns:
        List of all matching values (empty list when nothing matches).

    """
    segments: tuple[_PathSegment, ...] = parse_jsonpath(expr)
    if data is None:
        return []
    unpacked: object = unpack_secops_json(data)
    root: object = _select_evaluation_root(unpacked, segments)
    current: list[Any] = [root]
    for segment in segments:
        current = _apply_segment(current, segment)
        if not current:
            break
    return current


def _select_evaluation_root(unpacked: object, segments: tuple[_PathSegment, ...]) -> object:
    if not isinstance(unpacked, dict):
        return unpacked
    json_result: object = unpacked.get(_JSON_RESULT_KEY)
    if not isinstance(json_result, dict) or _RAW_JSON_KEY not in json_result:
        return unpacked
    if segments:
        first: _PathSegment = segments[0]
        if isinstance(first, _FieldSegment) and (
            first.recursive or first.name == _JSON_RESULT_KEY or first.name in unpacked
        ):
            return unpacked
        if isinstance(first, _WildcardSegment) and first.recursive:
            return unpacked
    return json_result.get(_RAW_JSON_KEY)


def _apply_segment(nodes: list[Any], segment: _PathSegment) -> list[Any]:
    if isinstance(segment, _FieldSegment):
        if segment.recursive:
            return _descend_field(nodes, segment.name)
        return [node[segment.name] for node in nodes if isinstance(node, dict) and segment.name in node]
    if isinstance(segment, _IndexSegment):
        return [
            node[segment.index]
            for node in nodes
            if isinstance(node, list) and -len(node) <= segment.index < len(node)
        ]
    if segment.recursive:
        return _descend_wildcard(nodes)
    results: list[Any] = []
    for node in nodes:
        if isinstance(node, list):
            results.extend(node)
        elif isinstance(node, dict):
            results.extend(node.values())
    return results


def _iter_subtree(node: object) -> list[Any]:
    visited: list[Any] = []
    stack: list[Any] = [node]
    while stack:
        current: Any = stack.pop()
        visited.append(current)
        if isinstance(current, dict):
            stack.extend(reversed(list(current.values())))
        elif isinstance(current, list):
            stack.extend(reversed(current))
    return visited


def _descend_field(nodes: list[Any], name: str) -> list[Any]:
    results: list[Any] = []
    for root in nodes:
        results.extend(item[name] for item in _iter_subtree(root) if isinstance(item, dict) and name in item)
    return results


def _descend_wildcard(nodes: list[Any]) -> list[Any]:
    results: list[Any] = []
    for root in nodes:
        for item in _iter_subtree(root):
            if isinstance(item, dict):
                results.extend(item.values())
            elif isinstance(item, list):
                results.extend(item)
    return results


def _coerce_str_list(value: object) -> object:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return value


def _validate_finite_number(value: float | None) -> float | None:
    if value is not None and not math.isfinite(float(value)):
        msg: str = f"Expected a finite number, got {value!r}."
        raise ValueError(msg)
    return None if value is None else float(value)


def _validate_regex_list(patterns: list[str]) -> list[str]:
    for pattern in patterns:
        try:
            re.compile(pattern)
        except re.error as e:
            msg: str = f"Invalid regex {pattern!r}: {e}"
            raise ValueError(msg) from e
    return patterns


class JsonResultAssertion(pydantic.BaseModel):
    """One declarative JSONPath assertion against `result_json`."""

    model_config = pydantic.ConfigDict(extra="forbid")

    path: str
    exists: bool | None = None
    equals: Any = pydantic.Field(default=_UNSET)
    contains: Any = pydantic.Field(default=_UNSET)
    regex: str | None = None
    gt: StrictNumber | None = None
    gte: StrictNumber | None = None
    lt: StrictNumber | None = None
    lte: StrictNumber | None = None
    length: pydantic.StrictInt | None = None
    min_length: pydantic.StrictInt | None = None
    max_length: pydantic.StrictInt | None = None

    @pydantic.field_validator("path")
    @classmethod
    def _check_path(cls, value: str) -> str:
        parse_jsonpath(value)
        return value

    @pydantic.field_validator("regex")
    @classmethod
    def _check_regex(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                re.compile(value)
            except re.error as e:
                msg: str = f"Invalid regex {value!r}: {e}"
                raise ValueError(msg) from e
        return value

    @pydantic.field_validator("gt", "gte", "lt", "lte")
    @classmethod
    def _check_number(cls, value: float | None) -> float | None:
        return _validate_finite_number(value)

    @pydantic.field_validator("length", "min_length", "max_length")
    @classmethod
    def _check_non_negative_length(cls, value: int | None) -> int | None:
        if value is not None and value < 0:
            msg: str = f"Length bound must be >= 0, got {value}."
            raise ValueError(msg)
        return value

    @pydantic.model_validator(mode="after")
    def _check_operators_present_and_consistent(self) -> JsonResultAssertion:
        has_value_check: bool = any((
            self.equals is not _UNSET,
            self.contains is not _UNSET,
            self.regex is not None,
            self.gt is not None,
            self.gte is not None,
            self.lt is not None,
            self.lte is not None,
            self.length is not None,
            self.min_length is not None,
            self.max_length is not None,
        ))
        if self.exists is None and not has_value_check:
            msg: str = (
                f"json_result assertion for {self.path!r} must specify at least one check "
                "(exists, equals, contains, regex, gt, gte, lt, lte, length, min_length, max_length)."
            )
            raise ValueError(msg)
        if self.exists is False and has_value_check:
            msg = f"json_result assertion for {self.path!r} cannot combine exists: false with value checks."
            raise ValueError(msg)
        return self


class AssertionSpec(pydantic.BaseModel):
    """Declarative assertions evaluated against a single test's result document."""

    model_config = pydantic.ConfigDict(extra="forbid")

    status: Literal["success", "error", "blocked"] | None = None
    error_code: str | None = None
    result_value: Any = pydantic.Field(default=_UNSET)
    output_contains: list[str] = pydantic.Field(default_factory=list)
    output_regex: list[str] = pydantic.Field(default_factory=list)
    debug_output_contains: list[str] = pydantic.Field(default_factory=list)
    debug_output_regex: list[str] = pydantic.Field(default_factory=list)
    json_result: list[JsonResultAssertion] = pydantic.Field(default_factory=list)
    no_secret_leaks: bool = True

    @pydantic.field_validator(
        "output_contains",
        "output_regex",
        "debug_output_contains",
        "debug_output_regex",
        mode="before",
    )
    @classmethod
    def _normalize_string_lists(cls, value: object) -> object:
        return _coerce_str_list(value)

    @pydantic.field_validator("output_regex", "debug_output_regex")
    @classmethod
    def _check_regexes(cls, value: list[str]) -> list[str]:
        return _validate_regex_list(value)

    @pydantic.field_validator("result_value")
    @classmethod
    def _normalize_result_value(cls, value: object) -> object:
        if value is _UNSET or value is None:
            return value
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (int, float, str)):
            return str(value)
        msg: str = f"result_value must be a string, number, boolean, or null; got {type(value).__name__}."
        raise ValueError(msg)

    @pydantic.model_validator(mode="after")
    def _resolve_default_status(self) -> AssertionSpec:
        if self.status is None:
            if self.error_code is not None:
                self.status = "blocked" if self.error_code == "GUARDRAIL_BLOCKED" else "error"
            else:
                self.status = "success"
        elif self.status == "success" and self.error_code is not None:
            msg: str = "Assertion cannot combine status: success with error_code."
            raise ValueError(msg)
        return self


def evaluate_assertions(
    document: Mapping[str, Any],
    spec: AssertionSpec,
    *,
    secret_params: Mapping[str, str] | None = None,
) -> list[AssertionOutcome]:
    """Evaluate all checks in `spec` against an `mp execute` result document.

    Args:
        document: Result document from `execute_action`, `execute_ping`, or an error.
        spec: Validated declarative assertion specification.
        secret_params: Optional mapping of password parameter name -> plaintext value
            for `no_secret_leaks` scanning.

    Returns:
        Ordered list of `AssertionOutcome` objects. The test passes iff every
        outcome has `passed=True`.

    """
    outcomes: list[AssertionOutcome] = [_check_status(document, spec.status or "success")]
    if spec.error_code is not None:
        outcomes.append(_check_error_code(document, spec.error_code))
    if spec.result_value is not _UNSET:
        outcomes.append(_check_result_value(document, spec.result_value))

    output_text: str = _output_text(document)
    outcomes.extend(_check_contains("output_contains", output_text, needle) for needle in spec.output_contains)
    outcomes.extend(_check_regex("output_regex", output_text, pattern) for pattern in spec.output_regex)

    debug_text: str = str(document.get("debug_output") or "")
    outcomes.extend(
        _check_contains("debug_output_contains", debug_text, needle) for needle in spec.debug_output_contains
    )
    outcomes.extend(_check_regex("debug_output_regex", debug_text, pattern) for pattern in spec.debug_output_regex)
    outcomes.extend(_check_json_result(document, rule) for rule in spec.json_result)

    if spec.no_secret_leaks and secret_params:
        outcomes.append(_check_no_secret_leaks(document, secret_params))

    return outcomes


def _output_text(document: Mapping[str, Any]) -> str:
    if "output" in document and document["output"] is not None:
        return str(document["output"])
    if "message" in document and document["message"] is not None:
        return str(document["message"])
    return ""


def _check_status(document: Mapping[str, Any], expected: str) -> AssertionOutcome:
    actual: str = str(document.get("status") or "")
    if actual == expected:
        return AssertionOutcome(name="status", passed=True, message=f"status == {expected!r}")
    err: object = document.get("error")
    detail: str = ""
    if isinstance(err, dict) and err.get("code"):
        detail = f" (error [{err.get('code')}]: {err.get('message', '')})"
    return AssertionOutcome(
        name="status",
        passed=False,
        message=f"Expected status {expected!r}, got {actual!r}{detail}.",
    )


def _check_error_code(document: Mapping[str, Any], expected: str) -> AssertionOutcome:
    err: object = document.get("error")
    raw_code: object = err.get("code") if isinstance(err, dict) else None
    actual: str | None = str(raw_code) if raw_code is not None else None
    if actual == expected:
        return AssertionOutcome(name="error_code", passed=True, message=f"error.code == {expected!r}")
    return AssertionOutcome(
        name="error_code",
        passed=False,
        message=f"Expected error.code {expected!r}, got {actual!r}.",
    )


def _check_result_value(document: Mapping[str, Any], expected: str | None) -> AssertionOutcome:
    actual: object = document.get("result_value")
    if actual == expected:
        return AssertionOutcome(name="result_value", passed=True, message=f"result_value == {expected!r}")
    hint: str = ""
    if actual is None and expected is not None and document.get("engine") == "ide":
        hint = f" {_GCP_IDE_RESULT_VALUE_HINT}"
    return AssertionOutcome(
        name="result_value",
        passed=False,
        message=f"Expected result_value {expected!r}, got {actual!r}.{hint}",
    )


def _check_contains(name: str, text: str, needle: str) -> AssertionOutcome:
    if needle in text:
        return AssertionOutcome(name=name, passed=True, message=f"Found {needle!r}.")
    field_label: str = name.removesuffix("_contains")
    return AssertionOutcome(name=name, passed=False, message=f"Did not find {needle!r} in {field_label}.")


def _check_regex(name: str, text: str, pattern: str) -> AssertionOutcome:
    if re.search(pattern, text):
        return AssertionOutcome(name=name, passed=True, message=f"Matched /{pattern}/.")
    field_label: str = name.removesuffix("_regex")
    return AssertionOutcome(name=name, passed=False, message=f"Regex /{pattern}/ did not match {field_label}.")


def _check_json_result(document: Mapping[str, Any], rule: JsonResultAssertion) -> AssertionOutcome:
    name: str = f"json_result[{rule.path}]"
    data: object = document.get("result_json")
    matches: list[Any] = evaluate_jsonpath(data, rule.path)

    if rule.exists is False:
        if not matches:
            return AssertionOutcome(name=name, passed=True, message=f"Path {rule.path!r} does not exist.")
        return AssertionOutcome(
            name=name,
            passed=False,
            message=f"Expected path {rule.path!r} not to exist, but matched {matches!r}.",
        )

    if not matches:
        raw_hint: str = " (result_json is null)" if data is None else ""
        return AssertionOutcome(
            name=name,
            passed=False,
            message=f"Path {rule.path!r} matched nothing{raw_hint}.",
        )

    failure: str | None = _evaluate_json_rule_checks(matches, rule)
    if failure is not None:
        return AssertionOutcome(name=name, passed=False, message=f"Path {rule.path!r}: {failure}")
    return AssertionOutcome(name=name, passed=True, message=f"Path {rule.path!r} passed.")


def _evaluate_json_rule_checks(matches: list[Any], rule: JsonResultAssertion) -> str | None:
    for value in matches:
        if rule.equals is not _UNSET and not _strict_equals(value, rule.equals):
            return f"expected equals {rule.equals!r}, got {value!r}."
        if rule.contains is not _UNSET and not _value_contains(value, rule.contains):
            return f"expected {value!r} to contain {rule.contains!r}."
        if rule.regex is not None and (not isinstance(value, str) or re.search(rule.regex, value) is None):
            return f"expected string matching /{rule.regex}/, got {value!r}."
        numeric_error: str | None = _check_numeric_bounds(value, rule)
        if numeric_error is not None:
            return numeric_error
        length_error: str | None = _check_length_bounds(value, rule)
        if length_error is not None:
            return length_error
    return None


def _strict_equals(actual: object, expected: object) -> bool:
    if isinstance(actual, bool) != isinstance(expected, bool):
        return False
    if isinstance(actual, list) and isinstance(expected, list):
        return len(actual) == len(expected) and all(starmap(_strict_equals, zip(actual, expected, strict=True)))
    if isinstance(actual, dict) and isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(_strict_equals(actual.get(k), expected.get(k)) for k in actual)
    return bool(actual == expected)


def _value_contains(value: object, needle: object) -> bool:
    if isinstance(value, str):
        return isinstance(needle, str) and needle in value
    if isinstance(value, list):
        return any(_strict_equals(item, needle) for item in value)
    if isinstance(value, dict):
        return needle in value
    return False


def _check_numeric_bounds(value: object, rule: JsonResultAssertion) -> str | None:
    if rule.gt is None and rule.gte is None and rule.lt is None and rule.lte is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        return f"expected finite number for numeric comparison, got {value!r}."
    num: float = float(value)
    checks: tuple[tuple[float | None, str, bool], ...] = (
        (rule.gt, ">", rule.gt is not None and num > rule.gt),
        (rule.gte, ">=", rule.gte is not None and num >= rule.gte),
        (rule.lt, "<", rule.lt is not None and num < rule.lt),
        (rule.lte, "<=", rule.lte is not None and num <= rule.lte),
    )
    for bound, op, ok in checks:
        if bound is not None and not ok:
            return f"expected {op} {bound}, got {value!r}."
    return None


def _check_length_bounds(value: object, rule: JsonResultAssertion) -> str | None:
    if rule.length is None and rule.min_length is None and rule.max_length is None:
        return None
    if not isinstance(value, (str, list, dict)):
        return f"expected string, list, or object for length check, got {type(value).__name__}."
    size: int = len(value)
    if rule.length is not None and size != rule.length:
        return f"expected length {rule.length}, got {size}."
    if rule.min_length is not None and size < rule.min_length:
        return f"expected min_length {rule.min_length}, got {size}."
    if rule.max_length is not None and size > rule.max_length:
        return f"expected max_length {rule.max_length}, got {size}."
    return None


def _check_no_secret_leaks(document: Mapping[str, Any], secret_params: Mapping[str, str]) -> AssertionOutcome:
    candidates: list[tuple[str, str]] = [
        (param_name, secret_val)
        for param_name, secret_val in secret_params.items()
        if secret_val and len(secret_val) >= MIN_SECRET_LEAK_LENGTH
    ]
    if not candidates:
        return AssertionOutcome(name="no_secret_leaks", passed=True, message="No password parameters to scan.")

    fields: list[tuple[str, str]] = _searchable_document_fields(document)
    leaks: list[str] = []
    for param_name, secret_val in candidates:
        found_in: list[str] = [field_name for field_name, content in fields if secret_val in content]
        if found_in:
            leaks.append(f"parameter {param_name!r} leaked in {', '.join(found_in)}")

    if leaks:
        return AssertionOutcome(
            name="no_secret_leaks",
            passed=False,
            message="Secret leak detected: " + "; ".join(leaks) + ".",
        )
    return AssertionOutcome(name="no_secret_leaks", passed=True, message="No password parameter values leaked.")


def _searchable_document_fields(document: Mapping[str, Any]) -> list[tuple[str, str]]:
    fields: list[tuple[str, str]] = []
    for key in ("output", "debug_output", "message", "result_json_raw"):
        value: object = document.get(key)
        if value:
            fields.append((key, str(value)))
    result_json: object = document.get("result_json")
    if result_json is not None:
        fields.append(("result_json", json.dumps(result_json, default=str)))
    error: object = document.get("error")
    if isinstance(error, dict) and error.get("message"):
        fields.append(("error.message", str(error.get("message"))))
    return fields
