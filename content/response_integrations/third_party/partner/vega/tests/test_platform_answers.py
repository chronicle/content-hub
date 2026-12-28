"""What SecOps and its forms hand the integration that is not what the public API documents."""

from __future__ import annotations

from typing import TYPE_CHECKING, Never

import pytest

from vega.core import secops_cases
from vega.core.exceptions import VegaValidationException
from vega.core.VegaManager import VegaClientConfig, VegaManager

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


class _Empty:
    """An answer with status 200 and no body, as SecOps sends inside the platform for a list without items."""

    status_code = 200
    text = ""

    def raise_for_status(self) -> None:
        return None

    def json(self) -> Never:
        raise ValueError("Expecting value: line 1 column 1 (char 0)")


def _answer_everything_with(monkeypatch: pytest.MonkeyPatch, response: _Empty | _Json) -> list[tuple[str, str]]:
    asked: list[tuple[str, str]] = []

    def request(
        soar: object,
        method: str,
        path: str,
        *,
        params: SingleJson | None = None,
        json: object = None,
    ) -> _Empty | _Json:
        asked.append((method, path))
        return response

    monkeypatch.setattr(secops_cases, "is_unified_platform", lambda: True)
    monkeypatch.setattr(secops_cases, "_request", request)
    return asked


def test_an_empty_answer_to_the_custom_field_list_means_no_fields_yet(monkeypatch: pytest.MonkeyPatch) -> None:
    _answer_everything_with(monkeypatch, _Empty())
    assert secops_cases.custom_field_ids(object(), ["Vega Incident ID", "Vega Verdict", "Vega Severity"]) == {}


def test_an_empty_answer_to_the_rule_lists_means_no_rule_yet(monkeypatch: pytest.MonkeyPatch) -> None:
    _answer_everything_with(monkeypatch, _Empty())
    assert secops_cases.ensure_grouping_rule(object(), "Vega", create=False) == "missing"
    assert secops_cases.ensure_product_tag_rule(object(), "Vega", "Vega", create=False) == "missing"


@pytest.mark.parametrize("field", ["access_key_id", "access_key"])
def test_the_asterisks_of_an_untouched_password_field_are_named_as_such(field: str) -> None:
    values = {"access_key_id": "key-id-1", "access_key": "secret-1", field: "***************"}
    with pytest.raises(VegaValidationException, match="asterisks"):
        VegaManager(VegaClientConfig(api_root="https://api.vega.io", **values))


class _Json:
    status_code = 200

    def __init__(self, body: SingleJson) -> None:
        self._body = body
        self.text = "body"

    def raise_for_status(self) -> None:
        return None

    def json(self) -> SingleJson:
        return self._body


@pytest.mark.parametrize("kind", ["PRIORITY_CHANGED", "PriorityChanged", "Priority Changed", 11])
def test_a_priority_change_is_read_however_secops_spells_its_kind(
    monkeypatch: pytest.MonkeyPatch, kind: int | str
) -> None:
    record = {"activityKind": kind, "creatorUserId": "analyst-7", "createTime": 1_700_000_000_000}
    _answer_everything_with(monkeypatch, _Json({"caseWallRecords": [record]}))
    changes = secops_cases.priority_changes(object(), 7)
    assert [(change["t"], change["by"]) for change in changes] == [(1_700_000_000_000, secops_cases.BY_PERSON)]


@pytest.mark.parametrize("scopes", ["Case", "CASE", 1, ""])
def test_a_case_field_is_found_by_name_however_secops_writes_its_scope(
    monkeypatch: pytest.MonkeyPatch, scopes: int | str
) -> None:
    """A field the job made must not be made a second time because its scope comes back in another form."""
    row = {"id": 4, "displayName": "Vega Verdict", "scopes": scopes}
    _answer_everything_with(monkeypatch, _Json({"customFields": [row]}))
    assert secops_cases.custom_field_ids(object(), ["Vega Verdict"]) == {"Vega Verdict": 4}


def test_a_field_scoped_to_alerts_is_not_the_case_field(monkeypatch: pytest.MonkeyPatch) -> None:
    row = {"id": 4, "displayName": "Vega Verdict", "scopes": "Alert"}
    _answer_everything_with(monkeypatch, _Json({"customFields": [row]}))
    assert secops_cases.custom_field_ids(object(), ["Vega Verdict"]) == {}
