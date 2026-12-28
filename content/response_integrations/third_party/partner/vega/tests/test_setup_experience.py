"""What an administrator meets while setting the integration up, as a real instance showed it."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from vega.core import AlertPackager, constants, secops_cases
from vega.tests.sim.vega import API_KEY, API_KEY_ID
from vega.tests.sim.world import API_ROOT

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson

    from vega.tests.sim.world import World

MASK = "***************"


class _Answer:
    def __init__(self, status: int, body: dict[str, Any] | None = None, text: str = "") -> None:
        self.status_code, self._body, self.text = status, body or {}, text or ("{}" if body else "")

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"{self.status_code} Client Error")

    def json(self) -> SingleJson:
        return self._body


@pytest.mark.parametrize("left_as_shown", ["", MASK])
def test_a_job_without_keys_of_its_own_connects_as_the_integration_instance(world: World, left_as_shown: str) -> None:
    world.job_params.update(access_key_id=left_as_shown, access_key=left_as_shown)
    world.secops.integration_instances["Default Environment"] = "instance-7"
    world.secops.integration_configuration["instance-7"] = {
        "API Root": API_ROOT,
        "Access Key ID": API_KEY_ID,
        "Access Key": API_KEY,
        "Verify SSL": "true",
    }
    incident = world.vega.add_incident("Account takeover", signals=2, ai_verdict="MALICIOUS")
    world.settle()
    assert not world.job_failures
    assert world.secops.case_of(incident.id).name == "[Malicious] Account takeover"
    assert any("Access Key of the Vega integration instance" in line for line in world.logger.messages("info"))


def test_a_job_without_keys_anywhere_says_where_to_enter_them(world: World) -> None:
    world.job_params.update(access_key_id=MASK, access_key=MASK)
    world.run_job()
    assert world.job_failures
    assert "in the job" in str(world.job_failures[-1]) and "Vega integration instance" in str(world.job_failures[-1])


def test_a_job_with_keys_of_its_own_does_not_read_the_integration_instance(world: World) -> None:
    world.vega.add_incident("Account takeover", signals=2)
    world.settle()
    assert "integration_configuration" not in world.secops.calls
    assert not world.job_failures


def test_cases_synced_before_a_field_existed_get_its_value_without_waiting_for_a_change(world: World) -> None:
    world.secops.failing.add("create_custom_field")
    incident = world.vega.add_incident("Account takeover", signals=2, ai_verdict="SUSPICIOUS")
    world.settle()
    case = world.secops.case_of(incident.id)
    assert world.secops.custom_field(case, "Vega Verdict") is None
    world.secops.failing.discard("create_custom_field")
    world.wait(3600)
    world.cycle(3, connector=False)
    assert world.secops.custom_field(case, "Vega Verdict") == "Suspicious"


def test_a_free_text_field_secops_refuses_by_its_documented_type_is_created_in_the_platform_spelling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Inside the platform SecOps answered 400 to FREE_TEXT and accepted LIST for the same request."""
    sent: list[str] = []

    def request(
        soar: object, method: str, path: str, *, params: object = None, json: SingleJson | None = None
    ) -> _Answer:
        sent.append(json["type"])
        return (
            _Answer(400, text='{"error": "invalid type"}') if json["type"] == "FREE_TEXT" else _Answer(200, {"id": "5"})
        )

    monkeypatch.setattr(secops_cases, "is_unified_platform", lambda: True)
    monkeypatch.setattr(secops_cases, "_request", request)
    assert secops_cases.create_custom_field(object(), "Vega Incident ID", "FREE_TEXT", (), "The incident.") == 5
    assert sent == ["FREE_TEXT", "FreeText"]


def test_a_refused_field_reports_what_secops_answered(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(secops_cases, "is_unified_platform", lambda: True)
    monkeypatch.setattr(
        secops_cases, "_request", lambda *args, **kwargs: _Answer(400, text='{"error": "scopes is required"}')
    )
    with pytest.raises(ValueError, match="scopes is required"):
        secops_cases.create_custom_field(object(), "Vega Incident ID", "FREE_TEXT", (), "The incident.")


def test_an_alert_names_its_signal_and_carries_where_it_came_from(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=1, signal_fields={"labels": ["vip", "okta"]})
    signal = world.vega.signals[incident.signal_ids[0]]
    world.settle()
    (alert,) = world.secops.case_of(incident.id).alerts
    assert alert.name == signal.name
    assert alert.extensions["vega_signal_id"] == signal.display_id
    assert alert.extensions["vega_data_sources"] == "Okta"
    assert alert.extensions["vega_detection_source"] == "Security product"
    assert alert.extensions["vega_signal_labels"] == "vip, okta"
    assert alert.extensions["Severity"] == alert.extensions["vega_signal_severity"].capitalize()


@pytest.mark.parametrize(
    ("from_vega", "shown"),
    [
        ("custom", "Vega detection"),
        ("builtin", "Security product"),
        ("agent", "Vega agent"),
        ("partner", "partner"),
        (None, ""),
    ],
)
def test_an_alert_shows_the_detection_origin_in_words(from_vega: str | None, shown: str) -> None:
    assert AlertPackager._detection_source_label(from_vega) == shown


def test_an_insight_an_earlier_build_posted_is_not_posted_again_in_the_new_form(world: World) -> None:
    incident = world.vega.add_incident("Account takeover", signals=2)
    world.settle()
    case = world.secops.case_of(incident.id)
    assert len(case.insights) == 1
    key = (str(case.id), constants.CASE_SYNC_STATE_CONTEXT_KEY)
    saved = json.loads(world.secops.case_context[key])
    saved["insight"] = "0123456789abcdef"
    world.secops.case_context[key] = json.dumps(saved)
    world.vega.attach_signal(incident)
    world.cycle(4)
    assert len(case.insights) == 1
    assert world.case_state(case.id)["insight"].startswith("4:")


def test_the_job_finds_the_integration_instance_of_its_own_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [
        {"identifier": "inst-default", "environment": "Default Environment"},
        {"identifier": "inst-acme", "environment": "Acme SOC"},
    ]
    monkeypatch.setattr(secops_cases, "is_unified_platform", lambda: True)
    monkeypatch.setattr(secops_cases, "_request", lambda *args, **kwargs: _Answer(200, {"integrationInstances": rows}))
    assert secops_cases.integration_instance_identifier(object(), "Vega", "acme soc") == "inst-acme"
    assert secops_cases.integration_instance_identifier(object(), "Vega", "Lab") == ""
