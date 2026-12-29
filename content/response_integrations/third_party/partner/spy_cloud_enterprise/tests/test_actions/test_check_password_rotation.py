"""Tests for the SpyCloud Enterprise Check Password Rotation action.

The action compares the identity provider's last password change time against the
publish date of the case's SpyCloud exposures so the response playbooks can skip a
reset the user already performed. It makes no SpyCloud API call, so these tests
inject a fake case object rather than mocking the vendor SDK.

The decisive behavior is the default direction: anything the action cannot prove
stale must still come back as "reset required".
"""

from __future__ import annotations

import dataclasses
import json
from typing import Any
from unittest.mock import MagicMock, patch

from soar_sdk.ScriptResult import EXECUTION_STATE_FAILED

from spy_cloud_enterprise.actions import CheckPasswordRotation


@dataclasses.dataclass
class _Event:
    additional_properties: dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class _Alert:
    name: str = ""
    security_events: list[_Event] = dataclasses.field(default_factory=list)


def _event(**extra: Any) -> _Event:
    props = {
        "device_vendor": "SpyCloud",
        "spycloud_email": "victim@example.com",
        "spycloud_has_plaintext_password": "true",
    }
    props.update(extra)
    return _Event(additional_properties=props)


def _make_siemplify(
    alerts: list[_Alert],
    params: dict[str, Any] | None = None,
) -> tuple[MagicMock, list[dict[str, Any]]]:
    """Build a SiemplifyAction double whose case exposes the given alerts."""
    params = params or {}
    siemplify = MagicMock(name="SiemplifyAction")
    siemplify.case.alerts = alerts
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
        CheckPasswordRotation.main()


def _json(siemplify: MagicMock) -> dict[str, Any]:
    return siemplify.result.add_result_json.call_args.args[0]


class TestCheckPasswordRotation:
    def test_reset_skipped_when_password_changed_after_exposure(self) -> None:
        """The core case: the user already rotated, so the leak is dead."""
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": "2026-07-01T09:15:00.000Z"})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 0
        payload = _json(siemplify)
        assert payload["password_already_rotated"] is True
        assert payload["reset_required"] is False
        assert "No reset required" in end_calls[0]["message"]

    def test_reset_required_when_exposure_newer_than_reset(self) -> None:
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-07-20")])]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": "2026-07-01T09:15:00.000Z"})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
        assert _json(siemplify)["password_already_rotated"] is False

    def test_exposure_published_same_instant_still_requires_reset(self) -> None:
        """Equal timestamps are ambiguous, so remediate rather than assume safety."""
        stamp = "2026-07-01T09:15:00Z"
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date=stamp)])]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": stamp})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1

    def test_missing_reset_time_requires_reset(self) -> None:
        """A get-user step that returned nothing must not cancel the reset."""
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        siemplify, end_calls = _make_siemplify(alerts, params={})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
        assert "no usable last password reset time" in _json(siemplify)["reason"]

    def test_unparseable_reset_time_requires_reset(self) -> None:
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": "never"})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1

    def test_exposure_without_publish_date_requires_reset(self) -> None:
        alerts = [_Alert("SpyCloud", [_event()])]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": "2026-07-01T09:15:00Z"})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
        payload = _json(siemplify)
        assert payload["exposures_without_publish_date"] == 1
        assert "no SpyCloud exposure on this case carries a publish date" in payload["reason"]

    def test_latest_exposure_wins_across_events(self) -> None:
        """An old exposure must not mask a newer one on the same case."""
        alerts = [
            _Alert(
                "SpyCloud",
                [
                    _event(spycloud_publish_date="2026-01-01"),
                    _event(spycloud_publish_date="2026-07-20"),
                ],
            )
        ]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": "2026-07-01T09:15:00Z"})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
        assert _json(siemplify)["latest_exposure_publish_date"].startswith("2026-07-20")

    def test_falls_back_to_record_addition_date(self) -> None:
        """Cases ingested before the publish date was flattened still compare."""
        alerts = [_Alert("SpyCloud", [_event(spycloud_record_addition_date="2026-06-14")])]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": "2026-07-01T09:15:00Z"})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 0

    def test_email_filter_ignores_other_identities(self) -> None:
        """A newer exposure for a different user must not block this user's skip."""
        alerts = [
            _Alert(
                "SpyCloud",
                [
                    _event(spycloud_publish_date="2026-06-14"),
                    _event(
                        spycloud_email="other@example.com",
                        spycloud_publish_date="2026-07-20",
                    ),
                ],
            )
        ]
        siemplify, end_calls = _make_siemplify(
            alerts,
            params={
                "Last Password Reset Time": "2026-07-01T09:15:00Z",
                "Email": "Victim@Example.com",
            },
        )

        _run(siemplify)

        assert end_calls[0]["result_value"] == 0
        assert _json(siemplify)["exposures_considered"] == 1

    def test_password_exposures_only_skips_cookie_records(self) -> None:
        """A newer cookie-only exposure is not something a reset remediates."""
        alerts = [
            _Alert(
                "SpyCloud",
                [
                    _event(spycloud_publish_date="2026-06-14"),
                    _event(
                        spycloud_has_plaintext_password="false",
                        spycloud_has_password="false",
                        spycloud_publish_date="2026-07-20",
                    ),
                ],
            )
        ]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": "2026-07-01T09:15:00Z"})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 0
        assert _json(siemplify)["exposures_considered"] == 1

    def test_password_exposures_only_disabled_considers_every_record(self) -> None:
        alerts = [
            _Alert(
                "SpyCloud",
                [
                    _event(spycloud_publish_date="2026-06-14"),
                    _event(
                        spycloud_has_plaintext_password="false",
                        spycloud_has_password="false",
                        spycloud_publish_date="2026-07-20",
                    ),
                ],
            )
        ]
        siemplify, end_calls = _make_siemplify(
            alerts,
            params={
                "Last Password Reset Time": "2026-07-01T09:15:00Z",
                "Password Exposures Only": False,
            },
        )

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
        assert _json(siemplify)["exposures_considered"] == 2

    def test_non_spycloud_events_are_ignored(self) -> None:
        other = _Event(additional_properties={"device_vendor": "Acme", "publish": "x"})
        alerts = [_Alert("Other", [other])]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": "2026-07-01T09:15:00Z"})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
        assert _json(siemplify)["exposures_considered"] == 0

    def test_never_surfaces_password_values(self) -> None:
        """The JSON result carries timestamps and counts, never a secret."""
        alerts = [
            _Alert(
                "SpyCloud",
                [
                    _event(
                        spycloud_password_plaintext="Sup3r$ecret",
                        spycloud_publish_date="2026-06-14",
                    )
                ],
            )
        ]
        siemplify, _ = _make_siemplify(alerts, params={"Last Password Reset Time": "2026-07-01T09:15:00Z"})

        _run(siemplify)

        assert "Sup3r$ecret" not in json.dumps(_json(siemplify))

    def test_action_failure_still_requests_a_reset(self) -> None:
        """An unexpected error must fail toward remediation, not silently skip."""
        siemplify, end_calls = _make_siemplify([])
        siemplify.case.alerts = MagicMock(
            __bool__=lambda _self: True,
            __iter__=MagicMock(side_effect=RuntimeError("boom")),
        )

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
        assert "Error executing action" in end_calls[0]["message"]

    def test_undated_exposure_alongside_dated_one_requires_reset(self) -> None:
        """An undated exposure cannot be proven stale, even next to an older dated one."""
        alerts = [
            _Alert(
                "SpyCloud",
                [
                    _event(spycloud_publish_date="2026-01-01"),
                    _event(),
                ],
            )
        ]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": "2026-07-01T09:15:00Z"})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
        payload = _json(siemplify)
        assert payload["exposures_without_publish_date"] == 1
        assert "cannot be proven stale" in payload["reason"]

    def test_date_only_publish_date_counts_as_end_of_day(self) -> None:
        """A reset earlier on the publish day does not prove the exposure stale."""
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": "2026-06-14T08:00:00Z"})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
        assert _json(siemplify)["latest_exposure_publish_date"].startswith("2026-06-14T23:59:59")

    def test_midnight_publish_date_counts_as_end_of_day(self) -> None:
        """SpyCloud carries the publish date as midnight UTC, which is still day-granular."""
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14T00:00:00Z")])]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": "2026-06-14T08:00:00Z"})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
        assert _json(siemplify)["latest_exposure_publish_date"].startswith("2026-06-14T23:59:59")

    def test_reset_the_day_after_a_midnight_publish_date_is_rotated(self) -> None:
        """The end-of-day reading must not swallow a reset on a later day."""
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14T00:00:00Z")])]
        siemplify, end_calls = _make_siemplify(alerts, params={"Last Password Reset Time": "2026-06-15T00:00:01Z"})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 0

    def test_invalid_password_exposures_only_value_fails_toward_reset(self) -> None:
        """A malformed parameter fails the action but still requests the reset."""
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        siemplify, end_calls = _make_siemplify(
            alerts,
            params={
                "Last Password Reset Time": "2026-07-01T09:15:00Z",
                "Password Exposures Only": "maybe",
            },
        )

        _run(siemplify)

        assert end_calls[0]["status"] == EXECUTION_STATE_FAILED
        assert end_calls[0]["result_value"] == 1
        assert "Password Exposures Only" in end_calls[0]["message"]


def _enrich_user_result(*users: tuple[str, str, str]) -> str:
    """Render an entity-scoped Entra ID Enrich User result: (entity, upn, lastPasswordChangeDateTime)."""
    return json.dumps([
        {
            "Entity": entity,
            "EntityResult": {
                "userPrincipalName": upn,
                "mail": upn,
                "lastPasswordChangeDateTime": changed,
            },
        }
        for entity, upn, changed in users
    ])


class TestCheckPasswordRotationUserDetails:
    """User Details JSON must be matched to the Email, never read by list position."""

    def test_reads_the_entry_for_the_target_email_not_index_zero(self) -> None:
        """Another user's recent rotation, listed first, must not cancel this reset."""
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        details = _enrich_user_result(
            ("AARON@EXAMPLE.COM", "aaron@example.com", "2026-07-01T09:15:00Z"),
            ("VICTIM@EXAMPLE.COM", "victim@example.com", "2026-01-01T00:00:00Z"),
        )
        siemplify, end_calls = _make_siemplify(
            alerts,
            params={"User Details JSON": details, "Email": "victim@example.com"},
        )

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
        payload = _json(siemplify)
        assert payload["last_password_reset_raw"] == "2026-01-01T00:00:00Z"
        assert payload["user_details_match"] == "victim@example.com"

    def test_matching_entry_that_rotated_skips_the_reset(self) -> None:
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        details = _enrich_user_result(
            ("AARON@EXAMPLE.COM", "aaron@example.com", "2026-01-01T00:00:00Z"),
            ("VICTIM@EXAMPLE.COM", "victim@example.com", "2026-07-01T09:15:00Z"),
        )
        siemplify, end_calls = _make_siemplify(
            alerts,
            params={"User Details JSON": details, "Email": "Victim@Example.com"},
        )

        _run(siemplify)

        assert end_calls[0]["result_value"] == 0

    def test_matches_on_upn_when_entity_identifier_differs(self) -> None:
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        details = _enrich_user_result(("VICTIM", "victim@example.com", "2026-07-01T09:15:00Z"))
        siemplify, end_calls = _make_siemplify(
            alerts,
            params={"User Details JSON": details, "Email": "victim@example.com"},
        )

        _run(siemplify)

        assert end_calls[0]["result_value"] == 0

    def test_no_matching_entry_requires_reset(self) -> None:
        """A result for other users only cannot prove this user rotated."""
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        details = _enrich_user_result(("AARON@EXAMPLE.COM", "aaron@example.com", "2026-07-01T09:15:00Z"))
        siemplify, end_calls = _make_siemplify(
            alerts,
            params={
                "User Details JSON": details,
                "Email": "victim@example.com",
                "Last Password Reset Time": "2026-07-01T09:15:00Z",
            },
        )

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
        assert _json(siemplify)["user_details_match"] == ""

    def test_without_email_several_entries_are_ambiguous(self) -> None:
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        details = _enrich_user_result(
            ("AARON@EXAMPLE.COM", "aaron@example.com", "2026-07-01T09:15:00Z"),
            ("VICTIM@EXAMPLE.COM", "victim@example.com", "2026-07-01T09:15:00Z"),
        )
        siemplify, end_calls = _make_siemplify(alerts, params={"User Details JSON": details})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1

    def test_without_email_a_single_entry_is_used(self) -> None:
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        details = _enrich_user_result(("VICTIM@EXAMPLE.COM", "victim@example.com", "2026-07-01T09:15:00Z"))
        siemplify, end_calls = _make_siemplify(alerts, params={"User Details JSON": details})

        _run(siemplify)

        assert end_calls[0]["result_value"] == 0

    def test_okta_shaped_profile_matches_on_login(self) -> None:
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        details = json.dumps([
            {"id": "00u1", "passwordChanged": "2026-07-01T09:15:00.000Z", "profile": {"login": "victim@example.com"}}
        ])
        siemplify, end_calls = _make_siemplify(
            alerts,
            params={"User Details JSON": details, "Email": "victim@example.com"},
        )

        _run(siemplify)

        assert end_calls[0]["result_value"] == 0

    def test_malformed_user_details_requires_reset(self) -> None:
        alerts = [_Alert("SpyCloud", [_event(spycloud_publish_date="2026-06-14")])]
        siemplify, end_calls = _make_siemplify(
            alerts,
            params={"User Details JSON": "not json", "Email": "victim@example.com"},
        )

        _run(siemplify)

        assert end_calls[0]["result_value"] == 1
