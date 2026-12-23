"""SpyCloud Enterprise - Check Password Rotation.

Decides whether a case's exposed credentials are still live, so the password
response playbooks can skip a reset the user has already performed themselves.

An exposed password only matters while the account still uses it. If the identity
provider changed the password *after* SpyCloud published the exposure, the leaked
value is already dead and resetting again only burns the user's session for no
security gain. This action compares the two timestamps:

  - Last Password Reset Time: taken from the IdP (Okta ``passwordChanged`` /
    Entra ID ``lastPasswordChangeDateTime``), supplied by the preceding
    get-user step in the playbook.
  - The latest publish date across the case's SpyCloud password exposures,
    read from the events the connector already flattened onto the case.

``result_value`` is 1 when a reset is still warranted and 0 when the password was
already rotated after the newest exposure, so the playbook can gate the reset on
``ScriptResult > 0``.

Unknown means reset. A missing or unparseable IdP timestamp, a case with no
datable password exposure, or a matching exposure with no usable publish date
alongside dated ones, returns 1 - the safe direction is to remediate an exposure we
cannot prove is stale. A publish date with no time of day - a bare ``YYYY-MM-DD``
or a timestamp sitting exactly on midnight UTC, which is how SpyCloud records carry
it - is read as the end of that day, since the record may have been published any
time on it.

Data source: this action does NOT call the SpyCloud API. It reads the exposures
already attached to the case, exactly like Filter Passwords By Policy.

Sensitive data: no password value is read or surfaced. The JSON result carries
only timestamps, counts, and the decision.
"""

from __future__ import annotations

import dataclasses
import re
from datetime import datetime, time, timezone
from typing import TYPE_CHECKING

from TIPCommon.base.action import ExecutionState

from ..core import datamodels
from ..core.base_action import BaseAction, parse_bool_param
from ..core.Constants import CHECK_PASSWORD_ROTATION_SCRIPT_NAME

if TYPE_CHECKING:
    from collections.abc import Sequence

    from TIPCommon.types import Entity, SingleJson

SCRIPT_NAME = CHECK_PASSWORD_ROTATION_SCRIPT_NAME

LAST_RESET_PARAM = "Last Password Reset Time"
EMAIL_PARAM = "Email"
PASSWORD_EXPOSURES_ONLY_PARAM = "Password Exposures Only"
DEFAULT_PASSWORD_EXPOSURES_ONLY = True

RESET_NEEDED = 1
RESET_NOT_NEEDED = 0

DATE_ONLY_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}")


def _event_has_password(props: SingleJson) -> bool:
    """Report whether an exposure event involves a password at all.

    Unlike Filter Passwords By Policy this does not require the plaintext value:
    the connector's boolean flags are enough to know a password was exposed, and
    they are present whether or not secret retention was enabled.
    """
    if datamodels.collect_plaintext_passwords(props):
        return True
    return any(
        str(props.get(key, "")).strip().lower() in ("true", "yes", "1", "t")
        for key in ("spycloud_has_plaintext_password", "spycloud_has_password")
    )


def _parse_publish_date(raw_date: str | None) -> datetime | None:
    """Parse an exposure publish date, reading a day-granular value as end of day.

    SpyCloud publish dates carry no real time of day: they arrive either as a bare
    ``YYYY-MM-DD`` or as that date at midnight UTC (``2026-06-14T00:00:00Z``).
    ``parse_timestamp`` puts both at midnight UTC, which would let a password change
    later that same day look newer than a record published after it.
    """
    published = datamodels.parse_timestamp(raw_date)
    if published is not None and (DATE_ONLY_PATTERN.fullmatch(str(raw_date).strip()) or published.time() == time.min):
        published = datetime.combine(published.date(), time.max, tzinfo=timezone.utc)
    return published


def _extract_latest_publish_date(
    alerts: Sequence[object],
    email_filter: str,
    password_exposures_only: bool,
) -> tuple[datetime | None, str, int, int]:
    """Scan the case's alerts and extract the newest publish date among matching exposures.

    Returns the newest parsed publish date, the raw string it was parsed from, how many
    exposures matched the filters, and how many of those carried no usable date.
    """
    latest_publish: datetime | None = None
    latest_publish_raw = ""
    considered = 0
    undated = 0

    for alert in alerts:
        for event in getattr(alert, "security_events", []) or []:
            props = getattr(event, "additional_properties", {}) or {}
            if not datamodels.is_spycloud_event(props):
                continue
            if password_exposures_only and not _event_has_password(props):
                continue
            if email_filter:
                email = str(props.get("spycloud_email", "") or "").strip().lower()
                if email != email_filter:
                    continue
            considered += 1
            raw_date = datamodels.event_publish_date(props)
            published = _parse_publish_date(raw_date)
            if published is None:
                undated += 1
                continue
            if latest_publish is None or published > latest_publish:
                latest_publish = published
                latest_publish_raw = raw_date

    return latest_publish, latest_publish_raw, considered, undated


def _evaluate_rotation_status(
    last_reset: datetime | None,
    latest_publish: datetime | None,
    undated: int,
) -> tuple[bool, str]:
    """Decide whether the password was already rotated after the newest exposure.

    Defaults to "not rotated" whenever the comparison cannot be made, so an exposure
    we cannot prove is stale still gets remediated.
    """
    if last_reset is None:
        return False, "no usable last password reset time was supplied, so the exposure is treated as live"
    if latest_publish is None:
        return False, (
            "no SpyCloud exposure on this case carries a publish date to compare against, "
            "so the exposure is treated as live"
        )
    if undated > 0:
        return False, (
            f"{undated} matching exposure(s) on this case carry no usable publish date "
            "and cannot be proven stale, so the exposure is treated as live"
        )
    if last_reset > latest_publish:
        return True, (
            "the password was changed after the most recent exposure was published, "
            "so the exposed credential is already dead"
        )
    return False, (
        "the most recent exposure was published at or after the last password change, "
        "so the exposed credential may still be live"
    )


@dataclasses.dataclass(slots=True, frozen=True)
class _RotationSummary:
    """The outcome of comparing the last password change against the exposures."""

    rotated: bool
    reason: str
    last_reset: datetime | None
    latest_publish: datetime | None
    considered: int


def _build_output_message(summary: _RotationSummary) -> str:
    """Render the human-readable summary shown on the playbook step."""
    if summary.rotated and summary.last_reset is not None and summary.latest_publish is not None:
        return (
            f"No reset required: {summary.reason}. Last password change "
            f"{summary.last_reset.isoformat()} is newer than the latest exposure "
            f"published {summary.latest_publish.isoformat()} "
            f"({summary.considered} exposure(s) considered)."
        )
    return f"Reset required: {summary.reason} ({summary.considered} exposure(s) considered)."


class CheckPasswordRotation(BaseAction):
    """Compare the IdP's last password change against the case's exposure publish dates."""

    def _extract_action_parameters(self) -> None:
        """Read the action parameters as raw strings."""
        self.params.last_reset_raw = self._extract_raw_param(LAST_RESET_PARAM)
        self.params.email_raw = self._extract_raw_param(EMAIL_PARAM)
        self.params.password_exposures_only_raw = self._extract_raw_param(PASSWORD_EXPOSURES_ONLY_PARAM)

    def _validate_params(self) -> None:
        """Convert the raw parameters into the values the comparison uses."""
        self.params.email_filter = self.params.email_raw.lower()
        self.params.last_reset = datamodels.parse_timestamp(self.params.last_reset_raw)
        self.params.password_exposures_only = parse_bool_param(
            PASSWORD_EXPOSURES_ONLY_PARAM,
            self.params.password_exposures_only_raw,
            DEFAULT_PASSWORD_EXPOSURES_ONLY,
        )

    def _perform_action(self, _: Entity | None = None) -> None:
        """Find the newest matching exposure and decide whether a reset is still needed."""
        alerts = self.soar_action.case.alerts or []
        self.logger.info(f"Scanning {len(alerts)} alert(s) in the case")

        latest_publish, latest_publish_raw, considered, undated = _extract_latest_publish_date(
            alerts,
            self.params.email_filter,
            self.params.password_exposures_only,
        )
        last_reset = self.params.last_reset
        rotated, reason = _evaluate_rotation_status(last_reset, latest_publish, undated)
        self.result_value = RESET_NOT_NEEDED if rotated else RESET_NEEDED

        self.json_results = {
            "case_id": str(getattr(self.soar_action, "case_id", "") or ""),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "email_filter": self.params.email_filter,
            "password_exposures_only": self.params.password_exposures_only,
            "last_password_reset": last_reset.isoformat() if last_reset else "",
            "last_password_reset_raw": self.params.last_reset_raw,
            "latest_exposure_publish_date": latest_publish.isoformat() if latest_publish else "",
            "latest_exposure_publish_date_raw": latest_publish_raw,
            "exposures_considered": considered,
            "exposures_without_publish_date": undated,
            "password_already_rotated": rotated,
            "reset_required": not rotated,
            "reason": reason,
        }
        self.output_message = _build_output_message(
            _RotationSummary(
                rotated=rotated,
                reason=reason,
                last_reset=last_reset,
                latest_publish=latest_publish,
                considered=considered,
            )
        )

    def _finalize(self) -> None:
        """Fail toward remediation: an error must not silently cancel a reset."""
        if self.execution_state == ExecutionState.FAILED:
            self.result_value = RESET_NEEDED


def main() -> None:
    """Run the Check Password Rotation action."""
    CheckPasswordRotation(SCRIPT_NAME).run()


if __name__ == "__main__":
    main()
