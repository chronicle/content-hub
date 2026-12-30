"""SpyCloud Enterprise - Filter Passwords By Policy.

Decides whether a case's exposed passwords still matter under the organization's
password policy, so the identity-provider password response playbooks (Entra ID and
Okta) can gate a password reset.

The action reads the plaintext password values the connector flattened onto the
case's security events (present only when the connector's "Include Plaintext
Secrets" option was enabled at collection time) and drops any password that does
not satisfy the configured policy:

  - Minimum Password Length: passwords shorter than this are dropped.
  - Require Symbol: when enabled, passwords with no punctuation symbol are dropped.

A password that still matches the policy is one the identity provider would accept,
so an exposed copy of it is a live account-takeover risk worth resetting. ``result_value``
is the number of policy-conforming exposed passwords that remain after filtering and
are tied to an email address; the playbook resets the user's password only when it is
greater than zero. A matching password with no email still counts toward ``remaining``
in the JSON result, but not toward ``result_value``: with no identity to act on, a
reset step would receive an empty target.

Data source: this action does NOT call the SpyCloud API. It reads the exposures
already attached to the case, exactly like Get Watchlist Exposures.

Sensitive data: plaintext passwords are never surfaced. The JSON result reports
only counts, the configured policy, and length-only masked placeholders, alongside
the case ID and a UTC timestamp for audit.

The JSON result also carries ``all_exposed_emails``: every exposed identity on the
case regardless of whether it came with a password. ``emails_with_remaining_passwords``
is empty on a case whose only exposure is a severity 30 session cookie theft, so the
playbook's session-clearing step binds to ``all_exposed_emails`` instead to stay
independent of the password outcome.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from TIPCommon.base.action import ExecutionState

from ..core import datamodels
from ..core.base_action import BaseAction, parse_bool_param, parse_int_param
from ..core.Constants import FILTER_PASSWORDS_BY_POLICY_SCRIPT_NAME

if TYPE_CHECKING:
    from collections.abc import Sequence

    from TIPCommon.types import Entity, SingleJson

SCRIPT_NAME = FILTER_PASSWORDS_BY_POLICY_SCRIPT_NAME

MIN_LENGTH_PARAM = "Minimum Password Length"
REQUIRE_SYMBOL_PARAM = "Require Symbol"
DEFAULT_MIN_LENGTH = 8
DEFAULT_REQUIRE_SYMBOL = True


@dataclasses.dataclass(slots=True, frozen=True)
class _PasswordPolicy:
    """The password policy an exposed password must match to still warrant a reset."""

    minimum_length: int
    require_symbol: bool


def _sort_passwords_into_bucket(
    passwords: list[str],
    policy: _PasswordPolicy,
    bucket: SingleJson,
) -> int:
    """Add each password to the bucket's kept or dropped list as a masked entry.

    Returns:
        How many of the passwords still match the policy.
    """
    kept = 0
    for password in passwords:
        entry = {
            "masked": datamodels.mask_password(password),
            "length": len(password),
            "has_symbol": datamodels.has_symbol(password),
        }
        if datamodels.password_matches_policy(password, policy.minimum_length, policy.require_symbol):
            kept += 1
            bucket["kept"].append(entry)
        else:
            bucket["dropped"].append(entry)
    return kept


def _filter_case_passwords(
    alerts: Sequence[object],
    policy: _PasswordPolicy,
) -> tuple[SingleJson, int, int, list[str]]:
    """Apply the password policy to every exposed password on the case.

    Groups the decision per exposed identity so an analyst can see which user's
    exposure drove the reset. Values are masked; only lengths and pass/fail are
    recorded.

    Returns the per-email buckets, how many passwords were examined in total, how
    many of those still match the policy, and every exposed identity on the case.

    The last list is deliberately independent of the password filtering: a case can
    carry exposures with no password at all (a severity 30 session cookie theft, for
    instance), and the session-clearing path still needs an identity to act on.
    """
    per_email: SingleJson = {}
    total_passwords = 0
    remaining = 0
    all_emails: set[str] = set()

    for alert in alerts:
        for event in getattr(alert, "security_events", []) or []:
            props = getattr(event, "additional_properties", {}) or {}
            if not datamodels.is_spycloud_event(props):
                continue
            email = str(props.get("spycloud_email", "") or "").strip().lower()
            if email:
                all_emails.add(email)
            passwords = datamodels.collect_plaintext_passwords(props)
            if not passwords:
                continue
            bucket = per_email.setdefault(email, {"email": email, "kept": [], "dropped": []})
            total_passwords += len(passwords)
            remaining += _sort_passwords_into_bucket(passwords, policy, bucket)

    return per_email, total_passwords, remaining, sorted(all_emails)


def _count_resettable_passwords(per_email: SingleJson) -> int:
    """Count the policy-matching passwords tied to an email address.

    Only these can drive a reset. The JSON result keeps the full ``remaining`` count,
    but a result above zero with no email to act on would send the playbook into a
    reset step with an empty target.
    """
    return sum(len(data["kept"]) for data in per_email.values() if data["email"])


def _build_output_message(
    total_passwords: int,
    remaining: int,
    policy: _PasswordPolicy,
) -> str:
    """Render the human-readable summary shown on the playbook step."""
    dropped = total_passwords - remaining
    if total_passwords == 0:
        return (
            "No plaintext passwords were present on the case events. "
            "Ensure the connector's 'Include Plaintext Secrets' option is "
            "enabled if a reset decision requires the raw values."
        )
    if remaining > 0:
        return (
            f"{remaining} of {total_passwords} exposed password(s) match the "
            f"configured policy (minimum length {policy.minimum_length}, "
            f"require symbol {policy.require_symbol}); {dropped} dropped."
        )
    return (
        f"All {total_passwords} exposed password(s) were dropped by the "
        f"configured policy (minimum length {policy.minimum_length}, "
        f"require symbol {policy.require_symbol}); no reset required."
    )


class FilterPasswordsByPolicy(BaseAction):
    """Filter the case's exposed passwords against the configured password policy."""

    def _extract_action_parameters(self) -> None:
        """Read the action parameters as raw strings."""
        self.params.minimum_length_raw = self._extract_raw_param(MIN_LENGTH_PARAM)
        self.params.require_symbol_raw = self._extract_raw_param(REQUIRE_SYMBOL_PARAM)

    def _validate_params(self) -> None:
        """Convert the policy parameters and reject a minimum length below 1."""
        minimum_length = parse_int_param(MIN_LENGTH_PARAM, self.params.minimum_length_raw, DEFAULT_MIN_LENGTH)
        if minimum_length < 1:
            raise ValueError(f'"{MIN_LENGTH_PARAM}" must be at least 1.')
        require_symbol = parse_bool_param(REQUIRE_SYMBOL_PARAM, self.params.require_symbol_raw, DEFAULT_REQUIRE_SYMBOL)
        self.params.policy = _PasswordPolicy(minimum_length=minimum_length, require_symbol=require_symbol)
        self.logger.info(f"Password policy: minimum length {minimum_length}, require symbol {require_symbol}")

    def _perform_action(self, _: Entity | None = None) -> None:
        """Evaluate every exposed password on the case and report what still matches."""
        policy: _PasswordPolicy = self.params.policy
        alerts = self.soar_action.case.alerts or []
        self.logger.info(f"Scanning {len(alerts)} alert(s) in the case")

        per_email, total_passwords, remaining, all_exposed_emails = _filter_case_passwords(
            alerts,
            policy,
        )
        emails_with_remaining = sorted(data["email"] for data in per_email.values() if data["email"] and data["kept"])
        self.result_value = _count_resettable_passwords(per_email)

        self.json_results = {
            "case_id": str(getattr(self.soar_action, "case_id", "") or ""),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "policy": {
                "minimum_length": policy.minimum_length,
                "require_symbol": policy.require_symbol,
            },
            "total_passwords": total_passwords,
            "remaining": remaining,
            "dropped": total_passwords - remaining,
            "emails_with_remaining_passwords": emails_with_remaining,
            "all_exposed_emails": all_exposed_emails,
            "results_by_email": list(per_email.values()),
        }
        self.output_message = _build_output_message(total_passwords, remaining, policy)
        if remaining > self.result_value:
            self.output_message += (
                f" {remaining - self.result_value} matching password(s) carry no email address "
                "and are not counted in the result value, since there is no identity to reset."
            )

    def _finalize(self) -> None:
        """Report no remaining passwords when the action fails."""
        if self.execution_state == ExecutionState.FAILED:
            self.result_value = 0


def main() -> None:
    """Run the Filter Passwords By Policy action."""
    FilterPasswordsByPolicy(SCRIPT_NAME).run()


if __name__ == "__main__":
    main()
