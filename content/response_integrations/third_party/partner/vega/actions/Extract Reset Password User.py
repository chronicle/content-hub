from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.base_action import VegaApiAction
from ..core.case_context import current_incident_id
from ..core.case_events import case_events
from ..core.constants import EXTRACT_RESET_PASSWORD_USER_SCRIPT_NAME
from ..core.mapping import reset_password_users_from_payload

if TYPE_CHECKING:
    from TIPCommon.types import SingleJson


def _event_payload(event: object) -> SingleJson:
    if isinstance(event, dict):
        payload = dict(event)
    else:
        payload = {}
        extra = getattr(event, "additional_properties", None)
        if isinstance(extra, dict):
            payload.update(extra)
        for key in ("recommended_actions", "recommendedActions", "vega_reset_password_user", "details", "user"):
            value = getattr(event, key, None)
            if value not in (None, ""):
                payload.setdefault(key, value)
    extra = payload.get("additional_properties") or payload.get("additionalProperties")
    if isinstance(extra, dict):
        merged = dict(extra)
        merged.update(payload)
        return merged
    return payload


class ExtractResetPasswordUser(VegaApiAction):
    """Return the users Vega recommends a password reset for on this case's incident."""

    def __init__(self) -> None:
        super().__init__(EXTRACT_RESET_PASSWORD_USER_SCRIPT_NAME)

    def _perform_action(self, _: object = None) -> None:
        users: list[str] = []
        incident_id = current_incident_id(self.soar_action)
        if incident_id:
            # Vega's recommended actions belong to the incident. The case's
            # events are the signals' raw events and do not carry them.
            users.extend(reset_password_users_from_payload(self.api_client.get_incident(incident_id) or {}))
        for event in case_events(self.soar_action):
            for user in reset_password_users_from_payload(_event_payload(event)):
                if user not in users:
                    users.append(user)
        self.json_results = {"user_id": ",".join(users), "users": users}
        if not users:
            self.result_value = False
            self.output_message = "Vega recommends no password reset on this case's incident."
            return
        self.output_message = f"Vega recommends a password reset for {len(users)} user(s)."


def main() -> None:
    ExtractResetPasswordUser().run()


if __name__ == "__main__":
    main()
