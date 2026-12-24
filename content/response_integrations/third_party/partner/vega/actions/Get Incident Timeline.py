from __future__ import annotations

from TIPCommon.extraction import extract_action_param

from ..core.base_action import VegaApiAction
from ..core.case_context import current_incident_id
from ..core.constants import GET_INCIDENT_TIMELINE_SCRIPT_NAME
from ..core.mapping import is_graphql_alert_id


class GetIncidentTimeline(VegaApiAction):
    """Fetch the full getIncidentTimeline for a Vega incident."""

    def __init__(self) -> None:
        super().__init__(GET_INCIDENT_TIMELINE_SCRIPT_NAME)
        self.incident_id: str = ""

    def _extract_action_parameters(self) -> None:
        self.incident_id = extract_action_param(
            self.soar_action,
            param_name="Incident ID",
            default_value="",
            print_value=True,
        )

    def _perform_action(self, _: object = None) -> None:
        incident_id = str(self.incident_id or "").strip() or current_incident_id(self.soar_action)
        if not incident_id:
            raise ValueError("Incident ID is required. Enter it, or run this action on a Vega case or alert.")
        if not is_graphql_alert_id(incident_id):
            # The timeline query takes the incident's UUID only; INC-… ids are looked up first.
            incident = self.api_client.get_incident(incident_id)
            if not incident:
                raise ValueError(f"Vega has no incident {incident_id}.")
            incident_id = str(incident.get("id") or incident_id)
        events = self.api_client.get_all_incident_timeline(incident_id)
        self.json_results = {
            "events": events,
            "total": len(events),
            "limit": len(events),
            "offset": 0,
        }
        self.output_message = f"Fetched {len(events)} timeline event(s) for Vega incident {incident_id}."


def main() -> None:
    GetIncidentTimeline().run()


if __name__ == "__main__":
    main()
