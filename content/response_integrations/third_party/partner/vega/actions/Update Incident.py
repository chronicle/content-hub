from __future__ import annotations

from TIPCommon.extraction import extract_action_param

from ..core.base_action import VegaApiAction
from ..core.case_context import current_incident_id
from ..core.constants import UPDATE_INCIDENT_SCRIPT_NAME
from ..core.utils import parse_csv_list, to_graphql_enum


class UpdateIncident(VegaApiAction):
    """Update Vega incident user status, severity, verdict, assignees, and/or comment."""

    def __init__(self) -> None:
        super().__init__(UPDATE_INCIDENT_SCRIPT_NAME)
        self.incident_ids_raw: str = ""
        self.user_status: str = ""
        self.severity: str = ""
        self.verdict: str = ""
        self.reasoning: str = ""
        self.comment: str = ""
        self.emails_raw: str = ""

    def _extract_action_parameters(self) -> None:
        self.incident_ids_raw = extract_action_param(
            self.soar_action, param_name="Incident IDs", default_value="", print_value=True
        )
        self.user_status = extract_action_param(
            self.soar_action, param_name="User Status", default_value="", print_value=True
        )
        self.severity = extract_action_param(
            self.soar_action, param_name="Severity", default_value="", print_value=True
        )
        self.verdict = extract_action_param(self.soar_action, param_name="Verdict", default_value="", print_value=True)
        self.reasoning = extract_action_param(
            self.soar_action, param_name="Verdict Reasoning", default_value="", print_value=True
        )
        self.comment = extract_action_param(self.soar_action, param_name="Comment", default_value="", print_value=True)
        self.emails_raw = extract_action_param(
            self.soar_action, param_name="Assignee Emails", default_value="", print_value=True
        )

    def _perform_action(self, _=None) -> None:
        incident_ids = parse_csv_list(self.incident_ids_raw)
        if not incident_ids:
            current = current_incident_id(self.soar_action)
            if current:
                incident_ids = [current]
        if not incident_ids:
            raise ValueError("Incident IDs are required. Enter them, or run this action on a Vega alert.")
        payload = {"incidentIds": incident_ids}
        user_status = str(self.user_status or "").strip()
        severity = str(self.severity or "").strip()
        verdict = str(self.verdict or "").strip()
        reasoning = str(self.reasoning or "").strip()
        comment = str(self.comment or "").strip()
        emails = parse_csv_list(self.emails_raw)
        if user_status:
            payload["userStatus"] = to_graphql_enum(user_status).upper()
        if severity:
            payload["severity"] = to_graphql_enum(severity).upper()
        if reasoning and not verdict:
            # Vega stores a verdict written here as the analyst's verdict, which
            # overrides the AI's. Filling in NA would erase the verdict on the incident.
            raise ValueError("Verdict is required when Verdict Reasoning is set.")
        if verdict:
            payload["verdict"] = {"value": to_graphql_enum(verdict).upper(), "reasoning": reasoning}
        if comment:
            payload["comment"] = comment
        if emails:
            payload["assigneeEmails"] = emails
        result = self.api_client.update_incidents(payload)
        self.json_results = result
        self.output_message = f"Updated {len(incident_ids)} Vega incident(s)."


def main() -> None:
    UpdateIncident().run()


if __name__ == "__main__":
    main()
