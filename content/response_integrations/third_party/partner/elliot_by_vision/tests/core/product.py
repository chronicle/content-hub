from __future__ import annotations

import dataclasses

from TIPCommon.types import SingleJson


@dataclasses.dataclass(slots=True)
class Vision:
    """In-memory stand-in for the Vision API and the SOAR platform."""

    ip_profiles: dict[str, SingleJson] = dataclasses.field(default_factory=dict)
    domain_profiles: dict[str, SingleJson] = dataclasses.field(default_factory=dict)
    triage_response: SingleJson | None = None
    triage_status: int = 200
    triage_payloads: list[SingleJson] = dataclasses.field(default_factory=list)
    auth_failure: bool = False
    rate_limited_once: bool = False
    sdk_calls: list[tuple[str, SingleJson]] = dataclasses.field(default_factory=list)
    case_priority: int = 60

    def case_metadata(self) -> SingleJson:
        """The fields CyberCaseLazy needs; the case content itself comes from the test."""
        return {
            "identifier": "101",
            "creation_time": 1765180800000,
            "modification_time": 1765180800000,
            "alert_count": 1,
            "priority": self.case_priority,
            "is_touched": False,
            "is_merged": False,
            "is_important": False,
            "environment": "Default Environment",
            "assigned_user": "",
            "title": "Vision detection",
            "description": "",
            "status": 1,
            "is_incident": False,
            "stage": "Triage",
            "has_suspicious_entity": False,
            "high_risk_products": [],
            "is_locked": False,
            "has_workflow": False,
            "sla_expiration_unix_time": None,
            "additional_properties": {},
        }

    def sdk_paths(self) -> list[str]:
        return [path for path, _ in self.sdk_calls]
