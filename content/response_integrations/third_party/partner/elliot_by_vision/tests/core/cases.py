from __future__ import annotations

from TIPCommon.types import SingleJson

from elliot_by_vision.core.snapshot import CaseView
from elliot_by_vision.tests.common import C2_IP, HIGH_RISK_DOMAIN

ANALYST_EMAIL = "dana.levi@customer.example"


def entity(identifier: str, entity_type: str, internal: bool = False) -> SingleJson:
    return {
        "identifier": identifier,
        "entity_type": entity_type,
        "is_internal": internal,
        "is_suspicious": False,
        "additional_properties": {},
    }


def event(index: int, user: str = ANALYST_EMAIL) -> SingleJson:
    return {
        "name": "Outbound connection",
        "event_time": f"2026-12-08T11:{index % 60:02d}:00Z",
        "source_ip": "10.0.0.15",
        "destination_ip": C2_IP,
        "principal_user": user,
        "description": f"connection {index} " + "x" * 50,
    }


def vision_case(events: int = 2, severity: int = 80, extra_entities: list[SingleJson] | None = None) -> CaseView:
    entities = [
        entity(C2_IP, "ADDRESS"),
        entity("10.0.0.15", "ADDRESS", internal=True),
        entity(HIGH_RISK_DOMAIN.upper(), "DOMAIN"),
        entity(ANALYST_EMAIL.upper(), "USERUNIQNAME"),
        *(extra_entities or []),
    ]
    alert = {
        "identifier": "alert-1",
        "name": "Vision - Network connection to Vision C2 infrastructure",
        "rule_generator": "vision_network_c2",
        "product": "Google SecOps",
        "vendor": "Google",
        "severity": severity,
        "description": "Connection to an address in the Vision C2 feed",
        "external_id": "de_1234",
        "events": [event(i) for i in range(events)],
        "entities": entities,
    }
    return CaseView(case_id="101", title="Vision C2 contact from 10.0.0.15", priority=60, alerts=[alert])
