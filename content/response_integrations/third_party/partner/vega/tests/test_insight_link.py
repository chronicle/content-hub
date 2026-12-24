"""The link to the incident that the case shows: only a web address becomes a link."""

from __future__ import annotations

from typing import Any

import pytest

from vega.core.case_content import build_case_description, build_incident_insight, incident_link

LINK = "https://app.vega.io/incidents/list/01a2b3c4-d5e6-7f80-9a1b-2c3d4e5f6a7b"


def _incident(link: str) -> dict[str, Any]:
    return {
        "id": "01a2b3c4-d5e6-7f80-9a1b-2c3d4e5f6a7b",
        "vegaUniqueIncidentId": "INC-CD34E",
        "verdict": "MALICIOUS",
        "investigationStatus": "COMPLETED",
        "verdictReasoning": "The account signed in from two countries within five minutes.",
        "incidentFindings": ["Impossible travel"],
        "incidentSummary": "An account takeover.",
        "link": link,
    }


def test_a_web_address_is_shown_as_a_link_that_cannot_reach_the_page_that_opened_it() -> None:
    insight = build_incident_insight(_incident(LINK))
    assert f"href='{LINK}'" in insight
    assert "target='_blank' rel='noopener noreferrer'" in insight
    # The description is plain text, where SecOps makes no link: the link is the insight's only.
    assert LINK not in build_case_description(_incident(LINK))


@pytest.mark.parametrize(
    "link",
    [
        "javascript:alert(document.cookie)",
        "JaVaScRiPt:alert(1)",
        "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "//attacker.example/incidents",
        "app.vega.io/incidents/list/1",
        "http://[::1",
    ],
)
def test_anything_else_is_not_passed_on(link: str) -> None:
    incident = _incident(link)
    assert incident_link(incident) == ""
    assert "<a " not in build_incident_insight(incident)
    assert link not in build_case_description(incident)
