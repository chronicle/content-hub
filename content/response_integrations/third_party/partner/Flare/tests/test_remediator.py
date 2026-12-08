from __future__ import annotations

from unittest.mock import Mock

from ..core.Remediator import (
    SoarRemediator,
    extract_flare_uids_from_obj,
)
from ..core.constants import REMEDIATION_CLOSE_LOOKBACK_SECONDS


def _remediator(state: dict) -> SoarRemediator:
    return SoarRemediator(
        flare_manager=Mock(),
        siemplify=Mock(),
        state=state,
        logger_instance=Mock(),
    )


TICKET = "747671:domain_ip_address/flare/scatterholt.vercel.tech/520415225:test-67"
UID = "domain_ip_address/flare/scatterholt.vercel.tech/520415225"


class TestRemediationCheckpoint:
    def test_first_run_records_now_and_skips_closed_cases(self) -> None:
        remediator = _remediator({})
        remediator.fetch_closed_flare_cases = Mock()

        result = remediator.run_once()

        remediator.fetch_closed_flare_cases.assert_not_called()
        remediator.flare.remediate_events.assert_not_called()
        assert result["checkpoint_used"] == "START_FROM_NOW"
        assert result["alerts_checked"] == 0
        assert result["new_checkpoint_saved"]
        assert (
            result["state"]["last_successful_check_timestamp"]
            == result["new_checkpoint_saved"]
        )

    def test_empty_window_advances_the_checkpoint(self) -> None:
        remediator = _remediator(
            {
                "last_successful_check_timestamp": "2026-11-01T00:00:00Z",
                "processed_alerts": {},
            }
        )
        remediator.fetch_closed_flare_cases = Mock(return_value=[])

        result = remediator.run_once()

        remediator.flare.remediate_events.assert_not_called()
        assert result["alerts_checked"] == 0
        assert result["new_checkpoint_saved"]
        assert (
            result["state"]["last_successful_check_timestamp"]
            == result["new_checkpoint_saved"]
        )
        assert result["state"]["last_successful_check_timestamp"] != "2026-11-01T00:00:00Z"

    def test_closed_case_without_a_uid_keeps_the_checkpoint(self) -> None:
        remediator = _remediator(
            {
                "last_successful_check_timestamp": "2026-11-01T00:00:00Z",
                "processed_alerts": {},
            }
        )
        remediator.fetch_closed_flare_cases = Mock(
            return_value=[("case:1", {"ticket_id": "abc"})]
        )

        result = remediator.run_once()

        assert result["new_checkpoint_saved"] is None
        assert result["state"]["last_successful_check_timestamp"] == "2026-11-01T00:00:00Z"
        remediator.flare.remediate_events.assert_not_called()

    def test_query_start_applies_lookback_overlap(self) -> None:
        remediator = _remediator(
            {"last_successful_check_timestamp": "2026-11-01T12:00:00Z"}
        )
        start = remediator.get_query_start_time()
        assert start is not None
        ms = remediator._query_start_ms(start)
        expected = int(start.timestamp() * 1000) - (
            REMEDIATION_CLOSE_LOOKBACK_SECONDS * 1000
        )
        assert ms == expected

    def test_overlap_skips_already_processed_case(self) -> None:
        remediator = _remediator(
            {
                "last_successful_check_timestamp": "2026-11-01T00:00:00Z",
                "processed_alerts": {
                    "case:148121": {
                        "flare_uids": [UID],
                        "action": "remediate",
                        "processed_at": "2026-11-01T00:00:00Z",
                        "status": "closed",
                    }
                },
                "tracked_tickets": [TICKET],
            }
        )
        remediator.flare.remediate_events.return_value = {
            "applied": 0,
            "applied_uids": [],
            "errors": [],
        }
        remediator._search_closed_cases = Mock(
            return_value=[
                {
                    "id": "148121",
                    "alerts": [
                        {"ticket_id": TICKET, "extensions": {"FlareUid": UID}}
                    ],
                }
            ]
        )

        result = remediator.run_once()

        remediator.flare.remediate_events.assert_not_called()
        assert result["already_processed_skipped"] == 1
        assert result["new_checkpoint_saved"]


class TestTrackedCloseSync:
    def test_first_run_stores_tickets_and_does_not_remediate(self) -> None:
        remediator = _remediator({})
        remediator.fetch_closed_flare_cases = Mock()

        result = remediator.run_once(ingest_tickets=[TICKET])

        remediator.fetch_closed_flare_cases.assert_not_called()
        remediator.flare.remediate_events.assert_not_called()
        assert result["checkpoint_used"] == "START_FROM_NOW"
        assert result["state"]["tracked_tickets"] == [TICKET]

    def test_tracked_closed_ticket_is_remediated(self) -> None:
        remediator = _remediator(
            {
                "last_successful_check_timestamp": "2026-11-01T00:00:00Z",
                "processed_alerts": {},
                "tracked_tickets": [TICKET],
            }
        )
        remediator.flare.remediate_events.return_value = {
            "applied": 1,
            "applied_uids": [UID],
            "errors": [],
        }
        remediator._search_closed_cases = Mock(
            return_value=[
                {
                    "id": "139297",
                    "alerts": [
                        {
                            "ticket_id": TICKET,
                            "extensions": {"FlareUid": UID},
                        }
                    ],
                }
            ]
        )

        result = remediator.run_once()

        remediator.flare.remediate_events.assert_called_once()
        assert remediator.flare.remediate_events.call_args.args[0] == [UID]
        assert result["remediated_count"] == 1
        assert result["new_checkpoint_saved"]

    def test_untracked_closed_case_is_ignored(self) -> None:
        remediator = _remediator(
            {
                "last_successful_check_timestamp": "2026-11-01T00:00:00Z",
                "processed_alerts": {},
                "tracked_tickets": [TICKET],
            }
        )
        remediator._search_closed_cases = Mock(
            return_value=[
                {
                    "id": "999",
                    "alerts": [
                        {
                            "ticket_id": "747671:other-event",
                            "extensions": {"FlareUid": "other-event"},
                        }
                    ],
                }
            ]
        )

        result = remediator.run_once()

        remediator.flare.remediate_events.assert_not_called()
        assert result["alerts_checked"] == 0
        assert result["new_checkpoint_saved"]


class TestOnePlatformDiscovery:
    def test_search_closed_cases_uses_list_cases_and_get_case(self) -> None:
        remediator = _remediator(
            {"last_successful_check_timestamp": "2026-11-01T00:00:00Z"}
        )
        client = Mock()
        client._paginate_results.return_value = [
            {"id": "148121", "status": "CLOSED", "updateTime": 1}
        ]
        client.get_case_overview_details.return_value = {
            "id": "148121",
            "alertCards": [
                {
                    "identifier": TICKET,
                    "extensions": {"FlareUid": UID},
                }
            ],
        }

        remediator._one_platform_client = Mock(return_value=client)
        remediator._environment_name = Mock(return_value="Default Environment")
        remediator._fetch_involved_events = Mock(
            return_value=[
                {"_rawDataFields": {"flare_uid": UID, "product_log_id": UID}}
            ]
        )

        cases = remediator._search_closed_cases(
            remediator.get_query_start_time()
        )

        assert len(cases) == 1
        assert cases[0]["id"] == "148121"
        assert TICKET in remediator._ticket_ids_in(cases[0])
        assert UID in extract_flare_uids_from_obj(cases[0])
        client._paginate_results.assert_called()
        client.get_case_overview_details.assert_called_once()

    def test_search_closed_cases_returns_empty_without_one_platform(self) -> None:
        remediator = _remediator(
            {"last_successful_check_timestamp": "2026-11-01T00:00:00Z"}
        )
        remediator._one_platform_client = Mock(return_value=None)

        assert remediator._search_closed_cases(remediator.get_query_start_time()) == []


class TestUidExtraction:
    def test_extracts_uids_from_involved_events(self) -> None:
        case = {
            "id": 148121,
            "involvedEvents": [
                {"_rawDataFields": {"flare_uid": UID}},
            ],
            "alertCards": [{"identifier": TICKET}],
        }

        assert extract_flare_uids_from_obj(case) == {UID}

    def test_extracts_uids_from_every_cyber_alert_security_event(self) -> None:
        uid_a = "listing/dark_web/example/1"
        uid_b = "leaked_credential/stealer/example/2"
        case = {
            "id": 148121,
            "cyberAlerts": [
                {
                    "ticketId": f"747671:{uid_a}:test-97",
                    "extensions": {"FlareUid": uid_a},
                    "securityEvents": [
                        {
                            "_rawDataFields": {
                                "product_log_id": uid_a,
                                "flare_uid": uid_a,
                            }
                        }
                    ],
                },
                {
                    "ticketId": f"747671:{uid_b}:test-97",
                    "securityEvents": [
                        {
                            "additionalProperties": {
                                "productLogId": uid_b,
                                "flareUid": uid_b,
                            }
                        }
                    ],
                },
            ],
        }

        assert extract_flare_uids_from_obj(case) == {uid_a, uid_b}

    def test_ticket_id_alone_is_not_used_as_remediate_uid(self) -> None:
        case = {
            "id": 148120,
            "cyberAlerts": [
                {"ticketId": TICKET},
                {"ticketId": f"747671:service/open/example/9:test-1"},
            ],
        }

        assert extract_flare_uids_from_obj(case) == set()

    def test_extracts_flare_uid_from_raw_data_fields(self) -> None:
        case = {
            "id": 148120,
            "cyberAlerts": [
                {
                    "ticketId": TICKET,
                    "securityEvents": [
                        {"_rawDataFields": {"flare_uid": UID}}
                    ],
                }
            ],
        }

        assert extract_flare_uids_from_obj(case) == {UID}

    def test_tracked_multi_alert_case_remediates_all_uids(self) -> None:
        uid_a = "exposed_service/example/1"
        uid_b = "leaked_credential/example/2"
        ticket_a = f"747671:{uid_a}:test-97"
        ticket_b = f"747671:{uid_b}:test-97"
        remediator = _remediator(
            {
                "last_successful_check_timestamp": "2026-11-01T00:00:00Z",
                "processed_alerts": {},
                "tracked_tickets": [ticket_a, ticket_b],
            }
        )
        remediator.flare.remediate_events.return_value = {
            "applied": 2,
            "applied_uids": [uid_a, uid_b],
            "errors": [],
        }
        remediator._search_closed_cases = Mock(
            return_value=[
                {
                    "id": "148121",
                    "cyberAlerts": [
                        {
                            "ticketId": ticket_a,
                            "securityEvents": [
                                {"_rawDataFields": {"flare_uid": uid_a}}
                            ],
                        },
                        {
                            "ticketId": ticket_b,
                            "securityEvents": [
                                {"_rawDataFields": {"flare_uid": uid_b}}
                            ],
                        },
                    ],
                }
            ]
        )

        result = remediator.run_once()

        remediator.flare.remediate_events.assert_called_once()
        assert set(remediator.flare.remediate_events.call_args.args[0]) == {
            uid_a,
            uid_b,
        }
        assert result["remediated_count"] == 2
        assert result["new_checkpoint_saved"]
