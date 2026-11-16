from __future__ import annotations

from unittest.mock import Mock

from ..core.Remediator import SoarRemediator


def _remediator(state: dict) -> SoarRemediator:
    return SoarRemediator(
        flare_manager=Mock(),
        siemplify=Mock(),
        state=state,
        logger_instance=Mock(),
    )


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
