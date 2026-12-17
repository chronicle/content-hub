"""Tests for SpyCloud severity 30 (stolen session identity / session cookie theft)."""

from __future__ import annotations

from spy_cloud_enterprise.core import Parser
from spy_cloud_enterprise.core.spycloud_udm_converter import SpyCloudUdmConverter


class TestConverterSeverity30:
    """Severity 30 classification in the UDM converter."""

    def test_maps_to_critical(self) -> None:
        converter = SpyCloudUdmConverter()
        assert converter.map_spycloud_to_severity_label(30) == "critical"

    def test_risk_score_is_max(self) -> None:
        converter = SpyCloudUdmConverter()
        assert converter.calculate_risk_score({"severity": 30}) == 100

    def test_product_event_type_is_session_cookie_theft(self) -> None:
        converter = SpyCloudUdmConverter()
        assert (
            converter.get_product_event_type({"severity": 30})
            == "SpyCloud Session Cookie Theft"
        )

    def test_security_summary_describes_stolen_session(self) -> None:
        converter = SpyCloudUdmConverter()
        summary = converter.build_security_summary(
            {"severity": 30, "email": "victim@example.com"}
        )
        assert "stolen session" in summary
        assert "victim@example.com" in summary

    def test_sev30_with_malware_fields_is_not_classified_as_malware(self) -> None:
        """A sev30 record carrying malware-ish fields must keep its own classification."""
        converter = SpyCloudUdmConverter()
        record = {"severity": 30, "email": "victim@example.com", "log_id": "abc123"}
        assert converter.get_product_event_type(record) == "SpyCloud Session Cookie Theft"
        assert "stolen session" in converter.build_security_summary(record)


class TestParserSeverity30:
    """Severity 30 naming in the UDM parser builders."""

    @staticmethod
    def _udm_event() -> dict:
        return {
            "extensions": {"severity": 30, "email": "victim@example.com"},
            "metadata": {},
        }

    def test_rule_generator(self) -> None:
        assert (
            Parser.build_rule_generator_from_udm(self._udm_event())
            == "SpyCloud Session Cookie Theft"
        )

    def test_event_name(self) -> None:
        assert (
            Parser.build_event_name_from_udm(self._udm_event())
            == "SpyCloud Session Cookie Theft"
        )

    def test_alert_name_includes_identifier(self) -> None:
        assert (
            Parser.build_alert_name_from_udm(self._udm_event())
            == "SpyCloud Session Cookie Theft - victim@example.com"
        )


class TestAlertDescription:
    """The alert (and so the case) gets a one-line summary of the exposure."""

    def test_full_description(self) -> None:
        udm_event = {
            "metadata": {},
            "extensions": {
                "severity": 20,
                "email": "jane@acme.com",
                "spycloud_publish_date": "2026-12-10T00:00:00Z",
                "record_modification_date": "2026-12-15T08:30:00Z",
                "title": "Combolist",
            },
        }

        assert Parser.build_alert_description_from_udm(udm_event) == (
            "Plaintext Credential Exposure (severity 20) for jane@acme.com: "
            "published by SpyCloud on 2026-12-10, modified on 2026-12-15. Breach: Combolist."
        )

    def test_missing_parts_are_left_out(self) -> None:
        udm_event = {
            "metadata": {},
            "extensions": {
                "severity": 30,
                "email": "victim@example.com",
                "spycloud_publish_date": "2026-12-10",
                "record_modification_date": "2026-12-10",
            },
        }

        assert Parser.build_alert_description_from_udm(udm_event) == (
            "Session Cookie Theft (severity 30) for victim@example.com: published by SpyCloud on 2026-12-10."
        )

    def test_alert_carries_the_description(self) -> None:
        udm_event = {"metadata": {}, "extensions": {"severity": 25, "infected_machine_id": "m-1"}}

        alert = Parser.build_alert_from_udm_event(udm_event)

        assert alert.description == "Malware Infection (severity 25) for m-1."

    def test_event_carries_the_description_for_the_message_field(self) -> None:
        udm_event = {"metadata": {}, "extensions": {"severity": 25, "infected_machine_id": "m-1"}}

        event = Parser.build_alert_from_udm_event(udm_event).events[0]

        assert event["spycloud_description"] == "Malware Infection (severity 25) for m-1."


class TestCollectionLabel:
    """Each event carries a readable label for the pull that collected it."""

    def test_known_sources_get_a_label(self) -> None:
        expected = {"watchlist": "Published", "watchlist_modification": "Modified", "compass": "Compass"}
        for source, label in expected.items():
            udm_event = {"metadata": {}, "extensions": {"spycloud_collection_source": source}}

            assert Parser.flatten_udm_event_for_alert(udm_event)["spycloud_collection_label"] == label

    def test_unknown_source_gets_no_label(self) -> None:
        udm_event = {"metadata": {}, "extensions": {}}

        assert Parser.flatten_udm_event_for_alert(udm_event)["spycloud_collection_label"] == ""


class TestCaseGrouping:
    """Alerts for the same person share a grouping identifier, so they land in one case."""

    def test_same_user_shares_an_identifier_regardless_of_case(self) -> None:
        first = {"metadata": {}, "extensions": {"severity": 20, "email": "Jane@Acme.com"}}
        second = {"metadata": {}, "extensions": {"severity": 30, "email": "jane@acme.com"}}

        assert Parser.build_alert_from_udm_event(first).source_grouping_identifier == "SpyCloud:jane@acme.com"
        assert Parser.build_alert_from_udm_event(second).source_grouping_identifier == "SpyCloud:jane@acme.com"

    def test_machine_records_group_by_machine(self) -> None:
        udm_event = {"metadata": {}, "extensions": {"severity": 25, "infected_machine_id": "M-1"}}

        assert Parser.build_alert_from_udm_event(udm_event).source_grouping_identifier == "SpyCloud:m-1"


class TestAccountUsername:
    """The breached site's username is a separate entity field only when it differs from the email."""

    def test_username_same_as_email_is_left_out(self) -> None:
        udm_event = {"metadata": {}, "extensions": {"email": "Jane@acme.com", "username": "jane@acme.com"}}

        assert Parser.flatten_udm_event_for_alert(udm_event)["spycloud_account_username"] == ""

    def test_distinct_username_is_kept(self) -> None:
        udm_event = {"metadata": {}, "extensions": {"email": "jane@acme.com", "username": "jdoe"}}

        assert Parser.flatten_udm_event_for_alert(udm_event)["spycloud_account_username"] == "jdoe"


class TestEmptyTimeFields:
    """Empty time fields are left off the event so SecOps does not show 1970-01-01."""

    def test_empty_infected_time_is_dropped(self) -> None:
        flattened = Parser.flatten_udm_event_for_alert({"metadata": {}, "extensions": {}})

        assert "spycloud_infected_time" not in flattened

    def test_present_infected_time_is_kept(self) -> None:
        udm_event = {"metadata": {}, "extensions": {"infected_time": "2026-12-01T10:00:00Z"}}

        assert Parser.flatten_udm_event_for_alert(udm_event)["spycloud_infected_time"] == "2026-12-01T10:00:00Z"
