"""The TI Collection Connector: unmasked by default, the switch, titles, caps, logs.

The planted-value sweep is generated from the independent path table of tests/test_core/test_masking.py: every
sensitive path of every case-shaped collection gets a unique value, and the run is checked on every surface.
"""

from __future__ import annotations

import json

import pytest
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.platform.script_output import MockConnectorOutput
from integration_testing.set_meta import set_metadata

from group_ib_ti.connectors import ti_collection_connector
from group_ib_ti.core.case_feeds import CASE_COLLECTIONS, EVENT_CAP_BYTES, STRING_CAP

from ..core.product import MockGroupIBTI
from ..test_core.test_masking import CASES, _plant

CURSOR = 1600000000000000
PAN = "4111111111111111"  # a public test card number
BASE = {
    "API login": "analyst@example.com",
    "API key": "test-api-key",
    "API URL": "https://tap.group-ib.com/api/v2/",
    "Verify SSL": "true",
    "Apply hunting rules": "true",
    "Start date": "2026-10-12",
    "Default case severity": "Medium",
    "Max records per run": "200",
    "DeviceProductField": "device_product",
    "EventClassId": "event_type",
    "PythonProcessTimeout": "630",
}


def _params(collection: str, mask: str | None = None) -> dict:
    params = {**BASE, "Collection": collection}
    if mask is not None:
        params["Mask sensitive data"] = mask
    return params


def _planted(collection: str) -> tuple[dict, list[str]]:
    """A record with a unique value on every sensitive path of ``collection`` (and its id where the profile reads
    it)."""
    sensitive, _safe = CASES[collection]
    profile = CASE_COLLECTIONS[collection]
    record: dict = {"seqUpdate": CURSOR + 1}
    _plant(record, profile.id_path, "rec-0001")
    values = []
    for i, path in enumerate(sensitive):
        value = f"PLANT-{i:02d}-{collection.split('/')[1]}"
        _plant(record, path, value)
        values.append(value)
    return record, values


def _page(records: list[dict]) -> dict:
    return {"count": len(records), "items": records, "seqUpdate": records[-1]["seqUpdate"]}


def _run(
    gib: MockGroupIBTI, collection: str, records: list[dict], params: dict, context: MockExternalContext | None = None
) -> None:
    gib.set_feed(collection, [_page(records)], CURSOR)
    set_metadata(parameters=params, external_context=context or MockExternalContext())(ti_collection_connector.main)()


def _surfaces(output: MockConnectorOutput) -> tuple[str, str]:
    """(events, everything else the alert carries) as text."""
    alerts = output.results.json_output.alerts
    events = json.dumps([a.events for a in alerts])
    titles = json.dumps([
        [
            a.name,
            a.rule_generator,
            a.display_id,
            a.ticket_id,
            a.source_grouping_identifier,
            a.description,
            a.source_system_url,
        ]
        for a in alerts
    ])
    return events, titles


COLLECTIONS_WITH_SECRETS = sorted(c for c, (sensitive, _) in CASES.items() if sensitive)


class TestPlantedSweepDefaultOff:
    @pytest.mark.parametrize("collection", COLLECTIONS_WITH_SECRETS)
    def test_every_planted_value_reaches_the_event_and_no_log_or_title(
        self,
        collection: str,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        gib: MockGroupIBTI,
    ) -> None:
        record, values = _planted(collection)
        with caplog.at_level("DEBUG"):
            _run(gib, collection, [record], _params(collection))
        events, titles = _surfaces(connector_output)
        for value in values:
            assert value in events, f"{collection}: {value} should arrive as delivered"
            assert value not in caplog.text, f"{collection}: {value} reached the log"
            assert value not in titles, f"{collection}: {value} reached a title (V3/V8)"


class TestPlantedSweepSwitchOn:
    @pytest.mark.parametrize("collection", COLLECTIONS_WITH_SECRETS)
    def test_with_the_switch_on_no_planted_value_survives_anywhere(
        self,
        collection: str,
        caplog: pytest.LogCaptureFixture,
        connector_output: MockConnectorOutput,
        gib: MockGroupIBTI,
    ) -> None:
        record, values = _planted(collection)
        with caplog.at_level("DEBUG"):
            _run(gib, collection, [record], _params(collection, "true"))
        events, titles = _surfaces(connector_output)
        for value in values:
            assert value not in events and value not in titles and value not in caplog.text, (
                f"{collection}: {value} survived"
            )


class TestDefaultAndTitles:
    def test_an_absent_parameter_reads_as_off_and_the_run_says_so_once(
        self, caplog: pytest.LogCaptureFixture, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        record = {
            "id": "a1",
            "seqUpdate": CURSOR + 1,
            "login": "user-1@example.invalid",
            "password": "Synthetic-Pass-1",
        }
        with caplog.at_level("INFO"):
            _run(gib, "compromised/account_group", [record], _params("compromised/account_group"))
        (alert,) = connector_output.results.json_output.alerts
        assert alert.events[0]["password"] == "Synthetic-Pass-1"
        assert caplog.text.count("Mask sensitive data: off") == 1
        assert "Mask sensitive data is OFF" not in caplog.text  # the old warning went with the old default

    def test_a_bank_card_title_carries_bin_and_last_four_while_the_event_carries_the_number(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        record = {
            "id": "c1",
            "seqUpdate": CURSOR + 1,
            "cardInfo": {"number": PAN, "issuer": {"issuer": "Example Bank"}},
        }
        _run(gib, "compromised/bank_card_group", [record], _params("compromised/bank_card_group"))
        (alert,) = connector_output.results.json_output.alerts
        assert alert.events[0]["cardInfo_number"] == PAN
        assert PAN not in alert.name and PAN not in alert.rule_generator
        assert "411111******1111" in alert.name

    def test_an_spd_bank_card_title_is_masked_and_the_event_is_not(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        record = {
            "id": "s1",
            "seqUpdate": CURSOR + 1,
            "type": "Bank Card",
            "value": {"value": PAN, "bankCard": {"number": PAN}},
        }
        _run(gib, "compromised/spd", [record], _params("compromised/spd"))
        (alert,) = connector_output.results.json_output.alerts
        assert alert.events[0]["value_bankCard_number"] == PAN and PAN not in alert.name

    @pytest.mark.parametrize("spelling", [" BANK CARD ", "bank card", "Bank card\t"])
    def test_an_spd_bank_card_spelled_otherwise_still_gets_a_masked_title(
        self, spelling: str, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # A card in a title is never more than BIN + last 4, whatever spelling and
        # case the server uses for `type`; the rule generator likewise.
        record = {
            "id": "s1",
            "seqUpdate": CURSOR + 1,
            "type": spelling,
            "value": {"value": PAN, "bankCard": {"number": PAN}},
        }
        _run(gib, "compromised/spd", [record], _params("compromised/spd"))
        (alert,) = connector_output.results.json_output.alerts
        assert PAN not in alert.name and PAN not in alert.rule_generator
        assert "411111******1111" in alert.name

    def test_an_spd_card_filed_under_another_type_gets_a_masked_title_and_a_full_event(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # Some "Bank Account Number" records carry a Luhn-valid 13-19-digit value - cards filed under another type.
        # The title never shows more than BIN + last 4 of a card; the event keeps the value as delivered (switch off).
        record = {
            "id": "s1",
            "seqUpdate": CURSOR + 1,
            "type": "Bank Account Number",
            "value": {"value": "4111 1111 1111 1111"},
        }
        _run(gib, "compromised/spd", [record], _params("compromised/spd"))
        (alert,) = connector_output.results.json_output.alerts
        assert "4111 1111 1111 1111" not in alert.name and PAN not in alert.name and PAN not in alert.rule_generator
        assert "411111******1111" in alert.name
        assert alert.events[0]["value_value"] == "4111 1111 1111 1111"

    def test_an_spd_account_number_that_is_not_luhn_valid_keeps_its_title(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        account = "1234567890123456"  # 16 digits, fails Luhn: an account number, not a card
        record = {"id": "s1", "seqUpdate": CURSOR + 1, "type": "Bank Account Number", "value": {"value": account}}
        _run(gib, "compromised/spd", [record], _params("compromised/spd"))
        (alert,) = connector_output.results.json_output.alerts
        assert account in alert.name

    def test_an_spd_bank_card_without_a_bankcard_object_gets_a_masked_title(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # Some "Bank Card" records carry bankCard null; the number is only in value.value.
        record = {"id": "s1", "seqUpdate": CURSOR + 1, "type": "Bank Card", "value": {"value": PAN, "bankCard": None}}
        _run(gib, "compromised/spd", [record], _params("compromised/spd"))
        (alert,) = connector_output.results.json_output.alerts
        assert PAN not in alert.name and PAN not in alert.rule_generator and "411111******1111" in alert.name
        assert alert.events[0]["value_value"] == PAN

    @pytest.mark.parametrize(
        "value",
        [4111111111111111, "4111.1111.1111.1111", "4111/1111/1111/1111", "4111_1111_1111_1111", "4111-1111-1111-1111"],
        ids=["json-number", "dots", "slashes", "underscores", "dashes"],
    )
    def test_an_spd_card_in_any_pan_format_gets_a_masked_title(
        self, value, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # The title check reads the same card grammar as the PAN rule (`_PAN_RUN`) - a JSON number, dots, slashes,
        # underscores and dashes - not only spaces and dashes.
        record = {"id": "s1", "seqUpdate": CURSOR + 1, "type": "Bank Account Number", "value": {"value": value}}
        _run(gib, "compromised/spd", [record], _params("compromised/spd"))
        (alert,) = connector_output.results.json_output.alerts
        assert PAN not in alert.name and str(value) not in alert.name and PAN not in alert.rule_generator
        assert "411111******1111" in alert.name

    def test_with_the_switch_on_an_spd_bank_card_event_is_masked(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        record = {
            "id": "s1",
            "seqUpdate": CURSOR + 1,
            "type": "Bank Card",
            "value": {"value": PAN, "bankCard": {"number": PAN}},
        }
        _run(gib, "compromised/spd", [record], _params("compromised/spd", "true"))
        (alert,) = connector_output.results.json_output.alerts
        assert alert.events[0]["value_bankCard_number"] == "411111******1111" and PAN not in json.dumps(alert.events)


class TestCaps:
    def test_a_huge_forum_post_is_cut_with_a_marker_and_the_event_fits(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        body = "p" * 499_520  # a large body, carried twice
        record = {
            "id": "f1",
            "seqUpdate": CURSOR + 1,
            "forum": "example-forum",
            "topic": "t",
            "message": body,
            "clear_message": body,
        }
        _run(gib, "darkweb/forums", [record], _params("darkweb/forums"))
        (alert,) = connector_output.results.json_output.alerts
        (event,) = alert.events
        assert event["message"].startswith("p" * 1000) and "[omitted " in event["message"]
        assert len(event["message"]) <= STRING_CAP + 40
        assert len(json.dumps(event).encode("utf-8")) <= EVENT_CAP_BYTES

    def test_a_public_leak_body_at_the_server_cap_passes_whole(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        data = "d" * 65_536
        record = {"id": "l1", "seqUpdate": CURSOR + 1, "data": data, "linkList": [{"source": "pastebin", "title": "t"}]}
        _run(gib, "osi/public_leak", [record], _params("osi/public_leak"))
        (alert,) = connector_output.results.json_output.alerts
        assert alert.events[0]["data"] == data


class TestPublicLeak:
    """A public leak is a public dump - never masked; a source-side cut is explained in the event."""

    DUMP = "PLANT-DUMP user-1@example.invalid:hunter2 4111111111111111"
    MATCH = {
        "commonKeywords": {"password": ["PLANT-MATCH-PW"], "token": ["PLANT-MATCH-TOKEN"]},
        "card": {"cardLuhnAlgorithm": [PAN]},
    }

    def _record(self, **extra) -> dict:
        return {
            "id": "l1",
            "seqUpdate": CURSOR + 1,
            "data": self.DUMP,
            "matches": self.MATCH,
            "linkList": [{"source": "paste.example", "title": "t"}],
            **extra,
        }

    @pytest.mark.parametrize("mask", [None, "false", "true"])
    def test_the_dump_and_its_matches_arrive_as_delivered_whatever_the_switch_and_never_reach_a_log_or_title(
        self, mask, caplog: pytest.LogCaptureFixture, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        with caplog.at_level("DEBUG"):
            _run(gib, "osi/public_leak", [self._record()], _params("osi/public_leak", mask))
        events, titles = _surfaces(connector_output)
        (alert,) = connector_output.results.json_output.alerts
        assert alert.events[0]["data"] == self.DUMP
        for value in ("PLANT-DUMP", "PLANT-MATCH-PW", "PLANT-MATCH-TOKEN", PAN):
            assert value in events, f"{value} should arrive unmasked"
            assert value not in caplog.text and value not in titles, f"{value} reached a log or a title"

    @pytest.mark.parametrize(("size", "shown"), [(12_400_000, "12.4 MB"), (40_100_000, "40.1 MB"), (70_000, "70 KB")])
    def test_a_source_cut_gets_a_note_with_the_full_size(
        self, size, shown, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        _run(gib, "osi/public_leak", [self._record(dataTruncated=True, size=size)], _params("osi/public_leak"))
        (alert,) = connector_output.results.json_output.alerts
        event = alert.events[0]
        assert event["data_note"] == (
            "data holds the first 64 KiB of a {} text, cut by Group-IB; the full text is available by record id".format(
                shown
            )
        )
        assert event["data"] == self.DUMP  # the note is a field of its own; `data` is untouched

    @pytest.mark.parametrize("size", [None, "big", True, -1, 0, 50_000, 65_535])
    def test_a_cut_without_a_usable_size_still_gets_the_note(
        self, size, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # A size under 64 KiB on a cut record cannot be the whole text; `size` is a character count on some records.
        _run(gib, "osi/public_leak", [self._record(dataTruncated=True, size=size)], _params("osi/public_leak"))
        (alert,) = connector_output.results.json_output.alerts
        assert alert.events[0]["data_note"] == (
            "data holds the first 64 KiB of a longer text, cut by Group-IB; the full text is available by record id"
        )

    @pytest.mark.parametrize(
        "extra", [{}, {"dataTruncated": False, "size": 500}, {"dataTruncated": "true", "size": 12_400_000}]
    )
    def test_no_note_without_a_cut(self, extra, connector_output: MockConnectorOutput, gib: MockGroupIBTI) -> None:
        # Only the boolean true is a cut: a missing flag, false, or a string is not (a shape drift is not read as a
        # cut).
        _run(gib, "osi/public_leak", [self._record(**extra)], _params("osi/public_leak"))
        (alert,) = connector_output.results.json_output.alerts
        assert "data_note" not in alert.events[0]

    def test_no_note_on_another_collection(self, connector_output: MockConnectorOutput, gib: MockGroupIBTI) -> None:
        record = {
            "id": "g1",
            "seqUpdate": CURSOR + 1,
            "name": "repo.example/r",
            "dataTruncated": True,
            "size": 12_400_000,
        }
        _run(gib, "osi/git_repository", [record], _params("osi/git_repository"))
        (alert,) = connector_output.results.json_output.alerts
        assert "data_note" not in alert.events[0]


class TestNestedCaps:
    def test_a_nested_oversized_git_revision_is_cut_with_a_marker_and_the_event_fits(
        self, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # The only byte-cap test used a top-level string; a nested one
        # (git files[].revisions[].data, flattened to files_1_revisions_1_data) is capped the same way.
        body = "g" * 300_000
        record = {
            "id": "g1",
            "seqUpdate": CURSOR + 1,
            "name": "repo.example/r",
            "files": [{"name": "f", "revisions": [{"data": body} for _ in range(5)]}],
        }  # 5 x 65,536 after the string cap > 256 KB
        _run(gib, "osi/git_repository", [record], _params("osi/git_repository"))
        (alert,) = connector_output.results.json_output.alerts
        (event,) = alert.events
        first = event["files_1_revisions_1_data"]
        assert first.startswith("g" * 1000) and "[omitted " in first and body not in json.dumps(event)
        assert len(json.dumps(event, ensure_ascii=False).encode("utf-8")) <= EVENT_CAP_BYTES


class TestToggle:
    def test_toggling_the_switch_does_not_restart_the_feed(
        self, caplog: pytest.LogCaptureFixture, connector_output: MockConnectorOutput, gib: MockGroupIBTI
    ) -> None:
        # The switch is not part of the feed fingerprint.
        context = MockExternalContext()
        first = {"id": "a1", "seqUpdate": CURSOR + 1, "password": "Synthetic-Pass-1"}
        second = {"id": "a2", "seqUpdate": CURSOR + 2, "password": "Synthetic-Pass-2"}
        gib.set_cursor_feed("compromised/account_group", [first], CURSOR)
        set_metadata(parameters=_params("compromised/account_group"), external_context=context)(
            ti_collection_connector.main
        )()
        connector_output.flush()
        gib.set_cursor_feed("compromised/account_group", [first, second], CURSOR)
        with caplog.at_level("INFO"):
            set_metadata(parameters=_params("compromised/account_group", "true"), external_context=context)(
                ti_collection_connector.main
            )()
        alerts = connector_output.results.json_output.alerts
        assert [a.ticket_id for a in alerts] == ["a2"]  # resumed: no re-delivery of a1
        assert alerts[0].events[0]["password"] == "********"
        assert "feed selection changed" not in caplog.text
