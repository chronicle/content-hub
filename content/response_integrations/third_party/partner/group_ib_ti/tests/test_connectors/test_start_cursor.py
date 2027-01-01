"""The first-run cursor is the library's (``TIPoller.start_cursor``, ciaops 3.4.0).

``sequence_list`` is asked first (again while it answers 0, 1 or nothing). Where the collection's cursor unit is known
the
library computes the cursor of the day's start and reads one record back to confirm the unit; where it is not, or the
records do not confirm it, the run is refused as before. The read-back requests are the library's own: they carry none
of
the connector's filters and must not count as feed pages.
"""

from __future__ import annotations

import logging

import pytest
from integration_testing.platform.external_context import MockExternalContext
from integration_testing.set_meta import set_metadata

from group_ib_ti.connectors import ti_collection_connector, ti_ioc_connector
from group_ib_ti.core.connector_common import START_CURSOR_COMPUTED

from ..common import failed_run
from ..core.product import MockGroupIBTI
from .test_ti_collection_connector import PARAMS as COLLECTION_PARAMS
from .test_ti_ioc_connector import COLLECTION, PARAMS, _alerts, _net, _saved

DAY = "2026-10-18"
COMPUTED = 1792270800 * 10_000  # 2026-10-17T21:00:00Z (midnight UTC less three hours) in ioc/primary's unit
FIRST = {**PARAMS, "Start date": DAY}


def _walk_requests(gib: MockGroupIBTI) -> list[dict]:
    """The connector's own feed pages: the library's read-backs ask for exactly one record."""
    return [params for _, params in gib.updated_requests if params.get("limit") != "1"]


def _read_backs(gib: MockGroupIBTI) -> list[dict]:
    return [params for _, params in gib.updated_requests if params.get("limit") == "1"]


class TestComputedStart:
    @set_metadata(parameters=FIRST)
    def test_the_log_says_the_start_cursor_was_computed(
        self, connector_output, gib: MockGroupIBTI, caplog: pytest.LogCaptureFixture
    ) -> None:
        gib.set_cursor_feed(COLLECTION, [_net("a", COMPUTED + 5, ip="198.51.100.1", score=95)], 1)
        with caplog.at_level(logging.INFO):
            ti_ioc_connector.main()
        said = START_CURSOR_COMPUTED.format(COLLECTION, DAY)
        assert [r.getMessage() for r in caplog.records].count(said) == 1
        assert str(COMPUTED) not in said  # no value beyond what "Polling ... from seqUpdate" already logs

    @set_metadata(parameters=FIRST)
    def test_a_dated_server_cursor_is_used_as_it_is_and_nothing_is_said(
        self, connector_output, gib: MockGroupIBTI, caplog: pytest.LogCaptureFixture
    ) -> None:
        gib.set_cursor_feed(COLLECTION, [_net("a", COMPUTED + 5, ip="198.51.100.1", score=95)], COMPUTED + 1)
        with caplog.at_level(logging.INFO):
            ti_ioc_connector.main()
        assert not any("computed" in r.getMessage() for r in caplog.records if r.name.startswith("integration_testing"))
        assert _read_backs(gib) == [] and gib.calls("sequence_list") == 1
        assert _walk_requests(gib)[0]["seqUpdate"] == str(COMPUTED + 1)

    @set_metadata(parameters=FIRST)
    def test_sequence_list_is_asked_again_before_a_cursor_is_computed(
        self, connector_output, gib: MockGroupIBTI
    ) -> None:
        gib.set_cursor_feed(COLLECTION, [_net("a", COMPUTED + 5, ip="198.51.100.1", score=95)], 0)
        ti_ioc_connector.main()
        assert gib.calls("sequence_list") == 3  # the library's two repeats of a degenerate answer
        assert _walk_requests(gib)[0]["seqUpdate"] == str(COMPUTED)

    @set_metadata(parameters={**FIRST, "Max records per run": "2"})
    def test_the_read_back_is_not_a_feed_page(
        self, connector_output, external_context: MockExternalContext, gib: MockGroupIBTI
    ) -> None:
        # The record the library reads back to confirm the unit is delivered by the walk like any other, the read-back
        # does not count against Max records, and the saved cursor is the walk's.
        records = [_net(f"r{i}", COMPUTED + i, ip=f"198.51.100.{i}", score=95) for i in (1, 2, 3)]
        gib.set_cursor_feed(COLLECTION, records, 1)
        ti_ioc_connector.main()
        (back,) = _read_backs(gib)
        assert back["seqUpdate"] == str(COMPUTED) and "q" not in back
        (alert,) = _alerts(connector_output)
        assert sorted(e["ioc"] for e in alert.events) == ["198.51.100.1", "198.51.100.2"]
        assert _saved(external_context) == [str(COMPUTED + 2)]

    @set_metadata(parameters={**FIRST, "Minimum risk score": "80"})
    def test_the_score_filter_goes_on_the_feed_pages_only(self, connector_output, gib: MockGroupIBTI) -> None:
        gib.set_cursor_feed(COLLECTION, [_net("a", COMPUTED + 5, ip="198.51.100.1", score=95)], 1)
        ti_ioc_connector.main()
        assert _walk_requests(gib) and all(p.get("risk_score") == "80" for p in _walk_requests(gib))
        assert _read_backs(gib) and all("risk_score" not in p for p in _read_backs(gib))


class TestStillRefused:
    @set_metadata(parameters=FIRST)
    def test_a_computed_cursor_the_records_do_not_confirm_is_refused(
        self, connector_output, gib: MockGroupIBTI
    ) -> None:
        # The first record after the computed cursor reads as a time decades away: the unit is taken to be wrong, and a
        # start at 0 or 1 would be a full backfill (it never ends on ioc/primary).
        gib.set_cursor_feed(COLLECTION, [_net("a", COMPUTED * 1000, ip="198.51.100.1", score=95)], 1)
        with failed_run(connector_output, ValueError, match="refusing to start a full backfill"):
            ti_ioc_connector.main()
        assert _walk_requests(gib) == []

    @pytest.mark.parametrize("collection", ["osi/vulnerability", "compromised/account_group"])
    @pytest.mark.parametrize("answer", [0, 1])
    def test_a_collection_whose_cursor_unit_is_unknown_is_refused(
        self, collection: str, answer: int, gib: MockGroupIBTI
    ) -> None:
        from ciaops.collections_meta import TICollections

        from group_ib_ti.core.adapter import GroupIBTIPoller
        from group_ib_ti.core.connector_common import dated_cursor

        assert collection not in TICollections.DATE_CURSOR_SCALE  # the premise: nothing to compute from
        gib.sequence_list_scoped[collection] = {"list": {collection: answer}}
        poller = GroupIBTIPoller(
            username="analyst@example.com", api_key="synthetic-key", api_url="https://tap.group-ib.com/api/v2/"
        )

        class Siemplify:
            LOGGER = logging.getLogger("b13.start")

        with pytest.raises(ValueError, match="refusing to start a full backfill"):
            dated_cursor(Siemplify(), poller, collection, DAY)
        assert gib.updated_requests == []

    @pytest.mark.parametrize("answer", ["abc", "²", [5]])
    @set_metadata(parameters=FIRST)
    def test_a_wrong_typed_answer_is_a_wrong_shape_not_a_reason_to_compute(
        self, answer, connector_output, gib: MockGroupIBTI
    ) -> None:
        # The library reads anything that is not a dated cursor as "none" and would compute one for ioc/primary; a
        # sequence_list that answers text or a list is a changed API, and the run stops before any feed request.
        from group_ib_ti.core.errors import UnexpectedResponseError

        gib.set_cursor_feed(COLLECTION, [_net("a", COMPUTED + 5, ip="198.51.100.1", score=95)], answer)
        with failed_run(connector_output, UnexpectedResponseError) as raised:
            ti_ioc_connector.main()
        assert _walk_requests(gib) == [] and "abc" not in str(raised)


def _poller():
    from group_ib_ti.core.adapter import GroupIBTIPoller

    return GroupIBTIPoller(
        username="analyst@example.com", api_key="synthetic-key", api_url="https://tap.group-ib.com/api/v2/"
    )


class _Siemplify:
    LOGGER = logging.getLogger("b13.start")


class TestAStartDateInTheFuture:
    """a Start date after today (UTC) is refused before any request - a typo such as 2062 for 2026
    would otherwise run green with no alerts until that day arrives."""

    @pytest.fixture(autouse=True)
    def _today(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from datetime import date

        monkeypatch.setattr("group_ib_ti.core.connector_common._today_utc", lambda: date(2026, 10, 18))

    @pytest.mark.parametrize("day", ["2026-10-20", "2062-10-18"])  # From the day after tomorrow (UTC) on
    def test_it_is_refused_and_nothing_is_requested(self, day: str, gib: MockGroupIBTI) -> None:
        from group_ib_ti.core.connector_common import START_DATE_IN_THE_FUTURE, dated_cursor

        with pytest.raises(ValueError) as raised:
            dated_cursor(_Siemplify(), _poller(), COLLECTION, day)
        assert str(raised.value) == START_DATE_IN_THE_FUTURE.format(day, "2026-10-18")
        assert gib.calls("sequence_list") == 0 and gib.updated_requests == []

    @set_metadata(parameters={**PARAMS, "Start date": "2062-10-18"})
    def test_the_connector_stops_with_that_message(self, connector_output, gib: MockGroupIBTI) -> None:
        with failed_run(connector_output, ValueError, match="is in the future"):
            ti_ioc_connector.main()
        assert gib.calls("sequence_list") == 0

    @pytest.mark.parametrize("day", ["2026-10-18", "2026-10-17"])
    def test_today_and_the_past_are_not_touched(self, day: str, gib: MockGroupIBTI) -> None:
        from group_ib_ti.core.connector_common import dated_cursor

        gib.set_cursor_feed(COLLECTION, [], COMPUTED + 1)
        assert dated_cursor(_Siemplify(), _poller(), COLLECTION, day) == COMPUTED + 1

    def test_tomorrow_utc_is_an_operators_local_today_and_the_library_is_asked(self, gib: MockGroupIBTI) -> None:
        # East of UTC the operator's "today" is tomorrow in UTC for some hours - one day of slack
        # covers every time zone (UTC+14 at most). The date goes to the library like any other.
        from group_ib_ti.core.connector_common import dated_cursor

        gib.set_cursor_feed(COLLECTION, [], COMPUTED + 1)
        assert dated_cursor(_Siemplify(), _poller(), COLLECTION, "2026-10-19") == COMPUTED + 1
        assert gib.calls("sequence_list") == 1

    def test_a_date_that_does_not_parse_is_left_to_the_library_to_name(self, gib: MockGroupIBTI) -> None:
        from group_ib_ti.core.connector_common import dated_cursor

        with pytest.raises(Exception) as raised:  # noqa: PT011 - the library's own date error, as before this guard
            dated_cursor(_Siemplify(), _poller(), COLLECTION, "18.10.2062")
        assert "is in the future" not in str(raised.value)


class TestACollectionTheServerDoesNotList:
    """`sequence_list` leaves out a collection the account is not granted. The library reads that as
    "no cursor", computes one, and its read-back answers 403 - the operator must be pointed at the grant,
    not at the credentials `sequence_list` has just accepted."""

    def test_the_read_back_403_names_the_grant_not_the_credentials(self, gib: MockGroupIBTI) -> None:
        from group_ib_ti.core.connector_common import START_NOT_GRANTED, dated_cursor
        from group_ib_ti.core.errors import IntegrationError

        gib.sequence_list_scoped[COLLECTION] = {"list": {}}
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"})
        with pytest.raises(IntegrationError) as raised:
            dated_cursor(_Siemplify(), _poller(), COLLECTION, DAY)
        assert str(raised.value) == START_NOT_GRANTED.format(COLLECTION, DAY)
        assert "granted" in str(raised.value) and "API key" not in str(raised.value) and raised.value.status == 403
        assert (
            gib.calls("updated") == 1 and _walk_requests(gib) == []
        )  # one refused read-back, no feed page (the mock does not list a refused request)
        assert gib.calls("sequence_list") == 3  # the library's own repeats; this fix adds no request

    def test_a_403_on_sequence_list_itself_is_still_the_credentials(self, gib: MockGroupIBTI) -> None:
        from group_ib_ti.core.connector_common import dated_cursor
        from group_ib_ti.core.errors import classify

        gib.fail("sequence_list", 403, {"code": 1, "message": "Forbidden"})
        with pytest.raises(Exception) as raised:  # noqa: PT011 - classified below
            dated_cursor(_Siemplify(), _poller(), COLLECTION, DAY)
        error = raised.value if hasattr(raised.value, "user_message") else classify(raised.value)
        assert "rejected the credentials" in str(error)

    def test_another_status_on_the_read_back_is_not_renamed(self, gib: MockGroupIBTI) -> None:
        from group_ib_ti.core.connector_common import dated_cursor
        from group_ib_ti.core.errors import classify

        gib.sequence_list_scoped[COLLECTION] = {"list": {}}
        gib.fail("updated", 503, "<html>bad gateway</html>")
        with pytest.raises(Exception) as raised:  # noqa: PT011 - classified below
            dated_cursor(_Siemplify(), _poller(), COLLECTION, DAY)
        error = raised.value if hasattr(raised.value, "user_message") else classify(raised.value)
        assert "HTTP 503" in str(error) and "granted" not in str(error)


class TestTheGrantHintReachesRunHistoryOnce:
    """The message for a collection the server does not list already names the grant. The TI Collection Connector's
    ``explain()`` adds its own grant tail to every 403 - it must leave this one as written; the TI IoC Connector passes
    it through."""

    CARD = "compromised/masked_card"  # a case collection whose cursor unit the library knows

    @set_metadata(parameters={**COLLECTION_PARAMS, "Collection": CARD, "Start date": DAY})
    def test_the_collection_connector_says_it_exactly_as_written(self, connector_output, gib: MockGroupIBTI) -> None:
        from group_ib_ti.core.connector_common import START_NOT_GRANTED

        gib.sequence_list_scoped[self.CARD] = {"list": {}}
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"})
        with failed_run(connector_output) as raised:
            ti_collection_connector.main()
        text = str(raised)
        assert text == START_NOT_GRANTED.format(self.CARD, DAY)
        assert text.count("granted") == 1 and "Ping lists" not in text and "API key" not in text

    @set_metadata(parameters=FIRST)
    def test_the_ioc_connector_says_it_exactly_as_written(self, connector_output, gib: MockGroupIBTI) -> None:
        from group_ib_ti.core.connector_common import START_NOT_GRANTED

        gib.sequence_list_scoped[COLLECTION] = {"list": {}}
        gib.fail("updated", 403, {"code": 1, "message": "Forbidden"})
        with failed_run(connector_output) as raised:
            ti_ioc_connector.main()
        assert str(raised) == START_NOT_GRANTED.format(COLLECTION, DAY)

    @set_metadata(parameters={**COLLECTION_PARAMS, "Collection": CARD, "Start date": DAY})
    def test_another_403_of_the_collection_connector_still_gets_the_tail(
        self, connector_output, gib: MockGroupIBTI
    ) -> None:
        gib.fail("sequence_list", 403, {"code": 1, "message": "Forbidden"})
        with failed_run(connector_output) as raised:
            ti_collection_connector.main()
        assert str(raised).endswith(ti_collection_connector.NOT_GRANTED_TAIL)
