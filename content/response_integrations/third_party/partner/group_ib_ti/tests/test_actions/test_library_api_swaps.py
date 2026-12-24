"""The small swaps to the library's own API (ciaops 3.4.0).

- the ``/search`` alias table is the library's (``TICollections.SEARCH_ALIASES``): three more legacy names are read as
  the collection they belong to (``malware/phishing_kit``, ``malware/malware_config``, ``osi/git_leak``);
- the IMC actions hand their one limiter to the library (``rate_limiter=``), which waits on it before the incident
  read, every match page and every lookup - the action no longer waits a second time around those calls;
- Get WHOIS asks through the library's ``graph_ip_search`` / ``graph_domain_search`` (the same requests);
- Ping keeps its own tolerant read of the grant list (the library's raises on a list with an odd entry).
"""

from __future__ import annotations

import pytest
from ciaops.collections_meta import TICollections
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from group_ib_ti.actions import get_whois, list_imc_incident_matches, ping, resolve_imc_matches, search_ti
from group_ib_ti.core import enrichment, imc
from group_ib_ti.core.enrichment import PARAM_GLOBAL_SEARCH, SEARCH_SLUGS
from group_ib_ti.core.feed import FEED_LIMITS

from ..common import EntityType
from ..core.product import MockGroupIBTI, load_fixture
from ..core.session import GroupIBTISession, query_params
from ..fixtures.generate import IMC_INCIDENT_IDS, LOOKUP_HASHES, LOOKUP_IP
from .enrich_helpers import FakeClock, entity, run
from .test_resolve_imc_matches import arm as arm_resolve
from .test_resolve_imc_matches import params as resolve_params

ON = {PARAM_GLOBAL_SEARCH: "true"}
NEW_ALIASES = {
    "malware/phishing_kit": "attacks/phishing_kit",
    "malware/malware_config": "malware/config",
    "osi/git_leak": "osi/git_repository",
}
NEVER_REQUESTED = ("compromised/breached", "ioc/common")


def _hit(path: str, count: int) -> dict:
    return {"apiPath": path, "count": count, "label": path, "link": f"https://tap.group-ib.com/{path}"}


def _asked(gib: MockGroupIBTI) -> list[str]:
    return list(dict.fromkeys(collection for collection, _ in gib.updated_requests))


def _paths(gib_session: GroupIBTISession) -> list[str]:
    return [r.request.url.path for r in gib_session.request_history]


class TestTheAliasTableIsTheLibrarys:
    def test_it_is_the_librarys_table(self) -> None:
        assert SEARCH_SLUGS == dict(TICollections.SEARCH_ALIASES)
        for alias, collection in NEW_ALIASES.items():
            assert SEARCH_SLUGS[alias] == collection

    def test_every_alias_leads_to_a_collection_the_integration_knows(self) -> None:
        # Only collections of the integration's own table are ever requested. An alias the
        # library adds later for a collection outside FEED_LIMITS must fail here, not start a request.
        assert set(SEARCH_SLUGS.values()) <= set(FEED_LIMITS)
        for name in NEVER_REQUESTED:
            assert name not in SEARCH_SLUGS.values() and name not in FEED_LIMITS

    @pytest.mark.parametrize(
        ("alias", "collection"),
        [("malware/phishing_kit", "attacks/phishing_kit"), ("malware/malware_config", "malware/config")],
    )
    def test_a_tokenising_alias_named_for_an_ip_is_reported_under_its_collection_and_not_pulled(
        self,
        alias: str,
        collection: str,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        gib.set_search_result(LOOKUP_IP, [_hit(alias, 7)])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ON)

        item = entity(action_output)
        assert collection not in _asked(gib)  # the feed tokenises the value: named, never pulled on defaults
        assert (
            f"{collection}: not pulled - the feed tokenises the value; name it in Collections to pull anyway (7 token "
            f"matches, informational)" in item["notes"]
        )
        assert not any("is not a collection this integration pulls" in note for note in item["notes"])
        row = {r["collection"]: r for r in item["collections"]}[collection]
        assert row["pulled"] is False and row["search_count"] == 7 and row["via"] == "search"
        assert not any(name in path for path in _paths(gib_session) for name in NEVER_REQUESTED)

    @pytest.mark.parametrize(
        ("alias", "collection"),
        [("malware/phishing_kit", "attacks/phishing_kit"), ("malware/malware_config", "malware/config")],
    )
    def test_an_alias_of_a_hash_target_only_adds_its_count_and_is_never_pulled_twice(
        self, alias: str, collection: str, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        value = LOOKUP_HASHES["sha256"]
        gib.set_search_result(value, [_hit(alias, 4)])

        run(search_ti, [create_entity(value, EntityType.FILEHASH)], ON)

        item = entity(action_output)
        assert [c for c, _ in gib.updated_requests].count(
            collection
        ) == 1  # asked directly as a target, once (one empty page)
        row = {r["collection"]: r for r in item["collections"]}[collection]
        assert row["via"] == "target" and row["search_count"] == 4
        assert not any("is not a collection this integration pulls" in note for note in item["notes"])

    def test_osi_git_leak_is_pulled_as_osi_git_repository(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        # The canonical name was pulled already when /search named it; the legacy name now gets the same treatment.
        gib.set_search_result(LOOKUP_IP, [_hit("osi/git_leak", 2)])

        run(search_ti, [create_entity(LOOKUP_IP, EntityType.ADDRESS)], ON)

        item = entity(action_output)
        assert _asked(gib)[-1] == "osi/git_repository" and "osi/git_leak" not in _asked(gib)
        row = {r["collection"]: r for r in item["collections"]}["osi/git_repository"]
        assert row["pulled"] is True and row["via"] == "search" and row["search_count"] == 2
        assert not any("osi/git_leak" in path for path in _paths(gib_session))

    def test_the_collections_parameter_accepts_a_new_alias(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        value = LOOKUP_HASHES["sha256"]

        run(search_ti, [create_entity(value, EntityType.FILEHASH)], {"Collections": "malware/phishing_kit"})

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
        assert _asked(gib) == ["attacks/phishing_kit"]

    def test_a_grant_list_naming_the_alias_grants_the_collection(self) -> None:
        run_state = enrichment.SearchRun()

        class Poller:
            def send_request(self, endpoint):  # noqa: ANN001, ANN202
                return [{"collection": "malware/phishing_kit"}, {"collection": "osi/git_leak"}]

        class Siemplify:
            class LOGGER:
                info = warn = error = staticmethod(lambda *a, **k: None)

        enrichment._read_grants_first(Siemplify(), Poller(), run_state)  # noqa: SLF001
        assert run_state.granted == {"attacks/phishing_kit", "osi/git_repository"}


class TestTheImcLimiterIsHandedToTheLibrary:
    def test_build_imc_poller_gives_the_library_the_limiter(self) -> None:
        limiter = imc.Limiter(1.5)
        poller = imc.build_imc_poller(
            "user@example.invalid", "key", "https://api.example.invalid/api/v2/", limiter=limiter
        )
        assert poller._limiter is limiter  # noqa: SLF001 - the library's shared limiter (IMCPoller, 3.4.0); pinned here

    def test_without_one_the_poller_keeps_the_librarys_own_limiter(self) -> None:
        from ciaops.const import IMCRequestConsts

        poller = imc.build_imc_poller("user@example.invalid", "key", "https://api.example.invalid/api/v2/")
        assert poller._limiter.delay == IMCRequestConsts.RATE_LIMIT_DELAY == 1.0  # noqa: SLF001

    def test_the_walks_are_started_without_a_pace_of_their_own(self) -> None:
        # An explicit rate_limit_delay gives a walk a fresh limiter (its first request is free): the walks of one action
        # would then not share the account's pace. Without it the library uses the poller's limiter.
        seen: dict[str, dict] = {}

        class Poller:
            def create_matches_walk(self, *args, **kwargs):  # noqa: ANN002, ANN003, ANN202
                seen["matches"] = kwargs
                return iter(())

            def create_incidents_walk(self, *args, **kwargs):  # noqa: ANN002, ANN003, ANN202
                seen["incidents"] = kwargs
                return iter(())

        assert list(imc._walk_matches(Poller(), IMC_INCIDENT_IDS[1], "compromisedAccount", 5)) == []  # noqa: SLF001
        imc._walk_incidents(Poller(), None, None, 10, None, mask=False)  # noqa: SLF001
        assert "rate_limit_delay" not in seen["matches"] and "rate_limit_delay" not in seen["incidents"]

    def test_every_request_of_resolve_waits_exactly_once_on_the_actions_limiter(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        arm_resolve(gib)
        clock = FakeClock()
        starts: list[float] = []
        limiters: list[imc.Limiter] = []
        pollers: list = []
        original_wait, original_build = imc.Limiter.wait, imc.build_imc_poller

        def sleep(seconds: float) -> None:
            clock.now += seconds

        def wait(self) -> None:  # noqa: ANN001
            original_wait(self)
            limiters.append(self)
            starts.append(clock.now)

        def build(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
            poller = original_build(*args, **kwargs)
            pollers.append(poller)
            return poller

        monkeypatch.setattr(imc, "_clock", clock)
        monkeypatch.setattr(imc, "_sleep", sleep)
        monkeypatch.setattr(imc.Limiter, "wait", wait)
        monkeypatch.setattr(imc, "build_imc_poller", build)

        run(resolve_imc_matches, [], resolve_params())

        requests_made = len(gib_session.request_history)
        assert requests_made == 6  # incident, two match pages, three lookups (one of them on the breached poller)
        assert (
            len(pollers) == 2
            and len({id(p._limiter) for p in pollers}) == 1
            and isinstance(pollers[0]._limiter, imc.Limiter)
        )  # noqa: SLF001
        assert (
            len(starts) == requests_made and len(set(map(id, limiters))) == 1
        )  # one wait per request, all on that limiter
        assert [round(b - a, 9) for a, b in zip(starts, starts[1:])] == [1.5] * (requests_made - 1)  # start-to-start

    def test_the_grant_probe_still_waits_on_the_actions_limiter(
        self,
        monkeypatch: pytest.MonkeyPatch,
        action_output: MockActionOutput,
        gib: MockGroupIBTI,
        gib_session: GroupIBTISession,
    ) -> None:
        from .test_resolve_imc_matches import ACC1, ACC2

        arm_resolve(gib)
        gib.records.pop(("compromised/account_group", ACC1))
        gib.records.pop(("compromised/account_group", ACC2))
        clock = FakeClock()
        waits: list[float] = []
        original_wait = imc.Limiter.wait

        def sleep(seconds: float) -> None:
            clock.now += seconds

        def wait(self) -> None:  # noqa: ANN001
            original_wait(self)
            waits.append(clock.now)

        monkeypatch.setattr(imc, "_clock", clock)
        monkeypatch.setattr(imc, "_sleep", sleep)
        monkeypatch.setattr(imc.Limiter, "wait", wait)

        run(resolve_imc_matches, [], resolve_params())

        paths = _paths(gib_session)
        assert paths.count("/api/v2/user/granted_collections") == 1
        assert len(waits) == len(
            paths
        )  # the probe is a plain send_request: the library does not pace it, the action does
        assert [round(b - a, 9) for a, b in zip(waits, waits[1:])] == [1.5] * (len(paths) - 1)

    def test_list_matches_asks_the_same_requests_in_the_same_order(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        from .test_list_imc_incident_matches import arm as arm_list
        from .test_list_imc_incident_matches import match_requests
        from .test_list_imc_incident_matches import params as list_params

        arm_list(gib)

        run(list_imc_incident_matches, [], list_params())

        assert [segment for segment, _ in match_requests(gib_session)] == ["compromised-accounts", "breached-db"]
        assert _paths(gib_session)[0].endswith(IMC_INCIDENT_IDS[1]) and len(gib_session.request_history) == 3


class TestWhoisAsksThroughTheLibrarysMethods:
    def test_the_requests_are_the_same_two(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, gib_session: GroupIBTISession
    ) -> None:
        run(
            get_whois,
            [create_entity("198.51.100.1", EntityType.ADDRESS), create_entity("example.com", EntityType.HOSTNAME)],
        )

        graph = [
            (r.request.url.path, query_params(r.request))
            for r in gib_session.request_history
            if "/utils/graph/" in r.request.url.path
        ]
        assert sorted(graph) == [
            ("/api/v2/utils/graph/domain", {"domain": "example.com"}),
            ("/api/v2/utils/graph/ip", {"ip": "198.51.100.1"}),
        ]

    def test_the_action_calls_the_librarys_graph_methods(
        self, monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        from group_ib_ti.core.adapter import GroupIBTIPoller

        called: list[tuple[str, str]] = []
        for name in ("graph_ip_search", "graph_domain_search"):
            original = getattr(GroupIBTIPoller, name)

            def spy(self, query, _name=name, _original=original):  # noqa: ANN001, ANN202
                called.append((_name, query))
                return _original(self, query)

            monkeypatch.setattr(GroupIBTIPoller, name, spy)

        run(
            get_whois,
            [create_entity("198.51.100.1", EntityType.ADDRESS), create_entity("example.com", EntityType.HOSTNAME)],
        )

        assert sorted(called) == [("graph_domain_search", "example.com"), ("graph_ip_search", "198.51.100.1")]


class TestPingKeepsItsTolerantGrantRead:
    def test_an_odd_entry_in_the_grant_list_does_not_fail_ping(
        self, action_output: MockActionOutput, gib: MockGroupIBTI
    ) -> None:
        # The library's get_granted_collections raises ResponseShapeError on a list with a non-object entry; a working
        # key must not become a failed Ping for that, so Ping reads the list itself.
        gib.granted_collections = [*load_fixture("granted_collections.json"), "odd-entry", None]

        run(ping, [])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_COMPLETED and results.result_value is True
        assert "Successfully connected to the Group-IB TI API." in results.output_message


class TestPingSaysItFailedToConnect:
    @pytest.mark.parametrize("status", [401, 429, 503])
    def test_a_refused_or_failing_api_starts_the_message_with_the_sentence(
        self, action_output: MockActionOutput, gib: MockGroupIBTI, status: int
    ) -> None:
        gib.fail("granted_collections", status)

        run(ping, [])

        results = action_output.results
        assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
        assert results.output_message.startswith("Failed to connect to the Group-IB TI API. ")
