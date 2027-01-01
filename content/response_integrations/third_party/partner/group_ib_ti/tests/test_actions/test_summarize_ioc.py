"""The action ``Summarize IoC``.

It reads the ``GIB_TI_ioc_*`` / ``GIB_TI_score_*`` / ``GIB_TI_whois_*`` properties the three IoC actions left on each
IP, domain, URL or hash entity and writes one insight per entity. It makes no API call, writes no property and has no
parameter. Each test imports the module in its body.
"""

from __future__ import annotations

import importlib
import json

import pytest
import yaml
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

from ..common import INTEGRATION_PATH, EntityType, result_example
from ..conftest import PlatformWrites
from ..core.session import GroupIBTISession
from .enrich_helpers import run

IP = "198.51.100.7"
DOMAIN = "ioc-1.example"
URL = "http://ioc-1.example/path"
HASH = "a" * 64

IOC = {
    "found": "True",
    "score": "95",
    "classification": "Malicious",
    "is_suspicious": "True",
    "threshold": "60",
    "collections": "ioc/primary",
    "malware": "ExampleRAT",
    "last_seen": "2026-11-01T00:00:00Z",
    "tlp": "TLP:AMBER",
    "looked_up": "True",
    "enriched_at": "2026-11-04T10:00:00+00:00",
}
SCORE = {
    "score": "92",
    "score_source": "api",
    "classification": "Malicious",
    "is_suspicious": "True",
    "threshold": "60",
    "looked_up": "True",
    "scored_at": "2026-11-04T10:01:00+00:00",
}
WHOIS_IP = {
    "found": "True",
    "too_large": "False",
    "asn": "AS64496",
    "country": "ZZ",
    "netname": "EXAMPLE-NET",
    "provider": "Example Provider",
    "range": "198.51.100.0 - 198.51.100.255",
    "checked_at": "2026-11-04T10:02:00+00:00",
}


def _module():
    return importlib.import_module("group_ib_ti.actions.summarize_ioc")


def _entity(value: str, kind, *, ioc: dict | None = None, score: dict | None = None, whois: dict | None = None):
    e = create_entity(value, kind)
    for prefix, props in (("GIB_TI_ioc_", ioc), ("GIB_TI_score_", score), ("GIB_TI_whois_", whois)):
        for key, val in (props or {}).items():
            e.additional_properties[prefix + key] = val
    return e


def _insights(platform: PlatformWrites) -> dict[str, str]:
    return {who.lower(): message for who, message, _ in platform.insights}


def _result(action_output: MockActionOutput) -> dict:
    return action_output.results.json_output.json_result


class TestLayout:
    def test_an_ip_with_all_three_actions(self, action_output: MockActionOutput, platform: PlatformWrites) -> None:
        run(_module(), [_entity(IP, EntityType.ADDRESS, ioc=IOC, score=SCORE, whois=WHOIS_IP)])

        (text,) = _insights(platform).values()
        lines = text.split("\n")
        assert lines[0] == f"Group-IB TI summary - IP {IP}"
        verdict = next(line for line in lines if line.startswith("Verdict:"))
        assert (
            verdict.startswith("Verdict: suspicious")
            and "Enrich IoC 95/100 Malicious (threshold 60)" in verdict
            and "Get Risk Score 92/100 Malicious (threshold 60)" in verdict
        )
        assert any(
            line.startswith("WHOIS:") and "AS64496" in line and "198.51.100.0 - 198.51.100.255" in line
            for line in lines
        )
        assert any(line.startswith("Checked:") for line in lines)
        assert not any(line.startswith("Not run:") for line in lines)
        assert (
            action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED
            and action_output.results.result_value is True
        )

    def test_actions_that_did_not_run_are_named(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        run(_module(), [_entity(IP, EntityType.ADDRESS, ioc=IOC)])

        (text,) = _insights(platform).values()
        (not_run,) = [line for line in text.split("\n") if line.startswith("Not run:")]
        assert "Get Risk Score" in not_run and "Get WHOIS" in not_run and "Enrich IoC" not in not_run

    def test_not_applicable_actions_are_not_listed(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        run(
            _module(), [_entity(URL, EntityType.URL, ioc=IOC, score=SCORE), _entity(HASH, EntityType.FILEHASH, ioc=IOC)]
        )

        texts = _insights(platform)
        assert all(
            "Not run:" not in t for t in texts.values()
        )  # WHOIS is not applicable to a URL; score and WHOIS to a hash
        rows = {r["entity_type"]: r for r in _result(action_output)["entities"]}
        assert rows["url"]["not_applicable"] == ["whois"] and sorted(rows["hash"]["not_applicable"]) == [
            "score",
            "whois",
        ]
        assert rows["url"]["not_run"] == [] and rows["hash"]["not_run"] == []

    def test_not_found_and_too_large_parts_are_shown(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        ioc = {
            "found": "False",
            "score": "",
            "classification": "Unknown",
            "is_suspicious": "False",
            "threshold": "60",
            "looked_up": "True",
            "enriched_at": "2026-11-04T10:00:00+00:00",
        }
        whois = {
            "found": "False",
            "too_large": "True",
            "range": "198.51.100.0 - 198.51.100.255",
            "checked_at": "2026-11-04T10:02:00+00:00",
        }
        run(_module(), [_entity(IP, EntityType.ADDRESS, ioc=ioc, score=SCORE, whois=whois)])

        (text,) = _insights(platform).values()
        assert "not found in ioc/primary" in text and "too large" in text  # texts


class TestVerdict:
    @pytest.mark.parametrize(
        ("ioc", "score", "whois", "verdict"),
        [
            ({**IOC, "is_suspicious": "False"}, {**SCORE, "is_suspicious": "True"}, None, "suspicious"),  # any flag
            (
                {**IOC, "is_suspicious": "False"},
                {**SCORE, "is_suspicious": "False"},
                None,
                "not_suspicious",
            ),  # scored, none flagged
            (None, None, WHOIS_IP, "no_verdict"),  # no scored action ran
            # Only a part holding a score > 0 counts toward a verdict.
            (
                None,
                {
                    "score": "",
                    "score_source": "unavailable",
                    "is_suspicious": "False",
                    "looked_up": "True",
                    "threshold": "60",
                },
                None,
                "no_verdict",
            ),
            (
                {"found": "False", "score": "", "is_suspicious": "False", "looked_up": "False", "threshold": "60"},
                None,
                None,
                "no_verdict",
            ),
            (None, {**SCORE, "score": "0", "classification": "Unknown", "is_suspicious": "False"}, None, "no_verdict"),
            ({**IOC, "score": "", "is_suspicious": "False"}, None, None, "no_verdict"),  # found without a score
            ({**IOC, "score": "", "is_suspicious": "False"}, {**SCORE, "is_suspicious": "True"}, None, "suspicious"),
            (
                {**IOC, "score": "70", "is_suspicious": "False", "threshold": "80"},
                {"score": "", "score_source": "unavailable", "is_suspicious": "False", "looked_up": "True"},
                None,
                "not_suspicious",
            ),
        ],
    )
    def test_the_verdict_rule(
        self, ioc, score, whois, verdict, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        run(_module(), [_entity(IP, EntityType.ADDRESS, ioc=ioc, score=score, whois=whois)])

        (row,) = _result(action_output)["entities"]
        assert row["verdict"] == verdict
        first_verdict_line = next(
            line for line in next(iter(_insights(platform).values())).split("\n") if line.startswith("Verdict:")
        )
        assert first_verdict_line.startswith("Verdict: " + verdict.replace("_", " "))


class TestPartWording:
    # An error, a value never asked and a score of 0 are not negatives; each says what it is.
    @pytest.mark.parametrize(
        ("ioc", "score", "expected"),
        [
            (
                None,
                {"score": "", "score_source": "unavailable", "is_suspicious": "False", "looked_up": "True"},
                "Get Risk Score: could not score",
            ),
            (
                None,
                {"score": "", "score_source": "none", "is_suspicious": "False", "looked_up": "False"},
                "Get Risk Score: not looked up",
            ),
            (
                {"found": "False", "score": "", "is_suspicious": "False", "looked_up": "False"},
                None,
                "Enrich IoC: not looked up",
            ),
            (
                None,
                {**SCORE, "score": "0", "classification": "Unknown", "is_suspicious": "False"},
                "Get Risk Score: score 0 - no data, no verdict",
            ),
        ],
    )
    def test_the_part_says_what_happened(
        self, ioc, score, expected, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        run(_module(), [_entity(IP, EntityType.ADDRESS, ioc=ioc, score=score)])
        text = next(iter(_insights(platform).values()))
        assert expected in text, text
        assert "not found" not in text and "Verdict: no verdict" in text


class TestEntities:
    def test_an_ioc_without_any_group_ib_property_gets_no_insight_and_is_counted(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        run(_module(), [_entity(IP, EntityType.ADDRESS, ioc=IOC), create_entity("198.51.100.8", EntityType.ADDRESS)])

        assert set(_insights(platform)) == {IP}
        assert (
            "1" in action_output.results.output_message and "Summarized 1 of 2" in action_output.results.output_message
        )  # text

    def test_no_entity_had_any_property_is_not_a_success(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        run(_module(), [create_entity("198.51.100.8", EntityType.ADDRESS)])

        assert platform.insights == [] and action_output.results.result_value is False

    def test_other_entity_types_are_skipped(self, action_output: MockActionOutput, platform: PlatformWrites) -> None:
        run(_module(), [_entity(IP, EntityType.ADDRESS, ioc=IOC), create_entity("jdoe", EntityType.USER)])

        assert set(_insights(platform)) == {IP} and "Skipped 1" in action_output.results.output_message

    def test_every_ioc_kind_is_summarized(self, action_output: MockActionOutput, platform: PlatformWrites) -> None:
        run(
            _module(),
            [
                _entity(IP, EntityType.ADDRESS, ioc=IOC),
                _entity(DOMAIN, EntityType.HOSTNAME, ioc=IOC),
                _entity(URL, EntityType.URL, ioc=IOC),
                _entity(HASH, EntityType.FILEHASH, ioc=IOC),
            ],
        )

        assert {r["entity_type"] for r in _result(action_output)["entities"]} == {"ip", "domain", "url", "hash"}
        assert len(platform.insights) == 4


class TestRobustness:
    def test_malformed_property_values_never_crash(
        self, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        ioc = {
            "found": "True",
            "score": "abc",
            "is_suspicious": "maybe",
            "classification": "",
            "enriched_at": "not-a-date",
        }  # no threshold
        run(_module(), [_entity(IP, EntityType.ADDRESS, ioc=ioc, score={"score": "", "is_suspicious": ""})])

        assert action_output.results.execution_state.value == EXECUTION_STATE_COMPLETED, (
            action_output.results.output_message
        )
        assert len(platform.insights) == 1 and "Traceback" not in platform.insights[0][1]

    def test_no_api_call_and_no_property_written(
        self, action_output: MockActionOutput, gib_session: GroupIBTISession, platform: PlatformWrites
    ) -> None:
        e = _entity(IP, EntityType.ADDRESS, ioc=IOC, score=SCORE, whois=WHOIS_IP)
        before = dict(e.additional_properties)

        run(_module(), [e])

        assert gib_session.request_history == []
        assert all(dict(u.additional_properties) == before for u in platform.updated_entities)

    def test_no_entity_value_or_property_value_reaches_the_log(
        self, caplog: pytest.LogCaptureFixture, action_output: MockActionOutput, platform: PlatformWrites
    ) -> None:
        with caplog.at_level("DEBUG"):
            run(_module(), [_entity(IP, EntityType.ADDRESS, ioc=IOC, score=SCORE, whois=WHOIS_IP)])
        assert IP not in caplog.text and "ExampleRAT" not in caplog.text and "AS64496" not in caplog.text


class TestResult:
    def test_the_json_shape(self, action_output: MockActionOutput, platform: PlatformWrites) -> None:
        run(_module(), [_entity(IP, EntityType.ADDRESS, ioc=IOC, score=SCORE)])

        (row,) = _result(action_output)["entities"]
        assert {"entity", "entity_type", "verdict", "parts", "not_run", "not_applicable"} <= set(row)
        assert row["entity_type"] == "ip" and row["not_run"] == ["whois"] and row["not_applicable"] == []
        assert (
            row["parts"]["ioc"]["score"] == "95"
            and row["parts"]["score"]["score"] == "92"
            and row["parts"]["whois"] is None
        )
        json.dumps(_result(action_output))  # serialisable


def test_the_definition() -> None:
    doc = yaml.safe_load((INTEGRATION_PATH / "actions" / "summarize_ioc.yaml").read_text(encoding="utf-8"))
    assert doc["name"] == "Summarize IoC" and doc["parameters"] == [] and doc["script_result_name"] == "is_success"
    assert str(doc.get("default_result_value", "false")).lower() == "false"
    sim = json.loads(doc["simulation_data_json"])
    assert set(sim["Entities"]) == {"ADDRESS", "HOSTNAME", "DestinationURL", "FILEHASH"}
    example = result_example(doc)
    assert (
        "198.51.100." in example or "203.0.113." in example or "192.0.2." in example
    )  # synthetic TEST-NET values only


def test_the_cap_figure_comes_from_the_cap_constant(
    monkeypatch, action_output: MockActionOutput, platform: PlatformWrites
) -> None:
    # The summary's "more than N MiB" follows RESPONSE_BYTE_CAPS["utils/graph"].
    from group_ib_ti.core import transport

    monkeypatch.setitem(transport.RESPONSE_BYTE_CAPS, "utils/graph", 4 * 1024 * 1024)
    run(_module(), [_entity(IP, EntityType.ADDRESS, ioc=IOC, whois={**WHOIS_IP, "too_large": "True"})])
    text = next(iter(_insights(platform).values()))
    assert "more than 4 MiB" in text and "8 MiB" not in text


def test_a_bug_in_the_summary_ends_failed_and_names_only_the_class(
    monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*args, **kwargs):
        raise RuntimeError("PLANT-SECRET-TEXT")

    module = _module()
    monkeypatch.setattr(module, "summarize", broken)
    with caplog.at_level("DEBUG"):
        run(module, [])

    results = action_output.results
    assert results.execution_state.value == EXECUTION_STATE_FAILED and results.result_value is False
    assert results.output_message == "Summarize IoC failed (RuntimeError); see the log."
    assert "PLANT-SECRET-TEXT" not in results.output_message
