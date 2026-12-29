from __future__ import annotations

import pytest
from integration_testing.common import create_entity
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import EntityTypesEnum, ExecutionState

from internetdata.actions import enrich_ip, lookup_asn, lookup_domain, ping
from internetdata.core.client import InternetDataClient
from internetdata.core.exceptions import InternetDataAccountError, InternetDataError
from internetdata.core.lookups import look_up
from internetdata.tests.common import CONFIG_PATH
from internetdata.tests.core.product import InternetData

VPN = "45.83.91.1"
VPN_ANSWER = {"ip": VPN, "is_vpn": True, "is_tor": False, "location": {"country": "SE", "country_name": "Sweden"}}
QUOTA = (429, {"error": "your quota is used up"})


@set_metadata(integration_config_file_path=CONFIG_PATH)
def test_ping_asks_for_the_entitlement(action_output: MockActionOutput, api: InternetData) -> None:
    api.answers["api/v1/entitlement"] = (200, {"plan": {"name": "Free"}})
    ping.main()
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert api.asked == ["api/v1/entitlement"]


@set_metadata(integration_config_file_path=CONFIG_PATH)
def test_ping_says_the_key_is_wrong(
    action_output: MockActionOutput,
    api: InternetData,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    api.answers["api/v1/entitlement"] = (401, {"error": "invalid API key"})
    ping.main()
    logged = "".join(capsys.readouterr()) + caplog.text
    assert "rejected the API key" in logged, "the connection test shows a failed run's log alone"
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "rejected the API key" in action_output.results.output_message


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"IP Addresses": "10.0.0.1, 45.83.91.1", "Create Insight": True},
    entities=[create_entity(VPN, EntityTypesEnum.ADDRESS), create_entity("192.168.1.1", EntityTypesEnum.ADDRESS)],
)
def test_enrich_looks_each_public_address_up_once(action_output: MockActionOutput, api: InternetData) -> None:
    api.answers[VPN] = (200, VPN_ANSWER)
    enrich_ip.main()
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert action_output.results.result_value is True
    assert api.asked == [VPN]
    assert "192.168.1.1, 10.0.0.1" in action_output.results.output_message
    assert action_output.results.json_output.json_result == [{"Entity": VPN, "EntityResult": VPN_ANSWER}]


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"IP Addresses": "", "Create Insight": False},
    entities=[create_entity(VPN, EntityTypesEnum.ADDRESS), create_entity("93.104.1.2", EntityTypesEnum.ADDRESS)],
)
def test_a_used_up_quota_fails_and_asks_no_more(action_output: MockActionOutput, api: InternetData) -> None:
    api.answers[VPN] = QUOTA
    enrich_ip.main()
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "has used its quota" in action_output.results.output_message
    assert api.asked == [VPN]


@set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"AS Numbers": "as9009, 9009x, 15169"})
def test_an_as_by_either_spelling(action_output: MockActionOutput, api: InternetData) -> None:
    api.answers |= {"asn/9009": (200, {"asn": 9009}), "asn/15169": (200, {"asn": 15169})}
    lookup_asn.main()
    assert api.asked == ["asn/9009", "asn/15169"]
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert "No AS number, such as AS15169: 9009x." in action_output.results.output_message


@set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Domains": "Example.com., 1.2.3.4, a/b.com"})
def test_only_a_domain_is_asked_for_as_one(action_output: MockActionOutput, api: InternetData) -> None:
    api.answers["domain/example.com"] = (200, {"domain": "example.com"})
    lookup_domain.main()
    assert api.asked == ["domain/example.com"]
    assert "No domain name, such as example.com: 1.2.3.4, a/b.com." in action_output.results.output_message


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"Domains": "example.com, münchen.de"},
    entities=[
        create_entity("EXAMPLE.COM", EntityTypesEnum.DOMAIN),
        create_entity("example.net", EntityTypesEnum.DESTINATION_DOMAIN),
    ],
)
def test_a_domain_is_looked_up_once_however_it_is_spelled(action_output: MockActionOutput, api: InternetData) -> None:
    names = ["example.com", "m%C3%BCnchen.de", "example.net"]
    api.answers |= {f"domain/{name}": (200, {"domain": name}) for name in names}
    lookup_domain.main()
    assert api.asked == [f"domain/{name}" for name in names]
    found = {row["Entity"] for row in action_output.results.json_output.json_result}
    # The platform keeps an entity in capitals, and a playbook asks for its result by that.
    assert found == {"example.com", "münchen.de", "EXAMPLE.COM", "EXAMPLE.NET"}


@set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"Domains": "example.com, example.net, example.org"})
def test_a_run_cut_short_has_failed_and_names_the_rest(action_output: MockActionOutput, api: InternetData) -> None:
    api.answers |= {"domain/example.com": (200, {"domain": "example.com"}), "domain/example.net": QUOTA}
    lookup_domain.main()
    assert api.asked == ["domain/example.com", "domain/example.net"]
    assert action_output.results.execution_state == ExecutionState.FAILED
    assert "Not looked up: example.net, example.org." in action_output.results.output_message


@set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"AS Numbers": "9009, 15169"})
def test_a_refused_key_is_tried_once(action_output: MockActionOutput, api: InternetData) -> None:
    api.answers["asn/9009"] = (403, {"error": "source address not allowed for this API key"})
    lookup_asn.main()
    assert api.asked == ["asn/9009"]
    assert "source address not allowed" in action_output.results.output_message


@set_metadata(integration_config_file_path=CONFIG_PATH, parameters={"AS Numbers": "9009"})
def test_a_busy_api_is_asked_again(
    monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, api: InternetData
) -> None:
    waits: list[float] = []
    monkeypatch.setattr("time.sleep", waits.append)
    api.busy = ["asn/9009"]
    api.answers["asn/9009"] = (200, {"asn": 9009})
    lookup_asn.main()
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert waits == [1]


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"IP Addresses": "", "Create Insight": True},
    entities=[create_entity("::ffff:45.83.91.1", EntityTypesEnum.ADDRESS)],
)
def test_a_refused_insight_loses_nothing(action_output: MockActionOutput, api: InternetData) -> None:
    api.refuses_insights = True
    api.answers[VPN] = (200, VPN_ANSWER)
    enrich_ip.main()
    assert action_output.results.execution_state == ExecutionState.COMPLETED
    assert api.updated == 1
    assert action_output.results.json_output.json_result[0]["Entity"] == "::FFFF:45.83.91.1"


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"IP Addresses": "", "Create Insight": False},
    entities=[
        create_entity(
            VPN,
            EntityTypesEnum.ADDRESS,
            additional_properties={"InternetData_VPN_Provider": "NordVPN", "Other_Field": "stays"},
        )
    ],
)
def test_what_an_earlier_run_found_goes(
    monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, api: InternetData
) -> None:
    kept: list[dict] = []
    monkeypatch.setattr(
        "soar_sdk.SiemplifyAction.SiemplifyAction.update_entities",
        lambda _, entities: kept.extend(dict(entity.additional_properties) for entity in entities),
    )
    api.answers[VPN] = (200, {"ip": VPN, "is_vpn": False})
    enrich_ip.main()
    assert "InternetData_VPN_Provider" not in kept[0]
    assert kept[0]["Other_Field"] == "stays"


@set_metadata(
    integration_config_file_path=CONFIG_PATH,
    parameters={"IP Addresses": "", "Create Insight": False},
    entities=[create_entity(VPN, EntityTypesEnum.ADDRESS, additional_properties={"InternetData_Detections": "VPN"})],
)
def test_what_this_key_never_checks_stays(
    monkeypatch: pytest.MonkeyPatch, action_output: MockActionOutput, api: InternetData
) -> None:
    kept: list[dict] = []
    monkeypatch.setattr(
        "soar_sdk.SiemplifyAction.SiemplifyAction.update_entities",
        lambda _, entities: kept.extend(dict(entity.additional_properties) for entity in entities),
    )
    api.answers[VPN] = (200, {"ip": VPN, "is_tor": True})
    enrich_ip.main()
    assert kept[0]["InternetData_Detections"] == "Tor, VPN"


def test_a_failure_is_named_by_every_spelling_it_was_asked_by() -> None:
    asked = []

    def fail(value: str) -> dict:
        asked.append(value)
        raise InternetDataError("no answer")

    done = look_up(["example.com", "EXAMPLE.COM"], str.lower, fail)
    assert asked == ["example.com"]
    assert done.failed == ["example.com: no answer", "EXAMPLE.COM: no answer"]


def test_a_key_is_never_sent_in_the_clear() -> None:
    with pytest.raises(InternetDataAccountError, match="start with https://"):
        InternetDataClient("http://api.internetdata.io", "test-key", True)
