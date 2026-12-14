# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from soar_sdk.ScriptResult import (
    EXECUTION_STATE_COMPLETED,
    EXECUTION_STATE_INPROGRESS,
)
from soar_sdk.SiemplifyDataModel import DomainEntityInfo, EntityTypes

from ..actions import (
    EnrichEndpoint,
    KillProcess,
    QuarantineEndpoint,
    RemoveFile,
    StopAndRemoveContent,
    UnquarantineEndpoint,
)
from ..core.McAfeeMvisionEDRParser import McAfeeMvisionEDRParser
from .conftest import ActionOutput, FakeSession, make_entity

HarnessFactory = Callable[
    [list[dict[str, Any]], list[DomainEntityInfo], dict[str, Any] | None],
    tuple[ActionOutput, FakeSession],
]


def _null_hostname_host(ma_guid: str = "00000000-0000-0000-0000-000000000001") -> dict[str, Any]:
    return {
        "maGuid": ma_guid,
        "hostname": None,
        "os": {"desc": "Windows 10"},
        "lastBootTime": "2026-12-01T10:00:00Z",
        "certainty": "LOW",
        "netInterfaces": [],
    }


def _valid_host(
    ma_guid: str = "00000000-0000-0000-0000-000000000002",
    hostname: str = "lab-host-01",
    ip: str = "192.0.2.11",
) -> dict[str, Any]:
    return {
        "maGuid": ma_guid,
        "hostname": hostname,
        "os": {"desc": "Windows 10"},
        "lastBootTime": "2026-12-01T10:00:00Z",
        "certainty": "LOW",
        "netInterfaces": [
            {
                "name": "Ethernet 0",
                "macAddress": "02:00:00:00:00:01",
                "ip": ip,
                "type": 6,
            }
        ],
    }


def test_parser_builds_host_with_null_fields() -> None:
    parser = McAfeeMvisionEDRParser()
    raw_host = {
        "maGuid": "00000000-0000-0000-0000-000000000009",
        "hostname": None,
        "os": None,
        "lastBootTime": None,
        "certainty": None,
        "netInterfaces": None,
    }

    host = parser.build_host_object(raw_host)

    assert host.ma_guid == "00000000-0000-0000-0000-000000000009"
    assert host.hostname is None
    assert host.desc is None
    assert host.net_interfaces == []
    assert host.matches_identifier("lab-host-01") is False
    assert host.matches_identifier("") is False


def test_host_matches_identifier_edge_cases() -> None:
    parser = McAfeeMvisionEDRParser()
    host_with_null_hostname_and_ip = parser.build_host_object({
        "maGuid": "guid-ip-only",
        "hostname": None,
        "os": None,
        "netInterfaces": [{"ip": None}, {"ip": "192.0.2.25"}],
    })
    host_with_empty_hostname = parser.build_host_object({
        "maGuid": "guid-empty-hostname",
        "hostname": "",
        "netInterfaces": [],
    })

    assert host_with_null_hostname_and_ip.matches_identifier("192.0.2.25") is True
    assert host_with_null_hostname_and_ip.matches_identifier("lab-host-01") is False
    assert host_with_empty_hostname.matches_identifier("") is False
    assert host_with_null_hostname_and_ip.to_enrichment_data(prefix="MMV_EDR")["MMV_EDR_ips"] == "192.0.2.25"
    assert "ips,192.0.2.25" in host_with_null_hostname_and_ip.to_csv()


def test_enrich_endpoint_skips_null_hostname_host_and_enriches_matches(
    action_harness: HarnessFactory,
) -> None:
    hosts = [_null_hostname_host(), _valid_host()]
    entities = [
        make_entity("LAB-HOST-01", EntityTypes.HOSTNAME),
        make_entity("192.0.2.11", EntityTypes.ADDRESS),
    ]
    output, _ = action_harness(hosts, entities, None)

    EnrichEndpoint.main()

    assert output.status == EXECUTION_STATE_COMPLETED
    assert output.result_value == "true"
    assert len(output.updated_entities) == 2
    assert all(entity.is_enriched for entity in output.updated_entities)
    assert entities[0].additional_properties["MMV_EDR_maGuid"] == "00000000-0000-0000-0000-000000000002"
    assert entities[1].additional_properties["MMV_EDR_hostname"] == "lab-host-01"
    assert set(output.entity_tables) == {"LAB-HOST-01", "192.0.2.11"}
    assert "Successfully enriched" in output.output_message


def test_enrich_endpoint_matches_null_hostname_host_by_ip(
    action_harness: HarnessFactory,
) -> None:
    hosts = [
        {
            "maGuid": "00000000-0000-0000-0000-000000000010",
            "hostname": None,
            "os": None,
            "lastBootTime": None,
            "certainty": None,
            "netInterfaces": [{"ip": None}, {"ip": "192.0.2.30"}],
        }
    ]
    entity = make_entity("192.0.2.30", EntityTypes.ADDRESS)
    output, _ = action_harness(hosts, [entity], None)

    EnrichEndpoint.main()

    assert output.status == EXECUTION_STATE_COMPLETED
    assert output.result_value == "true"
    assert entity.is_enriched is True
    assert entity.additional_properties["MMV_EDR_maGuid"] == "00000000-0000-0000-0000-000000000010"
    assert entity.additional_properties["MMV_EDR_ips"] == "192.0.2.30"


def test_enrich_endpoint_only_null_hostname_hosts_completes_without_error(
    action_harness: HarnessFactory,
) -> None:
    hosts = [_null_hostname_host()]
    entity = make_entity("missing-host", EntityTypes.HOSTNAME)
    output, _ = action_harness(hosts, [entity], None)

    EnrichEndpoint.main()

    assert output.status == EXECUTION_STATE_COMPLETED
    assert output.result_value == "false"
    assert "No entities were enriched." in output.output_message
    assert "missing-host" in output.output_message


def test_quarantine_endpoint_skips_null_hostname_host(
    action_harness: HarnessFactory,
) -> None:
    hosts = [_null_hostname_host(), _valid_host()]
    entity = make_entity("LAB-HOST-01", EntityTypes.HOSTNAME)
    output, session = action_harness(hosts, [entity], None)

    QuarantineEndpoint.main()

    assert output.status == EXECUTION_STATE_COMPLETED
    assert output.result_value == "true"
    assert len(session.post_calls) == 1
    assert session.post_calls[0][1] == {
        "action": "QuarantineHost",
        "hostsActionArguments": {"hostIds": ["00000000-0000-0000-0000-000000000002"]},
    }


def test_quarantine_endpoint_reports_duplicates_with_null_hostname_present(
    action_harness: HarnessFactory,
) -> None:
    hosts = [
        _null_hostname_host(),
        _valid_host(ma_guid="guid-first"),
        _valid_host(ma_guid="guid-second"),
    ]
    entity = make_entity("lab-host-01", EntityTypes.HOSTNAME)
    output, session = action_harness(hosts, [entity], None)

    QuarantineEndpoint.main()

    assert output.status == EXECUTION_STATE_COMPLETED
    assert output.result_value == "true"
    assert len(session.post_calls) == 1
    assert session.post_calls[0][1]["hostsActionArguments"]["hostIds"] == ["guid-first"]
    assert "Multiple matches were found" in output.output_message


def test_unquarantine_endpoint_skips_null_hostname_host(
    action_harness: HarnessFactory,
) -> None:
    hosts = [_null_hostname_host(), _valid_host()]
    entity = make_entity("192.0.2.11", EntityTypes.ADDRESS)
    output, session = action_harness(hosts, [entity], None)

    UnquarantineEndpoint.main()

    assert output.status == EXECUTION_STATE_COMPLETED
    assert output.result_value == "true"
    assert len(session.post_calls) == 1
    assert session.post_calls[0][1] == {
        "action": "UnquarantineHost",
        "hostsActionArguments": {"hostIds": ["00000000-0000-0000-0000-000000000002"]},
    }


def test_kill_process_skips_null_hostname_host_and_queues_match(
    action_harness: HarnessFactory,
) -> None:
    hosts = [_null_hostname_host(), _valid_host()]
    entity = make_entity("LAB-HOST-01", EntityTypes.HOSTNAME)
    params = {"Process Identifier Type": "PID", "Process Identifier": "1234"}
    output, _ = action_harness(hosts, [entity], params)

    KillProcess.main(is_first_run=True)

    assert output.status == EXECUTION_STATE_INPROGRESS
    state = json.loads(output.result_value)
    assert state[1] == [{"entity": "LAB-HOST-01", "host_id": "00000000-0000-0000-0000-000000000002"}]


def test_remove_file_skips_null_hostname_host_and_queues_match(
    action_harness: HarnessFactory,
) -> None:
    hosts = [_null_hostname_host(), _valid_host()]
    entity = make_entity("192.0.2.11", EntityTypes.ADDRESS)
    params = {"Full File Path": "C:\\Temp\\sample.bin", "Safe Removal": "true"}
    output, _ = action_harness(hosts, [entity], params)

    RemoveFile.main(is_first_run=True)

    assert output.status == EXECUTION_STATE_INPROGRESS
    state = json.loads(output.result_value)
    assert state[1] == [{"entity": "192.0.2.11", "host_id": "00000000-0000-0000-0000-000000000002"}]


def test_stop_and_remove_content_skips_null_hostname_host_and_queues_match(
    action_harness: HarnessFactory,
) -> None:
    hosts = [_null_hostname_host(), _valid_host()]
    entity = make_entity("LAB-HOST-01", EntityTypes.HOSTNAME)
    params = {"PID": "1234", "Full File Path": "C:\\Temp\\sample.bin"}
    output, _ = action_harness(hosts, [entity], params)

    StopAndRemoveContent.main(is_first_run=True)

    assert output.status == EXECUTION_STATE_INPROGRESS
    state = json.loads(output.result_value)
    assert state[1] == [{"entity": "LAB-HOST-01", "host_id": "00000000-0000-0000-0000-000000000002"}]
