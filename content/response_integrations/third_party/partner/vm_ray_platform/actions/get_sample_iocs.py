# Copyright 2026 VMRay GmbH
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

import base64
import json
import tempfile
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

from soar_sdk.SiemplifyDataModel import InsightType
from TIPCommon.base.action import Action, ExecutionState

from ..core import insight_utils as insight

# Import conntector related libraries
from ..core.conf import CASE_WALL_ATTACHMENT_PREFIX, GET_SAMPLE_IOC_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.utils_manager import build_csv_content, build_txt_content, csv_to_list, validate_integer_param
from ..core.vmray_api_manager import VMRay

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.types import Entity, SingleJson

IOC_TYPE_LABELS: dict[str, str] = {
    "ips": "IP",
    "urls": "URL",
    "domains": "DOMAIN",
    "files": "FILE",
    "filenames": "FILENAME",
    "processes": "PROCESS",
    "mutexes": "MUTEX",
    "registry": "REGISTRY",
}

TYPE_ORDER: list[str] = ["ips", "urls", "domains", "files", "filenames", "processes", "mutexes", "registry"]
VERDICT_ORDER: list[str] = ["malicious", "suspicious", "unknown", "clean"]

Subs = list[tuple[str, str]]


class CsvDownload(TypedDict):
    """A downloadable copy of the IOC CSV, embedded in the insight as a data: URI."""

    filename: str
    base64: str


def prepare_ioc_values_for_attachment(flattened_iocs: dict[str, dict[str, list[str]]]) -> tuple[str, str]:
    """Build CSV and TXT content for the deduplicated IOC value lists.

    The content is attached to the Case Wall for use outside the platform
    (blocklists, other tools, etc).

    Args:
        flattened_iocs: Mapping as returned by VMRay.dedup_flatten_iocs().

    Returns:
        The CSV content and the TXT content.
    """
    rows: list[dict[str, str]] = []
    txt_lines: list[str] = []
    for verdict, values_by_type in flattened_iocs.items():
        for ioc_type, values in values_by_type.items():
            for value in values:
                rows.append({"verdict": verdict, "type": ioc_type, "value": value})
                txt_lines.append(value)

    csv_content = build_csv_content(rows, fieldnames=["verdict", "type", "value"])
    txt_content = build_txt_content(txt_lines)
    return csv_content, txt_content


def _first_non_empty(values: list[str] | None) -> str | None:
    """Return the first truthy item of the list, if any."""
    for value in values or []:
        if value:
            return value
    return None


def _rank(order: list[str], key: str) -> int:
    """Return the position of the key in the order list, or past the end when unknown."""
    try:
        return order.index(key)
    except ValueError:
        return len(order)


def _add_join_sub(subs: Subs, label: str, values: object) -> None:
    """Append a joined detail line when the IOC field value is not empty."""
    if values:
        subs.append((label, insight.join_values(values)))


def _ips_value_and_subs(ioc: SingleJson) -> tuple[str | None, Subs]:
    """Extract the display value and detail lines of an IP IOC."""
    subs: Subs = []
    country = " ".join(
        filter(
            None,
            [
                ioc.get("country"),
                ("(%s)" % ioc["country_code"]) if ioc.get("country_code") else None,
            ],
        )
    ).strip()
    if country:
        subs.append(("Country", country))
    _add_join_sub(subs, "Protocol", ioc.get("protocols"))
    _add_join_sub(subs, "Domains", ioc.get("domains"))
    return ioc.get("ip_address"), subs


def _urls_value_and_subs(ioc: SingleJson) -> tuple[str | None, Subs]:
    """Extract the display value and detail lines of a URL IOC."""
    subs: Subs = []
    _add_join_sub(subs, "IPs", ioc.get("ip_addresses"))
    _add_join_sub(subs, "Category", ioc.get("categories"))
    return ioc.get("url"), subs


def _domains_value_and_subs(ioc: SingleJson) -> tuple[str | None, Subs]:
    """Extract the display value and detail lines of a domain IOC."""
    subs: Subs = []
    _add_join_sub(subs, "IPs", ioc.get("ip_addresses"))
    _add_join_sub(subs, "Protocol", ioc.get("protocols"))
    return ioc.get("domain"), subs


def _files_value_and_subs(ioc: SingleJson) -> tuple[str | None, Subs]:
    """Extract the display value and detail lines of a file IOC."""
    subs: Subs = []
    filenames = [f for f in (ioc.get("filenames") or []) if f]
    hashes = ioc.get("hashes") or []
    first_hash = hashes[0] if hashes else {}
    value = (
        filenames[0]
        if filenames
        else (first_hash.get("sha256_hash") or first_hash.get("sha1_hash") or first_hash.get("md5_hash"))
    )
    if filenames and first_hash.get("sha256_hash"):
        subs.append(("SHA256", first_hash["sha256_hash"]))
    if first_hash.get("sha1_hash"):
        subs.append(("SHA1", first_hash["sha1_hash"]))
    if first_hash.get("md5_hash"):
        subs.append(("MD5", first_hash["md5_hash"]))
    _add_join_sub(subs, "Threat", ioc.get("threat_names"))
    _add_join_sub(subs, "Class", ioc.get("classifications"))
    return value, subs


def _filenames_value_and_subs(ioc: SingleJson) -> tuple[str | None, Subs]:
    """Extract the display value and detail lines of a filename IOC."""
    subs: Subs = []
    _add_join_sub(subs, "Threat", ioc.get("threat_names"))
    return ioc.get("filename"), subs


def _processes_value_and_subs(ioc: SingleJson) -> tuple[str | None, Subs]:
    """Extract the display value and detail lines of a process IOC."""
    subs: Subs = []
    value = (
        ioc.get("cmd_line") or _first_non_empty(ioc.get("process_names")) or _first_non_empty(ioc.get("image_names"))
    )
    _add_join_sub(subs, "Threat", ioc.get("threat_names"))
    _add_join_sub(subs, "Class", ioc.get("classifications"))
    return value, subs


def _mutexes_value_and_subs(ioc: SingleJson) -> tuple[str | None, Subs]:
    """Extract the display value and detail lines of a mutex IOC."""
    subs: Subs = []
    _add_join_sub(subs, "Threat", ioc.get("threat_names"))
    return ioc.get("mutex_name"), subs


def _registry_value_and_subs(ioc: SingleJson) -> tuple[str | None, Subs]:
    """Extract the display value and detail lines of a registry IOC."""
    subs: Subs = []
    _add_join_sub(subs, "Threat", ioc.get("threat_names"))
    return ioc.get("reg_key_name"), subs


def _unknown_value_and_subs(ioc: SingleJson) -> tuple[str | None, Subs]:
    """Use the first non-empty string field of an IOC of an unrecognised type as its value."""
    for key, val in ioc.items():
        if (
            key not in ("verdict", "categories", "classifications", "operations")
            and isinstance(val, str)
            and val.strip()
        ):
            return val, []
    return None, []


_VALUE_EXTRACTORS: dict[str, Callable[[SingleJson], tuple[str | None, Subs]]] = {
    "ips": _ips_value_and_subs,
    "urls": _urls_value_and_subs,
    "domains": _domains_value_and_subs,
    "files": _files_value_and_subs,
    "filenames": _filenames_value_and_subs,
    "processes": _processes_value_and_subs,
    "mutexes": _mutexes_value_and_subs,
    "registry": _registry_value_and_subs,
}


def _ioc_value_and_subs(ioc_type: str, ioc: SingleJson) -> tuple[str | None, Subs]:
    """Extract the display value and small detail lines ("subs") of a single IOC.

    The field mapping is the same as the VMRay-IOCs-HTML-widget.html TYPES table,
    kept in sync with Conf.IOC_KEY_MAPPINGS.

    Args:
        ioc_type: One of Conf.IOC_TYPES.
        ioc: IOC as returned by VMRay.parse_ioc_dict().

    Returns:
        The value (may be None) and the list of (label, value) detail lines.
    """
    return _VALUE_EXTRACTORS.get(ioc_type, _unknown_value_and_subs)(ioc)


def _collect_ioc_rows(parsed_iocs: SingleJson | None) -> list[SingleJson]:
    """Flatten the parsed IOCs into rows, merging identical records and counting them.

    Identical records (same type + value + verdict) are merged and counted because
    VMRay repeats the same IOC once per analysis.
    """
    by_key: dict[tuple[str, str, str], SingleJson] = {}
    rows: list[SingleJson] = []

    for verdict, iocs_by_type in (parsed_iocs or {}).items():
        for ioc_type, iocs in (iocs_by_type or {}).items():
            label = IOC_TYPE_LABELS.get(ioc_type, ioc_type.upper())
            for ioc in iocs or []:
                value, subs = _ioc_value_and_subs(ioc_type, ioc or {})
                if not value:
                    continue

                record_verdict = str(ioc.get("verdict") or verdict or "").lower()
                key = (ioc_type, value, record_verdict)
                if key in by_key:
                    by_key[key]["count"] += 1
                    continue

                entry = {
                    "type": ioc_type,
                    "label": label,
                    "value": value,
                    "subs": subs,
                    "verdict": record_verdict,
                    "count": 1,
                    "_i": len(rows),
                }
                by_key[key] = entry
                rows.append(entry)
    return rows


def _render_ioc_table_row(row: SingleJson) -> list[str]:
    """Render one IOC row as the Type / Value / Verdict table cells."""
    return [
        "<strong>%s</strong>" % insight.esc(row["label"]),
        insight.code(row["value"]) + insight.count_pill(row["count"]) + insight.sub_lines(row["subs"]),
        insight.verdict_text(row["verdict"] or "-"),
    ]


def prepare_iocs_for_insight(
    parsed_iocs: SingleJson | None,
    sample_id: str,
    links: SingleJson,
) -> str:
    """Build the Case Wall insight HTML for the sample's indicators of compromise.

    The insight is a Type / Value / Verdict table grouped by verdict and type and
    deduplicated with a repeat counter.

    Args:
        parsed_iocs: Mapping as returned by VMRay.parse_sample_iocs()
            ({verdict: {ioc_type: [ioc, ...]}}).
        sample_id: Id value of the sample.
        links: Optional extras: "sample_webif_url" (direct link to the sample in
            VMRay) and "csv_download" (a CsvDownload, only set when the CSV was
            actually attached to the Case Wall; rendered as a direct-download link
            since the attachment itself has no stable URL).

    Returns:
        The HTML content.
    """
    rows = _collect_ioc_rows(parsed_iocs)
    if not rows:
        return insight.card(insight.empty_state("No VMRay indicators of compromise available."))

    rows.sort(key=lambda row: (_rank(VERDICT_ORDER, row["verdict"]), _rank(TYPE_ORDER, row["type"]), row["_i"]))
    table_rows = [_render_ioc_table_row(row) for row in rows]
    csv_download: CsvDownload | None = links.get("csv_download")

    return insight.card(
        insight.title(
            "Indicators of Compromise", "%d %s" % (len(rows), "indicator" if len(rows) == 1 else "indicators")
        ),
        insight.data_table(["Type", "Value", "Verdict"], table_rows, nowrap_cols=(0, 2)),
        insight.more_info(links.get("sample_webif_url"), "View Sample %s in VMRay" % sample_id),
        insight.download_link(
            "IOC CSV",
            insight.DownloadFile(csv_download["filename"], "text/csv", csv_download["base64"]),
        )
        if csv_download
        else "",
    )


class GetSampleIocs(Action):
    """Retrieve the indicators of compromise of a VMRay sample."""

    def __init__(self) -> None:
        super().__init__(GET_SAMPLE_IOC_SCRIPT_NAME)
        self.sample_id: str = ""
        self.create_insight: bool = False
        self.create_ioc_attachment: bool = True
        self.attachment_errors: list[str] = []
        self.csv_download: CsvDownload | None = None

    def _extract_action_parameters(self) -> None:
        """Read the integration and action parameters into the shared VMRay configuration."""
        soar = self.soar_action
        api_key = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
        )
        url = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
        )
        ssl_verify = soar.extract_configuration_param(
            provider_name=INTEGRATION_NAME,
            param_name="Verify SSL",
            input_type=bool,
            is_mandatory=True,
            print_value=True,
        )
        self.sample_id = soar.extract_action_param(
            param_name="Sample ID", input_type=str, is_mandatory=True, print_value=True
        )
        selected_ioc_verdicts = soar.extract_action_param(
            param_name="Selected IOC Verdicts", input_type=str, is_mandatory=False, print_value=True
        )
        selected_ioc_types = soar.extract_action_param(
            param_name="Selected IOC Types", input_type=str, is_mandatory=False, print_value=True
        )
        self.create_insight = soar.extract_action_param(
            param_name="Create Insight", input_type=bool, is_mandatory=False, print_value=True
        )
        self.create_ioc_attachment = soar.extract_action_param(
            param_name="Create IOC Attachment",
            input_type=bool,
            default_value=True,
            is_mandatory=False,
            print_value=True,
        )

        VMRayConfig.API_KEY = api_key
        VMRayConfig.URL = url
        VMRayConfig.SSL_VERIFY = ssl_verify

        if selected_ioc_verdicts is not None and len(selected_ioc_verdicts) > 0:
            VMRayConfig.SELECTED_IOC_VERDICTS = csv_to_list(selected_ioc_verdicts)

        if selected_ioc_types is not None and len(selected_ioc_types) > 0:
            VMRayConfig.SELECTED_IOC_TYPES = csv_to_list(selected_ioc_types)

    def _init_api_clients(self) -> VMRay:
        """Create the VMRay API manager."""
        return VMRay(self.soar_action.LOGGER, VMRayConfig)

    def _perform_action(self, _current_entity: Entity | None) -> None:
        """Fetch the sample's IOCs and report them as the action result."""
        try:
            self.sample_id = str(validate_integer_param(self.sample_id, "Sample ID"))
            self.api_client.authenticate()
            self.api_client.healthcheck()
            sample_iocs = self.api_client.get_sample_iocs(self.sample_id)

            if sample_iocs is None:
                self.output_message = f"No IOCs were found for sample {self.sample_id}."
                self.result_value = False
                self.execution_state = ExecutionState.COMPLETED
                self.logger.info(f"{GET_SAMPLE_IOC_SCRIPT_NAME} found no data.")
                return

            self._report_iocs(self.api_client.parse_sample_iocs(sample_iocs))
        except Exception as err:
            self.execution_state = ExecutionState.FAILED
            self.output_message = f"Failed to retrieve the IOCs of sample {self.sample_id}. Error: {err}"
            self.result_value = False
            self.logger.exception(err)

    def _report_iocs(self, parsed_iocs: SingleJson) -> None:
        """Set a successful result, add the JSON result, the attachments and the insight."""
        self.execution_state = ExecutionState.COMPLETED
        self.output_message = f"Sample IOCs retrieved successfully for {self.sample_id}"
        self.result_value = True

        flattened_iocs = self.api_client.dedup_flatten_iocs(parsed_iocs)
        self.soar_action.result.add_result_json(json.dumps({"sample_iocs": parsed_iocs, "ioc_values": flattened_iocs}))

        if self.create_ioc_attachment:
            self._attach_ioc_values(flattened_iocs)

        if self.create_insight:
            self._create_case_insight(parsed_iocs)

        if self.attachment_errors:
            self.output_message += " WARNING: " + " | ".join(self.attachment_errors)

        self.logger.info(f"{GET_SAMPLE_IOC_SCRIPT_NAME} action finished successfully.")

    def _attach_ioc_values(self, flattened_iocs: dict[str, dict[str, list[str]]]) -> None:
        """Attach the deduplicated IOC value lists (CSV and TXT) to the Case Wall."""
        self.logger.info("Attaching deduplicated IOC value lists (CSV/TXT) to the Case Wall.")

        csv_content, txt_content = prepare_ioc_values_for_attachment(flattened_iocs)
        tmp_dir = Path(tempfile.mkdtemp(prefix="vmray_sample_iocs_"))

        try:
            for suffix, content in (("csv", csv_content), ("txt", txt_content)):
                tmp_file_path = tmp_dir / f"{CASE_WALL_ATTACHMENT_PREFIX}sample_{self.sample_id}_iocs.{suffix}"
                try:
                    self._attach_file(tmp_file_path, suffix, content)
                except Exception as err:
                    message = f"Failed to attach IOC {suffix.upper()} list to the case. Error: {err}"
                    self.logger.exception(message)
                    self.attachment_errors.append(message)
                finally:
                    with suppress(OSError):
                        tmp_file_path.unlink()
        finally:
            with suppress(OSError):
                tmp_dir.rmdir()

    def _attach_file(self, file_path: Path, suffix: str, content: str) -> None:
        """Write one IOC list to disk and attach it to the Case Wall.

        This uses the real Case Wall attachment call - unlike result.add_attachment(),
        which only shows up in the action's own result tab.
        """
        with file_path.open("w", newline="") as file_object:
            file_object.write(content)

        self.soar_action.add_attachment(
            str(file_path),
            description=f"Deduplicated IOC values ({suffix.upper()}) for sample {self.sample_id}",
            is_favorite=False,
        )

        # "exists" = more than just the header row was written, i.e. there is at
        # least one IOC value to download.
        if suffix == "csv" and len(content.strip().splitlines()) > 1:
            self.csv_download = {
                "filename": f"sample_{self.sample_id}_iocs.csv",
                "base64": base64.b64encode(content.encode("utf-8")).decode("ascii"),
            }

    def _resolve_sample_webif_url(self) -> str | None:
        """Best-effort lookup of the sample's VMRay web link; failures are only logged."""
        try:
            sample_data = self.api_client.parse_sample_data(self.api_client.get_sample(self.sample_id, sample_id=True))
        except Exception as err:
            self.logger.exception(f"Couldn't resolve sample webif URL for {self.sample_id}. Error: {err}")
            return None
        return sample_data.get("sample_webif_url")

    def _create_case_insight(self, parsed_iocs: SingleJson) -> None:
        """Create the case insight; a failure is reported as a warning, not as an action failure."""
        self.logger.info("Creating case insight for found IOC's.")
        sample_webif_url = self._resolve_sample_webif_url()

        try:
            content = prepare_iocs_for_insight(
                parsed_iocs,
                self.sample_id,
                {"sample_webif_url": sample_webif_url, "csv_download": self.csv_download},
            )
            self.soar_action.create_case_insight(
                triggered_by=INTEGRATION_NAME,
                title=f"VMRay Indicator of Compromise Values for Sample {self.sample_id}",
                content=content,
                entity_identifier="",
                severity=1,
                insight_type=InsightType.General,
            )
        except Exception as err:
            message = f"Insight creation failed. Error: {err}"
            self.logger.exception(message)
            self.attachment_errors.append(message)


def main() -> None:
    """Run the Get Sample IOCs action."""
    GetSampleIocs().run()


if __name__ == "__main__":
    main()
