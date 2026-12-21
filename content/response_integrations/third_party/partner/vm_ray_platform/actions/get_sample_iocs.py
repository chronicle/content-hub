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
# Import built-in libraries
from __future__ import annotations

import base64
import json
import os
import tempfile

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED

# Import Siemplify libraries
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyDataModel import InsightType
from soar_sdk.SiemplifyUtils import output_handler

from ..core import insight_utils as insight

# Import conntector related libraries
from ..core.conf import GET_SAMPLE_IOC_SCRIPT_NAME, INTEGRATION_NAME, VMRayConfig
from ..core.utils_manager import build_csv_content, build_txt_content, csv_to_list
from ..core.vmray_api_manager import VMRay


def prepare_ioc_values_for_attachment(flattened_iocs):
    """
    Build CSV and TXT content for the deduplicated, by-verdict/by-type IOC value
    lists, ready to attach to the Case Wall for use outside the platform
    (blocklists, other tools, etc).
    :param flattened_iocs: dict as returned by VMRay.dedup_flatten_iocs()
    :return: (csv_content, txt_content) tuple of str
    """
    rows = []
    txt_lines = []
    for verdict, values_by_type in flattened_iocs.items():
        for ioc_type, values in values_by_type.items():
            for value in values:
                rows.append({"verdict": verdict, "type": ioc_type, "value": value})
                txt_lines.append(value)

    csv_content = build_csv_content(rows, fieldnames=["verdict", "type", "value"])
    txt_content = build_txt_content(txt_lines)
    return csv_content, txt_content


IOC_TYPE_LABELS = {
    "ips": "IP",
    "urls": "URL",
    "domains": "DOMAIN",
    "files": "FILE",
    "filenames": "FILENAME",
    "processes": "PROCESS",
    "mutexes": "MUTEX",
    "registry": "REGISTRY",
}

TYPE_ORDER = ["ips", "urls", "domains", "files", "filenames", "processes", "mutexes", "registry"]
VERDICT_ORDER = ["malicious", "suspicious", "unknown", "clean"]


def _first_non_empty(values):
    for value in values or []:
        if value:
            return value
    return None


def _rank(order, key):
    try:
        return order.index(key)
    except ValueError:
        return len(order)


def _ioc_value_and_subs(ioc_type, ioc):
    """
    Extract the display value and small detail lines ("subs") for a single
    IOC object, per-type - the same field mapping used by
    VMRay-IOCs-HTML-widget.html's TYPES table (ips/urls/domains/files/
    filenames/processes/mutexes/registry), kept in sync with
    Conf.IOC_KEY_MAPPINGS.
    :param ioc_type: one of Conf.IOC_TYPES
    :param ioc: dict as returned by VMRay.parse_ioc_dict()
    :return: (value, [(label, value), ...]) tuple; value may be None
    """
    subs = []
    value = None

    if ioc_type == "ips":
        value = ioc.get("ip_address")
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
        if ioc.get("protocols"):
            subs.append(("Protocol", insight.join_values(ioc["protocols"])))
        if ioc.get("domains"):
            subs.append(("Domains", insight.join_values(ioc["domains"])))
    elif ioc_type == "urls":
        value = ioc.get("url")
        if ioc.get("ip_addresses"):
            subs.append(("IPs", insight.join_values(ioc["ip_addresses"])))
        if ioc.get("categories"):
            subs.append(("Category", insight.join_values(ioc["categories"])))
    elif ioc_type == "domains":
        value = ioc.get("domain")
        if ioc.get("ip_addresses"):
            subs.append(("IPs", insight.join_values(ioc["ip_addresses"])))
        if ioc.get("protocols"):
            subs.append(("Protocol", insight.join_values(ioc["protocols"])))
    elif ioc_type == "files":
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
        if ioc.get("threat_names"):
            subs.append(("Threat", insight.join_values(ioc["threat_names"])))
        if ioc.get("classifications"):
            subs.append(("Class", insight.join_values(ioc["classifications"])))
    elif ioc_type == "filenames":
        value = ioc.get("filename")
        if ioc.get("threat_names"):
            subs.append(("Threat", insight.join_values(ioc["threat_names"])))
    elif ioc_type == "processes":
        value = (
            ioc.get("cmd_line")
            or _first_non_empty(ioc.get("process_names"))
            or _first_non_empty(ioc.get("image_names"))
        )
        if ioc.get("threat_names"):
            subs.append(("Threat", insight.join_values(ioc["threat_names"])))
        if ioc.get("classifications"):
            subs.append(("Class", insight.join_values(ioc["classifications"])))
    elif ioc_type == "mutexes":
        value = ioc.get("mutex_name")
        if ioc.get("threat_names"):
            subs.append(("Threat", insight.join_values(ioc["threat_names"])))
    elif ioc_type == "registry":
        value = ioc.get("reg_key_name")
        if ioc.get("threat_names"):
            subs.append(("Threat", insight.join_values(ioc["threat_names"])))
    else:
        for key, val in ioc.items():
            if (
                key not in ("verdict", "categories", "classifications", "operations")
                and isinstance(val, str)
                and val.strip()
            ):
                value = val
                break

    return value, subs


def prepare_iocs_for_insight(parsed_iocs, sample_id, sample_webif_url=None, csv_download=None):
    """
    Build the Case Wall insight for the sample's indicators of compromise: a Type / Value /
    Verdict table grouped by verdict and type and deduplicated with a repeat counter.
    :param parsed_iocs: dict as returned by VMRay.parse_sample_iocs()
        ({verdict: {ioc_type: [ioc, ...]}})
    :param sample_id: id value of the sample
    :param sample_webif_url: optional direct link to the sample in VMRay
    :param csv_download: optional {"filename", "base64"} dict for the deduplicated IOC CSV - only
        passed in when CREATE_IOC_ATTACHMENT was enabled and the CSV was actually attached to the
        Case Wall. Rendered as a direct-download link (data: URI) since the Case Wall attachment
        itself has no stable URL we could embed here.
    :return: str HTML content
    """
    by_key = {}
    rows = []
    index = 0

    for verdict, iocs_by_type in (parsed_iocs or {}).items():
        for ioc_type, iocs in (iocs_by_type or {}).items():
            label = IOC_TYPE_LABELS.get(ioc_type, ioc_type.upper())
            for ioc in iocs or []:
                value, subs = _ioc_value_and_subs(ioc_type, ioc or {})
                if not value:
                    continue

                # identical records (same type + value + verdict) are merged and counted:
                # VMRay repeats the same IOC once per analysis.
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
                    "_i": index,
                }
                index += 1
                by_key[key] = entry
                rows.append(entry)

    if not rows:
        return insight.card(insight.empty_state("No VMRay indicators of compromise available."))

    rows.sort(key=lambda row: (_rank(VERDICT_ORDER, row["verdict"]), _rank(TYPE_ORDER, row["type"]), row["_i"]))

    table_rows = [
        [
            "<strong>%s</strong>" % insight.esc(row["label"]),
            insight.code(row["value"]) + insight.count_pill(row["count"]) + insight.sub_lines(row["subs"]),
            insight.verdict_text(row["verdict"] or "-"),
        ]
        for row in rows
    ]

    return insight.card(
        insight.title(
            "Indicators of Compromise", "%d %s" % (len(rows), "indicator" if len(rows) == 1 else "indicators")
        ),
        insight.data_table(["Type", "Value", "Verdict"], table_rows, nowrap_cols=(0, 2)),
        insight.more_info(sample_webif_url, "View Sample %s in VMRay" % sample_id),
        insight.download_link("IOC CSV", "text/csv", csv_download["base64"], csv_download["filename"])
        if csv_download
        else "",
    )


@output_handler
def main():
    siemplify = SiemplifyAction()
    siemplify.script_name = GET_SAMPLE_IOC_SCRIPT_NAME

    siemplify.LOGGER.info("----------------- Main - Param Init -----------------")

    # Initializing integration parameters for Get Sample IOC Action
    api_key = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Api Key", input_type=str, is_mandatory=True, print_value=False
    )
    url = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="URL", input_type=str, is_mandatory=True, print_value=True
    )
    ssl_verify = siemplify.extract_configuration_param(
        provider_name=INTEGRATION_NAME, param_name="Verify SSL", input_type=bool, is_mandatory=True, print_value=True
    )

    # initializing action specific parameters for Get Sample IOC Action
    sample_id = siemplify.extract_action_param(
        param_name="Sample ID", input_type=str, is_mandatory=True, print_value=True
    )
    selected_ioc_verdicts = siemplify.extract_action_param(
        param_name="Selected IOC Verdicts", input_type=str, is_mandatory=False, print_value=True
    )
    selected_ioc_types = siemplify.extract_action_param(
        param_name="Selected IOC Types", input_type=str, is_mandatory=False, print_value=True
    )
    create_insight = siemplify.extract_action_param(
        param_name="Create Insight", input_type=bool, is_mandatory=False, print_value=True
    )
    create_ioc_attachment = siemplify.extract_action_param(
        param_name="Create IOC Attachment", input_type=bool, default_value=True, is_mandatory=False, print_value=True
    )

    VMRayConfig.API_KEY = api_key
    VMRayConfig.URL = url
    VMRayConfig.SSL_VERIFY = ssl_verify

    # check and initialize given parameters to config
    if selected_ioc_verdicts is not None and len(selected_ioc_verdicts) > 0:
        VMRayConfig.SELECTED_IOC_VERDICTS = csv_to_list(selected_ioc_verdicts)

    if selected_ioc_types is not None and len(selected_ioc_types) > 0:
        VMRayConfig.SELECTED_IOC_TYPES = csv_to_list(selected_ioc_types)

    siemplify.LOGGER.info("----------------- Main - Started -----------------")

    # Initializing VMRay API Instance
    vmray = VMRay(siemplify.LOGGER, VMRayConfig)

    try:
        # Authenticating VMRay API
        vmray.authenticate()

        # Doing healtcheck for VMRay API endpoint
        vmray.healthcheck()

        # Retrieving sample IOCs with given sample_id
        sample_iocs = vmray.get_sample_iocs(sample_id)

        # Checking and parsing sample IOCs
        if sample_iocs is not None:
            # Parsing sample IOCs values
            parsed_iocs = vmray.parse_sample_iocs(sample_iocs)

            # used to flag back to siemplify system, the action final status
            status = EXECUTION_STATE_COMPLETED

            # human readable message, showed in UI as the action result
            output_message = f"Sample IOCs retrieved successfully for {sample_id}"

            # Set a simple result value, used for playbook if\else and placeholders.
            result_value = True

            # Deduplicated, by-verdict/by-type IOC value lists (IPs, domains, URLs, hashes)
            flattened_iocs = vmray.dedup_flatten_iocs(parsed_iocs)

            # Adding sample metadata to result json
            siemplify.result.add_result_json(json.dumps({"sample_iocs": parsed_iocs, "ioc_values": flattened_iocs}))

            attachment_errors = []

            # Only populated when CREATE_IOC_ATTACHMENT is on and the CSV was
            # actually attached to the Case Wall - lets the insight offer a
            # "Download IOC CSV" button for a file that really exists.
            csv_download = None

            if create_ioc_attachment:
                siemplify.LOGGER.info("Attaching deduplicated IOC value lists (CSV/TXT) to the Case Wall.")

                csv_content, txt_content = prepare_ioc_values_for_attachment(flattened_iocs)
                tmp_dir = tempfile.mkdtemp(prefix="vmray_sample_iocs_")
                csv_filename = f"sample_{sample_id}_iocs.csv"

                for suffix, content in (("csv", csv_content), ("txt", txt_content)):
                    tmp_file_path = os.path.join(tmp_dir, f"sample_{sample_id}_iocs.{suffix}")
                    try:
                        with open(tmp_file_path, "w", newline="") as file_object:
                            file_object.write(content)

                        # siemplify.add_attachment() is the real Case Wall attachment
                        # call - unlike siemplify.result.add_attachment(), which only
                        # shows up in the action's own result tab.
                        siemplify.add_attachment(
                            tmp_file_path,
                            description=f"Deduplicated IOC values ({suffix.upper()}) for sample {sample_id}",
                            is_favorite=False,
                        )

                        # "exists" = more than just the header row was written, i.e. there
                        # is at least one IOC value to download.
                        if suffix == "csv" and len(csv_content.strip().splitlines()) > 1:
                            csv_download = {
                                "filename": csv_filename,
                                "base64": base64.b64encode(csv_content.encode("utf-8")).decode("ascii"),
                            }
                    except Exception as err:
                        message = "Failed to attach IOC %s list to the case. Error: %s" % (suffix.upper(), err)
                        siemplify.LOGGER.error(message)
                        attachment_errors.append(message)
                    finally:
                        try:
                            os.remove(tmp_file_path)
                        except OSError:
                            pass

            if create_insight:
                siemplify.LOGGER.info("Creating case insight for found IOC's.")

                title = "VMRay Indicator of Compromise Values for Sample %s" % sample_id

                # Best-effort: resolve the sample's webif link so the insight can
                # point back at the relevant sample in VMRay. Not having it
                # shouldn't fail the whole action.
                sample_webif_url = None
                try:
                    sample_data = vmray.parse_sample_data(vmray.get_sample(sample_id, sample_id=True))
                    sample_webif_url = sample_data.get("sample_webif_url")
                except Exception as err:
                    siemplify.LOGGER.error("Couldn't resolve sample webif URL for %s. Error: %s" % (sample_id, err))

                try:
                    message = prepare_iocs_for_insight(parsed_iocs, sample_id, sample_webif_url, csv_download)

                    siemplify.create_case_insight(
                        triggered_by=INTEGRATION_NAME,
                        title=title,
                        content=message,
                        entity_identifier="",
                        severity=1,
                        insight_type=InsightType.General,
                    )
                except Exception as err:
                    message = "Insight creation failed. Error: %s" % err
                    siemplify.LOGGER.error(message)
                    attachment_errors.append(message)

            if attachment_errors:
                output_message += " WARNING: " + " | ".join(attachment_errors)

            siemplify.LOGGER.info("%s action finished successfully." % GET_SAMPLE_IOC_SCRIPT_NAME)
        else:
            # used to flag back to siemplify system, the action final status
            status = EXECUTION_STATE_FAILED

            # human readable message, showed in UI as the action result
            output_message = "No IOC for %s was found in VMRay database." % sample_id

            # Set a simple result value, used for playbook if\else and placeholders.
            result_value = False

            siemplify.LOGGER.info("%s action failed." % GET_SAMPLE_IOC_SCRIPT_NAME)
    except Exception as err:
        # used to flag back to siemplify system, the action final status
        status = EXECUTION_STATE_FAILED

        # human readable message, showed in UI as the action result
        output_message = "No IOC for %s was found in VMRay database. Error: %s" % (sample_id, err)

        # Set a simple result value, used for playbook if\else and placeholders.
        result_value = False
        siemplify.LOGGER.exception(err)

    siemplify.LOGGER.info("----------------- Main - Finished -----------------")

    siemplify.LOGGER.info(
        "\n  status: %s\n  result_value: %s\n  output_message: %s" % (status, result_value, output_message)
    )
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
