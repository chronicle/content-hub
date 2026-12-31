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
"""Shared configuration, constants and mappings for the VMRay Google SecOps
SOAR integration.
"""

from __future__ import annotations

INTEGRATION_NAME: str = "VMRayPlatform"
INTEGRATION_DISPLAY_NAME: str = "VMRay"

# Common User-Agent for all VMRay REST API calls
USER_AGENT: str = "VMRayPlatform/SiemplifyConnector-1.0"

# Actions
PING_SCRIPT_NAME: str = "%s - Ping" % INTEGRATION_DISPLAY_NAME
SUBMIT_SAMPLE_SCRIPT_NAME: str = "%s - Submit Sample" % INTEGRATION_DISPLAY_NAME
SUBMIT_URL_SCRIPT_NAME: str = "%s - Submit URL" % INTEGRATION_DISPLAY_NAME
SUBMIT_HASH_SCRIPT_NAME: str = "%s - Submit Hash" % INTEGRATION_DISPLAY_NAME
GET_SUBMISSION_RESULT_SCRIPT_NAME: str = "%s - Get Submission Result" % INTEGRATION_DISPLAY_NAME
GET_SAMPLE_IOC_SCRIPT_NAME: str = "%s - Get Sample IOCs" % INTEGRATION_DISPLAY_NAME
GET_SAMPLE_VTI_SCRIPT_NAME: str = "%s - Get Sample VTIs" % INTEGRATION_DISPLAY_NAME
GET_SAMPLE_ATTACK_SCRIPT_NAME: str = "%s - Get Sample MITRE ATT&CK Techniques" % INTEGRATION_DISPLAY_NAME
GET_SAMPLE_REPORT_SCRIPT_NAME: str = "%s - Get Sample Report" % INTEGRATION_DISPLAY_NAME
GET_ANALYSIS_ARCHIVE_SCRIPT_NAME: str = "%s - Get Analysis Archive" % INTEGRATION_DISPLAY_NAME
UNLOCK_REPORT_SCRIPT_NAME: str = "%s - Unlock Sample Reports" % INTEGRATION_DISPLAY_NAME
GET_CHILD_SAMPLES_SCRIPT_NAME: str = "%s - Get Child Samples" % INTEGRATION_DISPLAY_NAME

# New actions (enhancements)
GET_SAMPLE_SCREENSHOTS_SCRIPT_NAME: str = "%s - Get Sample Screenshots" % INTEGRATION_DISPLAY_NAME
ADD_TAG_SCRIPT_NAME: str = "%s - Add Submission Tag" % INTEGRATION_DISPLAY_NAME
DELETE_TAG_SCRIPT_NAME: str = "%s - Delete Submission Tag" % INTEGRATION_DISPLAY_NAME

# Common error message template used across actions
COMMON_ACTION_ERROR_MESSAGE: str = 'Error executing action "%s". Reason: %s'

# Tag validation constraints (per VMRay REST API documentation)
TAG_MAX_LENGTH: int = 255
# Alphanumeric plus: _ . , ! ? ; : + - – = / $ @ % ^ & ) ( # \
TAG_ALLOWED_CHARS_PATTERN: str = r"^[\w.,!?;:+\-–=/$@%^&)(#\\]+$"


# Case Wall attachments created by the actions start with this prefix. The "VMRayPlatform - Submit and Enrich Samples"
# trigger ignores comments whose attachment name contains it, so the files we create are not submitted again.
CASE_WALL_ATTACHMENT_PREFIX: str = "vmrayplatform_"


class VERDICT:
    """VMRay verdict values."""

    SUSPICIOUS: str = "suspicious"
    MALICIOUS: str = "malicious"
    CLEAN: str = "clean"


class ANALYZER_MODE:
    """VMRay analyzer modes."""

    REPUTATION: str = "reputation"
    REPUTATION_STATIC: str = "reputation_static"
    REPUTATION_STATIC_DYNAMIC: str = "reputation_static_dynamic"
    STATIC_DYNAMIC: str = "static_dynamic"
    STATIC: str = "static"


class HASH:
    """VMRay hash types."""

    MD5: str = "md5"
    SHA1: str = "sha1"
    SHA256: str = "sha256"


class IOC_TYPES:
    """VMRay IOC types."""

    DOMAINS: str = "domains"
    EMAILS: str = "emails"
    EMAIL_ADDRESSES: str = "email_addresses"
    FILES: str = "files"
    FILENAMES: str = "filenames"
    IPS: str = "ips"
    MUTEXES: str = "mutexes"
    PROCESSES: str = "processes"
    REGISTRY: str = "registry"
    URLS: str = "urls"


# VMRay IOC and field mappings to extract necessary fields
IOC_KEY_MAPPINGS: dict[str, list[str]] = {
    IOC_TYPES.FILES: [
        "categories",
        "classifications",
        "filenames",
        "hashes",
        "parent_files",
        "parent_processes",
        "parent_processes_names",
        "threat_names",
        "verdict",
        "operations",
    ],
    IOC_TYPES.FILENAMES: ["categories", "classifications", "filename", "verdict", "operations", "threat_names"],
    IOC_TYPES.PROCESSES: [
        "classifications",
        "verdict",
        "cmd_line",
        "image_names",
        "parent_processes",
        "parent_processes_names",
        "process_names",
        "threat_names",
    ],
    IOC_TYPES.REGISTRY: [
        "classifications",
        "verdict",
        "operations",
        "parent_processes",
        "parent_processes_names",
        "reg_key_name",
        "threat_names",
    ],
    IOC_TYPES.URLS: [
        "classifications",
        "categories",
        "countries",
        "country_codes",
        "ip_addresses",
        "original_urls",
        "parent_files",
        "parent_processes",
        "parent_processes_names",
        "referrers",
        "url",
        "user_agents",
        "verdict",
    ],
    IOC_TYPES.DOMAINS: [
        "classifications",
        "countries",
        "country_codes",
        "verdict",
        "domain",
        "ip_addresses",
        "original_domains",
        "parent_processes",
        "parent_processes_names",
        "protocols",
    ],
    IOC_TYPES.IPS: [
        "classifications",
        "country",
        "country_code",
        "domains",
        "ip_address",
        "parent_processes",
        "parent_processes_names",
        "protocols",
        "verdict",
    ],
    IOC_TYPES.MUTEXES: [
        "classifications",
        "verdict",
        "mutex_name",
        "operations",
        "parent_processes",
        "parent_processes_names",
        "threat_names",
    ],
}


# Which raw field(s) of each IOC type hold the actual indicator *value(s)* that a
# playbook would act on (block/enrich/etc), as opposed to contextual noise like
# process command lines, parent processes or file paths. Used to build the
# deduplicated, by-type/by-verdict value lists consumed by downstream playbook steps.
# IOC_TYPES.FILES is handled separately (hashes are nested per-algorithm dicts).
IOC_VALUE_FIELDS: dict[str, str] = {
    IOC_TYPES.IPS: "ip_address",
    IOC_TYPES.DOMAINS: "domain",
    IOC_TYPES.URLS: "url",
}

# Hash algorithm keys (as returned under files[].hashes[]) included in the
# deduplicated "hashes" value list.
HASH_ALGORITHM_KEYS: list[str] = ["md5_hash", "sha1_hash", "sha256_hash", "imp_hash", "ssdeep_hash"]


# VMRay VTI field mappings to extract necessary fields
VTI_KEY_MAPPINGS: list[str] = ["category", "classifications", "operation", "score", "analysis_ids"]


# VMRay MITRE ATTACK field mappings to extract necessary fields
MITRE_ATTACK_KEY_MAPPINGS: list[str] = ["tactics", "technique", "technique_id"]

# VMRay submission field mappings to extract necessary fields
SUBMISSION_KEY_MAPPINGS: list[str] = [
    "submission_created",
    "submission_finished",
    "submission_id",
    "submission_sample_id",
    "submission_original_url",
    "submission_original_filename",
    "submission_sample_sha256",
    "submission_score",
    "submission_severity",
    "submission_verdict",
    "submission_webif_url",
]


class VMRayConfig:
    """Runtime VMRay configuration, filled in by each action."""

    # VMRay Report or Verdict API KEY
    API_KEY: str | None = None

    # VMRay REST API URL
    URL: str | None = None

    # User Agent string for VMRay Api requests
    USER_AGENT: str = "VMRayPlatform/SiemplifyConnector-1.0"

    # SSL Verification setting for self-signed certificates
    SSL_VERIFY: bool = True

    # VMRay Submission Comment
    SUBMISSION_COMMENT: str = "Sample from Siemplify Connector"

    # VMRay submission tags (Can't contain space)
    SUBMISSION_TAGS: list[str] = ["Siemplify"]

    # VMRay analysis timeout value (seconds)
    ANALYSIS_TIMEOUT: int = 120

    # Analyzer mode for normal samples
    ANALYZER_MODE: str = ANALYZER_MODE.REPUTATION_STATIC_DYNAMIC

    # Selected verdicts for processing samples and IOCs
    SELECTED_VERDICTS: list[str] = [VERDICT.MALICIOUS, VERDICT.SUSPICIOUS]

    # Selected IOC verdicts
    SELECTED_IOC_VERDICTS: list[str] = [VERDICT.MALICIOUS, VERDICT.SUSPICIOUS]

    # Selected IOC types
    SELECTED_IOC_TYPES: list[str] = [
        IOC_TYPES.DOMAINS,
        IOC_TYPES.FILES,
        IOC_TYPES.FILENAMES,
        IOC_TYPES.IPS,
        IOC_TYPES.MUTEXES,
        IOC_TYPES.PROCESSES,
        IOC_TYPES.REGISTRY,
        IOC_TYPES.URLS,
    ]

    # Minimum VTI score for filtering
    MIN_VTI_SCORE: int = 3

    # Download path for analysis archives
    ANALYSIS_ARCHIVE_DOWNLOAD_URL: str = "/user/analysis/download?id=%s"
