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
"""Thin wrapper around the `vmray-rest-api` client used by all VMRay actions."""

from __future__ import annotations

# Import built-in libraries
import io
import zipfile
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from vmray.rest_api import VMRayRESTAPI, VMRayRESTAPIError

from .conf import (
    HASH_ALGORITHM_KEYS,
    IOC_KEY_MAPPINGS,
    IOC_TYPES,
    IOC_VALUE_FIELDS,
    MITRE_ATTACK_KEY_MAPPINGS,
    SUBMISSION_KEY_MAPPINGS,
    VTI_KEY_MAPPINGS,
)

# Import conntector related libraries
from .utils_manager import dedupe_preserve_order, get_type_of_hash
from .vmray_exceptions import (
    AnalysisNotFoundException,
    NoScreenshotsAvailableException,
    SubmissionNotFoundException,
    TagNotFoundException,
)

HTTP_NOT_FOUND: int = 404

if TYPE_CHECKING:
    from soar_sdk.SiemplifyLogger import SiemplifyLogger
    from TIPCommon.types import SingleJson

    from .conf import VMRayConfig


@dataclass(frozen=True)
class ChildLimits:
    """Bounds of the child-sample walk: how deep to follow nested children and how many to return."""

    max_depth: int = 1
    max_children: int = 200


class VMRay:
    """
    Wrapper class for VMRayRESTAPI modules and functions.
    Import this class to submit samples and retrieve reports.
    """

    def __init__(self, log: SiemplifyLogger, config: type[VMRayConfig]) -> None:
        """
        Initialize, authenticate and healthcheck the VMRay instance, use VMRayConfig as configuration
        :param log: logger instance
        :return void
        """
        self.api: VMRayRESTAPI | None = None
        self.log = log
        self.config = config

    def healthcheck(self) -> bool:
        """
        Healtcheck for VMRay REST API, uses system_info endpoint
        :raise: When healtcheck error occured during the connection wih REST API
        :return: boolean status of VMRay REST API
        """
        self.log.info("healthcheck function is invoked")

        method = "GET"
        url = "/rest/system_info"

        try:
            self.api.call(method, url)
            self.log.info("VMRAY Healthcheck is successfull.")
            return True
        except Exception as err:
            self.log.error(f"Healthcheck failed. Error: {err}")
            raise

    def authenticate(self) -> None:
        """
        Authenticate the VMRay REST API
        :raise: When API Key is not properly configured
        :return: void
        """
        self.log.info("authenticate function is invoked")

        try:
            url = self.config.URL.strip() if self.config.URL else self.config.URL
            api_key = self.config.API_KEY.strip() if self.config.API_KEY else self.config.API_KEY
            self.api = VMRayRESTAPI(url, api_key, self.config.SSL_VERIFY, self.config.USER_AGENT)
            self.log.info("Successfully authenticated the VMRay API")
        except Exception as err:
            self.log.error(f"Authentication failed. Error: {err}")
            raise

    @staticmethod
    def _reraise_unless_not_found(err: Exception) -> None:
        """Re-raise ``err`` unless it is VMRay's HTTP 404 ("nothing there").

        Called from inside an ``except`` block of a strict lookup, so that an auth, rate-limit, server or network
        error is never mistaken for "not found".
        """
        if isinstance(err, VMRayRESTAPIError) and err.status_code == HTTP_NOT_FOUND:
            return
        raise err

    def get_sample(self, identifier: str | int, sample_id: bool = False) -> list[SingleJson] | None:
        """
        Retrieve sample summary from VMRay database with sample_id or hash value
        :param identifier: sample_id or hash value to identify submitted sample
        :param sample_id: boolean value to determine which value (sample_id or hash) is passed to function
        :return: dict object which contains summary data about sample
        """
        self.log.info("get_sample function is invoked")

        method = "GET"
        if sample_id:
            url = "/rest/sample/" + str(identifier)
        else:
            hash_type = get_type_of_hash(identifier)
            if hash_type is None:
                self.log.warn(f"The type of the hash '{identifier}' couldn't be determined; skipping the lookup.")
                return None
            url = f"/rest/sample/{hash_type}/{identifier}"

        try:
            response = self.api.call(method, url)
            if len(response) == 0:
                self.log.warn(f"Sample {identifier} couldn't find in VMRay database.")
                return None
            else:
                self.log.info(f"Sample {identifier} retrieved from VMRay")
                return response
        except Exception as err:
            self.log.error(f"Sample {identifier} couldn't find in VMRay database. Error: {err}")
            return None

    def get_sample_by_hash(self, hash_type: str, hash_value: str) -> list[SingleJson]:
        """
        Retrieve sample summary from VMRay for an explicit hash type.
        API Call: GET /rest/sample/<hash_type>/<hash_value>
        :param hash_type: one of "md5" / "sha1" / "sha256" (Conf.HASH values)
        :param hash_value: trimmed, lowercased hash value
        :raise: propagates the underlying exception on failure
        :return: list of sample dicts (empty list means the hash was not found in VMRay)
        """
        self.log.info("get_sample_by_hash function is invoked")

        method = "GET"
        url = "/rest/sample/%s/%s" % (hash_type, hash_value)

        response = self.api.call(method, url)
        self.log.info(f"get_sample_by_hash({hash_type}, {hash_value}) returned {len(response)} sample(s)")
        return response

    def parse_sample_data(self, sample: list[SingleJson] | SingleJson | None) -> SingleJson:
        """
        Parse and extract summary data about the sample with keys below
        :param sample: dict object which contains raw data about the sample
        :return sample_data: dict objects which contains parsed data about the sample
        """
        self.log.info("parse_sample_data function is invoked")

        sample_data: SingleJson = {}
        keys = [
            "sample_id",
            "sample_verdict",
            "sample_vti_score",
            "sample_severity",
            "sample_md5hash",
            "sample_sha1hash",
            "sample_sha256hash",
            "sample_webif_url",
            "sample_classifications",
            "sample_threat_names",
        ]
        if sample is not None:
            if isinstance(sample, list):
                if not sample:
                    return sample_data
                sample = sample[0]
            for key in keys:
                if key in sample:
                    sample_data[key] = sample[key]
        return sample_data

    def get_sample_iocs(self, sample_id: str | int) -> SingleJson | None:
        """
        Retrieve IOC values from VMRay
        :param sample_id: str value to identify submitted sample
        :return iocs: dict object which contains IOC values according to the verdict
        """
        self.log.info("get_sample_iocs function is invoked")

        method = "GET"
        url = "/rest/sample/%s/iocs/verdict/%s"

        iocs: SingleJson = {}

        for key in self.config.SELECTED_IOC_VERDICTS:
            try:
                response = self.api.call(method, url % (sample_id, key))
                iocs[key] = response
                self.log.info(f"{key} IOC reports for {sample_id} retrieved from VMRay")
            except VMRayRESTAPIError as err:
                if err.status_code != HTTP_NOT_FOUND:
                    raise
                self.log.info(f"VMRay has no {key} IOCs for sample {sample_id} (HTTP 404).")

        if len(iocs.keys()) == 0:
            return None

        return iocs

    def parse_sample_iocs(self, sample_iocs: SingleJson) -> dict[str, dict[str, list[SingleJson]]]:
        """
        Parse and extract IOC values about the sample
        :param sample_iocs: dict object which contains raw IOC data about the sample
        :return parsed_sample_iocs: dict object which contains parsed/extracted IOC values
        """
        self.log.info("parse_sample_iocs function is invoked")

        parsed_sample_iocs: dict[str, dict[str, list[SingleJson]]] = {}

        for verdict in sample_iocs:
            iocs_by_verdict: dict[str, list[SingleJson]] = {}

            for ioc_type in self.config.SELECTED_IOC_TYPES:
                if ioc_type in IOC_KEY_MAPPINGS:
                    parsed_iocs = self.parse_ioc_dict(sample_iocs[verdict]["iocs"][ioc_type], ioc_type)
                    if len(parsed_iocs) > 0:
                        iocs_by_verdict[ioc_type] = parsed_iocs

            parsed_sample_iocs[verdict] = iocs_by_verdict

        return parsed_sample_iocs

    def parse_ioc_dict(self, iocs: list[SingleJson], ioc_type: str) -> list[SingleJson]:
        """
        Parse and extract IOC values from specific raw IOC dict based on ioc_type and ioc_key_mappings
        :param iocs: dict object which contains specific raw IOC data about the sample
        :return parsed_iocs: dict object which contains parsed/extracted IOC values
        """
        self.log.info(f"parse_sample_iocs function is invoked with parameter {ioc_type}")

        parsed_iocs: list[SingleJson] = []

        for ioc in iocs:
            ioc_dict: SingleJson = {}
            for key in IOC_KEY_MAPPINGS[ioc_type]:
                if key in ioc:
                    ioc_dict[key] = ioc[key]
            parsed_iocs.append(ioc_dict)

        return parsed_iocs

    @staticmethod
    def dedup_flatten_iocs(parsed_sample_iocs: SingleJson) -> dict[str, dict[str, list[object]]]:
        """
        Reduce the (verbose, nested) parsed IOC data down to plain, deduplicated
        lists of actionable values per verdict/type - e.g. a list of IP strings,
        a list of domain strings - so a playbook can feed them straight into a
        block/enrich action without parsing process/path noise out of the full
        IOC objects itself.
        :param parsed_sample_iocs: dict object as returned by parse_sample_iocs()
        :return: dict of {verdict: {"ips": [...], "domains": [...], "urls": [...], "hashes": [...]}}
        """
        flattened: dict[str, dict[str, list[Any]]] = {}

        for verdict, iocs_by_type in parsed_sample_iocs.items():
            values_by_type: dict[str, list[Any]] = {}

            for ioc_type, field_name in IOC_VALUE_FIELDS.items():
                iocs = iocs_by_type.get(ioc_type, [])
                values = [ioc[field_name] for ioc in iocs if ioc.get(field_name)]
                values_by_type[ioc_type] = dedupe_preserve_order(values)

            hashes: list[Any] = []
            for ioc in iocs_by_type.get(IOC_TYPES.FILES, []):
                for hash_entry in ioc.get("hashes", []):
                    for key in HASH_ALGORITHM_KEYS:
                        if hash_entry.get(key):
                            hashes.append(hash_entry[key])
            values_by_type["hashes"] = dedupe_preserve_order(hashes)

            flattened[verdict] = values_by_type

        return flattened

    def get_sample_vtis(self, sample_id: str | int) -> SingleJson | None:
        """
        Retrieve VTI's (VMRay Threat Identifier) values about the sample
        :param sample_id: id value of the sample
        :return: dict object which contains VTI information about the sample
        """
        self.log.info("get_sample_vtis function is invoked")

        method = "GET"
        url = "/rest/sample/%s/vtis" % str(sample_id)

        try:
            response = self.api.call(method, url)
            self.log.info(f"Sample {sample_id} VTI's successfully retrieved from VMRay")
            return response
        except VMRayRESTAPIError as err:
            if err.status_code != HTTP_NOT_FOUND:
                raise
            self.log.info(f"VMRay has no VTIs for sample {sample_id} (HTTP 404).")
            return None

    def parse_sample_vtis(self, vtis: SingleJson) -> dict[str, list[SingleJson]]:
        """
        Parse and extract VTI details about the sample with keys below
        :param vtis: dict object which contains raw VTI data about the sample
        :return parsed_vtis: dict object which contains parsed VTI data about the sample
        """
        self.log.info("parse_sample_vtis function is invoked")

        parsed_vtis: dict[str, list[SingleJson]] = {}

        for vti in vtis["threat_indicators"]:
            if vti["score"] >= self.config.MIN_VTI_SCORE:
                category = vti.get("category", "uncategorized")
                parsed_vtis.setdefault(category, [])

                vti_dict: SingleJson = {}
                for key in VTI_KEY_MAPPINGS:
                    if key in vti:
                        vti_dict[key] = vti[key]

                parsed_vtis[category].append(vti_dict)

        return parsed_vtis

    def get_sample_mitre_techniques(self, sample_id: str | int) -> SingleJson | None:
        """
        Retrieve Mitre Att&ck Techniques and related VTI values about the sample
        :param sample_id: id value of the sample
        :return: dict object which contains raw techniques about the sample
        """
        self.log.info("get_sample_mitre_techniques function is invoked")

        method = "GET"
        url = "/rest/sample/%s/mitre_attack" % str(sample_id)

        try:
            response = self.api.call(method, url)
            self.log.info(f"Sample {sample_id} Mitre Att&ck techniques successfully retrieved from VMRay")
            return response
        except VMRayRESTAPIError as err:
            if err.status_code != HTTP_NOT_FOUND:
                raise
            self.log.info(f"VMRay has no MITRE ATT&CK techniques for sample {sample_id} (HTTP 404).")

        return None

    def parse_sample_mitre_attack_techniques(self, techniques: SingleJson) -> list[SingleJson]:
        """
        Parse and extract Mitre Att&ck techniques about the sample
        :param techniques: dict object which contains raw Mitre Att&ck Technique data about the sample
        :return parsed_techniques: dict object which contains parsed Mitre Att&ck Technique data about the sample
        """
        self.log.info("parse_sample_mitre_attack_techniques function is invoked")

        parsed_attack_techniques: list[SingleJson] = []

        for technique in techniques["mitre_attack_techniques"]:
            parsed_technique: SingleJson = {}

            for key in MITRE_ATTACK_KEY_MAPPINGS:
                parsed_technique[key] = technique[key]

            if len(technique["threat_indicators"]) > 0:
                parsed_technique["vtis"]: SingleJson = {}

                for vti in technique["threat_indicators"]:
                    parsed_technique["vtis"].setdefault(vti["category"], [])

                    vti_dict: SingleJson = {}
                    for key in VTI_KEY_MAPPINGS:
                        vti_dict[key] = vti[key]

                    parsed_technique["vtis"][vti["category"]].append(vti_dict)

            parsed_attack_techniques.append(parsed_technique)

        return parsed_attack_techniques

    def get_sample_report(self, sample_id: str | int) -> bytes | None:
        """
        Retrieve PDF report for given sample
        :param sample_id: id value of the sample
        :return: object which contains pdf report of sample
        """
        self.log.info("get_sample_report function is invoked")

        method = "GET"
        url = "/rest/sample/%s/report" % str(sample_id)

        try:
            response = self.api.call(method, url, raw_data=True)
            self.log.info(f"Sample {sample_id} report successfully retrieved from VMRay")
            return response.data
        except VMRayRESTAPIError as err:
            if err.status_code != HTTP_NOT_FOUND:
                raise
            self.log.info(f"VMRay has no report for sample {sample_id} (HTTP 404).")

        return None

    def get_sample_submissions(self, sample_id: str | int, strict: bool = False) -> list[SingleJson] | None:
        """
        Retrieve submissions of the given sample id
        :param sample_id: id value of the sample
        :param strict: when True only an HTTP 404 returns None; any other error is raised
        :return: object which contains submissions of sample
        """
        self.log.info("get_sample_submissions function is invoked")

        method = "GET"
        url = "/rest/submission/sample/%s" % str(sample_id)

        try:
            response = self.api.call(method, url)
            self.log.info(f"Sample {sample_id} submissions successfully retrieved from VMRay")
            return response
        except Exception as err:
            if strict:
                self._reraise_unless_not_found(err)
            self.log.error(f"Sample {sample_id} submissions couldn't retrieved from VMRay database. Error: {err}")

        return None

    def get_submission_analyses(self, submission_id: str | int | None, strict: bool = False) -> list[SingleJson] | None:
        """
        Retrieve analysis' details of submission
        :param submission_id: id value of the submission
        :param strict: when True only an HTTP 404 returns None; any other error is raised
        :return: dict object which contains analysis information about the submission
        """
        self.log.info("get_submission_analyses function is invoked")

        method = "GET"
        url = "/rest/analysis/submission/%s" % str(submission_id)
        try:
            response = self.api.call(method, url)
            self.log.info(f"Submission {submission_id} analyses successfully retrieved from VMRay")
            return response
        except Exception as err:
            if strict:
                self._reraise_unless_not_found(err)
            self.log.error(f"Submission {submission_id} analyses couldn't retrieved from VMRay. Error: {err}")

        return None

    def get_analysis_archive(self, analysis_id: str | int) -> bytes | None:
        """
        Retrieve the archive file of given analysis
        :param analysis_id: id value of the analysis
        :raise VMRayRESTAPIError: on any API error other than HTTP 404, which returns None
        :return: archive file of analysis, or None when the analysis (or its archive) was not found
        """
        self.log.info("get_analysis_archive function is invoked")

        method = "GET"
        url = "/rest/analysis/%s/archive" % str(analysis_id)

        try:
            response = self.api.call(method, url, raw_data=True)
            self.log.info(f"Analysis {analysis_id} archive successfully retrieved from VMRay")
            return response.data
        except Exception as err:
            self._reraise_unless_not_found(err)
            self.log.error(f"Analysis {analysis_id} archive couldn't retrieved from VMRay database. Error: {err}")

        return None

    def get_analysis(self, analysis_id: str | int) -> SingleJson:
        """
        Retrieve a single analysis' details.
        API Call: GET /rest/analysis/{analysis_id}
        :param analysis_id: id value of the analysis
        :raise AnalysisNotFoundException: when the Analysis ID does not exist
        :return: dict object with the raw analysis data
        """
        self.log.info("get_analysis function is invoked")

        try:
            return self.api.call("GET", "/rest/analysis/%s" % str(analysis_id))
        except VMRayRESTAPIError as err:
            if err.status_code == 404:
                raise AnalysisNotFoundException("No analysis could be found for Analysis ID %s." % analysis_id) from err
            raise

    def get_analysis_screenshots(self, analysis_id: str | int) -> bytes:
        """
        Retrieve the screenshots archive (zip) of a given analysis.
        API Call: GET /rest/analysis/{analysis_id}/archive?filename=screenshots
        :param analysis_id: id value of the analysis
        :raise AnalysisNotFoundException: when the Analysis ID does not exist
        :raise NoScreenshotsAvailableException: when the analysis exists but has
            no associated screenshots archive
        :return: bytes content of the screenshots zip archive
        """
        self.log.info("get_analysis_screenshots function is invoked")

        # Verify the analysis itself exists first, so a 404 on the archive
        # call below can be attributed specifically to "no screenshots"
        # rather than "no such analysis".
        self.get_analysis(analysis_id)

        method = "GET"
        url = "/rest/analysis/%s/archive?filename=screenshots" % str(analysis_id)

        try:
            response = self.api.call(method, url, raw_data=True)
        except VMRayRESTAPIError as err:
            if err.status_code == 404:
                raise NoScreenshotsAvailableException(
                    "No screenshots are available for Analysis ID %s." % analysis_id
                ) from err
            raise

        # VMRay can also return a 200 with a valid but empty zip archive when
        # the analysis has no screenshots, instead of a 404 above.
        try:
            with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
                has_screenshots = len(archive.namelist()) > 0
        except zipfile.BadZipFile:
            has_screenshots = False

        if not has_screenshots:
            raise NoScreenshotsAvailableException("No screenshots are available for Analysis ID %s." % analysis_id)

        self.log.info(f"Analysis {analysis_id} screenshots successfully retrieved from VMRay")
        return response.data

    def add_submission_tag(self, submission_id: str | int, tag_name: str) -> SingleJson:
        """
        Add a tag to a submission.
        API Call: POST /rest/submission/{submission_id}/tag?tag_name=<tag_name>
        :param submission_id: id value of the submission
        :param tag_name: tag to add to the submission
        :raise: propagates the underlying exception on failure so the caller can report it
        :return: dict API response (e.g. {"result": "ok"})
        """
        self.log.info("add_submission_tag function is invoked")

        method = "POST"
        url = "/rest/submission/%s/tag?tag_name=%s" % (str(submission_id), quote(tag_name, safe=""))

        try:
            response = self.api.call(method, url)
        except VMRayRESTAPIError as err:
            if err.status_code == 404:
                raise SubmissionNotFoundException("Submission %s was not found." % submission_id) from err
            raise

        self.log.info(f"Tag '{tag_name}' added to submission {submission_id}")
        return response

    def delete_submission_tag(self, submission_id: str | int, tag_name: str) -> SingleJson:
        """
        Remove a tag from a submission.
        API Call: DELETE /rest/submission/{submission_id}/tag?tag_name=<tag_name>
        :param submission_id: id value of the submission
        :param tag_name: tag to remove from the submission
        :raise SubmissionNotFoundException: when the Submission ID does not exist
        :raise TagNotFoundException: when the submission exists but does not have the given tag
        :raise: propagates any other underlying exception on failure so the caller can report it
        :return: dict API response (e.g. {"result": "ok"})
        """
        self.log.info("delete_submission_tag function is invoked")

        # Verify the submission itself exists first, so a 404 on the tag
        # delete call below can be attributed specifically to "tag not
        # found" rather than "submission not found".
        try:
            self.api.call("GET", "/rest/submission/%s" % str(submission_id))
        except VMRayRESTAPIError as err:
            if err.status_code == 404:
                raise SubmissionNotFoundException("Submission %s was not found." % submission_id) from err
            raise

        method = "DELETE"
        url = "/rest/submission/%s/tag?tag_name=%s" % (str(submission_id), quote(tag_name, safe=""))

        try:
            response = self.api.call(method, url)
        except VMRayRESTAPIError as err:
            if err.status_code == 404:
                raise TagNotFoundException(
                    "Tag '%s' was not found on submission %s." % (tag_name, submission_id)
                ) from err
            raise

        self.log.info(f"Tag '{tag_name}' removed from submission {submission_id}")
        return response

    def submit_url(self, sample_url: str) -> SingleJson | None:
        """
        Submit given url to VMRay
        :param sample_url: url to be analyzed
        :return: dict object which contains submission and sample info
        """
        self.log.info("submit_url function is invoked")

        method = "POST"
        url = "/rest/sample/submit"

        params: SingleJson = {}
        params["sample_url"] = sample_url
        params["comment"] = self.config.SUBMISSION_COMMENT
        params["tags"] = ",".join(self.config.SUBMISSION_TAGS)
        params["user_config"] = """{"timeout":%d}""" % self.config.ANALYSIS_TIMEOUT
        params["analyzer_mode"] = self.config.ANALYZER_MODE

        try:
            response = self.api.call(method, url, params)
            if len(response["errors"]) == 0:
                submission_id = response["submissions"][0]["submission_id"]
                sample_id = response["samples"][0]["sample_id"]
                self.log.info(f"Url {sample_url} submitted to VMRay")
                return {"submission_id": submission_id, "sample_id": sample_id}
            else:
                for error in response["errors"]:
                    self.log.error(str(error))
        except Exception as err:
            self.log.error(err)

        return None

    @staticmethod
    def _format_submission_errors(errors: list[object]) -> str:
        """
        Turn the VMRay submit endpoint's per-file "errors" list into one
        readable message (e.g. "Incorrect archive password"), instead of the
        generic "couldn't retrieve submission results" the caller used to fall
        back to once the real reason was logged and discarded.
        :param errors: list of error entries as returned under response["errors"]
            (each either a dict - typically with an "error_msg" key - or a string)
        :return: str combined, human-readable error message
        """
        messages: list[str] = []
        for error in errors:
            if isinstance(error, dict):
                messages.append(str(error.get("error_msg") or error.get("error") or error))
            else:
                messages.append(str(error))
        return "; ".join(messages) if messages else "Submission was rejected by VMRay."

    def submit_sample(self, sample_file_path: str, archive_password: str | None) -> SingleJson:
        """
        Submit given sample to VMRay
        :param sample_file_path: file to be analyzed
        :param archive_password: password of submitted archive file
        :return: dict object which contains submission and sample info on
            success, or {"error": "<reason>"} on failure (never None, so the
            caller can always surface the actual failure reason instead of a
            generic message)
        """
        self.log.info("submit_sample function is invoked")

        method = "POST"
        url = "/rest/sample/submit"

        params: SingleJson = {}
        params["comment"] = self.config.SUBMISSION_COMMENT
        params["tags"] = ",".join(self.config.SUBMISSION_TAGS)
        params["user_config"] = """{"timeout":%d}""" % self.config.ANALYSIS_TIMEOUT
        params["analyzer_mode"] = self.config.ANALYZER_MODE

        if archive_password is not None and len(archive_password) > 0:
            params["archive_password"] = archive_password

        try:
            with io.open(sample_file_path, "rb") as file_object:
                params["sample_file"] = file_object

                try:
                    response = self.api.call(method, url, params)
                except VMRayRESTAPIError as err:
                    self.log.error(f"File {sample_file_path} submission failed. Error: {err}")
                    return {"error": str(err)}

                if len(response["errors"]) == 0:
                    submission_id = response["submissions"][0]["submission_id"]
                    sample_id = response["samples"][0]["sample_id"]
                    self.log.info(f"File {sample_file_path} submitted to VMRay")
                    return {"submission_id": submission_id, "sample_id": sample_id}
                else:
                    error_message = self._format_submission_errors(response["errors"])
                    self.log.error(error_message)
                    return {"error": error_message}
        except Exception as err:
            self.log.error(err)
            return {"error": str(err)}

    def get_submission(self, submission_id: str | int) -> SingleJson | None:
        """
        Retrieve the result of the sumission
        :param submission_id: identifier value of the submission
        :return: submission status and dict object which contains submission info
        """
        self.log.info("get_submission_result function is invoked")

        method = "GET"
        url = "/rest/submission/%s"

        try:
            response = self.api.call(method, url % submission_id)
            return response
        except Exception as err:
            self.log.error(err)

        return None

    def parse_submission(self, submission: SingleJson) -> SingleJson:
        """
        Parse and extract fields from submission result
        :param submission: dict object which contains info about submission
        :return parsed_submission_result: dict object which contains parsed/extracted submission data
        """
        self.log.info("parse_submission_result function is invoked")

        parsed_submission_result: SingleJson = {}

        for key in SUBMISSION_KEY_MAPPINGS:
            if key in submission:
                parsed_submission_result[key] = submission[key]

        return parsed_submission_result

    @staticmethod
    def _parse_analyses(analyses: list[SingleJson] | None) -> list[SingleJson]:
        """
        Parse the (raw) list of analysis dicts into the compact
        {analysis_id, sample_id, status, verdict} shape used throughout
        the submission hierarchy output.
        :param analyses: list of raw analysis dicts (as returned by
            get_submission_analyses()), or None
        :return: list of parsed analysis dicts
        """
        parsed: list[SingleJson] = []
        for analysis in analyses or []:
            parsed.append({
                "analysis_id": analysis.get("analysis_id"),
                "sample_id": analysis.get("analysis_sample_id"),
                "status": analysis.get("analysis_status"),
                "verdict": analysis.get("analysis_verdict"),
            })
        return parsed

    def _build_sample_node(self, sample_id: str | int) -> SingleJson:
        """
        Build one consistent {sample, submissions: [...]} node for the given
        sample_id: the sample's summary data plus every submission of that
        sample, each enriched with its parsed analyses.
        :param sample_id: id value of the sample
        :return: dict with "sample" and "submissions" keys
        """
        sample = self.get_sample(sample_id, sample_id=True)
        submissions = self.get_sample_submissions(sample_id) or []

        parsed_submissions: list[SingleJson] = []
        for submission in submissions:
            parsed = self.parse_submission(submission)
            parsed["analyses"] = self._parse_analyses(self.get_submission_analyses(parsed.get("submission_id")))
            parsed_submissions.append(parsed)

        return {
            "sample": self.parse_sample_data(sample),
            "submissions": parsed_submissions,
        }

    def get_submission_hierarchy(self, submission_id: str | int) -> SingleJson | None:
        """
        Retrieve the complete result hierarchy for a submission: the submission
        itself, its sample, every child sample produced when the submission is
        an archive/dropper, and every submission/analysis belonging to each of
        them - using the same {sample, submissions: [{..., analyses: [...]}]}
        structure for both the parent and every child, so a single file and an
        archive submission are consumed identically by downstream playbook steps.
        :param submission_id: id value of the submission
        :raise: propagates the underlying exception on failure
        :return: dict with keys "submission" (parsed submission + its analyses),
            "sample" (parent sample summary) and "children" (list of
            {sample, submissions} nodes, one per child sample)
        """
        self.log.info("get_submission_hierarchy function is invoked")

        submission = self.get_submission(submission_id)
        if submission is None:
            return None

        parsed_submission = self.parse_submission(submission)
        parsed_submission["analyses"] = self._parse_analyses(self.get_submission_analyses(submission_id))

        sample_id = parsed_submission.get("submission_sample_id")
        sample = self.get_sample(sample_id, sample_id=True) if sample_id else None

        children: list[SingleJson] = []
        if sample_id:
            for child in self.get_child_samples(sample_id, include_details=False) or []:
                children.append(self._build_sample_node(child["sample_id"]))

        return {
            "submission": parsed_submission,
            "sample": self.parse_sample_data(sample),
            "children": children,
        }

    def is_submission_finished(self, submission_id: str | int) -> tuple[bool | None, SingleJson | None]:
        """
        Check status of the sumission
        :param submission_id: identifier value of the submission
        :return: submission status and dict object which contains submission info
        """
        self.log.info("is_submission_finished function is invoked")

        method = "GET"
        url = "/rest/submission/%s"

        try:
            response = self.api.call(method, url % submission_id)
            if response["submission_finished"]:
                self.log.info(f"Submission {submission_id} finished.")
                return True, response
            else:
                self.log.info(f"Submission {submission_id} is running.")
                return False, None
        except Exception as err:
            self.log.error(err)

        return None, None

    def unlock_reports(self, sample_id: str | int) -> bool:
        """
        Unlock reports for Verdict Api Keys
        :param sample_id: id value of the sample
        :return status: boolean value of status
        """
        self.log.info("unlock_reports function is invoked")

        method = "POST"
        url = "/rest/sample/%s/unlock_reports" % str(sample_id)

        try:
            response = self.api.call(method, url)
            reports_ids = response["unlocked_analysis_ids"]
            if len(reports_ids) > 0:
                self.log.info(
                    f"Sample {sample_id} reports({','.join(str(report_id) for report_id in reports_ids)}) unlocked."
                )
            return True
        except Exception as err:
            self.log.error(err)

        return False

    def get_child_samples(
        self,
        sample_id: str | int,
        include_details: bool = True,
        limits: ChildLimits | None = None,
    ) -> list[SingleJson] | None:
        """
        Retrieve the child samples of the given sample (files found inside an archive / dropped files).
        :param sample_id: id value of the sample
        :param include_details: when True, fetch every child (GET /rest/sample/<child id>) and add its filename,
            type, sha256 and VMRay web link. This is one extra API call per child: VMRay's relation record only
            carries the child's id, score and verdict. Set False to keep only the relation data and skip the calls.
        :param limits: max_depth (1 = direct children only; 2 or more also follows the children of children,
            i.e. archives inside archives; each entry carries its "depth" and "parent_sample_id") and
            max_children (safety cap on the number of returned child samples). Defaults to ChildLimits().
        :return child_samples: list of dicts (sample_id, verdict, relation_type, depth, parent_sample_id and, with
            include_details, filename / type / sha256 / web_url); None when the lookup failed
        """
        self.log.info("get_child_samples function is invoked")

        # VMRay returns integer ids while action parameters arrive as text, so normalise: the "parent is never
        # its own child" check and the parent_sample_id type are then the same at every depth.
        try:
            sample_id = int(sample_id)
        except (TypeError, ValueError):
            pass

        try:
            return self._walk_child_samples(sample_id, include_details, limits or ChildLimits())
        except Exception as err:
            self.log.error(err)

        return None

    def _walk_child_samples(self, sample_id: str | int, include_details: bool, limits: ChildLimits) -> list[SingleJson]:
        """Breadth-first walk of the sample's child relations, bounded by the given limits."""
        max_depth, max_children = limits.max_depth, limits.max_children
        child_samples: list[SingleJson] = []
        seen = {sample_id}  # the parent is never reported as its own child; VMRay repeats a child once per relation

        response = self.api.call("GET", "/rest/sample/%s" % sample_id)
        queue = [(sample_id, 1, response)]  # (parent sample id, depth of its children, its raw sample data)

        while queue:
            parent_id, depth, parent_response = queue.pop(0)

            for relation in parent_response["sample_child_relations"]:
                child_id = relation["relation_child_sample_id"]
                if child_id in seen:
                    continue
                if len(child_samples) >= max_children:
                    self.log.warn(f"Child sample limit ({max_children}) reached; remaining children skipped.")
                    return child_samples
                seen.add(child_id)

                child = self._basic_child_entry(relation, depth, parent_id)
                child_samples.append(child)

                # The child's own sample data gives its filename/type/hash/link and, for deeper levels, its
                # own children. A failed lookup (get_sample returns None) keeps the basic entry.
                child_data = None
                if include_details or depth < max_depth:
                    child_data = self.get_sample(child_id, sample_id=True)

                if include_details:
                    self._add_child_details(child, child_data)

                if depth < max_depth and child_data:
                    queue.append((child_id, depth + 1, child_data))
        return child_samples

    @staticmethod
    def _basic_child_entry(relation: SingleJson, depth: int, parent_id: int | str) -> SingleJson:
        """Build the relation-only entry (ids, verdict, relation type, depth) for one child sample."""
        return {
            "sample_id": relation["relation_child_sample_id"],
            "verdict": relation["relation_child_sample_verdict"],
            "relation_type": relation["relation_type"],
            "depth": depth,
            "parent_sample_id": parent_id,
        }

    @staticmethod
    def _add_child_details(child: SingleJson, child_data: SingleJson | list[SingleJson] | None) -> None:
        """Add filename/type/sha256/web_url from the child's sample data (blank when the lookup failed)."""
        details = child_data or {}
        if isinstance(details, list):
            details = details[0] if details else {}
        child["filename"] = details.get("sample_filename")
        child["type"] = details.get("sample_type")
        child["sha256"] = details.get("sample_sha256hash")
        child["web_url"] = details.get("sample_webif_url")
