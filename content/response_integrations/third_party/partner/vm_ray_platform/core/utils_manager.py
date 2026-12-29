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
"""Utility helpers shared by the VMRay integration's action scripts."""

from __future__ import annotations

import base64
import csv
import io
import re
import zipfile
from typing import TYPE_CHECKING, Any

# Import built-in libraries
import hashid

# Import Siemplify libraries
from soar_sdk.SiemplifyDataModel import EntityTypes

# Import conntector related libraries
from .conf import HASH, TAG_ALLOWED_CHARS_PATTERN, TAG_MAX_LENGTH
from .vmray_exceptions import InvalidIntegerException, InvalidTagException

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from soar_sdk.SiemplifyAction import SiemplifyAction
    from soar_sdk.SiemplifyDataModel import Entity
    from TIPCommon.types import SingleJson

# Image file extensions recognized when extracting individual screenshots out of
# the archive VMRay returns for an analysis.
IMAGE_EXTENSIONS: tuple[str, ...] = (".png", ".jpg", ".jpeg", ".gif", ".bmp")
MAX_ZIP_ENTRIES: int = 500
MAX_ZIP_UNCOMPRESSED_BYTES: int = 50 * 1024 * 1024

IMAGE_MIME_TYPES: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".bmp": "image/bmp",
}


def get_hash_type_by_length(hash_value: str | None) -> str | None:
    """
    Determine the hash type (md5/sha1/sha256) from the length of the value.
    This is deterministic (unlike heuristic detection) and is what VMRay's
    Submit Hash action uses to pick the /rest/sample/<type>/<hash> endpoint.
    :param hash_value: hash value (already trimmed/lowercased)
    :return: HASH.MD5 / HASH.SHA1 / HASH.SHA256, or None if unsupported/unrecognized
    """
    if not hash_value or not re.match(r"^[a-f0-9]+$", hash_value):
        return None

    length = len(hash_value)
    if length == 32:
        return HASH.MD5
    if length == 40:
        return HASH.SHA1
    if length == 64:
        return HASH.SHA256

    return None


def get_type_of_hash(hash_value: str) -> str | None:
    """
    Get type of the given hash
    :param hash_value: hash value
    :return: type of hash (one of HASH.MD5 / HASH.SHA1 / HASH.SHA256) or None
    """
    # initializing instance of hashid
    hash_object = hashid.HashID()

    # identifying type of hash value
    prop = hash_object.identifyHash(hash_value)

    for i in prop:
        type_of_hash = i[0]
        if "SHA-1" in type_of_hash:
            return HASH.SHA1
        elif "MD" in type_of_hash:
            return HASH.MD5
        elif "256" in type_of_hash:
            return HASH.SHA256

    return None


def csv_to_list(csv: str | None) -> list[str]:
    """
    Convert comma separated string to a trimmed, non-empty list of strings
    :param csv: comma separated string value
    :return: list which contains parsed/trimmed strings (empty list if csv is empty)
    """
    if not csv:
        return []

    return [item.strip() for item in csv.split(",") if item.strip()]


def binary_to_base64(data: bytes) -> str:
    """
    Encode given binary with base64
    :param data: binary data
    :return: base64 encoded string of given data
    """
    return base64.b64encode(data).decode()


def build_analysis_archive_download_url(base_url: str, download_url: str) -> str:
    """
    Concat base url and download url to build analysis arcive download link
    :param base_url: base url form VMRay API endpoint
    :param download_url: url path to download analysis archive
    :return: concatted download url string
    """
    return f"{base_url.rstrip('/')}/{download_url.lstrip('/')}"


def validate_integer_param(value: str | int | None, param_name: str, min_value: int | None = None) -> int:
    """
    Validate that the given value can be converted to an integer.
    :param value: raw parameter value (str/int/None)
    :param param_name: name of the parameter, used for error messages
    :param min_value: if given, the smallest value accepted (inclusive)
    :raise InvalidIntegerException: when the value is empty, cannot be parsed as an integer,
        or is below min_value
    :return: the integer value
    """
    if value is None or (isinstance(value, str) and len(value.strip()) == 0):
        raise InvalidIntegerException("Please enter a valid integer value for '%s'." % param_name)

    try:
        int_value = int(str(value).strip())
    except (ValueError, TypeError) as err:
        raise InvalidIntegerException("Please enter a valid integer value for '%s'." % param_name) from err

    if min_value is not None and int_value < min_value:
        raise InvalidIntegerException("'%s' must be greater than or equal to %s." % (param_name, min_value))

    return int_value


def validate_optional_integer_param(
    value: str | int | None, param_name: str, min_value: int | None = None
) -> int | None:
    """
    Like :func:`validate_integer_param`, but an empty value (None or blank string) is allowed.
    :param value: raw parameter value (str/int/None)
    :param param_name: name of the parameter, used for error messages
    :param min_value: if given, the smallest value accepted (inclusive) when a value is present
    :raise InvalidIntegerException: when a value is present but is not an integer or is below min_value
    :return: the integer value, or None when the value is empty
    """
    if value is None or (isinstance(value, str) and len(value.strip()) == 0):
        return None
    return validate_integer_param(value, param_name, min_value)


def validate_tag(tag_name: str) -> None:
    r"""
    Validate a single VMRay tag against VMRay's tag constraints:
    max length of 255 characters, and only alphanumeric characters and the
    special characters: _ . , ! ? ; : + - – = / $ @ % ^ & ) ( # \\.
    :param tag_name: tag value to validate (already trimmed)
    :raise InvalidTagException: when the tag does not meet the constraints
    :return: void
    """
    if not tag_name:
        raise InvalidTagException("Tag name cannot be empty.")

    if len(tag_name) > TAG_MAX_LENGTH:
        raise InvalidTagException("Tag '%s' exceeds the maximum length of %s characters." % (tag_name, TAG_MAX_LENGTH))

    if not re.match(TAG_ALLOWED_CHARS_PATTERN, tag_name, re.UNICODE):
        raise InvalidTagException(
            "Tag '%s' contains characters that are not allowed. Allowed characters are "
            "alphanumeric and: _ . , ! ? ; : + - – = / $ @ %% ^ & ) ( # \\." % tag_name
        )


def get_entities_by_type(siemplify: SiemplifyAction, entity_type: str) -> list[Entity]:
    """
    Get entities of the given type from the current scope (target_entities).
    :param siemplify: SiemplifyAction instance
    :param entity_type: SiemplifyDataModel.EntityTypes value to filter on
    :return: list of matching entities
    """
    return [entity for entity in siemplify.target_entities if entity.entity_type == entity_type]


def get_filehash_entities(siemplify: SiemplifyAction) -> list[Entity]:
    """
    Get FILEHASH entities from the current scope.
    :param siemplify: SiemplifyAction instance
    :return: list of FILEHASH entities
    """
    return get_entities_by_type(siemplify, EntityTypes.FILEHASH)


def get_url_entities(siemplify: SiemplifyAction) -> list[Entity]:
    """
    Get URL (DestinationURL) entities from the current scope.
    :param siemplify: SiemplifyAction instance
    :return: list of URL entities
    """
    return get_entities_by_type(siemplify, EntityTypes.URL)


def dedupe_preserve_order(values: Iterable[object]) -> list[object]:
    """
    Remove duplicate values (and falsy/empty ones) while keeping first-seen order.
    :param values: iterable of values (order matters)
    :return: list of unique, non-empty values in first-seen order
    """
    seen: set[Any] = set()
    result: list[Any] = []
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def get_image_mime_type(filename: str | None) -> str:
    """
    Guess the MIME type of an image file from its extension, for building a
    "data:<mime>;base64,<data>" URI.
    :param filename: file name (or path) of the image
    :return: str MIME type, defaulting to "application/octet-stream" when the
        extension isn't a recognized image type
    """
    for extension in IMAGE_EXTENSIONS:
        if filename and filename.lower().endswith(extension):
            return IMAGE_MIME_TYPES[extension]
    return "application/octet-stream"


def extract_zip_images(zip_bytes: bytes) -> list[tuple[str, bytes]]:
    """
    Extract individual image entries out of a zip archive (e.g. the screenshots
    archive VMRay returns for an analysis), skipping directories and non-image
    entries.
    :param zip_bytes: raw bytes of the zip archive
    :return: list of (filename, image_bytes) tuples, in archive order
    :raise zipfile.BadZipFile: when zip_bytes is not a valid zip archive, or it holds more than MAX_ZIP_ENTRIES
        entries or more than MAX_ZIP_UNCOMPRESSED_BYTES of image data once extracted (decompression bomb guard)
    """
    images: list[tuple[str, bytes]] = []
    total_size = 0
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ZIP_ENTRIES:
            raise zipfile.BadZipFile(f"The archive has more than {MAX_ZIP_ENTRIES} entries.")
        for info in entries:
            if info.is_dir():
                continue
            name = info.filename
            if not name.lower().endswith(IMAGE_EXTENSIONS):
                continue
            remaining = MAX_ZIP_UNCOMPRESSED_BYTES - total_size
            too_large = f"The archive expands to more than {MAX_ZIP_UNCOMPRESSED_BYTES // (1024 * 1024)} MB."
            if info.file_size > remaining:
                raise zipfile.BadZipFile(too_large)
            # The header size can be forged, so bound the bytes actually decompressed as well.
            with archive.open(info) as entry:
                data = entry.read(remaining + 1)
            total_size += len(data)
            if total_size > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise zipfile.BadZipFile(too_large)
            images.append((name, data))
    return images


def build_csv_content(rows: Iterable[SingleJson], fieldnames: Sequence[str]) -> str:
    """
    Build CSV text content out of a list of dict rows.
    :param rows: list of dicts
    :param fieldnames: ordered column names to include
    :return: str CSV content (including header row)
    """
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return buffer.getvalue()


def build_txt_content(values: Sequence[object]) -> str:
    """
    Build plain-text content out of a flat list of values, one per line.
    :param values: list of str values
    :return: str content
    """
    return "\n".join(str(value) for value in values) + ("\n" if values else "")
