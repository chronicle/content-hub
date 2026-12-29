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

import types
import zipfile
from typing import Any

import pytest

from ...core import utils_manager
from ...core.conf import HASH, TAG_MAX_LENGTH
from ...core.vmray_exceptions import InvalidIntegerException, InvalidTagException
from ..test_actions.support import zip_bytes

MD5 = "d41d8cd98f00b204e9800998ecf8427e"
SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (MD5, HASH.MD5),
        (SHA1, HASH.SHA1),
        (SHA256, HASH.SHA256),
        ("abc123", None),
        (MD5.upper(), None),
        ("g" * 32, None),
        ("", None),
        (None, None),
    ],
)
def test_get_hash_type_by_length(value: str | None, expected: str | None) -> None:
    """The hash type is derived from the length of a lowercase hex string."""
    assert utils_manager.get_hash_type_by_length(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [(MD5, HASH.MD5), (SHA1, HASH.SHA1), (SHA256, HASH.SHA256), ("zzzz", None)],
)
def test_get_type_of_hash(value: str, expected: str | None) -> None:
    """The heuristic hash identification recognises common hash types."""
    assert utils_manager.get_type_of_hash(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("a, b ,c", ["a", "b", "c"]),
        (" , ,", []),
        ("single", ["single"]),
        ("", []),
        (None, []),
    ],
)
def test_csv_to_list(value: str | None, expected: list[str]) -> None:
    """A CSV string becomes a trimmed list without empty items."""
    assert utils_manager.csv_to_list(value) == expected


@pytest.mark.parametrize("tag", ["malware", "a_b.c-d", "x" * TAG_MAX_LENGTH, "tag(1)#2"])
def test_validate_tag_accepts_valid_tags(tag: str) -> None:
    """Valid tags do not raise."""
    utils_manager.validate_tag(tag)


@pytest.mark.parametrize("tag", ["", "x" * (TAG_MAX_LENGTH + 1), "bad*tag", "emoji\U0001f600"])
def test_validate_tag_rejects_invalid_tags(tag: str) -> None:
    """Empty, too long or disallowed-character tags raise InvalidTagException."""
    with pytest.raises(InvalidTagException):
        utils_manager.validate_tag(tag)


@pytest.mark.parametrize(
    ("value", "kwargs", "expected"),
    [
        ("5", {}, 5),
        (" 7 ", {}, 7),
        (3, {"min_value": 3}, 3),
        ("-2", {}, -2),
        ("0", {}, 0),
    ],
)
def test_validate_integer_param_accepts(value: Any, kwargs: dict[str, Any], expected: int) -> None:
    """Parsable values (also negative and zero when no minimum is set) are returned as int."""
    assert utils_manager.validate_integer_param(value, "Param", **kwargs) == expected


@pytest.mark.parametrize(
    ("value", "kwargs", "message"),
    [
        ("abc", {}, "Please enter a valid integer value for 'Param'."),
        (None, {}, "Please enter a valid integer value for 'Param'."),
        ("", {}, "Please enter a valid integer value for 'Param'."),
        ("   ", {}, "Please enter a valid integer value for 'Param'."),
        ("1.5", {}, "Please enter a valid integer value for 'Param'."),
        ("0", {"min_value": 1}, "'Param' must be greater than or equal to 1."),
        (-1, {"min_value": 1}, "'Param' must be greater than or equal to 1."),
    ],
)
def test_validate_integer_param_rejects(value: Any, kwargs: dict[str, Any], message: str) -> None:
    """Unparsable, empty or too small values raise InvalidIntegerException."""
    with pytest.raises(InvalidIntegerException) as error:
        utils_manager.validate_integer_param(value, "Param", **kwargs)
    assert str(error.value) == message


@pytest.mark.parametrize(
    ("value", "kwargs", "expected"),
    [
        (None, {}, None),
        ("", {}, None),
        ("  ", {}, None),
        (None, {"min_value": 1}, None),
        ("  ", {"min_value": 1}, None),
        ("5", {}, 5),
        (" 7 ", {"min_value": 1}, 7),
        (1, {"min_value": 1}, 1),
    ],
)
def test_validate_optional_integer_param_accepts(value: Any, kwargs: dict[str, Any], expected: int | None) -> None:
    """Empty values give None (even with a minimum); present values are parsed like the strict variant."""
    assert utils_manager.validate_optional_integer_param(value, "Param", **kwargs) == expected


@pytest.mark.parametrize(
    ("value", "kwargs", "message"),
    [
        ("abc", {}, "Please enter a valid integer value for 'Param'."),
        ("1.5", {}, "Please enter a valid integer value for 'Param'."),
        ("0", {"min_value": 1}, "'Param' must be greater than or equal to 1."),
        ("-5", {"min_value": 1}, "'Param' must be greater than or equal to 1."),
    ],
)
def test_validate_optional_integer_param_rejects(value: Any, kwargs: dict[str, Any], message: str) -> None:
    """A present but invalid value is still rejected by the optional variant."""
    with pytest.raises(InvalidIntegerException) as error:
        utils_manager.validate_optional_integer_param(value, "Param", **kwargs)
    assert str(error.value) == message


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        (["a", "b", "a", "c", "b"], ["a", "b", "c"]),
        (["", None, "x", "", "x"], ["x"]),
        ([], []),
    ],
)
def test_dedupe_preserve_order(values: list[Any], expected: list[Any]) -> None:
    """Duplicates and falsy values are dropped; first-seen order is kept."""
    assert utils_manager.dedupe_preserve_order(values) == expected


@pytest.mark.parametrize(
    ("rows", "expected"),
    [
        ([{"a": 1, "b": "x", "c": "ignored"}, {"a": 2}], "a,b\r\n1,x\r\n2,\r\n"),
        ([], "a,b\r\n"),
    ],
)
def test_build_csv_content(rows: list[dict[str, Any]], expected: str) -> None:
    """Rows are written under the given header; extra keys are ignored and missing ones left empty."""
    assert utils_manager.build_csv_content(rows, ["a", "b"]) == expected


@pytest.mark.parametrize(
    ("values", "expected"),
    [(["a", 2, "c"], "a\n2\nc\n"), ([], "")],
)
def test_build_txt_content(values: list[Any], expected: str) -> None:
    """Values are written one per line, with a trailing newline unless empty."""
    assert utils_manager.build_txt_content(values) == expected


def test_extract_zip_images_keeps_only_image_files_in_order() -> None:
    """Directories and non-image entries are skipped; images keep archive order and bytes."""
    archive = zip_bytes({"dir/": b"", "b.PNG": b"1", "notes.txt": b"2", "sub/a.jpg": b"3"})

    assert utils_manager.extract_zip_images(archive) == [("b.PNG", b"1"), ("sub/a.jpg", b"3")]


def test_extract_zip_images_rejects_non_zip_bytes() -> None:
    """Bytes that are not a zip archive raise BadZipFile."""
    with pytest.raises(zipfile.BadZipFile):
        utils_manager.extract_zip_images(b"not a zip")


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("a.png", "image/png"),
        ("A.JPG", "image/jpeg"),
        ("a.jpeg", "image/jpeg"),
        ("a.gif", "image/gif"),
        ("a.bmp", "image/bmp"),
        ("a.txt", "application/octet-stream"),
        ("", "application/octet-stream"),
        (None, "application/octet-stream"),
    ],
)
def test_get_image_mime_type(filename: str | None, expected: str) -> None:
    """The MIME type follows the image extension, defaulting to octet-stream."""
    assert utils_manager.get_image_mime_type(filename) == expected


def test_get_entities_by_type_filters_target_entities() -> None:
    """Only entities of the requested type are returned, in order."""
    entities = [
        types.SimpleNamespace(identifier="1", entity_type="FILEHASH"),
        types.SimpleNamespace(identifier="2", entity_type="DestinationURL"),
        types.SimpleNamespace(identifier="3", entity_type="FILEHASH"),
    ]
    siemplify = types.SimpleNamespace(target_entities=entities)

    result = utils_manager.get_entities_by_type(siemplify, "FILEHASH")

    assert [entity.identifier for entity in result] == ["1", "3"]
    assert utils_manager.get_entities_by_type(siemplify, "ADDRESS") == []


@pytest.mark.parametrize(
    ("base_url", "download_url", "expected"),
    [
        ("https://vmray.example.com", "/rest/a", "https://vmray.example.com/rest/a"),
        ("https://vmray.example.com/", "/rest/a", "https://vmray.example.com/rest/a"),
        ("https://vmray.example.com/", "rest/a", "https://vmray.example.com/rest/a"),
        ("", "/rest/a", "/rest/a"),
    ],
)
def test_build_analysis_archive_download_url_handles_any_slash_combination(
    base_url: str, download_url: str, expected: str
) -> None:
    """Exactly one slash joins the parts, and an empty base URL does not raise."""
    assert utils_manager.build_analysis_archive_download_url(base_url, download_url) == expected


def test_validate_integer_param_keeps_the_original_error_as_cause() -> None:
    """The ValueError behind an invalid integer stays chained for tracebacks."""
    with pytest.raises(InvalidIntegerException) as caught:
        utils_manager.validate_integer_param("abc", "Sample ID")

    assert isinstance(caught.value.__cause__, ValueError)


@pytest.mark.parametrize("value", ["../etc/passwd", "12/34", "1 2", "5; DROP"])
def test_validate_integer_param_rejects_path_like_values(value: str) -> None:
    """Values that could change a REST path or a file name are rejected."""
    with pytest.raises(InvalidIntegerException):
        utils_manager.validate_integer_param(value, "Sample ID")


def test_extract_zip_images_rejects_too_many_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    """An archive with more entries than the cap is refused before anything is read."""
    monkeypatch.setattr(utils_manager, "MAX_ZIP_ENTRIES", 2)

    with pytest.raises(zipfile.BadZipFile, match="entries"):
        utils_manager.extract_zip_images(zip_bytes({"a.png": b"1", "b.png": b"2", "c.png": b"3"}))


def test_extract_zip_images_rejects_oversized_expansion(monkeypatch: pytest.MonkeyPatch) -> None:
    """An archive whose images expand past the cap is refused (decompression-bomb guard)."""
    monkeypatch.setattr(utils_manager, "MAX_ZIP_UNCOMPRESSED_BYTES", 5)

    with pytest.raises(zipfile.BadZipFile, match="expands"):
        utils_manager.extract_zip_images(zip_bytes({"a.png": b"123", "b.png": b"456"}))


def test_extract_zip_images_bounds_the_real_read_not_the_header_size(monkeypatch: pytest.MonkeyPatch) -> None:
    """A forged header size cannot hide an entry that really expands past the cap."""
    monkeypatch.setattr(utils_manager, "MAX_ZIP_UNCOMPRESSED_BYTES", 5)
    data = zip_bytes({"a.png": b"123456789"})

    real_open = zipfile.ZipFile.open

    def forged(self: zipfile.ZipFile, info: Any, *args: Any, **kwargs: Any) -> Any:
        info.file_size = 1  # the header claims the entry is tiny
        return real_open(self, info, *args, **kwargs)

    monkeypatch.setattr(zipfile.ZipFile, "open", forged)

    with pytest.raises(zipfile.BadZipFile, match="expands"):
        utils_manager.extract_zip_images(data)
