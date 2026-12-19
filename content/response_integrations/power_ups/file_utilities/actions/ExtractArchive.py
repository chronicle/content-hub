# Copyright 2025 Google LLC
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

import os
import pathlib
import shutil
import stat
import tarfile
import tempfile
import zipfile
from typing import Any

from soar_sdk.ScriptResult import EXECUTION_STATE_COMPLETED, EXECUTION_STATE_FAILED
from soar_sdk.SiemplifyAction import SiemplifyAction
from soar_sdk.SiemplifyUtils import output_handler
from TIPCommon.extraction import extract_action_param

from ..core.AttachmentsManager import extract_zip_with_7z

DEST_DIR = "/opt/siemplify/siemplify_server/Scripting/FileUtilities/Extract"
ZIP_ENCRYPTED_FLAG = 0x1


def validate_destination_path(
    member_path: str,
    output_dir: pathlib.Path,
) -> pathlib.Path:
    """Validate that an archive member resolves strictly within output_dir.

    Args:
        member_path: Relative path of the archive member.
        output_dir: Canonical base extraction directory.

    Returns:
        Resolved absolute destination Path.

    Raises:
        ValueError: If member_path contains directory traversal or escapes
            output_dir.
    """
    root = output_dir.resolve()
    normalized_path = pathlib.PurePath(member_path.replace("\\", "/"))

    if ".." in normalized_path.parts or member_path.startswith(("/", "\\")):
        raise ValueError(
            f"Archive member contains traversal components: '{member_path}'"
        )

    destination = (root / member_path).resolve()
    if os.path.commonpath([str(root), str(destination)]) != str(root):
        raise ValueError(
            f"Archive member escapes extraction directory: '{member_path}'"
        )

    return destination


def safe_extract_tar(
    archive_path: str | pathlib.Path,
    output_dir: str | pathlib.Path,
) -> None:
    """Safely extracts a TAR archive after validating all members.

    Args:
        archive_path: Path to the TAR archive.
        output_dir: Target directory for extraction.

    Raises:
        ValueError: If any member escapes destination or contains links/special
            files.
    """
    root = pathlib.Path(output_dir).resolve()

    with tarfile.open(archive_path, "r:*") as tar:
        for member in tar.getmembers():
            if member.issym() or member.islnk():
                raise ValueError(f"Archive links are not allowed: '{member.name}'")

            if not member.isfile() and not member.isdir():
                raise ValueError(
                    f"Special archive members are not allowed: '{member.name}'"
                )

            validate_destination_path(member.name, root)

        if hasattr(tarfile, "data_filter"):
            tar.extractall(root, filter="data")
        else:
            tar.extractall(root)


def _get_supported_zip_compressions() -> frozenset[int]:
    """Return ZIP compression methods supported by the runtime's zipfile module.

    Returns:
        Set of supported zipfile compression constants.
    """
    supported = {zipfile.ZIP_STORED}
    if zipfile.zlib is not None:
        supported.add(zipfile.ZIP_DEFLATED)
    if zipfile.bz2 is not None:
        supported.add(zipfile.ZIP_BZIP2)
    if zipfile.lzma is not None:
        supported.add(zipfile.ZIP_LZMA)

    return frozenset(supported)


def _reject_extracted_links(output_dir: pathlib.Path) -> None:
    """Reject any symbolic links created inside output_dir.

    Args:
        output_dir: Directory where archive members were extracted.

    Raises:
        ValueError: If any extracted entry is a symbolic link.
    """
    for dirpath, dirnames, filenames in os.walk(output_dir):
        for name in dirnames + filenames:
            if os.path.islink(os.path.join(dirpath, name)):
                raise ValueError(f"Archive links are not allowed: '{name}'")


def _extract_zip_via_7z_staged(
    archive_path: str | pathlib.Path,
    root: pathlib.Path,
    password: str | None,
) -> None:
    """Extract a ZIP archive with 7z into a staging directory before moving it to root.

    Args:
        archive_path: Path to the ZIP archive.
        root: Canonical target extraction directory.
        password: Password of the archive, if it is encrypted.

    Raises:
        ValueError: If any extracted entry is a symbolic link.
        RuntimeError: If 7z extraction fails.
    """
    stage_parent = root.parent if os.access(root.parent, os.W_OK) else None
    with tempfile.TemporaryDirectory(dir=stage_parent, prefix=".extract_") as temp_dir:
        stage_dir = pathlib.Path(temp_dir)
        extract_zip_with_7z(str(archive_path), str(stage_dir), password)
        _reject_extracted_links(stage_dir)
        root.mkdir(parents=True, exist_ok=True)
        shutil.copytree(stage_dir, root, dirs_exist_ok=True, copy_function=shutil.move)


def safe_extract_zip(
    archive_path: str | pathlib.Path,
    output_dir: str | pathlib.Path,
    password: str | None = None,
) -> None:
    """Safely extracts a ZIP archive after validating all members.

    Falls back to the 7z CLI binary if the zipfile module does not support the
    compression or encryption of the archive, for example WinZip AES or LZMA
    when the runtime lacks the lzma module.

    Args:
        archive_path: Path to the ZIP archive.
        output_dir: Target directory for extraction.
        password: Password of the archive, if it is encrypted.

    Raises:
        ValueError: If any member escapes destination or contains links.
        RuntimeError: If the archive cannot be extracted, for example because
            of a wrong or missing password.
    """
    root = pathlib.Path(output_dir).resolve()
    supported_compressions = _get_supported_zip_compressions()
    use_7z_fallback = False

    with zipfile.ZipFile(archive_path, "r") as zf:
        for member in zf.infolist():
            if stat.S_ISLNK(member.external_attr >> 16):
                raise ValueError(f"Archive links are not allowed: '{member.filename}'")

            validate_destination_path(member.filename, root)

            if not member.is_dir() and (member.flag_bits & ZIP_ENCRYPTED_FLAG) and not password:
                raise RuntimeError(f"File {member.filename!r} is encrypted, password required for extraction")

            if not member.is_dir() and member.compress_type not in supported_compressions:
                use_7z_fallback = True

        if not use_7z_fallback:
            try:
                zf.extractall(root, pwd=password.encode() if password else None)
            except NotImplementedError:
                use_7z_fallback = True

    if use_7z_fallback:
        _extract_zip_via_7z_staged(archive_path, root, password)


def safe_unpack_archive(
    archive_path: str | pathlib.Path,
    output_dir: str | pathlib.Path,
    password: str | None = None,
) -> None:
    """Extract an archive file safely by inspecting and validating all members.

    Supports TAR formats (.tar, .tar.gz, .tgz, .tar.bz2, .tar.xz) and ZIP.

    Args:
        archive_path: Path to the archive file.
        output_dir: Destination directory.
        password: Password of the archive. Used for ZIP archives only.

    Raises:
        ValueError: If format is unsupported or malicious members are detected.
        RuntimeError: If a ZIP archive cannot be extracted, for example
            because of a wrong or missing password.
    """
    if tarfile.is_tarfile(archive_path):
        safe_extract_tar(archive_path, output_dir)
    elif zipfile.is_zipfile(archive_path):
        safe_extract_zip(archive_path, output_dir, password)
    else:
        raise ValueError(f"Unsupported or invalid archive format: '{archive_path}'")


def path_to_dict(path: str | pathlib.Path) -> dict[str, Any]:
    """Recursively converts a filesystem path into a structured dictionary.

    Args:
        path: Base directory or file path.

    Returns:
        Dictionary describing file or directory hierarchy.
    """
    str_path = str(path)
    d: dict[str, Any] = {"name": os.path.basename(str_path)}
    _, file_extension = os.path.splitext(str_path)

    if os.path.isdir(str_path):
        d["type"] = "directory"
        d["children"] = [
            path_to_dict(os.path.join(str_path, child))
            for child in sorted(os.listdir(str_path))
        ]
    else:
        d["type"] = "file"
        d["extension"] = file_extension
        d["path"] = str_path

    return d


@output_handler
def main() -> None:
    siemplify = SiemplifyAction()
    raw_archives = siemplify.parameters.get("Archive") or ""
    archives = [
        archive.strip() for archive in raw_archives.split(",") if archive.strip()
    ]
    password = extract_action_param(
        siemplify,
        param_name="Archive Password",
        default_value=None,
        input_type=str,
        is_mandatory=False,
        print_value=False,
        remove_whitespaces=False,
    )

    dest_root = pathlib.Path(DEST_DIR).resolve()
    status = EXECUTION_STATE_COMPLETED
    output_message = "output message :"
    result_value: Any = None
    json_result: dict[str, Any] = {"archives": []}
    success_files: list[str] = []
    failed_files: list[str] = []

    for archive in archives:
        archive_path = pathlib.Path(archive)
        archive_name = archive_path.stem
        full_archive_name = archive_path.name

        try:
            output_dir_path = validate_destination_path(archive_name, dest_root)
            if output_dir_path == dest_root:
                raise ValueError(
                    f"Invalid archive destination directory name: '{archive_name}'"
                )
            output_dir = str(output_dir_path)

            if not os.path.exists(output_dir):
                try:
                    pathlib.Path(output_dir).mkdir(parents=True, exist_ok=True)
                except OSError as err:
                    siemplify.LOGGER.error(
                        f"Creation of the directory {output_dir} failed: {err}"
                    )
                    status = EXECUTION_STATE_FAILED
                    result_value = "Failed"
                    output_message += (
                        f"\nCreation of the directory {output_dir} failed: {err}"
                    )
                    json_result["archives"].append(
                        {"success": False, "archive": full_archive_name},
                    )
                    failed_files.append(archive)
                    continue
            safe_unpack_archive(archive, output_dir, password)
            files = path_to_dict(output_dir)
            files_w_path = [
                os.path.join(output_dir, f)
                for f in sorted(os.listdir(output_dir))
                if os.path.isfile(os.path.join(output_dir, f))
            ]
            onlyfiles = [
                f
                for f in sorted(os.listdir(output_dir))
                if os.path.isfile(os.path.join(output_dir, f))
            ]
            json_result["archives"].append(
                {
                    "success": True,
                    "archive": full_archive_name,
                    "folder": output_dir,
                    "files": files,
                    "files_with_path": files_w_path,
                    "files_list": onlyfiles,
                },
            )
            output_message = f"\nSuccessfully extracted archive: {full_archive_name}"
            success_files.append(archive)
        except Exception as e:
            siemplify.LOGGER.error(f"General error performing action: {e}")
            status = EXECUTION_STATE_FAILED
            result_value = "Failed"
            output_message += f"\n{e}"
            json_result["archives"].append(
                {"success": False, "archive": full_archive_name},
            )
            failed_files.append(archive)

    if not failed_files:
        result_value = True

    siemplify.result.add_result_json(json_result)
    siemplify.LOGGER.info(
        f"\n  status: {status}\n  result_value: {result_value}\n"
        f"  output_message: {output_message}",
    )
    siemplify.end(output_message, result_value, status)


if __name__ == "__main__":
    main()
