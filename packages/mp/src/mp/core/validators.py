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

import logging
from typing import TYPE_CHECKING

import defusedxml.ElementTree as SafeElementTree
from PIL import Image, UnidentifiedImageError

import mp.core.constants
from mp.core import exclusions

if TYPE_CHECKING:
    from pathlib import Path

logger: logging.Logger = logging.getLogger(__name__)


def validate_param_name(name: str) -> str:
    """Validate a parameter's name.

    Ensure it adheres to the maximum allowed
    number of words as specified by PARAM_NAME_MAX_WORDS. If the name exceeds
    this limit, a ValueError is raised.

    Args:
        name: The parameter name to validate.

    Returns:
        The name of the parameter after the validation

    Raises:
        ValueError: If the parameter name exceeds the maximum number of allowed words.

    """
    if name in exclusions.get_excluded_param_names_with_too_many_words():
        return name

    if len(name.split()) > mp.core.constants.PARAM_NAME_MAX_WORDS:
        msg: str = f"Parameter name '{name}' exceeds maximum number of words"
        raise ValueError(msg)

    return name


def validate_param_short_description(description: str) -> str:
    """Validate a parameter's short description.

    Ensure it adheres to the maximum allowed length as specified by
    SHORT_DESCRIPTION_MAX_LENGTH. If it exceeds this limit, a ValueError is raised.

    Args:
        description: The parameter description to validate.

    Returns:
        The description of the parameter after the validation

    Raises:
        ValueError: If the parameter name exceeds the maximum allowed length.

    """
    if description.startswith(tuple(exclusions.get_excluded_long_param_description_prefixes())):
        return description

    if len(description) > mp.core.constants.SHORT_DESCRIPTION_MAX_LENGTH:
        msg: str = (
            f"Parameter description '{description}' exceeds maximum length of "
            f"{mp.core.constants.SHORT_DESCRIPTION_MAX_LENGTH}"
        )
        raise ValueError(msg)

    return description


def validate_param_long_description(description: str) -> str:
    """Validate a parameter's long description.

    Ensure it adheres to the maximum allowed length as specified by
    LONG_DESCRIPTION_MAX_LENGTH. If it exceeds this limit, a ValueError is raised.

    Args:
        description: The parameter description to validate.

    Returns:
        The description of the parameter after the validation

    Raises:
        ValueError: If the parameter name exceeds the maximum allowed length.

    """
    if description.startswith(tuple(exclusions.get_excluded_long_param_description_prefixes())):
        return description

    if len(description) > mp.core.constants.LONG_DESCRIPTION_MAX_LENGTH:
        msg: str = (
            f"Parameter description '{description}' exceeds maximum length of "
            f"{mp.core.constants.LONG_DESCRIPTION_MAX_LENGTH}"
        )
        raise ValueError(msg)

    return description


def validate_svg_content(path: Path) -> str:
    """Read and validate an SVG file.

    Args:
        path: The path to the SVG file.

    Returns:
        The text content of the SVG file.

    Raises:
        ValueError: If the file is not found, empty, or not a valid SVG.

    """
    try:
        # Read content
        content = path.read_text(encoding="utf-8")
    except Exception as e:
        msg: str = f"Failed to read or validate SVG file: {path}"
        raise ValueError(msg) from e

    if not content.strip():
        msg = f"SVG file is empty: {path}"
        raise ValueError(msg)

    try:
        # Parse the content as XML to check for well-formedness
        tree = SafeElementTree.fromstring(content)

    except SafeElementTree.ParseError as e:
        msg = f"Invalid XML syntax in SVG file: {path}"
        raise ValueError(msg) from e

    if "svg" not in tree.tag.lower():
        msg = f"File is not a valid SVG (missing <svg> root tag): {path}"
        raise ValueError(msg)

    return content


def validate_png_content(path: Path) -> bytes:
    """Read and validate a PNG file.

    Args:
        path: The path to the PNG file.

    Returns:
        The raw byte content of the PNG file.

    Raises:
        ValueError: If the file is not found, corrupted, or not a valid PNG.

    """
    try:
        with Image.open(path) as img:
            _verify_png_image(img, path)
        return path.read_bytes()
    except UnidentifiedImageError as e:
        msg = f"File is not a valid image or is corrupted: {path}"
        raise ValueError(msg) from e


def _verify_png_image(img: Image.Image, path: Path) -> None:
    img_format: str | None = img.format
    if img_format != "PNG":
        msg = f"Invalid image format. Expected PNG but found {img_format} at {path}"
        raise ValueError(msg)

    try:
        img.verify()
    except SyntaxError as err:
        if not (_is_png_checksum_error(err) and _has_positive_dimensions(img.size)):
            msg = f"Corrupted PNG file at {path}: {err}"
            raise ValueError(msg) from err
        logger.warning("Non-fatal PNG checksum issue in %s: %s", path, err)


def _is_png_checksum_error(err: SyntaxError) -> bool:
    err_msg: str = str(err).lower()
    return "checksum" in err_msg or "crc" in err_msg


def _has_positive_dimensions(raw_size: object) -> bool:
    if not isinstance(raw_size, tuple):
        return False
    try:
        width, height = raw_size
    except ValueError:
        return False
    return (
        isinstance(width, int)
        and not isinstance(width, bool)
        and isinstance(height, int)
        and not isinstance(height, bool)
        and width > 0
        and height > 0
    )
