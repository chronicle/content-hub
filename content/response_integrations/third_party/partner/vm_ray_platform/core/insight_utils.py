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
"""Single source of truth for the HTML/CSS of every VMRay Case Wall insight.

Actions never write inline CSS or colour constants themselves: they call the
helpers below, so the whole integration looks the same and a style change is a
one-file change.

Visual language: a bold title, a hero row of two cards with a coloured left
edge, small stat tiles, translucent chips, bordered tables with a tinted
header, a tinted alert block and a "More Info" link line.

Theme handling: text inherits the Case Wall colour and every surface is a
translucent grey, so insights read correctly on the light and the dark theme.
Solid colour is used only where it carries meaning (verdict, severity, score,
chips, buttons).

Every value passed in is HTML-escaped here; callers pass plain text (the only
exceptions are parameters documented as "ready-made HTML", which callers build
exclusively out of this module's helpers).
"""

from __future__ import annotations

from dataclasses import dataclass
from html import escape
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence

    from TIPCommon.types import SingleJson

# --------------------------------------------------------------------------- #
# Palette
# --------------------------------------------------------------------------- #
COLOR_MALICIOUS: str = "#cc3333"
COLOR_SUSPICIOUS: str = "#f39c12"
COLOR_CLEAN: str = "#27ae60"
COLOR_UNKNOWN: str = "#95a5a6"
COLOR_INFO: str = "#3498db"

VERDICT_COLORS: dict[str, str] = {
    "malicious": COLOR_MALICIOUS,
    "blacklisted": COLOR_MALICIOUS,
    "failed": COLOR_MALICIOUS,
    "timed_out": COLOR_MALICIOUS,
    "suspicious": COLOR_SUSPICIOUS,
    "in_progress": COLOR_INFO,
    "clean": COLOR_CLEAN,
    "whitelisted": COLOR_CLEAN,
    "not_suspicious": COLOR_CLEAN,
}
DEFAULT_COLOR: str = COLOR_UNKNOWN
DANGER_COLOR: str = COLOR_MALICIOUS

# Case insight severity: 0 = info, 1 = warning, 2 = error
_SEVERITY: dict[str, int] = {"malicious": 2, "blacklisted": 2, "failed": 2, "timed_out": 2, "suspicious": 1}

_SURFACE: str = "rgba(128,128,128,0.1)"
_BORDER: str = "rgba(128,128,128,0.2)"
# Font stacks. Web fonts cannot be loaded inside a Case Wall insight (no <style>/<link>), so these are stacks
# of fonts the viewer already has: Roboto first (the SecOps UI font), then the platform system font.
_SANS: str = "Roboto,system-ui,-apple-system,BlinkMacSystemFont,Arial,sans-serif"
_MONO: str = "ui-monospace,Menlo,Consolas,monospace"
_NUM: str = "font-variant-numeric:tabular-nums;"  # digits keep the same width, so columns of numbers line up
_LABEL: str = "font-size:11px; text-transform:uppercase; letter-spacing:0.04em; opacity:0.7;"
_CHIP_TONES: dict[str, tuple[str, str]] = {
    # tone: (background, border)
    "danger": ("rgba(204,51,51,0.2)", COLOR_MALICIOUS),
    "warn": ("rgba(243,156,18,0.2)", COLOR_SUSPICIOUS),
    "neutral": ("rgba(149,165,166,0.2)", COLOR_UNKNOWN),
}


# --------------------------------------------------------------------------- #
# Small pure helpers
# --------------------------------------------------------------------------- #
def esc(value: object) -> str:
    """HTML-escape any value; None becomes an empty string."""
    return escape("" if value is None else str(value), quote=True)


def join_values(values: Iterable[object] | None, sep: str = ", ") -> str:
    """Join the truthy items of a list into one string ('' for an empty/None list)."""
    return sep.join(str(v) for v in values if v) if values else ""


def count_summary(items: Sequence[SingleJson] | None, key_func: Callable[[SingleJson], str | None]) -> str | None:
    """
    Group `items` by key_func(item) and return 'total (k1: n1, k2: n2)', just the
    total when there is a single group, or None for no items.
    """
    counts: dict[str, int] = {}
    for item in items or []:
        key = key_func(item) or "unknown"
        counts[key] = counts.get(key, 0) + 1
    if not counts:
        return None
    if len(counts) == 1:
        return str(len(items))
    return "%d (%s)" % (len(items), ", ".join("%s: %d" % (k, v) for k, v in counts.items()))


def verdict_color(verdict: object) -> str:
    """Colour for a verdict / status string (grey when unknown)."""
    return VERDICT_COLORS.get(str(verdict or "").lower(), DEFAULT_COLOR)


def insight_severity(verdict: object) -> int:
    """Map a verdict (or failure state) to the case insight severity integer."""
    return _SEVERITY.get(str(verdict or "").lower(), 0)


def score_color(score: object, maximum: float = 5) -> str:
    """Colour for a threat-identifier score on a 0..maximum scale: top = red, middle = amber, low = grey."""
    try:
        ratio = float(score) / float(maximum)
    except (TypeError, ValueError, ZeroDivisionError):
        return COLOR_UNKNOWN
    if ratio >= 0.8:
        return COLOR_MALICIOUS
    if ratio >= 0.4:
        return COLOR_SUSPICIOUS
    return COLOR_UNKNOWN


def _pretty(verdict: object) -> str:
    """Escaped, upper-cased, space-separated verdict label."""
    return esc(str(verdict or "unknown").replace("_", " ").upper())


def sample_facts(raw_sample: list[SingleJson] | SingleJson | None) -> SingleJson:
    """
    Pull the display fields out of a raw VMRay sample record (as returned by
    VMRay.get_sample()). Works on a missing sample too, returning empty values, so
    callers can render the insight even when the extra lookup failed.
    """
    raw = raw_sample[0] if isinstance(raw_sample, list) and raw_sample else (raw_sample or {})
    return {
        "type": raw.get("sample_type"),
        "filename": raw.get("sample_filename"),
        "created": raw.get("sample_created"),
        "md5": raw.get("sample_md5hash"),
        "sha1": raw.get("sample_sha1hash"),
        "sha256": raw.get("sample_sha256hash"),
        "classifications": raw.get("sample_classifications") or [],
        "threat_names": raw.get("sample_threat_names") or [],
    }


# --------------------------------------------------------------------------- #
# Inline fragments (used inside cells / lines)
# --------------------------------------------------------------------------- #
def badge(text: object, color: str = COLOR_UNKNOWN, min_width: int | None = None) -> str:
    """Small solid badge, used for severity / score / type / status."""
    width = "min-width:%dpx; text-align:center; display:inline-block; " % min_width if min_width else ""
    return (
        "<span style='%spadding:4px 10px; background:%s; color:white; border-radius:4px; "
        "font-size:12px; font-weight:bold;'>%s</span>" % (width, color, esc(text))
    )


def code(value: object) -> str:
    """Inline monospace text."""
    return "<code style='font-family:%s; font-size:12px; font-variant-ligatures:none;'>%s</code>" % (_MONO, esc(value))


def count_pill(count: int | None) -> str:
    """'x3' marker for a value that was reported several times; '' for 1."""
    if not count or count < 2:
        return ""
    return (
        "<span title='Reported %d times' style='margin-left:6px; padding:0 6px; border-radius:10px; "
        "background:rgba(128,128,128,0.18); font-size:10px; font-weight:bold;'>&times;%d</span>" % (count, count)
    )


def inline_chips(values: Iterable[object] | None) -> str:
    """Tiny neutral chips for use inside a table cell; an em dash when empty."""
    if not values:
        return "<span style='opacity:0.5;'>&mdash;</span>"
    return "".join(
        "<span style='display:inline-block; margin:0 4px 4px 0; padding:2px 8px; border-radius:10px; "
        "background:rgba(128,128,128,0.18); font-size:11px; font-weight:600;'>%s</span>" % esc(v)
        for v in values
    )


def sub_lines(pairs: Iterable[tuple[object, object]]) -> str:
    """Muted 'LABEL value' detail lines under a table value. `pairs` is a list of (label, value)."""
    lines = "".join(
        "<div style='font-size:11px; opacity:0.6;'><span style='text-transform:uppercase; font-weight:bold; "
        "display:inline-block; min-width:60px;'>%s</span> %s</div>" % (esc(label), esc(value))
        for label, value in pairs
        if value
    )
    return "<div style='margin-top:4px;'>%s</div>" % lines if lines else ""


def verdict_text(verdict: object) -> str:
    """Small coloured, bold verdict label for lists and tables."""
    return "<span style='font-weight:bold; font-size:12px; color:%s;'>%s</span>" % (
        verdict_color(verdict),
        _pretty(verdict),
    )


def link(url: object, text: object) -> str:
    """Inline link (http/https only); falls back to plain escaped text."""
    if not url or not str(url).lower().startswith(("http://", "https://")):
        return esc(text)
    return "<a target='_blank' rel='noopener' href='%s' style='color:%s;'>%s</a>" % (esc(url), COLOR_INFO, esc(text))


# --------------------------------------------------------------------------- #
# Blocks
# --------------------------------------------------------------------------- #
def title(text: object, subtitle: object = None) -> str:
    """Bold card title with an optional muted subtitle (e.g. the hash, the URL or an item count)."""
    sub = (
        (
            "<br><span style='font-size:12px; font-weight:normal; opacity:0.7; word-break:break-all;'>%s</span>"
            % esc(subtitle)
        )
        if subtitle
        else ""
    )
    return "<p style='margin:0 0 12px 0; font-size:16px; font-weight:bold;'>%s%s</p>" % (esc(text), sub)


@dataclass(frozen=True)
class HeroOptions:
    """Optional presentation settings of :func:`hero`."""

    score_label: str = "Score"
    maximum: float = 100
    badges: Iterable[tuple[object, str]] | None = None
    verdict_label: str = "VMRay Verdict"


@dataclass(frozen=True)
class DownloadFile:
    """A small file embedded in the insight as a data URI."""

    filename: object
    mime_type: object
    base64_data: object


def hero(verdict: object, score: object = None, options: HeroOptions | None = None) -> str:
    """
    Top row: a verdict card and (when there is a score) a score card, each with a
    coloured left edge. `options.badges` is a list of (text, color) shown under the verdict.
    """
    options = options or HeroOptions()
    score_label, maximum = options.score_label, options.maximum
    badges, verdict_label = options.badges, options.verdict_label
    color = verdict_color(verdict)
    left = (
        "<div style='padding:15px; background:%s; border-left:4px solid %s; border-radius:4px;'>"
        "<p style='margin:0 0 8px 0; font-size:13px; font-weight:bold; opacity:0.7;'>%s</p>"
        "<div style='font-size:24px; font-weight:bold; letter-spacing:0.02em; color:%s; margin-bottom:8px;'>%s</div>"
        % (_SURFACE, color, esc(verdict_label), color, _pretty(verdict))
    )
    if badges:
        left += "<div style='display:flex; gap:6px; flex-wrap:wrap;'>%s</div>" % "".join(
            badge(text, clr) for text, clr in badges
        )
    left += "</div>"

    if score is None or score == "":
        return "<div style='margin-bottom:15px;'>%s</div>" % left

    try:
        width = max(0, min(100, int(round(100.0 * float(score) / maximum))))
    except (TypeError, ValueError):
        width = 0
    right = (
        "<div style='padding:15px; background:%s; border-left:4px solid %s; border-radius:4px;'>"
        "<p style='margin:0 0 8px 0; font-size:13px; font-weight:bold; opacity:0.7;'>%s</p>"
        "<div style='font-size:24px; font-weight:bold; color:%s; margin-bottom:8px; %s'>%s"
        "<span style='font-size:13px; font-weight:normal; opacity:0.7;'> / %s</span></div>"
        "<div style='height:6px; border-radius:3px; background:rgba(128,128,128,0.25); overflow:hidden;'>"
        "<div style='height:100%%; width:%d%%; background:%s; border-radius:3px;'></div></div></div>"
        % (_SURFACE, color, esc(score_label), color, _NUM, esc(score), maximum, width, color)
    )
    return "<div style='display:grid; grid-template-columns: 1fr 1fr; gap:15px; margin-bottom:15px;'>%s%s</div>" % (
        left,
        right,
    )


def tiles(items: Iterable[tuple[object, object]], min_width: int = 150) -> str:
    """Grid of small label/value tiles. `items` is a list of (label, value); empty values are skipped."""
    cells = "".join(
        "<div style='padding:8px; background:%s; border-radius:4px;'>"
        "<div style='%s'>%s</div>"
        "<div style='font-size:13px; font-weight:bold; overflow-wrap:anywhere; %s'>%s</div></div>"
        % (_SURFACE, _LABEL, esc(label), _NUM, esc(value))
        for label, value in items
        if value is not None and value != ""
    )
    if not cells:
        return ""
    return (
        "<div style='display:grid; grid-template-columns: repeat(auto-fit, minmax(%dpx, 1fr)); gap:10px; "
        "margin-bottom:15px;'>%s</div>" % (min_width, cells)
    )


def chips(label: object, values: Iterable[object] | None, tone: str = "neutral") -> str:
    """Titled row of translucent chips (danger / warn / neutral). Empty input renders 'None reported'."""
    html = "<div style='margin-bottom:15px;'>%s" % section_title(label)
    if not values:
        return html + "<span style='opacity:0.6; font-style:italic; font-size:12px;'>None reported</span></div>"
    background, border = _CHIP_TONES.get(tone, _CHIP_TONES["neutral"])
    html += "<div style='display:flex; flex-wrap:wrap; gap:6px;'>"
    for value in values:
        html += (
            "<div style='padding:6px 10px; background:%s; border:1px solid %s; border-radius:4px; "
            "font-size:12px;'><strong>%s</strong></div>" % (background, border, esc(value))
        )
    return html + "</div></div>"


def hash_block(items: Iterable[tuple[object, object]]) -> str:
    """Monospace block for hashes / long identifiers. `items` is a list of (label, value)."""
    rows = "".join(
        "<div style='margin-bottom:6px;'><span style='%s'>%s</span><br>"
        "<span style='word-break:break-all;'>%s</span></div>" % (_LABEL, esc(label), code(value))
        for label, value in items
        if value
    )
    if not rows:
        return ""
    return "<div style='padding:10px; background:%s; border-radius:4px; margin-bottom:15px;'>%s</div>" % (
        _SURFACE,
        rows,
    )


def kv_row(label: object, value: object, mono: bool = False) -> str:
    """One key/value row; '' for empty values so callers can pass optional fields freely."""
    if value is None or value == "":
        return ""
    return (
        "<tr><td style='padding:4px 0; opacity:0.6; width:130px; vertical-align:top; white-space:nowrap;'>%s</td>"
        "<td style='padding:4px 0; overflow-wrap:anywhere;'>%s</td></tr>"
        % (esc(label), code(value) if mono else esc(value))
    )


def kv_table(rows: Iterable[str]) -> str:
    """Table wrapping pre-built kv_row() rows; '' when every row is empty."""
    body = "".join(rows)
    if not body:
        return ""
    return "<table style='width:100%%; border-collapse:collapse; font-size:13px; margin-bottom:15px;'>%s</table>" % body


def section_title(text: object, suffix: object = None) -> str:
    """Small bold heading; `suffix` (e.g. '3 indicators') is shown muted next to it."""
    extra = " <span style='font-size:12px; font-weight:normal; opacity:0.6;'>%s</span>" % esc(suffix) if suffix else ""
    return "<p style='margin:0 0 8px 0; font-size:14px; font-weight:bold;'>%s%s</p>" % (esc(text), extra)


def data_table(headers: Iterable[object], rows: Sequence[Sequence[object]], nowrap_cols: Iterable[int] = ()) -> str:
    """
    Bordered table with a tinted header row. `rows` is a list of lists of ready-made
    HTML cells (build them with esc()/code()/verdict_text()/link()/badge()).
    Columns whose index is in `nowrap_cols` never wrap. '' when there are no rows.
    """
    if not rows:
        return ""
    head = "".join(
        "<th style='padding:8px; text-align:left; font-weight:600; %s'>%s</th>" % (_LABEL, esc(h)) for h in headers
    )
    body = ""
    for row in rows:
        cells = ""
        for index, cell in enumerate(row):
            wrap = "white-space:nowrap;" if index in nowrap_cols else "overflow-wrap:anywhere;"
            cells += "<td style='padding:8px; vertical-align:top; %s %s'>%s</td>" % (wrap, _NUM, cell)
        body += "<tr style='border-top:1px solid %s;'>%s</tr>" % (_BORDER, cells)
    return (
        "<table style='width:100%%; border:1px solid %s; border-collapse:collapse; font-size:12px; "
        "margin-bottom:15px;'><tr style='background:%s;'>%s</tr>%s</table>" % (_BORDER, _SURFACE, head, body)
    )


def error_banner(heading: object, reason: object) -> str:
    """Tinted alert block with a red left edge, for failed or timed-out submissions."""
    return (
        "<div style='margin-bottom:15px; padding:10px; background:rgba(204,51,51,0.15); "
        "border-left:4px solid %s; border-radius:4px;'>"
        "<p style='margin:0 0 5px 0; font-size:13px; font-weight:bold;'>%s</p>"
        "<p style='margin:0; font-size:12px; word-break:break-word;'>%s</p></div>"
        % (COLOR_MALICIOUS, esc(heading), esc(reason or "Unknown error"))
    )


def empty_state(text: object) -> str:
    """Muted one-line message for 'nothing to show'."""
    return "<div style='padding:15px; font-size:13px; opacity:0.65;'>%s</div>" % esc(text)


def note(text: object) -> str:
    """Muted small remark shown above or below a block."""
    return "<p style='margin:0 0 12px 0; font-size:12px; opacity:0.7;'>%s</p>" % esc(text)


def collapsible_image(label: object, mime_type: object, base64_data: object) -> str:
    """
    One screenshot as a collapsed row (native <details>/<summary>, no JavaScript): the caption and an
    arrow are always visible and the inline (data URI) image only shows once the row is expanded.
    """
    return (
        "<details style='margin-bottom:10px; background:%s; border:1px solid %s; border-radius:4px;'>"
        "<summary style='cursor:pointer; padding:10px 12px; font-size:12px; display:flex; align-items:center; "
        "gap:10px; list-style:none;'>"
        "<span style='opacity:0.6; font-size:11px;'>&#9654;</span>"
        "<span style='opacity:0.7; overflow-wrap:anywhere;'>%s</span></summary>"
        "<div style='padding:0 12px 12px;'>"
        "<img src='data:%s;base64,%s' style='max-width:100%%; max-height:420px; border-radius:4px; "
        "display:block; margin-top:4px;'></div></details>"
        % (_SURFACE, _BORDER, esc(label), esc(mime_type), esc(base64_data))
    )


def scroll_box(content: str, max_height: int = 480) -> str:
    """Vertically scrolling strip, so a long list does not blow out the Case Wall."""
    return "<div style='max-height:%dpx; overflow-y:auto; padding-right:4px;'>%s</div>" % (max_height, content)


def more_info(url: object, text: object = "View in VMRay") -> str:
    """'More Info' link line; '' unless the URL is http(s)."""
    if not url or not str(url).lower().startswith(("http://", "https://")):
        return ""
    return (
        "<p style='margin-top:15px;'><strong>More Info: <a target='_blank' rel='noopener' href='%s' "
        "style='color:%s;'>%s</a></strong></p>" % (esc(url), COLOR_INFO, esc(text))
    )


def download_link(text: object, file: DownloadFile) -> str:
    """Download link for a small in-page file (data URI)."""
    return (
        "<p style='margin-top:15px;'><strong>Download: <a download='%s' href='data:%s;base64,%s' "
        "style='color:%s;'>%s</a></strong></p>"
        % (esc(file.filename), esc(file.mime_type), esc(file.base64_data), COLOR_INFO, esc(text))
    )


def card(*parts: str) -> str:
    """Outer container every VMRay insight is wrapped in. Fluid width: it fills the Case Wall pane."""
    return (
        "<div style='padding:15px; border-radius:6px; font-family:%s; font-size:13px; line-height:1.45; "
        "-webkit-font-smoothing:antialiased;'>%s</div>" % (_SANS, "".join(parts))
    )
