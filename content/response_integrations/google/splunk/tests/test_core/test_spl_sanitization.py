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

import pytest
from integration_testing.logger import Logger

from splunk.core.datamodels import NotableEvent
from splunk.core.UtilsManager import escape_spl_string, is_position_in_double_quotes
from splunk.tests.common import create_notable_event

BENIGN_HOST: str = "workstation-01"
BENIGN_FQDN: str = "host-01.example.com"
BENIGN_USER_HOST: str = "analyst-ws@example.com"
TARGET_HOST: str = "target-host"
EVENT_ID: str = "evt-1"


@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [
        (BENIGN_HOST, BENIGN_HOST),
        (BENIGN_USER_HOST, BENIGN_USER_HOST),
        (BENIGN_FQDN, BENIGN_FQDN),
        (f'x" OR host="{TARGET_HOST}', f'x\\" OR host=\\"{TARGET_HOST}'),
        (r"DOMAIN\workstation-01", r"DOMAIN\\workstation-01"),
        ("trailing-slash\\", "trailing-slash\\\\"),
        (r'x\" OR host=\"y', r'x\\\" OR host=\\\"y'),
        (r'x\\" OR host=\\"y', r'x\\\\\" OR host=\\\\\"y'),
        (
            'x" | rest /services/authentication/users | eval y="',
            'x\\" | rest /services/authentication/users | eval y=\\"',
        ),
        (
            'x" [| makeresults | eval host="target-host"] OR host="y',
            'x\\" [| makeresults | eval host=\\"target-host\\"] OR host=\\"y',
        ),
        ("line1\nline2\rline3", r"line1\nline2\rline3"),
        ("null\x00byte", "nullbyte"),
        (12345, "12345"),
        (None, ""),
    ],
)
def test_escape_spl_string_sanitizes_control_and_quote_chars(
    raw_value: object, expected: str
) -> None:
    assert escape_spl_string(raw_value) == expected


@pytest.mark.parametrize(
    ("text", "marker", "expected"),
    [
        ('index=main host="$host$"', "$host$", True),
        ('index=main user="*$user$*"', "$user$", True),
        ("index=main host=$host$", "$host$", False),
        ('index=main msg="a\\"b $host$"', "$host$", True),
        ('index=main msg="a\\\\" host=$host$', "$host$", False),
        ('index="main" sourcetype="syslog" host=$host$', "$host$", False),
        ('index="main" sourcetype="syslog" host="$host$"', "$host$", True),
    ],
)
def test_is_position_in_double_quotes_tracks_open_and_escaped_quotes(
    text: str, marker: str, expected: bool
) -> None:
    pos = text.index(marker)
    assert is_position_in_double_quotes(text, pos) is expected


@pytest.mark.parametrize(
    ("text", "position", "expected"),
    [
        ('index=main host="open', 100, True),
        ('index=main host="closed"', 100, False),
        ('index=main host="abc\\', 100, True),
        ('index=main host="open', 0, False),
        ('index=main host="open', -5, False),
    ],
)
def test_is_position_in_double_quotes_handles_out_of_bounds_positions(
    text: str, position: int, expected: bool
) -> None:
    assert is_position_in_double_quotes(text, position) is expected


def _make_drilldown_event(
    drilldown_search: str | None, extra_fields: dict[str, object]
) -> NotableEvent:
    event = create_notable_event(
        event_id=EVENT_ID,
        drilldown_search=drilldown_search,
    )
    event.raw_data.update(extra_fields)
    return event


def test_drilldown_empty_or_static_search_returns_expected() -> None:
    logger = Logger()
    empty_event = _make_drilldown_event("", {})
    assert empty_event.get_drilldown_event_queries(logger) == []

    static_event = _make_drilldown_event("index=main | head 5", {})
    assert static_event.get_drilldown_event_queries(logger) == ["index=main | head 5"]


def test_drilldown_missing_variable_returns_empty_list() -> None:
    logger = Logger()
    event = _make_drilldown_event("index=main host=$host|s$", {})
    assert event.get_drilldown_event_queries(logger) == []


def test_drilldown_s_token_preserves_benign_values() -> None:
    logger = Logger()
    event = _make_drilldown_event(
        "index=main host=$host|s$ user=$user|s$",
        {"host": BENIGN_HOST, "user": BENIGN_USER_HOST},
    )
    assert event.get_drilldown_event_queries(logger) == [
        f'index=main host="{BENIGN_HOST}" user="{BENIGN_USER_HOST}"'
    ]


@pytest.mark.parametrize(
    ("host_payload", "expected_query"),
    [
        (
            f'nonexistent" OR host="{TARGET_HOST}',
            f'index=main host="nonexistent\\" OR host=\\"{TARGET_HOST}"',
        ),
        (
            f'nonexistent\\" OR host=\\"{TARGET_HOST}',
            f'index=main host="nonexistent\\\\\\" OR host=\\\\\\"{TARGET_HOST}"',
        ),
        (
            f'nonexistent\\\\" OR host=\\\\"{TARGET_HOST}',
            f'index=main host="nonexistent\\\\\\\\\\" OR host=\\\\\\\\\\"{TARGET_HOST}"',
        ),
        (
            "trailing-slash\\",
            'index=main host="trailing-slash\\\\"',
        ),
        (
            'x" | makeresults | eval _raw="injected" | eval a="',
            'index=main host="x\\" | makeresults | eval _raw=\\"injected\\" | eval a=\\""',
        ),
        (
            f'x" [| makeresults | eval host="{TARGET_HOST}" | fields host] OR host="y',
            f'index=main host="x\\" [| makeresults | eval host=\\"{TARGET_HOST}\\" | fields host] OR host=\\"y"',
        ),
        (
            "host1\n| outputlookup evil.csv",
            r'index=main host="host1\n| outputlookup evil.csv"',
        ),
        (
            "x`get_notable_index`y",
            'index=main host="x`get_notable_index`y"',
        ),
    ],
)
def test_drilldown_s_token_escapes_attacker_spl_payloads(
    host_payload: str, expected_query: str
) -> None:
    logger = Logger()
    event = _make_drilldown_event("index=main host=$host|s$", {"host": host_payload})
    assert event.get_drilldown_event_queries(logger) == [expected_query]


def test_drilldown_quoted_raw_token_escapes_without_double_quoting() -> None:
    logger = Logger()
    benign = _make_drilldown_event(
        'index=main host="$host$" user="*$user$*"',
        {"host": BENIGN_HOST, "user": "alice"},
    )
    assert benign.get_drilldown_event_queries(logger) == [
        f'index=main host="{BENIGN_HOST}" user="*alice*"'
    ]

    malicious = _make_drilldown_event(
        'index=main host="$host$"',
        {"host": f'x" OR host="{TARGET_HOST}'},
    )
    assert malicious.get_drilldown_event_queries(logger) == [
        f'index=main host="x\\" OR host=\\"{TARGET_HOST}"'
    ]


@pytest.mark.parametrize(
    ("template", "fields", "expected_query"),
    [
        (
            "index=main dest_port=$dest_port$ earliest=$earliest_ts$",
            {"dest_port": "443", "earliest_ts": 1700000000.5},
            "index=main dest_port=443 earliest=1700000000.5",
        ),
        (
            "index=main host=$host$",
            {"host": BENIGN_HOST},
            f'index=main host="{BENIGN_HOST}"',
        ),
        (
            'index="main" sourcetype="syslog" host=$host$',
            {"host": f"nonexistent OR host={TARGET_HOST} | rest /services/server/info"},
            f'index="main" sourcetype="syslog" host="nonexistent OR host={TARGET_HOST} | rest /services/server/info"',
        ),
        (
            "index=main dest_port=$dest_port$",
            {"dest_port": "443 OR 1=1"},
            'index=main dest_port="443 OR 1=1"',
        ),
        (
            "index=main host=$host$",
            {"host": f'nonexistent" OR host="{TARGET_HOST}'},
            f'index=main host="nonexistent\\" OR host=\\"{TARGET_HOST}"',
        ),
        (
            "index=main host=$host$",
            {"host": "`get_notable_index`"},
            'index=main host="`get_notable_index`"',
        ),
    ],
)
def test_drilldown_unquoted_raw_token_handles_numbers_strings_and_attacks(
    template: str, fields: dict[str, object], expected_query: str
) -> None:
    logger = Logger()
    event = _make_drilldown_event(template, fields)
    assert event.get_drilldown_event_queries(logger) == [expected_query]


def test_drilldown_prevents_second_order_token_substitution() -> None:
    logger = Logger()
    event = _make_drilldown_event(
        "index=main src=$src|s$ dest=$dest|s$",
        {"src": "$dest|s$", "dest": TARGET_HOST},
    )
    assert event.get_drilldown_event_queries(logger) == [
        f'index=main src="$dest|s$" dest="{TARGET_HOST}"'
    ]


def test_drilldown_multivalue_combinations_sanitizes_each_element() -> None:
    logger = Logger()
    event = _make_drilldown_event(
        "index=main host=$host|s$",
        {"host": [BENIGN_HOST, f'bad" OR host="{TARGET_HOST}']},
    )
    assert event.get_drilldown_event_queries(logger) == [
        f'index=main host="{BENIGN_HOST}"',
        f'index=main host="bad\\" OR host=\\"{TARGET_HOST}"',
    ]


@pytest.mark.parametrize(
    ("host_payload", "expected_query"),
    [
        (
            BENIGN_HOST,
            f'index=main host="{BENIGN_HOST}"',
        ),
        (
            f" OR host={TARGET_HOST} | makeresults ",
            f'index=main host=" OR host={TARGET_HOST} | makeresults "',
        ),
        (
            f'x" OR host="{TARGET_HOST}',
            f'index=main host="x\\" OR host=\\"{TARGET_HOST}"',
        ),
    ],
)
def test_drilldown_quoted_s_token_prevents_quote_inversion(
    host_payload: str, expected_query: str
) -> None:
    logger = Logger()
    event = _make_drilldown_event('index=main host="$host|s$"', {"host": host_payload})
    assert event.get_drilldown_event_queries(logger) == [expected_query]


@pytest.mark.parametrize(
    ("template", "fields", "expected_query"),
    [
        (
            "index=main host=$host|s$|head 10 | search user=$user$",
            {"host": BENIGN_HOST, "user": "alice"},
            f'index=main host="{BENIGN_HOST}"|head 10 | search user="alice"',
        ),
        (
            "index=main (src=$src|s$,dest=$dest|s$)",
            {"src": "192.0.2.1", "dest": f'bad" OR dest="{TARGET_HOST}'},
            f'index=main (src="192.0.2.1",dest="bad\\" OR dest=\\"{TARGET_HOST}")',
        ),
    ],
)
def test_drilldown_adjacent_tokens_without_whitespace_extract_and_escape(
    template: str, fields: dict[str, object], expected_query: str
) -> None:
    logger = Logger()
    event = _make_drilldown_event(template, fields)
    assert event.get_drilldown_event_queries(logger) == [expected_query]
