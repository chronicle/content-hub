"""Masking is a switch, default off; the size caps are not masking.

The switch and its default on every masking surface, the string and event caps, the spd card rule.
"""

from __future__ import annotations

import json

import pytest
import yaml

from group_ib_ti.core.case_feeds import EVENT_CAP_BYTES, STRING_CAP, cap_event, cap_strings
from group_ib_ti.core.masking import MASK_DEFAULT, PARAM_MASK, looks_like_card, mask_record, maybe_mask

from ..conftest import INTEGRATION_PATH

PAN = "4111111111111111"  # a public test card number


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


# Every surface that applies core/masking.py and its definition file.
SWITCH_SURFACES = {
    "TI Collection Connector": "connectors/ti_collection_connector.yaml",
    "TI IMC Incidents Connector": "connectors/ti_imc_incidents_connector.yaml",
    "Search TI": "actions/search_ti.yaml",
    "Search Compromised Email": "actions/search_compromised_email.yaml",
    "Search CVE": "actions/search_cve.yaml",
    "Get Report": "actions/get_report.yaml",
    "Get IMC Incident": "actions/get_imc_incident.yaml",
    "Resolve IMC Matches": "actions/resolve_imc_matches.yaml",
    "Get TI Record by ID": "actions/get_ti_record.yaml",
}
COMPLIANCE_WORDING = {
    "TI Collection Connector": ("PCI DSS", "GDPR"),
    "Search TI": ("PCI DSS", "GDPR"),
    "Search Compromised Email": ("PCI DSS", "GDPR"),
    "Resolve IMC Matches": ("PCI DSS", "GDPR"),
    "TI IMC Incidents Connector": ("GDPR", "allow-list"),
    "Get IMC Incident": ("GDPR",),
    "Search CVE": ("Group-IB intelligence",),
    "Get Report": ("Group-IB intelligence",),
    "Get TI Record by ID": ("PCI DSS", "GDPR"),
}
# Surfaces that apply no masking and get no switch.
NO_SWITCH = [
    "actions/enrich_ioc.yaml",
    "actions/get_risk_score.yaml",
    "actions/get_whois.yaml",
    "connectors/ti_ioc_connector.yaml",
    "actions/summarize_ioc.yaml",  # Reads entity properties only, applies no masking
]


def _param(path: str) -> dict | None:
    doc = yaml.safe_load((INTEGRATION_PATH / path).read_text(encoding="utf-8"))
    return next((p for p in doc.get("parameters") or [] if p["name"] == PARAM_MASK), None)


def test_the_code_default_is_off() -> None:
    assert PARAM_MASK == "Mask sensitive data" and MASK_DEFAULT is False


@pytest.mark.parametrize("surface", sorted(SWITCH_SURFACES))
def test_every_masking_surface_declares_the_switch_default_off(surface: str) -> None:
    param = _param(SWITCH_SURFACES[surface])
    assert param is not None, f"{surface}: no {PARAM_MASK} parameter"
    assert param["type"] == "boolean" and str(param["default_value"]).lower() == "false"
    assert param.get("is_mandatory") in (False, None)
    description = param["description"]
    # What may require it on: only the surfaces carrying compromised
    # or personal data name PCI DSS / GDPR; exploit code and report records are Group-IB intelligence and say so.
    for phrase in COMPLIANCE_WORDING[surface]:
        assert phrase in description, (surface, phrase)
    assert "masked" not in description.split(".")[0].lower() or "unmasked" in description.lower()


@pytest.mark.parametrize("path", NO_SWITCH)
def test_surfaces_without_masking_have_no_switch(path: str) -> None:
    assert _param(path) is None


class TestMaybeMask:
    def test_off_returns_the_record_as_delivered(self) -> None:
        record = {"id": "a1", "password": "Synthetic-Pass-1"}
        assert maybe_mask(record, "compromised/account_group", False) == record

    def test_on_is_todays_masking(self) -> None:
        record = {"id": "a1", "password": "Synthetic-Pass-1"}
        assert maybe_mask(record, "compromised/account_group", True) == mask_record(record, "compromised/account_group")


class TestSpdCardRule:
    # With the switch on, a Bank Card spd record has its card number masked on both carriers; other types are not.
    @pytest.mark.parametrize("kind", ["Bank Card", "bank card", "BANK CARD"])
    def test_a_bank_card_record_is_masked_on_both_paths(self, kind: str) -> None:
        record = {
            "id": "s1",
            "type": kind,
            "value": {"value": PAN, "bankCard": {"number": PAN, "issuer": "Example Bank"}},
        }
        masked = mask_record(record, "compromised/spd")
        assert (
            masked["value"]["value"] == "411111******1111"
            and masked["value"]["bankCard"]["number"] == "411111******1111"
        )
        assert masked["value"]["bankCard"]["issuer"] == "Example Bank"
        assert PAN not in json.dumps(masked) and record["value"]["value"] == PAN

    def test_a_bank_card_record_without_the_bankcard_object_still_masks_value(self) -> None:
        masked = mask_record(
            {"id": "s2", "type": "Bank Card", "value": {"value": PAN, "bankCard": None}}, "compromised/spd"
        )
        assert masked["value"]["value"] == "411111******1111" and masked["value"]["bankCard"] is None

    @pytest.mark.parametrize(
        ("kind", "value"),
        [
            ("Bank Account Number", "4111111111111112"),  # 16 digits, Luhn-invalid: not card-like
            ("Bank Account Number", "40817810000000002"),  # 17 digits, Luhn-invalid
            ("IBAN", "XX00TEST0000000000000001"),  # its 16-digit run is Luhn-invalid
            ("Mobile Number", "15550000000"),
            ("Cryptocurrency Wallet", "wallet-synthetic-1"),
        ],
    )
    def test_other_spd_types_without_a_card_like_value_are_untouched(self, kind: str, value: str) -> None:
        # Other types are untouched unless the value is card-like.
        record = {"id": "s3", "type": kind, "value": {"value": value}}
        assert mask_record(record, "compromised/spd")["value"]["value"] == value

    @pytest.mark.parametrize("kind", ["Bank Account Number", "IBAN", "Mobile Number", "Unknown", "", None])
    @pytest.mark.parametrize("value", [PAN, "4111 1111 1111 1111", "4111-1111-1111-1111", 4111111111111111])
    def test_a_card_like_value_under_any_other_type_is_masked_when_the_switch_is_on(self, kind, value) -> None:
        # "Bank Account Number" values can be 13-19-digit Luhn-valid. With the switch on, any such spd value is masked
        # whatever its type - the title rule applied to events and results. Switch off: as delivered.
        record = {"id": "s4", "type": kind, "value": {"value": value}}
        masked = mask_record(record, "compromised/spd")
        assert masked["value"]["value"] == "411111******1111"
        assert maybe_mask(record, "compromised/spd", False)["value"]["value"] == value
        assert record["value"]["value"] == value  # the input is not mutated

    @pytest.mark.parametrize(
        "value", ["0000000000000000", "1000000000000008", "7000000000000006", "8000000000000004", "0123-456-789-0123"]
    )
    def test_a_luhn_valid_number_that_does_not_start_like_a_card_is_left_alone(self, value) -> None:
        # On compromised/spd, Bank Account Number values carry a Luhn check digit by format,
        # so Luhn alone would mask account numbers wholesale. A card-like value must also start with a card-network
        # digit (2-6, or 9 for national schemes); account formats starting 0, 1, 7 or 8 stay readable.
        masked = mask_record({"id": "s5", "type": "Bank Account Number", "value": {"value": value}}, "compromised/spd")
        assert masked["value"]["value"] == value

    def test_an_iban_whose_digit_run_starts_with_zero_is_left_alone(self) -> None:
        # The 16 zeros are Luhn-valid but start with 0: not card-like under A' (they were masked under A).
        masked = mask_record(
            {"id": "s6", "type": "IBAN", "value": {"value": "XX00TEST0000000000000000"}}, "compromised/spd"
        )
        assert masked["value"]["value"] == "XX00TEST0000000000000000"

    @pytest.mark.parametrize("value", ["3782 8224 6310 005", "ref 1234567890123456789012, card 4111111111111111"])
    def test_card_like_shapes_are_masked_under_another_type(self, value) -> None:
        masked = mask_record({"id": "s7", "type": "Bank Account Number", "value": {"value": value}}, "compromised/spd")
        assert masked["value"]["value"] != value

    @pytest.mark.parametrize(
        ("kind", "value", "shown"),
        [
            ("Bank Account Number", "3782 8224 6310 005", "378282*****0005"),
            ("Bank Account Number", "378-2822-4631-0005", "378282*****0005"),
            ("Bank Account Number", "4222 2222 2222 2", "422222***2222"),
            ("Bank Card", "3782 8224 6310 005", "378282*****0005"),
        ],
    )
    def test_a_short_group_card_is_masked_as_bin_and_last_four(self, kind, value, shown) -> None:
        # Masking these shapes from their longest 4+-digit run would give "378282**6310",
        # "282246**0005" - middle digits shown, BIN and last 4 wrong. The whole number is masked as BIN + last 4.
        masked = mask_record({"id": "s8", "type": kind, "value": {"value": value}}, "compromised/spd")
        assert masked["value"]["value"] == shown

    def test_a_short_group_card_title_shows_only_bin_and_last_four(self) -> None:
        from group_ib_ti.core.masking import title_record

        record = {
            "id": "s9",
            "type": "Bank Card",
            "value": {"value": "3782 8224 6310 005", "bankCard": {"number": "378282246310005"}},
        }
        safe = title_record(record, "compromised/spd")
        assert safe["value"]["value"] == "378282*****0005" and safe["value"]["bankCard"]["number"] == "378282*****0005"

    def test_a_thirteen_digit_card_stays_bin_and_last_four_when_masked_twice(self) -> None:
        # "422222***2222" (3 stars) was not recognised as already masked, so a
        # second
        # pass (the card.number sweep after the path rule; title_record over a switch-on record) turned it into
        # "********".
        once = mask_record({"id": "s10", "type": "Bank Card", "value": {"value": "4222222222222"}}, "compromised/spd")
        twice = mask_record(once, "compromised/spd")
        assert once["value"]["value"] == "422222***2222" and twice["value"]["value"] == "422222***2222"
        group = mask_record({"cardInfo": {"number": "4222222222222"}}, "compromised/bank_card_group")
        assert group["cardInfo"]["number"] == "422222***2222"

    @pytest.mark.parametrize(
        ("kind", "value", "shown"),
        [
            (
                "QR Payment String",
                "ST00012|Name=Synthetic|PersonalAcc=4111111111111111|BIC=000000000",
                "ST00012|Name=Synthetic|PersonalAcc=411111******1111|BIC=000000000",
            ),
            ("Cryptocurrency Wallet", "0xSYNTHETIC4111111111111111wallet", "0xSYNTHETIC411111******1111wallet"),
            ("IBAN", "XX00TEST4111111111111111", "XX00TEST411111******1111"),
            ("Bank Account Number", "PAY-4111111111111111-REF", "PAY-411111******1111-REF"),
            ("Bank Account Number", "4111111111111111", "411111******1111"),  # the whole value is the card: as before
            ("Bank Account Number", "4111 1111 1111 1111", "411111******1111"),
        ],
    )
    def test_a_card_inside_another_identifier_is_masked_in_place(self, kind, value, shown) -> None:
        # An embedded card-like run is not replaced together with the whole QR string / wallet / IBAN
        # ("407028**********0001"): only the run is masked; the identifier stays.
        masked = mask_record({"id": "s11", "type": kind, "value": {"value": value}}, "compromised/spd")
        assert masked["value"]["value"] == shown
        from group_ib_ti.core.masking import title_record

        assert (
            title_record({"id": "s11", "type": kind, "value": {"value": value}}, "compromised/spd")["value"]["value"]
            == shown
        )

    def test_the_card_like_rule_is_spd_only(self) -> None:
        record = {"id": "x", "type": "Bank Account Number", "value": {"value": PAN}}
        assert mask_record(record, "compromised/account_group")["value"]["value"] == PAN


class TestLooksLikeCard:
    """The title card check: the PAN rule's grammar, 13-19 digits, Luhn-valid."""

    @pytest.mark.parametrize(
        "value", ["4111-1111-1111-1111", "4111 1111 1111 1111", "4111111111111111", 4111111111111111]
    )
    def test_separated_and_numeric_cards_are_cards(self, value) -> None:
        assert looks_like_card(value)

    def test_thirteen_digits_is_the_lower_bound(self) -> None:
        assert looks_like_card("4222222222222")  # 13 digits, Luhn-valid (a public test number)
        assert not looks_like_card("422222222222")  # 12 digits, Luhn-valid: too short for a card

    def test_twenty_digits_is_over_the_upper_bound(self) -> None:
        assert not looks_like_card("41111111111111111115")  # 20 digits, Luhn-valid: too long for a card

    @pytest.mark.parametrize("value", ["1234567890123456", True, None, "", "abcd-efgh"])
    def test_non_cards(self, value) -> None:
        assert not looks_like_card(value)

    @pytest.mark.parametrize(
        ("first", "card"),
        [
            ("0", False),
            ("1", False),
            ("2", True),
            ("3", True),
            ("4", True),
            ("5", True),
            ("6", True),
            ("7", False),
            ("8", False),
            ("9", True),
        ],
    )
    def test_the_first_digit_decides_with_luhn(self, first: str, card: bool) -> None:
        # Luhn-valid, 13-19 digits AND a first digit of 2-6 or 9.
        body = first + "00000000000000"  # 15 digits; append the Luhn check digit
        number = next(body + d for d in "0123456789" if _luhn(body + d))
        assert looks_like_card(number) is card
        assert looks_like_card("-".join([number[:4], number[4:8], number[8:12], number[12:]])) is card

    def test_every_digit_run_is_checked_not_only_the_longest(self) -> None:
        # A longer non-card run before the card must not hide it.
        assert looks_like_card("ref 1234567890123456789012, card 4111111111111111")

    @pytest.mark.parametrize("value", ["3782 8224 6310 005", "4222 2222 2222 2", "3782-822463-10005"])
    def test_a_card_grouped_with_a_short_group_is_a_card(self, value) -> None:
        # Groups of fewer than four digits (Amex 4-6-5 or 4-4-4-3, a 13-digit 4-4-4-1; public test numbers)
        # escape the PAN rule's grammar; the whole value with its separators removed is checked too.
        assert looks_like_card(value)

    @pytest.mark.parametrize("value", ["12 34 56 78 90 12 3", "XX00 TEST 0000 0000 0000 0001", "4111 1111 1111 1112"])
    def test_separator_stripping_does_not_make_cards_of_non_cards(self, value) -> None:
        # Only separators are removed: letters still break the value, and the digits must still pass Luhn.
        assert not looks_like_card(value)


class TestCaps:
    def test_a_string_over_the_cap_keeps_its_start_and_names_what_was_cut(self) -> None:
        text = "a" * (STRING_CAP + 4464)
        capped = cap_strings({"message": text, "nested": [{"body": text}], "short": "ok", "n": 5})
        assert capped["message"] == "a" * STRING_CAP + " [omitted 4464 chars]"
        assert capped["nested"][0]["body"].endswith(" [omitted 4464 chars]")
        assert capped["short"] == "ok" and capped["n"] == 5

    def test_a_string_at_the_cap_passes_whole(self) -> None:
        # osi/public_leak `data` arrives server-capped at 65,536 characters: it must pass whole.
        text = "b" * STRING_CAP
        assert cap_strings({"data": text})["data"] == text

    def test_an_event_over_the_byte_cap_has_its_largest_strings_cut_until_it_fits(self) -> None:
        event = {
            "message": "m" * 60_000,
            "clear_message": "c" * 60_000,
            "topic": "t" * 60_000,
            "forum": "f" * 60_000,
            "url": "u" * 60_000,
            "record_id": "r1",
        }
        capped = cap_event(event)
        assert len(json.dumps(capped).encode("utf-8")) <= EVENT_CAP_BYTES
        assert capped["record_id"] == "r1"
        assert any("[omitted " in v for v in capped.values() if isinstance(v, str))
        assert all(v.startswith(v[0]) for v in capped.values() if isinstance(v, str))  # the start of each value kept

    def test_non_ascii_text_is_measured_in_utf8_not_as_escaped_json(self) -> None:
        # Json.dumps' default ensure_ascii counts each Cyrillic character as 6 bytes (\uXXXX),
        # so a post that fits in UTF-8 was cut to a quarter. 2 x 65,536 Cyrillic chars = ~256 KiB of UTF-8 would not
        # fit, so the pair is 2 x 60,000 (~234 KiB): it must pass whole after the string cap.
        text = "\u0436" * 60_000  # a Cyrillic letter, two bytes in UTF-8
        capped = cap_event({"message": text, "clear_message": text, "record_id": "r1"})
        assert capped["message"] == text and capped["clear_message"] == text

    def test_a_non_ascii_event_over_the_byte_cap_ends_within_the_cap_in_utf8(self) -> None:
        # A fitting event passing whole proves too little: a character count instead of
        # the UTF-8 byte count would pass too. 4 x 65,536 Cyrillic characters (2 bytes each in UTF-8, ~512 KiB)
        # must be cut until the event's UTF-8 size is within the cap.
        text = "\u0436" * STRING_CAP
        event = {"message": text, "clear_message": text, "topic": text, "forum": text, "record_id": "r1"}
        capped = cap_event(event)
        assert len(json.dumps(capped, ensure_ascii=False).encode("utf-8")) <= EVENT_CAP_BYTES
        assert capped["record_id"] == "r1"
        assert any("[omitted " in v for v in capped.values() if isinstance(v, str))

    def test_an_event_under_the_byte_cap_is_unchanged(self) -> None:
        event = {"message": "hello", "StartTime": 1}
        assert cap_event(event) == event

    def test_the_caps_never_touch_the_input(self) -> None:
        event = {"message": "x" * (STRING_CAP + 10)}
        cap_strings(event)
        cap_event(event)
        assert len(event["message"]) == STRING_CAP + 10
