"""core/masking.py: no secret or free-text carrier survives into a case, result or log.

Sentinels are planted at the paths the API reference names as sensitive for each collection and
must be gone after masking; the fields an analyst needs must be untouched. The path lists here are
written out independently of core/masking.PATH_RULES on purpose.
"""

from __future__ import annotations

import json
import re

import pytest

from group_ib_ti.core.case_feeds import CASE_COLLECTIONS
from group_ib_ti.core.masking import PATH_RULES, SECRET_PLACEHOLDER, mask_record, maybe_mask

PLANT = "PLANTED-SECRET-7f3a"


SAFE_VALUE = "SAFE-VALUE-21c9"


def _plant(record: dict, path: str, value: str = PLANT) -> None:
    """Set ``value`` at ``a.b[0].c`` creating dicts/lists on the way."""
    node = record
    segments = path.split(".")
    for i, segment in enumerate(segments):
        key, _, index = segment.partition("[")
        last = i == len(segments) - 1
        if index:
            position = int(index.rstrip("]"))
            node.setdefault(key, [])
            while len(node[key]) <= position:
                node[key].append(value if last else {})
            if last:
                node[key][position] = value
            else:
                node = node[key][position]
        elif last:
            node[key] = value
        else:
            node = node.setdefault(key, {})


# collection -> (sensitive paths that must disappear, safe paths that must survive)
CASES: dict[str, tuple[list[str], list[str]]] = {
    "compromised/account_group": (
        ["password", "events[0].additionalData.raw", "events[1].additionalData.raw"],
        ["login", "service.domain", "events[0].client.ipv4.ip", "events[0].additionalData.indexed.pcname"],
    ),
    "compromised/bank_card_group": (
        [
            "events[0].cardInfo.cvv",
            "events[0].cardInfo.pin",
            "events[0].cardInfo.dump",
            "events[0].track[0]",
            "events[0].owner.passport",
            "events[0].owner.taxNumber",
            "events[0].owner.birthday",
        ],
        ["cardInfo.bin[0]", "cardInfo.issuer.issuer", "events[0].owner.name", "events[0].owner.email"],
    ),
    "compromised/masked_card": (
        ["cardInfo.cvv", "cardInfo.pin", "cardInfo.dump", "track", "owner.passport", "owner.taxNumber"],
        ["owner.name", "owner.zip", "cardInfo.bin[0]", "baseName"],
    ),
    "compromised/access": (
        ["rawData", "rawDataHighlighted"],
        ["target.host", "target.domain", "malware.name", "sourceInfo.name"],
    ),
    "compromised/breacheddb": (
        ["password[0]", "password[1]", "addInfo.phone", "addInfo.passportNumber", "addInfo.dob", "downloadLinkList[0]"],
        ["email[0]", "leakName", "addInfo.emailDomain[0]", "authors[0]"],
    ),
    "compromised/spd": (
        [],
        ["value.value", "value.bankCard.number", "value.iban.account", "ownerName", "events[0].ownerName"],
    ),
    "compromised/messenger": (
        [
            "message",
            "translatedMessage",
            "edits[0].message",
            "edits[0].message_translated",
            "highlight",
            "repliedMessage.message",
        ],
        ["name", "author.id", "author.userName", "chatStat.title", "media.name"],
    ),
    "compromised/discord": (
        ["text", "translation", "edits[0].content", "edits[0].content_translated", "highlight", "repliedMessage.text"],
        ["channel.server", "channel.name", "author.id", "author.name", "media.name"],
    ),
    "darkweb/forums": (
        ["message", "clear_message", "ocr_analyser", "topic_info"],
        ["topic", "forum", "url", "nickname", "categories[0]", "message_hash"],
    ),
    # A public leak is a public dump - `data` and every `matches` value pass unmasked, switch on or off; nothing on
    # this collection is a masked path.
    "osi/public_leak": (
        [],
        [
            "data",
            "matches.commonKeywords.password[0]",
            "matches.commonKeywords.token[0]",
            "matches.card.cardLuhnAlgorithm[1]",
            "matches.email.email:pass[0]",
            "linkList[0].link",
            "linkList[0].source",
            "linkList[0].author",
            "bind[0].key",
            "language",
            "hash",
        ],
    ),
    "osi/git_repository": (
        [
            "files[0].foundValues[0]",
            "files[0].revisions[0].data",
            "files[0].revisions[0].bind[0].data",
            "foundValues[0]",
        ],
        ["name", "files[0].name", "files[0].url", "files[0].dataFound[0]", "contributors[0].authorEmail"],
    ),
}


def _read(record, path: str):
    from group_ib_ti.core.case_feeds import get_path

    return get_path(record, path)


@pytest.mark.parametrize("collection", sorted(CASES))
def test_planted_secrets_are_gone_and_safe_fields_survive(collection: str) -> None:
    sensitive, safe = CASES[collection]
    record: dict = {"id": "abc123", "seqUpdate": 1700000000000000, "evaluation": {"severity": "red"}}
    for path in sensitive:
        _plant(record, path, PLANT)
    for path in safe:
        _plant(record, path, SAFE_VALUE)

    masked = mask_record(record, collection)

    dumped = json.dumps(masked)
    assert PLANT not in dumped, f"{collection}: a planted secret survived: {dumped}"
    for path in safe:
        assert _read(masked, path) == SAFE_VALUE, f"{collection}: {path} should have survived"
    # The input is untouched and the skeleton is intact.
    assert _read(record, "id") == "abc123" and masked["id"] == "abc123"
    assert masked["evaluation"] == {"severity": "red"}
    assert masked["seqUpdate"] == record["seqUpdate"]


def test_plain_text_pan_is_reduced_to_bin_and_last_four() -> None:
    record = {"cardInfo": {"number": "4111222233334444", "bin": ["411122"]}, "events": [{"cardInfo": {"number": None}}]}
    masked = mask_record(record, "compromised/bank_card_group")
    assert masked["cardInfo"]["number"] == "411122******4444"
    assert masked["cardInfo"]["bin"] == ["411122"]
    assert masked["events"][0]["cardInfo"]["number"] is None


def test_source_masked_pan_on_masked_card_is_left_alone() -> None:
    record = {"cardInfo": {"number": "411122XXXXXXXXXX"}}
    assert mask_record(record, "compromised/masked_card")["cardInfo"]["number"] == "411122XXXXXXXXXX"


def test_presence_stays_visible_and_absence_stays_absent() -> None:
    record = {"password": "hunter2", "events": [{"cardInfo": {"cvv": "", "pin": None, "dump": "x"}}]}
    masked = mask_record(record, "compromised/bank_card_group")
    assert masked["password"] == SECRET_PLACEHOLDER  # key-name sweep, no path rule needed
    assert masked["events"][0]["cardInfo"] == {"cvv": "", "pin": None, "dump": SECRET_PLACEHOLDER}


def test_text_placeholder_keeps_the_length_and_is_idempotent() -> None:
    record = {"message": "a" * 345, "clear_message": "b" * 10}
    once = mask_record(record, "darkweb/forums")
    assert once["message"] == "[masked message, 345 chars]"
    assert mask_record(once, "darkweb/forums") == once


def test_breacheddb_addinfo_keeps_key_names_and_counts_links() -> None:
    record = {
        "id": ["c3"],
        "email": ["user-1@masked.invalid"],
        "password": None,
        "addInfo": {"phone": "+1 555 0100", "dob": "1990-01-01", "emailDomain": ["example.com"]},
        "downloadLinkList": ["https://x/1", "https://x/2"],
    }
    masked = mask_record(record, "compromised/breacheddb")
    assert masked["password"] is None
    assert set(masked["addInfo"]) == {"phone", "dob", "emailDomain"}
    assert masked["addInfo"]["phone"] == SECRET_PLACEHOLDER
    assert masked["addInfo"]["emailDomain"] == ["example.com"]
    assert masked["downloadLinkList"] == "[masked downloadLinkList, 2 items]"


def test_public_leak_dump_and_matches_are_never_masked() -> None:
    # A public leak is a public dump: neither the path rules nor the key-name sweep (`password`, `token`, `cvv` ...)
    # touch `data` or anything under `matches`, with the switch on.
    record = {
        "id": "l1",
        "data": "user-1@example.invalid:hunter2 4111111111111111 cvv 123 token=abc",
        "matches": {
            "commonKeywords": {"password": ["p1", "p2"], "api_key": ["k"], "token": ["t1"]},
            "card": {"cardLuhnAlgorithm": ["4111111111111111"], "number": ["4111111111111111"]},
            "email": {"email:pass": ["user-1@example.invalid:hunter2"]},
            "cvv": {"cvv": ["123"]},
        },
    }
    assert mask_record(record, "osi/public_leak") == record
    assert maybe_mask(record, "osi/public_leak", True) == record


def test_public_leak_exemption_is_only_the_dump_and_its_matches() -> None:
    # The exemption is `data` and `matches`, not the collection: a secret key anywhere else on the record is still
    # swept.
    record = {"id": "l1", "data": "kept", "linkList": [{"source": "s", "password": "hunter2"}], "cookie": "c=1"}
    masked = mask_record(record, "osi/public_leak")
    assert masked["data"] == "kept"
    assert masked["linkList"][0]["password"] == SECRET_PLACEHOLDER
    assert masked["cookie"] == SECRET_PLACEHOLDER


def test_unknown_collection_gets_the_secret_sweep_but_keeps_free_text() -> None:
    # Secrets are masked everywhere; free-text carriers only on the case-shaped collections, because
    # on malware/yara or malware/signature `content` is the rule itself.
    record = {"nested": [{"password": "x", "text": "hello", "login": "keep", "cc-number": "4000000100000001"}]}
    masked = mask_record(record, "something/else")
    assert masked["nested"][0] == {
        "password": SECRET_PLACEHOLDER,
        "text": "hello",
        "login": "keep",
        "cc-number": "400000******0001",
    }


def test_non_dict_input_is_returned_unchanged() -> None:
    assert mask_record(None, "darkweb/forums") is None
    assert mask_record("x", "darkweb/forums") == "x"


def test_every_case_collection_has_an_explicit_rule_set() -> None:
    assert set(CASE_COLLECTIONS) <= set(PATH_RULES)


# -- secrets and card numbers ---------------------------------------------------------


def test_cvv2_cvc_and_track_variants_are_secrets_on_every_collection() -> None:
    record = {
        "cardInfo": {"cvv2": "123", "cvc": "456"},
        "events": [{"track1": PLANT, "track2": [PLANT]}],
        "login": SAFE_VALUE,
    }
    masked = mask_record(record, "ioc/primary")  # not case-shaped: the global key sweep alone
    assert masked["cardInfo"] == {"cvv2": SECRET_PLACEHOLDER, "cvc": SECRET_PLACEHOLDER}
    assert (
        masked["events"] == [{"track1": SECRET_PLACEHOLDER, "track2": [SECRET_PLACEHOLDER]}]
        and masked["login"] == SAFE_VALUE
    )


def test_cookies_and_tokens_are_secrets_on_case_shaped_collections_only() -> None:
    stealer = {
        "events": [
            {
                "additionalData": {
                    "indexed": {
                        "cookie": PLANT,
                        "cookies": [PLANT],
                        "token": PLANT,
                        "tokens": {"a": PLANT},
                        "pcname": SAFE_VALUE,
                    }
                }
            }
        ]
    }
    masked = mask_record(stealer, "compromised/account_group")
    indexed = masked["events"][0]["additionalData"]["indexed"]
    assert PLANT not in json.dumps(masked) and indexed["pcname"] == SAFE_VALUE
    assert (
        indexed["cookie"] == SECRET_PLACEHOLDER
        and indexed["cookies"] == [SECRET_PLACEHOLDER]
        and indexed["tokens"] == {"a": SECRET_PLACEHOLDER}
    )
    # On a malware config the token *is* the deliverable (the C2 token the sample carries).
    config = {"token": SAFE_VALUE, "cookie": SAFE_VALUE}
    assert mask_record(config, "malware/config") == config


@pytest.mark.parametrize(
    "pan", ["4111 2222 3333 4444", "4111-2222-3333-4444", "4111 2222-3333 4444", "4111222233334444"]
)
def test_a_pan_with_separators_is_masked_without_leaving_a_digit_group(pan: str) -> None:
    masked = mask_record({"cardInfo": {"number": pan}}, "compromised/bank_card_group")["cardInfo"]["number"]
    assert masked == "411122******4444"
    assert "2222" not in masked and "3333" not in masked


@pytest.mark.parametrize(
    "pan",
    ["4111.2222.3333.4444", "4111/2222/3333/4444", "4111_2222_3333_4444", "4111222233334444 12/27", 4111222233334444],
    ids=["dots", "slashes", "underscores", "with-expiry", "json-number"],
)
def test_a_pan_in_an_unexpected_format_still_loses_its_middle_digits(pan) -> None:
    # The PAN rule only fired on a value that was all digits once spaces and dashes
    # were dropped - any other separator, a trailing expiry or a JSON number left the full PAN in clear. Now the digits
    # of any text or number are taken: at most the first 6 and the last 4 survive, whatever sat between them.
    for key, collection in (("cardInfo.number", "compromised/bank_card_group"), ("cc-number", "malware/config")):
        record = {"cardInfo": {"number": pan}} if key == "cardInfo.number" else {"credit_card": {"cc-number": pan}}
        text = json.dumps(mask_record(record, collection))
        assert not re.search(r"\d{13,}", text), text
        for group in (
            "2222",
            "3333",
        ):  # the middle groups; BIN (411122) and the last four digits are the documented survivors
            assert group not in text, (key, text)
        assert "411122" in text and text.count("*") >= 6


@pytest.mark.parametrize("source_masked", ["411111XXXXXX1234", "411111******1234", "411122XXXXXXXXXX"])
def test_a_source_masked_pan_is_never_re_masked_or_replaced(source_masked: str) -> None:
    # compromised/masked_card arrives masked at source (BIN + X + last 4); the rule must leave it exactly as it is.
    assert (
        mask_record({"cardInfo": {"number": source_masked}}, "compromised/masked_card")["cardInfo"]["number"]
        == source_masked
    )
    assert (
        mask_record({"cardInfo": {"number": source_masked}}, "compromised/bank_card_group")["cardInfo"]["number"]
        == source_masked
    )


@pytest.mark.parametrize(
    "value",
    ["4111222233334444 exp 12/27", "4111222233334444x", "card 4111-2222-3333-4444 (visa)", "4111222233334444 *active*"],
)
def test_a_mask_character_elsewhere_in_the_value_does_not_make_a_clear_pan_source_masked(value: str) -> None:
    # The source-mask test must mean "digits, a run of X/*, digits" - not "an x appears somewhere".
    masked = mask_record({"cardInfo": {"number": value}}, "compromised/bank_card_group")["cardInfo"]["number"]
    assert masked == "411122******4444", masked
    assert "2222" not in masked and "3333" not in masked


def test_the_last_four_come_from_the_card_number_not_from_a_trailing_expiry() -> None:
    masked = mask_record({"cardInfo": {"number": "4111222233334444 12/27"}}, "compromised/bank_card_group")["cardInfo"][
        "number"
    ]
    assert masked == "411122******4444", masked


@pytest.mark.parametrize(
    "record",
    [
        {"cardInfo": [{"number": "4111222233334444"}]},
        {"events": [{"cardInfo": [{"number": "4111222233334444"}]}]},
        {"cardInfo": {"card": {"number": "4111222233334444"}}},
        {"events": [{"cardInfo": {"card": [{"number": "4111222233334444"}]}}]},
    ],
    ids=["cardInfo-list", "events-cardInfo-list", "one-level-deeper", "deeper-list"],
)
def test_a_pan_under_a_drifted_cardinfo_shape_is_still_masked(record: dict) -> None:
    # The path rules stopped at the first segment that met a list or a deeper
    # object, and `number` is not a sweep key - a shape drift on the most sensitive PCI field put the PAN in clear.
    text = json.dumps(mask_record(record, "compromised/bank_card_group"))
    assert not re.search(r"\d{13,}", text), text
    assert "2222" not in text and "3333" not in text
    assert "411122" in text  # the BIN still travels, as it does for the documented shape


def test_a_value_that_merely_starts_like_a_placeholder_is_still_masked() -> None:
    # "already masked" meant "starts with `[masked `" - attacker-authored text can
    # do that on purpose and then the whole raw post or log line travelled. A placeholder is the whole value, nothing
    # after it.
    record = {"password": "[masked x] hunter2", "events": [{"additionalData": {"raw": f"[masked x] user:pw {PLANT}"}}]}
    masked = mask_record(record, "compromised/account_group")
    assert masked["password"] == SECRET_PLACEHOLDER
    assert PLANT not in json.dumps(masked) and "user:pw" not in json.dumps(masked)
    forum = mask_record({"message": f"[masked 1 chars] {PLANT}", "clear_message": f"********{PLANT}"}, "darkweb/forums")
    assert PLANT not in json.dumps(forum)


def test_masking_an_already_masked_record_twice_changes_nothing_on_every_placeholder_kind() -> None:
    record = {
        "message": "x" * 12,
        "password": "p",
        "downloadLinkList": ["a", "b"],
        "addInfo": {"phone": "1"},
        "matches": {"card": {"cardLuhnAlgorithm": ["4111222233334444"]}},
    }
    once = mask_record(mask_record(record, "compromised/breacheddb"), "osi/public_leak")
    assert mask_record(mask_record(once, "compromised/breacheddb"), "osi/public_leak") == once


def test_a_short_non_pan_value_under_a_pan_key_becomes_the_placeholder() -> None:
    # Not digits, not a source mask: whatever the drift is, it does not travel.
    masked = mask_record({"cardInfo": {"number": "n/a"}}, "compromised/bank_card_group")["cardInfo"]["number"]
    assert masked == SECRET_PLACEHOLDER


class TestTheCountsOfAGitLeak:
    """``dataFound`` on ``osi/git_repository`` says how many secrets of each kind were found: ``{"password": 2,
    "api_key": 1}``. The numbers are counts, not secrets, though their keys are the names secrets go by."""

    def _record(self, data_found) -> dict:
        return {"id": "g1", "name": "https://git.example/repo", "dataFound": data_found, "files": []}

    def test_a_count_under_a_secret_name_stays_a_number(self) -> None:
        masked = mask_record(self._record({"password": 2, "token": 3, "api_key": 1}), "osi/git_repository")
        assert masked["dataFound"] == {"password": 2, "token": 3, "api_key": 1}

    def test_a_zero_count_stays_too(self) -> None:
        assert mask_record(self._record({"password": 0}), "osi/git_repository")["dataFound"] == {"password": 0}

    @pytest.mark.parametrize(
        "value", ["hunter2-synthetic", ["hunter2-synthetic"], {"value": "hunter2-synthetic"}, True]
    )
    def test_anything_there_that_is_not_a_count_is_still_masked(self, value) -> None:
        # If the feed ever puts the secrets themselves here, they do not pass.
        masked = mask_record(self._record({"password": value}), "osi/git_repository")
        assert "hunter2-synthetic" not in str(masked) and masked["dataFound"]["password"] != value

    def test_a_number_under_a_secret_name_anywhere_else_is_masked(self) -> None:
        # A CVV or a PIN can be a number: only the counts object is exempt.
        masked = mask_record({"id": "c1", "cardInfo": {"cvv": 123}, "password": 4711}, "compromised/bank_card_group")
        assert masked["cardInfo"]["cvv"] == "********" and masked["password"] == "********"

    def test_the_synthetic_git_page_keeps_its_counts(self) -> None:
        from ..common import synthetic_records

        for record in synthetic_records("osi/git_repository"):
            assert mask_record(record, "osi/git_repository")["dataFound"] == record["dataFound"]
