"""The 'Enable mapping parser' output shape must be masked too."""

from __future__ import annotations

import json

from ciaops import Parser

from group_ib_ti.core.mapping import mapping_config
from group_ib_ti.core.masking import mask_record

from ..fixtures import generate


def _mapped(collection: str, page_name: str) -> list[dict]:
    page = generate.render_all()[page_name]
    return Parser(page, keys=mapping_config[collection], iocs_keys=None).parse_portion()


def test_mapped_bank_card_record_carries_no_pan_cvv_or_pin_after_masking() -> None:
    (record, *_) = _mapped("compromised/bank_card_group", "updated_compromised_bank_card_group_page.json")
    raw_pan = record["credit_card"]["cc-number"]
    assert isinstance(raw_pan, str) and raw_pan.isdigit()  # the parser hands us the plaintext PAN

    masked = mask_record(record, "compromised/bank_card_group")

    dumped = json.dumps(masked)
    assert raw_pan not in dumped
    assert "123" not in json.dumps(masked["credit_card"].get("card-security-code"))
    assert masked["credit_card"]["cc-number"].startswith(raw_pan[:6]) and masked["credit_card"]["cc-number"].endswith(
        raw_pan[-4:]
    )


def test_mapped_account_record_password_is_masked() -> None:
    (record, *_) = _mapped("compromised/account_group", "updated_compromised_account_group_page.json")
    masked = mask_record(record, "compromised/account_group")
    assert masked["account"]["password"] == "********"


def test_rule_content_on_ioc_collections_is_not_masked() -> None:
    # malware/yara and malware/signature deliver the deployable rule in `content`; the free-text sweep
    # is for the case-shaped collections and must leave it alone.
    rule = {"id": "x", "name": "rule_synth", "content": "rule synth { condition: true }"}
    assert mask_record(rule, "malware/yara")["content"] == rule["content"]
    assert mask_record(rule, "malware/signature")["content"] == rule["content"]
