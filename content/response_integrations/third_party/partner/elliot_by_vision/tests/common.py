from __future__ import annotations

import json
import pathlib
import time

from TIPCommon.types import SingleJson

INTEGRATION_PATH: pathlib.Path = pathlib.Path(__file__).parent.parent
CONFIG_PATH: pathlib.Path = INTEGRATION_PATH / "tests" / "config.json"
FIXTURES_PATH: pathlib.Path = INTEGRATION_PATH / "tests" / "fixtures"

C2_IP = "101.33.206.145"
RESOLVER_IP = "8.8.8.8"
HIGH_RISK_DOMAIN = "0--0.gq"


def fixture(name: str) -> SingleJson:
    return json.loads((FIXTURES_PATH / name).read_text(encoding="utf-8"))


def action_context(case_id: int = 101, alert_id: str = "") -> SingleJson:
    """A fresh script context with a deadline far enough ahead that the entity loop never times out."""
    return {
        "case_id": case_id,
        "alert_id": alert_id,
        "execution_deadline_unix_time_ms": int((time.time() + 600) * 1000),
    }
