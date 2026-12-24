from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
# The integration's scripts import each other relatively (``from ..core``),
# so they are imported as the package ``vega`` from its parent folder.
if str(ROOT.parent) not in sys.path:
    sys.path.insert(0, str(ROOT.parent))

# TIPCommon imports the SDK as bare Siemplify* modules, the way the SecOps runtime exposes it.
try:
    import soar_sdk
except ImportError:
    soar_sdk = None
else:
    soar_sdk_dir = str(Path(soar_sdk.__file__).resolve().parent)
    if soar_sdk_dir not in sys.path:
        sys.path.insert(0, soar_sdk_dir)


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> object:
    from vega.tests.sim.world import World

    return World(monkeypatch)
