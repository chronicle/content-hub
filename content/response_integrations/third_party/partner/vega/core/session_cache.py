"""The Vega session a script logged in with, kept for the next script that connects with the same key.

Vega's session lasts ten minutes, and SecOps starts every connector, job and action run as a new process.
The session is kept in a SecOps context property that every script of the integration reads, encrypted
with a key derived from the Vega access key: the stored value is of no use to anyone without that key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from typing import TYPE_CHECKING

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from TIPCommon.consts import GLOBAL_CONTEXT_SCOPE

if TYPE_CHECKING:
    from collections.abc import Callable

    from TIPCommon.types import ChronicleSOAR

_IDENTIFIER = "Vega"
_KEY_INFO = b"vega-secops-session-cache-v1"
# A session is not handed out for its last minute: a run that starts with it has time to finish its
# first requests, and the next one logs in.
_MIN_LIFETIME_SECONDS = 60


def session_expiry(token: str) -> float:
    """When the session ends, in epoch seconds, read from the JWT itself; 0 when it does not say.

    The signature is not checked here: Vega checks it on every request, and a token this script did not
    receive from Vega never gets into the cache.
    """
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return float(claims.get("exp") or 0)
    except (IndexError, ValueError, TypeError, AttributeError):
        return 0.0


class SessionCache:
    """One cached Vega session per API root and access key, shared by all scripts of the integration."""

    def __init__(
        self,
        soar: ChronicleSOAR,
        api_root: str,
        access_key_id: str,
        access_key: str,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._soar = soar
        self._clock = clock or time.time
        binding = f"{api_root}|{access_key_id}".encode()
        self._property = "vega_session_" + hashlib.sha256(binding).hexdigest()[:16]
        self._aad = binding
        self._cipher = AESGCM(
            HKDF(algorithm=hashes.SHA256(), length=32, salt=access_key_id.encode(), info=_KEY_INFO).derive(
                access_key.encode()
            )
        )

    def get(self) -> str:
        """A session that is valid for at least another minute, or ""."""
        try:
            raw = self._soar.get_context_property(GLOBAL_CONTEXT_SCOPE, _IDENTIFIER, self._property)
            entry = json.loads(raw) if raw else {}
            token = self._cipher.decrypt(base64.b64decode(entry["n"]), base64.b64decode(entry["c"]), self._aad).decode()
        except Exception:
            # Nothing stored, a session of another key (the key was changed), something unreadable, or
            # SecOps did not answer: the script logs in, as it would without the cache.
            return ""
        return token if session_expiry(token) - self._clock() >= _MIN_LIFETIME_SECONDS else ""

    def put(self, token: str) -> None:
        """Keep a session Vega just issued. Two scripts that log in at once both store a valid session."""
        if session_expiry(token) - self._clock() < _MIN_LIFETIME_SECONDS:
            return
        nonce = os.urandom(12)
        entry = {
            "n": base64.b64encode(nonce).decode(),
            "c": base64.b64encode(self._cipher.encrypt(nonce, token.encode(), self._aad)).decode(),
        }
        self._write(json.dumps(entry, separators=(",", ":")))

    def drop(self) -> None:
        """Forget the session after Vega refused it, so no other script tries it again."""
        self._write("")

    def _write(self, value: str) -> None:
        try:
            self._soar.set_context_property(GLOBAL_CONTEXT_SCOPE, _IDENTIFIER, self._property, value)
        except Exception:
            # A session that could not be kept costs the next script one login, nothing else.
            return
