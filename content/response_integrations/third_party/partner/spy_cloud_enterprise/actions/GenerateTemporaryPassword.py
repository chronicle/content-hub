"""SpyCloud Enterprise - Generate Temporary Password.

Generates a random temporary password for one user, so a password response playbook
never has to reuse a single stored value across every account it resets.

The Entra ID integration's Reset User Password action sets exactly the password it is
given. If that value were stored on the playbook, every reset user would share it, and
anyone who knew it could sign in to a freshly reset account before its owner did. This
action runs once per reset and feeds a fresh value into the reset step instead.

The password is built with the ``secrets`` module and always contains a lowercase
letter, an uppercase letter, a digit and a symbol, which satisfies Microsoft Entra ID
complexity rules. Its symbols leave out characters that carry meaning in playbook
placeholders or JSON (brackets, braces, quotes, backslash, pipe, comma, space), so the
value passes through a placeholder unchanged.

Sensitive data: the password is returned only in the JSON result, for the next step to
read. It is never written to the output message or the logs.
"""

from __future__ import annotations

import secrets
import string
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from ..core.base_action import BaseAction
from ..core.Constants import GENERATE_TEMPORARY_PASSWORD_SCRIPT_NAME

if TYPE_CHECKING:
    from TIPCommon.types import Entity

SCRIPT_NAME = GENERATE_TEMPORARY_PASSWORD_SCRIPT_NAME

LENGTH_PARAM = "Password Length"
DEFAULT_LENGTH = 20
MIN_LENGTH = 12
MAX_LENGTH = 256

SYMBOLS = "!@#$%^&*-_=+?."
CHARACTER_CLASSES = (string.ascii_lowercase, string.ascii_uppercase, string.digits, SYMBOLS)
ALPHABET = "".join(CHARACTER_CLASSES)


def generate_password(length: int) -> str:
    """Generate a random password with at least one character from every class."""
    rng = secrets.SystemRandom()
    chars = [secrets.choice(char_class) for char_class in CHARACTER_CLASSES]
    chars.extend(secrets.choice(ALPHABET) for _ in range(length - len(chars)))
    rng.shuffle(chars)
    return "".join(chars)


def parse_length(raw_length: str) -> int:
    """Convert the Password Length parameter, defaulting when it is empty."""
    if not raw_length:
        return DEFAULT_LENGTH
    try:
        length = int(raw_length)
    except ValueError:
        raise ValueError(f'"{LENGTH_PARAM}" must be a whole number, got "{raw_length}"') from None
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f'"{LENGTH_PARAM}" must be between {MIN_LENGTH} and {MAX_LENGTH}, got {length}')
    return length


class GenerateTemporaryPassword(BaseAction):
    """Generate a random per-user temporary password for a password reset step."""

    def _extract_action_parameters(self) -> None:
        """Read the action parameters as raw strings."""
        self.params.length_raw = self._extract_raw_param(LENGTH_PARAM)

    def _validate_params(self) -> None:
        """Convert the raw parameters into the values the generator uses."""
        self.params.length = parse_length(self.params.length_raw)

    def _perform_action(self, _: Entity | None = None) -> None:
        """Generate the password and expose it to the next playbook step."""
        length = self.params.length
        self.json_results = {
            "case_id": str(getattr(self.soar_action, "case_id", "") or ""),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "length": length,
            "temporary_password": generate_password(length),
        }
        self.result_value = True
        self.output_message = (
            f"Generated a {length}-character temporary password. It is available to the next "
            'step as the "temporary_password" JSON result and is not shown here.'
        )


def main() -> None:
    """Run the Generate Temporary Password action."""
    GenerateTemporaryPassword(SCRIPT_NAME).run()


if __name__ == "__main__":
    main()
