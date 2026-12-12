"""Compliance fingerprints: HMAC-SHA256 of redacted values, keyed by VEIL_AUDIT_KEY.

Lets an auditor answer "did this value pass through Veil?" without the log ever holding the value.
Values are normalised (case, spaces and dashes ignored) so "4111 1111 1111 1111" == "4111111111111111".
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re


def normalise(value: str) -> str:
    return re.sub(r"[\s-]", "", value).lower()


def fingerprint(value: str, key: str) -> str:
    return hmac.new(key.encode(), normalise(value).encode(), hashlib.sha256).hexdigest()


def fingerprints(values: set[tuple[str, str]]) -> list[dict] | None:
    """[{type, hmac}] for each (type, value); None when VEIL_AUDIT_KEY is not set."""
    key = os.getenv("VEIL_AUDIT_KEY")
    if not key:
        return None
    return sorted(({"type": t, "hmac": fingerprint(v, key)} for t, v in values), key=lambda f: (f["type"], f["hmac"]))
