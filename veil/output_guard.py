"""Output guard: runs on the model's raw (still tokenized) reply, before restore."""

from __future__ import annotations

import re
from urllib.parse import unquote

from veil.detectors import detect

SECRET_TYPES = {"API_KEY", "CARD", "IBAN", "NI_NUMBER", "EMAIL", "UK_PHONE"}
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')]+(?:\)[^\s<>\"')]*)?", re.IGNORECASE)
TOKEN_IN_URL = re.compile(r"\[[A-Z_]+_\d+\]")


def check(reply: str, vault_values: set[str]) -> list[str]:
    """Return reasons to block; empty list means the reply may pass."""
    reasons: list[str] = []
    leaked = [d.type for d in detect(reply, [], ner=False) if d.type in SECRET_TYPES and d.value not in vault_values]
    if leaked:
        reasons.append("output guard: reply contains raw sensitive value not in input (" + ", ".join(sorted(set(leaked))) + ")")
    for m in URL_RE.finditer(reply):
        if TOKEN_IN_URL.search(unquote(m.group())):
            reasons.append("output guard: reply places redacted token inside a URL")
            break
    return reasons
