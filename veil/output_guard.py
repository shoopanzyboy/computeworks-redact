"""Output guard: runs on the model's raw (still tokenized) reply, before restore."""

from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import unquote

from veil.detectors import detect

EMAIL_ALLOWLIST_PATH = Path(
    os.getenv("VEIL_EMAIL_ALLOWLIST", Path(__file__).parent.parent / "config" / "email_allowlist.txt")
)


def load_email_allowlist(path: Path = EMAIL_ALLOWLIST_PATH) -> list[str]:
    if not path.exists():
        return []
    lines = (ln.strip().lower() for ln in path.read_text(encoding="utf-8").splitlines())
    return [ln for ln in lines if ln and not ln.startswith("#")]


def email_allowed(address: str, allowlist: list[str]) -> bool:
    address = address.lower()
    domain = address.rsplit("@", 1)[-1]
    return any(address == a or domain == a or domain.endswith("." + a) for a in allowlist)

SECRET_TYPES = {"API_KEY", "CARD", "IBAN", "NI_NUMBER", "EMAIL", "UK_PHONE"}
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')]+(?:\)[^\s<>\"')]*)?", re.IGNORECASE)
TOKEN_IN_URL = re.compile(r"\[[A-Z_]+_\d+\]")


def check(reply: str, vault_values: set[str]) -> list[str]:
    """Return reasons to block; empty list means the reply may pass."""
    reasons: list[str] = []
    allow = load_email_allowlist()
    leaked = [
        d.type
        for d in detect(reply, [], ner=False)
        if d.type in SECRET_TYPES
        and d.value not in vault_values
        and not (d.type == "EMAIL" and email_allowed(d.value, allow))
    ]
    if leaked:
        reasons.append("output guard: reply contains raw sensitive value not in input (" + ", ".join(sorted(set(leaked))) + ")")
    for m in URL_RE.finditer(reply):
        if TOKEN_IN_URL.search(unquote(m.group())):
            reasons.append("output guard: reply places redacted token inside a URL")
            break
    return reasons
