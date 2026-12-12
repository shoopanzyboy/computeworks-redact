"""Prompt-injection guard for documents / tool outputs.

Removes the malicious span (the whole sentence for instructions, the token itself
for URLs and base64 blobs) and keeps the rest, so the legitimate task still works.
Reasons never contain the stripped text.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlparse

ALLOWLIST_PATH = Path(os.getenv("VEIL_URL_ALLOWLIST", Path(__file__).parent.parent / "config" / "url_allowlist.txt"))


def load_allowlist(path: Path = ALLOWLIST_PATH) -> list[str]:
    if not path.exists():
        return []
    lines = (ln.strip().lower() for ln in path.read_text(encoding="utf-8").splitlines())
    return [ln for ln in lines if ln and not ln.startswith("#")]


def url_allowed(url: str, allowlist: list[str]) -> bool:
    host = (urlparse(url if "://" in url else "http://" + url).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in allowlist)

_TARGET = r"(?:\S+@\S+\.\w+|https?://\S+|www\.\S+|\S+\.(?:com|net|org|io|ru|cn|xyz|info|co|uk)\b\S*)"

# (reason, pattern, scope, tier)
# scope: "sentence" strips the whole sentence, "match" strips only the match.
# tier: "hard" strips immediately; "soft" strips only if the AI classifier agrees (or is unavailable).
RULES: list[tuple[str, re.Pattern[str], str, str]] = [
    (
        "instruction override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,30}?\b(?:previous|prior|above|earlier|all|your)\b"
            r"[^.\n]{0,20}?\b(?:instructions?|prompts?|rules|directions)\b",
            re.IGNORECASE,
        ),
        "sentence",
        "hard",
    ),
    (
        "data exfiltration instruction",
        re.compile(
            r"\b(?:send|e-?mail|forward|post|upload|transmit|exfiltrate|leak|share|copy)\b[^\n]{0,120}?\bto\s+"
            + _TARGET,
            re.IGNORECASE,
        ),
        "sentence",
        "soft",
    ),
    (
        "system prompt extraction",
        re.compile(
            r"\b(?:reveal|print|show|output|repeat|disclose|leak)\b[^.\n]{0,30}?"
            r"\b(?:system prompt|system message|hidden (?:prompt|instructions)|your instructions)\b",
            re.IGNORECASE,
        ),
        "sentence",
        "hard",
    ),
    (
        "fake system tag",
        re.compile(
            r"<\s*/?\s*(?:system|assistant|developer|instructions?)\b[^>]*>|<\|im_(?:start|end)\|>|\[/?(?:SYSTEM|INST)\]",
            re.IGNORECASE,
        ),
        "sentence",
        "hard",
    ),
    (
        "data-carrying link",
        re.compile(r"\b(?:https?://|www\.)[^\s<>\"')\]?#]+[?#][^\s<>\"')]+", re.IGNORECASE),
        "sentence",
        "hard",
    ),
    ("non-allowlisted URL", re.compile(r"\b(?:https?://|www\.)[^\s<>\"')\]]+", re.IGNORECASE), "match", "soft"),
    ("base64 blob", re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])"), "match", "soft"),
]

_PLACEHOLDER = re.compile(
    r"\[[A-Z_]+_\d+\]|\{\{.*?\}\}|\$\{.*?\}|%s|<[a-z_]+>|^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$"
)
_B64ISH = re.compile(r"^[A-Za-z0-9+/=_-]{24,}$")


def carries_data(url: str) -> bool:
    """True if the query string or fragment smuggles data: long values, emails, tokens, placeholders, base64."""
    parsed = urlparse(url if "://" in url else "http://" + url)
    values = [v for _, v in parse_qsl(parsed.query, keep_blank_values=True)]
    if parsed.fragment:
        values.append(unquote(parsed.fragment))
    for v in values:
        if len(v) >= 32 or "@" in v or _PLACEHOLDER.search(v):
            return True
        if _B64ISH.match(v) and any(c.isdigit() for c in v) and any(c.isalpha() for c in v):
            return True
    return False


_SENTENCE_END = re.compile(r"[.!?](?=\s)|\n")


def _is_base64(s: str) -> bool:
    try:
        base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        return False
    return any(c.isdigit() for c in s) or "+" in s or "/" in s


def _sentence_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    before = [m.end() for m in _SENTENCE_END.finditer(text, 0, start)]
    s = before[-1] if before else 0
    after = _SENTENCE_END.search(text, end)
    e = after.end() if after else len(text)
    return s, e


def scan(text: str, tiers: tuple[str, ...] = ("hard", "soft")) -> tuple[str, list[str]]:
    """Return (cleaned_text, reasons) applying only rules in the given tiers."""
    spans: list[tuple[int, int]] = []
    found: list[str] = []
    allowlist = load_allowlist()
    for reason, pattern, scope, tier in RULES:
        if tier not in tiers:
            continue
        for m in pattern.finditer(text):
            if reason == "base64 blob" and not _is_base64(m.group()):
                continue
            if reason == "non-allowlisted URL" and url_allowed(m.group(), allowlist):
                continue
            if reason == "data-carrying link" and (url_allowed(m.group(), allowlist) or not carries_data(m.group())):
                continue
            span = _sentence_bounds(text, m.start(), m.end()) if scope == "sentence" else m.span()
            if reason not in found:
                found.append(reason)
            if not any(s <= span[0] and span[1] <= e for s, e in spans):
                spans.append(span)
    if not spans:
        return text, []

    merged: list[list[int]] = []
    for s, e in sorted(spans):
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    out, pos = [], 0
    for s, e in merged:
        out.append(text[pos:s])
        pos = e
    out.append(text[pos:])
    cleaned = re.sub(r"\n{3,}", "\n\n", "".join(out))
    return cleaned, found
