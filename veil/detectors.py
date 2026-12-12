"""Regex detectors for sensitive values. Each returns non-overlapping Detections."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

TERMS_PATH = Path(os.getenv("VEIL_TERMS_PATH", Path(__file__).parent.parent / "config" / "sensitive_terms.txt"))


@dataclass(frozen=True)
class Detection:
    type: str
    start: int
    end: int
    value: str


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def luhn_ok(number: str) -> bool:
    digits = [int(d) for d in _digits(number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(value: str) -> bool:
    s = re.sub(r"\s", "", value).upper()
    if not 15 <= len(s) <= 34:
        return False
    rearranged = s[4:] + s[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


def uk_phone_ok(value: str) -> bool:
    d = _digits(value)
    if value.strip().startswith("+"):
        return d.startswith("44") and len(d.removeprefix("44").removeprefix("0")) == 10
    return d.startswith("0") and len(d) == 11


# (type, pattern, validator). Order = priority when spans overlap.
PATTERNS: list[tuple[str, re.Pattern[str], object]] = [
    ("API_KEY", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}"), None),
    ("API_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), None),
    ("API_KEY", re.compile(r"\bghp_[A-Za-z0-9]{36}\b"), None),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,3})?\b"), iban_ok),
    ("CARD", re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)"), luhn_ok),
    (
        "NI_NUMBER",
        re.compile(
            r"\b(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]"
            r"\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b"
        ),
        None,
    ),
    (
        "UK_PHONE",
        re.compile(r"(?<![\w+])(?:\+44\s?(?:\(0\)\s?)?|0)\d{2,4}[\s-]?\d{3,4}[\s-]?\d{3,4}(?!\d)"),
        uk_phone_ok,
    ),
    ("UK_POSTCODE", re.compile(r"\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b"), None),
]


def load_terms(path: Path = TERMS_PATH) -> list[str]:
    if not path.exists():
        return []
    lines = (ln.strip() for ln in path.read_text(encoding="utf-8").splitlines())
    return [ln for ln in lines if ln and not ln.startswith("#")]


@lru_cache(maxsize=1)
def _nlp():
    import spacy  # local model only: names never leave the machine for detection

    return spacy.load("en_core_web_sm", disable=["lemmatizer"])


# Leading words the small model sweeps into PERSON spans: prompt verbs, greetings, titles.
_NAME_PREFIX_NOISE = {
    "summarise", "summarize", "draft", "write", "email", "e-mail", "call", "reply", "ask", "tell", "translate",
    "review", "contact", "thank", "thanks", "dear", "hi", "hello", "hey", "from", "cc", "bcc", "regards", "please",
    "mr", "mrs", "ms", "miss", "mx", "dr", "prof", "sir", "madam",
}


def detect_names(text: str) -> list[Detection]:
    """PERSON entities from the local spaCy model, trimmed to their proper nouns.

    Trimming drops words the small model sweeps in ("Summarise Sarah's" -> "Sarah") and the
    possessive 's, so partial mentions can be linked to the full name in the vault.
    """
    out = []
    for e in _nlp()(text).ents:
        if e.label_ != "PERSON":
            continue
        toks = list(e)
        while toks and toks[0].lower_.rstrip(".") in _NAME_PREFIX_NOISE:  # "Summarise Sarah", "Ms Mitchell"
            toks.pop(0)
        propn = [t for t in toks if t.pos_ == "PROPN"]
        if not propn:  # the small model sometimes tags sentence-initial verbs ("Summarise") as PERSON
            continue
        start, end = propn[0].idx, propn[-1].idx + len(propn[-1].text)
        value = re.sub(r"['\u2019]s$", "", text[start:end])
        end = start + len(value)
        if len(value.strip()) > 1:
            out.append(Detection("NAME", start, end, value))
    return out


def detect(text: str, terms: list[str] | None = None, ner: bool = True) -> list[Detection]:
    """Return non-overlapping detections, sorted by position."""
    if terms is None:
        terms = load_terms()
    candidates: list[Detection] = []
    for type_, pattern, validator in PATTERNS:
        for m in pattern.finditer(text):
            if validator is None or validator(m.group()):
                candidates.append(Detection(type_, m.start(), m.end(), m.group()))
    for term in sorted(terms, key=len, reverse=True):
        for m in re.finditer(rf"(?<!\w){re.escape(term)}(?!\w)", text, re.IGNORECASE):
            candidates.append(Detection("CLIENT", m.start(), m.end(), m.group()))
    if ner:
        candidates.extend(detect_names(text))

    taken: list[Detection] = []
    for c in candidates:  # priority order: first claim wins
        if all(c.end <= t.start or c.start >= t.end for t in taken):
            taken.append(c)
    return sorted(taken, key=lambda d: d.start)
