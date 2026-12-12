"""Token vault: value -> [TYPE_N] and back. In memory only, never persisted.

Used per request (default) or per session (veil.sessions) for multi-turn agents.
"""

from __future__ import annotations

import re
from collections import Counter

from veil.detectors import detect, load_terms

TOKEN_RE = re.compile(r"\[([A-Z_]+_\d+)\]")


class VaultFull(Exception):
    """Raised when a capped (session) vault would exceed its entry limit."""


class Vault:
    def __init__(self, terms: list[str] | None = None, max_entries: int | None = None) -> None:
        self.terms = load_terms() if terms is None else terms
        self.max_entries = max_entries
        self.request_values: set[tuple[str, str]] = set()  # (type, value) redacted in the current request
        self._by_value: dict[tuple[str, str], str] = {}
        self._by_token: dict[str, str] = {}
        self._next: Counter[str] = Counter()
        self.request_tokens: set[str] = set()  # distinct tokens used in the current request

    def _linked_name(self, value: str) -> str | None:
        """Token of the one known name this one is part of (first name / surname) or extends."""
        parts = value.casefold().split()
        hits = set()
        for (t, v), tok in self._by_value.items():
            if t != "NAME":
                continue
            known = v.casefold().split()
            if (len(parts) == 1 and len(known) > 1 and parts[0] in known) or (
                len(parts) > 1 and len(known) == 1 and known[0] in parts
            ):
                hits.add(tok)
        return hits.pop() if len(hits) == 1 else None  # ambiguous or none: new token

    def _token_for(self, type_: str, value: str) -> str:
        key = (type_, value)
        if key not in self._by_value and type_ == "NAME" and (tok := self._linked_name(value)):
            self._by_value[key] = tok
            if len(value.split()) > 1:  # a full name arrived after its partial: restore to the full name
                self._by_token[tok[1:-1]] = value
            return tok
        if key not in self._by_value:
            if self.max_entries is not None and len(self._by_token) >= self.max_entries:
                raise VaultFull
            self._next[type_] += 1
            token = f"[{type_}_{self._next[type_]}]"
            self._by_value[key] = token
            self._by_token[token[1:-1]] = value
        return self._by_value[key]

    def redact(self, text: str) -> str:
        out, pos = [], 0
        found = detect(text, self.terms)
        for d in found:  # register full names first so earlier partial mentions can link to them
            if d.type == "NAME" and len(d.value.split()) > 1:
                self._token_for(d.type, d.value)
        for d in found:
            out.append(text[pos : d.start])
            token = self._token_for(d.type, d.value)
            out.append(token)
            self.request_tokens.add(token)
            self.request_values.add((d.type, d.value))
            pos = d.end
        out.append(text[pos:])
        return "".join(out)

    def restore(self, text: str) -> str:
        return TOKEN_RE.sub(lambda m: self._by_token.get(m.group(1), m.group(0)), text)

    def summary(self) -> list[dict]:
        """UNIQUE values per type in this request (repeats and re-sent history count once)."""
        counts = Counter(tok[1:-1].rsplit("_", 1)[0] for tok in self.request_tokens)
        return [{"type": t, "count": c} for t, c in sorted(counts.items())]

    def values(self) -> set[str]:
        return set(self._by_token.values())

    def begin_request(self) -> None:
        """Reset per-request counters; the token mapping is kept (session use)."""
        self.request_tokens.clear()
        self.request_values.clear()

    @property
    def size(self) -> int:
        return len(self._by_token)

    def wipe(self) -> None:
        self._by_value.clear()
        self._by_token.clear()
        self._next.clear()
        self.begin_request()
