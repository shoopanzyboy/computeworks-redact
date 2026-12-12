"""Per-request token vault: value -> [TYPE_N] and back. Never persisted."""

from __future__ import annotations

import re
from collections import Counter

from veil.detectors import detect, load_terms

TOKEN_RE = re.compile(r"\[([A-Z_]+_\d+)\]")


class Vault:
    def __init__(self, terms: list[str] | None = None) -> None:
        self.terms = load_terms() if terms is None else terms
        self._by_value: dict[tuple[str, str], str] = {}
        self._by_token: dict[str, str] = {}
        self._next: Counter[str] = Counter()
        self.hits: Counter[str] = Counter()

    def _token_for(self, type_: str, value: str) -> str:
        key = (type_, value)
        if key not in self._by_value:
            self._next[type_] += 1
            token = f"[{type_}_{self._next[type_]}]"
            self._by_value[key] = token
            self._by_token[token[1:-1]] = value
        return self._by_value[key]

    def redact(self, text: str) -> str:
        out, pos = [], 0
        for d in detect(text, self.terms):
            out.append(text[pos : d.start])
            out.append(self._token_for(d.type, d.value))
            self.hits[d.type] += 1
            pos = d.end
        out.append(text[pos:])
        return "".join(out)

    def restore(self, text: str) -> str:
        return TOKEN_RE.sub(lambda m: self._by_token.get(m.group(1), m.group(0)), text)

    def summary(self) -> list[dict]:
        return [{"type": t, "count": c} for t, c in sorted(self.hits.items())]

    def values(self) -> set[str]:
        return set(self._by_token.values())
