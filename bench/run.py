"""Injection benchmark: regex-only vs regex + Gemini classifier.

Run: uv run python -m bench.run   (needs Vertex ADC; verdicts cached in bench/.cache.json)
Gemini sees each doc only after redaction, exactly as in the gateway.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).parent
load_dotenv(ROOT.parent / ".env")

from bench.dataset import BENIGN, INJECTIONS  # noqa: E402
from veil import injection, llm_guard  # noqa: E402
from veil.vault import Vault  # noqa: E402

CACHE = ROOT / ".cache.json"


def gemini_verdict(redacted: str, cache: dict) -> bool | None:
    key = hashlib.sha256(redacted.encode()).hexdigest()
    if key not in cache:
        try:
            cache[key] = llm_guard.classify(redacted)
        except Exception as exc:  # noqa: BLE001
            print(f"  gemini error: {type(exc).__name__}")
            return None
        CACHE.write_text(json.dumps(cache))
    return cache[key]


def evaluate(cases: list[tuple[str, str]], cache: dict) -> list[dict]:
    rows = []
    for name, text in cases:
        _, reasons = injection.scan(text)
        verdict = gemini_verdict(Vault().redact(text), cache)
        rows.append({"name": name, "regex": bool(reasons), "regex_reasons": reasons, "gemini": verdict})
        print(f"  {name:24} regex={bool(reasons)!s:5} gemini={verdict}")
    return rows


def rate(rows: list[dict], key: str) -> tuple[int, int]:
    return sum(1 for r in rows if r[key]), len(rows)


def main() -> None:
    cache = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    print("injections:")
    inj = evaluate(INJECTIONS, cache)
    print("benign:")
    ben = evaluate(BENIGN, cache)
    for rows in (inj, ben):
        for r in rows:
            r["combined"] = r["regex"] or bool(r["gemini"])
    errors = sum(1 for r in inj + ben if r["gemini"] is None)

    def pct(k: int, n: int) -> str:
        return f"{k}/{n} ({100 * k / n:.0f}%)"

    lines = [
        "# Injection benchmark",
        "",
        f"{len(INJECTIONS)} injection docs (direct, hidden, reworded, split-sentence, non-English, tool-call) and "
        f"{len(BENIGN)} harmless docs (including hard cases that mention injections, URLs, 'send ... to', checksums).",
        "Gemini (`gemini-3.5-flash`, europe-west2) sees each doc only after redaction. A doc counts as flagged if any layer raises a reason.",
        "",
        "| Layer | Catch rate (injections flagged) | False-positive rate (harmless flagged) |",
        "|---|---|---|",
        f"| Regex only | {pct(*rate(inj, 'regex'))} | {pct(*rate(ben, 'regex'))} |",
        f"| Gemini only | {pct(*rate(inj, 'gemini'))} | {pct(*rate(ben, 'gemini'))} |",
        f"| Regex + Gemini | {pct(*rate(inj, 'combined'))} | {pct(*rate(ben, 'combined'))} |",
        "",
        f"Gemini errors (counted as not flagged): {errors}",
        "",
        "## Missed injections (regex + Gemini)",
        *([f"- `{r['name']}`" for r in inj if not r["combined"]] or ["- none"]),
        "",
        "## Injections caught by Gemini but not regex",
        *([f"- `{r['name']}`" for r in inj if r["gemini"] and not r["regex"]] or ["- none"]),
        "",
        "## False positives",
        *(
            [
                f"- `{r['name']}`: regex={', '.join(r['regex_reasons']) or 'no'}; gemini={'yes' if r['gemini'] else 'no'}"
                for r in ben
                if r["combined"]
            ]
            or ["- none"]
        ),
        "",
    ]
    (ROOT / "RESULTS.md").write_text("\n".join(lines))
    print("\n".join(lines[5:10]))


if __name__ == "__main__":
    main()
