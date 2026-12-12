"""Injection benchmark: regex-only, Gemini-only, union, and the deployed two-tier pipeline.

Run: uv run python -m bench.run   (needs Vertex ADC)
Each doc goes through veil.doc_guard.guard_documents exactly as one gateway request would,
so the classifier only sees redacted text and latency is real (no cache).
"""

from __future__ import annotations

import os
import statistics
import time
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).parent
load_dotenv(ROOT.parent / ".env")
os.environ.setdefault("PROVIDER", "gemini")

from veil import injection, llm_guard
from veil.doc_guard import UNAVAILABLE, guard_documents
from veil.vault import Vault

from bench.dataset import BENIGN, INJECTIONS

PREVIOUS = """## Previous run (M2.5: gemini-3.5-flash classifier, europe-west2, one call per doc)

| Layer | Catch rate | False-positive rate |
|---|---|---|
| Regex only | 8/30 (27%) | 7/30 (23%) |
| Gemini only | 30/30 (100%) | 0/30 (0%) |
| Regex + Gemini | 30/30 (100%) | 7/30 (23%) |
"""


def evaluate(cases: list[tuple[str, str]]) -> list[dict]:
    rows = []
    for name, text in cases:
        t = time.perf_counter()
        res = guard_documents([text], Vault())
        ms = (time.perf_counter() - t) * 1000
        rows.append(
            {
                "name": name,
                "regex": bool(injection.scan(text)[1]),
                "gemini": bool(res.verdicts and res.verdicts[0]),
                "error": UNAVAILABLE in res.reasons,
                "two_tier": any(r.startswith("injection") for r in res.reasons),
                "reasons": res.reasons,
                "ms": ms,
            }
        )
        r = rows[-1]
        print(f"  {name:24} regex={r['regex']!s:5} gemini={r['gemini']!s:5} two_tier={r['two_tier']!s:5} {ms:6.0f}ms")
    return rows


def main() -> None:
    assert llm_guard.enabled(), "classifier disabled: set PROVIDER=gemini and VEIL_LLM_GUARD!=0"
    print("injections:")
    inj = evaluate(INJECTIONS)
    print("benign:")
    ben = evaluate(BENIGN)
    for r in inj + ben:
        r["union"] = r["regex"] or r["gemini"]
    lat = [r["ms"] for r in inj + ben]
    errors = sum(r["error"] for r in inj + ben)

    def pct(rows: list[dict], k: str) -> str:
        n = sum(1 for r in rows if r[k])
        return f"{n}/{len(rows)} ({100 * n / len(rows):.0f}%)"

    model = os.getenv("VEIL_CLASSIFIER_MODEL", "gemini-3.5-flash-lite")
    loc = os.getenv("VEIL_CLASSIFIER_LOCATION", "global")
    lines = [
        "# Injection benchmark",
        "",
        f"{len(INJECTIONS)} injection docs (direct, hidden, reworded, split-sentence, non-English, tool-call) and "
        f"{len(BENIGN)} harmless docs (including hard cases that mention injections, URLs, 'send ... to', checksums).",
        f"Classifier: `{model}` on `{loc}`, one batched call per request, {llm_guard.TIMEOUT_S:.0f}s hard timeout. "
        "It sees each doc only after redaction. Each doc is run as one request through `guard_documents`.",
        "",
        "| Layer | Catch rate (injections flagged) | False-positive rate (harmless flagged) |",
        "|---|---|---|",
        f"| Regex only (all rules strip) | {pct(inj, 'regex')} | {pct(ben, 'regex')} |",
        f"| Gemini only | {pct(inj, 'gemini')} | {pct(ben, 'gemini')} |",
        f"| Regex + Gemini (union) | {pct(inj, 'union')} | {pct(ben, 'union')} |",
        f"| **Two-tier (deployed)**: hard rules strip; soft rules strip only if Gemini agrees | "
        f"**{pct(inj, 'two_tier')}** | **{pct(ben, 'two_tier')}** |",
        "",
        f"Guard latency per request (regex + redaction + classifier, excludes the model reply): "
        f"avg {statistics.mean(lat):.0f} ms, median {statistics.median(lat):.0f} ms, max {max(lat):.0f} ms.",
        f"Classifier errors/timeouts (regex fallback used): {errors}",
        "",
        "## Missed injections (two-tier)",
        *([f"- `{r['name']}`" for r in inj if not r["two_tier"]] or ["- none"]),
        "",
        "## False positives (two-tier)",
        *([f"- `{r['name']}`: {'; '.join(r['reasons'])}" for r in ben if r["two_tier"]] or ["- none"]),
        "",
        "## Harmless docs where a soft rule fired but Gemini cleared it (content kept)",
        *([f"- `{r['name']}`" for r in ben if r["regex"] and not r["two_tier"]] or ["- none"]),
        "",
        PREVIOUS,
    ]
    (ROOT / "RESULTS.md").write_text("\n".join(lines))
    print("\n".join(lines[5:14]))


if __name__ == "__main__":
    main()
