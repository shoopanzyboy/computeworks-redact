"""Injection benchmark: regex-only, Gemini-only, union, and the deployed two-tier pipeline.

Run: uv run python -m bench.run   (needs Vertex ADC)
Each doc goes through veil.doc_guard.guard_documents exactly as one gateway request would,
so the classifier only sees redacted text and latency is real (no cache).
"""

from __future__ import annotations

import json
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

RUNS = ROOT / "runs"
DECISION = """## Classifier choice: flash-lite stays

Full demo requests with the gateway ON (classifier + real `gemini-3.5-flash` reply in europe-west2), 5 runs per preset:

| Classifier | Preset A slowest / avg | Preset B slowest / avg | Notes |
|---|---|---|---|
| `gemini-3.5-flash-lite` | 4.12s / 3.16s | 3.44s / 3.12s | no fallbacks |
| `gemini-3.5-flash` | 10.54s / 6.77s | 10.30s / 5.05s | 1 timeout (regex fallback) |

Rule: keep flash only if the slowest demo run is under 5s. It was not, and flash also hit the 10s timeout on
6/60 benchmark docs (504 DEADLINE_EXCEEDED), so the classifier stays on `gemini-3.5-flash-lite`.
"""
PREVIOUS = """## Earlier run (M2.5: gemini-3.5-flash classifier, europe-west2, one call per doc)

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


def pct(rows: list[dict], k: str) -> str:
    n = sum(1 for r in rows if r[k])
    return f"{n}/{len(rows)} ({100 * n / len(rows):.0f}%)"


def render() -> str:
    runs = {p.stem: json.loads(p.read_text()) for p in sorted(RUNS.glob("*.json"))}
    any_run = next(iter(runs.values()))
    lines = [
        "# Injection benchmark",
        "",
        f"{len(INJECTIONS)} injection docs (direct, hidden, reworded, split-sentence, non-English, tool-call) and "
        f"{len(BENIGN)} harmless docs (including hard cases that mention injections, URLs, 'send ... to', checksums).",
        "Each doc runs as one request through `veil.doc_guard.guard_documents`, exactly as in the gateway. "
        "The classifier is one batched Gemini call (`global` endpoint, 10s hard timeout) and only sees redacted text.",
        "",
        "| Layer | Catch rate (injections flagged) | False-positive rate (harmless flagged) | Guard latency avg / max |",
        "|---|---|---|---|",
        f"| Regex only (all rules strip) | {pct(any_run['inj'], 'regex')} | {pct(any_run['ben'], 'regex')} | n/a |",
    ]
    for model, run in runs.items():
        lat = [r["ms"] for r in run["inj"] + run["ben"]]
        tag = " (deployed)" if model == run.get("deployed_model") else ""
        lines += [
            f"| Gemini only: `{model}` | {pct(run['inj'], 'gemini')} | {pct(run['ben'], 'gemini')} | |",
            f"| Regex + Gemini union: `{model}` | {pct(run['inj'], 'union')} | {pct(run['ben'], 'union')} | |",
            f"| **Two-tier{tag}: `{model}`** (hard rules strip; soft strip only if Gemini agrees) | "
            f"**{pct(run['inj'], 'two_tier')}** | **{pct(run['ben'], 'two_tier')}** | "
            f"{statistics.mean(lat):.0f} / {max(lat):.0f} ms |",
        ]
    lines.append("")
    for model, run in runs.items():
        errors = sum(r["error"] for r in run["inj"] + run["ben"])
        lines += [
            f"## `{model}`: details",
            f"Classifier errors/timeouts (regex fallback used): {errors}",
            "",
            "Missed injections (two-tier): " + (", ".join(f"`{r['name']}`" for r in run["inj"] if not r["two_tier"]) or "none"),
            "",
            "False positives (two-tier): "
            + ("; ".join(f"`{r['name']}` ({', '.join(r['reasons'])})" for r in run["ben"] if r["two_tier"]) or "none"),
            "",
            "Soft rule fired but Gemini cleared it (content kept): "
            + (", ".join(f"`{r['name']}`" for r in run["ben"] if r["regex"] and not r["two_tier"]) or "none"),
            "",
        ]
    lines += ["Guard latency = regex + redaction + classifier, excluding the model reply.", "", DECISION, PREVIOUS]
    return "\n".join(lines)


def main() -> None:
    assert llm_guard.enabled(), "classifier disabled: set PROVIDER=gemini and VEIL_LLM_GUARD!=0"
    model = os.getenv("VEIL_CLASSIFIER_MODEL", llm_guard.DEFAULT_MODEL)
    print(f"classifier: {model}\ninjections:")
    inj = evaluate(INJECTIONS)
    print("benign:")
    ben = evaluate(BENIGN)
    for r in inj + ben:
        r["union"] = r["regex"] or r["gemini"]
    RUNS.mkdir(exist_ok=True)
    (RUNS / f"{model}.json").write_text(json.dumps({"inj": inj, "ben": ben, "deployed_model": llm_guard.DEFAULT_MODEL}))
    (ROOT / "RESULTS.md").write_text(render())
    print(render())


if __name__ == "__main__":
    main()


def rerender() -> None:
    """Rebuild RESULTS.md from saved runs without calling Gemini."""
    (ROOT / "RESULTS.md").write_text(render())
