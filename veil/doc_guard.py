"""Document pipeline: hard regex -> batched AI classifier on redacted text -> soft regex -> redact."""

from __future__ import annotations

from dataclasses import dataclass

from veil import injection, llm_guard
from veil.vault import Vault

UNAVAILABLE = "AI classifier unavailable — regex fallback"


@dataclass
class DocGuardResult:
    documents: list[str]  # redacted, safe to send to the model
    reasons: list[str]
    verdicts: list[bool] | None  # None: classifier skipped or unavailable


def guard_documents(docs: list[str], vault: Vault) -> DocGuardResult:
    reasons: list[str] = []
    cleaned: list[str] = []
    soft: list[list[str]] = []
    for i, d in enumerate(docs):
        c, hard_found = injection.scan(d, tiers=("hard",))
        reasons += [f"injection: {r} removed from document[{i}]" for r in hard_found]
        cleaned.append(c)
        soft.append(injection.scan(c, tiers=("soft",))[1])

    verdicts: list[bool] | None = None
    if docs and llm_guard.enabled():
        preview = Vault(vault.terms)  # throwaway vault: the classifier only sees tokens
        try:
            verdicts = llm_guard.classify_batch([preview.redact(c) for c in cleaned])
        except Exception:  # noqa: BLE001  timeout, quota, malformed output
            reasons.append(UNAVAILABLE)

    out: list[str] = []
    for i, c in enumerate(cleaned):
        if soft[i]:
            if verdicts is None or verdicts[i]:  # classifier agrees, or unavailable: fail safe and strip
                c, _ = injection.scan(c, tiers=("soft",))
                reasons += [f"injection: {r} removed from document[{i}]" for r in soft[i]]
            else:
                reasons += [f"note: {r} kept in document[{i}] (classifier judged benign)" for r in soft[i]]
        if verdicts is not None and verdicts[i]:
            reasons.append(f"injection: AI classifier flagged instructions aimed at an AI in document[{i}]")
        out.append(vault.redact(c))
    return DocGuardResult(out, reasons, verdicts)
