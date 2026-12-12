"""Veil gateway: redact -> model -> restore."""

from __future__ import annotations

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeout
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

load_dotenv()

from veil import output_guard, providers
from veil.detectors import detect
from veil.doc_guard import guard_documents
from veil.detectors import _nlp
from veil.vault import Vault


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _nlp()  # preload spaCy so the first request isn't slow
    yield


app = FastAPI(title="Veil", lifespan=lifespan)
STATIC = Path(__file__).parent / "static"
REPLY_TIMEOUT_S = float(os.getenv("VEIL_REPLY_TIMEOUT", "20"))
_REPLY_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="veil-reply")
TIMEOUT_MSG = "The model took too long to respond. Nothing was lost; please try again."
UNAVAILABLE_MSG = "The model is unavailable right now. Please try again in a moment."


class Message(BaseModel):
    role: Literal["user", "assistant"]
    content: str


class ChatRequest(BaseModel):
    messages: list[Message]
    documents: list[str] = []
    gateway: bool = True  # False only honoured when VEIL_DEMO=1


class Redaction(BaseModel):
    type: str
    count: int


class ChatResponse(BaseModel):
    reply: str
    redactions: list[Redaction]
    blocked: bool
    reasons: list[str]
    model_view: str = ""  # exactly what the model received
    provider: str = ""
    sensitive_sent: int = 0  # values our detectors recognise in what the model received
    guard_ms: int = 0  # time spent in Veil's guards (excludes the model call)


def audit(entry: dict) -> None:
    """Append types and counts only. Never raw values."""
    path = Path(os.getenv("VEIL_AUDIT_PATH", "logs/audit.jsonl"))
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"timestamp": datetime.now(timezone.utc).isoformat(), **entry}
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def _render(messages: list[dict], documents: list[str]) -> str:
    parts = [f"{m['role']}: {m['content']}" for m in messages]
    parts += [f"document[{i}]:\n{d}" for i, d in enumerate(documents)]
    return "\n\n".join(parts)


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/v1/info")
def info() -> dict:
    return {"provider": providers.current(), "demo_bypass": os.getenv("VEIL_DEMO") == "1"}


AUDIT_FIELDS = ("timestamp", "provider", "gateway", "sensitive_sent", "guard_ms", "redactions", "blocked", "reasons", "error")


@app.get("/v1/audit")
def recent_audit(limit: int = 10) -> list[dict]:
    """Demo only: last N audit entries (types, counts, reasons; the log never holds values)."""
    if os.getenv("VEIL_DEMO") != "1":
        raise HTTPException(status_code=403, detail="Audit view is only available with VEIL_DEMO=1")
    path = Path(os.getenv("VEIL_AUDIT_PATH", "logs/audit.jsonl"))
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()[-max(1, min(limit, 50)) :]
    entries = [json.loads(ln) for ln in lines if ln.strip()]
    return [{k: e[k] for k in AUDIT_FIELDS if k in e} for e in reversed(entries)]


@app.post("/v1/chat", response_model=ChatResponse)
def chat(req: ChatRequest) -> ChatResponse:
    if not req.gateway and os.getenv("VEIL_DEMO") != "1":
        raise HTTPException(status_code=403, detail="Gateway bypass is only allowed with VEIL_DEMO=1")

    t0 = time.perf_counter()
    vault = Vault()
    reasons: list[str] = []
    if req.gateway:
        guarded = guard_documents(req.documents, vault)
        documents, reasons = guarded.documents, guarded.reasons
        messages = [{"role": m.role, "content": vault.redact(m.content)} for m in req.messages]
        provider = providers.current()
        call = providers.complete
    else:
        documents = list(req.documents)
        messages = [{"role": m.role, "content": m.content} for m in req.messages]
        provider = "mock (simulated naive agent)"  # real models tend to ignore crude injections
        call = providers.mock

    model_view = _render(messages, documents)
    sensitive_sent = len(detect(model_view))
    guard_s = time.perf_counter() - t0
    base = {"provider": provider, "gateway": req.gateway, "sensitive_sent": sensitive_sent}
    try:
        raw_reply = _REPLY_POOL.submit(call, messages, documents).result(timeout=REPLY_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001  never echo provider errors: they may contain request data
        timed_out = isinstance(exc, FuturesTimeout)
        audit({**base, "redactions": vault.summary(), "blocked": False, "reasons": reasons,
               "error": "timeout" if timed_out else type(exc).__name__})
        if timed_out:
            raise HTTPException(status_code=504, detail=TIMEOUT_MSG) from None
        raise HTTPException(status_code=502, detail=UNAVAILABLE_MSG) from None

    blocked = False
    reply = raw_reply
    t1 = time.perf_counter()
    if req.gateway:
        guard = output_guard.check(raw_reply, vault.values())
        if guard:
            blocked = True
            reasons += guard
            reply = "Blocked by Veil: the model reply failed the output guard."
        else:
            reply = vault.restore(raw_reply)

    guard_ms = round((guard_s + time.perf_counter() - t1) * 1000)
    audit({**base, "guard_ms": guard_ms, "redactions": vault.summary(), "blocked": blocked, "reasons": reasons})
    return ChatResponse(
        reply=reply,
        redactions=[Redaction(**r) for r in vault.summary()],
        blocked=blocked,
        reasons=reasons,
        model_view=model_view,
        provider=provider,
        sensitive_sent=sensitive_sent,
        guard_ms=guard_ms,
    )
