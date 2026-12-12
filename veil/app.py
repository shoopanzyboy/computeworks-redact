"""Veil gateway: redact -> model -> restore."""

from __future__ import annotations

import json
import os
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


@app.post("/v1/chat", response_model=ChatResponse)
def chat(req: ChatRequest) -> ChatResponse:
    if not req.gateway and os.getenv("VEIL_DEMO") != "1":
        raise HTTPException(status_code=403, detail="Gateway bypass is only allowed with VEIL_DEMO=1")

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

    base = {"provider": provider, "gateway": req.gateway}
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
    if req.gateway:
        guard = output_guard.check(raw_reply, vault.values())
        if guard:
            blocked = True
            reasons += guard
            reply = "Blocked by Veil: the model reply failed the output guard."
        else:
            reply = vault.restore(raw_reply)

    audit({**base, "redactions": vault.summary(), "blocked": blocked, "reasons": reasons})
    return ChatResponse(
        reply=reply,
        redactions=[Redaction(**r) for r in vault.summary()],
        blocked=blocked,
        reasons=reasons,
        model_view=_render(messages, documents),
        provider=provider,
    )
