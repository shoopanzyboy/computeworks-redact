"""Veil gateway: redact -> model -> restore."""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

load_dotenv()

from veil import injection, llm_guard, output_guard, providers
from veil.detectors import _nlp
from veil.vault import Vault


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _nlp()  # preload spaCy so the first request isn't slow
    yield


app = FastAPI(title="Veil", lifespan=lifespan)
STATIC = Path(__file__).parent / "static"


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
        documents = []
        for i, d in enumerate(req.documents):
            cleaned, found = injection.scan(d)
            reasons += [f"injection: {r} removed from document[{i}]" for r in found]
            documents.append(vault.redact(cleaned))
        messages = [{"role": m.role, "content": vault.redact(m.content)} for m in req.messages]
        if llm_guard.enabled():
            for i, d in enumerate(documents):  # already redacted: Gemini only sees tokens
                try:
                    if llm_guard.classify(d):
                        reasons.append(f"injection: AI classifier flagged instructions aimed at an AI in document[{i}]")
                except Exception as exc:  # noqa: BLE001  fail open, but say so
                    reasons.append(f"injection: AI classifier unavailable ({type(exc).__name__})")
        provider = providers.current()
        call = providers.complete
    else:
        documents = list(req.documents)
        messages = [{"role": m.role, "content": m.content} for m in req.messages]
        provider = "mock (simulated naive agent)"  # real models tend to ignore crude injections
        call = providers.mock

    base = {"provider": provider, "gateway": req.gateway}
    try:
        raw_reply = call(messages, documents)
    except Exception as exc:  # noqa: BLE001  do not echo provider errors: they may contain request data
        audit({**base, "redactions": vault.summary(), "blocked": False, "reasons": reasons,
               "error": type(exc).__name__})
        raise HTTPException(status_code=502, detail="Model provider error") from None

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
