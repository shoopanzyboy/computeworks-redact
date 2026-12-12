"""Veil gateway: redact -> model -> restore."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

load_dotenv()

from veil import providers
from veil.vault import Vault

app = FastAPI(title="Veil")


class Message(BaseModel):
    role: Literal["user", "assistant"]
    content: str


class ChatRequest(BaseModel):
    messages: list[Message]
    documents: list[str] = []


class Redaction(BaseModel):
    type: str
    count: int


class ChatResponse(BaseModel):
    reply: str
    redactions: list[Redaction]
    blocked: bool
    reasons: list[str]


def audit(entry: dict) -> None:
    """Append types and counts only. Never raw values."""
    path = Path(os.getenv("VEIL_AUDIT_PATH", "logs/audit.jsonl"))
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"timestamp": datetime.now(timezone.utc).isoformat(), **entry}
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


@app.post("/v1/chat", response_model=ChatResponse)
def chat(req: ChatRequest) -> ChatResponse:
    vault = Vault()
    messages = [{"role": m.role, "content": vault.redact(m.content)} for m in req.messages]
    documents = [vault.redact(d) for d in req.documents]

    provider = providers.current()
    try:
        raw_reply = providers.complete(messages, documents)
    except Exception as exc:  # do not echo provider errors: they may contain request data
        audit(
            {
                "provider": provider,
                "redactions": vault.summary(),
                "blocked": False,
                "reasons": [],
                "error": type(exc).__name__,
            }
        )
        raise HTTPException(status_code=502, detail="Model provider error") from None

    reasons: list[str] = []
    blocked = False
    audit({"provider": provider, "redactions": vault.summary(), "blocked": blocked, "reasons": reasons})
    return ChatResponse(
        reply=vault.restore(raw_reply),
        redactions=[Redaction(**r) for r in vault.summary()],
        blocked=blocked,
        reasons=reasons,
    )
