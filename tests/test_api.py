import json

import pytest
from fastapi.testclient import TestClient
from veil import providers
from veil.app import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PROVIDER", "mock")
    monkeypatch.setenv("VEIL_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    return TestClient(app), tmp_path / "audit.jsonl"


def test_chat_redacts_before_model_and_restores_after(client, monkeypatch):
    c, _ = client
    seen = {}

    def spy(messages, documents):
        seen["messages"], seen["documents"] = messages, documents
        return providers.mock(messages, documents)

    monkeypatch.setitem(providers.PROVIDERS, "mock", spy)
    r = c.post(
        "/v1/chat",
        json={
            "messages": [{"role": "user", "content": "Refund jane@example.com, card 4111 1111 1111 1111"}],
            "documents": ["Call 07700 900123"],
        },
    )
    assert r.status_code == 200
    body = r.json()
    model_input = json.dumps(seen)
    assert "jane@example.com" not in model_input
    assert "4111" not in model_input
    assert "07700" not in model_input
    assert "[EMAIL_1]" in model_input
    assert "jane@example.com" in body["reply"]
    assert "07700 900123" in body["reply"]
    assert body["blocked"] is False
    assert body["reasons"] == []
    assert {"type": "CARD", "count": 1} in body["redactions"]


def test_audit_log_has_counts_not_values(client):
    c, audit_path = client
    c.post("/v1/chat", json={"messages": [{"role": "user", "content": "jane@example.com 4111 1111 1111 1111"}]})
    raw = audit_path.read_text()
    assert "jane@example.com" not in raw
    assert "4111" not in raw
    entry = json.loads(raw.strip().splitlines()[-1])
    assert set(entry) >= {"timestamp", "redactions", "blocked", "reasons"}
    assert {"type": "EMAIL", "count": 1} in entry["redactions"]


def test_provider_error_is_502_without_details(client, monkeypatch):
    c, _ = client

    def boom(messages, documents):
        raise RuntimeError("upstream said jane@example.com")

    monkeypatch.setitem(providers.PROVIDERS, "mock", boom)
    r = c.post("/v1/chat", json={"messages": [{"role": "user", "content": "hi jane@example.com"}]})
    assert r.status_code == 502
    assert "jane" not in r.text


def test_slow_provider_gets_clean_504(client, monkeypatch):
    import time

    from veil import app as app_module

    c, audit_path = client
    monkeypatch.setattr(app_module, "REPLY_TIMEOUT_S", 0.2)
    monkeypatch.setitem(providers.PROVIDERS, "mock", lambda m, d: time.sleep(1) or "late")
    t = time.time()
    r = c.post("/v1/chat", json={"messages": [{"role": "user", "content": "hi jane@example.com"}]})
    assert time.time() - t < 1
    assert r.status_code == 504
    assert r.json() == {"detail": app_module.TIMEOUT_MSG}
    assert "jane" not in r.text and "Traceback" not in r.text
    assert json.loads(audit_path.read_text().splitlines()[-1])["error"] == "timeout"
