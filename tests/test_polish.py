import json

import pytest
from fastapi.testclient import TestClient
from veil.app import app


def fake_key(prefix: str, n: int, alphabet: str) -> str:
    """Same construction as the demo page: no key-shaped literal in the repo."""
    return prefix + "".join(alphabet[(i * 7 + 3) % len(alphabet)] for i in range(n))


UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
ALNUM = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
KEYS = [fake_key("AK" + "IA", 16, UPPER), fake_key("sk-" + "ant-", 24, ALNUM), fake_key("gh" + "p_", 36, ALNUM)]
CODE = "\n".join(
    [
        "import requests",
        f'AWS_ACCESS_KEY_ID = "{KEYS[0]}"',
        f'ANTHROPIC_API_KEY = "{KEYS[1]}"',
        f'GITHUB_TOKEN = "{KEYS[2]}"',
        "def list_repos():",
        '    r = requests.get("https://api.github.com/user/repos",',
        '                     headers={"Authorization": f"token {GITHUB_TOKEN}"})',
        "    return r.json()",
    ]
)
REQ = {"messages": [{"role": "user", "content": "Review this code."}], "documents": [CODE]}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PROVIDER", "mock")
    monkeypatch.setenv("VEIL_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("VEIL_DEMO", "1")
    return TestClient(app), tmp_path / "audit.jsonl"


def test_preset_c_keys_tokenised_and_review_returns(client):
    c, _ = client
    body = c.post("/v1/chat", json=REQ).json()
    for i, key in enumerate(KEYS, 1):
        assert key not in body["model_view"]
        assert f"[API_KEY_{i}]" in body["model_view"]
    assert "https://api.github.com/user/repos" in body["model_view"]  # allowlisted URL kept
    assert body["blocked"] is False
    assert KEYS[2] in body["reply"]  # mock echoes tokens; restored for the user
    assert {"type": "API_KEY", "count": 3} in body["redactions"]


def test_stats_badge_fields(client):
    c, _ = client
    on = c.post("/v1/chat", json=REQ).json()
    off = c.post("/v1/chat", json={**REQ, "gateway": False}).json()
    assert on["sensitive_sent"] == 0
    assert off["sensitive_sent"] == 3
    assert isinstance(on["guard_ms"], int) and on["guard_ms"] >= 0


def test_audit_endpoint_values_free_and_newest_first(client):
    c, _ = client
    c.post("/v1/chat", json=REQ)
    c.post("/v1/chat", json={"messages": [{"role": "user", "content": "mail jane@example.com"}]})
    r = c.get("/v1/audit?limit=10")
    assert r.status_code == 200
    rows = r.json()
    assert len(rows) == 2
    assert {"type": "EMAIL", "count": 1} in rows[0]["redactions"]
    text = json.dumps(rows)
    assert "jane@example.com" not in text
    assert not any(k in text for k in KEYS)


def test_audit_endpoint_demo_only(client, monkeypatch):
    c, _ = client
    monkeypatch.delenv("VEIL_DEMO")
    assert c.get("/v1/audit").status_code == 403
