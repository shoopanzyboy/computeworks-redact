import json

import pytest
from fastapi.testclient import TestClient
from veil import check, sessions
from veil.app import app
from veil.fingerprint import fingerprint
from veil.sessions import SessionStore

KEY = "test-audit-key-not-a-secret"


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("PROVIDER", "mock")
    monkeypatch.setenv("VEIL_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("VEIL_AUDIT_KEY", KEY)
    clock = Clock()
    store = SessionStore(idle_s=1800, max_s=14400, max_sessions=3, max_entries=4, clock=clock)
    monkeypatch.setattr(sessions, "STORE", store)
    monkeypatch.setattr("veil.app.STORE", store)
    return TestClient(app), store, clock, tmp_path / "audit.jsonl"


def new_session(c) -> str:
    r = c.post("/v1/session")
    assert r.status_code == 201
    return r.json()["session_id"]


def say(c, text, sid=None, docs=()):
    body = {"messages": [{"role": "user", "content": text}], "documents": list(docs)}
    if sid:
        body["session_id"] = sid
    return c.post("/v1/chat", json=body)


# --- creation / ids ------------------------------------------------------------


def test_session_id_is_128_bit_random(env):
    c, *_ = env
    a, b = new_session(c), new_session(c)
    assert len(a) == 32 and int(a, 16) >= 0
    assert a != b


def test_no_session_id_keeps_per_request_behaviour(env):
    c, store, *_ = env
    r = say(c, "mail jane@example.com")
    body = r.json()
    assert body["session_id"] is None and body["vault_size"] is None
    assert "jane@example.com" in body["reply"]
    assert len(store) == 0


# --- stability across turns ----------------------------------------------------------


def test_tokens_stable_across_turns(env):
    c, *_ = env
    sid = new_session(c)
    t1 = say(c, "Customer jane@example.com called.", sid).json()
    t2 = say(c, "Draft a reply to jane@example.com and cc tom@example.com", sid).json()
    assert "[EMAIL_1]" in t1["model_view"]
    assert "[EMAIL_1]" in t2["model_view"] and "[EMAIL_2]" in t2["model_view"]
    assert t2["vault_size"] == 2
    assert {"type": "EMAIL", "count": 2} in t2["redactions"]  # per-turn counts, not cumulative


def test_session_restores_tokens_from_earlier_turn(env):
    c, *_ = env
    sid = new_session(c)
    say(c, "Customer jane@example.com called.", sid)
    reply = say(c, "Repeat [EMAIL_1]", sid).json()["reply"]
    assert "jane@example.com" in reply


# --- isolation ------------------------------------------------------------------


def test_cross_session_restore_fails(env):
    c, *_ = env
    s1, s2 = new_session(c), new_session(c)
    say(c, "Customer jane@example.com called.", s1)
    reply = say(c, "Repeat [EMAIL_1]", s2).json()["reply"]
    assert "[EMAIL_1]" in reply
    assert "jane@example.com" not in reply


def test_per_request_call_cannot_restore_session_tokens(env):
    c, *_ = env
    sid = new_session(c)
    say(c, "Customer jane@example.com called.", sid)
    reply = say(c, "Repeat [EMAIL_1]").json()["reply"]
    assert "jane@example.com" not in reply


def test_deleted_session_cannot_restore(env):
    c, store, *_ = env
    sid = new_session(c)
    say(c, "Customer jane@example.com called.", sid)
    vault = store.get(sid).vault
    assert c.delete(f"/v1/session/{sid}").status_code == 200
    assert vault.size == 0  # wiped, not just unlinked
    r = say(c, "Repeat [EMAIL_1]", sid)
    assert r.status_code == 404
    assert "jane" not in r.text


@pytest.mark.parametrize(("advance", "touch_first"), [(1801, False), (14401, True)])
def test_expired_session_cannot_restore(env, advance, touch_first):
    c, store, clock, _ = env
    sid = new_session(c)
    say(c, "Customer jane@example.com called.", sid)
    vault = store.get(sid).vault
    if touch_first:  # keep it active but exceed the 4h max lifetime
        for _ in range(8):  # 8 x 1700s = 13600s: never idle > 30 min, still under 4h
            clock.now += 1700
            assert say(c, "still here", sid).status_code == 200
        clock.now += 1000  # 14600s since creation > 4h max, only 1000s idle
    else:
        clock.now += advance
    r = say(c, "Repeat [EMAIL_1]", sid)
    assert r.status_code == 404
    assert vault.size == 0


def test_unknown_session_rejected(env):
    c, *_ = env
    assert say(c, "hi", "0" * 32).status_code == 404
    assert c.get("/v1/session/nope").status_code == 404
    assert c.delete("/v1/session/nope").status_code == 404


# --- caps ---------------------------------------------------------------------


def test_session_cap(env):
    c, *_ = env
    for _ in range(3):
        new_session(c)
    assert c.post("/v1/session").status_code == 429


def test_entry_cap(env):
    c, *_ = env
    sid = new_session(c)
    assert say(c, "a@x.com b@x.com c@x.com d@x.com", sid).status_code == 200
    r = say(c, "e@x.com", sid)
    assert r.status_code == 413
    assert "e@x.com" not in r.text


def test_session_status_endpoint(env):
    c, *_ = env
    sid = new_session(c)
    say(c, "Customer jane@example.com called.", sid)
    st = c.get(f"/v1/session/{sid}").json()
    assert st == {"vault_size": 1, "expires_in": 1800}


# --- audit fingerprints + veil-check ---------------------------------------------------


def test_audit_has_fingerprints_not_values(env):
    c, _, _, audit_path = env
    sid = new_session(c)
    say(c, "Customer jane@example.com, card 4111 1111 1111 1111", sid)
    raw = audit_path.read_text()
    assert "jane@example.com" not in raw and "4111" not in raw
    assert sid not in raw  # bearer secret never logged raw
    entry = json.loads(raw.splitlines()[-1])
    assert {"type": "EMAIL", "hmac": fingerprint("jane@example.com", KEY)} in entry["fingerprints"]
    assert entry["session"] == sessions.session_ref(sid)


def test_veil_check_cli(env, capsys):
    c, _, _, audit_path = env
    say(c, "Customer jane@example.com, card 4111 1111 1111 1111")
    assert check.main(["4111111111111111", "--log", str(audit_path)]) == 0  # normalised: spaces ignored
    out = capsys.readouterr().out
    assert "Found in 1" in out and "CARD" in out and "4111" not in out
    assert check.main(["bob@example.com", "--log", str(audit_path)]) == 1


def test_veil_check_needs_key(env, monkeypatch, capsys):
    _, _, _, audit_path = env
    monkeypatch.delenv("VEIL_AUDIT_KEY")
    monkeypatch.setattr(check, "load_dotenv", lambda *a, **k: None)
    assert check.main(["x", "--log", str(audit_path)]) == 2
