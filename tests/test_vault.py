from veil.vault import Vault

TERMS = ["Initech"]


def test_tokens_are_stable_and_numbered():
    v = Vault(TERMS)
    out = v.redact("a@x.com, b@y.com, a@x.com")
    assert out == "[EMAIL_1], [EMAIL_2], [EMAIL_1]"


def test_round_trip_restore():
    v = Vault(TERMS)
    original = "Email jane@example.com or call 07700 900123 about Initech, card 4111 1111 1111 1111."
    redacted = v.redact(original)
    assert "jane@example.com" not in redacted
    assert "4111" not in redacted
    assert v.restore(redacted) == original


def test_restore_in_model_reply():
    v = Vault(TERMS)
    v.redact("Customer jane@example.com from Initech")
    reply = "I'll write to [EMAIL_1] on behalf of [CLIENT_1]."
    assert v.restore(reply) == "I'll write to jane@example.com on behalf of Initech."


def test_unknown_tokens_left_untouched():
    v = Vault(TERMS)
    assert v.restore("see [EMAIL_9] and [NOTATOKEN]") == "see [EMAIL_9] and [NOTATOKEN]"


def test_vault_is_per_instance():
    a, b = Vault(TERMS), Vault(TERMS)
    a.redact("a@x.com")
    assert b.restore("[EMAIL_1]") == "[EMAIL_1]"


def test_summary_counts_unique_values():
    v = Vault(TERMS)
    v.redact("a@x.com a@x.com b@y.com Initech")
    assert v.summary() == [{"type": "CLIENT", "count": 1}, {"type": "EMAIL", "count": 2}]
    assert v.size == 3


def test_summary_is_per_request_and_matches_vault_size_for_resent_history():
    v = Vault(["Initech"])
    turn1 = "Customer jane@example.com from Initech, card 4111 1111 1111 1111."
    v.begin_request()
    v.redact(turn1)
    assert v.summary() == [{"type": "CARD", "count": 1}, {"type": "CLIENT", "count": 1}, {"type": "EMAIL", "count": 1}]
    v.begin_request()  # turn 2 re-sends turn 1 as history plus one new value
    v.redact(turn1)
    v.redact(turn1)
    v.redact("cc tom@example.com")
    summary = v.summary()
    assert summary == [{"type": "CARD", "count": 1}, {"type": "CLIENT", "count": 1}, {"type": "EMAIL", "count": 2}]
    assert sum(x["count"] for x in summary) == v.size == 4
