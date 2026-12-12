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


def test_summary_counts_occurrences():
    v = Vault(TERMS)
    v.redact("a@x.com a@x.com b@y.com Initech")
    assert v.summary() == [{"type": "CLIENT", "count": 1}, {"type": "EMAIL", "count": 3}]
