from veil.detectors import detect
from veil.vault import Vault


def test_person_name_redacted():
    v = Vault([])
    out = v.redact("Hi, this is Sarah Mitchell from accounts.")
    assert "Sarah" not in out
    assert "[NAME_1]" in out


def test_common_words_not_flagged():
    for text in ["Please summarise the quarterly report by Friday.", "Summarise this report in three bullet points."]:
        assert [d for d in detect(text, []) if d.type == "NAME"] == []


def test_name_round_trip_restore():
    v = Vault([])
    original = "Sarah Mitchell asked about her refund. Thanks, Sarah Mitchell"
    redacted = v.redact(original)
    assert redacted.count("[NAME_1]") == 2
    assert v.restore("Reply to [NAME_1] today.") == "Reply to Sarah Mitchell today."
    assert v.restore(redacted) == original
