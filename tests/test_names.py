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


# --- linking partial mentions to an already-tokenised full name --------------------


def test_first_name_possessive_and_surname_reuse_full_name_token():
    v = Vault([])
    out = v.redact("Sarah Mitchell wrote. Sarah's refund is late. Ms Mitchell called again.")
    assert out == "[NAME_1] wrote. [NAME_1]'s refund is late. Ms [NAME_1] called again."
    assert v.size == 1
    assert v.restore("Reply to [NAME_1].") == "Reply to Sarah Mitchell."


def test_prompt_verb_not_swept_into_name():
    names = [d.value for d in detect("Summarise Sarah's complaint in two sentences.", []) if d.type == "NAME"]
    assert names == ["Sarah"]


def test_partial_links_across_turns_in_same_vault():
    v = Vault([])
    v.redact("From: Sarah Mitchell")
    assert v.redact("Summarise Sarah's complaint.") == "Summarise [NAME_1]'s complaint."


def test_partial_before_full_name_in_same_text_links():
    v = Vault([])
    assert v.redact("Thanks, Tom. Regards, Tom Baker") == "Thanks, [NAME_1]. Regards, [NAME_1]"


def test_full_name_after_partial_upgrades_restore():
    v = Vault([])
    assert v.redact("Sarah called.") == "[NAME_1] called."
    assert v.redact("This is Sarah Mitchell.") == "This is [NAME_1]."
    assert v.restore("[NAME_1]") == "Sarah Mitchell"


def test_ambiguous_partial_gets_its_own_token():
    v = Vault([])
    out = v.redact("Sarah Mitchell and Sarah Jones met. Sarah left early.")
    assert out == "[NAME_1] and [NAME_2] met. [NAME_3] left early."


def test_separate_vaults_do_not_link():
    a, b = Vault([]), Vault([])
    a.redact("Sarah Mitchell")
    assert b.redact("Sarah's file") == "[NAME_1]'s file"
    assert b.restore("[NAME_1]") == "Sarah"
