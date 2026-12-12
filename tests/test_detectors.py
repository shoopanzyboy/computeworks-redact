import pytest
from veil.detectors import detect, iban_ok, luhn_ok

TERMS = ["Northwind Traders", "Initech"]

# Fake keys built at runtime so no secret-shaped literal lands in git.
SK = "sk-" + "ant-" + "a1B2" * 6
AKIA = "AKIA" + "ABCDEFGHIJKLMNOP"
GHP = "ghp_" + "x" * 36


def types(text: str) -> list[str]:
    return [d.type for d in detect(text, TERMS, ner=False)]


def values(text: str) -> list[str]:
    return [d.value for d in detect(text, TERMS, ner=False)]


@pytest.mark.parametrize("email", ["jane.doe@example.com", "a+b@mail.co.uk"])
def test_email(email):
    assert values(f"contact {email} today") == [email]
    assert types(f"contact {email}") == ["EMAIL"]


@pytest.mark.parametrize("phone", ["07700 900123", "+44 7700 900123", "020 7946 0958", "+44 (0) 20 7946 0958"])
def test_uk_phone(phone):
    assert values(f"call {phone} now") == [phone]
    assert types(f"call {phone}") == ["UK_PHONE"]


def test_uk_phone_rejects_wrong_length():
    assert types("ref 0123 456") == []


@pytest.mark.parametrize("card", ["4111 1111 1111 1111", "4111-1111-1111-1111", "5555555555554444", "378282246310005"])
def test_card_luhn_valid(card):
    assert values(f"card {card} exp") == [card]
    assert types(f"card {card}") == ["CARD"]


def test_card_luhn_invalid_ignored():
    assert not luhn_ok("4111 1111 1111 1112")
    assert "CARD" not in types("card 4111 1111 1111 1112")


@pytest.mark.parametrize("ni", ["AB123456C", "CE 12 34 56 A"])
def test_ni_number(ni):
    assert values(f"NI {ni}.") == [ni]
    assert types(f"NI {ni}") == ["NI_NUMBER"]


def test_ni_invalid_prefix_ignored():
    assert types("GB123456A") == []


@pytest.mark.parametrize("iban", ["GB82 WEST 1234 5698 7654 32", "GB82WEST12345698765432", "DE89370400440532013000"])
def test_iban(iban):
    assert values(f"pay {iban} please") == [iban]
    assert types(f"pay {iban}") == ["IBAN"]


def test_iban_bad_checksum_ignored():
    assert not iban_ok("GB83WEST12345698765432")
    assert "IBAN" not in types("pay GB83WEST12345698765432")


@pytest.mark.parametrize("pc", ["SW1A 1AA", "M1 1AE", "EC1A 1BB", "B33 8TH"])
def test_uk_postcode(pc):
    assert values(f"London {pc}, UK") == [pc]
    assert types(f"at {pc}") == ["UK_POSTCODE"]


@pytest.mark.parametrize("key", [SK, AKIA, GHP])
def test_api_keys(key):
    assert values(f"key={key} end") == [key]
    assert types(f"key {key}") == ["API_KEY"]


def test_sensitive_terms_case_insensitive():
    assert values("Meeting with NORTHWIND TRADERS and initech.") == ["NORTHWIND TRADERS", "initech"]
    assert types("Northwind Traders") == ["CLIENT"]


def test_terms_respect_word_boundaries():
    assert types("Initechnology is unrelated") == []


def test_mixed_text_all_found_in_order():
    text = f"Jane (jane@example.com, 07700 900123) paid with 4111 1111 1111 1111 from SW1A 1AA. Key {AKIA}. Client: Initech."
    assert types(text) == ["EMAIL", "UK_PHONE", "CARD", "UK_POSTCODE", "API_KEY", "CLIENT"]


def test_plain_text_has_no_hits():
    assert detect("The quarterly report is due on Friday at 3pm.", TERMS) == []
