"""Public smoke tests for format preserving tokenization."""

from __future__ import annotations

import pytest

from fpe import (
    check_key,
    check_pan,
    check_tweak,
    decrypt_field,
    encrypt_field,
    evaluate,
    luhn_digit,
    token_state,
)

KEY = "00112233445566778899aabbccddeeff"
TWEAK = "0a0b"
PAN = "4242424242424242"
PAYLOAD = PAN[:-1]


def held(stage, reason, state=None):
    return {"verdict": "none", "stage": stage, "reason": reason, "token": None,
            "state": state}


def test_key_and_tweak_are_hex() -> None:
    assert check_key(KEY) == bytes.fromhex(KEY)
    assert check_tweak(TWEAK) == b"\x0a\x0b"
    assert check_tweak("") == b""
    for bad in (KEY[:14], KEY.upper(), "0" * 15, "zz" * 8, ""):
        with pytest.raises(ValueError):
            check_key(bad)
    for bad in ("0a0", "00" * 16, "0g", "0a0b0c0d0e0f10111"):
        with pytest.raises(ValueError):
            check_tweak(bad)


def test_luhn_and_pan_bounds() -> None:
    assert luhn_digit("424242424242424") == "2"
    assert luhn_digit("401288888888188") == "1"
    assert check_pan(PAN) == PAN
    assert check_pan("424242424242") == "424242424242"
    for bad in ("4242424242424241", "1234", "4242 4242 4242 4242", "abcdefghijkl",
                "4242424242424242" + "4"):
        with pytest.raises(ValueError):
            check_pan(bad)


def test_encryption_round_trip() -> None:
    encrypted = encrypt_field(PAYLOAD, TWEAK, KEY)
    assert len(encrypted) == len(PAYLOAD)
    assert encrypted.isdigit()
    assert decrypt_field(encrypted, TWEAK, KEY) == PAYLOAD
    assert encrypt_field(PAYLOAD, TWEAK, KEY) == encrypted
    assert encrypt_field(PAYLOAD, "0a0c", KEY) != encrypted
    assert encrypt_field(PAYLOAD, TWEAK, KEY.replace("00", "11", 1)) != encrypted
    for bad in ("", "4242x", "-42"):
        with pytest.raises(ValueError):
            encrypt_field(bad, TWEAK, KEY)


def test_token_state_is_one_way() -> None:
    assert token_state("plain", "tokenize") == "tokenized"
    assert token_state("tokenized", "release") == "released"
    for event in ("tokenize", "release"):
        with pytest.raises(ValueError):
            token_state("released", event)
    with pytest.raises(ValueError):
        token_state("plain", "release")
    with pytest.raises(ValueError):
        token_state("tokenized", "tokenize")


def test_pipeline_keeps_format_and_withholds_on_failure() -> None:
    result = evaluate(PAN, {"tweak": TWEAK, "key": KEY,
                            "state": "plain", "event": "tokenize"})
    assert result["verdict"] == "allow"
    assert result["stage"] == "settle"
    assert result["reason"] == ""
    assert result["state"] == "tokenized"
    token = result["token"]
    assert token != PAN
    assert len(token) == len(PAN)
    assert check_pan(token) == token
    assert decrypt_field(token[:-1], TWEAK, KEY) == PAYLOAD
    blocked = evaluate(PAN, {"tweak": TWEAK, "key": KEY,
                             "state": "released", "event": "release"})
    assert blocked == held("state", "bad_transition", state="released")
    assert blocked["token"] is None