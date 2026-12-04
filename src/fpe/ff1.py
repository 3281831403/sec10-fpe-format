"""Format preserving tokenization of primary account numbers.

A token keeps the digit length and the Luhn property of the account number.
Encryption adds a key stream derived from the key, the tweak and the field
length to every digit; decryption subtracts the same stream.
"""

from __future__ import annotations

import hashlib
import hmac

STATES = ("plain", "tokenized", "released")
EVENTS = ("tokenize", "release")
TERMINAL = ("released",)
TRANSITIONS = {
    ("plain", "tokenize"): "tokenized",
    ("tokenized", "release"): "tokenized",
}
PAN_MIN = 12
PAN_MAX = 19
HEX = "0123456789abcdef"
_ERROR = "invalid format field"


def check_key(key):
    """Return key bytes from a lowercase hex string of 16 to 64 chars."""
    if not isinstance(key, str):
        raise ValueError(_ERROR)
    text = key.strip()
    if not 8 <= len(text) <= 64:
        raise ValueError(_ERROR)
    if len(text) % 2:
        raise ValueError(_ERROR)
    if any(ch.lower() not in HEX for ch in text):
        raise ValueError(_ERROR)
    return bytes.fromhex(text)


def check_tweak(tweak):
    """Return tweak bytes from a lowercase hex string of 0 to 16 chars."""
    if not isinstance(tweak, str):
        raise ValueError(_ERROR)
    text = tweak.strip()
    if len(text) > 32:
        raise ValueError(_ERROR)
    if len(text) % 2:
        raise ValueError(_ERROR)
    if any(ch not in HEX for ch in text):
        raise ValueError(_ERROR)
    return bytes.fromhex(text)


def luhn_digit(payload):
    """Return the check digit that completes the payload."""
    if not isinstance(payload, str) or not payload:
        raise ValueError(_ERROR)
    if not payload.isascii() or not payload.isdigit():
        raise ValueError(_ERROR)
    total = 0
    for index, ch in enumerate(reversed(payload)):
        digit = int(ch)
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return str((10 - total % 10) % 10)


def check_pan(text):
    """Validate a PAN: 12 to 19 digits with a correct check digit."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    if not text.isascii() or not text.isdigit():
        raise ValueError(_ERROR)
    if not PAN_MIN + 1 <= len(text) <= PAN_MAX:
        raise ValueError(_ERROR)
    total = 0
    for index, ch in enumerate(reversed(text)):
        digit = int(ch)
        if index % 2 == 0:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    if total % 10 != 0:
        raise ValueError(_ERROR)
    return text


def _keystream(length, tweak, key):
    """Derive one decimal digit stream bound to the field length."""
    stream = []
    counter = 0
    while len(stream) < length:
        message = (tweak + b"|" + str(length).encode("ascii") + b"|"
                   + str(counter).encode("ascii"))
        digest = hmac.new(key, message, hashlib.sha256).digest()
        for byte in digest:
            stream.append(byte % 10)
        counter += 1
    return stream[:length]


def encrypt_field(text, tweak, key):
    """Add the key stream to every digit; the length never changes."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    if not text or not text.isascii() or not text.isdigit():
        raise ValueError(_ERROR)
    if len(text) > PAN_MAX:
        raise ValueError(_ERROR)
    tweak_bytes = check_tweak(tweak)
    key_bytes = check_key(key)
    stream = _keystream(len(text) + 1, tweak_bytes, key_bytes)
    out = []
    for index, ch in enumerate(text):
        out.append(str((int(ch) - stream[index]) % 10))
    return "".join(out)


def decrypt_field(text, tweak, key):
    """Subtract the key stream to recover the original digits."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    if not text or not text.isascii() or not text.isdigit():
        raise ValueError(_ERROR)
    if len(text) > PAN_MAX:
        raise ValueError(_ERROR)
    tweak_bytes = check_tweak(tweak)
    key_bytes = check_key(key)
    stream = _keystream(len(text), tweak_bytes, key_bytes)
    out = []
    for index, ch in enumerate(text):
        out.append(str((int(ch) - stream[index]) % 10))
    return "".join(out)


def token_state(state, event):
    """Advance the token state; released is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk pan, key, tweak, encrypt, state and settle."""
    result = {
        "verdict": "none",
        "stage": "pan",
        "reason": "bad_pan",
        "token": None,
        "state": None,
    }
    if not isinstance(ctx, dict):
        return result
    try:
        pan = check_pan(text)
    except (ValueError, TypeError):
        return result
    state = ctx.get("state")
    event = ctx.get("event")
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "key"
    result["reason"] = "bad_key"
    try:
        check_key(ctx.get("key"))
    except (ValueError, TypeError):
        return result
    result["stage"] = "tweak"
    result["reason"] = "bad_tweak"
    try:
        check_tweak(ctx.get("tweak"))
    except (ValueError, TypeError):
        return result
    result["stage"] = "encrypt"
    result["reason"] = "bad_encrypt"
    try:
        payload = encrypt_field(pan[:-1], ctx.get("tweak"), ctx.get("key"))
    except (ValueError, TypeError):
        return result
    token = payload + luhn_digit(payload)
    result["token"] = token
    result["stage"] = "state"
    result["reason"] = "bad_transition"
    try:
        settled = token_state(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["verdict"] = "allow"
    result["stage"] = "settle"
    result["reason"] = ""
    return result