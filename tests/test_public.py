"""Public smoke tests for the KEM decapsulation service."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from kemdecap import (
    CT_LEN,
    G,
    MAX_LEN,
    P,
    Q,
    SECRET_LEN,
    STAGES,
    decapsulate,
    derive,
    encapsulate,
    implicit_secret,
    keygen,
    new_ledger,
    open_envelope,
    parameters,
    validate_ct,
)

RECIPIENT = keygen(b"recipient")
ENVELOPE = encapsulate(RECIPIENT["pk"], b"ephemeral")
NON_SUBGROUP = next(v for v in range(2, P) if pow(v, Q, P) != 1)
SMALL_ORDER = (P - 1).to_bytes(2, "big")


def u16(value):
    return value.to_bytes(2, "big")


def spec_derive(shared, context, length):
    seed = hashlib.sha256(b"kem|" + u16(shared) + b"|" + context).digest()
    out = b""
    counter = 1
    while len(out) < length:
        out += hmac.new(seed, b"exp|" + u16(length) + context + bytes([counter]), hashlib.sha256).digest()
        counter += 1
    return out[:length]


def test_parameters_and_ciphertext_rules() -> None:
    assert parameters()["stages"] == list(STAGES)
    assert parameters()["ct_len"] == CT_LEN == 2
    assert parameters()["secret_len"] == SECRET_LEN == 32
    assert parameters()["max_len"] == MAX_LEN == 64
    assert (P, G, Q) == (1019, 3, 509)
    pair = keygen(b"seed")
    assert len(pair["sk"]) == 2 and len(pair["pk"]) == 2
    assert 1 <= int.from_bytes(pair["sk"], "big") < Q
    assert pow(int.from_bytes(pair["pk"], "big"), Q, P) == 1
    assert validate_ct(ENVELOPE["enc"]) == int.from_bytes(ENVELOPE["enc"], "big")
    for bad in (b"\x00\x01", b"\x00\x00", (P + 1).to_bytes(2, "big"), b"\x03", b"", u16(NON_SUBGROUP)):
        with pytest.raises(ValueError):
            validate_ct(bad)


def test_encapsulation_and_decapsulation() -> None:
    assert decapsulate(RECIPIENT["sk"], ENVELOPE["enc"]) == ENVELOPE["shared"]
    other = encapsulate(RECIPIENT["pk"], b"other")
    assert other["enc"] != ENVELOPE["enc"] and other["shared"] != ENVELOPE["shared"]
    with pytest.raises(ValueError):
        encapsulate(b"\x00\x01", b"seed")
    with pytest.raises(ValueError):
        encapsulate(SMALL_ORDER, b"seed")
    with pytest.raises(ValueError):
        decapsulate(RECIPIENT["sk"], SMALL_ORDER)
    with pytest.raises(ValueError):
        decapsulate(RECIPIENT["sk"], u16(NON_SUBGROUP))
    with pytest.raises(ValueError):
        decapsulate(b"\x00\x00", ENVELOPE["enc"])


def test_implicit_rejection() -> None:
    left = implicit_secret(RECIPIENT["sk"], b"\x00\x01")
    right = implicit_secret(RECIPIENT["sk"], b"\x00\x02")
    assert len(left) == SECRET_LEN == len(right)
    assert left != right
    assert left == implicit_secret(RECIPIENT["sk"], b"\x00\x01")
    other_key = keygen(b"other")
    assert implicit_secret(other_key["sk"], b"\x00\x01") != left
    scalar = int.from_bytes(RECIPIENT["sk"], "big")
    expected = hmac.new(b"kem-reject", u16(scalar) + b"|" + b"\x00\x01", hashlib.sha256).digest()
    assert left == expected


def test_derive_binds_context() -> None:
    shared = ENVELOPE["shared"]
    for context in (b"", b"c", b"context value"):
        for length in (1, 16, 32, 64):
            assert derive(shared, context, length) == spec_derive(shared, context, length)
    assert derive(shared, b"a", 32) != derive(shared, b"b", 32)
    assert derive(shared, b"", 16) != derive(shared, b"", 32)[:16]
    with pytest.raises(ValueError):
        derive(0, b"", 32)
    with pytest.raises(ValueError):
        derive(shared, b"", 0)
    with pytest.raises(ValueError):
        derive(shared, b"", MAX_LEN + 1)


def test_envelope_verdict() -> None:
    ledger = new_ledger()
    verdict = open_envelope(ledger, RECIPIENT["sk"], ENVELOPE["enc"], b"ctx", 16)
    assert verdict["state"] == "accepted" and verdict["stage"] == "verdict"
    assert verdict["stages"] == list(STAGES)
    assert verdict["shared"] == ENVELOPE["shared"]
    assert verdict["secret"] == spec_derive(ENVELOPE["shared"], b"ctx", 16)
    assert len(verdict["digest"]) == 32
    assert ledger["count"] == 1 and ledger["used"] == [verdict["digest"]]
    snapshot = (list(ledger["used"]), ledger["count"])
    refused = open_envelope(ledger, RECIPIENT["sk"], ENVELOPE["enc"], b"ctx", 0)
    assert (refused["stage"], refused["reason"]) == ("derive", "bad_length")
    assert (ledger["used"], ledger["count"]) == snapshot