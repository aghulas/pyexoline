"""EXOsocket crypto: PCBC round-trip, key derivation determinism, challenge-response shape."""

from __future__ import annotations

import pytest

from pyexoline.exosocket import PCBC, challenge_response, derive_auth_key

ZERO = lambda n: b"\x00" * n  # deterministic pad  # noqa: E731


@pytest.mark.parametrize("msg", [b"", b"x", b"0123456789abcdef", b"0123456789abcdef0", b"a" * 100])
def test_pcbc_roundtrip(msg):
    key = bytes(range(16))
    iv = bytes(range(16, 32))
    enc = PCBC(key, iv, ZERO)
    dec = PCBC(key, iv, ZERO)
    assert dec.decrypt(enc.encrypt(msg)) == msg


def test_pcbc_is_stateful_across_messages():
    key = bytes(range(16))
    iv = bytes(range(16, 32))
    enc = PCBC(key, iv, ZERO)
    dec = PCBC(key, iv, ZERO)
    a, b = enc.encrypt(b"first"), enc.encrypt(b"second")
    assert dec.decrypt(a) == b"first"
    assert dec.decrypt(b) == b"second"


def test_derive_auth_key_deterministic_and_16_bytes():
    k1 = derive_auth_key("service", "secret", 1, 2, 3)
    k2 = derive_auth_key("service", "secret", 1, 2, 3)
    assert k1 == k2 and len(k1) == 16
    assert derive_auth_key("SERVICE", "secret", 1, 2, 3) == k1  # user lowercased


def test_challenge_response_shape_and_key_match():
    key, challenge, confirmation = challenge_response("service", "secret", 1, 2, 3)
    assert len(key) == 16
    assert 0 <= challenge < 2**32 and 0 <= confirmation < 2**32
    assert key == derive_auth_key("service", "secret", 1, 2, 3)


# Frozen vectors (synthetic credentials — not a real controller login) pinning the challenge-response and
# PCBC to the behaviour verified in real use. A change to any offset, endianness, fold or pad breaks these.
def test_challenge_response_golden():
    k, ch, cf = challenge_response("service", "test-pw-0001", 0x1111, 0x22223333, 0x4444)
    assert k.hex() == "66fc1b85634ca4b7bd976e96296b99ed"
    assert (ch, cf) == (3854881809, 4091508434)
    k2, ch2, cf2 = challenge_response("admin", "another-pw", 0, 0xDEADBEEF, 0xFFFF)
    assert k2.hex() == "f4d278337b41004ebf9a5c014b2529db"
    assert (ch2, cf2) == (833386082, 4123953847)


def test_pcbc_golden_stateful():
    key, iv = bytes(range(16)), bytes(range(16, 32))
    p = PCBC(key, iv, ZERO)
    assert p.encrypt(b"hello").hex() == "8ce0b8f7058653d78e1ca99d5c3c8253"
    assert p.encrypt(b"world!!").hex() == "8f16902088eb6eebfb909a7fa405511d"  # accumulator carried over
