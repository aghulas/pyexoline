"""EXOsocket authentication and session crypto (pure functions, testable offline).

These reproduce the challenge-response login and the AES-PCBC session cipher of the vendor's software.
They cannot be derived from passive traffic capture (the link is encrypted); this is an independent
reimplementation for interoperability. ``cryptography`` is imported lazily so the module imports without
it (only the functions that need AES fail if it is missing).
"""

from __future__ import annotations

import hashlib
import os
from typing import Callable

BLOCK = 16


def _aes_ecb_encrypt_block(key: bytes, block: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    c = Cipher(algorithms.AES(key), modes.ECB())  # noqa: S305 — ECB is imposed by the controller
    e = c.encryptor()
    return e.update(block) + e.finalize()


def _aes_ecb_decrypt_block(key: bytes, block: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    c = Cipher(algorithms.AES(key), modes.ECB())  # noqa: S305
    d = c.decryptor()
    return d.update(block) + d.finalize()


def _mixed_digest(user: str, password: str, nonce1: int, server_nonce: int, nonce2: int) -> bytearray:
    seed = (user.lower() + "\0" + password + "\0").encode("utf-8")
    a = bytearray(hashlib.sha256(seed).digest())  # 32 bytes
    # XOR three 32-bit little-endian words with the nonces, in this order, before the fold.
    for offset, nonce in ((20, nonce1), (24, server_nonce), (28, nonce2)):
        word = int.from_bytes(a[offset:offset + 4], "little") ^ (nonce & 0xFFFFFFFF)
        a[offset:offset + 4] = (word & 0xFFFFFFFF).to_bytes(4, "little")
    return a


def derive_auth_key(user: str, password: str, nonce1: int, server_nonce: int, nonce2: int) -> bytes:
    """Derive the 16-byte AES key: mix the SHA-256 digest with the nonces, then fold the first 16 bytes
    with the last 16 (XOR). ``nonce1``/``nonce2`` are uint16, ``server_nonce`` is uint32."""
    a = _mixed_digest(user, password, nonce1, server_nonce, nonce2)
    return bytes(a[i] ^ a[i + 16] for i in range(16))


def challenge_response(user: str, password: str, nonce1: int, server_nonce: int,
                       nonce2: int) -> tuple[bytes, int, int]:
    """Return ``(key16, challenge_response_u32, expected_confirmation_u32)``.

    The key encrypts (AES-ECB) the *mixed* bytes 16..31 of the digest; ``challengeResponse`` and the
    expected ``confirmation`` are the little-endian u32 at offsets 0 and 4 of the ciphertext.
    """
    a = _mixed_digest(user, password, nonce1, server_nonce, nonce2)
    key = bytes(a[i] ^ a[i + 16] for i in range(16))
    ciphertext = _aes_ecb_encrypt_block(key, bytes(a[16:32]))
    challenge = int.from_bytes(ciphertext[0:4], "little")
    confirmation = int.from_bytes(ciphertext[4:8], "little")
    return key, challenge, confirmation


class PCBC:
    """AES-PCBC (propagating CBC) session cipher. One instance per direction; the accumulator starts at the
    IV and is never reset. ``rand`` provides the pad block (injectable for deterministic tests)."""

    def __init__(self, key: bytes, iv: bytes, rand: Callable[[int], bytes] = os.urandom) -> None:
        if len(key) != 16 or len(iv) != 16:
            raise ValueError("16-byte key and IV expected")
        self._key = key
        self._acc = bytearray(iv)
        self._rand = rand

    def encrypt(self, message: bytes) -> bytes:
        # Length rounded up to a whole block, always >= 1 pad byte; the low nibble of the last byte holds
        # len(message) % 16.
        n = ((len(message) + BLOCK) // BLOCK) * BLOCK
        buf = bytearray(n)
        buf[n - BLOCK:n] = self._rand(BLOCK)
        buf[0:len(message)] = message
        buf[n - 1] = (buf[n - 1] & 0xF0) | (len(message) % BLOCK)
        out = bytearray(n)
        for i in range(0, n, BLOCK):
            plain = bytes(buf[i:i + BLOCK])
            for j in range(BLOCK):
                self._acc[j] ^= plain[j]
            cipher = _aes_ecb_encrypt_block(self._key, bytes(self._acc))
            for k in range(BLOCK):
                self._acc[k] = cipher[k] ^ plain[k]
            out[i:i + BLOCK] = cipher
        return bytes(out)

    def decrypt(self, data: bytes) -> bytes:
        if not data or len(data) % BLOCK != 0:
            raise ValueError(f"encrypted frame of invalid length ({len(data)})")
        out = bytearray(len(data))
        for i in range(0, len(data), BLOCK):
            cipher = bytes(data[i:i + BLOCK])
            dec = _aes_ecb_decrypt_block(self._key, cipher)
            plain = bytes(d ^ a for d, a in zip(dec, self._acc))
            self._acc = bytearray(c ^ p for c, p in zip(cipher, plain))
            out[i:i + BLOCK] = plain
        pad = BLOCK - (out[-1] & 0x0F)
        return bytes(out[:len(out) - pad])
