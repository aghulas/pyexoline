"""Value encoding/decoding for EXOline variables.

Decoders return native Python values (``float``/``int``/``bool``/``str``). Any display formatting (the
Regin tool's 7-significant-digit reals, ``"True"``/``"False"`` strings, …) is the caller's concern and is
intentionally *not* done here.

Wire widths (confirmed on the wire and in the vendor software): Logic 1 byte (0/1), Index 1 byte (0..255),
Integer int16 LE, Real float32 LE, Huge int32 LE (signed), String raw bytes (code page CP850; on the
observed site all bytes are ASCII, so CP437/CP850 are indistinguishable there).
"""

from __future__ import annotations

import math
import struct

from .errors import ExolineError, ExolineFrameError, ExolineUnestablishedFrame

#: Types whose write width is established, so a value can be encoded for writing. Huge and String have no
#: established write encoding and are refused.
WRITABLE_TYPES = frozenset(("L", "X", "I", "R"))


def decode_value(letter: str, payload: bytes) -> float | int | bool | str:
    """Decode a value payload (already stripped of NAK and checksum by the frame parser) to a native value."""
    if letter == "R":
        if len(payload) != 4:
            raise ExolineFrameError(f"real: 4 bytes expected, got {len(payload)}")
        return struct.unpack("<f", payload)[0]
    if letter == "I":
        if len(payload) != 2:
            raise ExolineFrameError(f"integer: 2 bytes expected, got {len(payload)}")
        return struct.unpack("<h", payload)[0]
    if letter == "L":
        if len(payload) != 1:
            raise ExolineFrameError(f"logic: 1 byte expected, got {len(payload)}")
        if payload[0] not in (0, 1):
            raise ExolineFrameError(f"unexpected logic byte 0x{payload[0]:02X} (neither 0 nor 1)")
        return bool(payload[0])
    if letter == "X":
        # Index is one unsigned byte on the wire. Strict: no 2-byte fallback (it would let a misrouted
        # Integer response pass for an Index).
        if len(payload) != 1:
            raise ExolineFrameError(f"index: 1 byte expected, got {len(payload)}")
        return payload[0]
    if letter == "H":
        if len(payload) != 4:
            raise ExolineFrameError(f"huge: 4 bytes expected, got {len(payload)}")
        return struct.unpack("<i", payload)[0]
    if letter == "$":
        # The empty string arrives as a one-byte 0x00 body and is handled upstream as b"". A NUL inside a
        # non-empty string was never observed: refuse rather than silently truncate.
        if b"\x00" in payload:
            raise ExolineFrameError("string: unexpected NUL byte (fail-closed)")
        return payload.decode("cp850")
    raise ExolineError(f"unknown type: {letter!r}")


def encode_value(letter: str, value: object) -> bytes:
    """Encode a native value to its little-endian wire bytes for a *write*.

    Fail-closed: refuses NaN/inf, out-of-range values, a non-integer for an integer type, and any value
    for Huge/String (their write encoding is not established). Accepts ``bool``/``int``/``float`` and, for
    convenience, their obvious string forms.
    """
    if letter not in WRITABLE_TYPES:
        raise ExolineUnestablishedFrame(f"write encoding not established for type {letter} (Huge/String)")
    if letter == "R":
        try:
            v = float(value)
        except (TypeError, ValueError) as e:
            raise ExolineError(f"invalid real: {value!r} ({e})")
        if not math.isfinite(v):
            raise ExolineError(f"non-finite real refused on write: {value!r}")
        try:
            return struct.pack("<f", v)
        except (struct.error, OverflowError) as e:
            raise ExolineError(f"real out of float32 range: {value!r} ({e})")
    if letter in ("I", "X"):
        try:
            f = float(value)
        except (TypeError, ValueError) as e:
            raise ExolineError(f"invalid integer: {value!r} ({e})")
        if not math.isfinite(f) or f != int(f):
            raise ExolineError(f"integer expected (not rounded) for type {letter}: {value!r}")
        n = int(f)
        if letter == "X":
            if not 0 <= n <= 255:
                raise ExolineError(f"index out of 1-byte range (0..255): {n}")
            return struct.pack("<B", n)
        if not -32768 <= n <= 32767:
            raise ExolineError(f"integer out of int16 range: {n}")
        return struct.pack("<h", n)
    # letter == "L"
    if isinstance(value, bool):
        return struct.pack("<B", 1 if value else 0)
    s = str(value).strip().lower()
    if s in ("1", "true", "on", "-1"):
        return struct.pack("<B", 1)
    if s in ("0", "false", "off"):
        return struct.pack("<B", 0)
    raise ExolineError(f"unexpected logic value: {value!r}")
