"""EXOline-TCP framing: delimiters, byte-stuffing, XOR checksum, request/response parsing.

These are pure functions with no I/O, so they are exhaustively testable offline. The framing was
observed directly on the wire (plaintext traffic capture) and corroborates the community prior art
(``merbanan/EXOlink``, ``attah/exoerl``).

Wire format (plaintext link; encryption, when a controller requires it, is out of scope):

* request:  ``SOM(0x3C) | PLA | ELA | opcode | params… | XOR | EOM(0x3E)``
* response: ``SOA(0x3D) | body… | EOM(0x3E)``

The two leading bytes (``PLA``/``ELA``) are the *destination address*, positional: byte0 then byte1.
The XOR checksum covers the unescaped body (from ``PLA`` through the last parameter byte). Any body
byte equal to ``ESC``, ``SOM``, ``SOA`` or ``EOM`` is emitted as ``ESC, (byte XOR 0xFF)``; unescape
before verifying the checksum.
"""

from __future__ import annotations

from .errors import ExolineFrameError, ExolineNak

SOM = 0x3C  #: start of message (client → controller)
SOA = 0x3D  #: start of answer (controller → client)
EOM = 0x3E  #: end of message
ESC = 0x1B  #: escape byte

_MUST_ESCAPE = frozenset((ESC, SOM, SOA, EOM))


def xor(data: bytes) -> int:
    """XOR of all bytes (the EXOline frame checksum)."""
    x = 0
    for b in data:
        x ^= b
    return x


def escape(data: bytes) -> bytes:
    """Apply byte-stuffing: each ``ESC/SOM/SOA/EOM`` becomes ``ESC, (byte XOR 0xFF)``."""
    out = bytearray()
    for b in data:
        if b in _MUST_ESCAPE:
            out.append(ESC)
            out.append((~b) & 0xFF)
        else:
            out.append(b)
    return bytes(out)


def unescape(data: bytes) -> bytes:
    """Reverse :func:`escape`. Raises if an escape byte ends the sequence."""
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b == ESC:
            if i + 1 >= n:
                raise ExolineFrameError("dangling escape at end of frame")
            out.append((~data[i + 1]) & 0xFF)
            i += 2
        else:
            out.append(b)
            i += 1
    return bytes(out)


def build_request(pla: int, ela: int, opcode: int, params: bytes = b"") -> bytes:
    """Build ``SOM | PLA | ELA | opcode | params | XOR | EOM`` with the body escaped."""
    payload = bytes((pla & 0xFF, ela & 0xFF, opcode & 0xFF)) + bytes(params)
    body = escape(payload + bytes((xor(payload),)))
    return bytes((SOM,)) + body + bytes((EOM,))


def parse_read_response(frame: bytes) -> bytes:
    """Validate a read response and return its payload (the value bytes, unescaped, checksum removed).

    The NAK and a value are told apart by the length of the *unescaped* body:

    * empty body (``3d 3e``) — unexpected for a read → :class:`ExolineFrameError`;
    * one byte ``0x00`` (``3d 00 3e``) — empty string value → returns ``b""``;
    * one byte ``!= 0x00`` — NAK → :class:`ExolineNak` (the byte is the error code, no checksum);
    * two bytes or more — ``payload + XOR`` → the checksum is verified and the payload returned.

    A one-byte body can only be the empty string (``0x00``) or a NAK: every non-empty value carries at
    least one payload byte plus one checksum byte, so it is at least two bytes. A fixed-width value of
    0x15, for instance, arrives as ``15 15`` (value then its own XOR), never as a bare ``15``, so it is
    never mistaken for a NAK.
    """
    if len(frame) < 2 or frame[0] != SOA or frame[-1] != EOM:
        raise ExolineFrameError(f"badly framed response: {frame.hex()}")
    body = unescape(frame[1:-1])
    if len(body) == 0:
        raise ExolineFrameError("empty response body")
    if len(body) == 1:
        if body[0] == 0x00:
            return b""  # empty string (empty payload, checksum 0)
        raise ExolineNak(body[0])
    payload, checksum = body[:-1], body[-1]
    if xor(payload) != checksum:
        raise ExolineFrameError("invalid checksum")
    return payload


def parse_write_ack(frame: bytes) -> None:
    """Validate the response to a *write*. Returns ``None`` on success, raises otherwise.

    A write response is shaped differently from a read response — three cases by unescaped body length:

    * empty body (``3d 3e``) — ACK, the write was accepted (no value is echoed back);
    * one byte ``!= 0x00`` (``3d 15 3e``, …) — NAK (a write never echoes a value, so any single
      non-zero byte is a refusal);
    * anything else (a one-byte ``0x00``, or two bytes or more) — unexpected for a write → the state is
      indeterminate and an error is raised (the caller must stop and reread).

    :func:`parse_read_response` is deliberately *not* reused here: it rejects the empty body that is a
    valid write ACK.
    """
    if len(frame) < 2 or frame[0] != SOA or frame[-1] != EOM:
        raise ExolineFrameError(f"badly framed write response: {frame.hex()}")
    body = unescape(frame[1:-1])
    if len(body) == 0:
        return  # empty ACK "3d 3e" — write accepted
    if len(body) == 1 and body[0] != 0x00:
        raise ExolineNak(body[0])
    raise ExolineFrameError(f"unexpected write response ({body.hex()}) — indeterminate state")
