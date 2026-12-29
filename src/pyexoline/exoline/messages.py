"""Build EXOline read/write request frames from a wire address, choosing short/long/extended form.

``wire_cell`` is always the *wire* address (resolved by :class:`~pyexoline.exoline.addressing.AddressTable`),
never a logical ``Cell/Addr``: the short/long choice follows the wire address.
"""

from __future__ import annotations

from . import opcodes
from .addressing import extended_address, long_address
from .codec import encode_value
from .errors import ExolineError, ExolineUnestablishedFrame
from .frame import build_request


def build_read_request(pla: int, ela: int, scope: str, ln: int, wire_cell: int, letter: str) -> bytes:
    """Build a read request for one variable at ``wire_cell``.

    * Huge/String (``H``/``$``, VPac): extended 5-byte address after the opcode.
    * VPac, ``wire_cell < 60``: short form (attested for X/I only; L/R refused).
    * otherwise: long-form opcode + base-60 (VPac) or 16-bit (BPac) address.
    """
    if letter in opcodes.EXTENDED_TYPES:
        if scope != "V":
            raise ExolineError(f"extended read (Huge/String) outside VPac scope: {scope!r}")
        opcode = opcodes.READ_LONG.get((scope, letter))
        if opcode is None:
            raise ExolineError(f"no read opcode for (scope={scope!r}, type={letter!r})")
        return build_request(pla, ela, opcode, extended_address(ln, wire_cell))
    if scope == "V" and wire_cell < 60:
        opcode = opcodes.READ_SHORT.get(letter)
        if opcode is None:
            raise ExolineUnestablishedFrame(
                f"short-form read not attested for type {letter} (no sample at wire address < 60): refused")
        if not 0 <= ln <= 255:
            raise ExolineError(f"Ln out of range for short read: {ln}")
        return build_request(pla, ela, opcode, bytes((ln & 0xFF, wire_cell & 0xFF)))
    opcode = opcodes.READ_LONG.get((scope, letter))
    if opcode is None:
        raise ExolineError(f"no read opcode for (scope={scope!r}, type={letter!r})")
    return build_request(pla, ela, opcode, long_address(scope, ln, wire_cell))


def build_write_request(pla: int, ela: int, scope: str, ln: int, wire_cell: int, letter: str,
                        value: object) -> bytes:
    """Build a write request for one variable at ``wire_cell``.

    Huge/String are refused (no established write encoding). Short form is attested for L/X only; I/R short
    are refused. The value is encoded little-endian by :func:`~pyexoline.exoline.codec.encode_value`.
    """
    val = encode_value(letter, value)  # raises for Huge/String
    if scope == "V" and wire_cell < 60:
        opcode = opcodes.WRITE_SHORT.get(letter)
        if opcode is None:
            raise ExolineUnestablishedFrame(
                f"short-form write not attested for type {letter} (no sample at wire address < 60): refused")
        if not 0 <= wire_cell < 60 or not 0 <= ln <= 255:
            raise ExolineError(f"short address out of range (ln={ln}, wire={wire_cell})")
        return build_request(pla, ela, opcode, bytes((ln & 0xFF, wire_cell & 0xFF)) + val)
    opcode = opcodes.WRITE_LONG.get((scope, letter))
    if opcode is None:
        raise ExolineUnestablishedFrame(f"no write opcode established for (scope={scope!r}, type={letter!r})")
    return build_request(pla, ela, opcode, long_address(scope, ln, wire_cell) + val)
