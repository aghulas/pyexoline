"""EXOline opcode tables, limited to forms attested on the wire.

Every opcode here was observed in a real traffic capture (a full controller read, and a full
configuration restore) and cross-checked against type counts. Forms that could *not* be confirmed on
the wire are deliberately absent, so the client refuses them (fail-closed) rather than guess:

* block Logic / block Integer, and the whole "local" scope: never seen on the wire;
* short-form Logic / Real (wire address < 60): no sample in the capture.

A type is a one-letter code; a scope is ``"V"`` (VPac / parameter) or ``"B"`` (BPac / block).

* ``L`` logic   (1 byte, 0/1)
* ``X`` index   (1 byte, 0..255)
* ``I`` integer (int16, little-endian)
* ``R`` real    (float32, little-endian)
* ``H`` huge    (int32, little-endian, signed)
* ``$`` string  (raw bytes, variable length)
"""

from __future__ import annotations

#: Long-form read opcodes (wire address >= 60 for VPac, and every BPac). H/$ reuse their VPac opcode
#: but with *extended* 5-byte addressing (see :mod:`.addressing`).
READ_LONG = {
    ("V", "L"): 0xB3, ("V", "X"): 0x34, ("V", "I"): 0xB5, ("V", "R"): 0xB6,
    ("V", "H"): 0xD9, ("V", "$"): 0xDA,
    ("B", "X"): 0x3D, ("B", "R"): 0xBF,
}

#: Short-form read opcodes (VPac, wire address < 60): ``op | Ln | addr(1 byte)``. Only X and I are
#: attested; L (0x86) and R (0x89) are *not* in the capture and are refused until a sample confirms them.
READ_SHORT = {"X": 0x07, "I": 0x08}

#: Long-form write ("Set") opcodes (wire address >= 60 for VPac, and every BPac).
WRITE_LONG = {
    ("V", "L"): 0x2F, ("V", "X"): 0xB0, ("V", "I"): 0x31, ("V", "R"): 0x32,
    ("B", "X"): 0xB9, ("B", "R"): 0x3B,
}

#: Short-form write opcodes (VPac, wire address < 60): ``op | Ln | addr(1 byte) | value``. Only L and X
#: are attested; I (0x83) and R (0x04) are *not* in the capture and are refused until a sample confirms.
WRITE_SHORT = {"L": 0x01, "X": 0x02}

#: Types that use the *extended* 5-byte addressing form (Huge and String, VPac only).
EXTENDED_TYPES = frozenset(("H", "$"))

#: Fixed-width types (everyone except String).
FIXED_TYPES = frozenset(("L", "X", "I", "R", "H"))
