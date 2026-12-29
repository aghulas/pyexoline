"""Request builders: short/long/extended forms, golden frames, fail-closed on unattested forms."""

from __future__ import annotations

import struct

import pytest

from pyexoline.exoline import ExolineUnestablishedFrame, build_read_request, build_write_request


def test_read_short_x():
    # VPac wire<60, X attested short op 0x07; ln=2 addr=10 -> golden
    assert build_read_request(1, 2, "V", 2, 10, "X") == bytes.fromhex("3c010207020a0c3e")


def test_read_long_r():
    # VPac wire 100 >=60 -> long op 0xb6, base60 (2,1,40)
    frame = build_read_request(1, 2, "V", 2, 100, "R")
    assert frame == bytes.fromhex("3c0102b6020128" + f"{(0x01^0x02^0xb6^0x02^0x01^0x28):02x}" + "3e")


def test_read_extended_string():
    frame = build_read_request(1, 2, "V", 7, 300, "$")
    body = bytes((1, 2, 0xDA)) + bytes.fromhex("00072c0100")
    chk = 0
    for b in body:
        chk ^= b
    assert frame == bytes((0x3C,)) + body + bytes((chk, 0x3E))


def test_read_short_l_refused():
    # L short (0x86) not attested -> refused
    with pytest.raises(ExolineUnestablishedFrame):
        build_read_request(1, 2, "V", 2, 10, "L")


def test_write_short_l_golden():
    # I_WritingSettingsInd-style: op 0x01, ln=4 addr=0 value=1
    assert build_write_request(1, 2, "V", 4, 0, "L", 1) == bytes.fromhex("3c010201040001073e")


def test_write_long_r_roundtrips_value():
    frame = build_write_request(1, 2, "V", 2, 100, "R", 21.0)
    # frame = SOM pla ela op(0x32) ln divmod value(4) xor EOM
    payload = bytes((1, 2, 0x32, 2, 1, 40)) + struct.pack("<f", 21.0)
    chk = 0
    for b in payload:
        chk ^= b
    assert frame == bytes((0x3C,)) + payload + bytes((chk, 0x3E))


def test_write_short_r_refused():
    with pytest.raises(ExolineUnestablishedFrame):
        build_write_request(1, 2, "V", 2, 10, "R", 1.0)


@pytest.mark.parametrize("letter", ["H", "$"])
def test_write_huge_string_refused(letter):
    with pytest.raises(ExolineUnestablishedFrame):
        build_write_request(1, 2, "V", 2, 100, letter, 1)
