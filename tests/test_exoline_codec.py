"""Value encode/decode: native types in and out; Huge/String writes refused."""

from __future__ import annotations

import struct

import pytest

from pyexoline.exoline import (
    ExolineError,
    ExolineFrameError,
    ExolineUnestablishedFrame,
    decode_value,
    encode_value,
)


def test_decode_real():
    assert decode_value("R", struct.pack("<f", 21.0)) == pytest.approx(21.0)


def test_decode_integer_signed():
    assert decode_value("I", struct.pack("<h", -5)) == -5


def test_decode_logic_bool():
    assert decode_value("L", b"\x01") is True
    assert decode_value("L", b"\x00") is False
    with pytest.raises(ExolineFrameError):
        decode_value("L", b"\x02")


def test_decode_index():
    assert decode_value("X", b"\x29") == 41
    with pytest.raises(ExolineFrameError):
        decode_value("X", b"\x29\x00")  # strict 1 byte


def test_decode_huge_signed_int32():
    assert decode_value("H", struct.pack("<i", 47808)) == 47808
    assert decode_value("H", struct.pack("<i", -3)) == -3


def test_decode_string_cp850_and_nul_refused():
    assert decode_value("$", b"Controlapplication") == "Controlapplication"
    with pytest.raises(ExolineFrameError):
        decode_value("$", b"ab\x00c")


def test_encode_real():
    assert encode_value("R", 21.0) == struct.pack("<f", 21.0)
    with pytest.raises(ExolineError):
        encode_value("R", float("nan"))
    with pytest.raises(ExolineError):
        encode_value("R", float("inf"))


def test_encode_index_range():
    assert encode_value("X", 2) == b"\x02"
    with pytest.raises(ExolineError):
        encode_value("X", 256)
    with pytest.raises(ExolineError):
        encode_value("X", 1.5)


def test_encode_integer_range():
    assert encode_value("I", -5) == struct.pack("<h", -5)
    with pytest.raises(ExolineError):
        encode_value("I", 40000)


def test_encode_logic():
    assert encode_value("L", True) == b"\x01"
    assert encode_value("L", 0) == b"\x00"
    assert encode_value("L", "on") == b"\x01"
    with pytest.raises(ExolineError):
        encode_value("L", "maybe")


@pytest.mark.parametrize("letter", ["H", "$"])
def test_encode_huge_string_refused(letter):
    with pytest.raises(ExolineUnestablishedFrame):
        encode_value(letter, 1)
