"""Framing: checksum, byte-stuffing, request build, response/ack parsing. Synthetic addresses only."""

from __future__ import annotations

import pytest

from pyexoline.exoline import (
    EOM,
    ESC,
    ExolineFrameError,
    ExolineNak,
    build_request,
    escape,
    parse_read_response,
    parse_write_ack,
    unescape,
    xor,
)


def test_xor():
    assert xor(b"") == 0
    assert xor(b"\x01\x02\x34\x02\x0a") == 0x3F


@pytest.mark.parametrize("raw", [b"", b"\x00", bytes(range(256)), b"\x1b\x3c\x3d\x3e\x1b"])
def test_escape_unescape_roundtrip(raw):
    assert unescape(escape(raw)) == raw


def test_escape_targets_only_special_bytes():
    # 0x3e (EOM) -> 1b c1 ; 0x3d (SOA) -> 1b c2 ; an ordinary byte is untouched.
    assert escape(b"\x3e") == b"\x1b\xc1"
    assert escape(b"\x3d") == b"\x1b\xc2"
    assert escape(b"\x41") == b"\x41"


def test_unescape_dangling_escape():
    with pytest.raises(ExolineFrameError):
        unescape(b"\x41\x1b")


def test_build_request_golden_simple():
    # pla=1 ela=2 op=0x07 params=02 0a  -> checksum 0x0c, no escaping needed
    assert build_request(1, 2, 0x07, b"\x02\x0a") == bytes.fromhex("3c010207020a0c3e")


def test_build_request_golden_with_escaping():
    # pla=1 ela=2 op=0x3e (==EOM) -> payload 01 02 3e, xor=0x3d(==SOA); both 3e and 3d get escaped in body
    assert build_request(1, 2, 0x3E, b"") == bytes.fromhex("3c01021bc11bc23e")
    assert EOM == 0x3E and ESC == 0x1B  # sanity


def test_parse_read_value_two_bytes():
    # body = value 0x29 + checksum 0x29
    assert parse_read_response(bytes.fromhex("3d29293e")) == b"\x29"


def test_parse_read_empty_string():
    assert parse_read_response(bytes.fromhex("3d003e")) == b""


def test_parse_read_nak_not_a_code_allowlist():
    # Any single non-zero byte is a NAK, including codes never in any published list.
    for code in (0x15, 0x29, 0x01, 0x77):
        with pytest.raises(ExolineNak) as e:
            parse_read_response(bytes((0x3D, code, 0x3E)))
        assert e.value.code == code


def test_parse_read_value_0x15_is_not_a_nak():
    # A fixed-width value 0x15 arrives as "15 15" (value + its own XOR), never bare -> not a NAK.
    assert parse_read_response(bytes.fromhex("3d15153e")) == b"\x15"


def test_parse_read_bad_checksum():
    with pytest.raises(ExolineFrameError):
        parse_read_response(bytes.fromhex("3d292a3e"))


def test_parse_read_bad_framing():
    with pytest.raises(ExolineFrameError):
        parse_read_response(bytes.fromhex("3c29293e"))  # starts with SOM, not SOA


def test_parse_read_value_with_escaped_byte():
    # value byte 0x3e, checksum 0x3e -> body "3e 3e" escaped as "1b c1 1b c1"
    assert parse_read_response(bytes.fromhex("3d1bc11bc13e")) == b"\x3e"


def test_parse_write_ack_empty():
    assert parse_write_ack(bytes.fromhex("3d3e")) is None


def test_parse_write_ack_nak():
    with pytest.raises(ExolineNak) as e:
        parse_write_ack(bytes.fromhex("3d153e"))
    assert e.value.code == 0x15


def test_parse_write_ack_unexpected_body():
    with pytest.raises(ExolineFrameError):
        parse_write_ack(bytes.fromhex("3d29293e"))  # 2-byte body is unexpected for a write
