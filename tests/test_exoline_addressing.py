"""Addressing encoders and the per-controller address table (synthetic data)."""

from __future__ import annotations

import pytest

from pyexoline.exoline import (
    ExolineError,
    extended_address,
    load_address_table,
    long_address,
    split_type,
)
from conftest import write_table


def test_split_type():
    assert split_type("XV") == ("X", "V")
    assert split_type("RB") == ("R", "B")
    assert split_type("$V") == ("$", "V")


def test_long_address_vpac_base60():
    # wire 100 -> (ln, 100//60=1, 100%60=40)
    assert long_address("V", 2, 100) == bytes((2, 1, 40))


def test_long_address_bpac_le16():
    assert long_address("B", 53, 0x1234) == bytes((53, 0x34, 0x12))


def test_extended_address():
    assert extended_address(7, 300) == bytes.fromhex("0007" + "2c01" + "00")


def test_load_and_resolve(tmp_path):
    p = write_table(tmp_path / "t.json", {
        "SetpointR": {"Ln": 2, "Type": "RV", "CellAddr": 5953, "wire_addr": "7a0c"},
        "IndexX": {"Ln": 2, "Type": "XV", "CellAddr": 10, "wire_addr": "0a"},
        "Label": {"Ln": 7, "Type": "$V", "CellAddr": 300, "wire_addr_ext": "00072c0100"},
    })
    table = load_address_table(p, access_version="4.7-1-03", build=80, controller="ctrl")
    assert len(table) == 3
    assert table.resolve(2, "RV", 5953) == 122 * 60 + 12  # V base-60: 0x7a,0x0c -> 7332
    assert table.resolve(2, "XV", 10) == 10
    # extended entry resolves to the LE16 wire cell 0x012c = 300
    assert table.resolve(7, "$V", 300) == 300
    assert table.resolve_checked(2, "XV", 10, "IndexX") == 10
    with pytest.raises(ExolineError):
        table.resolve_checked(2, "XV", 10, "WrongName")
    with pytest.raises(ExolineError):
        table.resolve(2, "RV", 9999)  # absent -> fail-closed


def test_load_rejects_version_build_controller_mismatch(tmp_path):
    p = write_table(tmp_path / "t.json", {"A": {"Ln": 2, "Type": "RV", "CellAddr": 1, "wire_addr": "3c"}})
    with pytest.raises(ExolineError):
        load_address_table(p, access_version="4.7-1-99", build=80, controller="ctrl")
    with pytest.raises(ExolineError):
        load_address_table(p, access_version="4.7-1-03", build=81, controller="ctrl")
    with pytest.raises(ExolineError):
        load_address_table(p, access_version="4.7-1-03", build=80, controller="other")


def test_load_rejects_raw_dict_without_meta(tmp_path):
    p = tmp_path / "raw.json"
    p.write_text('{"A": {"Ln": 2, "Type": "RV", "CellAddr": 1, "wire_addr": "3c"}}')
    with pytest.raises(ExolineError):
        load_address_table(p, access_version="4.7-1-03", build=80)


def test_load_rejects_wrong_wire_field_for_type(tmp_path):
    # Huge/String must carry wire_addr_ext, not wire_addr.
    p = write_table(tmp_path / "t.json", {"S": {"Ln": 7, "Type": "$V", "CellAddr": 1, "wire_addr": "3c"}})
    with pytest.raises(ExolineError):
        load_address_table(p, access_version="4.7-1-03", build=80, controller="ctrl")


def test_file_sha256_present(tmp_path):
    p = write_table(tmp_path / "t.json", {"A": {"Ln": 2, "Type": "RV", "CellAddr": 1, "wire_addr": "0a"}})
    table = load_address_table(p, access_version="4.7-1-03", build=80, controller="ctrl")
    assert table.file_sha256 and len(table.file_sha256) == 64
