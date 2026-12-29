"""EXOline addressing: wire-address encoders and the per-controller address table.

The logical ``Cell/Addr`` of a catalogue entry is **not** the wire address: a controller resolves each
variable through a private address book, and the mapping drifts (it is not ``cell // 60``). This library
therefore never computes a wire address from a logical one. Instead it takes a **table**, supplied by
the operator, that maps ``(Ln, Type, logical Cell/Addr) -> wire address`` for one controller.

The table is **site/application data** (it is derived from a specific controller's application structure):
it is never shipped with this library and must never be committed to a public repository. The format and
its validation live here so that such a private file can be loaded and checked, but no table is bundled.

A wire address, once known, is encoded as:

* VPac, wire < 60  → short form (1 address byte), handled by the client/frame builder;
* VPac, wire >= 60 → long form ``Ln | wire//60 | wire%60`` (base-60);
* BPac             → ``Ln | wire & 0xFF | wire >> 8`` (16-bit little-endian);
* Huge / String    → extended 5-byte form ``00 | Ln | wire(LE16) | 00``.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .errors import ExolineError


def split_type(type_: str) -> tuple[str, str]:
    """Catalogue ``Type`` (two chars) → ``(letter, scope)``. ``"XV"``→``("X","V")``, ``"RB"``→``("R","B")``,
    ``"$V"``→``("$","V")``. Scope is ``"B"`` only when the second char is ``"B"``, else ``"V"``."""
    letter = type_[0]
    scope = "B" if type_[1:2] == "B" else "V"
    return letter, scope


def long_address(scope: str, ln: int, wire_cell: int) -> bytes:
    """Encode a wire address in *long* form. For VPac this is base-60 ``(wire//60, wire%60)``; for BPac it
    is 16-bit little-endian. Used for VPac wire >= 60 and for every BPac."""
    if scope == "V":
        if not 0 <= wire_cell <= 15299:
            raise ExolineError(f"VPac wire cell out of range: {wire_cell}")
        return bytes((ln & 0xFF, (wire_cell // 60) & 0xFF, (wire_cell % 60) & 0xFF))
    if scope == "B":
        if not 0 <= wire_cell <= 0xFFFF:
            raise ExolineError(f"BPac wire cell out of range: {wire_cell}")
        return bytes((ln & 0xFF, wire_cell & 0xFF, (wire_cell >> 8) & 0xFF))
    raise ExolineError(f"unknown scope: {scope!r}")


def extended_address(ln: int, wire_cell: int) -> bytes:
    """Encode the *extended* 5-byte address used by Huge/String reads: ``00 | Ln | wire(LE16) | 00``."""
    if not 0 <= ln <= 255 or not 0 <= wire_cell <= 0xFFFF:
        raise ExolineError(f"extended address out of range (Ln={ln}, wire={wire_cell})")
    return bytes((0, ln & 0xFF, wire_cell & 0xFF, (wire_cell >> 8) & 0xFF, 0))


def _wire_cell_from_bytes(scope: str, w: bytes) -> int:
    """Decode fixed-type wire-address bytes to an integer, and verify our encoders reproduce them exactly
    (a loading invariant: the table must only hold addresses this library can re-encode)."""
    if scope == "V":
        cell = w[0] if len(w) == 1 else w[0] * 60 + w[1]
        reencoded = bytes((w[0],)) if (len(w) == 1 and w[0] < 60) else bytes((cell // 60, cell % 60))
    elif scope == "B":
        if len(w) != 2:
            raise ExolineError(f"BPac wire address: 2 bytes expected, got {len(w)}")
        cell = w[0] | (w[1] << 8)
        reencoded = bytes((cell & 0xFF, (cell >> 8) & 0xFF))
    else:
        raise ExolineError(f"unknown scope for wire address: {scope!r}")
    if reencoded != w:
        raise ExolineError(
            f"inconsistent wire address (scope {scope}, wire {w.hex()}): re-encodes to {reencoded.hex()} "
            "— table not consistent with the encoders (fail-closed)")
    return cell


def _wire_cell_ext_from_bytes(ln: int, w: bytes) -> int:
    """Decode an extended (Huge/String) 5-byte wire address, verifying the exact ``00|Ln|LE16|00`` shape."""
    if len(w) != 5 or w[0] != 0 or w[1] != (ln & 0xFF) or w[4] != 0:
        raise ExolineError(
            f"extended wire address not conformant (Ln {ln}, wire {w.hex()}): expected 00|Ln|LE16|00 "
            "— table not consistent (fail-closed)")
    return w[2] | (w[3] << 8)


@dataclass
class AddressTable:
    """Per-controller address book: resolves ``(Ln, Type, logical Cell/Addr) -> wire address``.

    This is the single resolution point for both reads and writes. Fail-closed: a missing entry raises;
    there is never a ``cell // 60`` fallback. Load one with :func:`load_address_table`.
    """

    controller: str | None
    access_version: str | None
    build: int | None
    source_sha256: str | None  #: declared fingerprint of the source (informational, from the file's meta)
    file_sha256: str | None  #: fingerprint of the bytes actually loaded (detects any edit; bind to a token)
    _by_key: dict[tuple[int, str, int], tuple[int, str]]

    def __len__(self) -> int:
        return len(self._by_key)

    def resolve(self, ln: int, type_: str, cell: int) -> int:
        """``(Ln, Type, logical Cell/Addr) -> wire address``. Raises :class:`ExolineError` if absent."""
        v = self._by_key.get((int(ln), type_, int(cell)))
        if v is None:
            raise ExolineError(
                f"wire address absent from table for (Ln={ln}, Type={type_}, Cell/Addr={cell}): refused "
                "(fail-closed, no cell//60 fallback).")
        return v[0]

    def resolve_checked(self, ln: int, type_: str, cell: int, name: str) -> int:
        """Like :meth:`resolve`, but also verifies the table maps this address to ``name`` (guards against a
        catalogue and a table that have drifted out of alignment)."""
        self.resolve(ln, type_, cell)
        wire, table_name = self._by_key[(int(ln), type_, int(cell))]
        if table_name != name:
            raise ExolineError(
                f"table and catalogue misaligned for (Ln={ln}, Type={type_}, Cell/Addr={cell}): "
                f"table={table_name!r} != catalogue={name!r} (fail-closed).")
        return wire


def load_address_table(path: str | Path, *, access_version: str, build: int,
                       controller: str | None = None) -> AddressTable:
    """Load and *bind* a per-controller address table from a JSON file.

    The file must have the shape::

        {"meta": {"controller", "access_version", "build", "source_sha256", "generated_at"},
         "adresses": {"<Name>": {"Ln": 2, "Type": "RV", "CellAddr": 7323, "wire_addr": "7a0c"}}}

    Fixed types (L/X/I/R) carry ``wire_addr`` (the cell bytes, hex). Huge/String carry ``wire_addr_ext``
    (the 5-byte extended address, hex). A raw dict without ``meta`` is refused, and the load fails if the
    meta's ``access_version`` / ``build`` / ``controller`` do not match the target (wire addresses depend
    on the application version and build). Every entry is checked against the encoders on load.
    """
    data_bytes = Path(path).expanduser().read_bytes()
    file_sha256 = hashlib.sha256(data_bytes).hexdigest()
    data = json.loads(data_bytes.decode("utf-8"))
    if not isinstance(data, dict) or "meta" not in data or "adresses" not in data:
        raise ExolineError(
            f"address table {path}: expected {{meta, adresses}} — a raw file without meta is refused "
            "(the table must be bound to a controller + version + build).")
    meta, entries = data["meta"], data["adresses"]
    mv, mb, mc = meta.get("access_version"), meta.get("build"), meta.get("controller", meta.get("centrale"))
    if mv != access_version:
        raise ExolineError(
            f"address table for a different Access version ({mv}) than the target ({access_version}): refused.")
    if mb is None or int(mb) != int(build):
        raise ExolineError(f"address table for a different build ({mb}) than the target ({build}): refused.")
    if controller is not None and mc != controller:
        raise ExolineError(
            f"address table for a different controller ({mc!r}) than the target ({controller!r}): refused.")
    by_key: dict[tuple[int, str, int], tuple[int, str]] = {}
    for name, e in entries.items():
        type_ = e["Type"]
        letter, scope = split_type(type_)
        has_fixed = "wire_addr" in e
        has_ext = "wire_addr_ext" in e
        if has_fixed and has_ext:
            raise ExolineError(f"entry {name!r}: has both wire_addr and wire_addr_ext — ambiguous, refused.")
        if letter in ("H", "$"):
            if has_fixed:
                raise ExolineError(
                    f"entry {name!r} ({type_}) Huge/String: has wire_addr (fixed-type field) instead of "
                    "wire_addr_ext — refused.")
            if not has_ext:
                continue  # not wired: resolve() will raise "absent" (no guessing)
            if scope != "V":
                raise ExolineError(f"entry {name!r}: Huge/String outside VPac scope not supported ({type_}).")
            wire = _wire_cell_ext_from_bytes(int(e["Ln"]), bytes.fromhex(e["wire_addr_ext"]))
        else:
            if has_ext:
                raise ExolineError(
                    f"entry {name!r} ({type_}): has wire_addr_ext (reserved for Huge/String) instead of "
                    "wire_addr — refused.")
            if not has_fixed:
                raise ExolineError(f"entry {name!r} ({type_}): missing wire_addr field — refused.")
            wire = _wire_cell_from_bytes(scope, bytes.fromhex(e["wire_addr"]))
        by_key[(int(e["Ln"]), type_, int(e["CellAddr"]))] = (wire, name)
    return AddressTable(controller=mc, access_version=mv, build=int(mb),
                        source_sha256=meta.get("source_sha256"), file_sha256=file_sha256, _by_key=by_key)
