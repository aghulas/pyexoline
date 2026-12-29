# pyexoline

An independent Python implementation of **EXOline-TCP**, the legacy binary protocol of Regin /
Systemair *Access* controllers (TCP port 26486), with an optional **EXOsocket** channel (WebSocket,
port 80). It reads and writes controller variables over a clean, transport-agnostic, asyncio API.

> **Not affiliated with, endorsed by, or supported by Regin or Systemair.** This is an independent
> interoperability implementation. "EXOline", "EXOsocket", "Regin", "Systemair" and "Access" are the
> trademarks of their respective owners and are used here only to describe what this library talks to.

## Status and scope (read this first)

This library has been developed and tested against a **Systemair Access 4.7** controller. The protocol
details it encodes are the ones confirmed on that hardware; other controllers in the Regin/Corrigo family
may differ. Treat anything beyond Access 4.7 as unverified, and contributions for other controllers are
welcome.

What is **not** in this package, because it is specific to a controller/site and not to the protocol:

- The two-byte controller address (`pla`, `ela`). You supply it per controller.
- The **wire-address table** — EXOline addresses variables by a *wire* address that does **not** equal the
  catalogue's logical `Cell/Addr` (the mapping drifts, it is not `cell // 60`). This library takes that
  table as an **external input** you provide (see below); it ships none.
- The EXOsocket **name→index** mapping — likewise derived from a specific controller/application and
  supplied by you.

No captures, backups, controller addresses, serial numbers or site data are included.

## Provenance

This is an *independent* implementation. Protocol knowledge comes from interoperability analysis —
traffic capture of the plaintext EXOline-TCP link, and analysis of the vendor's software for the parts
that cannot be observed on an encrypted link (the EXOsocket handshake and session cipher). No third-party
source code was copied.

Prior art, gratefully acknowledged (both are reverse-engineered and ship **no license**, so they are
cited for reference and **nothing was copied** from them):

- [`merbanan/EXOlink`](https://github.com/merbanan/EXOlink) — a community EXOline specification.
- [`attah/exoerl`](https://github.com/attah/exoerl) — an Erlang EXOline implementation (targets Regin
  *Corrigo* controllers; no EXOsocket).

To our knowledge this is the first Python EXOline implementation and the first open EXOsocket one.

## Install

```bash
pip install pyexoline              # EXOline-TCP core — standard library only, no dependencies
pip install "pyexoline[exosocket]" # add EXOsocket (requires websockets and cryptography)
```

Python 3.10+.

## EXOline-TCP — quick start

```python
import asyncio
from pyexoline.exoline import ExolineClient, load_address_table

async def main():
    # The wire-address table is YOUR private file (never shipped). It is bound to a controller,
    # Access version and build.
    table = load_address_table(
        "my-controller.json", access_version="4.7-1-03", build=80, controller="my-controller")

    # (pla, ela) is the controller's two-byte address, read from its config or opening frames.
    async with ExolineClient("10.0.0.5", pla=1, ela=2, table=table) as client:
        # Read by logical Cell/Addr (resolved through the table) — returns a native value:
        setpoint = await client.read("R", "V", ln=2, cell=5953)   # -> float
        # Or read directly by a known wire address, no table needed:
        value = await client.read_wire("X", "V", ln=2, wire_cell=10)  # -> int

asyncio.run(main())
```

Writing is **off by default**. Build the client with `allow_write=True` to enable it:

```python
async with ExolineClient("10.0.0.5", pla=1, ela=2, table=table, allow_write=True) as client:
    await client.write("R", "V", ln=2, cell=5994, value=21.0)
```

### Wire-address table format

The table is a private JSON file you generate for one controller. Synthetic example:

```json
{
  "meta": {
    "controller": "my-controller",
    "access_version": "4.7-1-03",
    "build": 80,
    "source_sha256": "…",
    "generated_at": "2026-01-01"
  },
  "adresses": {
    "SomeRealSetpoint":  {"Ln": 2, "Type": "RV", "CellAddr": 5953, "wire_addr": "7a0c"},
    "SomeIndexVariable": {"Ln": 2, "Type": "XV", "CellAddr": 10,   "wire_addr": "0a"},
    "SomeStringLabel":   {"Ln": 7, "Type": "$V", "CellAddr": 300,  "wire_addr_ext": "00072c0100"}
  }
}
```

Fixed types (`L`/`X`/`I`/`R`) carry `wire_addr` (the cell bytes, hex); Huge/String (`H`/`$`) carry
`wire_addr_ext` (the 5-byte extended address, hex). Every entry is checked against the encoders on load;
a missing entry raises (fail-closed — there is no `cell // 60` fallback).

### What is validated, and the write caveat

- **Reads** (including Huge and String) have been exercised on real Access 4.7 hardware.
- **Writes** — the frame builder, opcodes and table resolution are one generic path; only the *proven in
  real use* coverage differs per type/scope pair:
  - **Real / VPac (`R`,`V`)**: proven on real hardware — a full round-trip (write, read back, restore),
    with the empty `3d 3e` ACK accepted.
  - **Index / Integer / Logic VPac and all BPac pairs**: encoding confirmed **offline** byte-for-byte
    against a real configuration restore (no wrong addresses), but **not yet exercised on hardware**.
  - **Huge and String (`H`,`$`)**: writing is **refused** — the write encoding is not established.
  Writing is disabled unless you pass `allow_write=True`, and should be used within an operational
  procedure (back up first, write within an agreed window, read back to verify).

Because EXOline responses carry no address and no correlation id, the client serialises one
request/response at a time; after a timeout, cancellation or a framing error it marks the connection
unusable and you must reconnect.

## EXOsocket — quick start (optional)

```python
import asyncio
from pyexoline.exosocket import ExosocketClient, load_name_index

async def main():
    names = load_name_index("my-controller-names.json")  # your private {name: index} mapping
    async with ExosocketClient("10.0.0.5", names=names) as client:
        auth = await client.authenticate("service", "…")   # you provide the password
        if auth.ok:
            points = await client.read_by_name(["S_SomeSetpoint"])
            print(points["S_SomeSetpoint"].value)

asyncio.run(main())
```

EXOsocket is read-only unless built with `allow_write=True`. Firmware/backup/restore functions are not
implemented. Its handshake and cipher are an independent reimplementation of the vendor software's.

## License

MIT (see `LICENSE`).

## Tests

```bash
pip install "pyexoline[dev]"
pytest
```
