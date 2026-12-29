"""EXOline client: fake-transport behaviour + real asyncio loopback (fragmentation, timeout, cancel, concurrency)."""

from __future__ import annotations

import asyncio

import pytest

from pyexoline.exoline import (
    AsyncTCPTransport,
    ExolineClient,
    ExolineConnectionError,
    ExolineError,
    ExolineNak,
    build_read_request,
)
from conftest import FakeExolineTransport, LoopbackServer, write_table

# A read response for an Index value 0x29 (value + checksum).
RESP_INDEX_41 = bytes.fromhex("3d29293e")
RESP_NAK = bytes.fromhex("3d153e")
ACK_EMPTY = bytes.fromhex("3d3e")


def client_with(responses, **kw):
    fake = FakeExolineTransport(responses)
    c = ExolineClient("h", pla=1, ela=2, transport_factory=lambda h, p, t: fake, **kw)
    return c, fake


async def test_read_wire_decodes_value():
    c, fake = client_with([RESP_INDEX_41])
    async with c:
        assert await c.read_wire("X", "V", 2, 10) == 41
    # the request that went out is the attested short form
    assert fake.sent[0] == build_read_request(1, 2, "V", 2, 10, "X")


async def test_read_nak_does_not_poison():
    c, fake = client_with([RESP_NAK, RESP_INDEX_41])
    async with c:
        with pytest.raises(ExolineNak):
            await c.read_wire("X", "V", 2, 10)
        # connection still usable after a clean NAK
        assert await c.read_wire("X", "V", 2, 10) == 41


async def test_transport_error_poisons_connection():
    c, fake = client_with([ExolineConnectionError("boom"), RESP_INDEX_41])
    async with c:
        with pytest.raises(ExolineConnectionError):
            await c.read_wire("X", "V", 2, 10)
        with pytest.raises(ExolineConnectionError):  # poisoned: refuses before touching the transport
            await c.read_wire("X", "V", 2, 10)


async def test_write_requires_allow_write():
    c, _ = client_with([ACK_EMPTY])
    async with c:
        with pytest.raises(ExolineError):
            await c.write_wire("V", 2, 100, "R", 21.0)


async def test_write_ack_ok_and_nak():
    c, fake = client_with([ACK_EMPTY, RESP_NAK], allow_write=True)
    async with c:
        await c.write_wire("V", 2, 100, "R", 21.0)  # empty ACK -> success
        with pytest.raises(ExolineNak):
            await c.write_wire("V", 2, 100, "R", 22.0)  # NAK refusal, no poison


async def test_read_by_logical_cell_uses_table(tmp_path):
    p = write_table(tmp_path / "t.json", {"IndexX": {"Ln": 2, "Type": "XV", "CellAddr": 10, "wire_addr": "0a"}})
    from pyexoline.exoline import load_address_table
    table = load_address_table(p, access_version="4.7-1-03", build=80, controller="ctrl")
    c, _ = client_with([RESP_INDEX_41])
    c.table = table
    async with c:
        assert await c.read("X", "V", 2, 10) == 41


async def test_read_without_table_refused():
    c, _ = client_with([RESP_INDEX_41])
    async with c:
        with pytest.raises(ExolineError):
            await c.read("X", "V", 2, 10)  # no table -> fail-closed, no cell//60 fallback


# --- real asyncio loopback ---------------------------------------------------------------------------

async def test_loopback_reassembles_fragmented_frame():
    async with LoopbackServer(RESP_INDEX_41, fragment=True, per_byte_delay=0.005) as srv:
        c = ExolineClient("127.0.0.1", pla=1, ela=2, port=srv.port, timeout=2.0,
                          transport_factory=AsyncTCPTransport)
        async with c:
            assert await c.read_wire("X", "V", 2, 10) == 41


async def test_loopback_timeout_poisons():
    # Server reads the request but never replies -> client read times out.
    async with LoopbackServer(RESP_INDEX_41, delay=5.0) as srv:
        c = ExolineClient("127.0.0.1", pla=1, ela=2, port=srv.port, timeout=0.3,
                          transport_factory=AsyncTCPTransport)
        async with c:
            with pytest.raises(ExolineConnectionError):
                await c.read_wire("X", "V", 2, 10)
            with pytest.raises(ExolineConnectionError):
                await c.read_wire("X", "V", 2, 10)  # poisoned


async def test_loopback_cancellation_poisons():
    async with LoopbackServer(RESP_INDEX_41, delay=5.0) as srv:
        c = ExolineClient("127.0.0.1", pla=1, ela=2, port=srv.port, timeout=10.0,
                          transport_factory=AsyncTCPTransport)
        async with c:
            task = asyncio.ensure_future(c.read_wire("X", "V", 2, 10))
            await asyncio.sleep(0.1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            with pytest.raises(ExolineConnectionError):
                await c.read_wire("X", "V", 2, 10)  # poisoned after cancel


async def test_loopback_concurrent_reads_are_serialised():
    # Each connection answers one request; the lock must serialise two concurrent reads on ONE client.
    # The loopback server answers one frame per connection, so we drive two reads against a server that
    # replies per request on the same connection.
    class TwoAnswerServer(LoopbackServer):
        async def _handle(self, reader, writer):
            self._tasks.add(asyncio.current_task())
            try:
                for _ in range(2):
                    await self._read_one_frame(reader)
                    writer.write(self.response)
                    await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError, asyncio.CancelledError):
                pass
            finally:
                writer.close()
                self._tasks.discard(asyncio.current_task())

    async with TwoAnswerServer(RESP_INDEX_41) as srv:
        c = ExolineClient("127.0.0.1", pla=1, ela=2, port=srv.port, timeout=2.0,
                          transport_factory=AsyncTCPTransport)
        async with c:
            a, b = await asyncio.gather(c.read_wire("X", "V", 2, 10), c.read_wire("X", "V", 2, 11))
            assert a == 41 and b == 41
