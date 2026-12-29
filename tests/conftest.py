"""Shared test doubles. No site data: every address/value here is synthetic."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path


class FakeExolineTransport:
    """In-memory EXOline transport: returns queued response frames, records sent frames.

    ``responses`` is a list of either ``bytes`` (a frame to return) or an ``Exception`` instance (raised
    from ``recv_frame`` to simulate a transport failure)."""

    def __init__(self, responses=None):
        self.responses = list(responses or [])
        self.sent: list[bytes] = []
        self.opened = False
        self.closed = False

    async def open(self) -> None:
        self.opened = True

    async def send(self, frame: bytes) -> None:
        self.sent.append(frame)

    async def recv_frame(self) -> bytes:
        if not self.responses:
            raise AssertionError("no queued response")
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    async def close(self) -> None:
        self.closed = True


class FakeWSTransport:
    """In-memory EXOsocket transport: scripted frames. ``incoming`` is a list of bytes/str to hand back on
    ``recv``; ``sent`` records (payload, binary) tuples."""

    def __init__(self, incoming=None):
        self.incoming = list(incoming or [])
        self.sent: list[tuple[object, bool]] = []
        self.closed = False

    async def open(self) -> None:
        pass

    async def send(self, data, binary: bool) -> None:
        self.sent.append((data, binary))

    async def recv(self):
        if not self.incoming:
            raise AssertionError("no queued incoming frame")
        return self.incoming.pop(0)

    async def close(self) -> None:
        self.closed = True


def write_table(path: Path, entries: dict, *, controller="ctrl", version="4.7-1-03", build=80) -> Path:
    """Write a synthetic wire-address table file and return its path."""
    doc = {
        "meta": {"controller": controller, "access_version": version, "build": build,
                 "source_sha256": "0" * 64, "generated_at": "2026-01-01"},
        "adresses": entries,
    }
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


class LoopbackServer:
    """A tiny asyncio TCP server that, per connection, reads one EXOline request (up to an unescaped EOM)
    then sends ``response`` — optionally one byte at a time with a delay, to exercise frame reassembly."""

    def __init__(self, response: bytes, *, fragment=False, delay=0.0, per_byte_delay=0.0):
        self.response = response
        self.fragment = fragment
        self.delay = delay
        self.per_byte_delay = per_byte_delay
        self._server = None
        self.port = 0
        self._tasks: set = set()

    async def __aenter__(self):
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        # Cancel any lingering handler (e.g. a deliberate delay) so wait_closed() does not block.
        for t in list(self._tasks):
            t.cancel()
        self._server.close()
        try:
            await asyncio.wait_for(self._server.wait_closed(), 2.0)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            pass

    async def _read_one_frame(self, reader):
        out = bytearray()
        escaped = False
        while True:
            b = await reader.readexactly(1)
            o = b[0]
            out.append(o)
            if escaped:
                escaped = False
            elif o == 0x1B:
                escaped = True
            elif o == 0x3E and len(out) > 1:
                return bytes(out)

    async def _handle(self, reader, writer):
        self._tasks.add(asyncio.current_task())
        try:
            await self._read_one_frame(reader)
            if self.delay:
                await asyncio.sleep(self.delay)
            if self.fragment:
                for i in range(len(self.response)):
                    writer.write(self.response[i:i + 1])
                    await writer.drain()
                    if self.per_byte_delay:
                        await asyncio.sleep(self.per_byte_delay)
            else:
                writer.write(self.response)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.CancelledError):
            pass
        finally:
            writer.close()
            self._tasks.discard(asyncio.current_task())
