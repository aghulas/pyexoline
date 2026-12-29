"""Asyncio TCP transport for EXOline (port 26486), and the injectable transport protocol.

Reads one frame at a time, up to the first *unescaped* ``EOM`` (an ``ESC`` protects a body byte that
happens to equal ``0x3E``). Standard-library only; no third-party dependency.
"""

from __future__ import annotations

import asyncio
from typing import Protocol

from .errors import ExolineConnectionError
from .frame import EOM, ESC

PORT_DEFAULT = 26486  #: exoline-tcp (IANA)


class Transport(Protocol):
    """Minimal byte-frame transport (injectable for tests)."""

    async def open(self) -> None: ...
    async def send(self, frame: bytes) -> None: ...
    async def recv_frame(self) -> bytes: ...
    async def close(self) -> None: ...


class AsyncTCPTransport:
    """Real transport over an asyncio TCP connection. One connection, no reconnection loop."""

    def __init__(self, host: str, port: int, timeout: float) -> None:
        self._host = host
        self._port = port
        self._timeout = timeout
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None

    async def open(self) -> None:
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self._host, self._port), self._timeout)
        except (OSError, asyncio.TimeoutError) as e:
            raise ExolineConnectionError(
                f"cannot connect to EXOline ({self._host}:{self._port}: {e})") from e

    async def send(self, frame: bytes) -> None:
        if self._writer is None:
            raise ExolineConnectionError("transport not open")
        try:
            self._writer.write(frame)
            await asyncio.wait_for(self._writer.drain(), self._timeout)
        except (OSError, asyncio.TimeoutError) as e:
            raise ExolineConnectionError(f"EXOline send failed ({e})") from e

    async def recv_frame(self) -> bytes:
        if self._reader is None:
            raise ExolineConnectionError("transport not open")
        try:
            return await asyncio.wait_for(self._read_frame(), self._timeout)
        except asyncio.TimeoutError as e:
            raise ExolineConnectionError("EXOline receive timed out") from e
        except (OSError, asyncio.IncompleteReadError) as e:
            raise ExolineConnectionError(f"EXOline receive failed ({e})") from e

    async def _read_frame(self) -> bytes:
        assert self._reader is not None
        out = bytearray()
        escaped = False
        while True:
            b = await self._reader.readexactly(1)
            o = b[0]
            out.append(o)
            if escaped:
                escaped = False
            elif o == ESC:
                escaped = True
            elif o == EOM and len(out) > 1:
                return bytes(out)

    async def close(self) -> None:
        if self._writer is not None:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except (OSError, asyncio.TimeoutError):
                pass
            finally:
                self._reader = None
                self._writer = None
