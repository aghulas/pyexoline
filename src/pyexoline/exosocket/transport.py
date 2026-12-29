"""Asyncio WebSocket transport for EXOsocket (sub-protocol ``EXOsocket``, port 80).

``websockets`` is imported lazily so the package imports without it; only this transport needs it.
"""

from __future__ import annotations

import asyncio

from .errors import ExosocketError

SUBPROTOCOL = "EXOsocket"


class Transport:  # Protocol-like duck type; the client only needs send/recv/close (and open on the real one).
    async def send(self, data: bytes | str, binary: bool) -> None: ...  # pragma: no cover
    async def recv(self) -> bytes | str: ...  # pragma: no cover
    async def close(self) -> None: ...  # pragma: no cover


class AsyncWSTransport:
    """Real transport over the ``websockets`` library, as close to the vendor client as possible: the
    ``EXOsocket`` sub-protocol, no compression, no automatic ping, no proxy."""

    def __init__(self, host: str, timeout: float) -> None:
        self._host = host
        self._timeout = timeout
        self._ws = None

    async def open(self) -> None:
        import websockets
        uri = f"ws://{self._host}"
        try:
            self._ws = await asyncio.wait_for(
                websockets.connect(uri, subprotocols=[SUBPROTOCOL], compression=None,
                                   ping_interval=None, max_size=None, proxy=None),
                self._timeout)
        except Exception as e:  # noqa: BLE001 — websockets raises many types; unify them
            if isinstance(e, ExosocketError):
                raise
            raise ExosocketError(f"cannot open WebSocket ({e!r})") from e

    async def send(self, data: bytes | str, binary: bool) -> None:
        if self._ws is None:
            raise ExosocketError("transport not open")
        payload: bytes | str = data if binary else (data if isinstance(data, str) else data.decode())
        try:
            await asyncio.wait_for(self._ws.send(payload), self._timeout)
        except ExosocketError:
            raise
        except Exception as e:  # noqa: BLE001
            raise ExosocketError(f"WebSocket send failed ({e!r})") from e

    async def recv(self) -> bytes | str:
        if self._ws is None:
            raise ExosocketError("transport not open")
        try:
            return await asyncio.wait_for(self._ws.recv(), self._timeout)
        except ExosocketError:
            raise
        except Exception as e:  # noqa: BLE001
            raise ExosocketError(f"WebSocket receive failed ({e!r})") from e

    async def close(self) -> None:
        if self._ws is not None:
            try:
                await self._ws.close()
            except Exception:  # noqa: BLE001
                pass
            self._ws = None
