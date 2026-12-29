"""Asyncio EXOline-TCP client: read and write single variables.

The controller is addressed by its two-byte address ``(pla, ela)`` (positional; byte0 then byte1), read
from the controller's own configuration or its session-opening frames. There is no wildcard for object
access (the only wildcard, ``00 00``, is the identity handshake), so a real address must be supplied.

EXOline responses carry **no address and no correlation id**. One request/response pair runs at a time,
serialised by a lock. After a timeout, cancellation, or a framing error the stream may be desynchronised
(a late reply would be matched to the next request), so the connection is marked unusable ("poisoned")
and must be reconnected. A clean NAK is a well-framed refusal and does **not** poison the connection.

Writing is disabled unless ``allow_write=True`` is passed explicitly.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Callable

from .addressing import AddressTable, split_type
from .codec import decode_value
from .errors import ExolineConnectionError, ExolineError, ExolineFrameError, ExolineNak
from .frame import parse_read_response, parse_write_ack
from .messages import build_read_request, build_write_request
from .transport import PORT_DEFAULT, AsyncTCPTransport, Transport


@dataclass
class ExolineClient:
    """EXOline-TCP client for one controller.

    ``transport_factory`` (tests): ``(host, port, timeout) -> Transport`` exposing
    ``open/send/recv_frame/close``. ``table`` is required for the by-logical-address :meth:`read`/:meth:`write`
    helpers; the ``*_wire`` methods take a wire address directly and need no table.
    """

    host: str
    pla: int
    ela: int
    port: int = PORT_DEFAULT
    timeout: float = 5.0
    table: AddressTable | None = None
    allow_write: bool = False
    transport_factory: Callable[[str, int, float], Transport] | None = None

    _tr: Transport | None = field(default=None, init=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False)
    _poisoned: bool = field(default=False, init=False)

    async def connect(self) -> None:
        self._tr = (self.transport_factory or AsyncTCPTransport)(self.host, self.port, self.timeout)
        await self._tr.open()
        self._poisoned = False

    async def close(self) -> None:
        if self._tr is not None:
            try:
                await self._tr.close()
            finally:
                self._tr = None

    async def __aenter__(self) -> "ExolineClient":
        await self.connect()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()

    async def _exchange(self, request: bytes) -> bytes:
        """Send a request and return the raw response frame, serialised and poison-guarded."""
        if self._poisoned:
            raise ExolineConnectionError("connection unusable after an earlier error — reconnect")
        if self._tr is None:
            raise ExolineConnectionError("client not connected")
        async with self._lock:
            try:
                await self._tr.send(request)
                return await self._tr.recv_frame()
            except asyncio.CancelledError:
                self._poisoned = True  # request may have been sent; stream position now unknown
                raise
            except (ExolineConnectionError, OSError):
                self._poisoned = True
                raise

    # -- read --------------------------------------------------------------------------------------------

    async def read_wire(self, letter: str, scope: str, ln: int, wire_cell: int) -> float | int | bool | str:
        """Read one variable at a known *wire* address and return its native value."""
        request = build_read_request(self.pla, self.ela, scope, ln, wire_cell, letter)
        frame = await self._exchange(request)
        try:
            payload = parse_read_response(frame)  # raises ExolineNak on a refusal (does not poison)
        except ExolineFrameError:
            self._poisoned = True  # malformed frame: the stream is suspect
            raise
        return decode_value(letter, payload)

    async def read(self, letter: str, scope: str, ln: int, cell: int) -> float | int | bool | str:
        """Read one variable by its *logical* ``Cell/Addr``, resolving the wire address through :attr:`table`."""
        wire = self._resolve(letter, scope, ln, cell)
        return await self.read_wire(letter, scope, ln, wire)

    # -- write -------------------------------------------------------------------------------------------

    async def write_wire(self, scope: str, ln: int, wire_cell: int, letter: str, value: object) -> None:
        """Write one variable at a known *wire* address. Returns on a confirmed ACK; raises
        :class:`ExolineNak` on a refusal (the connection stays usable) or an error otherwise."""
        if not self.allow_write:
            raise ExolineError("writing is disabled on this client (allow_write=False)")
        request = build_write_request(self.pla, self.ela, scope, ln, wire_cell, letter, value)
        frame = await self._exchange(request)
        try:
            parse_write_ack(frame)  # None on ACK; ExolineNak on refusal; ExolineFrameError if malformed
        except ExolineNak:
            raise  # clean refusal — connection unchanged
        except ExolineFrameError:
            self._poisoned = True  # unexpected/malformed write response: stream suspect
            raise

    async def write(self, letter: str, scope: str, ln: int, cell: int, value: object) -> None:
        """Write one variable by its *logical* ``Cell/Addr``, resolving the wire address through :attr:`table`."""
        wire = self._resolve(letter, scope, ln, cell)
        await self.write_wire(scope, ln, wire, letter, value)

    # -- helpers -----------------------------------------------------------------------------------------

    def _resolve(self, letter: str, scope: str, ln: int, cell: int) -> int:
        if self.table is None:
            raise ExolineError(
                "no address table: reading/writing by logical Cell/Addr needs a table (no cell//60 fallback). "
                "Supply one via the `table` field (see AddressTable / load_address_table), or use the *_wire "
                "methods with a known wire address.")
        type_ = f"{letter}{'B' if scope == 'B' else 'V'}"
        return self.table.resolve(ln, type_, cell)


def letter_scope(type_: str) -> tuple[str, str]:
    """Re-export of :func:`~pyexoline.exoline.addressing.split_type` for convenience."""
    return split_type(type_)
