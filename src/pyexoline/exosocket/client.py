"""Asyncio EXOsocket client (read-only by default; optional point writes).

EXOsocket is the WebSocket channel (sub-protocol ``EXOsocket``, port 80) used by the vendor's PC tool and
the controller's embedded web page. This is an independent reimplementation of its handshake, challenge-
response login and AES-PCBC session cipher, for interoperability.

By default the client is read-only: a guard on the single send path refuses any method other than
``versionOffer``, ``getChallenge``, ``authenticate``, ``identity``, ``read`` and ``ping``. Point writes
(``write``/``indexedPoints``) are emitted only when the client is built with ``allow_write=True``.
Firmware/backup/restore functions are **not** implemented here.

The PCBC send and receive states are never reset mid-session: every frame must be decrypted in order,
including ones that are ignored, or the stream desynchronises.
"""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping

from .crypto import PCBC, challenge_response
from .errors import ExosocketError, ExosocketReadOnly, ExosocketUnknownName, ExosocketWriteForbidden
from .transport import AsyncWSTransport, Transport

VERSION = 1
BLOCK = 16

CAP_FIRMWARE = 1
CAP_BACKUP = 2
CAP_WIFI = 4
CAP_TEMP_USER = 8

#: Methods always allowed (read-only). Everything else is refused unless specifically armed.
ALLOWED_METHODS = frozenset({"versionOffer", "getChallenge", "authenticate", "identity", "read", "ping"})
WRITE_METHOD = "write"


@dataclass
class Capabilities:
    firmware: bool
    backup: bool
    wifi: bool
    temporary_user: bool

    @classmethod
    def from_mask(cls, mask: int) -> "Capabilities":
        return cls(bool(mask & CAP_FIRMWARE), bool(mask & CAP_BACKUP),
                   bool(mask & CAP_WIFI), bool(mask & CAP_TEMP_USER))


@dataclass
class Authentication:
    ok: bool
    session_level: int | None = None
    password_change_required: bool = False  # userLimited: default password must be changed
    detail: str = ""


@dataclass
class ReadPoint:
    index: int
    value: object | None
    error: int | None  # controller error code (None if the read succeeded)

    @property
    def ok(self) -> bool:
        return self.error is None


@dataclass
class WritePoint:
    """Result of writing one point (``writeResult`` acknowledgement).

    ``error`` is ``None`` only when the controller confirmed the write (``error`` key present and null);
    otherwise it is the returned code, or a string describing a missing/malformed ack (fail-closed: never a
    default success)."""
    index: int
    requested_value: object
    error: object | None

    @property
    def ok(self) -> bool:
        return self.error is None


@dataclass
class ExosocketClient:
    """EXOsocket client for one controller.

    ``transport_factory`` (tests): ``(host, timeout) -> Transport`` (with an ``open`` coroutine on the real
    transport, awaited by :meth:`connect`). ``rand`` supplies random bytes (nonces, IV, pad), injectable for
    deterministic exchanges. ``names`` is an optional ``{name: index}`` mapping enabling the by-name helpers.
    """

    host: str
    timeout: float = 20.0
    transport_factory: Callable[[str, float], Transport] | None = None
    rand: Callable[[int], bytes] = os.urandom
    names: Mapping[str, int] | None = None
    #: Arms the ``write`` method. False by default: the client stays strictly read-only.
    allow_write: bool = False

    capabilities: Capabilities | None = field(default=None, init=False)
    version_ack: dict = field(default_factory=dict, init=False)
    encrypted: bool = field(default=False, init=False)

    _tr: Transport | None = field(default=None, init=False)
    _pcbc_send: PCBC | None = field(default=None, init=False)
    _pcbc_recv: PCBC | None = field(default=None, init=False)
    _context: int = field(default=0, init=False)

    # -- low level ---------------------------------------------------------------------------------------

    async def _emit(self, method: str, message: dict) -> None:
        if method == WRITE_METHOD:
            if not self.allow_write:
                raise ExosocketWriteForbidden("writing not armed on this client (allow_write=False)")
        elif method not in ALLOWED_METHODS:
            raise ExosocketReadOnly(f"method {method!r} refused (EXOsocket client is read-only)")
        if self._tr is None:
            raise ExosocketError("client not connected")
        raw = json.dumps(message, separators=(",", ":")).encode("utf-8")
        if self.encrypted:
            assert self._pcbc_send is not None
            await self._tr.send(self._pcbc_send.encrypt(raw), binary=True)
        else:
            await self._tr.send(raw.decode("utf-8"), binary=False)

    async def _recv_json(self) -> dict:
        assert self._tr is not None
        data = await self._tr.recv()
        if self.encrypted:
            assert self._pcbc_recv is not None
            octets = data if isinstance(data, (bytes, bytearray)) else data.encode("utf-8")
            text = self._pcbc_recv.decrypt(bytes(octets)).decode("utf-8")
        else:
            text = data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data
        try:
            return json.loads(text)
        except json.JSONDecodeError as e:
            raise ExosocketError(f"unreadable response: {text!r}") from e

    def _next_context(self) -> int:
        self._context = (self._context + 1) & 0x7FFFFFFF
        return self._context

    # -- lifecycle ---------------------------------------------------------------------------------------

    async def connect(self) -> Capabilities:
        """Open the WebSocket and run the ``versionOffer``/``versionAck`` handshake."""
        if self.transport_factory is not None:
            self._tr = self.transport_factory(self.host, self.timeout)
            opener = getattr(self._tr, "open", None)
            if opener is not None:
                await opener()
        else:
            tr = AsyncWSTransport(self.host, self.timeout)
            await tr.open()
            self._tr = tr
        self._context = int.from_bytes(self.rand(2), "big")
        await self._emit("versionOffer", {
            "method": "versionOffer",
            "params": {"version": VERSION, "featureLevel": 0, "capabilities": 0},
        })
        rep = await self._recv_json()
        if rep.get("method") != "versionAck":
            raise ExosocketError(f"versionAck expected, got {rep.get('method')!r}")
        self.version_ack = dict(rep.get("params") or {})
        self.capabilities = Capabilities.from_mask(int(self.version_ack.get("capabilities", 0)))
        return self.capabilities

    async def identity(self) -> dict:
        """Return the ``params`` of the ``identity`` response (versions, model, serial…).

        Works without authentication. Before login a 4.7 controller returns only ``controllerName`` and
        ``serial``; versions arrive after login. Interleaved messages are tolerated (still decrypted to keep
        the PCBC state in sync)."""
        await self._emit("identity", {"method": "identity", "params": {"sessionID": self._next_context()}})
        for _ in range(10):
            rep = await self._recv_json()
            if rep.get("method") == "identity":
                return rep.get("params") or {}
        raise ExosocketError("no identity response")

    async def authenticate(self, user: str, password: str) -> Authentication:
        """Challenge-response login, then enable the session cipher. Never logs the password, nonces or the
        challenge response. Returns an :class:`Authentication`."""
        if self.encrypted:
            raise ExosocketError("session already encrypted")
        nonce_bytes = self.rand(4)
        nonce1 = int.from_bytes(nonce_bytes[0:2], "little")
        nonce2 = int.from_bytes(nonce_bytes[2:4], "little")

        await self._emit("getChallenge", {"method": "getChallenge", "params": {"clientNonce1": nonce1}})
        chal = await self._recv_json()
        if chal.get("method") != "authChallenge":
            return Authentication(False, detail=f"authChallenge expected, got {chal.get('method')!r}")
        server_nonce = int((chal.get("params") or {})["serverNonce"])

        key, challenge, expected = challenge_response(user, password, nonce1, server_nonce, nonce2)
        await self._emit("authenticate", {
            "method": "authenticate",
            "params": {"user": user, "clientNonce2": nonce2, "challengeResponse": challenge},
        })
        rep = await self._recv_json()
        if rep.get("method") != "authenticateReply":
            return Authentication(False, detail=f"authenticateReply expected, got {rep.get('method')!r}")
        params = rep.get("params") or {}
        if "confirmation" not in params:
            return Authentication(False, detail="reply without confirmation")
        if int(params.get("userLimited", 0)) == 1:
            return Authentication(False, password_change_required=True,
                                  detail="default password must be changed (userLimited)")
        if int(params["confirmation"]) != expected:
            return Authentication(False, detail="password refused (confirmation mismatch)")

        # Exchange IVs, then switch to PCBC. The same AES key is used both directions.
        assert self._tr is not None
        iv_send = self.rand(16)
        await self._tr.send(iv_send, binary=True)
        iv_recv = await self._tr.recv()
        if not isinstance(iv_recv, (bytes, bytearray)) or len(iv_recv) != 16:
            raise ExosocketError("server IV missing or wrong size")
        self._pcbc_send = PCBC(key, bytes(iv_send), self.rand)
        self._pcbc_recv = PCBC(key, bytes(iv_recv), self.rand)
        self.encrypted = True

        # The controller immediately sends an encrypted sessionLevel message: consume it (proof of success).
        level = None
        try:
            sl = await self._recv_json()
            level = (sl.get("params") or {}).get("sessionLevel")
        except ExosocketError as e:
            return Authentication(True, detail=f"authenticated but sessionLevel unreadable: {e}")
        return Authentication(True, session_level=level, detail="authenticated")

    # -- read --------------------------------------------------------------------------------------------

    async def read(self, indices: Iterable[int], device: int = 0) -> dict[int, ReadPoint]:
        """Read variables by index (``read``/``indexedPoints``). Returns ``{index: ReadPoint}``. Interleaved
        messages are tolerated (still decrypted). Paired on ``context``."""
        items = [int(i) for i in indices]
        context = self._next_context()
        await self._emit("read", {
            "method": "read", "context": context,
            "params": {"kind": "indexedPoints", "devices": [{"device": device, "items": items}]},
        })
        for _ in range(10):
            rep = await self._recv_json()
            params = rep.get("params") or {}
            if rep.get("context") == context and isinstance(params.get("devices"), list):
                return self._unpack_read(params["devices"], device, items)
        raise ExosocketError(f"no read response (context {context})")

    @staticmethod
    def _unpack_read(devices: list, device: int, items: list[int]) -> dict[int, ReadPoint]:
        out: dict[int, ReadPoint] = {}
        for d in devices:
            if d.get("device") != device:
                continue
            idx = d.get("items", items)
            vals = d.get("values", [])
            errs = d.get("errors", [])
            for n, index in enumerate(idx):
                value = vals[n] if n < len(vals) else None
                error = errs[n] if n < len(errs) else None
                out[int(index)] = ReadPoint(int(index), value, error)
        return out

    async def read_by_name(self, names: Iterable[str], device: int = 0) -> dict[str, ReadPoint]:
        """Read variables by name, using :attr:`names`. If any name is unknown, raises
        :class:`ExosocketUnknownName` listing them all, emitting nothing."""
        table = self._require_names()
        wanted = list(names)
        unknown = [n for n in wanted if n not in table]
        if unknown:
            raise ExosocketUnknownName(
                "name(s) absent from the name→index mapping, nothing emitted: " + ", ".join(repr(n) for n in unknown))
        by_name = {n: table[n] for n in wanted}
        read = await self.read(by_name.values(), device=device)
        out: dict[str, ReadPoint] = {}
        for name, idx in by_name.items():
            point = read.get(idx)
            if point is None:
                raise ExosocketError(f"controller did not return variable {name!r} (index {idx})")
            out[name] = point
        return out

    # -- write -------------------------------------------------------------------------------------------

    async def write(self, values: Mapping[int, object], device: int = 0) -> dict[int, WritePoint]:
        """Write variables by index (``write``/``indexedPoints``). Returns ``{index: WritePoint}``.

        Emits nothing if not armed (:class:`ExosocketWriteForbidden`) or not authenticated. The value is sent
        as-is (same space as the read). The ``writeResult`` ack is paired on ``context``, ``device`` and each
        ``item``; fail-closed: a missing item, or a missing ``error`` key, counts as an error (never a default
        success). No automatic retry: if the stream drops after the send, the state is indeterminate — the
        error propagates and the caller must reconnect and reread."""
        if not self.allow_write:
            raise ExosocketWriteForbidden("writing not armed on this client (allow_write=False)")
        if not self.encrypted:
            raise ExosocketError("write refused: session not authenticated")
        items = [int(i) for i in values]
        if not items:
            raise ValueError("no index to write")
        context = self._next_context()
        await self._emit(WRITE_METHOD, {
            "method": WRITE_METHOD, "context": context,
            "params": {"kind": "indexedPoints",
                       "devices": [{"device": device,
                                    "writes": [{"item": int(i), "value": values[i]} for i in items]}]},
        })
        for _ in range(10):
            rep = await self._recv_json()
            params = rep.get("params") or {}
            if rep.get("context") == context and isinstance(params.get("devices"), list):
                return self._unpack_write(params["devices"], device, items, values)
        raise ExosocketError(f"no writeResult ack (context {context}) — write state indeterminate")

    @staticmethod
    def _unpack_write(devices: list, device: int, items: list[int],
                      values: Mapping[int, object]) -> dict[int, WritePoint]:
        acks: dict[int, object | None] = {}
        missing = object()
        for d in devices:
            if d.get("device") != device:
                continue
            for w in d.get("writes", []) or []:
                if "item" not in w:
                    continue
                acks[int(w["item"])] = w.get("error", missing)
        out: dict[int, WritePoint] = {}
        for idx in items:
            if idx not in acks:
                out[idx] = WritePoint(idx, values[idx], "no ack for this index (writeResult incomplete)")
            elif acks[idx] is missing:
                out[idx] = WritePoint(idx, values[idx], "ack without an 'error' field (writeResult malformed)")
            else:
                out[idx] = WritePoint(idx, values[idx], acks[idx])
        return out

    async def write_by_name(self, values: Mapping[str, object], device: int = 0) -> dict[str, WritePoint]:
        """Write variables by name, using :attr:`names`. If any name is unknown, raises
        :class:`ExosocketUnknownName` listing them all, emitting nothing."""
        table = self._require_names()
        unknown = [n for n in values if n not in table]
        if unknown:
            raise ExosocketUnknownName(
                "name(s) absent from the name→index mapping, nothing emitted: " + ", ".join(repr(n) for n in unknown))
        by_name = {n: table[n] for n in values}
        written = await self.write({by_name[n]: values[n] for n in values}, device=device)
        out: dict[str, WritePoint] = {}
        for name, idx in by_name.items():
            wp = written.get(idx)
            if wp is None:
                raise ExosocketError(f"controller did not ack variable {name!r} (index {idx})")
            out[name] = wp
        return out

    def _require_names(self) -> Mapping[str, int]:
        if self.names is None:
            raise ExosocketError(
                "no name→index mapping supplied: pass `names={...}` (or load one with load_name_index) to use "
                "the by-name methods, or call read()/write() by index.")
        return self.names

    async def close(self) -> None:
        if self._tr is not None:
            try:
                await self._tr.close()
            except Exception:  # noqa: BLE001
                pass
            finally:
                self._tr = None
        self.encrypted = False
        self._pcbc_send = self._pcbc_recv = None

    async def __aenter__(self) -> "ExosocketClient":
        await self.connect()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()
