"""EXOsocket client: handshake, read (index/name), guards, and a full scripted auth happy-path."""

from __future__ import annotations

import json

import pytest

from pyexoline.exosocket import (
    PCBC,
    ExosocketClient,
    ExosocketError,
    ExosocketUnknownName,
    ExosocketWriteForbidden,
    challenge_response,
)
from conftest import FakeWSTransport

ZERO = lambda n: b"\x00" * n  # noqa: E731


def j(d):
    return json.dumps(d)


async def test_connect_parses_capabilities():
    fake = FakeWSTransport([j({"method": "versionAck", "params": {"capabilities": 0}})])
    c = ExosocketClient("h", transport_factory=lambda h, t: fake, rand=ZERO)
    caps = await c.connect()
    assert caps.firmware is False and caps.backup is False
    # first thing sent is the versionOffer, as plaintext
    assert fake.sent[0][1] is False and "versionOffer" in fake.sent[0][0]


async def test_read_by_index_unencrypted():
    fake = FakeWSTransport([
        j({"method": "versionAck", "params": {"capabilities": 0}}),
        j({"method": "update", "context": 1,
           "params": {"devices": [{"device": 0, "items": [5], "values": [21], "errors": [None]}]}}),
    ])
    c = ExosocketClient("h", transport_factory=lambda h, t: fake, rand=ZERO)
    await c.connect()
    pts = await c.read([5])
    assert pts[5].value == 21 and pts[5].ok


async def test_read_by_name_uses_mapping():
    fake = FakeWSTransport([
        j({"method": "versionAck", "params": {"capabilities": 0}}),
        j({"method": "update", "context": 1,
           "params": {"devices": [{"device": 0, "items": [4242], "values": [205], "errors": [None]}]}}),
    ])
    c = ExosocketClient("h", transport_factory=lambda h, t: fake, rand=ZERO,
                        names={"DemoSetpoint": 4242})  # synthetic name/index, not a real controller map
    await c.connect()
    pts = await c.read_by_name(["DemoSetpoint"])
    assert pts["DemoSetpoint"].value == 205


async def test_read_by_name_unknown_refused():
    fake = FakeWSTransport([j({"method": "versionAck", "params": {"capabilities": 0}})])
    c = ExosocketClient("h", transport_factory=lambda h, t: fake, rand=ZERO, names={"Known": 1})
    await c.connect()
    with pytest.raises(ExosocketUnknownName):
        await c.read_by_name(["Unknown"])


async def test_write_forbidden_by_default():
    fake = FakeWSTransport([j({"method": "versionAck", "params": {"capabilities": 0}})])
    c = ExosocketClient("h", transport_factory=lambda h, t: fake, rand=ZERO)
    await c.connect()
    with pytest.raises(ExosocketWriteForbidden):
        await c.write({5: 1})


async def test_write_armed_but_unauthenticated_refused():
    fake = FakeWSTransport([j({"method": "versionAck", "params": {"capabilities": 0}})])
    c = ExosocketClient("h", transport_factory=lambda h, t: fake, rand=ZERO, allow_write=True)
    await c.connect()
    with pytest.raises(ExosocketError):
        await c.write({5: 1})  # not authenticated -> refused


async def test_authenticate_happy_path_with_real_pcbc():
    # rand=ZERO => nonce1=0, nonce2=0, client IV = 16 zero bytes.
    server_nonce = 12345
    key, _challenge, expected = challenge_response("service", "pw", 0, server_nonce, 0)
    iv_server = b"\x11" * 16
    # Server encrypts sessionLevel with PCBC(key, iv_server) — the client decrypts with the same.
    server_pcbc = PCBC(key, iv_server, ZERO)
    session_level = server_pcbc.encrypt(j({"method": "sessionLevel", "params": {"sessionLevel": 3}}).encode())

    fake = FakeWSTransport([
        j({"method": "versionAck", "params": {"capabilities": 0}}),
        j({"method": "authChallenge", "params": {"serverNonce": server_nonce}}),
        j({"method": "authenticateReply", "params": {"confirmation": expected}}),
        iv_server,            # 16-byte server IV (binary)
        session_level,        # encrypted sessionLevel
    ])
    c = ExosocketClient("h", transport_factory=lambda h, t: fake, rand=ZERO)
    await c.connect()
    auth = await c.authenticate("service", "pw")
    assert auth.ok and auth.session_level == 3 and c.encrypted


async def test_authenticate_wrong_password():
    fake = FakeWSTransport([
        j({"method": "versionAck", "params": {"capabilities": 0}}),
        j({"method": "authChallenge", "params": {"serverNonce": 7}}),
        j({"method": "authenticateReply", "params": {"confirmation": 999999}}),  # wrong
    ])
    c = ExosocketClient("h", transport_factory=lambda h, t: fake, rand=ZERO)
    await c.connect()
    auth = await c.authenticate("service", "pw")
    assert not auth.ok and not c.encrypted
