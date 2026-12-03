"""Network layer: authenticated encrypted sessions, replay protection, mDNS discovery."""

import asyncio
import dataclasses
import secrets
import struct
import time

import pytest

from secret_sharing import crypto_utils as cu
from secret_sharing import network as net
from secret_sharing.collector import Code, Collector
from secret_sharing.dealer import Dealer
from secret_sharing.participant import Participant, ParticipantError
from secret_sharing.qr_utils import encode_share_text

SECRET = b"launch code: 0000-1111"
HOST = "127.0.0.1"


@pytest.fixture
async def server(session):
    srv = await net.CollectorServer(Collector(session.bundle), host=HOST, port=0).start()
    yield srv
    await srv.stop()


def share_text(session, i):
    return encode_share_text(session.shares[i])


async def send(srv, session, i, *, token=None, name=None):
    return await net.send_share(
        HOST, srv.port, token=token or session.network_token, share_text=share_text(session, i),
        session_id=session.session_id, participant=name or f"p{i + 1}",
    )


def client(srv, session, *, token=None):
    return net.SecureClient(HOST, srv.port, token=token or session.network_token,
                            session_id=session.session_id, participant="tester")


async def settle():
    """Let the server's connection handlers finish logging."""
    await asyncio.sleep(0.05)


# --- happy path ---------------------------------------------------------------
async def test_three_participants_reconstruct_over_network(server, session):
    r1 = await send(server, session, 0)
    assert r1["accepted"] and (r1["received"], r1["threshold"]) == (1, 3) and not r1["complete"]
    r2 = await send(server, session, 2)
    assert r2["received"] == 2 and not r2["complete"]
    r3 = await send(server, session, 4)
    assert r3["accepted"] and r3["complete"]
    assert server.collector.result.data == SECRET


async def test_five_concurrent_participants(server, session):
    results = await asyncio.gather(*(send(server, session, i) for i in range(5)))
    assert sum(r["accepted"] for r in results) == 3
    assert {r["code"] for r in results if not r["accepted"]} == {"SESSION_COMPLETE"}
    assert server.collector.result.data == SECRET


async def test_status_query(server, session):
    await send(server, session, 1)
    async with client(server, session) as c:
        st = await c.status()
    assert st == {"type": "status", "received": 1, "threshold": 3, "complete": False}


# --- authentication -----------------------------------------------------------
async def test_wrong_token_is_rejected(server, session):
    with pytest.raises(net.AuthenticationError):
        await send(server, session, 0, token=cu.generate_network_token())
    await settle()
    assert server.collector.received_count == 0
    assert any(e.code is Code.AUTH_FAILED for e in server.collector.events)


async def test_impostor_collector_never_sees_the_share(session):
    """A rogue collector (advertising itself, but without the token) gets nothing."""
    captured = bytearray()

    class Tap:
        def __init__(self, reader):
            self.reader = reader

        async def readexactly(self, n):
            data = await self.reader.readexactly(n)
            captured.extend(data)
            return data

    async def rogue(reader, writer):
        wrong_psk = cu.token_to_key(cu.generate_network_token(), session.session_id)
        try:
            await net.server_handshake(Tap(reader), writer, psk=wrong_psk,
                                       session_id=session.session_id, replay_guard=net.ReplayGuard())
        except net.NetworkError:
            pass
        captured.extend(await reader.read())  # anything else the client might send
        writer.close()

    rogue_server = await asyncio.start_server(rogue, HOST, 0)
    port = rogue_server.sockets[0].getsockname()[1]
    try:
        with pytest.raises(net.AuthenticationError, match="impostor"):
            await net.send_share(HOST, port, token=session.network_token,
                                 share_text=share_text(session, 0), session_id=session.session_id)
    finally:
        rogue_server.close()
        await rogue_server.wait_closed()
    assert captured, "rogue should at least have seen the client_hello"
    assert session.shares[0].share_value.encode() not in captured
    assert b"QRSS1:" not in captured


async def test_wrong_session_is_rejected(server, session):
    other = Dealer().create_session(b"other", t=3, n=5)
    with pytest.raises(net.AuthenticationError, match="unknown session"):
        await net.send_share(HOST, server.port, token=session.network_token,
                             share_text=encode_share_text(other.shares[0]), session_id=other.session_id)


async def test_lockout_after_repeated_failures(server, session):
    for _ in range(net.FAILED_AUTH_LIMIT):
        with pytest.raises(net.AuthenticationError):
            await send(server, session, 0, token=cu.generate_network_token())
        await settle()
    # Even the correct token is refused while this IP is locked out.
    with pytest.raises(net.AuthenticationError, match="too many failed attempts"):
        await send(server, session, 0)
    assert server.collector.received_count == 0


# --- replay protection --------------------------------------------------------
async def test_replayed_handshake_nonce_is_rejected(server, session):
    nonce = secrets.token_bytes(net.NONCE_BYTES)
    c1 = await client(server, session).connect(hello_nonce=nonce)
    await c1.close()
    with pytest.raises(net.AuthenticationError, match="nonce already used"):
        await client(server, session).connect(hello_nonce=nonce)


async def test_stale_handshake_timestamp_is_rejected(server, session):
    with pytest.raises(net.AuthenticationError, match="timestamp"):
        await client(server, session).connect(hello_ts=time.time() - 3600)
    await settle()
    assert any(e.code is Code.REPLAY for e in server.collector.events)


async def test_replayed_submission_nonce_is_rejected(server, session):
    nonce = secrets.token_bytes(net.NONCE_BYTES)
    async with client(server, session) as c:
        assert (await c.submit_share(share_text(session, 0), msg_nonce=nonce))["accepted"]
        again = await c.submit_share(share_text(session, 1), msg_nonce=nonce)
    assert not again["accepted"] and again["code"] == "REPLAY"
    assert server.collector.received_count == 1


async def test_stale_submission_is_rejected(server, session):
    async with client(server, session) as c:
        r = await c.submit_share(share_text(session, 0), ts=time.time() - 1000)
    assert not r["accepted"] and r["code"] == "REPLAY"


async def test_replayed_encrypted_frame_is_rejected(server, session):
    """Re-sending a captured ciphertext frame on the same session fails GCM (counter)."""
    c = await client(server, session).connect()
    frames = []
    original_write = c.channel.writer.write
    c.channel.writer.write = lambda data: (frames.append(data), original_write(data))[1]
    assert (await c.submit_share(share_text(session, 0)))["accepted"]
    c.channel.writer.write(frames[-1])  # replay the exact bytes
    await c.channel.writer.drain()
    with pytest.raises(net.ProtocolError):
        await c.channel.recv(2)
    await c.close()
    await settle()
    assert server.collector.received_count == 1
    assert any("replayed or reordered" in e.message for e in server.collector.events)


# --- share validation over the wire ---------------------------------------------
async def test_duplicate_share_over_network(server, session):
    assert (await send(server, session, 0, name="alice"))["accepted"]
    dup = await send(server, session, 0, name="mallory")
    assert not dup["accepted"] and dup["code"] == "DUPLICATE"


async def test_tampered_share_over_network(server, session):
    p = session.shares[0]
    y = p.to_share().y
    forged = dataclasses.replace(p, share_value=cu.b64encode(((y + 1) % 2**256).to_bytes(33, "big")))
    r = await net.send_share(HOST, server.port, token=session.network_token,
                             share_text=encode_share_text(forged), session_id=session.session_id)
    assert not r["accepted"] and r["code"] == "BAD_HMAC"


# --- robustness ---------------------------------------------------------------------
async def test_garbage_and_oversized_frames_do_not_kill_the_server(server, session):
    for junk in (struct.pack(">I", 2**31), struct.pack(">I", 5) + b"hello", b"\x00"):
        _, w = await asyncio.open_connection(HOST, server.port)
        w.write(junk)
        await w.drain()
        w.close()
    await settle()
    assert (await send(server, session, 0))["accepted"]


def test_replay_guard_window_and_purge():
    now = [1000.0]
    g = net.ReplayGuard(window_s=10, clock=lambda: now[0])
    g.check(b"a", 1000)
    with pytest.raises(net.ReplayError):
        g.check(b"a", 1000)
    with pytest.raises(net.ReplayError):
        g.check(b"b", 980)  # too old
    now[0] = 1100.0  # far later: old nonce purged, but its timestamp is now stale anyway
    with pytest.raises(net.ReplayError):
        g.check(b"a", 1000)
    g.check(b"a", 1100)


# --- participant integration ------------------------------------------------------
async def test_participant_store_protected_load_and_send(server, session, tmp_path):
    alice = Participant("alice", storage_dir=tmp_path)
    path = alice.store(session.shares[0], passphrase="correct horse")
    assert session.shares[0].share_value not in path.read_text()
    with pytest.raises(ParticipantError):
        Participant.load(path)
    with pytest.raises(ParticipantError):
        Participant.load(path, "wrong")
    packet = Participant.load(path, "correct horse")
    r = await alice.async_send(packet, HOST, server.port, session.network_token)
    assert r["accepted"]
    assert alice.list_stored() == [path]


def test_background_server_with_sync_clients(session):
    bg = net.BackgroundCollectorServer(Collector(session.bundle), host=HOST, port=0).start()
    try:
        for i in (1, 3, 4):
            r = Participant(f"p{i}").send(session.shares[i], HOST, bg.port, session.network_token)
            assert r["accepted"]
        res = bg.server.collector.result
        assert res is not None and res.data == SECRET
    finally:
        bg.stop()


# --- mDNS ---------------------------------------------------------------------------
def test_mdns_refuses_to_use_all_interfaces():
    with pytest.raises(net.NetworkError):
        net.discover_collectors("0.0.0.0", timeout=0.1)


@pytest.mark.mdns
async def test_mdns_discovery_then_send(session):
    srv = await net.CollectorServer(Collector(session.bundle), host=HOST, port=0,
                                    advertise=True, mdns_interface=HOST).start()
    try:
        found = await net.async_discover_collectors(HOST, timeout=8, session_id=session.session_id)
        assert found, "collector not discovered over mDNS on loopback"
        info = found[0]
        assert (info.host, info.port, info.session_id, info.t, info.n) == (HOST, srv.port, session.session_id, 3, 5)
        r = await net.send_share(info.host, info.port, token=session.network_token,
                                 share_text=share_text(session, 0), session_id=session.session_id)
        assert r["accepted"]
    finally:
        await srv.stop()
