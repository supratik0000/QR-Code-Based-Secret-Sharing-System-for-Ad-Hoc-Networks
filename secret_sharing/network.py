"""Ad hoc network layer: mDNS discovery + PSK-authenticated encrypted sessions.

Topology
--------
Everyone joins the same local Wi-Fi hotspot (no internet, no central server).
The collector advertises itself with mDNS / DNS-SD as  _qrss._tcp.local.  and
participants connect to it directly over TCP.

Session protocol  "qrss-net/1"
------------------------------
Frames are   4-byte big-endian length || body   (max 64 KiB).

  1. C -> S  client_hello  {session_id, participant, eph_pub, nonce, ts}
  2. S -> C  server_hello  {eph_pub, nonce, ts, mac_S}
  3. C -> S  client_finish {mac_C}
  4. S -> C  [encrypted] ready
  5. C <-> S [encrypted] submit_share / result, status / status, bye

  psk   = HKDF(network_token, info=session_id)            (pre-shared, out-of-band)
  dh    = X25519(client_eph, server_eph)                  (fresh per connection)
  th    = SHA-256(client_hello || server_hello_without_mac)
  keys  = HKDF(ikm=dh, salt=psk, info="qrss-net/1 keys"||th) -> s_auth, c_auth, c2s, s2c
  mac_S = HMAC(s_auth, "server"||th)    mac_C = HMAC(c_auth, "client"||th)

Properties
  * Mutual authentication: both MACs need the PSK. The participant verifies mac_S
    BEFORE it sends anything secret, so an impostor collector learns nothing.
  * Confidentiality + integrity: AES-256-GCM with per-direction keys.
  * Forward secrecy: ephemeral X25519; a later token leak does not decrypt old traffic.
  * Replay protection: handshake and every request carry a random nonce + timestamp;
    stale timestamps and repeated nonces are refused. Inside a session, GCM nonces
    are message counters, so a replayed/reordered frame fails to decrypt.
  * Abuse limits: frame size cap, timeouts, per-IP lockout after failed logins.

Why not TLS? Python's ssl module only gains TLS-PSK in 3.13, and certificate
management on a throw-away ad hoc network is impractical. This is a small,
standard SIGMA-style PSK + ECDHE handshake built only from vetted primitives.
"""

from __future__ import annotations

import asyncio
import ipaddress
import secrets
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from . import crypto_utils as cu
from .collector import Code, Collector

PROTOCOL = "qrss-net/1"
SERVICE_TYPE = "_qrss._tcp.local."
MAX_FRAME_BYTES = 64 * 1024
MAX_SHARE_TEXT = 4096
NONCE_BYTES = 16
MAX_CLOCK_SKEW_S = 120
HANDSHAKE_TIMEOUT_S = 10.0
IDLE_TIMEOUT_S = 60.0
FAILED_AUTH_LIMIT = 5
FAILED_AUTH_WINDOW_S = 60.0
LOCKOUT_S = 60.0


class NetworkError(Exception):
    """Base class for network-layer failures."""


class ProtocolError(NetworkError):
    """Malformed, unexpected or oversized message."""


class AuthenticationError(NetworkError):
    """Peer could not prove knowledge of the network token."""


class ReplayError(ProtocolError):
    """Stale timestamp or reused nonce."""


# ---------------------------------------------------------------------------
# Framing
# ---------------------------------------------------------------------------
async def write_frame(writer: asyncio.StreamWriter, payload: bytes) -> None:
    if len(payload) > MAX_FRAME_BYTES:
        raise ProtocolError("frame too large")
    writer.write(struct.pack(">I", len(payload)) + payload)
    await writer.drain()


async def read_frame(reader: asyncio.StreamReader, timeout: float) -> bytes:
    try:
        header = await asyncio.wait_for(reader.readexactly(4), timeout)
        (length,) = struct.unpack(">I", header)
        if length > MAX_FRAME_BYTES:
            raise ProtocolError(f"frame of {length} bytes exceeds limit")
        return await asyncio.wait_for(reader.readexactly(length), timeout)
    except asyncio.IncompleteReadError as exc:
        raise ProtocolError("connection closed by peer") from exc
    except asyncio.TimeoutError as exc:
        raise ProtocolError("timed out waiting for peer") from exc


def _decode_json(payload: bytes) -> dict:
    import json

    try:
        obj = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProtocolError("frame is not valid JSON") from exc
    if not isinstance(obj, dict) or not isinstance(obj.get("type"), str):
        raise ProtocolError("frame must be a JSON object with a 'type'")
    return obj


def _require(obj: dict, name: str, kind: type) -> Any:
    value = obj.get(name)
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise ProtocolError(f"field '{name}' missing or not {kind.__name__}")
    return value


def _require_b64(obj: dict, name: str, size: int) -> bytes:
    try:
        raw = cu.b64decode(_require(obj, name, str))
    except cu.CryptoError as exc:
        raise ProtocolError(f"field '{name}' is not base64") from exc
    if len(raw) != size:
        raise ProtocolError(f"field '{name}' must be {size} bytes")
    return raw


# ---------------------------------------------------------------------------
# Replay protection
# ---------------------------------------------------------------------------
class ReplayGuard:
    """Remembers recent nonces; refuses repeats and timestamps outside the window."""

    def __init__(self, window_s: float = MAX_CLOCK_SKEW_S, clock: Callable[[], float] = time.time):
        self.window_s = window_s
        self.clock = clock
        self._seen: dict[bytes, float] = {}
        self._lock = threading.Lock()

    def check(self, nonce: bytes, timestamp: float) -> None:
        now = self.clock()
        if abs(now - timestamp) > self.window_s:
            raise ReplayError(f"timestamp outside the {int(self.window_s)} s window (stale or replayed)")
        with self._lock:
            # A nonce older than 2 windows can be forgotten: its timestamp would fail anyway.
            cutoff = now - 2 * self.window_s
            for old in [n for n, t in self._seen.items() if t < cutoff]:
                del self._seen[old]
            if nonce in self._seen:
                raise ReplayError("nonce already used (replay)")
            self._seen[nonce] = now


# ---------------------------------------------------------------------------
# Key schedule and encrypted channel
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SessionKeys:
    server_auth: bytes
    client_auth: bytes
    client_to_server: bytes
    server_to_client: bytes
    transcript_hash: bytes


def derive_session_keys(psk: bytes, dh_secret: bytes, transcript_hash: bytes) -> SessionKeys:
    okm = cu.hkdf(dh_secret, salt=psk, info=PROTOCOL.encode() + b" keys" + transcript_hash, length=128)
    return SessionKeys(okm[0:32], okm[32:64], okm[64:96], okm[96:128], transcript_hash)


def _transcript_hash(client_hello: dict, server_hello_unsigned: dict) -> bytes:
    return cu.sha256(cu.canonical_json(client_hello) + b"|" + cu.canonical_json(server_hello_unsigned))


class SecureChannel:
    """AES-256-GCM over the framed stream. Nonce = direction tag || 64-bit counter."""

    def __init__(self, reader, writer, *, send_key: bytes, recv_key: bytes,
                 send_tag: bytes, recv_tag: bytes, aad: bytes):
        self.reader, self.writer = reader, writer
        self._send, self._recv = AESGCM(send_key), AESGCM(recv_key)
        self._send_tag, self._recv_tag = send_tag, recv_tag
        self._send_ctr = self._recv_ctr = 0
        self._aad = aad

    async def send(self, obj: dict) -> None:
        nonce = self._send_tag + struct.pack(">Q", self._send_ctr)
        self._send_ctr += 1
        await write_frame(self.writer, self._send.encrypt(nonce, cu.canonical_json(obj), self._aad))

    async def recv(self, timeout: float = IDLE_TIMEOUT_S) -> dict:
        frame = await read_frame(self.reader, timeout)
        nonce = self._recv_tag + struct.pack(">Q", self._recv_ctr)
        try:
            plaintext = self._recv.decrypt(nonce, frame, self._aad)
        except InvalidTag as exc:
            raise ProtocolError("encrypted frame rejected (tampered, replayed or reordered)") from exc
        self._recv_ctr += 1
        return _decode_json(plaintext)


C2S, S2C = b"C2S\x00", b"S2C\x00"


# ---------------------------------------------------------------------------
# Handshake: client side
# ---------------------------------------------------------------------------
async def client_handshake(
    reader, writer, *, psk: bytes, session_id: str, participant: str,
    clock: Callable[[], float] = time.time, nonce: bytes | None = None, timestamp: float | None = None,
) -> SecureChannel:
    eph_private, eph_public = cu.generate_x25519_keypair()
    hello = {
        "type": "client_hello",
        "proto": PROTOCOL,
        "session_id": session_id,
        "participant": participant,
        "eph_pub": cu.b64encode(eph_public),
        "nonce": cu.b64encode(nonce or secrets.token_bytes(NONCE_BYTES)),
        "ts": int(clock() if timestamp is None else timestamp),
    }
    await write_frame(writer, cu.canonical_json(hello))

    reply = _decode_json(await read_frame(reader, HANDSHAKE_TIMEOUT_S))
    if reply["type"] == "error":
        raise AuthenticationError(f"collector refused: {reply.get('message', 'unknown error')}")
    if reply["type"] != "server_hello" or reply.get("proto") != PROTOCOL:
        raise ProtocolError("unexpected handshake reply")
    server_mac = cu.b64decode(_require(reply, "mac", str))
    server_pub = _require_b64(reply, "eph_pub", 32)
    _require_b64(reply, "nonce", NONCE_BYTES)
    if abs(clock() - _require(reply, "ts", int)) > MAX_CLOCK_SKEW_S:
        raise ReplayError("collector timestamp outside the allowed window")

    unsigned = {k: v for k, v in reply.items() if k != "mac"}
    th = _transcript_hash(hello, unsigned)
    try:
        dh = cu.x25519_shared_secret(eph_private, server_pub)
    except cu.CryptoError as exc:
        raise ProtocolError(str(exc)) from exc
    keys = derive_session_keys(psk, dh, th)

    # Verify the collector BEFORE revealing anything: an impostor fails here.
    if not cu.hmac_verify(keys.server_auth, b"server" + th, server_mac):
        raise AuthenticationError(
            "collector failed to prove it knows the network token (wrong token or impostor)"
        )
    finish = {"type": "client_finish", "mac": cu.b64encode(cu.hmac_sha256(keys.client_auth, b"client" + th))}
    await write_frame(writer, cu.canonical_json(finish))

    channel = SecureChannel(reader, writer, send_key=keys.client_to_server, recv_key=keys.server_to_client,
                            send_tag=C2S, recv_tag=S2C, aad=th)
    try:
        ready = await channel.recv(HANDSHAKE_TIMEOUT_S)
    except ProtocolError as exc:
        raise AuthenticationError("collector rejected our credentials") from exc
    if ready.get("type") != "ready":
        raise ProtocolError("expected 'ready'")
    return channel


# ---------------------------------------------------------------------------
# Handshake: server side
# ---------------------------------------------------------------------------
async def server_handshake(
    reader, writer, *, psk: bytes, session_id: str, replay_guard: ReplayGuard,
    clock: Callable[[], float] = time.time,
) -> tuple[SecureChannel, str]:
    hello = _decode_json(await read_frame(reader, HANDSHAKE_TIMEOUT_S))
    if hello["type"] != "client_hello" or hello.get("proto") != PROTOCOL:
        raise ProtocolError("expected client_hello")
    participant = _clean_name(_require(hello, "participant", str))
    if _require(hello, "session_id", str) != session_id:
        await _send_error(writer, "unknown session")
        raise AuthenticationError(f"{participant}: wrong session id")
    client_pub = _require_b64(hello, "eph_pub", 32)
    client_nonce = _require_b64(hello, "nonce", NONCE_BYTES)
    try:
        replay_guard.check(client_nonce, _require(hello, "ts", int))
    except ReplayError as exc:
        await _send_error(writer, str(exc))
        raise ReplayError(f"{participant}: handshake {exc}") from exc

    eph_private, eph_public = cu.generate_x25519_keypair()
    unsigned = {
        "type": "server_hello",
        "proto": PROTOCOL,
        "eph_pub": cu.b64encode(eph_public),
        "nonce": cu.b64encode(secrets.token_bytes(NONCE_BYTES)),
        "ts": int(clock()),
    }
    th = _transcript_hash(hello, unsigned)
    try:
        dh = cu.x25519_shared_secret(eph_private, client_pub)
    except cu.CryptoError as exc:
        raise ProtocolError(str(exc)) from exc
    keys = derive_session_keys(psk, dh, th)
    signed = {**unsigned, "mac": cu.b64encode(cu.hmac_sha256(keys.server_auth, b"server" + th))}
    await write_frame(writer, cu.canonical_json(signed))

    try:
        finish = _decode_json(await read_frame(reader, HANDSHAKE_TIMEOUT_S))
    except ProtocolError as exc:
        # A client that hangs up right after our MAC either has the wrong token or is
        # harvesting MACs for offline guessing; both count towards the lockout.
        raise AuthenticationError(f"{participant}: aborted the handshake (wrong network token?)") from exc
    if finish["type"] != "client_finish":
        raise ProtocolError("expected client_finish")
    client_mac = cu.b64decode(_require(finish, "mac", str))
    if not cu.hmac_verify(keys.client_auth, b"client" + th, client_mac):
        await _send_error(writer, "authentication failed")
        raise AuthenticationError(f"{participant}: wrong network token")

    channel = SecureChannel(reader, writer, send_key=keys.server_to_client, recv_key=keys.client_to_server,
                            send_tag=S2C, recv_tag=C2S, aad=th)
    await channel.send({"type": "ready"})
    return channel, participant


async def _send_error(writer, message: str) -> None:
    try:
        await write_frame(writer, cu.canonical_json({"type": "error", "message": message}))
    except (ConnectionError, ProtocolError):
        pass


def _clean_name(name: str) -> str:
    cleaned = "".join(ch for ch in name if ch.isprintable())[:64].strip()
    return cleaned or "anonymous"


class LoginLimiter:
    """Per-IP lockout: FAILED_AUTH_LIMIT failures within FAILED_AUTH_WINDOW_S lock that
    IP out for LOCKOUT_S. Shared by the encrypted collector port and the phone page."""

    def __init__(self, clock: Callable[[], float] = time.time):
        self.clock = clock
        self._lock = threading.Lock()  # the phone page calls this from several threads
        self._failures: dict[str, deque[float]] = {}
        self._locked_until: dict[str, float] = {}

    def is_locked(self, ip: str) -> bool:
        with self._lock:
            return self._locked_until.get(ip, 0) > self.clock()

    def record_failure(self, ip: str) -> bool:
        """Count one failure; return True if it just started a lockout."""
        with self._lock:
            now = self.clock()
            q = self._failures.setdefault(ip, deque())
            q.append(now)
            while q and q[0] < now - FAILED_AUTH_WINDOW_S:
                q.popleft()
            if len(q) < FAILED_AUTH_LIMIT:
                return False
            self._locked_until[ip] = now + LOCKOUT_S
            q.clear()
            return True


# ---------------------------------------------------------------------------
# Collector server
# ---------------------------------------------------------------------------
class CollectorServer:
    """Accepts participant connections and feeds shares into a Collector."""

    def __init__(self, collector: Collector, host: str = "0.0.0.0", port: int = 0, *,
                 advertise: bool = False, mdns_interface: str | None = None,
                 service_name: str | None = None, clock: Callable[[], float] = time.time):
        self.collector = collector
        self.host, self.port = host, port
        self.advertise, self.mdns_interface = advertise, mdns_interface
        self.service_name = service_name or f"QRSS Collector {collector.bundle.session_id[:6]}"
        self.clock = clock
        self.replay_guard = ReplayGuard(clock=clock)
        self._psk = cu.token_to_key(collector.bundle.network_token, collector.bundle.session_id)
        self._server: asyncio.base_events.Server | None = None
        self._advertiser: MdnsAdvertiser | None = None
        self._limiter = LoginLimiter(clock)

    async def start(self) -> "CollectorServer":
        self._server = await asyncio.start_server(self._handle, self.host, self.port)
        self.port = self._server.sockets[0].getsockname()[1]
        if self.advertise:
            b = self.collector.bundle
            iface = self.mdns_interface or self.host
            self._advertiser = MdnsAdvertiser(self.service_name, self.port, session_id=b.session_id,
                                              t=b.t, n=b.n, interface=iface)
            await self._advertiser.async_register()
        return self

    async def stop(self) -> None:
        if self._advertiser:
            await self._advertiser.async_unregister()
            self._advertiser = None
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    # -- lockout ----------------------------------------------------------------
    def _is_locked(self, ip: str) -> bool:
        return self._limiter.is_locked(ip)

    def _record_failure(self, ip: str) -> None:
        if self._limiter.record_failure(ip):
            self.collector.log_event(ip, Code.AUTH_FAILED,
                                     f"{ip} locked out for {int(LOCKOUT_S)} s after repeated failures")

    # -- connection handler --------------------------------------------------------
    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ip = (writer.get_extra_info("peername") or ("?",))[0]
        participant = ip
        try:
            if self._is_locked(ip):
                await _send_error(writer, "too many failed attempts; try again later")
                return
            channel, name = await server_handshake(
                reader, writer, psk=self._psk, session_id=self.collector.bundle.session_id,
                replay_guard=self.replay_guard, clock=self.clock,
            )
            participant = f"{name} @ {ip}"
            self.collector.log_event(participant, Code.CONNECTED, "authenticated, encrypted session open")
            await self._serve(channel, participant)
        except ReplayError as exc:
            self._record_failure(ip)
            self.collector.log_event(participant, Code.REPLAY, str(exc))
        except AuthenticationError as exc:
            self._record_failure(ip)
            self.collector.log_event(participant, Code.AUTH_FAILED, str(exc))
        except (ProtocolError, ConnectionError, OSError) as exc:
            self.collector.log_event(participant, Code.PROTOCOL_ERROR, str(exc) or type(exc).__name__)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    async def _serve(self, channel: SecureChannel, participant: str) -> None:
        while True:
            msg = await channel.recv(IDLE_TIMEOUT_S)
            kind = msg["type"]
            if kind == "bye":
                return
            if kind == "status":
                c = self.collector
                await channel.send({"type": "status", "received": c.received_count,
                                    "threshold": c.threshold, "complete": c.complete})
                continue
            if kind != "submit_share":
                raise ProtocolError(f"unknown message type '{kind}'")

            share_text = _require(msg, "share", str)
            if len(share_text) > MAX_SHARE_TEXT:
                raise ProtocolError("share text too long")
            try:
                self.replay_guard.check(_require_b64(msg, "msg_nonce", NONCE_BYTES), _require(msg, "ts", int))
            except ReplayError as exc:
                self.collector.log_event(participant, Code.REPLAY, f"submission refused: {exc}")
                await channel.send({"type": "result", "accepted": False, "code": Code.REPLAY.value,
                                    "message": str(exc), "received": self.collector.received_count,
                                    "threshold": self.collector.threshold,
                                    "complete": self.collector.complete})
                continue
            result = self.collector.submit_text(share_text, participant)
            await channel.send({"type": "result", **result.to_dict()})


class BackgroundCollectorServer:
    """Runs a CollectorServer on its own event-loop thread (for Streamlit / sync code)."""

    def __init__(self, collector: Collector, **server_kwargs):
        self.server = CollectorServer(collector, **server_kwargs)
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True, name="qrss-collector")
        self._started = False

    @property
    def port(self) -> int:
        return self.server.port

    def start(self, timeout: float = 15.0) -> "BackgroundCollectorServer":
        self._thread.start()
        future = asyncio.run_coroutine_threadsafe(self.server.start(), self._loop)
        future.result(timeout)
        self._started = True
        return self

    def stop(self, timeout: float = 10.0) -> None:
        if self._started:
            asyncio.run_coroutine_threadsafe(self.server.stop(), self._loop).result(timeout)
            self._started = False
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout)


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------
class SecureClient:
    """Participant-side connection. Usually used through send_share()."""

    def __init__(self, host: str, port: int, *, token: str, session_id: str,
                 participant: str = "participant", clock: Callable[[], float] = time.time,
                 timeout: float = HANDSHAKE_TIMEOUT_S):
        self.host, self.port = host, port
        self.session_id, self.participant = session_id, participant
        self.clock, self.timeout = clock, timeout
        self._psk = cu.token_to_key(token, session_id)
        self._writer: asyncio.StreamWriter | None = None
        self.channel: SecureChannel | None = None

    async def connect(self, *, hello_nonce: bytes | None = None, hello_ts: float | None = None) -> "SecureClient":
        try:
            reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port), self.timeout)
        except (OSError, asyncio.TimeoutError) as exc:
            raise NetworkError(f"cannot reach collector at {self.host}:{self.port}: {exc}") from exc
        try:
            self.channel = await client_handshake(
                reader, self._writer, psk=self._psk, session_id=self.session_id,
                participant=self.participant, clock=self.clock, nonce=hello_nonce, timestamp=hello_ts)
        except BaseException:
            await self.close()
            raise
        return self

    def _require_channel(self) -> SecureChannel:
        if self.channel is None:
            raise NetworkError("not connected; call connect() first")
        return self.channel

    async def submit_share(self, share_text: str, *, msg_nonce: bytes | None = None,
                           ts: float | None = None) -> dict:
        channel = self._require_channel()
        await channel.send({
            "type": "submit_share",
            "share": share_text,
            "msg_nonce": cu.b64encode(msg_nonce or secrets.token_bytes(NONCE_BYTES)),
            "ts": int(self.clock() if ts is None else ts),
        })
        reply = await channel.recv(self.timeout)
        if reply.get("type") != "result":
            raise ProtocolError("unexpected reply to submit_share")
        return reply

    async def status(self) -> dict:
        channel = self._require_channel()
        await channel.send({"type": "status"})
        return await channel.recv(self.timeout)

    async def close(self) -> None:
        if self.channel is not None:
            try:
                await self.channel.send({"type": "bye"})
            except (ConnectionError, ProtocolError, OSError):
                pass
            self.channel = None
        if self._writer is not None:
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except (ConnectionError, OSError):
                pass
            self._writer = None

    async def __aenter__(self):
        return await self.connect()

    async def __aexit__(self, *exc):
        await self.close()


async def send_share(host: str, port: int, *, token: str, share_text: str, session_id: str,
                     participant: str = "participant", timeout: float = HANDSHAKE_TIMEOUT_S) -> dict:
    """Connect, authenticate, submit one share, return the collector's verdict."""
    async with SecureClient(host, port, token=token, session_id=session_id,
                            participant=participant, timeout=timeout) as client:
        return await client.submit_share(share_text)


def send_share_sync(*args, **kwargs) -> dict:
    return asyncio.run(send_share(*args, **kwargs))


# ---------------------------------------------------------------------------
# mDNS / DNS-SD discovery
# ---------------------------------------------------------------------------
@dataclass
class CollectorInfo:
    name: str
    addresses: list[str]
    port: int
    session_id: str
    t: int
    n: int
    properties: dict = field(default_factory=dict)

    @property
    def host(self) -> str:
        return self.addresses[0]

    @property
    def label(self) -> str:
        return f"{self.name}  ({self.host}:{self.port}, session {self.session_id}, {self.t}-of-{self.n})"


@dataclass
class LocalInterface:
    name: str
    ip: str

    @property
    def label(self) -> str:
        return f"{self.ip}  ({self.name})"


def local_ipv4_interfaces(include_loopback: bool = True) -> list[LocalInterface]:
    """All local IPv4 addresses, private/link-local first (likely the hotspot)."""
    import ifaddr

    found: list[LocalInterface] = []
    for adapter in ifaddr.get_adapters():
        for ip in adapter.ips:
            if isinstance(ip.ip, str):
                addr = ipaddress.ip_address(ip.ip)
                if addr.is_loopback and not include_loopback:
                    continue
                found.append(LocalInterface(adapter.nice_name, ip.ip))
    if include_loopback and not any(i.ip == "127.0.0.1" for i in found):
        found.append(LocalInterface("Loopback", "127.0.0.1"))

    def rank(i: LocalInterface) -> tuple:
        a = ipaddress.ip_address(i.ip)
        return (a.is_loopback, not (a.is_private or a.is_link_local), i.name)

    return sorted(found, key=rank)


def _bind_interface(host: str | None) -> str:
    """mDNS must run on one concrete interface, never on all (VPNs, office LAN...)."""
    if not host or host in ("0.0.0.0", "::"):
        raise NetworkError("choose the hotspot interface IP for mDNS (refusing to advertise on all interfaces)")
    return host


class MdnsAdvertiser:
    def __init__(self, service_name: str, port: int, *, session_id: str, t: int, n: int, interface: str):
        self.interface = _bind_interface(interface)
        self.service_name, self.port = service_name, port
        self.properties = {"proto": PROTOCOL, "sid": session_id, "t": str(t), "n": str(n)}
        self._azc = None
        self._info = None

    async def async_register(self) -> None:
        from zeroconf import IPVersion
        from zeroconf.asyncio import AsyncServiceInfo, AsyncZeroconf

        self._azc = AsyncZeroconf(interfaces=[self.interface], ip_version=IPVersion.V4Only)
        host_label = f"qrss-{self.properties['sid'][:8]}-{secrets.token_hex(2)}"
        self._info = AsyncServiceInfo(
            SERVICE_TYPE, f"{self.service_name}.{SERVICE_TYPE}",
            addresses=[socket.inet_aton(self.interface)], port=self.port,
            properties=self.properties, server=f"{host_label}.local.",
        )
        await self._azc.async_register_service(self._info, allow_name_change=True)

    async def async_unregister(self) -> None:
        if self._azc is not None:
            try:
                if self._info is not None:
                    await self._azc.async_unregister_service(self._info)
            finally:
                await self._azc.async_close()
                self._azc = None


def discover_collectors(interface: str, timeout: float = 4.0, session_id: str | None = None,
                        stop_early: bool = True) -> list[CollectorInfo]:
    """Browse for collectors on one interface. Results are UNTRUSTED hints:
    the handshake, not the advertisement, authenticates the collector."""
    from zeroconf import IPVersion, ServiceBrowser, ServiceListener, Zeroconf

    zc = Zeroconf(interfaces=[_bind_interface(interface)], ip_version=IPVersion.V4Only)
    found: dict[str, CollectorInfo] = {}
    done = threading.Event()

    class _Listener(ServiceListener):
        def add_service(self, zc, type_, name):
            info = zc.get_service_info(type_, name, timeout=2000)
            if info is None:
                return
            props = {k.decode(): (v.decode() if isinstance(v, bytes) else v) for k, v in info.properties.items()}
            if props.get("proto") != PROTOCOL:
                return
            if session_id and props.get("sid") != session_id:
                return
            try:
                t, n = int(props.get("t", 0)), int(props.get("n", 0))
            except ValueError:
                return
            found[name] = CollectorInfo(name=name.replace("." + SERVICE_TYPE, ""),
                                        addresses=info.parsed_addresses(), port=info.port,
                                        session_id=props.get("sid", ""), t=t, n=n, properties=props)
            if stop_early and session_id:
                done.set()

        def update_service(self, zc, type_, name):
            self.add_service(zc, type_, name)

        def remove_service(self, zc, type_, name):
            found.pop(name, None)

    browser = ServiceBrowser(zc, SERVICE_TYPE, _Listener())
    try:
        done.wait(timeout)
    finally:
        browser.cancel()
        zc.close()
    return [c for c in found.values() if c.addresses]


async def async_discover_collectors(interface: str, timeout: float = 4.0,
                                    session_id: str | None = None) -> list[CollectorInfo]:
    return await asyncio.get_running_loop().run_in_executor(
        None, lambda: discover_collectors(interface, timeout, session_id))
