"""Collector role (network-independent logic).

The collector receives shares one at a time, validates each, and as soon as t
valid shares are present it reconstructs the AES key (Lagrange interpolation),
checks it against secret_hash, and decrypts the secret.

Validation order for each incoming share
    1. well-formed?                     -> MALFORMED
    2. collector session still open?    -> SESSION_EXPIRED / SESSION_COMPLETE
    3. same session?                    -> WRONG_SESSION
    4. HMAC valid (not tampered)?       -> BAD_HMAC
    5. t / n / secret_hash match?       -> PARAM_MISMATCH
    6. not expired?                     -> EXPIRED
    7. share_id not seen before?        -> DUPLICATE (same value) / CONFLICT (different value)

The network layer calls `submit_text` from its own thread, and the UI reads
progress from another, so all state is guarded by a lock.
"""

from __future__ import annotations

import itertools
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable

from . import crypto_utils as cu
from .dealer import CollectorBundle, secret_aad
from .qr_utils import ShareFormatError, SharePacket, decode_share_text
from .threshold_sharing import ThresholdSharingError, reconstruct_bytes


class Code(str, Enum):
    ACCEPTED = "ACCEPTED"
    MALFORMED = "MALFORMED"
    WRONG_SESSION = "WRONG_SESSION"
    BAD_HMAC = "BAD_HMAC"
    PARAM_MISMATCH = "PARAM_MISMATCH"
    EXPIRED = "EXPIRED"
    DUPLICATE = "DUPLICATE"
    CONFLICT = "CONFLICT"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    SESSION_COMPLETE = "SESSION_COMPLETE"
    RECONSTRUCTION_FAILED = "RECONSTRUCTION_FAILED"
    # Network-level events (recorded by network.CollectorServer for the live log)
    CONNECTED = "CONNECTED"
    AUTH_FAILED = "AUTH_FAILED"
    REPLAY = "REPLAY"
    PROTOCOL_ERROR = "PROTOCOL_ERROR"


@dataclass(frozen=True)
class SubmitResult:
    accepted: bool
    code: Code
    message: str
    received: int
    threshold: int
    complete: bool

    @property
    def progress_text(self) -> str:
        return f"{self.received}/{self.threshold} shares received"

    def to_dict(self) -> dict:
        return {
            "accepted": self.accepted,
            "code": self.code.value,
            "message": self.message,
            "received": self.received,
            "threshold": self.threshold,
            "complete": self.complete,
        }


@dataclass(frozen=True)
class Event:
    timestamp: float
    participant: str
    code: Code
    message: str
    share_id: int | None = None


@dataclass
class _Received:
    packet: SharePacket
    participant: str
    received_at: float


@dataclass
class Collector:
    bundle: CollectorBundle
    clock: Callable[[], float] = time.time
    _received: dict[int, _Received] = field(default_factory=dict, init=False)
    _events: list[Event] = field(default_factory=list, init=False)
    _result: cu.DecryptedSecret | None = field(default=None, init=False)
    _error: str | None = field(default=None, init=False)
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False)
    _listeners: list[Callable[[Event], None]] = field(default_factory=list, init=False)

    # -- read-only views -----------------------------------------------------
    @property
    def threshold(self) -> int:
        return self.bundle.t

    @property
    def received_count(self) -> int:
        with self._lock:
            return len(self._received)

    @property
    def received_ids(self) -> list[int]:
        with self._lock:
            return sorted(self._received)

    @property
    def complete(self) -> bool:
        return self._result is not None

    @property
    def result(self) -> cu.DecryptedSecret | None:
        return self._result

    @property
    def error(self) -> str | None:
        return self._error

    @property
    def events(self) -> list[Event]:
        with self._lock:
            return list(self._events)

    @property
    def progress_text(self) -> str:
        return f"{min(self.received_count, self.threshold)}/{self.threshold} shares received"

    def add_listener(self, callback: Callable[[Event], None]) -> None:
        self._listeners.append(callback)

    def log_event(self, participant: str, code: Code, message: str) -> None:
        """Record a non-share event (e.g. a failed network login) in the live log."""
        with self._lock:
            self._emit(participant, code, message)

    # -- submission ------------------------------------------------------------
    def submit_text(self, text: str, participant: str = "unknown") -> SubmitResult:
        """Entry point for raw QR text (from a scan or from the network)."""
        try:
            packet = decode_share_text(text)
        except ShareFormatError as exc:
            return self._finish(False, Code.MALFORMED, f"malformed share: {exc}", participant)
        return self.submit(packet, participant)

    def submit(self, packet: SharePacket, participant: str = "unknown") -> SubmitResult:
        with self._lock:
            b = self.bundle
            now = self.clock()
            sid = packet.share_id

            if self._result is not None:
                return self._finish(False, Code.SESSION_COMPLETE,
                                    "secret already reconstructed; share not needed", participant, sid)
            if now >= b.expires_at:
                return self._finish(False, Code.SESSION_EXPIRED, "collector session has expired",
                                    participant, sid)
            if packet.session_id != b.session_id:
                return self._finish(False, Code.WRONG_SESSION,
                                    "share belongs to a different session", participant, sid)
            if not packet.verify_hmac(b.hmac_key):
                return self._finish(False, Code.BAD_HMAC,
                                    "HMAC check failed: share was tampered with or forged",
                                    participant, sid)
            if (packet.t, packet.n, packet.secret_hash) != (b.t, b.n, b.secret_hash):
                return self._finish(False, Code.PARAM_MISMATCH,
                                    "share parameters do not match this session", participant, sid)
            if packet.is_expired(now):
                return self._finish(False, Code.EXPIRED, "share has expired", participant, sid)

            existing = self._received.get(sid)
            if existing is not None:
                if existing.packet.share_value == packet.share_value:
                    return self._finish(False, Code.DUPLICATE,
                                        f"share {sid} was already submitted by {existing.participant}",
                                        participant, sid)
                return self._finish(False, Code.CONFLICT,
                                    f"conflicting value for share {sid}", participant, sid)

            self._received[sid] = _Received(packet, participant, now)
            self._finish(True, Code.ACCEPTED, f"share {sid} accepted", participant, sid)

            if len(self._received) >= b.t:
                self._reconstruct()
            return self._result_for(True, Code.ACCEPTED, f"share {sid} accepted")

    # -- reconstruction ----------------------------------------------------------
    def _reconstruct(self) -> None:
        """Interpolate the key, verify its hash, decrypt. Tries other subsets if needed."""
        b = self.bundle
        shares = [r.packet.to_share() for r in self._received.values()]
        for subset in itertools.combinations(shares, b.t):
            try:
                key = reconstruct_bytes(subset, length=cu.AES_KEY_SIZE, t=b.t)
            except ThresholdSharingError:
                continue
            if cu.sha256_hex(key) != b.secret_hash:
                continue  # wrong combination (cannot happen with valid HMACs)
            try:
                self._result = cu.decrypt_secret(key, b.encrypted_secret, secret_aad(b.session_id))
            except cu.CryptoError as exc:
                self._error = f"key verified but decryption failed: {exc}"
                self._emit("collector", Code.RECONSTRUCTION_FAILED, self._error)
                return
            self._error = None
            self._emit("collector", Code.SESSION_COMPLETE,
                       f"secret reconstructed from shares {sorted(s.x for s in subset)}")
            return
        self._error = "no combination of received shares matches the secret hash"
        self._emit("collector", Code.RECONSTRUCTION_FAILED, self._error)

    # -- helpers -------------------------------------------------------------------
    def _result_for(self, accepted: bool, code: Code, message: str) -> SubmitResult:
        return SubmitResult(
            accepted=accepted,
            code=code,
            message=message,
            received=len(self._received),
            threshold=self.bundle.t,
            complete=self._result is not None,
        )

    def _finish(self, accepted: bool, code: Code, message: str, participant: str,
                share_id: int | None = None) -> SubmitResult:
        with self._lock:
            self._emit(participant, code, message, share_id)
            return self._result_for(accepted, code, message)

    def _emit(self, participant: str, code: Code, message: str, share_id: int | None = None) -> None:
        event = Event(self.clock(), participant, code, message, share_id)
        self._events.append(event)
        for callback in list(self._listeners):
            try:
                callback(event)
            except Exception:  # a broken UI listener must never break collection
                pass
