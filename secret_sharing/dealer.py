"""Dealer role: encrypt the secret, split the key, produce QR cards and the collector bundle.

Outputs of one dealing session
------------------------------
* n share cards (PNG)        -> one per participant, printed or shown on screen
* collector_bundle.json      -> handed to whoever runs the collector. Holds the
                                AES-GCM ciphertext, the share-HMAC key and the
                                network token, but NOT the AES key: the key only
                                exists as shares, so the bundle alone is useless.
* network token              -> told to every participant out-of-band (spoken,
                                written on a whiteboard). Never printed on a card.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypedDict

from . import crypto_utils as cu
from .qr_utils import SharePacket, save_share_card
from .threshold_sharing import split_bytes, validate_parameters

BUNDLE_VERSION = 1
DEFAULT_VALIDITY_S = 24 * 3600
MAX_SECRET_BYTES = 50 * 1024 * 1024  # 50 MiB: the ciphertext lives in a JSON bundle


def secret_aad(session_id: str) -> bytes:
    """Associated data binding the ciphertext to its session."""
    return f"qrss/secret/v1/{session_id}".encode("ascii")


@dataclass
class CollectorBundle:
    """Everything a collector needs except the key itself."""

    session_id: str
    t: int
    n: int
    secret_hash: str  # SHA-256 of the AES key; identical in every share
    hmac_key: bytes  # verifies share HMACs (participants never see it)
    network_token: str  # pre-shared token that authenticates participants
    encrypted_secret: cu.EncryptedSecret
    created_at: int
    expires_at: int
    version: int = BUNDLE_VERSION

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "session_id": self.session_id,
            "t": self.t,
            "n": self.n,
            "secret_hash": self.secret_hash,
            "hmac_key": cu.b64encode(self.hmac_key),
            "network_token": self.network_token,
            "encrypted_secret": self.encrypted_secret.to_dict(),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "CollectorBundle":
        if data.get("version") != BUNDLE_VERSION:
            raise ValueError("unsupported collector bundle version")
        validate_parameters(data["t"], data["n"])
        return cls(
            session_id=data["session_id"],
            t=data["t"],
            n=data["n"],
            secret_hash=data["secret_hash"],
            hmac_key=cu.b64decode(data["hmac_key"]),
            network_token=data["network_token"],
            encrypted_secret=cu.EncryptedSecret.from_dict(data["encrypted_secret"]),
            created_at=data["created_at"],
            expires_at=data["expires_at"],
        )

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_json(cls, text: str | bytes) -> "CollectorBundle":
        return cls.from_dict(json.loads(text))

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json(), encoding="utf-8")
        _restrict_permissions(path)
        return path

    @classmethod
    def load(cls, path: str | Path) -> "CollectorBundle":
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


class ExportedFiles(TypedDict):
    cards: list[Path]
    bundle: Path


@dataclass
class DealingSession:
    bundle: CollectorBundle
    shares: list[SharePacket]
    participant_names: list[str] = field(default_factory=list)

    @property
    def session_id(self) -> str:
        return self.bundle.session_id

    @property
    def network_token(self) -> str:
        return self.bundle.network_token

    def name_for(self, share_id: int) -> str:
        if 0 < share_id <= len(self.participant_names) and self.participant_names[share_id - 1]:
            return self.participant_names[share_id - 1]
        return f"Participant {share_id}"

    def export(self, out_dir: str | Path) -> ExportedFiles:
        """Write share_<i>.png cards and collector_bundle.json into out_dir."""
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        cards = [
            save_share_card(p, out / f"share_{p.share_id}.png", self.name_for(p.share_id))
            for p in self.shares
        ]
        bundle_path = self.bundle.save(out / "collector_bundle.json")
        return {"cards": cards, "bundle": bundle_path}


class Dealer:
    """Creates dealing sessions. Holds no state between sessions."""

    def __init__(self, clock=time.time):
        self._clock = clock

    def create_session(
        self,
        secret: bytes,
        *,
        kind: str = "text",
        filename: str | None = None,
        t: int = 3,
        n: int = 5,
        validity_s: int = DEFAULT_VALIDITY_S,
        participant_names: list[str] | None = None,
    ) -> DealingSession:
        validate_parameters(t, n)
        if not secret:
            raise ValueError("secret must not be empty")
        if len(secret) > MAX_SECRET_BYTES:
            raise ValueError(f"secret larger than {MAX_SECRET_BYTES // (1024 * 1024)} MiB")
        if validity_s <= 0:
            raise ValueError("validity must be positive")

        session_id = cu.generate_session_id()
        now = int(self._clock())
        expires_at = now + int(validity_s)

        # 1. Encrypt the secret under a fresh AES-256 key.
        key, envelope = cu.encrypt_secret(
            secret, kind=kind, filename=filename, aad=secret_aad(session_id)
        )
        # 2. Split only the 32-byte key into n shares (any t recover it).
        raw_shares = split_bytes(key, t, n)
        secret_hash = cu.sha256_hex(key)
        # 3. Sign every share with a key only the collector will hold.
        hmac_key = cu.generate_hmac_key()
        packets = [
            SharePacket.from_share(
                s, session_id=session_id, t=t, n=n, secret_hash=secret_hash, expires_at=expires_at
            ).signed(hmac_key)
            for s in raw_shares
        ]
        # The dealer must forget the key. Python cannot wipe immutable bytes, but we
        # at least drop every reference so nothing here keeps it alive.
        del key, raw_shares

        bundle = CollectorBundle(
            session_id=session_id,
            t=t,
            n=n,
            secret_hash=secret_hash,
            hmac_key=hmac_key,
            network_token=cu.generate_network_token(),
            encrypted_secret=envelope,
            created_at=now,
            expires_at=expires_at,
        )
        return DealingSession(bundle=bundle, shares=packets, participant_names=participant_names or [])

    def create_text_session(self, text: str, **kwargs) -> DealingSession:
        return self.create_session(text.encode("utf-8"), kind="text", **kwargs)

    def create_file_session(self, path: str | Path, **kwargs) -> DealingSession:
        path = Path(path)
        return self.create_session(path.read_bytes(), kind="file", filename=path.name, **kwargs)


def _restrict_permissions(path: Path) -> None:
    """Owner read/write only (effective on POSIX; best effort on Windows)."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
