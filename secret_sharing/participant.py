"""Participant role: obtain a share from its QR code, keep it, send it to the collector.

Local storage ("share wallet")
    Shares can be saved as JSON files. With a passphrase, the share text is
    encrypted with AES-256-GCM under a key stretched by scrypt, so a stolen
    laptop does not hand over the share. Without a passphrase it is stored in
    the clear (equivalent to keeping the printed QR card).
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import crypto_utils as cu
from . import network
from .qr_utils import (
    ImageInput,
    SharePacket,
    decode_share_text,
    encode_share_text,
    scan_share_from_image,
    scan_share_from_webcam,
)

WALLET_FORMAT = "qrss-wallet/1"
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1


class ParticipantError(Exception):
    pass


def default_storage_dir() -> Path:
    return Path.home() / ".qrss" / "shares"


def _scrypt_key(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


class Participant:
    def __init__(self, name: str = "participant", storage_dir: str | Path | None = None):
        self.name = name
        self.storage_dir = Path(storage_dir) if storage_dir else default_storage_dir()

    # -- getting the share ----------------------------------------------------
    @staticmethod
    def scan_image(image: ImageInput) -> SharePacket:
        return scan_share_from_image(image)

    @staticmethod
    def scan_webcam(camera_index: int = 0, timeout_s: float = 60.0) -> SharePacket:
        return scan_share_from_webcam(camera_index, timeout_s)

    @staticmethod
    def from_text(text: str) -> SharePacket:
        return decode_share_text(text)

    # -- storing it ----------------------------------------------------------------
    def store(self, packet: SharePacket, passphrase: str | None = None,
              path: str | Path | None = None) -> Path:
        path = Path(path) if path else self.storage_dir / f"{packet.session_id}_share{packet.share_id}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        record: dict = {
            "format": WALLET_FORMAT,
            "session_id": packet.session_id,
            "share_id": packet.share_id,
            "stored_at": int(time.time()),
        }
        text = encode_share_text(packet)
        if passphrase:
            salt = cu.random_bytes(16)
            key = _scrypt_key(passphrase, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
            nonce, ct = cu.aes_gcm_encrypt(key, text.encode(), aad=WALLET_FORMAT.encode())
            record["protected"] = {
                "kdf": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
                "salt": cu.b64encode(salt), "nonce": cu.b64encode(nonce), "ciphertext": cu.b64encode(ct),
            }
        else:
            record["share"] = text
        path.write_text(json.dumps(record, indent=2), encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return path

    @staticmethod
    def is_protected(path: str | Path) -> bool:
        return "protected" in json.loads(Path(path).read_text(encoding="utf-8"))

    @staticmethod
    def load(path: str | Path, passphrase: str | None = None) -> SharePacket:
        record = json.loads(Path(path).read_text(encoding="utf-8"))
        if record.get("format") != WALLET_FORMAT:
            raise ParticipantError("not a QRSS share file")
        if "share" in record:
            return decode_share_text(record["share"])
        prot = record["protected"]
        if not passphrase:
            raise ParticipantError("this share file is passphrase-protected")
        key = _scrypt_key(passphrase, cu.b64decode(prot["salt"]), prot["n"], prot["r"], prot["p"])
        try:
            text = cu.aes_gcm_decrypt(key, cu.b64decode(prot["nonce"]), cu.b64decode(prot["ciphertext"]),
                                      aad=WALLET_FORMAT.encode())
        except cu.CryptoError as exc:
            raise ParticipantError("wrong passphrase or corrupted share file") from exc
        return decode_share_text(text.decode())

    def list_stored(self) -> list[Path]:
        if not self.storage_dir.exists():
            return []
        return sorted(self.storage_dir.glob("*.json"))

    # -- sending it ----------------------------------------------------------------
    @staticmethod
    def discover(interface: str, timeout: float = 4.0,
                 session_id: str | None = None) -> list[network.CollectorInfo]:
        return network.discover_collectors(interface, timeout=timeout, session_id=session_id)

    async def async_send(self, packet: SharePacket, host: str, port: int, token: str) -> dict:
        if packet.is_expired():
            raise ParticipantError("this share has expired; the collector would refuse it")
        return await network.send_share(host, port, token=token, share_text=encode_share_text(packet),
                                        session_id=packet.session_id, participant=self.name)

    def send(self, packet: SharePacket, host: str, port: int, token: str) -> dict:
        return asyncio.run(self.async_send(packet, host, port, token))
