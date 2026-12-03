"""Cryptographic building blocks (all from the `cryptography` package).

    AES-256-GCM   - encrypts the actual secret (text or file); only its key is shared
    HMAC-SHA256   - integrity tag on every share, so tampering is detected
    SHA-256       - fingerprints (hash of the shared key, hash of the plaintext)
    HKDF-SHA256   - derives session keys for the network layer
    X25519        - ephemeral Diffie-Hellman for the participant <-> collector session

Nothing here invents new primitives; it only wires standard ones together.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import struct
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import hmac as crypto_hmac
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

AES_KEY_SIZE = 32  # AES-256
GCM_NONCE_SIZE = 12  # 96-bit nonce, the GCM standard
HMAC_KEY_SIZE = 32
TOKEN_BYTES = 20  # 160-bit network token


class CryptoError(Exception):
    """Decryption or verification failed."""


# ---------------------------------------------------------------------------
# Encoding helpers
# ---------------------------------------------------------------------------
def b64encode(data: bytes) -> str:
    """URL-safe base64 without padding (QR- and JSON-friendly)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise CryptoError("invalid base64") from exc


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON so the same object always produces the same bytes to MAC."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


# ---------------------------------------------------------------------------
# Hashing and MACs
# ---------------------------------------------------------------------------
def sha256(data: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


def sha256_hex(data: bytes) -> str:
    return sha256(data).hex()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    mac = crypto_hmac.HMAC(key, hashes.SHA256())
    mac.update(data)
    return mac.finalize()


def hmac_verify(key: bytes, data: bytes, tag: bytes) -> bool:
    """Constant-time HMAC check."""
    mac = crypto_hmac.HMAC(key, hashes.SHA256())
    mac.update(data)
    try:
        mac.verify(tag)
        return True
    except InvalidSignature:
        return False


def hkdf(ikm: bytes, *, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


# ---------------------------------------------------------------------------
# Randomness and keys
# ---------------------------------------------------------------------------
def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def generate_aes_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def generate_hmac_key() -> bytes:
    return random_bytes(HMAC_KEY_SIZE)


def generate_session_id() -> str:
    """Short random id that ties shares, bundle and network session together."""
    return secrets.token_hex(8)


def generate_network_token() -> str:
    """160-bit pre-shared token, shown as 8 groups of 4 base32 characters.

    It must be high-entropy: the network handshake is keyed with it, and an
    active attacker could otherwise try to guess it offline.
    """
    raw = base64.b32encode(random_bytes(TOKEN_BYTES)).decode("ascii")  # 32 chars
    return "-".join(raw[i : i + 4] for i in range(0, len(raw), 4))


def normalize_token(token: str) -> str:
    """Accept tokens typed with or without dashes/spaces, any case."""
    return "".join(ch for ch in token.upper() if ch.isalnum())


def token_to_key(token: str, session_id: str) -> bytes:
    """Derive the 32-byte pre-shared key used by the network handshake."""
    normalized = normalize_token(token)
    if len(normalized) < 26:  # < ~128 bits of base32
        raise CryptoError("network token is too short")
    return hkdf(
        normalized.encode("ascii"),
        salt=b"qrss/network-token/v1",
        info=session_id.encode("ascii"),
    )


# ---------------------------------------------------------------------------
# AES-256-GCM
# ---------------------------------------------------------------------------
def aes_gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """Return (nonce, ciphertext||tag). A fresh random nonce is used every call."""
    nonce = random_bytes(GCM_NONCE_SIZE)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoError("decryption failed: wrong key or tampered ciphertext") from exc


# ---------------------------------------------------------------------------
# Secret envelope: what the dealer encrypts and the collector finally decrypts
# ---------------------------------------------------------------------------
@dataclass
class EncryptedSecret:
    """AES-GCM ciphertext of the secret plus the nonce. Safe to store without the key."""

    nonce: bytes
    ciphertext: bytes

    def to_dict(self) -> dict:
        return {"nonce": b64encode(self.nonce), "ciphertext": b64encode(self.ciphertext)}

    @classmethod
    def from_dict(cls, data: dict) -> "EncryptedSecret":
        return cls(nonce=b64decode(data["nonce"]), ciphertext=b64decode(data["ciphertext"]))


@dataclass
class DecryptedSecret:
    kind: str  # "text" or "file"
    data: bytes
    filename: str | None
    sha256: str  # hex digest of `data`, verified on decryption

    @property
    def text(self) -> str:
        return self.data.decode("utf-8")


def encrypt_secret(
    data: bytes, *, kind: str, filename: str | None = None, aad: bytes = b""
) -> tuple[bytes, EncryptedSecret]:
    """Encrypt a secret under a brand-new AES-256 key. Returns (key, envelope).

    The plaintext SHA-256 and the filename travel *inside* the ciphertext, so the
    stored envelope leaks neither (a plaintext hash in the clear would let anyone
    brute-force a weak secret offline).
    """
    if kind not in ("text", "file"):
        raise ValueError("kind must be 'text' or 'file'")
    header = canonical_json(
        {"kind": kind, "filename": filename, "sha256": sha256_hex(data), "size": len(data)}
    )
    plaintext = struct.pack(">I", len(header)) + header + data
    key = generate_aes_key()
    nonce, ciphertext = aes_gcm_encrypt(key, plaintext, aad)
    return key, EncryptedSecret(nonce=nonce, ciphertext=ciphertext)


def decrypt_secret(key: bytes, envelope: EncryptedSecret, aad: bytes = b"") -> DecryptedSecret:
    plaintext = aes_gcm_decrypt(key, envelope.nonce, envelope.ciphertext, aad)
    try:
        (header_len,) = struct.unpack(">I", plaintext[:4])
        header = json.loads(plaintext[4 : 4 + header_len])
        data = plaintext[4 + header_len :]
    except (struct.error, ValueError) as exc:
        raise CryptoError("malformed secret envelope") from exc
    if sha256_hex(data) != header.get("sha256") or len(data) != header.get("size"):
        raise CryptoError("secret hash mismatch after decryption")
    return DecryptedSecret(
        kind=header["kind"], data=data, filename=header.get("filename"), sha256=header["sha256"]
    )


# ---------------------------------------------------------------------------
# X25519 (ephemeral Diffie-Hellman for the network session)
# ---------------------------------------------------------------------------
def generate_x25519_keypair() -> tuple[X25519PrivateKey, bytes]:
    private = X25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return private, public


def x25519_shared_secret(private: X25519PrivateKey, peer_public: bytes) -> bytes:
    if len(peer_public) != 32:
        raise CryptoError("invalid X25519 public key")
    try:
        return private.exchange(X25519PublicKey.from_public_bytes(peer_public))
    except ValueError as exc:  # e.g. all-zero shared secret from a low-order point
        raise CryptoError("invalid X25519 public key") from exc
