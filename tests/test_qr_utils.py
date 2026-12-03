"""QR layer tests: encoding, printable cards, scanning, corrupted QR, tampered shares."""

import dataclasses
import json
import time

import numpy as np
import pytest
from PIL import Image, ImageDraw, ImageFilter

from secret_sharing import crypto_utils as cu
from secret_sharing import qr_utils as q


@pytest.fixture
def packet(session):
    return session.shares[0]


def test_text_round_trip(packet):
    text = q.encode_share_text(packet)
    assert text.startswith("QRSS1:")
    assert q.decode_share_text(text) == packet


def test_qr_image_round_trip(packet):
    assert q.scan_share_from_image(q.make_qr_image(q.encode_share_text(packet))) == packet


def test_printable_card_png_round_trip(packet, session, tmp_path):
    path = q.save_share_card(packet, tmp_path / "share_1.png", participant_name="Alice")
    assert path.exists()
    scanned = q.scan_share_from_image(path)
    assert scanned == packet
    assert scanned.verify_hmac(session.bundle.hmac_key)


def test_numpy_bgr_frame_input(packet):
    """Webcam frames arrive as BGR numpy arrays."""
    rgb = np.array(q.make_qr_image(q.encode_share_text(packet)))
    assert q.scan_share_from_image(rgb[:, :, ::-1].copy()) == packet


def test_slightly_blurred_photo_still_scans(packet):
    img = q.make_qr_image(q.encode_share_text(packet)).filter(ImageFilter.GaussianBlur(1.5))
    assert q.scan_share_from_image(img) == packet


def test_small_damage_is_corrected_by_error_correction(packet):
    img = q.make_qr_image(q.encode_share_text(packet))
    draw = ImageDraw.Draw(img)
    w, h = img.size
    # ~3% of the symbol blacked out in the data area (away from the finder patterns).
    draw.rectangle([w * 0.45, h * 0.45, w * 0.62, h * 0.62], fill="black")
    assert q.scan_share_from_image(img) == packet


def test_heavily_corrupted_qr_is_rejected(packet):
    img = q.make_qr_image(q.encode_share_text(packet))
    draw = ImageDraw.Draw(img)
    w, h = img.size
    draw.rectangle([0, 0, w * 0.6, h * 0.6], fill="white")  # wipe out over a third
    with pytest.raises(q.QRDecodeError):
        q.scan_share_from_image(img)


def test_image_without_qr_is_rejected():
    noise = Image.fromarray(np.random.default_rng(0).integers(0, 255, (300, 300), dtype=np.uint8))
    with pytest.raises(q.QRDecodeError):
        q.scan_share_from_image(noise)


def test_foreign_qr_code_is_rejected():
    img = q.make_qr_image("https://example.com/not-a-share")
    with pytest.raises(q.ShareFormatError):
        q.scan_share_from_image(img)


@pytest.mark.parametrize(
    "mangle",
    [
        lambda t: t[:-20],  # truncated
        lambda t: t[:30] + "!!!" + t[33:],  # invalid base64 characters
        lambda t: "QRSS1:" + cu.b64encode(b"{not json"),
        lambda t: t.replace("QRSS1:", "QRSS9:"),  # unknown prefix
    ],
)
def test_corrupted_payload_text_is_rejected(packet, mangle):
    with pytest.raises(q.ShareFormatError):
        q.decode_share_text(mangle(q.encode_share_text(packet)))


@pytest.mark.parametrize(
    "field,value",
    [
        ("share_id", 0),
        ("share_id", 6),
        ("t", 1),
        ("t", 9),
        ("version", 2),
        ("secret_hash", "abc"),
        ("share_value", cu.b64encode(b"\xff" * 33)),  # >= prime
        ("expires_at", "tomorrow"),
    ],
)
def test_structurally_invalid_share_is_rejected(packet, field, value):
    data = packet.to_dict()
    data[field] = value
    with pytest.raises(q.ShareFormatError):
        q.SharePacket.from_dict(data)


def test_extra_or_missing_fields_rejected(packet):
    data = packet.to_dict()
    with pytest.raises(q.ShareFormatError):
        q.SharePacket.from_dict({**data, "evil": 1})
    data.pop("hmac")
    with pytest.raises(q.ShareFormatError):
        q.SharePacket.from_dict(data)


def test_tampered_share_fails_hmac_even_after_rescanning(packet, session):
    """Attacker edits share_value and prints a new QR: it scans fine but the MAC fails."""
    original = packet.to_share()
    forged_value = cu.b64encode((original.y + 1).to_bytes(33, "big"))
    forged = dataclasses.replace(packet, share_value=forged_value)
    scanned = q.scan_share_from_image(q.make_qr_image(q.encode_share_text(forged)))
    assert scanned.share_value == forged_value
    assert not scanned.verify_hmac(session.bundle.hmac_key)
    assert packet.verify_hmac(session.bundle.hmac_key)


@pytest.mark.parametrize("field", ["t", "n", "expires_at", "share_id", "session_id"])
def test_any_metadata_change_breaks_hmac(packet, session, field):
    value = getattr(packet, field)
    new = value + "x" if isinstance(value, str) else value + 1
    assert not dataclasses.replace(packet, **{field: new}).verify_hmac(session.bundle.hmac_key)


def test_attacker_cannot_forge_mac_without_collector_key(packet, session):
    forged = dataclasses.replace(packet, expires_at=packet.expires_at + 10**6).signed(
        cu.generate_hmac_key()
    )
    assert not forged.verify_hmac(session.bundle.hmac_key)


def test_expiry(packet):
    assert not packet.is_expired()
    assert packet.is_expired(now=packet.expires_at)
    assert packet.is_expired(now=time.time() + 10**7)


def test_secret_hash_is_not_the_plaintext_hash(session):
    """A plaintext hash in the QR would let any holder brute-force weak secrets."""
    assert all(p.secret_hash != cu.sha256_hex(b"launch code: 0000-1111") for p in session.shares)
    assert "launch" not in json.dumps([p.to_dict() for p in session.shares])
