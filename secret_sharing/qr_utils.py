"""QR layer: share <-> JSON/base64 <-> QR image, plus scanning from file or webcam.

Wire format of one share (the text stored inside the QR code):

    QRSS1:<base64url( canonical JSON )>

    {
      "version": 1,
      "session_id": "9f2c41d07a6be315",   # ties shares to one dealing session
      "share_id": 2,                       # x-coordinate (1..n)
      "share_value": "<base64url 33 bytes>",  # y = f(x) in GF(p)
      "t": 3, "n": 5,
      "secret_hash": "<hex sha256 of the shared AES key>",
      "expires_at": 1767225600,            # unix time after which collectors refuse it
      "hmac": "<base64url HMAC-SHA256 over all fields above>"
    }

The HMAC key is held by the collector only (see dealer.py), so a participant or an
eavesdropper cannot alter a share and fix up the tag.
"""

from __future__ import annotations

import binascii
import json
import time
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Union

import numpy as np
import qrcode
from PIL import Image, ImageDraw, ImageFont
from qrcode.constants import ERROR_CORRECT_Q

from . import crypto_utils as cu
from .threshold_sharing import MAX_SHARES, Share, decode_share_value, encode_share_value

QR_PREFIX = "QRSS1:"
FORMAT_VERSION = 1

# --- Optional decoders -------------------------------------------------------
# pyzbar needs the zbar DLL (on Windows: the VC++ 2013 runtime). OpenCV is the fallback.
try:
    from pyzbar import pyzbar as _pyzbar

    PYZBAR_AVAILABLE = True
except (ImportError, OSError):  # OSError covers "could not find libzbar-64.dll"
    _pyzbar = None
    PYZBAR_AVAILABLE = False

try:
    import cv2

    OPENCV_AVAILABLE = True
except ImportError:  # pragma: no cover - opencv is a hard requirement in requirements.txt
    cv2 = None
    OPENCV_AVAILABLE = False


class ShareFormatError(ValueError):
    """The QR text is not a well-formed share."""


class QRDecodeError(ValueError):
    """No readable QR code was found in the image."""


ImageInput = Union[str, Path, Image.Image, np.ndarray]


# ---------------------------------------------------------------------------
# Share record
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SharePacket:
    version: int
    session_id: str
    share_id: int
    share_value: str  # base64url of the fixed-width y value
    t: int
    n: int
    secret_hash: str
    expires_at: int
    hmac: str = ""

    # -- conversions ---------------------------------------------------------
    @classmethod
    def from_share(
        cls, share: Share, *, session_id: str, t: int, n: int, secret_hash: str, expires_at: int
    ) -> "SharePacket":
        return cls(
            version=FORMAT_VERSION,
            session_id=session_id,
            share_id=share.x,
            share_value=cu.b64encode(encode_share_value(share.y)),
            t=t,
            n=n,
            secret_hash=secret_hash,
            expires_at=int(expires_at),
        )

    def to_share(self) -> Share:
        try:
            return Share(self.share_id, decode_share_value(cu.b64decode(self.share_value)))
        except (ValueError, cu.CryptoError) as exc:
            raise ShareFormatError(f"bad share_value: {exc}") from exc

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "SharePacket":
        """Strictly validate untrusted input (it came from a QR code or the network)."""
        if not isinstance(data, dict):
            raise ShareFormatError("share must be a JSON object")
        expected = set(cls.__dataclass_fields__)
        if set(data) != expected:
            raise ShareFormatError(f"share fields must be exactly {sorted(expected)}")

        ints = ("version", "share_id", "t", "n", "expires_at")
        for name in ints:
            if not isinstance(data[name], int) or isinstance(data[name], bool):
                raise ShareFormatError(f"{name} must be an integer")
        for name in ("session_id", "share_value", "secret_hash", "hmac"):
            if not isinstance(data[name], str):
                raise ShareFormatError(f"{name} must be a string")

        if data["version"] != FORMAT_VERSION:
            raise ShareFormatError(f"unsupported share version {data['version']}")
        if not 2 <= data["t"] <= data["n"] <= MAX_SHARES:
            raise ShareFormatError("invalid t/n")
        if not 1 <= data["share_id"] <= data["n"]:
            raise ShareFormatError("share_id out of range")
        if len(data["secret_hash"]) != 64 or not _is_hex(data["secret_hash"]):
            raise ShareFormatError("secret_hash must be 64 hex characters")
        if not 1 <= len(data["session_id"]) <= 64:
            raise ShareFormatError("bad session_id")

        packet = cls(**data)
        packet.to_share()  # validates share_value decoding and field range
        return packet

    # -- integrity -------------------------------------------------------------
    def signing_bytes(self) -> bytes:
        """Every field except the tag, in canonical form."""
        body = self.to_dict()
        body.pop("hmac")
        return cu.canonical_json(body)

    def signed(self, hmac_key: bytes) -> "SharePacket":
        return replace(self, hmac=cu.b64encode(cu.hmac_sha256(hmac_key, self.signing_bytes())))

    def verify_hmac(self, hmac_key: bytes) -> bool:
        try:
            tag = cu.b64decode(self.hmac)
        except cu.CryptoError:
            return False
        return cu.hmac_verify(hmac_key, self.signing_bytes(), tag)

    def is_expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) >= self.expires_at


def _is_hex(text: str) -> bool:
    try:
        bytes.fromhex(text)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Text encoding (what goes inside the QR)
# ---------------------------------------------------------------------------
def encode_share_text(packet: SharePacket) -> str:
    return QR_PREFIX + cu.b64encode(cu.canonical_json(packet.to_dict()))


def decode_share_text(text: str) -> SharePacket:
    text = text.strip()
    if not text.startswith(QR_PREFIX):
        raise ShareFormatError("not a QRSS share (missing QRSS1: prefix)")
    try:
        raw = cu.b64decode(text[len(QR_PREFIX) :])
        data = json.loads(raw.decode("utf-8"))
    except (cu.CryptoError, UnicodeDecodeError, json.JSONDecodeError, binascii.Error) as exc:
        raise ShareFormatError("share payload is corrupted") from exc
    return SharePacket.from_dict(data)


# ---------------------------------------------------------------------------
# QR generation
# ---------------------------------------------------------------------------
def make_qr_image(text: str, box_size: int = 8, border: int = 4) -> Image.Image:
    """Plain black-on-white QR. Level Q tolerates ~25% damage (good for printed cards)."""
    qr = qrcode.QRCode(error_correction=ERROR_CORRECT_Q, box_size=box_size, border=border)
    qr.add_data(text)
    qr.make(fit=True)
    return qr.make_image(fill_color="black", back_color="white").convert("RGB")


def _font(size: int) -> ImageFont.ImageFont | ImageFont.FreeTypeFont:
    for name in ("arialbd.ttf", "arial.ttf", "DejaVuSans-Bold.ttf", "DejaVuSans.ttf"):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default(size=size)


def make_share_card(packet: SharePacket, participant_name: str | None = None) -> Image.Image:
    """Printable card: heading, the QR, and human-readable metadata (no secret material)."""
    qr_img = make_qr_image(encode_share_text(packet), box_size=7)
    pad = 36
    width = max(qr_img.width + 2 * pad, 620)
    header_h, footer_h = 120, 170
    card = Image.new("RGB", (width, header_h + qr_img.height + footer_h), "white")
    draw = ImageDraw.Draw(card)

    title = f"Secret share {packet.share_id} of {packet.n}"
    draw.text((pad, 28), title, fill="black", font=_font(34))
    who = participant_name or f"Participant {packet.share_id}"
    draw.text((pad, 74), who, fill=(70, 70, 70), font=_font(22))

    card.paste(qr_img, ((width - qr_img.width) // 2, header_h))

    y = header_h + qr_img.height + 12
    expiry = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(packet.expires_at))
    lines = [
        f"Any {packet.t} of {packet.n} shares reconstruct the secret.",
        f"Session: {packet.session_id}",
        f"Valid until: {expiry}",
        "Keep this card private. Do not photograph or share it.",
    ]
    small = _font(18)
    for line in lines:
        draw.text((pad, y), line, fill="black", font=small)
        y += 30
    draw.rectangle([4, 4, card.width - 5, card.height - 5], outline=(160, 160, 160), width=2)
    return card


def save_share_card(packet: SharePacket, path: str | Path, participant_name: str | None = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    make_share_card(packet, participant_name).save(path)
    return path


# ---------------------------------------------------------------------------
# QR decoding
# ---------------------------------------------------------------------------
def available_decoders() -> list[str]:
    names = []
    if PYZBAR_AVAILABLE:
        names.append("pyzbar")
    if OPENCV_AVAILABLE:
        names.append("opencv")
    return names


def _to_gray_array(image: ImageInput) -> np.ndarray:
    if isinstance(image, (str, Path)):
        with Image.open(image) as img:
            return np.array(img.convert("L"))
    if isinstance(image, Image.Image):
        return np.array(image.convert("L"))
    if isinstance(image, np.ndarray):
        if image.ndim == 2:
            return image
        if cv2 is not None:
            return cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
        return np.array(Image.fromarray(image).convert("L"))
    raise TypeError(f"unsupported image type: {type(image)!r}")


def _decode_with_pyzbar(gray: np.ndarray) -> list[str]:
    if _pyzbar is None:
        return []
    results = _pyzbar.decode(Image.fromarray(gray), symbols=[_pyzbar.ZBarSymbol.QRCODE])
    return [r.data.decode("utf-8", errors="replace") for r in results]


def _decode_with_opencv(gray: np.ndarray) -> list[str]:
    if cv2 is None:
        return []
    found: list[str] = []
    detectors = [cv2.QRCodeDetector()]
    if hasattr(cv2, "QRCodeDetectorAruco"):
        detectors.append(cv2.QRCodeDetectorAruco())
    for detector in detectors:
        try:
            ok, texts, _points, _ = detector.detectAndDecodeMulti(gray)
            if ok:
                found.extend(t for t in texts if t)
        except cv2.error:
            pass
        if not found:
            try:
                text, _points, _ = detector.detectAndDecode(gray)
                if text:
                    found.append(text)
            except cv2.error:
                pass
        if found:
            break
    return found


def decode_qr_texts(image: ImageInput) -> list[str]:
    """Return every QR payload found in the image (may be empty)."""
    gray = _to_gray_array(image)
    variants = [gray]
    if cv2 is not None:
        # Retry on an upscaled, binarised copy: helps with small or low-contrast photos.
        big = cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
        _, binary = cv2.threshold(big, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        variants.append(binary)
    for variant in variants:
        texts = _decode_with_pyzbar(variant) or _decode_with_opencv(variant)
        if texts:
            return list(dict.fromkeys(texts))  # de-duplicate, keep order
    return []


def scan_share_from_image(image: ImageInput) -> SharePacket:
    """Decode the first QRSS share in an image file / PIL image / numpy frame."""
    texts = decode_qr_texts(image)
    if not texts:
        raise QRDecodeError("no readable QR code found (damaged, blurry or not a QR image)")
    errors = []
    for text in texts:
        try:
            return decode_share_text(text)
        except ShareFormatError as exc:
            errors.append(str(exc))
    raise ShareFormatError("QR code found but it is not a valid share: " + "; ".join(errors))


def scan_share_from_webcam(
    camera_index: int = 0, timeout_s: float = 60.0, show_window: bool = True
) -> SharePacket:
    """Open the webcam and return the first valid share seen. Press 'q' to cancel."""
    if cv2 is None:
        raise QRDecodeError("OpenCV is required for webcam scanning")
    capture = cv2.VideoCapture(camera_index)
    if not capture.isOpened():
        raise QRDecodeError(f"cannot open camera {camera_index}")
    deadline = time.monotonic() + timeout_s
    try:
        while time.monotonic() < deadline:
            ok, frame = capture.read()
            if not ok:
                continue
            for text in decode_qr_texts(frame):
                try:
                    return decode_share_text(text)
                except ShareFormatError:
                    continue  # some other QR code in view; keep looking
            if show_window:
                cv2.putText(frame, "Show your share QR - press q to cancel", (10, 30),
                            cv2.FONT_HERSHEY_SIMPLEX, 0.7, (0, 200, 0), 2)
                cv2.imshow("QRSS scanner", frame)
                if cv2.waitKey(1) & 0xFF == ord("q"):
                    break
        raise QRDecodeError("no share QR detected before timeout / cancel")
    finally:
        capture.release()
        if show_window:
            cv2.destroyAllWindows()
