"""Phone page: lets a participant send their share from a phone's web browser.

The participant program needs Python, so a phone cannot run it. Instead, while
the collector runs, this small web server on the laptop serves one mobile page
on the collector's own Wi-Fi interface:

    phone browser --HTTP over the shared Wi-Fi--> PhoneGateway --> Collector.submit()

The phone sends a photo of its QR card (or the card's text) with the network
token. The laptop checks the token, decodes the QR and hands the share to the
same Collector the encrypted port feeds, so every share check (HMAC, duplicate,
expiry, session) and the live log are the same for both paths.

Trade-off, stated plainly: the phone-to-laptop hop is plain HTTP. Someone on the
same Wi-Fi who can capture traffic could read a share and the token in transit,
so use it on a hotspot or Wi-Fi with a password (WPA2/WPA3 encrypts the radio
link) and close the page when it is not needed. It never serves the dealer or
collector screens. Defences: token check with per-IP lockout, Host and Origin
checks (blocks DNS rebinding and cross-site posts), a strict Content Security
Policy, size limits, no caching, and binding to one interface only.
"""

from __future__ import annotations

import base64
import binascii
import errno
import hmac
import html
import io
import json
import socket
import socketserver
import string
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, cast
from urllib.parse import quote, urlsplit

from PIL import Image, UnidentifiedImageError

from . import crypto_utils as cu
from .collector import Code, Collector, SubmitResult
from .network import LOCKOUT_S, LoginLimiter
from .qr_utils import QR_PREFIX, decode_qr_texts

DEFAULT_PORT = 47701               # next to the collector's default 47700
MAX_BODY_BYTES = 12 * 1024 * 1024  # a phone photo, base64-encoded
MAX_TEXT_CHARS = 4096
MAX_NAME_CHARS = 40
MAX_TOKEN_CHARS = 128
MAX_PIXELS = 60_000_000            # refuse absurd images before decoding them
DECODE_SIZES = (1600, 3000)        # longest side tried when decoding a photo
DECODE_SLOTS = 2                   # photos decoded at the same time
STATIC_DIR = Path(__file__).with_name("phone_page")

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; "
        "connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

# Collector result codes in plain words for the person holding the phone.
FRIENDLY: dict[Code, tuple[str, str]] = {
    Code.DUPLICATE: ("Already received", "The collector already has this card. Nothing more to do."),
    Code.CONFLICT: ("Rejected", "A different card with the same number was already received."),
    Code.BAD_HMAC: ("Rejected: card failed its tamper check",
                    "This card was changed, damaged in a way that alters it, or not made by this dealer."),
    Code.WRONG_SESSION: ("Wrong secret", "This card belongs to a different session than the one being collected."),
    Code.PARAM_MISMATCH: ("Rejected", "This card does not match the session being collected."),
    Code.EXPIRED: ("Card expired", "This card is past its 'valid until' time."),
    Code.SESSION_EXPIRED: ("Session closed", "The collector's session has expired."),
    Code.SESSION_COMPLETE: ("Not needed", "The secret was already unlocked on the collector."),
    Code.MALFORMED: ("Not a share card", "A QR code was read, but it is not a valid share card."),
}
SOFT_REJECTIONS = {Code.DUPLICATE, Code.SESSION_COMPLETE}  # shown as a warning, not an error


class _Reject(Exception):
    """A request the phone page refuses before it reaches the collector."""

    def __init__(self, status: HTTPStatus, code: str, title: str, detail: str, *, log: bool = False):
        super().__init__(detail)
        self.status, self.code, self.title, self.detail, self.log = status, code, title, detail, log


def _clean_name(name: object) -> str:
    text = name if isinstance(name, str) else ""
    cleaned = "".join(ch for ch in text if ch.isprintable())[:MAX_NAME_CHARS].strip()
    return cleaned or "phone"


class PhoneGateway:
    """The phone page for one running collector. start() / stop() from any thread."""

    def __init__(self, collector: Collector, host: str, port: int = DEFAULT_PORT, *,
                 clock: Callable[[], float] = time.time):
        if host in ("", "0.0.0.0"):
            raise ValueError("bind the phone page to one interface (the collector's), not to every interface")
        self.collector = collector
        self.host, self.port = host, port
        self.clock = clock
        self.limiter = LoginLimiter(clock)
        self._expected_token = cu.normalize_token(collector.bundle.network_token).encode()
        self._decode_slots = threading.BoundedSemaphore(DECODE_SLOTS)
        self._httpd: _PhoneHTTPServer | None = None
        self._thread: threading.Thread | None = None

        b = collector.bundle
        page = string.Template((STATIC_DIR / "index.html").read_text(encoding="utf-8"))
        self.page_html = page.substitute(session_id=html.escape(b.session_id), t=b.t, n=b.n).encode("utf-8")
        self.assets = {
            "/app.js": ((STATIC_DIR / "app.js").read_bytes(), "text/javascript; charset=utf-8"),
            "/app.css": ((STATIC_DIR / "app.css").read_bytes(), "text/css; charset=utf-8"),
        }

    # -- lifecycle -----------------------------------------------------------------
    @property
    def running(self) -> bool:
        return self._httpd is not None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/"

    def link(self, include_token: bool = False) -> str:
        """The address to open on the phone; optionally with the token in the #fragment,
        which browsers never send to the server."""
        if not include_token:
            return self.url
        return f"{self.url}#t={quote(self.collector.bundle.network_token, safe='')}"

    @property
    def allowed_hosts(self) -> set[str]:
        hosts = {f"{self.host}:{self.port}"}
        if self.host == "127.0.0.1":
            hosts.add(f"localhost:{self.port}")
        return hosts

    def start(self) -> "PhoneGateway":
        if self._httpd is not None:
            return self
        httpd = _PhoneHTTPServer((self.host, self.port), self)
        self.port = int(httpd.server_address[1])
        self._httpd = httpd
        self._thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.25},
                                        name="qrss-phone-page", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        httpd, self._httpd = self._httpd, None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    # -- the one API call ------------------------------------------------------------
    def handle_submit(self, ip: str, payload: Any) -> tuple[HTTPStatus, dict]:
        """Check one phone submission and pass it to the collector. Returns (status, reply)."""
        label = f"{_clean_name(payload.get('participant') if isinstance(payload, dict) else None)} (phone {ip})"
        try:
            if self.limiter.is_locked(ip):
                raise _Reject(HTTPStatus.TOO_MANY_REQUESTS, "LOCKED_OUT", "Too many wrong tokens",
                              f"Wait {int(LOCKOUT_S)} seconds, then try again with the right token.")
            if not isinstance(payload, dict):
                raise _Reject(HTTPStatus.BAD_REQUEST, "BAD_REQUEST", "Bad request", "Expected a JSON object.")
            token = payload.get("token")
            if not isinstance(token, str) or not token.strip() or len(token) > MAX_TOKEN_CHARS:
                raise _Reject(HTTPStatus.BAD_REQUEST, "BAD_REQUEST", "Network token missing",
                              "Type the token the dealer told you.")
            self._check_token(ip, label, token)
            share_text = self._share_text(payload)
        except _Reject as rej:
            if rej.log:
                self.collector.log_event(label, Code.MALFORMED, f"phone page: {rej.detail}")
            return rej.status, {"ok": False, "level": "error", "code": rej.code,
                                "title": rej.title, "detail": rej.detail}
        return HTTPStatus.OK, self._reply(self.collector.submit_text(share_text, label))

    def _check_token(self, ip: str, label: str, token: str) -> None:
        given = cu.normalize_token(token).encode()
        if hmac.compare_digest(given, self._expected_token):
            return
        self.collector.log_event(label, Code.AUTH_FAILED, "wrong network token on the phone page")
        if self.limiter.record_failure(ip):
            self.collector.log_event(ip, Code.AUTH_FAILED,
                                     f"{ip} locked out of the phone page for {int(LOCKOUT_S)} s")
        raise _Reject(HTTPStatus.FORBIDDEN, Code.AUTH_FAILED.value, "Wrong network token",
                      "Check the token with the dealer and try again.")

    def _share_text(self, payload: dict) -> str:
        image, text = payload.get("image"), payload.get("text")
        if isinstance(text, str) and text.strip() and not image:
            if len(text) > MAX_TEXT_CHARS:
                raise _Reject(HTTPStatus.BAD_REQUEST, "BAD_REQUEST", "Text too long",
                              "That is not a share card's text.", log=True)
            return text.strip()
        if not isinstance(image, str) or not image:
            raise _Reject(HTTPStatus.BAD_REQUEST, "BAD_REQUEST", "Choose your card",
                          "Send a photo of your QR card, or its text.")
        try:
            data = base64.b64decode(image, validate=True)
        except (binascii.Error, ValueError):
            raise _Reject(HTTPStatus.BAD_REQUEST, "BAD_REQUEST", "Photo did not arrive intact",
                          "Try sending it again.") from None
        return self._pick_share(self._decode_photo(data))

    def _decode_photo(self, data: bytes) -> list[str]:
        if not self._decode_slots.acquire(timeout=30):
            raise _Reject(HTTPStatus.SERVICE_UNAVAILABLE, "BUSY", "Collector is busy",
                          "Several photos are being read right now. Try again in a moment.")
        try:
            try:
                with Image.open(io.BytesIO(data)) as img:
                    if img.width * img.height > MAX_PIXELS:
                        raise _Reject(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "IMAGE_TOO_LARGE",
                                      "Photo too large", "Use a normal camera photo or the card image.",
                                      log=True)
                    gray = img.convert("L")
            except (UnidentifiedImageError, OSError, Image.DecompressionBombError):
                raise _Reject(HTTPStatus.UNPROCESSABLE_ENTITY, "NOT_AN_IMAGE", "Not a picture",
                              "That file is not an image the collector can read.", log=True) from None
            longest = max(gray.size)
            for limit in DECODE_SIZES:
                candidate = gray
                if longest > limit:
                    candidate = gray.copy()
                    candidate.thumbnail((limit, limit))
                texts = decode_qr_texts(candidate)
                if texts or longest <= limit:
                    return texts
            return []
        finally:
            self._decode_slots.release()

    @staticmethod
    def _pick_share(texts: list[str]) -> str:
        if not texts:
            raise _Reject(HTTPStatus.UNPROCESSABLE_ENTITY, "NO_QR", "No QR code found",
                          "Take a sharper photo with the whole card in view and good light, or "
                          "pick the card image itself.", log=True)
        shares = [t for t in texts if t.startswith(QR_PREFIX)]
        if not shares:
            raise _Reject(HTTPStatus.UNPROCESSABLE_ENTITY, "NOT_A_SHARE", "Not a share card",
                          "That QR code is not a secret-share card (is it the link QR from the laptop?).",
                          log=True)
        if len(shares) > 1:
            raise _Reject(HTTPStatus.UNPROCESSABLE_ENTITY, "SEVERAL_CARDS", "More than one card",
                          "The photo shows several cards. Send one card at a time.", log=True)
        return shares[0]

    def _reply(self, result: SubmitResult) -> dict:
        received, t = min(result.received, result.threshold), result.threshold
        if result.accepted and result.complete:
            level, title = "ok", "Share accepted: secret unlocked"
            detail = (f"The collector now has {t} of {t} shares and has unlocked the secret. "
                      "It is shown only on the collector's screen.")
        elif result.accepted and received >= t:
            level, title = "warn", "Share accepted"
            detail = "The collector has enough cards but could not unlock the secret. Check the collector."
        elif result.accepted:
            left = t - received
            level, title = "ok", "Share accepted"
            detail = f"The collector has {received} of {t} shares. Waiting for {left} more card{'s' if left != 1 else ''}."
        else:
            level = "warn" if result.code in SOFT_REJECTIONS else "error"
            title, detail = FRIENDLY.get(result.code, ("Rejected", result.message))
        return {"ok": result.accepted, "level": level, "code": result.code.value, "title": title,
                "detail": detail, "received": received, "threshold": t, "complete": result.complete}


def port_answers(host: str, port: int, timeout: float = 0.3) -> bool:
    """True if something already accepts connections on host:port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


class _PhoneHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR would let another program bind our port and steal
    # connections; SO_EXCLUSIVEADDRUSE (set in server_bind) prevents that instead.
    allow_reuse_address = sys.platform != "win32"

    def __init__(self, address: tuple[str, int], gateway: PhoneGateway):
        self.gateway = gateway
        super().__init__(address, _PhoneHandler)

    def server_bind(self) -> None:
        host, port = self.gateway.host, int(self.server_address[1])
        # Windows still lets us bind host:P while another program listens on 0.0.0.0:P,
        # and we would then hide that program. Refuse any port that already answers.
        if port and port_answers(host, port):
            raise OSError(errno.EADDRINUSE, f"port {port} is already in use on {host}")
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE"), 1)
        # Skip HTTPServer.server_bind: its reverse-DNS lookup (getfqdn) can stall for seconds.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.gateway.host, int(self.server_address[1])


class _PhoneHandler(BaseHTTPRequestHandler):
    server_version = "qrss-phone-page"
    sys_version = ""
    timeout = 30  # seconds a slow client may take per read

    @property
    def gateway(self) -> PhoneGateway:
        return cast(_PhoneHTTPServer, self.server).gateway

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - base-class signature
        pass  # quiet console; the collector's live log records what matters

    def _send(self, status: HTTPStatus, body: bytes, content_type: str) -> None:
        self.send_response(status)
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: HTTPStatus, reply: dict) -> None:
        self._send(status, json.dumps(reply).encode("utf-8"), "application/json")

    def _fail(self, status: HTTPStatus, title: str, detail: str) -> None:
        self._send_json(status, {"ok": False, "level": "error", "code": status.name,
                                 "title": title, "detail": detail})

    def _host_ok(self) -> bool:
        # Only answer requests addressed to this exact host:port, which defeats DNS rebinding.
        if self.headers.get("Host", "") in self.gateway.allowed_hosts:
            return True
        self._fail(HTTPStatus.MISDIRECTED_REQUEST, "Wrong address", "Open the address shown on the collector.")
        return False

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        if not self._host_ok():
            return
        path = urlsplit(self.path).path
        if path == "/":
            self._send(HTTPStatus.OK, self.gateway.page_html, "text/html; charset=utf-8")
        elif path in self.gateway.assets:
            body, content_type = self.gateway.assets[path]
            self._send(HTTPStatus.OK, body, content_type)
        else:
            self._send(HTTPStatus.NOT_FOUND, b"Not found", "text/plain; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        if not self._host_ok():
            return
        if urlsplit(self.path).path != "/api/submit":
            self._send(HTTPStatus.NOT_FOUND, b"Not found", "text/plain; charset=utf-8")
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin != f"http://{self.headers.get('Host')}":
            self._fail(HTTPStatus.FORBIDDEN, "Blocked", "Requests from other websites are not accepted.")
            return
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._fail(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Bad request", "Expected JSON.")
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._fail(HTTPStatus.LENGTH_REQUIRED, "Bad request", "Missing Content-Length.")
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self._fail(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Photo too large",
                       "Use a normal camera photo or the card image.")
            return
        try:
            payload = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeDecodeError):
            self._fail(HTTPStatus.BAD_REQUEST, "Bad request", "The request was not valid JSON.")
            return
        status, reply = self.gateway.handle_submit(self.client_address[0], payload)
        self._send_json(status, reply)
