"""Shared helpers for the Streamlit pages (imported by ui.py and app_pages/*).

The collector's network server is a process-wide service (one listening port),
so it lives in st.cache_resource and survives reruns, page switches and browser
refreshes. Everything secret that belongs to one browser tab (the dealer's
output, the participant's loaded share) stays in st.session_state instead.
"""

from __future__ import annotations

import io
import threading
import time
import zipfile
from dataclasses import dataclass, field

import streamlit as st

from .collector import Code, Collector
from .dealer import CollectorBundle, DealingSession
from .network import BackgroundCollectorServer, local_ipv4_interfaces
from .phone_gateway import DEFAULT_PORT as PHONE_DEFAULT_PORT, PhoneGateway
from .qr_utils import SharePacket, make_qr_image, make_share_card

REJECTION_CODES = {
    Code.MALFORMED, Code.WRONG_SESSION, Code.BAD_HMAC, Code.PARAM_MISMATCH, Code.EXPIRED,
    Code.DUPLICATE, Code.CONFLICT, Code.SESSION_EXPIRED, Code.AUTH_FAILED, Code.REPLAY,
    Code.PROTOCOL_ERROR,
}


@dataclass
class CollectorRuntime:
    """The one collector this process runs (if any)."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    collector: Collector | None = None
    server: BackgroundCollectorServer | None = None
    host: str = ""
    advertised: bool = False
    started_at: float = 0.0
    phone: PhoneGateway | None = None

    @property
    def running(self) -> bool:
        return self.server is not None

    def start(self, bundle: CollectorBundle, host: str, port: int, advertise: bool) -> None:
        with self.lock:
            if self.server is not None:
                raise RuntimeError("a collector is already running")
            collector = Collector(bundle)
            server = BackgroundCollectorServer(collector, host=host, port=port,
                                               advertise=advertise, mdns_interface=host)
            try:
                server.start()
            except BaseException:
                server.stop()
                raise
            self.collector, self.server = collector, server
            self.host, self.advertised, self.started_at = host, advertise, time.time()

    def stop(self) -> None:
        with self.lock:
            self._stop_phone()
            if self.server is not None:
                self.server.stop()
            self.server = None
            self.collector = None

    # -- phone page ------------------------------------------------------------------
    def start_phone(self) -> PhoneGateway:
        """Serve the phone page on the collector's interface (default port, else any free one)."""
        with self.lock:
            if self.collector is None:
                raise RuntimeError("start the collector first")
            if self.phone is None:
                try:
                    phone = PhoneGateway(self.collector, self.host, PHONE_DEFAULT_PORT).start()
                except OSError:  # default port taken: let the OS pick one
                    phone = PhoneGateway(self.collector, self.host, 0).start()
                self.phone = phone
            return self.phone

    def stop_phone(self) -> None:
        with self.lock:
            self._stop_phone()

    def _stop_phone(self) -> None:
        if self.phone is not None:
            self.phone.stop()
        self.phone = None


@st.cache_resource
def get_collector_runtime() -> CollectorRuntime:
    return CollectorRuntime()


def interface_options() -> dict[str, str]:
    """IP -> label, loopback first: the safe default until the hotspot adapter is picked."""
    options = {"127.0.0.1": "127.0.0.1  (this computer only, for testing)"}
    for iface in local_ipv4_interfaces(include_loopback=False):
        options.setdefault(iface.ip, iface.label)
    return options


def fmt_time(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def card_png(packet: SharePacket, participant_name: str) -> bytes:
    buf = io.BytesIO()
    make_share_card(packet, participant_name).save(buf, format="PNG")
    return buf.getvalue()


def qr_png(text: str) -> bytes:
    buf = io.BytesIO()
    make_qr_image(text, box_size=6, border=3).save(buf, format="PNG")
    return buf.getvalue()


def cards_zip(session: DealingSession, cards: dict[int, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for packet in session.shares:
            zf.writestr(f"share_{packet.share_id}.png", cards[packet.share_id])
    return buf.getvalue()


def event_rows(collector: Collector) -> list[dict]:
    """Newest first, for st.dataframe."""
    return [
        {
            "Time": time.strftime("%H:%M:%S", time.localtime(e.timestamp)),
            "Participant": e.participant,
            "Event": e.code.value,
            "Details": e.message,
        }
        for e in reversed(collector.events)
    ]
