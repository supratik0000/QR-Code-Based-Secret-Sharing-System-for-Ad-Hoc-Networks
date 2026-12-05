"""Collector screen: load the bundle, listen on the hotspot, watch shares arrive, reveal the secret."""

import streamlit as st
from PIL import Image

from secret_sharing.collector import Collector
from secret_sharing.dealer import CollectorBundle
from secret_sharing.qr_utils import QRDecodeError, ShareFormatError, scan_share_from_image, encode_share_text
from secret_sharing.ui_runtime import (
    REJECTION_CODES,
    event_rows,
    fmt_time,
    get_collector_runtime,
    interface_options,
    qr_png,
)

ss = st.session_state
ss.setdefault("collector_error", None)
ss.setdefault("collector_desk_result", None)
ss.setdefault("collector_phone_error", None)
runtime = get_collector_runtime()


def start() -> None:
    ss.collector_error = None
    upload = ss.get("collector_bundle_file")
    try:
        if upload is not None:
            bundle = CollectorBundle.from_json(upload.getvalue())
        elif ss.get("collector_pending_bundle") is not None:
            bundle = ss.collector_pending_bundle
        else:
            ss.collector_error = "Load a collector bundle first."
            return
    except (ValueError, KeyError, TypeError) as exc:
        ss.collector_error = f"That file is not a valid collector bundle: {exc}"
        return
    try:
        runtime.start(bundle, ss.collector_iface, int(ss.collector_port), bool(ss.collector_mdns))
    except Exception as exc:  # port in use, interface gone, mDNS failure...
        ss.collector_error = f"Could not start the collector: {exc}"


def stop() -> None:
    runtime.stop()
    ss.collector_desk_result = None
    ss.collector_phone_error = None


def toggle_phone() -> None:
    ss.collector_phone_error = None
    try:
        if ss.collector_phone:
            runtime.start_phone()
        else:
            runtime.stop_phone()
    except Exception as exc:  # port in use, interface gone...
        ss.collector_phone_error = f"Could not start the phone page: {exc}"


def submit_at_desk(key: str) -> None:
    """Offline fallback: scan a participant's card directly at the collector."""
    uploaded = ss.get(key)
    if uploaded is None or runtime.collector is None:
        return
    try:
        packet = scan_share_from_image(Image.open(uploaded))
    except (QRDecodeError, ShareFormatError, OSError) as exc:
        ss.collector_desk_result = ("error", str(exc))
        return
    result = runtime.collector.submit_text(encode_share_text(packet), "scanned at collector desk")
    ss.collector_desk_result = ("ok" if result.accepted else "warn", f"{result.code.value}: {result.message}")


# --------------------------------------------------------------------- not running: setup
if not runtime.running:
    st.caption("Load the collector bundle from the dealer, pick the hotspot interface, and start listening.")
    pending = ss.get("collector_pending_bundle")
    if pending is not None:
        st.info(f"Ready to use session {pending.session_id} from the Dealer page, "
                f"or upload a different bundle below.", title="Bundle from the Dealer page")
    st.file_uploader("Collector bundle (collector_bundle.json)", type=["json"], key="collector_bundle_file")

    options = interface_options()
    with st.container(horizontal=True, vertical_alignment="bottom"):
        st.selectbox("Network interface", list(options), format_func=lambda ip: options[ip], key="collector_iface",
                     help="Pick the hotspot adapter. The collector listens and advertises only on this "
                          "interface, never on VPNs or other networks.")
        st.number_input("Port", min_value=0, max_value=65535, value=47700, step=1, key="collector_port",
                        help="0 picks a free port automatically (participants then rely on mDNS).")
        st.toggle("Advertise with mDNS", value=True, key="collector_mdns")
    st.button("Start collector", type="primary", icon=":material/play_arrow:", on_click=start, key="collector_start")
    if ss.collector_error:
        st.error(ss.collector_error, title="Collector not started")
    st.stop()

# --------------------------------------------------------------------- running
collector, background = runtime.collector, runtime.server
if collector is None or background is None:  # stopped from another tab in the meantime
    st.rerun()
server = background.server
bundle = collector.bundle

with st.container(border=True):
    where = f"Listening on **{runtime.host}:{server.port}**"
    if runtime.advertised:
        where += f", advertised as *{server.service_name}*"
    st.markdown(where)
    st.caption(f"Session {bundle.session_id} · any {bundle.t} of {bundle.n} · "
               f"open until {fmt_time(bundle.expires_at)} · started {fmt_time(runtime.started_at)}")
    with st.container(horizontal=True):
        with st.popover("Network token", icon=":material/key:"):
            st.caption("Tell participants this in person.")
            st.code(bundle.network_token, language=None)
        st.button("Stop collector", icon=":material/stop_circle:", on_click=stop, key="collector_stop")

# Phone page: participants without the app send their card from a phone browser.
with st.container(border=True):
    st.toggle("Phone page", value=runtime.phone is not None, key="collector_phone", on_change=toggle_phone,
              help="Serves a small web page on this interface so participants can send a photo of "
                   "their card from a phone on the same Wi-Fi. The phone never sees the secret.")
    phone = runtime.phone
    if ss.collector_phone_error:
        st.error(ss.collector_phone_error, title="Phone page not started")
    elif phone is not None and runtime.host == "127.0.0.1":
        st.warning(f"The page is at {phone.url}, but 127.0.0.1 is reachable only from this computer. "
                   "Stop the collector and start it on the Wi-Fi interface for phones to reach it.",
                   title="Phones cannot reach 127.0.0.1")
    elif phone is not None:
        link = phone.link(include_token=bool(ss.get("collector_phone_with_token")))
        with st.container(horizontal=True, vertical_alignment="center"):
            st.image(qr_png(link), alt=f"QR code with the phone page link {phone.url}", width=180)
            with st.container():
                st.markdown(f"Participants scan this with their phone camera or type **{phone.url}** "
                            "in the phone's browser. They must be on the same Wi-Fi as this computer.")
                st.toggle("Put the network token in the link", key="collector_phone_with_token",
                          help="Saves typing the token on the phone. Show this QR only to the people in "
                               "the room: anyone who scans it can then submit a card.")
                st.code(link, language=None, wrap_lines=True)
    else:
        st.caption("Off. Participants then need the Participant screen on a computer, "
                   "or you scan their card at this desk below.")


def render_status(c: Collector) -> None:
    received, t = c.received_count, c.threshold
    rejected = sum(1 for e in c.events if e.code in REJECTION_CODES)
    st.progress(min(received / t, 1.0), text=c.progress_text)
    with st.container(horizontal=True):
        st.metric("Shares received", f"{min(received, t)} / {t}", border=True, height="stretch")
        st.metric("Share ids", ", ".join(map(str, c.received_ids)) or "none", border=True, height="stretch")
        st.metric("Rejected attempts", rejected, border=True, height="stretch")


def render_log(c: Collector) -> None:
    rows = event_rows(c)
    if rows:
        st.dataframe(rows, hide_index=True, height=300, key="collector_log",
                     alt="Collector event log, newest first: accepted shares, rejections and connection events")
    else:
        st.caption("No activity yet. Participants can now send their shares.")


@st.fragment(run_every="1s")
def live_view(c: Collector) -> None:
    if c.complete:
        st.rerun()  # switch the whole page to the result view once
    render_status(c)
    if c.error:
        st.error(c.error, title="Reconstruction failed")
    render_log(c)


if not collector.complete:
    st.subheader("Live progress")
    live_view(collector)
else:
    result = collector.result
    if result is None:
        st.stop()
    st.success(f"Verified against the stored SHA-256 ({result.sha256[:16]}…).", title="Secret reconstructed")
    if result.kind == "text":
        if st.toggle("Show secret", key="collector_show_secret"):
            st.code(result.text, language=None, wrap_lines=True)
        st.download_button("Download as text file", result.data, file_name="secret.txt", mime="text/plain",
                           icon=":material/download:", key="collector_dl_text", on_click="ignore")
    else:
        st.download_button(f"Download {result.filename}", result.data, file_name=result.filename,
                           icon=":material/download:", key="collector_dl_file", on_click="ignore")
    render_status(collector)
    render_log(collector)

if not collector.complete:
    with st.expander("Scan a card at this desk", icon=":material/qr_code_scanner:"):
        st.caption("Fallback when a participant cannot join the network: scan their card here instead.")
        st.file_uploader("Card image", type=["png", "jpg", "jpeg", "webp", "bmp"], key="collector_desk_upload",
                         on_change=submit_at_desk, args=("collector_desk_upload",))
        if ss.collector_desk_result:
            level, message = ss.collector_desk_result
            {"ok": st.success, "warn": st.warning, "error": st.error}[level](message)
