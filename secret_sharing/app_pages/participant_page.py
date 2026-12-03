"""Participant screen: scan the QR card, store the share, send it to the collector."""

from pathlib import Path

import streamlit as st
from PIL import Image

from secret_sharing.network import NetworkError
from secret_sharing.participant import Participant, ParticipantError, default_storage_dir
from secret_sharing.qr_utils import QRDecodeError, ShareFormatError
from secret_sharing.ui_runtime import fmt_time, interface_options

ss = st.session_state
ss.setdefault("participant_share", None)
ss.setdefault("participant_load_error", None)
ss.setdefault("participant_saved_path", None)
ss.setdefault("participant_found", [])
ss.setdefault("participant_result", None)

LOAD_ERRORS = (QRDecodeError, ShareFormatError, ParticipantError, ValueError, OSError)


def _loaded(packet) -> None:
    ss.participant_share = packet
    ss.participant_load_error = None
    ss.participant_result = None
    ss.participant_saved_path = None


def _load_image(uploaded) -> None:
    if uploaded is None:
        return
    try:
        _loaded(Participant.scan_image(Image.open(uploaded)))
    except LOAD_ERRORS as exc:
        ss.participant_load_error = str(exc)


def on_upload() -> None:
    _load_image(ss.get("participant_upload"))


def on_camera() -> None:
    _load_image(ss.get("participant_camera"))


def on_paste() -> None:
    try:
        _loaded(Participant.from_text(ss.get("participant_paste", "")))
    except LOAD_ERRORS as exc:
        ss.participant_load_error = str(exc)


def on_open_saved() -> None:
    path = ss.get("participant_saved_choice")
    if not path:
        ss.participant_load_error = "No saved share selected."
        return
    try:
        _loaded(Participant.load(path, ss.get("participant_open_pass") or None))
    except LOAD_ERRORS as exc:
        ss.participant_load_error = str(exc)
    ss.participant_open_pass = ""


def on_save() -> None:
    try:
        ss.participant_saved_path = str(
            Participant().store(ss.participant_share, ss.get("participant_store_pass") or None)
        )
    except OSError as exc:
        ss.participant_load_error = f"Could not save: {exc}"
    ss.participant_store_pass = ""


def on_discover() -> None:
    packet = ss.participant_share
    try:
        found = Participant.discover(ss.participant_iface, timeout=4.0, session_id=packet.session_id)
    except (NetworkError, OSError) as exc:
        ss.participant_result = {"error": f"Discovery failed: {exc}"}
        return
    ss.participant_found = [(c.host, c.port, c.label) for c in found]
    if not found:
        ss.participant_result = {"error": "No collector for this session answered on that interface. "
                                          "Check the hotspot, or enter the address manually."}


def on_send() -> None:
    packet = ss.participant_share
    if ss.participant_target == "Discovered collector":
        if not ss.participant_found:
            ss.participant_result = {"error": "Search for a collector first."}
            return
        host, port, _ = ss.participant_found[ss.get("participant_found_choice", 0)]
    else:
        host, port = ss.participant_host.strip(), int(ss.participant_port)
    token = ss.get("participant_token", "")
    if not token.strip():
        ss.participant_result = {"error": "Enter the network token the dealer told you."}
        return
    me = Participant(ss.get("participant_name", "").strip() or f"Participant {packet.share_id}")
    try:
        ss.participant_result = me.send(packet, host, port, token)
    except (NetworkError, ParticipantError, OSError) as exc:
        ss.participant_result = {"error": str(exc)}


st.caption("Load your share from its QR card, keep it on this device, and send it to the collector.")

# ---------------------------------------------------------------------------- 1. load
st.subheader("1. Load your share")
source = st.segmented_control(
    "Source", ["QR image", "Camera", "Saved share", "Paste text"],
    default="QR image", required=True, key="participant_source",
)
if source == "QR image":
    st.file_uploader("QR card image", type=["png", "jpg", "jpeg", "webp", "bmp"],
                     key="participant_upload", on_change=on_upload)
elif source == "Camera":
    st.camera_input("Hold your QR card up to the camera", key="participant_camera", on_change=on_camera)
elif source == "Saved share":
    saved = Participant().list_stored()
    if not saved:
        st.info(f"No saved shares in {default_storage_dir()} yet.")
    else:
        with st.container(horizontal=True, vertical_alignment="bottom"):
            st.selectbox("Saved share", [str(p) for p in saved], key="participant_saved_choice",
                         format_func=lambda p: Path(p).name)
            st.text_input("Passphrase (if protected)", type="password", key="participant_open_pass")
            st.button("Open", icon=":material/lock_open:", on_click=on_open_saved, key="participant_open_btn")
else:
    with st.container(horizontal=True, vertical_alignment="bottom"):
        st.text_input("Share text", key="participant_paste", placeholder="QRSS1:…")
        st.button("Load", icon=":material/content_paste:", on_click=on_paste, key="participant_paste_btn")

if ss.participant_load_error:
    st.error(ss.participant_load_error, title="Could not read a share")

packet = ss.participant_share
if packet is None:
    st.stop()

with st.container(border=True):
    st.markdown(f"**Share {packet.share_id} of {packet.n}**, any {packet.t} reconstruct the secret")
    st.caption(f"Session {packet.session_id} · valid until {fmt_time(packet.expires_at)}")
    if packet.is_expired():
        st.error("This share has expired. The collector will refuse it.", title="Expired share")

# ---------------------------------------------------------------------------- 2. store
st.subheader("2. Keep it on this device")
with st.container(horizontal=True, vertical_alignment="bottom"):
    st.text_input("Passphrase (recommended)", type="password", key="participant_store_pass",
                  help="Encrypts the stored share with scrypt + AES-256-GCM. Leave empty to store it in the clear.")
    st.button("Save share", icon=":material/save:", on_click=on_save, key="participant_save_btn")
if ss.participant_saved_path:
    st.success(ss.participant_saved_path, title="Saved")

# ---------------------------------------------------------------------------- 3. send
st.subheader("3. Send to the collector")
with st.container(horizontal=True):
    st.text_input("Your name", key="participant_name", placeholder=f"Participant {packet.share_id}")
    st.text_input("Network token", type="password", key="participant_token",
                  placeholder="XXXX-XXXX-XXXX-…", help="The dealer tells you this in person.")

target = st.segmented_control(
    "Collector address", ["Discovered collector", "Enter address"],
    default="Discovered collector", required=True, key="participant_target",
)
if target == "Discovered collector":
    options = interface_options()
    with st.container(horizontal=True, vertical_alignment="bottom"):
        st.selectbox("Network interface", list(options), format_func=lambda ip: options[ip], key="participant_iface",
                     help="Pick your hotspot adapter. Discovery (mDNS) runs only on this interface.")
        st.button("Search", icon=":material/travel_explore:", on_click=on_discover, key="participant_search")
    if ss.participant_found:
        st.selectbox("Collector", list(range(len(ss.participant_found))),
                     format_func=lambda i: ss.participant_found[i][2], key="participant_found_choice")
else:
    with st.container(horizontal=True):
        st.text_input("Collector host", value="127.0.0.1", key="participant_host")
        st.number_input("Port", min_value=1, max_value=65535, value=47700, step=1, key="participant_port")

st.button("Send share", type="primary", icon=":material/send:", on_click=on_send, key="participant_send")

result = ss.participant_result
if result:
    if "error" in result:
        st.error(result["error"], title="Not sent")
    elif result["accepted"]:
        done = " The secret has been reconstructed." if result["complete"] else ""
        st.success(f"{result['received']}/{result['threshold']} shares received.{done}", title="Share accepted")
    else:
        st.warning(f"{result['message']} ({result['received']}/{result['threshold']} shares received)",
                   title=f"Collector refused the share: {result['code']}")
