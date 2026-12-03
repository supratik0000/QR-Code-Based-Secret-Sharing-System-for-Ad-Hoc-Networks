"""Dealer screen: enter a secret, choose t and n, generate the QR share cards."""

import streamlit as st

from secret_sharing.dealer import MAX_SECRET_BYTES, Dealer
from secret_sharing.ui_runtime import card_png, cards_zip, fmt_time

ss = st.session_state
ss.setdefault("dealer_session", None)
ss.setdefault("dealer_cards", {})
ss.setdefault("dealer_error", None)


def generate() -> None:
    """Form callback: runs before the rerun, so it can also wipe the secret from the form."""
    ss.dealer_error = None
    t, n = int(ss.dealer_t), int(ss.dealer_n)
    if t > n:  # widget limits are client-side only; re-check here
        ss.dealer_error = f"The threshold t ({t}) cannot be larger than the number of participants n ({n})."
        return
    if ss.dealer_kind == "Text":
        text = ss.get("dealer_secret_text", "")
        if not text.strip():
            ss.dealer_error = "Enter the secret to share."
            return
        data, kind, filename = text.encode("utf-8"), "text", None
    else:
        upload = ss.get("dealer_secret_file")
        if upload is None:
            ss.dealer_error = "Choose the file to share."
            return
        data, kind, filename = upload.getvalue(), "file", upload.name
    names = [line.strip() for line in ss.get("dealer_names", "").splitlines()]
    try:
        session = Dealer().create_session(
            data, kind=kind, filename=filename, t=t, n=n,
            validity_s=int(ss.dealer_hours) * 3600, participant_names=names,
        )
    except ValueError as exc:
        ss.dealer_error = str(exc)
        return
    ss.dealer_session = session
    ss.dealer_cards = {p.share_id: card_png(p, session.name_for(p.share_id)) for p in session.shares}
    ss.dealer_secret_text = ""  # the plaintext should not linger in the browser


def forget() -> None:
    ss.dealer_session = None
    ss.dealer_cards = {}
    ss.pop("collector_pending_bundle", None)


st.caption(
    "The secret is encrypted with AES-256-GCM. Only its key is split into shares, "
    "so each QR card stays small and no card on its own reveals anything."
)

kind = st.segmented_control(
    "Secret type", ["Text", "File"], default="Text", required=True, key="dealer_kind"
)

with st.form("dealer_form"):
    if kind == "Text":
        st.text_area(
            "Secret",
            key="dealer_secret_text",
            height=120,
            placeholder="Seed phrase, password, launch code…",
        )
    else:
        st.file_uploader(
            "Secret file",
            key="dealer_secret_file",
            max_upload_size=MAX_SECRET_BYTES // (1024 * 1024),
            help="Up to 50 MB. The encrypted file goes into the collector bundle.",
        )
    with st.container(horizontal=True):
        st.number_input("Threshold t", min_value=2, max_value=255, value=3, step=1, key="dealer_t",
                        help="How many shares are needed to reconstruct the secret.")
        st.number_input("Participants n", min_value=2, max_value=255, value=5, step=1, key="dealer_n",
                        help="How many shares (QR cards) to create.")
        st.number_input("Valid for (hours)", min_value=1, max_value=24 * 30, value=24, step=1,
                        key="dealer_hours", help="Collectors refuse shares after this.")
    st.text_area(
        "Participant names (optional, one per line)",
        key="dealer_names",
        height=110,
        placeholder="Alice\nBob\nCarol",
    )
    st.form_submit_button("Generate shares", type="primary", icon=":material/qr_code_2:", on_click=generate)

if ss.dealer_error:
    st.error(ss.dealer_error, title="Could not generate shares")

session = ss.dealer_session
if session is not None:
    b = session.bundle
    st.success(
        f"Any {b.t} of the {b.n} cards reconstruct the secret. Valid until {fmt_time(b.expires_at)}.",
        title=f"Session {b.session_id} created",
    )

    with st.container(border=True):
        st.markdown("**Network token**")
        st.caption(
            "Participants need this to connect to the collector. Tell it to them in person or "
            "write it on a whiteboard. It is deliberately not printed on the cards."
        )
        st.code(b.network_token, language=None)

    st.subheader("Share cards")
    columns = st.columns(3)
    for index, packet in enumerate(session.shares):
        name = session.name_for(packet.share_id)
        png = ss.dealer_cards[packet.share_id]
        with columns[index % 3], st.container(border=True):
            st.image(png, alt=f"QR card holding share {packet.share_id} of {packet.n} for {name}",
                     width="stretch", output_format="PNG")  # lossless, so it scans off the screen
            st.download_button(
                f"Download card for {name}",
                png,
                file_name=f"share_{packet.share_id}.png",
                mime="image/png",
                icon=":material/download:",
                key=f"dealer_dl_{b.session_id}_{packet.share_id}",
                width="stretch",
                on_click="ignore",
            )

    st.subheader("Hand-off")
    st.warning(
        "Together the cards hold every share, so the ZIP alone reveals the secret. "
        "Print the cards, hand them out, then delete the ZIP and any downloaded PNGs.",
        title="Handle the full set carefully",
    )
    with st.container(horizontal=True):
        st.download_button(
            "All cards (ZIP)",
            cards_zip(session, ss.dealer_cards),
            file_name=f"qr_cards_{b.session_id}.zip",
            mime="application/zip",
            icon=":material/folder_zip:",
            key=f"dealer_zip_{b.session_id}",
            on_click="ignore",
        )
        st.download_button(
            "Collector bundle (JSON)",
            b.to_json(),
            file_name="collector_bundle.json",
            mime="application/json",
            icon=":material/inventory_2:",
            key=f"dealer_bundle_{b.session_id}",
            help="Contains the encrypted secret, the share-HMAC key and the network token, but not the key.",
            on_click="ignore",
        )
        if st.button("Open in collector", icon=":material/hub:", key="dealer_to_collector"):
            ss.collector_pending_bundle = b
            st.switch_page("app_pages/collector_page.py")
        st.button("Forget this session", icon=":material/delete:", key="dealer_forget", on_click=forget)
