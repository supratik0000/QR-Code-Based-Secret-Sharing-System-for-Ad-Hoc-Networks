"""Streamlit front-end for the three roles.

    streamlit run secret_sharing/ui.py

Pages live in secret_sharing/app_pages/. The dealer and participant pages hold
their secrets only in this browser tab's session; the collector's network
server is shared by the whole process (see ui_runtime.py).
"""

import sys
from pathlib import Path

# `streamlit run` puts this file's folder on sys.path; the pages import the package
# from the project root, so add that too.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st  # noqa: E402

page = st.navigation(
    [
        st.Page(
            "app_pages/dealer_page.py",
            title="Dealer",
            icon=":material/key:",
            url_path="dealer",
            help="Encrypt a secret, split its key into t-of-n shares, and print one QR card per participant.",
        ),
        st.Page(
            "app_pages/participant_page.py",
            title="Participant",
            icon=":material/person:",
            url_path="participant",
            help="Scan your QR card, keep the share on this device, and send it to the collector.",
        ),
        st.Page(
            "app_pages/collector_page.py",
            title="Collector",
            icon=":material/hub:",
            url_path="collector",
            help="Listen on the hotspot, watch shares arrive, and reconstruct the secret at t shares.",
        ),
    ],
    position="top",
)

# Per-page browser tab title, e.g. "Collector · QR secret sharing".
st.set_page_config(page_title=f"{page.title} · QR secret sharing")
st.title(page.title, icon=page.icon)
page.run()
