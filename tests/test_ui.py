"""Streamlit UI tests (in-process, headless) with st.testing.v1.AppTest."""

import re
import urllib.request

import pytest
from streamlit.testing.v1 import AppTest

from secret_sharing import network as net
from secret_sharing.qr_utils import encode_share_text

ENTRYPOINT = "../secret_sharing/ui.py"  # relative to this test file


def app() -> AppTest:
    return AppTest.from_file(ENTRYPOINT, default_timeout=30).run()


def all_text(at: AppTest) -> str:
    parts = [m.value for m in at.markdown] + [c.value for c in at.caption]
    parts += [str(a.value) for kind in (at.success, at.error, at.warning, at.info) for a in kind]
    return "\n".join(parts)


def test_dealer_generates_cards_and_wipes_the_plaintext():
    at = app()
    assert not at.exception
    at.text_area(key="dealer_secret_text").set_value("top secret 42")
    at.text_area(key="dealer_names").set_value("Alice\nBob\nCarol\nDave\nErin")
    at.form_submit_button[0].click().run()
    assert not at.exception
    assert at.success and "Any 3 of the 5 cards" in at.success[0].value
    assert len(at.get("image")) == 5
    assert re.fullmatch(r"([A-Z2-7]{4}-){7}[A-Z2-7]{4}", at.code[0].value)  # network token
    assert at.text_area(key="dealer_secret_text").value == ""  # plaintext wiped after generating


def test_dealer_rejects_threshold_above_n():
    at = app()
    at.text_area(key="dealer_secret_text").set_value("x")
    at.number_input(key="dealer_t").set_value(6)
    at.form_submit_button[0].click().run()
    assert at.error and "cannot be larger" in at.error[0].value
    assert not at.success


def test_participant_loads_a_pasted_share(session):
    at = app()
    at.switch_page("app_pages/participant_page.py").run()
    at.segmented_control(key="participant_source").set_value("Paste text").run()
    at.text_input(key="participant_paste").set_value(encode_share_text(session.shares[1]))
    at.button(key="participant_paste_btn").click().run()
    assert not at.exception
    assert "Share 2 of 5" in all_text(at)


def test_participant_rejects_garbage():
    at = app()
    at.switch_page("app_pages/participant_page.py").run()
    at.segmented_control(key="participant_source").set_value("Paste text").run()
    at.text_input(key="participant_paste").set_value("QRSS1:garbage")
    at.button(key="participant_paste_btn").click().run()
    assert at.error and "corrupted" in at.error[0].value


def test_collector_start_receive_reconstruct_stop(session):
    at = app()
    at.session_state["collector_pending_bundle"] = session.bundle
    at.switch_page("app_pages/collector_page.py").run()
    at.number_input(key="collector_port").set_value(0)
    at.toggle(key="collector_mdns").set_value(False)
    at.button(key="collector_start").click().run()
    assert not at.exception and not at.error
    try:
        match = re.search(r"127\.0\.0\.1:(\d+)", all_text(at))
        assert match, "collector address not shown"
        port = int(match.group(1))
        for i in (0, 2, 4):
            reply = net.send_share_sync("127.0.0.1", port, token=session.network_token,
                                        share_text=encode_share_text(session.shares[i]),
                                        session_id=session.session_id, participant=f"p{i}")
            assert reply["accepted"]
        at.run()
        assert any("Verified against the stored SHA-256" in s.value for s in at.success)
        at.toggle(key="collector_show_secret").set_value(True).run()
        assert "launch code: 0000-1111" in [c.value for c in at.code]
    finally:
        at.button(key="collector_stop").click().run()
    assert at.button(key="collector_start")  # back to the setup screen


def test_collector_phone_page_switch(session):
    at = app()
    at.session_state["collector_pending_bundle"] = session.bundle
    at.switch_page("app_pages/collector_page.py").run()
    at.number_input(key="collector_port").set_value(0)
    at.toggle(key="collector_mdns").set_value(False)
    at.button(key="collector_start").click().run()
    try:
        at.toggle(key="collector_phone").set_value(True).run()
        assert not at.exception
        # On 127.0.0.1 the page works but warns that phones cannot reach it.
        warning = " ".join(str(w.value) for w in at.warning)
        match = re.search(r"http://127\.0\.0\.1:\d+/", warning)
        assert match, warning
        with urllib.request.urlopen(match.group(0), timeout=10) as resp:
            assert b"Send your share" in resp.read()
        at.toggle(key="collector_phone").set_value(False).run()
        assert not at.warning
    finally:
        at.button(key="collector_stop").click().run()
