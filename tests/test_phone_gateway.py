"""Phone page (phone_gateway.py): the HTTP endpoint phones use to send a share."""

import base64
import dataclasses
import http.client
import io
import json
import socket

import pytest
from PIL import Image

from secret_sharing import network as net
from secret_sharing.collector import Code, Collector
from secret_sharing.phone_gateway import MAX_BODY_BYTES, PhoneGateway, port_answers
from secret_sharing.qr_utils import encode_share_text, make_qr_image, make_share_card


@pytest.fixture
def gateway(session):
    gw = PhoneGateway(Collector(session.bundle), "127.0.0.1", 0).start()
    yield gw
    gw.stop()


def image_b64(img: Image.Image, fmt: str = "PNG", **save_kw) -> str:
    buf = io.BytesIO()
    img.save(buf, format=fmt, **save_kw)
    return base64.b64encode(buf.getvalue()).decode()


def card_b64(packet) -> str:
    return image_b64(make_share_card(packet, "Phone tester"))


def request(gw, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", gw.port, timeout=30)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def submit(gw, payload, headers=None):
    status, hdrs, body = request(gw, "POST", "/api/submit", json.dumps(payload).encode(),
                                 {"Content-Type": "application/json", **(headers or {})})
    return status, json.loads(body)


def good(session, **fields):
    return {"participant": "Asha", "token": session.network_token, **fields}


# -- the page ------------------------------------------------------------------------
def test_page_is_served_with_security_headers(gateway, session):
    status, headers, body = request(gateway, "GET", "/")
    assert status == 200
    assert b"Send your share" in body and session.session_id.encode() in body
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["Cache-Control"] == "no-store"
    assert headers["X-Frame-Options"] == "DENY"
    for asset, kind in (("/app.js", "text/javascript"), ("/app.css", "text/css")):
        status, headers, _ = request(gateway, "GET", asset)
        assert status == 200 and headers["Content-Type"].startswith(kind)
    assert request(gateway, "GET", "/secret")[0] == 404


def test_wrong_host_header_is_refused(gateway):
    """DNS rebinding: a request addressed to another host name must not be served."""
    status, _, _ = request(gateway, "GET", "/", headers={"Host": f"evil.example:{gateway.port}"})
    assert status == 421


def test_binding_to_every_interface_is_refused(session):
    with pytest.raises(ValueError):
        PhoneGateway(Collector(session.bundle), "0.0.0.0")


def test_link_puts_the_token_only_in_the_fragment(gateway, session):
    assert "#" not in gateway.link() and session.network_token not in gateway.link()
    assert gateway.link(include_token=True).startswith(gateway.url + "#t=")


# -- sending shares --------------------------------------------------------------------
def test_card_photos_reach_the_threshold_and_unlock_the_secret(gateway, session):
    replies = [submit(gateway, good(session, image=card_b64(p)))[1] for p in session.shares[:3]]
    assert [r["ok"] for r in replies] == [True, True, True]
    assert [r["received"] for r in replies] == [1, 2, 3]
    assert "Waiting for 1 more card" in replies[1]["detail"]
    assert replies[2]["complete"] and replies[2]["title"] == "Share accepted: secret unlocked"
    result = gateway.collector.result
    assert result is not None and result.text == "launch code: 0000-1111"
    assert any(e.participant == "Asha (phone 127.0.0.1)" for e in gateway.collector.events)
    assert "launch code" not in json.dumps(replies)  # the phone never gets the secret


def test_camera_style_jpeg_photo_is_decoded(gateway, session):
    """A big JPEG with the card somewhere in the frame, like a phone camera shot."""
    photo = Image.new("RGB", (3200, 2400), (205, 200, 190))
    card = make_share_card(session.shares[0], "Phone tester")
    photo.paste(card.resize((card.width * 2, card.height * 2)), (900, 300))
    status, reply = submit(gateway, good(session, image=image_b64(photo, "JPEG", quality=85)))
    assert status == 200 and reply["ok"], reply


def test_pasted_card_text_is_accepted(gateway, session):
    status, reply = submit(gateway, good(session, text=encode_share_text(session.shares[3])))
    assert status == 200 and reply["ok"] and reply["received"] == 1


def test_duplicate_card_is_a_warning(gateway, session):
    payload = good(session, image=card_b64(session.shares[0]))
    submit(gateway, payload)
    status, reply = submit(gateway, payload)
    assert status == 200 and not reply["ok"]
    assert reply["code"] == Code.DUPLICATE.value and reply["level"] == "warn"


def test_tampered_card_is_rejected(gateway, session):
    a, b = session.shares[0], session.shares[1]
    forged = dataclasses.replace(a, share_value=b.share_value)  # keeps a's HMAC
    status, reply = submit(gateway, good(session, image=image_b64(make_qr_image(encode_share_text(forged)))))
    assert status == 200 and not reply["ok"] and reply["code"] == Code.BAD_HMAC.value
    assert gateway.collector.received_count == 0


@pytest.mark.parametrize("image, code", [
    ("link", "NOT_A_SHARE"),
    ("blank", "NO_QR"),
    ("not-an-image", "NOT_AN_IMAGE"),
])
def test_unreadable_photos_are_explained(gateway, session, image, code):
    data = {
        "link": image_b64(make_qr_image(gateway.url)),
        "blank": image_b64(Image.new("RGB", (800, 600), "white")),
        "not-an-image": base64.b64encode(b"hello, not a picture").decode(),
    }[image]
    status, reply = submit(gateway, good(session, image=data))
    assert status == 422 and reply["code"] == code and reply["title"]
    assert gateway.collector.received_count == 0


# -- authentication and abuse -------------------------------------------------------
def test_wrong_token_is_rejected_logged_and_reveals_nothing(gateway, session):
    status, reply = submit(gateway, {"participant": "Mallory", "token": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH",
                                     "image": card_b64(session.shares[0])})
    assert status == 403 and reply["code"] == Code.AUTH_FAILED.value
    assert "received" not in reply  # no progress for unauthenticated callers
    assert gateway.collector.received_count == 0
    assert any(e.code is Code.AUTH_FAILED and "Mallory" in e.participant for e in gateway.collector.events)


def test_token_is_accepted_without_dashes_and_in_lower_case(gateway, session):
    token = session.network_token.replace("-", "").lower()
    status, reply = submit(gateway, {"token": token, "text": encode_share_text(session.shares[0])})
    assert status == 200 and reply["ok"]


def test_lockout_after_repeated_wrong_tokens(gateway, session):
    for _ in range(net.FAILED_AUTH_LIMIT):
        assert submit(gateway, {"token": "WRONG-TOKEN", "text": "x"})[0] == 403
    status, reply = submit(gateway, good(session, text=encode_share_text(session.shares[0])))
    assert status == 429 and reply["code"] == "LOCKED_OUT"
    assert gateway.collector.received_count == 0


def test_cross_site_post_is_blocked(gateway, session):
    status, reply = submit(gateway, good(session, text=encode_share_text(session.shares[0])),
                           headers={"Origin": "http://evil.example"})
    assert status == 403 and gateway.collector.received_count == 0


def test_same_origin_post_is_allowed(gateway, session):
    status, reply = submit(gateway, good(session, text=encode_share_text(session.shares[0])),
                           headers={"Origin": f"http://127.0.0.1:{gateway.port}"})
    assert status == 200 and reply["ok"]


def test_oversized_and_non_json_requests_are_refused(gateway):
    conn = http.client.HTTPConnection("127.0.0.1", gateway.port, timeout=10)
    try:
        conn.putrequest("POST", "/api/submit")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(MAX_BODY_BYTES + 1))
        conn.endheaders()  # the server must answer without reading a 12 MiB body
        assert conn.getresponse().status == 413
    finally:
        conn.close()
    status, _, _ = request(gateway, "POST", "/api/submit", b"token=x", {"Content-Type": "text/plain"})
    assert status == 415
    status, _, _ = request(gateway, "POST", "/api/submit", b"{not json", {"Content-Type": "application/json"})
    assert status == 400


def test_stop_releases_the_port(session):
    gw = PhoneGateway(Collector(session.bundle), "127.0.0.1", 0).start()
    port = gw.port
    gw.stop()
    with socket.socket() as s:
        assert s.connect_ex(("127.0.0.1", port)) != 0


def test_port_already_used_on_the_same_address_is_refused(session):
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))
        other.listen()
        with pytest.raises(OSError):
            PhoneGateway(Collector(session.bundle), "127.0.0.1", other.getsockname()[1]).start()


def test_port_answers_detects_a_listener():
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))
        other.listen()
        port = other.getsockname()[1]
        assert port_answers("127.0.0.1", port)
    assert not port_answers("127.0.0.1", port)
