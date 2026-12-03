"""Collector logic: reconstruction at t, rejection of duplicate / tampered / expired shares."""

import dataclasses
import itertools

import pytest

from secret_sharing import crypto_utils as cu
from secret_sharing.collector import Code, Collector
from secret_sharing.dealer import CollectorBundle, Dealer
from secret_sharing.qr_utils import encode_share_text

SECRET = b"launch code: 0000-1111"


def test_reconstructs_exactly_at_threshold(session):
    c = Collector(session.bundle)
    r1 = c.submit(session.shares[0], "alice")
    assert r1.accepted and r1.progress_text == "1/3 shares received" and not r1.complete
    r2 = c.submit(session.shares[3], "bob")
    assert r2.accepted and r2.progress_text == "2/3 shares received" and c.result is None
    r3 = c.submit(session.shares[4], "carol")
    assert r3.accepted and r3.complete
    res = c.result
    assert res is not None and res.data == SECRET and res.kind == "text"


@pytest.mark.parametrize("combo", list(itertools.combinations(range(5), 3)))
def test_every_3_of_5_combination_reconstructs(session, combo):
    c = Collector(session.bundle)
    for i in combo:
        c.submit_text(encode_share_text(session.shares[i]), f"p{i}")
    res = c.result
    assert c.complete and res is not None and res.data == SECRET


@pytest.mark.parametrize("combo", list(itertools.combinations(range(5), 2)))
def test_any_2_of_5_do_not_reconstruct(session, combo):
    c = Collector(session.bundle)
    for i in combo:
        assert c.submit(session.shares[i]).accepted
    assert not c.complete and c.result is None and c.progress_text == "2/3 shares received"


def test_duplicate_share_rejected(session):
    c = Collector(session.bundle)
    assert c.submit(session.shares[0], "alice").accepted
    dup = c.submit(session.shares[0], "mallory")
    assert not dup.accepted and dup.code is Code.DUPLICATE and dup.received == 1
    assert "alice" in dup.message


def test_tampered_share_rejected(session):
    c = Collector(session.bundle)
    p = session.shares[1]
    y = p.to_share().y
    forged = dataclasses.replace(p, share_value=cu.b64encode(((y + 7) % 2**256).to_bytes(33, "big")))
    r = c.submit(forged, "mallory")
    assert not r.accepted and r.code is Code.BAD_HMAC and r.received == 0


def test_forged_share_with_attacker_key_rejected(session):
    c = Collector(session.bundle)
    forged = dataclasses.replace(session.shares[1], expires_at=2**40).signed(cu.generate_hmac_key())
    assert c.submit(forged).code is Code.BAD_HMAC


def test_conflicting_share_rejected(session):
    """Same share_id, different value, valid MAC: only possible with a leaked HMAC key."""
    c = Collector(session.bundle)
    c.submit(session.shares[0])
    y = session.shares[0].to_share().y
    other = dataclasses.replace(
        session.shares[0], share_value=cu.b64encode((y ^ 1).to_bytes(33, "big"))
    ).signed(session.bundle.hmac_key)
    assert c.submit(other).code is Code.CONFLICT


def test_expired_share_rejected(session):
    clock = [session.bundle.created_at]
    c = Collector(session.bundle, clock=lambda: clock[0])
    assert c.submit(session.shares[0]).accepted
    clock[0] = session.shares[1].expires_at + 1
    r = c.submit(session.shares[1])
    assert not r.accepted and r.code is Code.SESSION_EXPIRED


def test_individually_expired_share_rejected(session):
    """A share whose own expiry is earlier than the session's."""
    short = dataclasses.replace(session.shares[2], expires_at=session.bundle.created_at - 1).signed(
        session.bundle.hmac_key
    )
    r = Collector(session.bundle).submit(short)
    assert r.code is Code.EXPIRED


def test_share_from_other_session_rejected(session):
    other = Dealer().create_session(b"x", t=3, n=5)
    r = Collector(session.bundle).submit(other.shares[0])
    assert not r.accepted and r.code is Code.WRONG_SESSION


def test_malformed_text_rejected(session):
    r = Collector(session.bundle).submit_text("QRSS1:garbage", "mallory")
    assert not r.accepted and r.code is Code.MALFORMED


def test_shares_after_completion_are_not_needed(session):
    c = Collector(session.bundle)
    for p in session.shares[:3]:
        c.submit(p)
    r = c.submit(session.shares[3])
    assert not r.accepted and r.code is Code.SESSION_COMPLETE and r.complete


def test_rejections_do_not_count_towards_threshold(session):
    c = Collector(session.bundle)
    c.submit(session.shares[0])
    for _ in range(5):
        c.submit(session.shares[0])  # duplicates
    c.submit_text("QRSS1:nope")
    assert c.received_count == 1 and not c.complete


def test_events_and_listener(session):
    c = Collector(session.bundle)
    seen = []
    c.add_listener(seen.append)
    c.submit(session.shares[0], "alice")
    c.submit(session.shares[0], "eve")
    assert [e.code for e in seen] == [Code.ACCEPTED, Code.DUPLICATE]
    assert [e.participant for e in c.events] == ["alice", "eve"]


def test_file_secret_end_to_end(tmp_path):
    blob = bytes(range(256)) * 400
    src = tmp_path / "keys.bin"
    src.write_bytes(blob)
    s = Dealer().create_file_session(src, t=2, n=3)
    c = Collector(s.bundle)
    c.submit(s.shares[2])
    c.submit(s.shares[0])
    res = c.result
    assert res is not None
    assert res.kind == "file" and res.filename == "keys.bin" and res.data == blob


def test_bundle_save_load_and_export(session, tmp_path):
    out = session.export(tmp_path / "out")
    assert len(out["cards"]) == 5 and all(p.exists() for p in out["cards"])
    loaded = CollectorBundle.load(out["bundle"])
    assert loaded == session.bundle
    # The bundle never contains the AES key or the plaintext.
    text = out["bundle"].read_text()
    assert "launch code" not in text


def test_dealer_parameter_validation():
    d = Dealer()
    with pytest.raises(ValueError):
        d.create_session(b"", t=3, n=5)
    with pytest.raises(ValueError):
        d.create_session(b"x", t=6, n=5)
    with pytest.raises(ValueError):
        d.create_session(b"x", t=3, n=5, validity_s=0)
