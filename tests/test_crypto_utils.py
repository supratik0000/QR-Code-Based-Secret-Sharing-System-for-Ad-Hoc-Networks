"""Tests for the AES-GCM envelope, HMAC and token helpers."""

import pytest

from secret_sharing import crypto_utils as cu


def test_text_secret_round_trip():
    key, env = cu.encrypt_secret("correct horse battery staple".encode(), kind="text", aad=b"s1")
    assert len(key) == 32
    out = cu.decrypt_secret(key, env, aad=b"s1")
    assert out.kind == "text" and out.text == "correct horse battery staple"


def test_file_secret_round_trip_with_binary_data():
    blob = bytes(range(256)) * 1000
    key, env = cu.encrypt_secret(blob, kind="file", filename="wallet.dat")
    out = cu.decrypt_secret(key, env)
    assert out.data == blob and out.filename == "wallet.dat" and out.kind == "file"
    assert out.sha256 == cu.sha256_hex(blob)


def test_envelope_hides_plaintext_hash_and_filename():
    key, env = cu.encrypt_secret(b"hunter2", kind="file", filename="passwords.txt")
    stored = cu.canonical_json(env.to_dict())
    assert b"passwords" not in stored
    assert cu.sha256_hex(b"hunter2").encode() not in stored


def test_wrong_key_fails():
    _, env = cu.encrypt_secret(b"secret", kind="text")
    with pytest.raises(cu.CryptoError):
        cu.decrypt_secret(cu.generate_aes_key(), env)


def test_tampered_ciphertext_fails():
    key, env = cu.encrypt_secret(b"secret", kind="text")
    flipped = bytearray(env.ciphertext)
    flipped[5] ^= 0x01
    with pytest.raises(cu.CryptoError):
        cu.decrypt_secret(key, cu.EncryptedSecret(env.nonce, bytes(flipped)))


def test_wrong_aad_fails():
    key, env = cu.encrypt_secret(b"secret", kind="text", aad=b"session-A")
    with pytest.raises(cu.CryptoError):
        cu.decrypt_secret(key, env, aad=b"session-B")


def test_envelope_serialisation_round_trip():
    key, env = cu.encrypt_secret(b"abc", kind="text")
    again = cu.EncryptedSecret.from_dict(env.to_dict())
    assert cu.decrypt_secret(key, again).data == b"abc"


def test_hmac_detects_modification():
    k = cu.generate_hmac_key()
    tag = cu.hmac_sha256(k, b"message")
    assert cu.hmac_verify(k, b"message", tag)
    assert not cu.hmac_verify(k, b"messagE", tag)
    assert not cu.hmac_verify(cu.generate_hmac_key(), b"message", tag)


def test_canonical_json_is_key_order_independent():
    assert cu.canonical_json({"b": 1, "a": 2}) == cu.canonical_json({"a": 2, "b": 1})


def test_network_token_format_and_normalisation():
    token = cu.generate_network_token()
    assert len(token) == 39 and token.count("-") == 7
    assert cu.token_to_key(token, "abc") == cu.token_to_key(token.lower().replace("-", " "), "abc")
    assert cu.token_to_key(token, "abc") != cu.token_to_key(token, "abd")  # bound to session
    with pytest.raises(cu.CryptoError):
        cu.token_to_key("SHORT", "abc")


def test_x25519_agreement():
    a_priv, a_pub = cu.generate_x25519_keypair()
    b_priv, b_pub = cu.generate_x25519_keypair()
    assert cu.x25519_shared_secret(a_priv, b_pub) == cu.x25519_shared_secret(b_priv, a_pub)
    with pytest.raises(cu.CryptoError):
        cu.x25519_shared_secret(a_priv, b"\x00" * 32)  # low-order point


def test_b64_helpers():
    for data in (b"", b"a", b"ab", b"abc", bytes(range(256))):
        assert cu.b64decode(cu.b64encode(data)) == data
    with pytest.raises(cu.CryptoError):
        cu.b64decode("not base64 !!")
