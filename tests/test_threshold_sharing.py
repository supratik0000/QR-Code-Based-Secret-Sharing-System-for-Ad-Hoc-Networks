"""Unit tests for the (t, n) threshold sharing core."""

import itertools
import secrets

import pytest

from secret_sharing.threshold_sharing import (
    DEFAULT_PRIME,
    InconsistentSharesError,
    InsufficientSharesError,
    Share,
    ThresholdSharingError,
    decode_share_value,
    encode_share_value,
    is_probable_prime,
    lagrange_interpolate_at_zero,
    reconstruct_bytes,
    reconstruct_secret,
    split_bytes,
    split_secret,
)

T, N = 3, 5


@pytest.fixture
def secret_and_shares():
    secret = secrets.randbelow(DEFAULT_PRIME)
    return secret, split_secret(secret, T, N)


def test_field_prime_is_prime_and_holds_256_bit_keys():
    assert is_probable_prime(DEFAULT_PRIME)
    assert DEFAULT_PRIME > 2**256
    # It is the *smallest* prime above 2**256: nothing in between is prime.
    assert not any(is_probable_prime(2**256 + k, rounds=16) for k in range(1, 297))


def test_split_produces_n_shares_with_ids_1_to_n(secret_and_shares):
    _, shares = secret_and_shares
    assert [s.x for s in shares] == [1, 2, 3, 4, 5]
    assert all(0 <= s.y < DEFAULT_PRIME for s in shares)


def test_any_3_of_5_shares_reconstruct(secret_and_shares):
    secret, shares = secret_and_shares
    combos = list(itertools.combinations(shares, 3))
    assert len(combos) == 10
    for combo in combos:
        assert reconstruct_secret(combo, t=T) == secret
        # Order must not matter.
        assert reconstruct_secret(reversed(combo), t=T) == secret


def test_more_than_t_shares_also_reconstruct(secret_and_shares):
    secret, shares = secret_and_shares
    for k in (4, 5):
        for combo in itertools.combinations(shares, k):
            assert reconstruct_secret(combo, t=T) == secret
            # Interpolating through all k points is also correct (same polynomial).
            assert lagrange_interpolate_at_zero(list(combo)) == secret


def test_any_2_of_5_shares_fail(secret_and_shares):
    secret, shares = secret_and_shares
    combos = list(itertools.combinations(shares, 2))
    assert len(combos) == 10
    for combo in combos:
        # The API refuses outright when it knows the threshold...
        with pytest.raises(InsufficientSharesError):
            reconstruct_secret(combo, t=T)
        # ...and the raw math yields a value unrelated to the secret.
        assert lagrange_interpolate_at_zero(list(combo)) != secret


def _evaluate_through(points, x):
    """Evaluate the interpolating polynomial through `points` at an arbitrary x."""
    shifted = [Share(p.x - x, p.y) for p in points]
    return lagrange_interpolate_at_zero(shifted)


def test_fewer_than_t_shares_are_consistent_with_every_secret(secret_and_shares):
    """Information-theoretic hiding: 2 real shares fit ANY candidate secret.

    For each guess c, the degree-2 polynomial through (0, c) and the two real
    shares yields a perfectly valid third share, and those three shares
    reconstruct to c. So the two shares alone cannot rule out any secret.
    """
    _, shares = secret_and_shares
    s1, s2 = shares[0], shares[1]
    for candidate in (0, 1, 42, DEFAULT_PRIME - 1, secrets.randbelow(DEFAULT_PRIME)):
        fake_third = Share(3, _evaluate_through([Share(0, candidate), s1, s2], 3))
        assert reconstruct_secret([s1, s2, fake_third], t=T) == candidate


def test_splitting_is_randomised():
    a = split_secret(12345, T, N)
    b = split_secret(12345, T, N)
    assert [s.y for s in a] != [s.y for s in b]


@pytest.mark.parametrize("secret", [0, 1, DEFAULT_PRIME - 1])
def test_edge_case_secrets(secret):
    shares = split_secret(secret, T, N)
    assert reconstruct_secret(shares[2:], t=T) == secret


@pytest.mark.parametrize("t,n", [(2, 2), (2, 3), (5, 5), (10, 20), (3, 255)])
def test_other_parameters(t, n):
    secret = secrets.randbelow(DEFAULT_PRIME)
    shares = split_secret(secret, t, n)
    picked = secrets.SystemRandom().sample(shares, t)
    assert reconstruct_secret(picked, t=t) == secret


@pytest.mark.parametrize(
    "t,n", [(1, 5), (0, 5), (6, 5), (3, 256), (-1, 3)]
)
def test_invalid_parameters_rejected(t, n):
    with pytest.raises(ThresholdSharingError):
        split_secret(1, t, n)


@pytest.mark.parametrize("secret", [-1, DEFAULT_PRIME, DEFAULT_PRIME + 5])
def test_secret_outside_field_rejected(secret):
    with pytest.raises(ThresholdSharingError):
        split_secret(secret, T, N)


def test_exact_duplicate_shares_are_ignored(secret_and_shares):
    secret, shares = secret_and_shares
    # 3 copies of share 1 plus share 2 is still only 2 distinct shares.
    with pytest.raises(InsufficientSharesError):
        reconstruct_secret([shares[0], shares[0], shares[0], shares[1]], t=T)
    assert reconstruct_secret([shares[0], shares[0], shares[1], shares[2]], t=T) == secret


def test_conflicting_duplicate_shares_rejected(secret_and_shares):
    _, shares = secret_and_shares
    forged = Share(shares[0].x, (shares[0].y + 1) % DEFAULT_PRIME)
    with pytest.raises(InconsistentSharesError):
        reconstruct_secret([shares[0], forged, shares[1], shares[2]], t=T)


def test_tampered_share_gives_wrong_secret(secret_and_shares):
    """Without the HMAC layer a modified y silently corrupts the result - hence the MAC."""
    secret, shares = secret_and_shares
    tampered = [Share(shares[0].x, (shares[0].y + 1) % DEFAULT_PRIME), shares[1], shares[2]]
    assert reconstruct_secret(tampered, t=T) != secret


def test_bytes_round_trip_keeps_leading_zeros():
    key = b"\x00\x00" + secrets.token_bytes(30)
    shares = split_bytes(key, T, N)
    for combo in itertools.combinations(shares, T):
        assert reconstruct_bytes(combo, length=32, t=T) == key


def test_bytes_too_long_rejected():
    with pytest.raises(ThresholdSharingError):
        split_bytes(b"x" * 33, T, N)


def test_share_value_encoding_round_trip(secret_and_shares):
    _, shares = secret_and_shares
    for s in shares:
        encoded = encode_share_value(s.y)
        assert len(encoded) == 33
        assert decode_share_value(encoded) == s.y
    with pytest.raises(ThresholdSharingError):
        decode_share_value(b"\xff" * 33)  # >= prime
    with pytest.raises(ThresholdSharingError):
        decode_share_value(b"\x01" * 32)  # wrong width
