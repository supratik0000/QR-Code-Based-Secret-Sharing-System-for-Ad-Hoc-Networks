"""(t, n) threshold secret sharing over a prime field GF(p) (Shamir, 1979).

How it works
------------
Split:
    Choose a random polynomial of degree t-1 whose constant term is the secret:

        f(x) = s + a1*x + a2*x^2 + ... + a_{t-1}*x^{t-1}   (mod p)

    The coefficients a1..a_{t-1} are uniformly random field elements.
    Share i is the point (i, f(i)) for i = 1..n.

Reconstruct:
    Any t distinct points determine f uniquely, so f(0) = s can be recovered with
    Lagrange interpolation evaluated at x = 0:

        s = sum_j  y_j * prod_{m != j}  x_m / (x_m - x_j)      (mod p)

Security:
    With t-1 or fewer points, for EVERY candidate secret s' there is exactly one
    polynomial of degree t-1 through those points and (0, s'). Fewer than t shares
    therefore carry zero information about s (information-theoretic security),
    as long as the coefficients come from a cryptographically secure RNG.

This module is pure Python with no third-party dependencies, so it can be
audited on its own.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Iterable, Sequence

# Smallest prime above 2**256 (verified by Miller-Rabin in tests). Any 256-bit AES
# key fits into one field element, and each share value fits in 33 bytes, which
# keeps the QR codes small and easy to scan.
PRIME_257 = 2**256 + 297
DEFAULT_PRIME = PRIME_257

# Share x-coordinates are 1..n. 255 is a practical cap, well beyond any meeting.
MAX_SHARES = 255


class ThresholdSharingError(ValueError):
    """Base class for errors raised by this module."""


class InsufficientSharesError(ThresholdSharingError):
    """Fewer than t distinct shares were supplied for reconstruction."""


class InconsistentSharesError(ThresholdSharingError):
    """Two shares claim the same x-coordinate but carry different values."""


@dataclass(frozen=True)
class Share:
    """One point (x, y) on the secret polynomial. x is the share id (1..n)."""

    x: int
    y: int


# ---------------------------------------------------------------------------
# Parameter validation
# ---------------------------------------------------------------------------
def validate_parameters(t: int, n: int, prime: int = DEFAULT_PRIME) -> None:
    """Raise ThresholdSharingError if (t, n) are not usable with `prime`."""
    if not isinstance(t, int) or not isinstance(n, int):
        raise ThresholdSharingError("t and n must be integers")
    if t < 2:
        # t = 1 would make every share equal to the secret itself.
        raise ThresholdSharingError("threshold t must be at least 2")
    if n < t:
        raise ThresholdSharingError(f"n ({n}) must be >= t ({t})")
    if n > MAX_SHARES:
        raise ThresholdSharingError(f"n must be <= {MAX_SHARES}")
    if n >= prime:
        raise ThresholdSharingError("n must be smaller than the field prime")


# ---------------------------------------------------------------------------
# Polynomial arithmetic in GF(p)
# ---------------------------------------------------------------------------
def _eval_polynomial(coefficients: Sequence[int], x: int, prime: int) -> int:
    """Evaluate a polynomial at x using Horner's rule. coefficients[0] is the constant term."""
    result = 0
    for coefficient in reversed(coefficients):
        result = (result * x + coefficient) % prime
    return result


def lagrange_interpolate_at_zero(points: Sequence[Share], prime: int = DEFAULT_PRIME) -> int:
    """Return P(0) for the unique polynomial P of degree < len(points) through `points`.

    This is the raw math with no threshold check: given fewer than t shares it
    happily returns a value, but that value is unrelated to the secret.
    """
    if not points:
        raise InsufficientSharesError("no shares supplied")
    xs = [p.x % prime for p in points]
    if len(set(xs)) != len(xs):
        raise InconsistentSharesError("x-coordinates must be distinct")

    secret = 0
    for j, point_j in enumerate(points):
        numerator, denominator = 1, 1
        for m, point_m in enumerate(points):
            if m == j:
                continue
            # Basis polynomial L_j evaluated at 0: prod (0 - x_m) / (x_j - x_m)
            numerator = (numerator * (-point_m.x)) % prime
            denominator = (denominator * (point_j.x - point_m.x)) % prime
        # Division in GF(p) = multiplication by the modular inverse (Python 3.8+).
        basis_at_zero = numerator * pow(denominator, -1, prime)
        secret = (secret + point_j.y * basis_at_zero) % prime
    return secret


# ---------------------------------------------------------------------------
# Public API: integers
# ---------------------------------------------------------------------------
def split_secret(secret: int, t: int, n: int, prime: int = DEFAULT_PRIME) -> list[Share]:
    """Split integer `secret` (0 <= secret < prime) into n shares, any t of which recover it."""
    validate_parameters(t, n, prime)
    if not isinstance(secret, int) or not 0 <= secret < prime:
        raise ThresholdSharingError("secret must be an integer in [0, prime)")

    # f(0) = secret; the other t-1 coefficients are uniformly random (CSPRNG).
    coefficients = [secret] + [secrets.randbelow(prime) for _ in range(t - 1)]
    shares = [Share(x, _eval_polynomial(coefficients, x, prime)) for x in range(1, n + 1)]

    # Best-effort hygiene: drop our references to the random coefficients.
    coefficients.clear()
    return shares


def reconstruct_secret(
    shares: Iterable[Share], t: int | None = None, prime: int = DEFAULT_PRIME
) -> int:
    """Recover the secret from shares.

    If t is given, at least t distinct shares are required (InsufficientSharesError
    otherwise) and exactly t of them are used. Exact duplicates are ignored; two
    different values for the same x raise InconsistentSharesError.
    """
    unique: dict[int, Share] = {}
    for share in shares:
        if not 1 <= share.x < prime or not 0 <= share.y < prime:
            raise ThresholdSharingError(f"share {share.x} is outside the field")
        existing = unique.get(share.x)
        if existing is not None and existing.y != share.y:
            raise InconsistentSharesError(f"conflicting values for share {share.x}")
        unique[share.x] = share

    points = sorted(unique.values(), key=lambda s: s.x)
    if t is not None:
        if t < 2:
            raise ThresholdSharingError("threshold t must be at least 2")
        if len(points) < t:
            raise InsufficientSharesError(f"need {t} shares, got {len(points)}")
        points = points[:t]
    return lagrange_interpolate_at_zero(points, prime)


# ---------------------------------------------------------------------------
# Public API: byte strings (e.g. a 32-byte AES key)
# ---------------------------------------------------------------------------
def max_secret_bytes(prime: int = DEFAULT_PRIME) -> int:
    """Largest byte length that is guaranteed to fit below `prime`."""
    return (prime.bit_length() - 1) // 8


def split_bytes(secret: bytes, t: int, n: int, prime: int = DEFAULT_PRIME) -> list[Share]:
    """Split a short byte string (<= max_secret_bytes) such as an AES key."""
    if len(secret) > max_secret_bytes(prime):
        raise ThresholdSharingError(
            f"secret is {len(secret)} bytes; at most {max_secret_bytes(prime)} fit in this field"
        )
    return split_secret(int.from_bytes(secret, "big"), t, n, prime)


def reconstruct_bytes(
    shares: Iterable[Share], length: int, t: int | None = None, prime: int = DEFAULT_PRIME
) -> bytes:
    """Inverse of split_bytes. `length` restores any leading zero bytes."""
    value = reconstruct_secret(shares, t, prime)
    if value.bit_length() > length * 8:
        # Happens when the wrong shares are combined: the result is a random field element.
        raise ThresholdSharingError("reconstructed value does not fit the expected length")
    return value.to_bytes(length, "big")


def share_value_size(prime: int = DEFAULT_PRIME) -> int:
    """Fixed byte width used to serialise a share's y value."""
    return (prime.bit_length() + 7) // 8


def encode_share_value(y: int, prime: int = DEFAULT_PRIME) -> bytes:
    return y.to_bytes(share_value_size(prime), "big")


def decode_share_value(data: bytes, prime: int = DEFAULT_PRIME) -> int:
    if len(data) != share_value_size(prime):
        raise ThresholdSharingError("share value has the wrong length")
    y = int.from_bytes(data, "big")
    if y >= prime:
        raise ThresholdSharingError("share value is outside the field")
    return y


# ---------------------------------------------------------------------------
# Primality check (used by the tests and to vet custom primes)
# ---------------------------------------------------------------------------
def is_probable_prime(candidate: int, rounds: int = 64) -> bool:
    """Miller-Rabin; false-positive probability <= 4**-rounds."""
    if candidate < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if candidate % small == 0:
            return candidate == small
    d, r = candidate - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(candidate - 3) + 2
        x = pow(a, d, candidate)
        if x in (1, candidate - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, candidate)
            if x == candidate - 1:
                break
        else:
            return False
    return True
