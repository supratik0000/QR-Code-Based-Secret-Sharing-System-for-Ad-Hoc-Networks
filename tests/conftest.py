"""Shared fixtures: one dealing session reused across QR / collector / network tests."""

import pytest

from secret_sharing.dealer import Dealer


@pytest.fixture
def session():
    """A fresh 3-of-5 dealing of a text secret."""
    return Dealer().create_session(b"launch code: 0000-1111", kind="text", t=3, n=5, validity_s=3600)
