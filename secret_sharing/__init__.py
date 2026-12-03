"""QR Code-Based Secret Sharing System for Ad Hoc Networks.

Layers (bottom-up):
    threshold_sharing  - (t, n) Shamir secret sharing over a prime field
    crypto_utils       - AES-256-GCM, HMAC-SHA256, SHA-256, HKDF, X25519 helpers
    qr_utils           - share <-> JSON/base64 <-> QR image, webcam / file scanning
    network            - mDNS discovery + PSK-authenticated encrypted sessions
    dealer / participant / collector - the three roles
    ui                 - Streamlit front-end for all three roles
"""

__version__ = "1.0.0"
