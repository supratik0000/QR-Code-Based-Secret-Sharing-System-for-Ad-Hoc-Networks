# QR Code-Based Secret Sharing for Ad Hoc Networks

Split a secret into **n** QR-code shares so that any **t** of them reconstruct it and
any **t − 1** reveal nothing. Participants send their shares to a collector over a local
Wi-Fi hotspot, with no internet and no central server. The collector reconstructs
the secret automatically once **t** valid shares have arrived.

* **Threshold core**: Shamir secret sharing over the prime field GF(2²⁵⁶ + 297), implemented
  from scratch (random degree t − 1 polynomial, Lagrange interpolation).
* **Hybrid encryption**: the secret (text or any file) is encrypted with AES-256-GCM. Only
  the 32-byte key is split, so each QR code stays small whatever the secret's size.
* **QR layer**: each share is JSON + base64 with an HMAC-SHA256 tag, printed as a card with
  error-correction level Q. Cards scan from image files or a webcam.
* **Ad hoc networking**: mDNS / DNS-SD discovery, a mutually authenticated
  pre-shared-key + X25519 handshake, and AES-256-GCM sessions with replay protection.
* **UI**: Streamlit screens for the dealer, participants and the collector.

See [THREAT_MODEL.md](THREAT_MODEL.md) for what the system defends against and what it doesn't.

---

## Setup

Requires Python 3.10+ (developed and tested on 3.11, Windows 11).

**Quick start on Windows:** double-click `run.bat`. The first run creates `.venv` and installs
the requirements, then a menu offers the demo, the web UI and the tests. From a terminal:

```powershell
.\run.bat demo                  # 5-participant demo; extra args go to demo.py
.\run.bat demo --t 2 --n 4 --no-mdns
.\run.bat ui                    # web UI; opens your browser on a free local port
.\run.bat test                  # test suite; extra args go to pytest
.\run.bat setup                 # reinstall requirements
```

Manual setup (any OS):

```powershell
python -m venv .venv
.venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

**QR decoding backends.** The scanner uses `pyzbar` when it loads and falls back to
OpenCV's built-in QR detectors otherwise, so everything works with OpenCV alone. On Windows,
pyzbar's bundled `libzbar-64.dll` needs the *Visual C++ 2013 Redistributable (x64)*. Install
it if you want zbar as an extra decoder. On Linux, install `libzbar0`; on macOS, `brew install zbar`.

## Run the demo (5 participants on localhost)

```powershell
python demo.py
```

The script plays out a full session on one machine:

1. **Dealer**: encrypts a text secret, splits the key 3-of-5, and writes `demo_output/share_1.png` …
   `share_5.png` plus `collector_bundle.json`.
2. **Collector**: listens on `127.0.0.1` and advertises itself over mDNS (bound to loopback).
3. **Participants**: each one decodes *its own PNG card* with the real QR scanner, stores the
   share passphrase-encrypted, discovers the collector over mDNS, runs the authenticated
   handshake and sends the share encrypted.
4. **Attacks**: an outsider with the wrong token, an insider re-sending a photographed card,
   a tampered share and a replayed handshake. All are rejected with the reason shown.
5. The collector reconstructs at **3/3**, verifies the SHA-256 and prints the secret.

Options: `--t 2 --n 4`, `--file some.pdf` (share a file), `--no-mdns`, `--no-attacks`,
`--out DIR`. Example output:

```text
== Attacks (all must be rejected) ====================================
   [Intruder] wrong network token -> collector failed to prove it knows the network token (wrong token or impostor)
   [collector] DUPLICATE        Mallory @ 127.0.0.1: share 1 was already submitted by Alice @ 127.0.0.1
   [collector] BAD_HMAC         Eve @ 127.0.0.1: HMAC check failed: share was tampered with or forged
   [collector] REPLAY           127.0.0.1: Replayer: handshake nonce already used (replay)
...
   [collector] SESSION_COMPLETE collector: secret reconstructed from shares [1, 3, 4]
   reconstructed secret: The vault combination is 31-7-22. Meet at gate B.
```

## Run the UI

```powershell
streamlit run secret_sharing/ui.py
```

Run it from the project root so `.streamlit/config.toml` applies. It binds the UI to
`127.0.0.1`, because the dealer and collector screens show secret material.

| Screen | What you do |
|---|---|
| **Dealer** | Enter a text secret or upload a file, choose *t*, *n* and validity, then generate. Download the PNG cards (or a ZIP), the `collector_bundle.json`, and read out the **network token**. *Open in collector* hands the session straight to the collector screen on the same machine. |
| **Participant** | Load your share from a QR image, the camera, a saved share file or pasted text. Optionally save it encrypted with a passphrase. Enter the token, discover the collector (mDNS) or type its address, then send. |
| **Collector** | Load the bundle, pick the **hotspot interface**, and start. Watch live progress ("2/3 shares received") and the event log of accepted and rejected attempts. At *t* shares the secret is reconstructed (hidden behind a *Show secret* toggle) or offered for download. The **Phone page** switch lets participants send their card from a phone's web browser (below). |

### Using it on a real hotspot

1. Run the **dealer** on an offline machine. Print the cards, give one to each participant,
   and tell everyone the network token in person. Give `collector_bundle.json` to the collector.
2. Create a Wi-Fi hotspot (phone or laptop) and have everyone join it.
3. On the **collector**, choose the hotspot adapter's IP in *Network interface* and start.
   The collector listens and advertises **only on that interface**, never on VPN or office
   adapters. Allow Python through the OS firewall for that private network if prompted.
4. Each **participant** runs the UI on their own laptop, picks the same hotspot adapter,
   searches, and sends. Participants with only a phone use the **phone page** instead.

### Demo with one laptop and one phone

The laptop is the dealer and the collector and holds card 1. The phone holds card 2 and
sends it over Wi-Fi from its web browser. Nothing is installed on the phone.

1. Put the laptop and the phone on the **same Wi-Fi**, or turn on the phone's hotspot and
   connect the laptop to it.
2. On the laptop, run `.\run.bat ui`. On **Dealer**, set **t = 2** and **n = 2**, enter the
   names `Laptop` and `Phone`, and generate. Download both cards and send `share_2.png` to
   the phone (Bluetooth, USB cable, a chat app or e-mail to yourself), or print it.
3. Click **Open in collector**. Under *Network interface* choose the **Wi-Fi address**
   (not 127.0.0.1), then **Start collector**. If Windows asks whether Python may use the
   network, allow **Private networks**.
4. Turn on **Phone page**. A QR code and an address such as `http://192.168.1.20:47701/`
   appear.
5. On the laptop, open **Scan a card at this desk** and upload `share_1.png`. The collector
   shows **1/2** and the secret stays hidden: one card is not enough.
6. On the phone, scan that QR code with the camera (or type the address). Pick `share_2.png`
   from the gallery or photograph the printed card, type a name and the network token, and
   tap **Send share**. The phone says *Share accepted: secret unlocked* and the laptop shows
   **Secret reconstructed**.

Worth showing as well: sending the same card again gives *Already received*; a wrong token
gives *Wrong network token* (five wrong tries lock that phone out for a minute); and the
secret never appears on the phone. The collector's event log lists every attempt.

If the phone cannot open the page, check that it is on the same Wi-Fi (not mobile data),
that the collector uses the Wi-Fi address, and that Windows treats this Wi-Fi as a Private
network (or Python is allowed on it). Some guest and office Wi-Fi networks stop devices
from talking to each other; a phone hotspot avoids that.

The phone page is plain HTTP, so the card and token cross the Wi-Fi protected only by the
Wi-Fi password. Use a network with a password and turn the page off when you don't need it.
See [THREAT_MODEL.md](THREAT_MODEL.md).

## Run the tests

```powershell
python -m pytest
```

154 tests, about 17 s, all offline. The network and mDNS tests use loopback only.

| File | Covers |
|---|---|
| `test_threshold_sharing.py` | All 10 combinations of 3-of-5 reconstruct and all 10 of 2-of-5 fail; information-theoretic hiding; parameter validation; byte round trips |
| `test_crypto_utils.py` | AES-GCM envelope, wrong key / tampered ciphertext / wrong AAD, HMAC, token handling |
| `test_qr_utils.py` | QR round trips (PNG, numpy frames, blur), **corrupted QR** (wiped, noise, foreign codes, mangled payloads), **tampered shares** (value or any metadata) |
| `test_collector.py` | Reconstruction at exactly *t*; **duplicate**, conflicting, expired, wrong-session and malformed shares |
| `test_network.py` | Encrypted sessions, wrong token, **impostor collector never sees the share**, replayed handshake / request / raw frame, stale timestamps, lockout, junk frames, mDNS discovery |
| `test_phone_gateway.py` | Phone page over real HTTP: card photos (PNG and a camera-style JPEG) and pasted text reach the threshold, the phone never receives the secret, duplicate / tampered / unreadable cards, wrong token and lockout, cross-site posts and wrong `Host` (DNS rebinding), size limits, port handling |
| `test_ui.py` | Streamlit `AppTest`: dealer flow, input validation, participant loading, full collector cycle over the network, the phone page switch |

---

## Architecture

```mermaid
flowchart LR
    subgraph D["Dealer (offline machine)"]
        S["Secret: text or file"] --> E["AES-256-GCM encrypt"]
        E -->|"32-byte key"| SP["Shamir split in GF(p), p = 2^256 + 297"]
        SP --> HM["HMAC-SHA256 each share"]
        HM --> Q["QR cards 1..n"]
        E -->|"ciphertext"| B[("collector_bundle.json: ciphertext, HMAC key, token")]
    end

    Q -->|"printed card"| P1["Participant 1"]
    Q --> P2["Participant 2"]
    Q -->|"card image or printed card"| PH["Participant with only a phone"]
    TOK{{"Network token, told in person"}} -.-> P1 & P2 & PH

    subgraph H["Local Wi-Fi hotspot (no internet)"]
        C["Collector, advertised as _qrss._tcp.local."]
        G["Phone page on the collector laptop"]
        P1 -->|"mDNS discovery, PSK + X25519 handshake, AES-GCM"| C
        P2 --> C
        PH -->|"phone browser, HTTP: card photo + token"| G
        G --> C
    end

    B --> C
    C --> V{"Valid? HMAC, session, expiry, duplicate"}
    V -->|"t valid shares"| L["Lagrange interpolation gives the key"]
    L --> K{"SHA-256 of key matches?"}
    K -->|"yes"| R["AES-GCM decrypt gives the secret"]
```

### Network session (`qrss-net/1`)

```mermaid
sequenceDiagram
    participant P as Participant
    participant C as Collector
    P->>C: client_hello {session_id, name, eph_pub_C, nonce_C, ts}
    Note right of C: session known? ts within ±120 s? nonce unused?
    C->>P: server_hello {eph_pub_S, nonce_S, ts, mac_S}
    Note left of P: keys = HKDF(X25519 secret, salt = PSK, info = transcript)<br/>check mac_S BEFORE revealing anything
    P->>C: client_finish {mac_C}
    C->>P: [AES-GCM] ready
    P->>C: [AES-GCM] submit_share {QR text, msg_nonce, ts}
    C->>P: [AES-GCM] result {accepted, code, received / threshold}
```

`PSK = HKDF(network token, info = session_id)`. Both MACs need the PSK, so authentication is
mutual. The participant aborts if the collector can't prove it knows the token, so a rogue
collector answering mDNS learns nothing. Ephemeral X25519 keys give forward secrecy, and the
GCM nonces are per-direction counters, so a replayed or reordered frame fails to decrypt.

**Why not TLS?** The spec allowed *"TLS or an encrypted session"*. Python's `ssl` module only gains TLS-PSK
in 3.13, and certificate management makes little sense on a throw-away hotspot. The handshake
above is a small SIGMA-style PSK + ECDHE exchange built only from vetted primitives in
`cryptography`.

### Share format (inside each QR)

```text
QRSS1:<base64url(canonical JSON)>

{"version": 1, "session_id": "2bb9241a729988e0", "share_id": 2,
 "share_value": "<base64url, 33 bytes>", "t": 3, "n": 5,
 "secret_hash": "<sha256 of the AES key, hex>", "expires_at": 1796369058,
 "hmac": "<base64url HMAC-SHA256 over every field above>"}
```

The HMAC key exists only in the collector bundle, so a participant can't forge or edit a
share and fix up the tag.

### Design decisions worth knowing

* **`secret_hash` is the hash of the shared AES key, not of the plaintext.** A plaintext hash
  printed on every card would let any single participant brute-force a weak secret (a short
  password) offline. The key is 256 random bits, so its hash leaks nothing. Its SHA-256 still
  checks that interpolation produced the right key, and the plaintext's SHA-256 travels
  *inside* the ciphertext and is checked after decryption.
* **The network token is never printed on cards.** A card proves you hold a share; the token
  proves you're part of this meeting. Stealing one doesn't give you the other.
* **Interface-bound networking.** mDNS and the collector socket use one chosen interface.
  On machines with VPN adapters, advertising on all interfaces could leak into other networks.
* **The collector never stores the AES key.** The bundle alone is useless without *t* shares.

## Project structure

```text
secret_sharing/
  threshold_sharing.py   (t, n) Shamir sharing over GF(2^256 + 297), pure Python
  crypto_utils.py        AES-256-GCM envelope, HMAC, SHA-256, HKDF, X25519, tokens
  qr_utils.py            share format, HMAC signing, QR cards, image/webcam scanning
  network.py             mDNS discovery, PSK + X25519 handshake, encrypted channel, server/client
  dealer.py              Dealer: encrypt, split, sign, export cards + collector bundle
  participant.py         Participant: scan, store (scrypt + AES-GCM), discover, send
  collector.py           Collector: validate, de-duplicate, reconstruct, decrypt
  phone_gateway.py       Phone page server: token check, QR decoding, feeds the collector
  phone_page/            index.html, app.css, app.js served to phones (no external files)
  ui.py                  Streamlit entry point (st.navigation)
  ui_runtime.py          Shared UI helpers; the process-wide collector service
  app_pages/             dealer_page.py, participant_page.py, collector_page.py
tests/                   154 pytest tests (unit, network, phone page, AppTest UI)
demo.py                  5-participant localhost simulation with attack scenarios
THREAT_MODEL.md          What is handled and what is out of scope
```

## Using the library directly

```python
from secret_sharing.dealer import Dealer
from secret_sharing.collector import Collector

session = Dealer().create_text_session("my secret", t=3, n=5, validity_s=3600)
session.export("out/")                      # share_1.png … share_5.png + collector_bundle.json

collector = Collector(session.bundle)
for share in session.shares[:3]:
    print(collector.submit(share, "someone").progress_text)
print(collector.result.text)                # "my secret"
```
