# Threat model

## What we protect

| Asset | Where it lives |
|---|---|
| The secret (text or file) | Only on the dealer during dealing, and on the collector after reconstruction |
| AES-256 key | Never stored; exists only as *n* Shamir shares |
| Shares (QR cards) | One per participant: printed card, optional encrypted file on their device |
| HMAC key | Collector bundle only; participants never see it |
| Network token (pre-shared key) | Told to participants out-of-band; collector bundle |
| Collector bundle | Collector machine: ciphertext, HMAC key, token, but no key |

## Assumptions

* The dealer's machine is trusted while dealing and forgets the secret afterwards.
* The collector is trusted to learn the secret. Reconstructing it is its job.
* The network token is high-entropy (160 bits, generated) and shared out-of-band, not over the hotspot.
* Device clocks agree to within ±2 minutes (replay window). Larger skew fails closed.
* Fewer than *t* participants collude.

## Attacks that are handled

| Attack | Defence | Where / proof |
|---|---|---|
| Someone collects **fewer than t** cards | Shamir: t − 1 points are consistent with *every* secret (information-theoretic) | `threshold_sharing.py`; `test_any_2_of_5_shares_fail`, `test_fewer_than_t_shares_are_consistent_with_every_secret` |
| **Brute-forcing a weak secret** from one card | `secret_hash` is SHA-256 of the random 256-bit key; the plaintext hash and filename sit inside the AES-GCM ciphertext | `crypto_utils.encrypt_secret`; `test_secret_hash_is_not_the_plaintext_hash`, `test_envelope_hides_plaintext_hash_and_filename` |
| **Tampered or forged share** (edited value, metadata, expiry) | HMAC-SHA256 over every field, keyed with a collector-only key; constant-time verify | `qr_utils.SharePacket.verify_hmac`; `test_tampered_share_*`, `test_any_metadata_change_breaks_hmac` |
| **Duplicate share** (same card sent twice, photographed card) | Collector accepts each `share_id` once; a different value for the same id is flagged as a conflict | `collector.py`; `test_duplicate_share_rejected`, `test_conflicting_share_rejected` |
| **Expired share** / session | `expires_at` is inside the HMAC; the collector also refuses after the session expires | `test_expired_share_rejected`, `test_individually_expired_share_rejected` |
| Share from **another session** | `session_id` in every share, the handshake and the AES-GCM AAD | `test_share_from_other_session_rejected`, `test_wrong_session_is_rejected` |
| **Corrupted QR** | Error-correction level Q (~25% damage repaired); strict schema validation of decoded JSON | `test_heavily_corrupted_qr_is_rejected`, `test_corrupted_payload_text_is_rejected` |
| **Eavesdropping** on the hotspot | AES-256-GCM session keys from ephemeral X25519 (forward secrecy) | `network.py` |
| **Outsider** connecting without the token | Handshake MACs need the PSK; the session is refused | `test_wrong_token_is_rejected` |
| **Rogue collector** (mDNS spoofing) | Mutual authentication: the participant checks the collector's MAC *before* sending the share; mDNS results are treated as untrusted hints | `test_impostor_collector_never_sees_the_share` |
| **Replay** of a handshake or request | Random nonce + timestamp (±120 s) on the handshake and every request; a nonce cache | `test_replayed_handshake_nonce_is_rejected`, `test_replayed_submission_nonce_is_rejected`, `test_stale_*` |
| **Replay or reordering** of encrypted frames | GCM nonce = direction tag ‖ message counter | `test_replayed_encrypted_frame_is_rejected` |
| **Online token guessing** | 160-bit token; per-IP lockout after 5 failures in 60 s, including clients that hang up mid-handshake | `test_lockout_after_repeated_failures` |
| **Offline token guessing** from a captured handshake | Infeasible for a 160-bit random token (hence generated, never user-chosen) | `crypto_utils.generate_network_token` |
| **Stolen participant laptop** | Optional share storage encrypted with scrypt (N = 2¹⁵) + AES-256-GCM | `test_participant_store_protected_load_and_send` |
| Collector or UI **exposed beyond the hotspot** (VPN, office LAN) | Listener and mDNS bound to one chosen interface; the Streamlit UI bound to `127.0.0.1` | `network._bind_interface`, `.streamlit/config.toml`, `test_mdns_refuses_to_use_all_interfaces` |
| **Resource exhaustion** by junk traffic | 64 KiB frame cap, handshake/idle timeouts, malformed frames close only that connection | `test_garbage_and_oversized_frames_do_not_kill_the_server` |
| **Phone page**: outsider without the token, or guessing it | Same token check (constant-time) and the same per-IP lockout; unauthenticated callers get no progress information | `phone_gateway.py`; `test_wrong_token_is_rejected_logged_and_reveals_nothing`, `test_lockout_after_repeated_wrong_tokens` |
| **Phone page**: a malicious website or DNS rebinding driving a browser on the Wi-Fi | Requests must carry the page's own `Host`; cross-origin posts refused; JSON only, no CORS; strict Content Security Policy; no caching | `test_wrong_host_header_is_refused`, `test_cross_site_post_is_blocked`, `test_page_is_served_with_security_headers` |
| **Phone page**: huge uploads or decompression bombs | 12 MiB body cap checked before reading, 60-megapixel limit, at most two photos decoded at once | `test_oversized_and_non_json_requests_are_refused` |
| **Phone page**: port hijacking or hiding another program (Windows) | Exclusive port binding, and refusing any port that already answers instead of sharing it | `test_port_answers_detects_a_listener`, `test_port_already_used_on_the_same_address_is_refused` |

## Out of scope / residual risks

* **Compromised dealer or collector machine.** Malware there sees the secret. Use an offline dealer machine.
* **Malicious insider running a rogue collector.** Everyone shares the same token, so a participant
  can impersonate the collector to *other* participants and harvest their shares. Fixing this would
  need collector public-key pinning (e.g. the collector's key fingerprint printed on the cards),
  which isn't implemented.
* **Phone page traffic is plain HTTP.** Between the phone and the laptop, the card and the
  token are protected only by the Wi-Fi's own encryption (WPA2/WPA3). On an open Wi-Fi, or
  against someone who knows the Wi-Fi password and captures traffic, they can be read. The
  phone also cannot check that it is talking to the real collector, so a device spoofing the
  laptop's address on the Wi-Fi could receive the card. The encrypted `qrss-net/1` path
  (Participant screen on a laptop) does not have these weaknesses. Use the phone page only on
  a network with a password, and turn it off when it is not needed.
* **Insider submitting a stolen but valid card.** A card is a bearer token. The collector detects
  duplicates, not who physically holds a card.
* **Collusion of t or more participants.** By definition they can reconstruct the secret.
* **Dishonest dealer.** There is no verifiable secret sharing (Feldman/Pedersen VSS), so a
  malicious dealer could hand out inconsistent shares. The collector would detect the bad key
  via `secret_hash` but can't say which share is wrong.
* **Denial of service.** Wi-Fi jamming, flooding, or locking out a shared IP (e.g. behind NAT) is
  not prevented. On a hotspot each device has its own IP.
* **Memory hygiene / side channels.** Python can't reliably wipe secrets from RAM. Swap files,
  core dumps and timing side channels outside `cryptography`'s primitives are not addressed.
* **Physical security of cards.** Photographing or copying a card copies the share. The cards say so.
* **Clock skew beyond ±2 minutes** blocks connections (fails closed, not open).
