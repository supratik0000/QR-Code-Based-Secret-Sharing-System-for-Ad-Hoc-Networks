"""Simulate a full ad hoc session on localhost: 1 dealer, 1 collector, 5 participants.

    python demo.py                 # 3-of-5, text secret, mDNS on loopback, with attacks
    python demo.py --no-attacks    # only the honest participants
    python demo.py --no-mdns       # skip discovery, connect to 127.0.0.1 directly
    python demo.py --file secret.pdf --t 2 --n 4

Every participant really decodes its own PNG card, discovers the collector over
mDNS, runs the authenticated handshake and sends its share encrypted.
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import os
import secrets
import sys
import time
from pathlib import Path

from secret_sharing import crypto_utils as cu
from secret_sharing import network as net
from secret_sharing.collector import Code, Collector
from secret_sharing.dealer import Dealer
from secret_sharing.participant import Participant
from secret_sharing.qr_utils import available_decoders, encode_share_text

NAMES = ["Alice", "Bob", "Carol", "Dave", "Erin", "Frank", "Grace", "Heidi", "Ivan", "Judy"]
HOST = "127.0.0.1"

USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
if os.name == "nt":
    os.system("")  # enables ANSI escape handling in the Windows console


def c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def step(title: str) -> None:
    print("\n" + c(f"== {title} ", "1;36") + c("=" * max(0, 66 - len(title)), "36"))


def on_event(event) -> None:
    """Live collector log (runs inside the collector's event loop)."""
    colour = {
        Code.ACCEPTED: "32", Code.SESSION_COMPLETE: "1;32", Code.CONNECTED: "90",
    }.get(event.code, "31")
    who = event.participant
    print(f"   {c('[collector]', '35')} {c(event.code.value.ljust(16), colour)} {who}: {event.message}")


async def honest_participant(name: str, card: Path, session_id: str, token: str,
                            use_mdns: bool, wallet_dir: Path, delay: float) -> None:
    await asyncio.sleep(delay)
    me = Participant(name, storage_dir=wallet_dir)
    packet = me.scan_image(card)  # real QR decode of the printed card
    stored = me.store(packet, passphrase=f"{name.lower()}-pin")
    print(f"   {c('[' + name + ']', '33')} scanned {card.name} -> share #{packet.share_id}, "
          f"stored encrypted at {stored.name}")
    if use_mdns:
        found = await net.async_discover_collectors(HOST, timeout=8, session_id=session_id)
        if not found:
            print(f"   {c('[' + name + ']', '33')} no collector found via mDNS; giving up")
            return
        host, port = found[0].host, found[0].port
        print(f"   {c('[' + name + ']', '33')} discovered collector via mDNS at {host}:{port}")
    else:
        host, port = HOST, DIRECT_PORT
    loaded = Participant.load(stored, f"{name.lower()}-pin")
    reply = await me.async_send(loaded, host, port, token)
    verdict = c("accepted", "32") if reply["accepted"] else c(reply["code"], "31")
    print(f"   {c('[' + name + ']', '33')} sent share #{packet.share_id}: {verdict} "
          f"({reply['received']}/{reply['threshold']} shares received)")


DIRECT_PORT = 0


async def run_attacks(session, port: int) -> None:
    step("Attacks (all must be rejected)")
    sid, token = session.session_id, session.network_token

    # 1. Outsider on the hotspot without the network token.
    try:
        await net.send_share(HOST, port, token=cu.generate_network_token(),
                             share_text=encode_share_text(session.shares[1]), session_id=sid,
                             participant="Intruder")
        print("   !! intruder was accepted (should never happen)")
    except net.AuthenticationError as exc:
        print(f"   {c('[Intruder]', '31')} wrong network token -> {exc}")
    await asyncio.sleep(0.1)

    # 2. Insider re-submits a share that was already sent (e.g. photographed Alice's card).
    r = await net.send_share(HOST, port, token=token, share_text=encode_share_text(session.shares[0]),
                             session_id=sid, participant="Mallory")
    print(f"   {c('[Mallory]', '31')} re-sent share #1 -> {r['code']}: {r['message']}")

    # 3. Tampered share: change the value, keep the old HMAC.
    p = session.shares[1]
    y = p.to_share().y
    forged = dataclasses.replace(p, share_value=cu.b64encode(((y + 12345) % 2**256).to_bytes(33, "big")))
    r = await net.send_share(HOST, port, token=token, share_text=encode_share_text(forged),
                             session_id=sid, participant="Eve")
    print(f"   {c('[Eve]', '31')} sent a tampered share #2 -> {r['code']}: {r['message']}")

    # 4. Replay a recorded handshake (same nonce).
    nonce = secrets.token_bytes(net.NONCE_BYTES)
    first = await net.SecureClient(HOST, port, token=token, session_id=sid, participant="Replayer").connect(
        hello_nonce=nonce)
    await first.close()
    try:
        await net.SecureClient(HOST, port, token=token, session_id=sid, participant="Replayer").connect(
            hello_nonce=nonce)
    except net.AuthenticationError as exc:
        print(f"   {c('[Replayer]', '31')} replayed handshake -> {exc}")
    await asyncio.sleep(0.1)


async def main_async(args) -> int:
    global DIRECT_PORT
    out = Path(args.out)
    wallet = out / "wallets"

    # ------------------------------------------------------------------ dealer
    step("Dealer: encrypt secret, split key, print QR cards")
    if args.file:
        session = Dealer().create_file_session(args.file, t=args.t, n=args.n, participant_names=NAMES[: args.n])
        what = f"file {Path(args.file).name} ({Path(args.file).stat().st_size} bytes)"
    else:
        session = Dealer().create_text_session(args.secret, t=args.t, n=args.n, participant_names=NAMES[: args.n])
        what = f"text secret ({len(args.secret)} chars)"
    files = session.export(out)
    print(f"   secret      : {what}, encrypted with AES-256-GCM")
    print(f"   session id  : {session.session_id}   scheme: any {args.t} of {args.n}")
    print(f"   network token (tell participants out-of-band): {c(session.network_token, '1')}")
    for card in files["cards"]:
        print(f"   card        : {card}")
    print(f"   collector bundle: {files['bundle']}")
    print(f"   QR decoders available: {', '.join(available_decoders())}")

    # --------------------------------------------------------------- collector
    step("Collector: listen on the ad hoc network")
    collector = Collector(session.bundle)
    collector.add_listener(on_event)
    server = await net.CollectorServer(collector, host=HOST, port=0, advertise=not args.no_mdns,
                                       mdns_interface=HOST).start()
    DIRECT_PORT = server.port
    print(f"   listening on {HOST}:{server.port}" + ("" if args.no_mdns else f", advertised via mDNS as "
          f"'{server.service_name}' ({net.SERVICE_TYPE})"))

    try:
        names = NAMES[: args.n]
        cards = files["cards"]

        step(f"First participant: {names[0]}")
        await honest_participant(names[0], cards[0], session.session_id, session.network_token,
                                 not args.no_mdns, wallet, 0)

        if not args.no_attacks:
            await run_attacks(session, server.port)

        step("Remaining participants connect concurrently")
        await asyncio.gather(*(
            honest_participant(name, card, session.session_id, session.network_token,
                               not args.no_mdns, wallet, delay=0.4 * i)
            for i, (name, card) in enumerate(zip(names[1:], cards[1:]))
        ))
        await asyncio.sleep(0.2)
    finally:
        await server.stop()

    # ------------------------------------------------------------------ result
    step("Result")
    print(f"   progress: {collector.progress_text}")
    if collector.result is None:
        print(c(f"   secret NOT reconstructed: {collector.error or 'not enough valid shares'}", "31"))
        return 1
    res = collector.result
    print(f"   SHA-256 verified: {res.sha256}")
    if res.kind == "text":
        print("   reconstructed secret: " + c(res.text, "1;32"))
    else:
        target = out / f"recovered_{res.filename}"
        target.write_bytes(res.data)
        print(f"   reconstructed file written to {target}")
    rejected = [e for e in collector.events if e.code not in (Code.ACCEPTED, Code.CONNECTED, Code.SESSION_COMPLETE)]
    print(f"   rejected events: {len(rejected)} -> " + ", ".join(sorted({e.code.value for e in rejected})))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--secret", default="The vault combination is 31-7-22. Meet at gate B.")
    ap.add_argument("--file", help="share a file instead of --secret")
    ap.add_argument("--t", type=int, default=3)
    ap.add_argument("--n", type=int, default=5)
    ap.add_argument("--out", default="demo_output", help="where cards, bundle and wallets go")
    ap.add_argument("--no-mdns", action="store_true", help="connect directly instead of discovering")
    ap.add_argument("--no-attacks", action="store_true", help="skip the attack scenarios")
    args = ap.parse_args()
    if not 2 <= args.t <= args.n <= len(NAMES):
        ap.error(f"need 2 <= t <= n <= {len(NAMES)}")
    started = time.perf_counter()
    code = asyncio.run(main_async(args))
    print(f"\n   finished in {time.perf_counter() - started:.1f} s")
    return code


if __name__ == "__main__":
    sys.exit(main())
