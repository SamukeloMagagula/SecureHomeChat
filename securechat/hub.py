"""The relay server. Runs on the always-on Pi.

The hub knows every connected device by its public identity key and
relays opaque ciphertexts between them. It does not hold or see session
keys and cannot read messages — only sender, recipient, time and size
are visible to a hub operator.

Messages for an offline recipient are queued in memory and delivered on
reconnect. The queue is not persisted on purpose: a persistent store of
ciphertexts would be a long-lived target with no corresponding benefit,
and household messages that didn't arrive within a reboot window are not
usually worth catching up on.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import crypto
from .audit import AuditLogger
from .protocol import (
    Envelope,
    read_envelope,
    send_envelope,
)


DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 55555
PAIR_CODE_TTL_SECONDS = 300  # 5 minutes
MAX_QUEUED_PER_DEVICE = 200
MAX_PAIR_CODES = 1000  # Bound on concurrent pending pair codes.
HELLO_CHALLENGE_TAG = b"securechat-hello-v1"
HANDSHAKE_TIMEOUT_SECONDS = 10


logger = logging.getLogger("securechat.hub")


# --- in-memory state --------------------------------------------------------


@dataclass
class ConnectedClient:
    device_id: str
    public_key_hex: str
    display_name: str
    writer: asyncio.StreamWriter
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def send(self, env: Envelope) -> None:
        # Serialised because two concurrent writes to the same StreamWriter
        # can interleave inside one frame.
        async with self.send_lock:
            await send_envelope(self.writer, env)


@dataclass
class PendingPairing:
    """Half of a pairing handshake, waiting for the other half."""

    initiator_device_id: str
    public_key_hex: str
    display_name: str
    created_at: float


@dataclass
class QueuedMessage:
    envelope: Envelope
    queued_at: float


class HubState:
    """Everything the hub needs to route a message or close cleanly."""

    def __init__(self, audit: Optional[AuditLogger] = None) -> None:
        self.clients: Dict[str, ConnectedClient] = {}
        self.pending_pairings: Dict[str, PendingPairing] = {}
        # Keyed by recipient device_id; holds relay envelopes waiting for
        # that device to reconnect.
        self.offline_queue: Dict[str, List[QueuedMessage]] = {}
        # Audit sink. Always present — if the caller didn't supply one, we
        # write to the default path; a test can hand in a throwaway dir.
        self.audit: AuditLogger = audit if audit is not None else AuditLogger()

    def roster(self) -> List[Dict[str, str]]:
        return [
            {
                "device_id": c.device_id,
                "display_name": c.display_name,
                "public_key_hex": c.public_key_hex,
            }
            for c in self.clients.values()
        ]

    def gc_pairings(self, now: float) -> None:
        # Pair codes stop being useful after a short window; drop expired ones
        # so a long-running hub's memory doesn't creep up.
        stale = [
            code
            for code, p in self.pending_pairings.items()
            if now - p.created_at > PAIR_CODE_TTL_SECONDS
        ]
        for code in stale:
            del self.pending_pairings[code]


# --- envelope handlers ------------------------------------------------------


async def _send_error(client: ConnectedClient, message: str, code: str = "error") -> None:
    await client.send(Envelope(type="error", body={"code": code, "message": message}))


async def _broadcast_roster(state: HubState) -> None:
    env = Envelope(type="roster", body={"devices": state.roster()})
    for peer in list(state.clients.values()):
        try:
            # Short write timeout so a stuck peer can't hold up the roster
            # broadcast or the handshake that triggered it.
            await asyncio.wait_for(peer.send(env), timeout=5.0)
        except asyncio.TimeoutError:
            logger.warning("roster push to %s timed out; disconnecting", peer.device_id)
            try:
                peer.writer.close()
            except Exception:
                pass
        except Exception as err:
            logger.warning("roster push to %s failed: %s", peer.device_id, err)


def _sanitize_display_name(raw: str) -> str:
    """Strip control characters and limit length so a hostile peer can't
    scribble over the UI by embedding newlines or escape sequences."""
    cleaned = "".join(c for c in raw if c.isprintable() and c not in ("\n", "\r"))
    return cleaned[:64] or "Unknown"


async def _handle_hello(
    state: HubState,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    body: Dict[str, object],
) -> Optional[ConnectedClient]:
    try:
        public_key_hex = str(body["public_key_hex"])
        raw_name = str(body.get("display_name") or "Unknown")
    except KeyError:
        writer.close()
        return None
    display_name = _sanitize_display_name(raw_name)
    peer = writer.get_extra_info("peername")

    try:
        pubkey = bytes.fromhex(public_key_hex)
        if len(pubkey) != crypto.PUBKEY_LEN:
            raise ValueError("wrong length")
        # Actually load it so the client cannot register a junk pubkey that
        # someone else would then fail to encrypt against.
        crypto.load_pubkey(pubkey)
    except ValueError:
        state.audit.record("hello_fail", peer=peer, error="bad_pubkey")
        writer.close()
        return None

    device_id = crypto.device_id_from_pubkey(pubkey)

    # Challenge–response: prove the client holds the private key for the
    # public key it just presented. Without this, anyone on the LAN could
    # connect with someone else's public key, displace their session, and
    # drain their offline queue. The hub generates an ephemeral X25519 key
    # and a random nonce; the client derives the same session key from its
    # identity private key and returns an HMAC over the nonce + transcript.
    eph = crypto.generate_identity()
    nonce = os.urandom(32)
    hub_pub_hex = eph.public_bytes.hex()
    challenge = Envelope(
        type="challenge",
        body={"hub_pub": hub_pub_hex, "nonce": nonce.hex()},
    )
    try:
        await send_envelope(writer, challenge)
        resp = await asyncio.wait_for(read_envelope(reader), timeout=HANDSHAKE_TIMEOUT_SECONDS)
    except (asyncio.TimeoutError, Exception) as err:
        logger.info("handshake with %s aborted: %s", device_id, err)
        state.audit.record("hello_fail", peer=peer, device_id=device_id, error=str(err))
        writer.close()
        return None

    if resp.type != "challenge_response":
        state.audit.record("hello_fail", peer=peer, device_id=device_id, error="wrong_frame")
        writer.close()
        return None

    try:
        presented_mac = bytes.fromhex(str(resp.body.get("mac") or ""))
    except ValueError:
        state.audit.record("hello_fail", peer=peer, device_id=device_id, error="bad_mac_encoding")
        writer.close()
        return None

    key = crypto.session_key(eph.private_key, pubkey)
    expected = hmac.new(
        key, HELLO_CHALLENGE_TAG + nonce + pubkey + eph.public_bytes, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(expected, presented_mac):
        logger.warning("device %s failed challenge; dropping", device_id)
        state.audit.record("hello_fail", peer=peer, device_id=device_id, error="bad_mac")
        writer.close()
        return None

    # Only now, after proof of key possession, take over the session slot
    # and drain the offline queue.
    existing = state.clients.pop(device_id, None)
    if existing is not None:
        try:
            existing.writer.close()
        except Exception:
            pass

    client = ConnectedClient(
        device_id=device_id,
        public_key_hex=public_key_hex,
        display_name=display_name,
        writer=writer,
    )
    state.clients[device_id] = client

    await client.send(
        Envelope(
            type="hello_ok",
            body={"device_id": device_id, "devices": state.roster()},
        )
    )

    # Drain anything queued for them.
    queued = state.offline_queue.pop(device_id, [])
    for msg in queued:
        try:
            await asyncio.wait_for(client.send(msg.envelope), timeout=5.0)
        except Exception as err:
            logger.warning("replay to %s failed: %s", device_id, err)
            break

    await _broadcast_roster(state)
    logger.info("device connected: %s (%s)", display_name, device_id)
    state.audit.record("hello_ok", peer=peer, device_id=device_id)
    return client


async def _handle_pair_request(
    state: HubState, client: ConnectedClient, body: Dict[str, object]
) -> None:
    peer = client.writer.get_extra_info("peername")
    code = str(body.get("code") or "").strip().lower()
    # Record every attempt, so a guesser whose first tries happen to be
    # well-formed codes still shows up in the audit counters.
    state.audit.record("pair_attempt", peer=peer, device_id=client.device_id)
    if not code:
        state.audit.record("pair_fail", peer=peer, device_id=client.device_id, error="empty")
        await _send_error(client, "pair code is required", "bad_pair_code")
        return

    state.gc_pairings(time.time())

    existing = state.pending_pairings.get(code)
    if existing is None:
        if len(state.pending_pairings) >= MAX_PAIR_CODES:
            state.audit.record("pair_fail", peer=peer, device_id=client.device_id, error="full")
            await _send_error(client, "too many pending pairings — try later", "pair_full")
            return
        state.pending_pairings[code] = PendingPairing(
            initiator_device_id=client.device_id,
            public_key_hex=client.public_key_hex,
            display_name=client.display_name,
            created_at=time.time(),
        )
        await client.send(
            Envelope(
                type="pair_waiting",
                body={"code": code, "ttl_seconds": PAIR_CODE_TTL_SECONDS},
            )
        )
        return

    if existing.initiator_device_id == client.device_id:
        await _send_error(client, "cannot pair with yourself", "self_pair")
        return

    # Both halves present. Tell each side about the other and drop the code.
    del state.pending_pairings[code]

    initiator = state.clients.get(existing.initiator_device_id)
    if initiator is None:
        # Initiator vanished between offering and accepting.
        await _send_error(client, "the other device went away", "pair_gone")
        return

    for a, b in ((initiator, client), (client, initiator)):
        await a.send(
            Envelope(
                type="pair_ok",
                body={
                    "device_id": b.device_id,
                    "display_name": b.display_name,
                    "public_key_hex": b.public_key_hex,
                },
            )
        )
    logger.info(
        "paired %s <-> %s via code %s",
        initiator.device_id,
        client.device_id,
        code,
    )
    state.audit.record(
        "pair_ok",
        peer=peer,
        device_id=client.device_id,
        extra={"other": initiator.device_id},
    )


MAX_RELAY_CIPHERTEXT_BYTES = 64 * 1024  # 64 KiB per message; well above any text.
DEVICE_ID_PATTERN = __import__("re").compile(r"^[0-9a-f]{16}$")
MAX_OFFLINE_RECIPIENTS = 256
OFFLINE_TTL_SECONDS = 7 * 24 * 3600  # Drop queued messages after a week.


def _sweep_offline_queue(state: "HubState") -> None:
    """Drop expired queued messages and empty queues. Called on every relay
    so an abandoned device id cannot pin memory indefinitely."""
    now = time.time()
    for device_id in list(state.offline_queue.keys()):
        queue = state.offline_queue[device_id]
        fresh = [m for m in queue if now - m.queued_at < OFFLINE_TTL_SECONDS]
        if fresh:
            state.offline_queue[device_id] = fresh
        else:
            del state.offline_queue[device_id]


async def _handle_relay(
    state: HubState, client: ConnectedClient, body: Dict[str, object]
) -> None:
    peer = client.writer.get_extra_info("peername")
    to = str(body.get("to") or "")
    ciphertext_hex = str(body.get("ciphertext") or "")
    if not to or not ciphertext_hex:
        state.audit.record("relay_bad", peer=peer, device_id=client.device_id, error="missing_fields")
        await _send_error(client, "relay needs to+ciphertext", "bad_relay")
        return
    # Device ids are 16 hex characters by construction. Refusing everything
    # else prevents a malicious client from queueing messages at arbitrary
    # keys and growing the offline map without bound.
    if not DEVICE_ID_PATTERN.match(to):
        await _send_error(client, "invalid recipient id", "bad_relay")
        return
    # Cap the ciphertext size well below the 1 MiB frame limit — a chat
    # message is a few hundred bytes, and bounded relays keep a single
    # client from using the queue as a scratch disk.
    if len(ciphertext_hex) > MAX_RELAY_CIPHERTEXT_BYTES * 2:
        await _send_error(client, "ciphertext too large", "bad_relay")
        return

    env = Envelope(
        type="relay",
        body={
            "from": client.device_id,
            "from_name": client.display_name,
            "ciphertext": ciphertext_hex,
            # sent_at is informational — the end-to-end protocol binds its
            # own timestamp/counter inside the encrypted payload so a hub
            # cannot replay or reorder messages without detection.
            "sent_at": time.time(),
        },
    )
    state.audit.record(
        "relay",
        peer=peer,
        device_id=client.device_id,
        size=len(ciphertext_hex) // 2,
        extra={"to": to},
    )

    recipient = state.clients.get(to)
    if recipient is not None:
        try:
            await asyncio.wait_for(recipient.send(env), timeout=5.0)
            return
        except Exception as err:
            logger.warning("relay to %s failed, queueing: %s", to, err)

    # Offline or write failed: queue, bounded. Also bound the number of
    # distinct recipient queues so a hostile client cannot create unbounded
    # map entries by addressing many fresh ids.
    _sweep_offline_queue(state)
    if to not in state.offline_queue and len(state.offline_queue) >= MAX_OFFLINE_RECIPIENTS:
        await _send_error(client, "offline queue full", "queue_full")
        return
    queue = state.offline_queue.setdefault(to, [])
    if len(queue) >= MAX_QUEUED_PER_DEVICE:
        queue.pop(0)
    queue.append(QueuedMessage(envelope=env, queued_at=time.time()))


# --- connection lifecycle ---------------------------------------------------


async def _serve_one(
    state: HubState,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    peer = writer.get_extra_info("peername")
    logger.debug("new connection from %s", peer)
    state.audit.record("connect", peer=peer)

    # Drop early if this source IP is in a cooldown after flooding or
    # repeatedly failing handshakes.
    if peer is not None and state.audit.is_cooled_down(peer[0]):
        state.audit.record("rate_limited", peer=peer)
        writer.close()
        return

    try:
        first = await read_envelope(reader)
    except Exception as err:
        logger.debug("handshake read from %s failed: %s", peer, err)
        state.audit.record("hello_fail", peer=peer, error=f"read:{err.__class__.__name__}")
        writer.close()
        return

    if first.type != "hello":
        writer.close()
        return

    client = await _handle_hello(state, reader, writer, first.body)
    if client is None:
        return

    try:
        while True:
            env = await read_envelope(reader)
            # A session can be put in cooldown at any point by the audit
            # watcher (envelope flood, repeated bad pair codes, etc). Break
            # out cleanly so the finally block records the disconnect.
            if peer is not None and state.audit.is_cooled_down(peer[0]):
                state.audit.record("rate_limited", peer=peer, device_id=client.device_id)
                break
            if env.type == "pair_request":
                await _handle_pair_request(state, client, env.body)
            elif env.type == "relay":
                await _handle_relay(state, client, env.body)
            elif env.type == "ping":
                await client.send(Envelope(type="pong", body={}))
            else:
                await _send_error(client, f"unknown message type: {env.type}", "bad_type")
    except asyncio.IncompleteReadError:
        logger.info("device disconnected: %s", client.device_id)
        state.audit.record("disconnect", peer=peer, device_id=client.device_id)
    except Exception as err:
        logger.warning("session with %s ended: %s", client.device_id, err)
        state.audit.record(
            "disconnect", peer=peer, device_id=client.device_id, error=str(err)
        )
    finally:
        # Only forget this client if it is still the current one — a
        # reconnect may have displaced it already.
        if state.clients.get(client.device_id) is client:
            del state.clients[client.device_id]
            await _broadcast_roster(state)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


# --- entrypoint -------------------------------------------------------------


async def run_hub(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> None:
    state = HubState()
    server = await asyncio.start_server(
        lambda r, w: _serve_one(state, r, w),
        host=host,
        port=port,
    )
    sockets = server.sockets or []
    bound = ", ".join(str(s.getsockname()) for s in sockets)
    logger.info("SecureHomeChat hub listening on %s", bound)

    async with server:
        try:
            await server.serve_forever()
        except asyncio.CancelledError:
            logger.info("hub shutting down")


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="SecureHomeChat relay hub")
    parser.add_argument("--host", default=DEFAULT_HOST, help="interface to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="port to bind")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    try:
        asyncio.run(run_hub(host=args.host, port=args.port))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
