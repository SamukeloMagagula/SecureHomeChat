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


@dataclass
class PublishedBundle:
    """A responder's prekey bundle, as stored by the hub for later fetchers.

    Identity key is not stored separately — the hub always serves the
    `public_key_hex` it already knows for this device_id, so a client
    cannot publish a bundle claiming someone else's identity.
    """

    signed_prekey_id: str
    signed_prekey_pub_hex: str
    one_time_prekeys: Dict[str, str]  # opk_id -> opk_pub_hex
    updated_at: float


class HubState:
    """Everything the hub needs to route a message or close cleanly."""

    def __init__(self, audit: Optional[AuditLogger] = None) -> None:
        self.clients: Dict[str, ConnectedClient] = {}
        self.pending_pairings: Dict[str, PendingPairing] = {}
        # Keyed by recipient device_id; holds relay envelopes waiting for
        # that device to reconnect.
        self.offline_queue: Dict[str, List[QueuedMessage]] = {}
        # Published prekey bundles, keyed by the owning device_id. Kept in
        # memory on purpose, matching the rest of hub state — a reboot
        # just forces every client to re-publish on reconnect.
        self.prekey_bundles: Dict[str, PublishedBundle] = {}
        # Last fetch time per (fetcher_device_id, target_device_id) — used
        # to rate-limit one requester from draining a target's OPK pool.
        self.fetch_cooldown: Dict[tuple, float] = {}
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
# Caps on the published prekey material per device. OPK pool size is a
# soft target on the client side (~20); we allow a bit more so the hub
# doesn't force-truncate an honest client, but refuse obvious abuse.
MAX_OPKS_PER_DEVICE = 100
# Total bundles the hub will hold. A publishing device must hold a live
# session (pre-authenticated by _handle_hello), so this is effectively a
# cap on simultaneously-paired-looking devices. Well above a household's
# needs, well below memory concerns.
MAX_PREKEY_BUNDLES = 1024
# A bundle that hasn't been republished for this long is dropped so a
# long-gone device cannot pin memory forever.
PREKEY_BUNDLE_TTL_SECONDS = 30 * 24 * 3600  # 30 days
# Per-fetcher-per-target fetch cooldown. Prevents one requester from
# draining a target's OPK pool to force an SPK-only (reduced forward
# secrecy) handshake on later peers.
FETCH_COOLDOWN_SECONDS = 30.0
_HEX32 = __import__("re").compile(r"^[0-9a-f]{64}$")
_HEX_SHORT = __import__("re").compile(r"^[0-9a-f]{1,64}$")


def _sweep_prekey_bundles(state: "HubState") -> None:
    now = time.time()
    for device_id in list(state.prekey_bundles.keys()):
        if now - state.prekey_bundles[device_id].updated_at > PREKEY_BUNDLE_TTL_SECONDS:
            del state.prekey_bundles[device_id]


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


async def _handle_publish_prekeys(
    state: HubState, client: ConnectedClient, body: Dict[str, object]
) -> None:
    peer = client.writer.get_extra_info("peername")
    spk_id = str(body.get("signed_prekey_id") or "")
    spk_pub = str(body.get("signed_prekey_pub") or "")
    opks_raw = body.get("one_time_prekeys") or {}

    if not _HEX_SHORT.match(spk_id) or not _HEX32.match(spk_pub):
        state.audit.record("publish_prekeys_bad", peer=peer, device_id=client.device_id)
        await _send_error(client, "bad signed prekey", "bad_prekeys")
        return
    if not isinstance(opks_raw, dict):
        await _send_error(client, "one_time_prekeys must be an object", "bad_prekeys")
        return
    if len(opks_raw) > MAX_OPKS_PER_DEVICE:
        await _send_error(client, "too many one-time prekeys", "bad_prekeys")
        return

    opks: Dict[str, str] = {}
    for raw_id, raw_pub in opks_raw.items():
        opk_id = str(raw_id)
        opk_pub = str(raw_pub)
        if not _HEX_SHORT.match(opk_id) or not _HEX32.match(opk_pub):
            await _send_error(client, "bad one-time prekey", "bad_prekeys")
            return
        opks[opk_id] = opk_pub

    _sweep_prekey_bundles(state)
    if (
        client.device_id not in state.prekey_bundles
        and len(state.prekey_bundles) >= MAX_PREKEY_BUNDLES
    ):
        state.audit.record(
            "publish_prekeys_full", peer=peer, device_id=client.device_id
        )
        await _send_error(client, "prekey store full", "prekeys_full")
        return

    state.prekey_bundles[client.device_id] = PublishedBundle(
        signed_prekey_id=spk_id,
        signed_prekey_pub_hex=spk_pub,
        one_time_prekeys=opks,
        updated_at=time.time(),
    )
    state.audit.record(
        "publish_prekeys",
        peer=peer,
        device_id=client.device_id,
        extra={"opks": len(opks)},
    )
    await client.send(
        Envelope(type="publish_prekeys_ok", body={"opk_count": len(opks)})
    )


async def _handle_fetch_prekeys(
    state: HubState, client: ConnectedClient, body: Dict[str, object]
) -> None:
    peer = client.writer.get_extra_info("peername")
    target = str(body.get("device_id") or "")
    if not DEVICE_ID_PATTERN.match(target):
        await _send_error(client, "invalid device id", "bad_fetch")
        return

    bundle = state.prekey_bundles.get(target)
    if bundle is None:
        state.audit.record(
            "fetch_prekeys_miss",
            peer=peer,
            device_id=client.device_id,
            extra={"target": target},
        )
        await client.send(
            Envelope(type="prekey_bundle", body={"device_id": target, "found": False})
        )
        return

    # Use the identity key the hub already knows for this device — a
    # client cannot "publish" one that disagrees with its handshake key.
    target_client = state.clients.get(target)
    identity_pub_hex: Optional[str] = (
        target_client.public_key_hex if target_client is not None else None
    )
    # If the owner isn't currently online, the hub still serves the
    # bundle but omits identity_pub: the fetcher's pinned contact entry
    # already carries it, and we never want the hub to be the source of
    # truth for who someone is.

    # Cooldown: same fetcher hitting the same target twice in quick
    # succession gets SPK-only on the second hit. Stops one requester
    # draining the pool to force later peers down to SPK-only handshakes.
    now = time.time()
    # Sweep stale entries first so this map cannot grow without bound.
    for k in list(state.fetch_cooldown.keys()):
        if now - state.fetch_cooldown[k] > FETCH_COOLDOWN_SECONDS:
            del state.fetch_cooldown[k]
    cooldown_key = (client.device_id, target)
    last = state.fetch_cooldown.get(cooldown_key, 0.0)
    may_take_opk = (now - last) >= FETCH_COOLDOWN_SECONDS
    state.fetch_cooldown[cooldown_key] = now

    opk_id: Optional[str] = None
    opk_pub: Optional[str] = None
    if may_take_opk and bundle.one_time_prekeys:
        # Hub's half of "one-time": once handed out, it's gone, even if
        # the initiator never follows through.
        opk_id, opk_pub = next(iter(bundle.one_time_prekeys.items()))
        del bundle.one_time_prekeys[opk_id]

    state.audit.record(
        "fetch_prekeys",
        peer=peer,
        device_id=client.device_id,
        extra={"target": target, "opk": bool(opk_id), "opks_left": len(bundle.one_time_prekeys)},
    )
    await client.send(
        Envelope(
            type="prekey_bundle",
            body={
                "device_id": target,
                "found": True,
                "identity_pub": identity_pub_hex,
                "signed_prekey_id": bundle.signed_prekey_id,
                "signed_prekey_pub": bundle.signed_prekey_pub_hex,
                "opk_id": opk_id,
                "opk_pub": opk_pub,
            },
        )
    )


async def _handle_prekey_message(
    state: HubState, client: ConnectedClient, body: Dict[str, object]
) -> None:
    """A first-contact ratchet message — relays like `relay` but is
    audited separately so a hub operator can see session establishment.
    """
    peer = client.writer.get_extra_info("peername")
    to = str(body.get("to") or "")
    ciphertext_hex = str(body.get("ciphertext") or "")
    if not to or not ciphertext_hex:
        await _send_error(client, "prekey_message needs to+ciphertext", "bad_prekey_msg")
        return
    if not DEVICE_ID_PATTERN.match(to):
        await _send_error(client, "invalid recipient id", "bad_prekey_msg")
        return
    if len(ciphertext_hex) > MAX_RELAY_CIPHERTEXT_BYTES * 2:
        await _send_error(client, "ciphertext too large", "bad_prekey_msg")
        return

    env = Envelope(
        type="prekey_message",
        body={
            "from": client.device_id,
            "from_name": client.display_name,
            "ciphertext": ciphertext_hex,
            "sent_at": time.time(),
        },
    )
    state.audit.record(
        "prekey_message",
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
            logger.warning("prekey_message to %s failed, queueing: %s", to, err)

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
            # Tick the per-IP rate counter once per envelope regardless of
            # type, so a flood of malformed frames that get rejected inside
            # a handler still burns rate budget and trips the cooldown.
            state.audit.record("envelope", peer=peer, device_id=client.device_id)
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
            elif env.type == "publish_prekeys":
                await _handle_publish_prekeys(state, client, env.body)
            elif env.type == "fetch_prekeys":
                await _handle_fetch_prekeys(state, client, env.body)
            elif env.type == "prekey_message":
                await _handle_prekey_message(state, client, env.body)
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
