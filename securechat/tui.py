"""Textual TUI client.

Two-column layout: contacts on the left, conversation on the right, a
message input at the bottom. Commands start with `/`:

    /pair          — start or complete a pairing with another device
    /verify <id>   — show the safety number for a contact and mark verified
    /rename <id> <new-name>
    /help
    /quit

All ciphertexts travel through the hub. Session keys are derived
end-to-end from identity keys, so the hub cannot read messages.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional

from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Footer, Header, Input, ListItem, ListView, Label, Log

from . import crypto, identity, protocol, ratchet, sessions


HELLO_CHALLENGE_TAG = b"securechat-hello-v1"
# Keep the last N message ids seen per contact so a replayed ciphertext
# can be spotted and dropped. 256 is plenty for a chat UI and bounded.
REPLAY_WINDOW = 256


def _sanitize_text(raw: str, max_len: int = 500) -> str:
    """Strip control characters so a hostile peer or hub can't rewrite the UI
    by embedding newlines or escape sequences in a display name or message."""
    cleaned = "".join(
        c if c.isprintable() or c == " " else "?" for c in raw
    )
    return cleaned[:max_len]


# --- connection -------------------------------------------------------------


@dataclass
class HubConnection:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def send(self, env: protocol.Envelope) -> None:
        async with self.send_lock:
            await protocol.send_envelope(self.writer, env)

    def close(self) -> None:
        try:
            self.writer.close()
        except Exception:
            pass


# --- message buffer ---------------------------------------------------------


@dataclass
class Message:
    sender_device_id: str
    direction: str  # "in" or "out"
    text: str
    sent_at: float


# --- app --------------------------------------------------------------------


class SecureChatApp(App):
    CSS = """
    Screen { layout: vertical; }
    #main { height: 1fr; }
    #contacts { width: 30; border: solid $primary; }
    #conversation { border: solid $primary; }
    #log { height: 1fr; }
    #input-row { height: 3; }
    """

    BINDINGS = [
        Binding("ctrl+c", "quit", "Quit"),
        Binding("ctrl+p", "pair", "Pair"),
    ]

    TITLE = "SecureHomeChat"

    def __init__(
        self,
        stored: identity.StoredIdentity,
        config: identity.ClientConfig,
        home=None,
    ) -> None:
        super().__init__()
        self.stored = stored
        self.identity = stored.to_identity()
        self.config = config
        self.home = home
        self.contacts: Dict[str, identity.Contact] = identity.load_contacts(home)
        self.active_contact: Optional[str] = None
        self.messages: Dict[str, List[Message]] = {}
        self.connection: Optional[HubConnection] = None
        self._reader_task: Optional[asyncio.Task] = None
        # pair_ok is only accepted while we have a pairing in flight. Set by
        # /pair, cleared on first reply. Without this a hostile hub could
        # push a fabricated pair_ok with the attacker's public key at any
        # moment and the client would silently install it as a contact.
        self._pairing_pending: bool = False
        # Short per-contact seen-id window for replay detection.
        self._seen_ids: Dict[str, Deque[str]] = {}
        # Double Ratchet state per contact, loaded lazily from
        # `~/.securechat/sessions/`. Mirrors on-disk state 1:1.
        self._ratchet_states: Dict[str, ratchet.RatchetState] = {}
        # Local prekey secrets (identity priv + SPK + OPK pool). Populated
        # in _connect_and_serve so the identity key is loaded before use.
        self._prekey_secrets: Optional[ratchet.PrekeySecrets] = None
        # Pending `fetch_prekeys` requests, keyed by target device_id;
        # resolved when the hub's `prekey_bundle` reply comes back.
        self._pending_prekey_fetch: Dict[str, asyncio.Future] = {}

    # --- layout -------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="main"):
            with Vertical(id="contacts"):
                yield Label("Contacts", id="contacts-title")
                yield ListView(id="contact-list")
            with Vertical(id="conversation"):
                yield Log(id="log", highlight=False)
                with Horizontal(id="input-row"):
                    yield Input(placeholder="Type a message or /help", id="input")
        yield Footer()

    def on_mount(self) -> None:
        self._refresh_contacts()
        self._log_system(f"You are {self.stored.display_name} ({self.stored.device_id})")
        self._log_system(
            f"Connecting to hub at {self.config.hub_host}:{self.config.hub_port}..."
        )
        self.run_worker(self._connect_and_serve(), exclusive=True, group="hub")

    # --- hub networking ----------------------------------------------------

    async def _connect_and_serve(self) -> None:
        try:
            reader, writer = await asyncio.open_connection(
                self.config.hub_host, self.config.hub_port
            )
        except Exception as err:
            self._log_system(f"Could not reach hub: {err}")
            return

        self.connection = HubConnection(reader=reader, writer=writer)
        await self.connection.send(
            protocol.Envelope(
                type="hello",
                body={
                    "public_key_hex": self.stored.public_key_hex,
                    "display_name": self.stored.display_name,
                },
            )
        )

        # Answer the hub's proof-of-possession challenge before anything else.
        # If the first frame isn't a challenge, the hub is either an older
        # build or not a hub at all — either way, abort.
        try:
            challenge = await asyncio.wait_for(
                protocol.read_envelope(self.connection.reader), timeout=10
            )
        except Exception as err:
            self._log_system(f"Hub handshake failed: {err}")
            self.connection.close()
            self.connection = None
            return

        if challenge.type != "challenge":
            self._log_system(
                "Hub did not request proof of key possession — refusing to continue."
            )
            self.connection.close()
            self.connection = None
            return

        try:
            hub_pub = bytes.fromhex(str(challenge.body.get("hub_pub") or ""))
            nonce = bytes.fromhex(str(challenge.body.get("nonce") or ""))
            if len(hub_pub) != crypto.PUBKEY_LEN or len(nonce) != 32:
                raise ValueError("bad challenge shape")
        except ValueError as err:
            self._log_system(f"Bad challenge from hub: {err}")
            self.connection.close()
            self.connection = None
            return

        key = crypto.session_key(self.identity.private_key, hub_pub)
        my_pub = bytes.fromhex(self.stored.public_key_hex)
        mac = hmac.new(
            key, HELLO_CHALLENGE_TAG + nonce + my_pub + hub_pub, hashlib.sha256
        ).digest()
        await self.connection.send(
            protocol.Envelope(
                type="challenge_response", body={"mac": mac.hex()}
            )
        )

        # Make sure we have a prekey pool on disk and publish its public
        # half to the hub, so peers can start X3DH sessions with us.
        await self._publish_our_prekeys()

        self._reader_task = asyncio.create_task(self._read_loop())

    async def _publish_our_prekeys(self) -> None:
        if self.connection is None:
            return
        identity_priv = crypto.serialize_privkey(self.identity.private_key)
        identity_pub = bytes.fromhex(self.stored.public_key_hex)
        self._prekey_secrets, bundle = sessions.ensure_prekey_pool(
            identity_priv, identity_pub, home=self.home
        )
        await self.connection.send(
            protocol.Envelope(
                type="publish_prekeys",
                body={
                    "signed_prekey_id": bundle.signed_prekey_id,
                    "signed_prekey_pub": bundle.signed_prekey_pub.hex(),
                    "one_time_prekeys": {
                        k: v.hex() for k, v in bundle.one_time_prekeys.items()
                    },
                },
            )
        )

    async def _read_loop(self) -> None:
        conn = self.connection
        if conn is None:
            return
        try:
            while True:
                try:
                    env = await protocol.read_envelope(conn.reader)
                except asyncio.IncompleteReadError:
                    self._log_system("Hub closed the connection.")
                    return
                # A malformed inner frame must not end the session — one bad
                # envelope from the hub shouldn't knock the client offline.
                try:
                    self._handle_envelope(env)
                except Exception as err:
                    self._log_system(f"Dropped malformed frame: {err}")
        finally:
            if self.connection is conn:
                self.connection = None

    def _handle_envelope(self, env: protocol.Envelope) -> None:
        if env.type == "hello_ok":
            self._log_system("Connected. You are online.")
        elif env.type == "roster":
            # Future: show who is currently online. For v1, nothing to do.
            pass
        elif env.type == "pair_waiting":
            code = env.body.get("code", "?")
            self._log_system(
                f"Waiting for the other device to enter: {code}"
            )
        elif env.type == "pair_ok":
            self._on_pair_ok(env.body)
        elif env.type == "relay":
            self._on_relay(env.body)
        elif env.type == "prekey_message":
            self._on_prekey_message(env.body)
        elif env.type == "prekey_bundle":
            self._on_prekey_bundle(env.body)
        elif env.type == "publish_prekeys_ok":
            # Informational; nothing to show in the UI.
            pass
        elif env.type == "error":
            self._log_system(f"Hub error: {env.body.get('message')}")
            # A hub-reported error during pairing tears down the pending
            # state so a later unsolicited pair_ok still gets rejected.
            self._pairing_pending = False
            # Fail any waiting prekey fetch so /upgrade doesn't hang
            # forever when the hub bounces the request.
            for fut in list(self._pending_prekey_fetch.values()):
                if not fut.done():
                    fut.set_exception(RuntimeError(str(env.body.get("message"))))
            self._pending_prekey_fetch.clear()

    # --- pairing ------------------------------------------------------------

    def _on_pair_ok(self, body: Dict) -> None:
        # Only accept pair_ok if we actually asked to pair. A rogue hub (or
        # anyone who can impersonate it) could otherwise push an attacker's
        # public key tagged with a real device id at any moment and the
        # client used to silently install it as a contact.
        if not self._pairing_pending:
            self._log_system("Unsolicited pairing reply ignored.")
            return
        self._pairing_pending = False

        device_id = str(body.get("device_id") or "")
        display_name = _sanitize_text(str(body.get("display_name") or "Unknown"), max_len=64)
        public_key_hex = str(body.get("public_key_hex") or "").lower()
        if not device_id or not public_key_hex:
            self._log_system("Pairing reply malformed; ignoring.")
            return

        # Public key must parse and be 32 bytes.
        try:
            pub = bytes.fromhex(public_key_hex)
            crypto.load_pubkey(pub)
        except (ValueError, Exception) as err:
            self._log_system(f"Pairing reply had an unusable key: {err}")
            return

        # Device id must be the fingerprint of the key the hub is offering —
        # otherwise the hub is lying about who the key belongs to.
        if crypto.device_id_from_pubkey(pub) != device_id:
            self._log_system(
                "Pairing reply's device id does not match its public key — refusing."
            )
            return

        # Silent key changes are refused. If the contact already exists:
        #   * same key: keep display name and verified flag.
        #   * different key: warn loudly; the user must /forget first.
        existing = self.contacts.get(device_id)
        if existing is not None:
            if existing.public_key_hex.lower() != public_key_hex:
                self._log_system(
                    f"WARNING: a different key was offered for {device_id}. "
                    "This could be a MITM. Refused. Run /forget "
                    f"{device_id} first if you really want to re-pair."
                )
                return
            self._log_system(
                f"Already paired with {existing.display_name} ({device_id})."
            )
            return

        contact = identity.Contact(
            device_id=device_id,
            display_name=display_name,
            public_key_hex=public_key_hex,
            verified=False,
            # Freshly paired contacts always use the ratchet; the first
            # outbound message triggers X3DH to establish a session.
            protocol="v2-ratchet",
        )
        self.contacts[device_id] = contact
        identity.save_contacts(self.contacts, self.home)
        self._refresh_contacts()

        safety = crypto.safety_number(
            bytes.fromhex(self.stored.public_key_hex), pub
        )
        self._log_system(f"Paired with {display_name} ({device_id}).")
        self._log_system("Confirm this safety number out of band:")
        self._log_system(f"  {safety}")
        self._log_system(
            f"Then run:  /verify {device_id} confirm  to mark it trusted."
        )

    # --- relay / messages ---------------------------------------------------

    def _on_relay(self, body: Dict) -> None:
        from_id = str(body.get("from") or "")
        ciphertext_hex = str(body.get("ciphertext") or "")
        contact = self.contacts.get(from_id)
        if contact is None:
            self._log_system(f"Message from unknown device {from_id} — ignored.")
            return

        aad = crypto.peer_aad(from_id, self.stored.device_id)
        try:
            if contact.protocol == "v2-ratchet":
                try:
                    state = self._load_ratchet(from_id)
                except Exception as err:
                    self._log_system(
                        f"Ratchet state for {contact.display_name} unreadable: {err}"
                    )
                    return
                if state is None:
                    self._log_system(
                        f"No ratchet session with {contact.display_name} yet — dropping relay."
                    )
                    return
                raw = bytes.fromhex(ciphertext_hex)
                header, blob = self._unpack_ratchet_blob(raw)
                plaintext = ratchet.decrypt(state, header, blob, aad=aad)
                self._save_ratchet(from_id, state)
            else:
                key = crypto.session_key(
                    self.identity.private_key,
                    bytes.fromhex(contact.public_key_hex),
                )
                plaintext = crypto.decrypt(key, bytes.fromhex(ciphertext_hex), aad)
        except Exception as err:
            self._log_system(f"Could not decrypt message from {from_id}: {err}")
            return

        self._deliver_decrypted(contact, plaintext)

    # --- ratchet framing on the wire ---------------------------------------
    #
    # We reuse the hub's `relay` and `prekey_message` envelope types and
    # stuff everything the peer needs into the ciphertext field: a
    # 2-byte big-endian header length, then `ratchet.Header.encode()`,
    # then the nonce+GCM blob that `ratchet.encrypt` returns. The hub
    # never parses either half, so this is just a client<->client
    # framing convention.

    @staticmethod
    def _pack_ratchet_blob(header: ratchet.Header, blob: bytes) -> bytes:
        hdr = header.encode()
        if len(hdr) > 0xFFFF:
            raise ValueError("ratchet header too large")
        return len(hdr).to_bytes(2, "big") + hdr + blob

    @staticmethod
    def _unpack_ratchet_blob(raw: bytes) -> "tuple[ratchet.Header, bytes]":
        if len(raw) < 2:
            raise ValueError("ratchet frame too short")
        hlen = int.from_bytes(raw[:2], "big")
        if 2 + hlen > len(raw):
            raise ValueError("ratchet header truncated")
        header = ratchet.Header.decode(raw[2:2 + hlen])
        return header, raw[2 + hlen:]

    def _load_ratchet(self, device_id: str) -> Optional[ratchet.RatchetState]:
        """Return the live ratchet state, or None if truly absent.

        An unreadable session file raises — callers that use the return
        value as a "no session exists" signal (e.g. `_on_prekey_message`)
        must not treat corruption as absence, or a prekey_message could
        silently blow away a broken-but-real session.
        """
        state = self._ratchet_states.get(device_id)
        if state is not None:
            return state
        state = sessions.load_session(device_id, home=self.home)
        if state is not None:
            self._ratchet_states[device_id] = state
        return state

    def _session_file_exists(self, device_id: str) -> bool:
        try:
            return sessions.session_path(device_id, home=self.home).exists()
        except ValueError:
            return False

    def _save_ratchet(self, device_id: str, state: ratchet.RatchetState) -> None:
        self._ratchet_states[device_id] = state
        try:
            sessions.save_session(device_id, state, home=self.home)
        except Exception as err:
            # A failed save does not stop the message — the in-memory
            # state is still usable — but the user needs to know about
            # it because on next start they will lose the session.
            self._log_system(f"Could not persist ratchet state: {err}")

    async def _fetch_prekey_bundle(self, target_device_id: str) -> Dict:
        """Ask the hub for a peer's prekey bundle and await the reply."""
        if self.connection is None:
            raise RuntimeError("not connected to the hub")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        # Overwriting a pending future for the same target is fine: a
        # second /upgrade or first-send just supersedes the first.
        old = self._pending_prekey_fetch.get(target_device_id)
        if old is not None and not old.done():
            old.cancel()
        self._pending_prekey_fetch[target_device_id] = fut
        await self.connection.send(
            protocol.Envelope(
                type="fetch_prekeys", body={"device_id": target_device_id}
            )
        )
        try:
            return await asyncio.wait_for(fut, timeout=15.0)
        finally:
            # Clear only if the dict still holds our future — a later
            # fetch may have replaced it.
            if self._pending_prekey_fetch.get(target_device_id) is fut:
                del self._pending_prekey_fetch[target_device_id]

    def _on_prekey_bundle(self, body: Dict) -> None:
        target = str(body.get("device_id") or "")
        fut = self._pending_prekey_fetch.get(target)
        if fut is None or fut.done():
            # No one waiting — ignore an unsolicited bundle.
            return
        if not body.get("found", False):
            fut.set_exception(RuntimeError("peer has not published prekeys"))
            return
        fut.set_result(body)

    async def _initiate_ratchet_session(
        self, contact: identity.Contact
    ) -> "tuple[Optional[ratchet.RatchetState], Optional[Dict]]":
        """Run X3DH against a peer's bundle and open a ratchet session.

        Returns `(state, x3dh_header)` where `x3dh_header` must be
        attached to the next outbound message so the responder can
        derive the same shared secret. On failure both are None (and
        the reason is already logged).
        """
        try:
            body = await self._fetch_prekey_bundle(contact.device_id)
        except Exception as err:
            self._log_system(f"Could not fetch prekeys for {contact.display_name}: {err}")
            return None, None

        # The hub-served identity key must match our pinned contact key.
        # Otherwise the hub is trying to swap in a different identity.
        hub_identity = body.get("identity_pub")
        if hub_identity is not None and str(hub_identity).lower() != contact.public_key_hex.lower():
            self._log_system(
                f"Hub offered a different identity key for {contact.display_name} — refusing. "
                "This could be a MITM; verify out of band."
            )
            return None, None

        try:
            spk_id = str(body["signed_prekey_id"])
            spk_pub = bytes.fromhex(str(body["signed_prekey_pub"]))
            opk_id = body.get("opk_id")
            opk_pub_hex = body.get("opk_pub")
            opk_pub = bytes.fromhex(str(opk_pub_hex)) if opk_pub_hex else None
        except (KeyError, ValueError) as err:
            self._log_system(f"Bad prekey bundle for {contact.display_name}: {err}")
            return None, None

        responder_bundle = ratchet.Prekeys(
            identity_pub=bytes.fromhex(contact.public_key_hex),
            signed_prekey_id=spk_id,
            signed_prekey_pub=spk_pub,
            one_time_prekeys={opk_id: opk_pub} if opk_id and opk_pub else {},
        )
        my_priv = crypto.serialize_privkey(self.identity.private_key)
        my_pub = bytes.fromhex(self.stored.public_key_hex)
        shared, x3dh_header = ratchet.x3dh_initiate(
            my_priv,
            my_pub,
            responder_bundle,
            opk_id=opk_id if opk_id and opk_pub else None,
            opk_pub=opk_pub,
        )
        state = ratchet.init_as_initiator(shared, spk_pub)
        self._save_ratchet(contact.device_id, state)
        return state, x3dh_header

    async def _send_ratchet(
        self,
        contact: identity.Contact,
        state: ratchet.RatchetState,
        text: str,
        x3dh_header: Optional[Dict] = None,
    ) -> None:
        payload = protocol.build_peer_payload(
            protocol.MSG_TYPE_TEXT,
            {"id": uuid.uuid4().hex, "text": text, "sent_at": time.time()},
        )
        aad = crypto.peer_aad(self.stored.device_id, contact.device_id)
        header, blob = ratchet.encrypt(state, payload, aad=aad, x3dh_header=x3dh_header)
        self._save_ratchet(contact.device_id, state)
        wire = self._pack_ratchet_blob(header, blob)
        env_type = "prekey_message" if x3dh_header is not None else "relay"
        assert self.connection is not None
        await self.connection.send(
            protocol.Envelope(
                type=env_type,
                body={"to": contact.device_id, "ciphertext": wire.hex()},
            )
        )

    def _on_prekey_message(self, body: Dict) -> None:
        """Responder side of X3DH: accept the handshake and decrypt."""
        from_id = str(body.get("from") or "")
        ciphertext_hex = str(body.get("ciphertext") or "")
        contact = self.contacts.get(from_id)
        if contact is None:
            self._log_system(
                f"prekey_message from unknown device {from_id} — ignored."
            )
            return
        # Refuse to blow away a live ratchet session with a fresh X3DH.
        # Without this a replayed prekey_message (especially one that
        # didn't consume an OPK) would reset the session and destroy
        # the forward-secrecy chain. Use file existence, not a successful
        # load — an unreadable session file still means "a session is
        # supposed to exist" and must not be silently overwritten.
        if from_id in self._ratchet_states or self._session_file_exists(from_id):
            self._log_system(
                f"Ignoring prekey_message from {contact.display_name}: "
                "session already established. Run /forget then re-pair "
                "to reset."
            )
            return
        if self._prekey_secrets is None:
            self._log_system("No prekey secrets loaded; cannot accept session.")
            return

        try:
            raw = bytes.fromhex(ciphertext_hex)
            header, blob = self._unpack_ratchet_blob(raw)
        except ValueError as err:
            self._log_system(f"Malformed prekey_message from {from_id}: {err}")
            return
        if header.x3dh is None:
            self._log_system(f"prekey_message from {from_id} missing X3DH header; dropped.")
            return

        try:
            shared = ratchet.x3dh_accept(
                self._prekey_secrets,
                header.x3dh,
                expected_initiator_identity_pub=bytes.fromhex(contact.public_key_hex),
            )
        except ValueError as err:
            self._log_system(f"Rejected prekey_message from {contact.display_name}: {err}")
            return

        # Build a fresh responder state and try to decrypt BEFORE
        # committing any disk state. A junk prekey_message with a
        # correct-looking x3dh_header but bogus GCM blob must not be
        # able to drain our OPK pool by making us pop the OPK before
        # authentication succeeds.
        spk_priv = self._prekey_secrets.signed_prekey_priv
        spk_pub = sessions._derive_pub(spk_priv)
        state = ratchet.init_as_responder(shared, spk_priv, spk_pub)
        aad = crypto.peer_aad(from_id, self.stored.device_id)
        try:
            plaintext = ratchet.decrypt(state, header, blob, aad=aad)
        except Exception as err:
            self._log_system(
                f"Could not decrypt first ratchet message from {contact.display_name}: {err}"
            )
            return

        # AEAD verified. Only now consume the OPK and persist the session.
        opk_id = header.x3dh.get("opk") if isinstance(header.x3dh, dict) else None
        if opk_id is not None:
            sessions.consume_opk(str(opk_id), home=self.home)
            self._prekey_secrets = sessions.load_prekey_secrets(home=self.home)
        self._save_ratchet(from_id, state)
        # Promote the contact to v2 so subsequent sends use the ratchet.
        if contact.protocol != "v2-ratchet":
            contact.protocol = "v2-ratchet"
            self.contacts[from_id] = contact
            identity.save_contacts(self.contacts, self.home)
            self._refresh_contacts()

        # Top up the OPK pool and republish so peers can keep starting
        # sessions with us. Done eagerly after accepting one.
        asyncio.create_task(self._publish_our_prekeys())

        self._deliver_decrypted(contact, plaintext)

    def _deliver_decrypted(self, contact: identity.Contact, plaintext: bytes) -> None:
        """Shared post-decrypt logic for both v1 and v2 paths."""
        try:
            payload = protocol.parse_peer_payload(plaintext)
        except Exception as err:
            self._log_system(f"Message from {contact.display_name} had a bad payload; dropped. ({err})")
            return
        if payload.get("type") != protocol.MSG_TYPE_TEXT:
            return
        msg_body = payload.get("body")
        if not isinstance(msg_body, dict):
            self._log_system(f"Message from {contact.display_name} had a bad body; dropped.")
            return
        msg_id = str(msg_body.get("id") or "")
        if not msg_id:
            self._log_system(f"Message from {contact.display_name} missing id; dropped.")
            return
        seen = self._seen_ids.setdefault(contact.device_id, deque(maxlen=REPLAY_WINDOW))
        if msg_id in seen:
            return
        seen.append(msg_id)
        raw_sent_at = msg_body.get("sent_at")
        try:
            inner_sent_at = float(raw_sent_at) if raw_sent_at is not None else time.time()
            if not (inner_sent_at == inner_sent_at and inner_sent_at not in (float("inf"), float("-inf"))):
                raise ValueError("non-finite sent_at")
        except (TypeError, ValueError):
            inner_sent_at = time.time()
        text = _sanitize_text(str(msg_body.get("text") or ""), max_len=4096)
        msg = Message(
            sender_device_id=contact.device_id,
            direction="in",
            text=text,
            sent_at=inner_sent_at,
        )
        self.messages.setdefault(contact.device_id, []).append(msg)
        if self.active_contact == contact.device_id:
            self._log_message(contact.display_name, text, direction="in")
        else:
            self._log_system(f"New message from {contact.display_name}")

    async def _send_text(self, contact: identity.Contact, text: str) -> None:
        if self.connection is None:
            self._log_system("Not connected to the hub.")
            return
        if not contact.verified:
            # First send to an unverified contact needs an explicit opt-in so
            # a silent MITM-at-pair-time doesn't leak content before the safety
            # number is compared.
            self._log_system(
                f"{contact.display_name} is not verified. Compare the safety "
                f"number and run /verify {contact.device_id} confirm. "
                "To send anyway this once, prefix the message with `!`."
            )
            if not text.startswith("!"):
                return
            text = text[1:]

        if contact.protocol == "v2-ratchet":
            try:
                state = self._load_ratchet(contact.device_id)
            except Exception as err:
                self._log_system(
                    f"Ratchet state for {contact.display_name} unreadable: {err}"
                )
                return
            x3dh_header: Optional[Dict] = None
            if state is None:
                # Freshly upgraded or freshly paired contact — start the
                # session by fetching their prekeys and sending a
                # prekey_message that carries the X3DH handshake.
                state, x3dh_header = await self._initiate_ratchet_session(contact)
                if state is None:
                    return
            await self._send_ratchet(contact, state, text, x3dh_header=x3dh_header)
        else:
            key = crypto.session_key(
                self.identity.private_key,
                bytes.fromhex(contact.public_key_hex),
            )
            payload = protocol.build_peer_payload(
                protocol.MSG_TYPE_TEXT,
                {"id": uuid.uuid4().hex, "text": text, "sent_at": time.time()},
            )
            aad = crypto.peer_aad(self.stored.device_id, contact.device_id)
            ciphertext = crypto.encrypt(key, payload, aad)
            await self.connection.send(
                protocol.Envelope(
                    type="relay",
                    body={"to": contact.device_id, "ciphertext": ciphertext.hex()},
                )
            )

        self.messages.setdefault(contact.device_id, []).append(
            Message(
                sender_device_id=self.stored.device_id,
                direction="out",
                text=text,
                sent_at=time.time(),
            )
        )
        self._log_message(self.stored.display_name, text, direction="out")

    # --- UI helpers ---------------------------------------------------------

    def _log_system(self, message: str) -> None:
        log = self.query_one("#log", Log)
        # Indent any continuation lines so a newline in the payload can't
        # fake the `*`, `>` or `<` prefixes of a system line.
        for i, line in enumerate(_sanitize_text(message, max_len=4096).splitlines() or [""]):
            log.write_line(("* " if i == 0 else "  ") + line)

    def _log_message(self, sender: str, text: str, direction: str) -> None:
        log = self.query_one("#log", Log)
        prefix = ">" if direction == "out" else "<"
        safe_sender = _sanitize_text(sender, max_len=64)
        for i, line in enumerate(_sanitize_text(text, max_len=4096).splitlines() or [""]):
            log.write_line((f"{prefix} {safe_sender}: " if i == 0 else "  ") + line)

    def _refresh_contacts(self) -> None:
        view = self.query_one("#contact-list", ListView)
        view.clear()
        for contact in self.contacts.values():
            marker = "✓" if contact.verified else "?"
            # markup=False so brackets or square-bracketed sequences in a
            # display name cannot be interpreted as Rich markup.
            display = _sanitize_text(contact.display_name, max_len=32)
            label = Label(
                f"{marker} {display} [{contact.device_id[:8]}]",
                markup=False,
            )
            view.append(ListItem(label, id=f"c-{contact.device_id}"))

    def _switch_contact(self, device_id: str) -> None:
        self.active_contact = device_id
        log = self.query_one("#log", Log)
        log.clear()
        contact = self.contacts.get(device_id)
        if contact is None:
            self._log_system("Unknown contact.")
            return
        header = f"Conversation with {contact.display_name} ({contact.device_id})"
        if not contact.verified:
            header += "  (unverified — run /verify to confirm safety number)"
        self._log_system(header)
        for msg in self.messages.get(device_id, []):
            if msg.direction == "out":
                self._log_message(self.stored.display_name, msg.text, "out")
            else:
                self._log_message(contact.display_name, msg.text, "in")

    # --- input handling -----------------------------------------------------

    @on(Input.Submitted, "#input")
    async def on_submit(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        event.input.value = ""
        if not text:
            return
        if text.startswith("/"):
            await self._handle_command(text[1:])
            return
        if self.active_contact is None:
            self._log_system("Select a contact first, or /help.")
            return
        contact = self.contacts.get(self.active_contact)
        if contact is None:
            self._log_system("Active contact no longer exists.")
            return
        await self._send_text(contact, text)

    @on(ListView.Selected, "#contact-list")
    def on_contact_selected(self, event: ListView.Selected) -> None:
        if event.item is None or event.item.id is None:
            return
        device_id = event.item.id[len("c-") :]
        self._switch_contact(device_id)

    # --- commands -----------------------------------------------------------

    async def _handle_command(self, line: str) -> None:
        parts = line.strip().split()
        if not parts:
            return
        cmd, args = parts[0].lower(), parts[1:]
        if cmd == "help":
            self._log_system(
                "Commands: /pair [code], /verify <device_id> [confirm], "
                "/unverify <device_id>, /forget <device_id>, "
                "/rename <device_id> <name>, /upgrade <device_id>, /quit"
            )
        elif cmd == "pair":
            if len(args) != 1:
                code = crypto.new_pair_code()
                self._log_system(
                    f"Share this code with the other device and ask them "
                    f"to run `/pair {code}`:"
                )
                self._log_system(f"  {code}")
                self._pairing_pending = True
                await self._send_pair(code)
            else:
                code = crypto.normalize_pair_code(args[0])
                self._pairing_pending = True
                await self._send_pair(code)
        elif cmd == "verify":
            if not args:
                self._log_system("Usage: /verify <device_id> [confirm]")
                return
            await self._verify(args[0], confirm=(len(args) > 1 and args[1].lower() == "confirm"))
        elif cmd == "unverify":
            if len(args) != 1:
                self._log_system("Usage: /unverify <device_id>")
                return
            await self._set_verified(args[0], False)
        elif cmd == "forget":
            if len(args) != 1:
                self._log_system("Usage: /forget <device_id>")
                return
            await self._forget(args[0])
        elif cmd == "rename":
            if len(args) < 2:
                self._log_system("Usage: /rename <device_id> <new name>")
                return
            await self._rename(args[0], " ".join(args[1:]))
        elif cmd == "upgrade":
            if len(args) != 1:
                self._log_system("Usage: /upgrade <device_id>")
                return
            await self._upgrade(args[0])
        elif cmd == "quit":
            self.exit()
        else:
            self._log_system(f"Unknown command: /{cmd}")

    async def _send_pair(self, code: str) -> None:
        if self.connection is None:
            self._log_system("Not connected to the hub.")
            return
        await self.connection.send(
            protocol.Envelope(type="pair_request", body={"code": code})
        )

    def _resolve_contact(self, device_id: str) -> Optional[identity.Contact]:
        contact = self.contacts.get(device_id)
        if contact is not None:
            return contact
        matches = [c for c in self.contacts.values() if c.device_id.startswith(device_id)]
        if len(matches) == 1:
            return matches[0]
        return None

    async def _verify(self, device_id: str, confirm: bool = False) -> None:
        # Two-step: `/verify <id>` shows the safety number only and does not
        # change state. `/verify <id> confirm` marks it trusted. Avoids the
        # old footgun where typing the command alone promoted the key.
        contact = self._resolve_contact(device_id)
        if contact is None:
            self._log_system(f"No contact matches {device_id}.")
            return
        safety = crypto.safety_number(
            bytes.fromhex(self.stored.public_key_hex),
            bytes.fromhex(contact.public_key_hex),
        )
        self._log_system(f"Safety number for {contact.display_name}:")
        self._log_system(f"  {safety}")
        if not confirm:
            self._log_system(
                "Compare this with the other device out of band. If it matches, "
                f"run:  /verify {contact.device_id} confirm"
            )
            return
        await self._set_verified(contact.device_id, True)

    async def _set_verified(self, device_id: str, verified: bool) -> None:
        contact = self._resolve_contact(device_id)
        if contact is None:
            self._log_system(f"No contact matches {device_id}.")
            return
        contact.verified = verified
        self.contacts[contact.device_id] = contact
        identity.save_contacts(self.contacts, self.home)
        self._refresh_contacts()
        state = "verified" if verified else "unverified"
        self._log_system(f"Marked {contact.display_name} as {state}.")

    async def _forget(self, device_id: str) -> None:
        contact = self._resolve_contact(device_id)
        if contact is None:
            self._log_system(f"No contact matches {device_id}.")
            return
        # Order matters:
        # 1. Remove the contact and persist that first — the user asked
        #    for the contact to be gone, and this step must survive a
        #    later failure.
        # 2. Rotate the SPK and refresh our in-memory copy synchronously,
        #    so any later `_on_prekey_message` uses the new SPK private.
        #    If rotation fails, fail closed: drop `_prekey_secrets` so
        #    accepts refuse until the user retries or restarts.
        # 3. Only then delete the stored session file.
        # 4. Republish the bundle so other peers can keep starting
        #    sessions with us.
        del self.contacts[contact.device_id]
        self.messages.pop(contact.device_id, None)
        self._seen_ids.pop(contact.device_id, None)
        self._ratchet_states.pop(contact.device_id, None)
        if self.active_contact == contact.device_id:
            self.active_contact = None
        identity.save_contacts(self.contacts, self.home)

        rotated = False
        try:
            new_secrets = sessions.rotate_signed_prekey(home=self.home)
            if new_secrets is not None:
                self._prekey_secrets = new_secrets
                rotated = True
        except Exception as err:
            # Fail closed: without a fresh SPK we cannot safely accept a
            # new prekey_message from this contact, and republishing
            # would advertise the same bundle a hub may already have
            # captured. Drop the whole pool on disk so the next session
            # mints a fresh SPK from scratch — a bare restart with the
            # old prekeys.json intact would NOT fix the bypass.
            self._prekey_secrets = None
            try:
                sessions.prekey_secrets_path(self.home).unlink()
            except FileNotFoundError:
                pass
            except OSError as unlink_err:
                self._log_system(
                    f"WARNING: could not clear prekey pool on rotation "
                    f"failure ({unlink_err}). Delete "
                    f"{sessions.prekey_secrets_path(self.home)} manually "
                    "before using this device again."
                )
            self._log_system(
                f"WARNING: signed-prekey rotation failed ({err}). The "
                "local prekey pool has been dropped; a fresh one will be "
                "generated on next connect. Session upgrades are refused "
                "until then."
            )

        # `/forget` means forget — always remove the session file. Replay
        # protection comes from the SPK rotation (or, on rotation failure,
        # from `_prekey_secrets is None` making `_on_prekey_message` refuse
        # new handshakes), not from clinging to the old session.
        try:
            sessions.delete_session(contact.device_id, home=self.home)
        except OSError as del_err:
            self._log_system(
                f"WARNING: could not delete session file for "
                f"{contact.device_id}: {del_err}"
            )

        if self.connection is not None and self._prekey_secrets is not None:
            asyncio.create_task(self._publish_our_prekeys())

        self._refresh_contacts()
        self._log_system(f"Forgot {contact.display_name} ({contact.device_id}).")

    async def _upgrade(self, device_id: str) -> None:
        """Move an existing static-keyed contact onto the Double Ratchet.

        Fetches their prekey bundle and sends a prekey_message sealing
        a short notice. Subsequent sends use the fresh ratchet session.
        """
        contact = self._resolve_contact(device_id)
        if contact is None:
            self._log_system(f"No contact matches {device_id}.")
            return
        if contact.protocol == "v2-ratchet" and self._load_ratchet(contact.device_id) is not None:
            self._log_system(f"{contact.display_name} is already on the ratchet.")
            return
        state, x3dh_header = await self._initiate_ratchet_session(contact)
        if state is None or x3dh_header is None:
            return
        # Drop a short, sealed hello so the peer learns we upgraded.
        await self._send_ratchet(
            contact, state, "[session upgraded to v2-ratchet]", x3dh_header=x3dh_header
        )
        contact.protocol = "v2-ratchet"
        self.contacts[contact.device_id] = contact
        identity.save_contacts(self.contacts, self.home)
        self._refresh_contacts()
        self._log_system(f"Upgraded session with {contact.display_name} to v2-ratchet.")

    async def _rename(self, device_id: str, new_name: str) -> None:
        contact = self._resolve_contact(device_id)
        if contact is None:
            self._log_system(f"No contact matches {device_id}.")
            return
        contact.display_name = _sanitize_text(new_name, max_len=64)
        self.contacts[contact.device_id] = contact
        identity.save_contacts(self.contacts, self.home)
        self._refresh_contacts()
        self._log_system(f"Renamed {contact.device_id} to {contact.display_name}.")

    async def on_unmount(self) -> None:
        if self.connection is not None:
            self.connection.close()
        if self._reader_task is not None:
            self._reader_task.cancel()


# --- entry ------------------------------------------------------------------


def _ensure_setup(home=None) -> identity.StoredIdentity:
    stored = identity.load_identity(home)
    if stored is not None:
        return stored
    print("SecureHomeChat — first-time setup")
    display_name = input("Display name for this device: ").strip() or "Me"
    stored = identity.create_identity(display_name, home)
    print(f"Generated identity {stored.device_id}. Keys saved to {identity.identity_path(home)}")
    return stored


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="SecureHomeChat terminal client")
    parser.add_argument("--hub", help="hub hostname or IP (overrides saved config)")
    parser.add_argument("--port", type=int, help="hub port (overrides saved config)")
    parser.add_argument("--home", help="override SECURECHAT_HOME for this run")
    args = parser.parse_args()

    home = None
    if args.home:
        import os as _os
        _os.environ["SECURECHAT_HOME"] = args.home

    stored = _ensure_setup()
    config = identity.load_config()
    if args.hub:
        config.hub_host = args.hub
    if args.port:
        config.hub_port = args.port
    identity.save_config(config)

    app = SecureChatApp(stored=stored, config=config)
    app.run()


if __name__ == "__main__":
    main()
