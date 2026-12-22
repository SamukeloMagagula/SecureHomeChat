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
import json
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Footer, Header, Input, ListItem, ListView, Label, Log

from . import crypto, identity, protocol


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
        self._reader_task = asyncio.create_task(self._read_loop())

    async def _read_loop(self) -> None:
        conn = self.connection
        if conn is None:
            return
        try:
            while True:
                env = await protocol.read_envelope(conn.reader)
                self._handle_envelope(env)
        except asyncio.IncompleteReadError:
            self._log_system("Hub closed the connection.")
        except Exception as err:
            self._log_system(f"Read error: {err}")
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
        elif env.type == "error":
            self._log_system(f"Hub error: {env.body.get('message')}")

    # --- pairing ------------------------------------------------------------

    def _on_pair_ok(self, body: Dict) -> None:
        device_id = str(body.get("device_id") or "")
        display_name = str(body.get("display_name") or "Unknown")
        public_key_hex = str(body.get("public_key_hex") or "")
        if not device_id or not public_key_hex:
            self._log_system("Pairing reply malformed; ignoring.")
            return

        contact = identity.Contact(
            device_id=device_id,
            display_name=display_name,
            public_key_hex=public_key_hex,
            verified=False,
        )
        self.contacts[device_id] = contact
        identity.save_contacts(self.contacts, self.home)
        self._refresh_contacts()

        safety = crypto.safety_number(
            bytes.fromhex(self.stored.public_key_hex),
            bytes.fromhex(public_key_hex),
        )
        self._log_system(f"Paired with {display_name} ({device_id}).")
        self._log_system("Confirm this safety number out of band:")
        self._log_system(f"  {safety}")
        self._log_system(f"Then run:  /verify {device_id}")

    # --- relay / messages ---------------------------------------------------

    def _on_relay(self, body: Dict) -> None:
        from_id = str(body.get("from") or "")
        ciphertext_hex = str(body.get("ciphertext") or "")
        contact = self.contacts.get(from_id)
        if contact is None:
            self._log_system(f"Message from unknown device {from_id} — ignored.")
            return
        try:
            key = crypto.session_key(
                self.identity.private_key,
                bytes.fromhex(contact.public_key_hex),
            )
            plaintext = crypto.decrypt(key, bytes.fromhex(ciphertext_hex))
            payload = protocol.parse_peer_payload(plaintext)
        except Exception as err:
            self._log_system(f"Could not decrypt message from {from_id}: {err}")
            return

        if payload["type"] != protocol.MSG_TYPE_TEXT:
            return
        text = str(payload.get("body", {}).get("text") or "")
        msg = Message(
            sender_device_id=from_id,
            direction="in",
            text=text,
            sent_at=float(body.get("sent_at") or time.time()),
        )
        self.messages.setdefault(from_id, []).append(msg)
        if self.active_contact == from_id:
            self._log_message(contact.display_name, text, direction="in")
        else:
            self._log_system(f"New message from {contact.display_name}")

    async def _send_text(self, contact: identity.Contact, text: str) -> None:
        if self.connection is None:
            self._log_system("Not connected to the hub.")
            return
        key = crypto.session_key(
            self.identity.private_key,
            bytes.fromhex(contact.public_key_hex),
        )
        payload = protocol.build_peer_payload(
            protocol.MSG_TYPE_TEXT, {"text": text}
        )
        ciphertext = crypto.encrypt(key, payload)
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
        log.write_line(f"* {message}")

    def _log_message(self, sender: str, text: str, direction: str) -> None:
        log = self.query_one("#log", Log)
        prefix = ">" if direction == "out" else "<"
        log.write_line(f"{prefix} {sender}: {text}")

    def _refresh_contacts(self) -> None:
        view = self.query_one("#contact-list", ListView)
        view.clear()
        for contact in self.contacts.values():
            marker = "✓" if contact.verified else "?"
            view.append(
                ListItem(
                    Label(f"{marker} {contact.display_name} [{contact.device_id[:8]}]"),
                    id=f"c-{contact.device_id}",
                )
            )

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
                "Commands: /pair <code>, /verify <device_id>, "
                "/rename <device_id> <name>, /quit"
            )
        elif cmd == "pair":
            if len(args) != 1:
                code = crypto.new_pair_code()
                self._log_system(
                    f"Share this code with the other device and ask them "
                    f"to run `/pair {code}`:"
                )
                self._log_system(f"  {code}")
                await self._send_pair(code)
            else:
                code = crypto.normalize_pair_code(args[0])
                await self._send_pair(code)
        elif cmd == "verify":
            if len(args) != 1:
                self._log_system("Usage: /verify <device_id>")
                return
            await self._verify(args[0])
        elif cmd == "rename":
            if len(args) < 2:
                self._log_system("Usage: /rename <device_id> <new name>")
                return
            await self._rename(args[0], " ".join(args[1:]))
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

    async def _verify(self, device_id: str) -> None:
        contact = self.contacts.get(device_id)
        if contact is None:
            # Allow verification by prefix for convenience.
            matches = [c for c in self.contacts.values() if c.device_id.startswith(device_id)]
            if len(matches) == 1:
                contact = matches[0]
        if contact is None:
            self._log_system(f"No contact matches {device_id}.")
            return
        safety = crypto.safety_number(
            bytes.fromhex(self.stored.public_key_hex),
            bytes.fromhex(contact.public_key_hex),
        )
        self._log_system(f"Safety number for {contact.display_name}:")
        self._log_system(f"  {safety}")
        contact.verified = True
        self.contacts[contact.device_id] = contact
        identity.save_contacts(self.contacts, self.home)
        self._refresh_contacts()
        self._log_system(
            f"Marked {contact.display_name} as verified. Only do this once "
            "you've compared the number above in person or on a trusted channel."
        )

    async def _rename(self, device_id: str, new_name: str) -> None:
        contact = self.contacts.get(device_id)
        if contact is None:
            matches = [c for c in self.contacts.values() if c.device_id.startswith(device_id)]
            if len(matches) == 1:
                contact = matches[0]
        if contact is None:
            self._log_system(f"No contact matches {device_id}.")
            return
        contact.display_name = new_name
        self.contacts[contact.device_id] = contact
        identity.save_contacts(self.contacts, self.home)
        self._refresh_contacts()
        self._log_system(f"Renamed {contact.device_id} to {new_name}.")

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
