# SecureHomeChat

Private end-to-end encrypted chat for your household, hosted on a Raspberry Pi
you already own. A small hub runs on the Pi and relays encrypted messages
between family members' laptops and desktops on the LAN. The hub cannot read
your messages — it only sees who talked to whom and when.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

---

## What you get

- A terminal chat app with a proper two-pane TUI (contacts on the left,
  conversation on the right).
- A small always-on relay that lives on the Pi. No cloud, no third-party
  servers, nothing leaves your network.
- Each device gets its own long-term identity key, generated the first time
  you run the client and stored at `~/.securechat/identity.json` (mode 0600).
- Pairing shows a 60-digit **safety number** on both devices. Compare it out
  of band (in person, over a phone call) and confirm — that's what protects
  you against a man-in-the-middle, including a malicious hub.
- Messages between paired devices are encrypted with AES-256-GCM, keyed by
  an X25519 Diffie–Hellman between your long-term identity keys.
- The hub is a stateless relay. It queues messages for offline devices in
  memory only; a restart clears the queue, so there is no long-lived ciphertext
  store to compromise.

## What this replaces

The original repository was a two-file demo written for an honours research
project: X25519 + AES-GCM over raw sockets, one client only, hard-coded IP,
no authentication of the peer. This version keeps the same cryptography
family but adds the plumbing you need to actually use it with your household:
multi-client hub, proper framing, persistent identities, pairing,
safety-number verification, contacts, and a TUI.

## Installation

### On the Raspberry Pi (the hub)

The Pi is where the always-on service lives. Any Pi running a recent
Raspberry Pi OS works; a Pi Zero 2 W is more than enough for a family.

```bash
git clone https://github.com/SamukeloMagagula/SecureChat-Pi-Hybrid-Cryptography-on-Resource-Constrained-Devices.git
cd SecureChat-Pi-Hybrid-Cryptography-on-Resource-Constrained-Devices
chmod +x install-hub.sh
./install-hub.sh
```

The installer creates a venv under `~/.local/share/securechat/venv`, installs
the package into it, drops a systemd user unit at
`~/.config/systemd/user/securechat-hub.service`, and starts it. The hub
listens on `0.0.0.0:55555`.

If you want the hub to keep running after you log out of the Pi:

```bash
sudo loginctl enable-linger $USER
```

### On every other device (laptops, other Pis, etc.)

```bash
git clone https://github.com/SamukeloMagagula/SecureChat-Pi-Hybrid-Cryptography-on-Resource-Constrained-Devices.git
cd SecureChat-Pi-Hybrid-Cryptography-on-Resource-Constrained-Devices
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

The Windows and macOS instructions are the same — the TUI runs anywhere
Python and the `cryptography` library do.

## Daily use

Start the TUI:

```bash
securechat
```

First launch asks for a display name and generates your identity key. It
then tries to connect to `pi.local:55555`. If your Pi has a different name
or IP, override once and it is remembered:

```bash
securechat --hub 192.168.1.42
```

### Pairing two devices

1. On device **A**, type `/pair`. It prints a pair code like `cedar-poppy-7412`.
2. On device **B**, type `/pair cedar-poppy-7412`.
3. Both devices then show the same 60-digit safety number.
4. Read the number out loud (in person, by phone, however you like) and
   compare. If they match, run `/verify <device_id>` on both sides. If they
   don't, abort — someone is on the wire.

Pair codes expire after 5 minutes and are only a rendezvous handle; the
safety-number comparison is what actually authenticates the peer.

### Sending messages

Click a contact in the left pane (or arrow-key to it) and start typing.
Messages are queued if the other device is offline and replayed when it
reconnects.

### Commands

- `/pair` — start a pairing; `/pair <code>` — complete one
- `/verify <device_id>` — show the safety number for a contact and mark verified
- `/rename <device_id> <new name>` — rename a contact locally
- `/upgrade <device_id>` — move a legacy static-keyed contact onto the
  Double Ratchet (see below). Freshly paired contacts upgrade
  automatically on the first send; this command is for contacts
  carried over from the pre-ratchet client.
- `/help`, `/quit`

Device ids are 16-hex-character fingerprints of the public key. You can
address any command by a unique prefix, so `/verify 1a2b` is usually enough.

## Threat model

**What SecureHomeChat protects against:**

- Anyone sniffing your Wi-Fi (coffee-shop guest, neighbour, ISP router) sees
  only ciphertext.
- A compromised hub cannot read messages — it only sees envelopes.
- Impersonation of a verified contact needs their private identity key.

**What it does not protect against, in v1:**

- **Device compromise.** Anyone with your laptop can read your messages and
  send as you.
- **No post-quantum protection.** X25519 and AES-256 are classical. For a
  home LAN threat model this is fine today; if you want to migrate later,
  identity.py is the single place to change.
- **Hub metadata.** The hub sees who talked to whom and when.
- **No pinned hub identity.** A client trusts whatever answers on the
  configured host/port. On your home LAN this is usually fine; on a
  hostile network, run the hub over a Tailscale/WireGuard tunnel or
  behind TLS with a pinned certificate.
- **Replay state is in-memory.** The per-contact replay window resets on
  client restart, so a captured ciphertext can in principle be delivered
  once per session. Content-level duplicates are easy to spot; durable
  counters are on the roadmap.

## Forward secrecy

Messages between two devices are sealed with a Signal-style X3DH plus
Double Ratchet session. The first time you message a newly paired
contact, the client fetches their one-time + signed prekeys from the
hub, runs X3DH, and sends the first message as a `prekey_message` that
carries the handshake. Every message after that advances the ratchet,
so stealing today's session state does not decrypt yesterday's
messages, and a new DH ratchet step on each round-trip means stealing
yesterday's state does not decrypt tomorrow's.

Contacts carried over from the pre-ratchet client stay on the legacy
static-keyed protocol (`protocol: "v1-static"` in `contacts.json`)
until you run `/upgrade <device_id>`. That command does the X3DH, opens
a ratchet session, and sends a short sealed hello so the other side
switches over too. All sends after the upgrade use the ratchet.

The hub only sees envelope metadata, as before. It can tell when a
session is being established (`publish_prekeys`, `fetch_prekeys`,
`prekey_message` events in the audit log), but cannot read anything.

## Files on disk

Everything client-side lives under `~/.securechat/` (0700):

- `identity.json` (0600) — your private key, public key, display name.
- `contacts.json` (0600) — known peers, verification flag, and which
  protocol (`v1-static` or `v2-ratchet`) is used with each.
- `prekeys.json` (0600) — your signed prekey + one-time prekey pool,
  used to accept incoming ratchet sessions.
- `sessions/<device_id>.json` (0600) — per-contact Double Ratchet
  state. Written atomically; losing a session file just means the
  next message from that contact needs a fresh `/upgrade`.
- `config.json` — hub hostname and port.

You can move the directory somewhere else by setting `SECURECHAT_HOME`.

## Development

```bash
pip install -e .
securechat-hub -v          # start the hub with debug logging
securechat --hub 127.0.0.1 # client in another terminal
```

The three layers are:

- `securechat/crypto.py` — X25519 identities, session key derivation, AES-GCM,
  safety number.
- `securechat/protocol.py` — length-prefixed JSON framing; hub envelopes;
  peer-payload format.
- `securechat/hub.py` — asyncio relay server. Hub never has session keys.
- `securechat/tui.py` — Textual UI; pairing, contacts, the chat loop.

## License

[PolyForm Noncommercial 1.0.0](LICENSE.md).

Free to use, read, share and modify for any **noncommercial** purpose
— personal, home, hobby, education, research, charity, public-service.
You may not use SecureHomeChat, or anything derived from it, for
commercial purposes, and you may not modify it and sell it. The
licence is perpetual; the source stays available.

For a fuller plain-English summary see the PolyForm project's
[license page](https://polyformproject.org/licenses/noncommercial/1.0.0/).
