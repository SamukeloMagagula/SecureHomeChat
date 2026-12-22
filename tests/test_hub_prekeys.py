"""Hub prekey storage: publish, fetch, prekey_message routing."""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path
from typing import List

import pytest

from securechat import hub, ratchet
from securechat.audit import AuditLogger
from securechat.protocol import Envelope


# --- test doubles -----------------------------------------------------------


class FakeWriter:
    """Minimal `asyncio.StreamWriter` lookalike that stashes sent envelopes."""

    def __init__(self) -> None:
        self.sent: List[Envelope] = []
        self._buf = bytearray()
        self.closed = False

    # StreamWriter surface the hub touches:
    def get_extra_info(self, _name: str):
        return ("127.0.0.1", 12345)

    def write(self, data: bytes) -> None:
        self._buf.extend(data)
        # Hub uses write_frame which length-prefixes JSON then drains.
        # We parse directly so tests can assert on parsed envelopes.
        while len(self._buf) >= 4:
            length = int.from_bytes(self._buf[:4], "big")
            if len(self._buf) < 4 + length:
                return
            payload = bytes(self._buf[4:4 + length])
            del self._buf[: 4 + length]
            self.sent.append(Envelope.decode(payload))

    async def drain(self) -> None:
        return

    def close(self) -> None:
        self.closed = True


def _fake_client(device_id: str = "aaaaaaaaaaaaaaaa", pubkey_hex: str | None = None) -> hub.ConnectedClient:
    writer = FakeWriter()
    return hub.ConnectedClient(
        device_id=device_id,
        public_key_hex=pubkey_hex or ("ab" * 32),
        display_name="Test",
        writer=writer,  # type: ignore[arg-type]
    )


def _hub_state() -> hub.HubState:
    tmp = tempfile.mkdtemp()
    return hub.HubState(audit=AuditLogger(log_dir=Path(tmp)))


# --- publish_prekeys --------------------------------------------------------


def test_publish_prekeys_stores_bundle() -> None:
    state = _hub_state()
    client = _fake_client()
    state.clients[client.device_id] = client

    _, spk_pub = ratchet.generate_x25519()
    _, opk_pub = ratchet.generate_x25519()
    body = {
        "signed_prekey_id": "abcd1234",
        "signed_prekey_pub": spk_pub.hex(),
        "one_time_prekeys": {"deadbeef": opk_pub.hex()},
    }
    asyncio.run(hub._handle_publish_prekeys(state, client, body))

    bundle = state.prekey_bundles[client.device_id]
    assert bundle.signed_prekey_id == "abcd1234"
    assert bundle.signed_prekey_pub_hex == spk_pub.hex()
    assert bundle.one_time_prekeys == {"deadbeef": opk_pub.hex()}
    assert client.writer.sent[-1].type == "publish_prekeys_ok"  # type: ignore[attr-defined]


def test_publish_prekeys_rejects_bad_hex() -> None:
    state = _hub_state()
    client = _fake_client()
    body = {
        "signed_prekey_id": "abcd1234",
        "signed_prekey_pub": "not-hex",
        "one_time_prekeys": {},
    }
    asyncio.run(hub._handle_publish_prekeys(state, client, body))
    assert client.device_id not in state.prekey_bundles
    assert client.writer.sent[-1].type == "error"  # type: ignore[attr-defined]


def test_publish_prekeys_caps_opk_count() -> None:
    state = _hub_state()
    client = _fake_client()
    _, pub = ratchet.generate_x25519()
    opks = {f"{i:08x}": pub.hex() for i in range(hub.MAX_OPKS_PER_DEVICE + 1)}
    body = {
        "signed_prekey_id": "abcd1234",
        "signed_prekey_pub": pub.hex(),
        "one_time_prekeys": opks,
    }
    asyncio.run(hub._handle_publish_prekeys(state, client, body))
    assert client.device_id not in state.prekey_bundles
    assert client.writer.sent[-1].type == "error"  # type: ignore[attr-defined]


# --- fetch_prekeys ----------------------------------------------------------


def _publish(state: hub.HubState, owner: hub.ConnectedClient, opk_count: int = 2) -> None:
    _, spk_pub = ratchet.generate_x25519()
    opks = {}
    for i in range(opk_count):
        _, opk_pub = ratchet.generate_x25519()
        opks[f"{i:08x}"] = opk_pub.hex()
    asyncio.run(
        hub._handle_publish_prekeys(
            state,
            owner,
            {
                "signed_prekey_id": "abcd1234",
                "signed_prekey_pub": spk_pub.hex(),
                "one_time_prekeys": opks,
            },
        )
    )


def test_fetch_consumes_one_opk() -> None:
    state = _hub_state()
    owner = _fake_client("bbbbbbbbbbbbbbbb")
    state.clients[owner.device_id] = owner
    _publish(state, owner, opk_count=2)

    fetcher = _fake_client("cccccccccccccccc")
    asyncio.run(hub._handle_fetch_prekeys(state, fetcher, {"device_id": owner.device_id}))

    resp = fetcher.writer.sent[-1]  # type: ignore[attr-defined]
    assert resp.type == "prekey_bundle"
    assert resp.body["found"] is True
    assert resp.body["identity_pub"] == owner.public_key_hex
    assert resp.body["opk_id"] is not None
    # Hub popped it, so one OPK remains.
    assert len(state.prekey_bundles[owner.device_id].one_time_prekeys) == 1


def test_fetch_when_no_opks_left() -> None:
    state = _hub_state()
    owner = _fake_client("bbbbbbbbbbbbbbbb")
    state.clients[owner.device_id] = owner
    _publish(state, owner, opk_count=0)

    fetcher = _fake_client("cccccccccccccccc")
    asyncio.run(hub._handle_fetch_prekeys(state, fetcher, {"device_id": owner.device_id}))

    resp = fetcher.writer.sent[-1]  # type: ignore[attr-defined]
    assert resp.body["found"] is True
    assert resp.body["opk_id"] is None
    assert resp.body["opk_pub"] is None
    # Signed prekey still available so X3DH can still succeed (no OPK branch).
    assert resp.body["signed_prekey_pub"]


def test_fetch_missing_bundle() -> None:
    state = _hub_state()
    fetcher = _fake_client("cccccccccccccccc")
    asyncio.run(
        hub._handle_fetch_prekeys(state, fetcher, {"device_id": "bbbbbbbbbbbbbbbb"})
    )
    resp = fetcher.writer.sent[-1]  # type: ignore[attr-defined]
    assert resp.type == "prekey_bundle"
    assert resp.body["found"] is False


def test_fetch_rejects_bad_device_id() -> None:
    state = _hub_state()
    fetcher = _fake_client()
    asyncio.run(hub._handle_fetch_prekeys(state, fetcher, {"device_id": "../evil"}))
    assert fetcher.writer.sent[-1].type == "error"  # type: ignore[attr-defined]


def test_fetch_cooldown_blocks_opk_drain_from_one_requester() -> None:
    state = _hub_state()
    owner = _fake_client("bbbbbbbbbbbbbbbb")
    state.clients[owner.device_id] = owner
    _publish(state, owner, opk_count=3)

    fetcher = _fake_client("cccccccccccccccc")
    # First fetch: gets an OPK.
    asyncio.run(hub._handle_fetch_prekeys(state, fetcher, {"device_id": owner.device_id}))
    first = fetcher.writer.sent[-1]  # type: ignore[attr-defined]
    assert first.body["opk_id"] is not None

    # Second fetch by same requester within the window: SPK-only, no OPK.
    asyncio.run(hub._handle_fetch_prekeys(state, fetcher, {"device_id": owner.device_id}))
    second = fetcher.writer.sent[-1]  # type: ignore[attr-defined]
    assert second.body["found"] is True
    assert second.body["opk_id"] is None
    # Pool was not touched the second time.
    assert len(state.prekey_bundles[owner.device_id].one_time_prekeys) == 2

    # A different requester still gets one.
    other = _fake_client("dddddddddddddddd")
    asyncio.run(hub._handle_fetch_prekeys(state, other, {"device_id": owner.device_id}))
    third = other.writer.sent[-1]  # type: ignore[attr-defined]
    assert third.body["opk_id"] is not None


def test_fetch_when_owner_offline_omits_identity() -> None:
    state = _hub_state()
    owner = _fake_client("bbbbbbbbbbbbbbbb")
    state.clients[owner.device_id] = owner
    _publish(state, owner, opk_count=1)
    # Owner disconnects.
    del state.clients[owner.device_id]

    fetcher = _fake_client("cccccccccccccccc")
    asyncio.run(hub._handle_fetch_prekeys(state, fetcher, {"device_id": owner.device_id}))
    resp = fetcher.writer.sent[-1]  # type: ignore[attr-defined]
    assert resp.body["found"] is True
    assert resp.body["identity_pub"] is None
    assert resp.body["signed_prekey_pub"]


# --- prekey_message ---------------------------------------------------------


def test_prekey_message_relays_live() -> None:
    state = _hub_state()
    sender = _fake_client("aaaaaaaaaaaaaaaa")
    recipient = _fake_client("bbbbbbbbbbbbbbbb")
    state.clients[sender.device_id] = sender
    state.clients[recipient.device_id] = recipient

    body = {"to": recipient.device_id, "ciphertext": "deadbeef"}
    asyncio.run(hub._handle_prekey_message(state, sender, body))

    env = recipient.writer.sent[-1]  # type: ignore[attr-defined]
    assert env.type == "prekey_message"
    assert env.body["from"] == sender.device_id
    assert env.body["ciphertext"] == "deadbeef"


def test_prekey_message_queues_when_offline() -> None:
    state = _hub_state()
    sender = _fake_client("aaaaaaaaaaaaaaaa")
    state.clients[sender.device_id] = sender

    body = {"to": "bbbbbbbbbbbbbbbb", "ciphertext": "deadbeef"}
    asyncio.run(hub._handle_prekey_message(state, sender, body))

    queued = state.offline_queue["bbbbbbbbbbbbbbbb"]
    assert len(queued) == 1
    assert queued[0].envelope.type == "prekey_message"


def test_prekey_message_rejects_bad_recipient() -> None:
    state = _hub_state()
    sender = _fake_client()
    asyncio.run(
        hub._handle_prekey_message(state, sender, {"to": "nope", "ciphertext": "aa"})
    )
    assert sender.writer.sent[-1].type == "error"  # type: ignore[attr-defined]
