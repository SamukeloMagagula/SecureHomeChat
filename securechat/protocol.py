"""Wire protocol.

Two layers:

    * Hub framing — length-prefixed JSON. The hub must read this to route,
      so a hub operator can see envelope headers (who is talking to whom,
      when) but not content.

    * Peer payload — AES-GCM over JSON, keyed by the per-pair session key
      from crypto.session_key(). Only the two devices can decrypt.

Frames are u32-big-endian length + bytes. Length-prefixing fixes the
original code's bug: it used recv(4096) and assumed one message per read,
which TCP never promises.
"""

from __future__ import annotations

import asyncio
import json
import struct
from dataclasses import dataclass
from typing import Any, Dict, Optional


MAX_FRAME_BYTES = 1 << 20  # 1 MiB. A text chat never needs more.
LENGTH_HEADER = 4


# --- framing ----------------------------------------------------------------


async def read_frame(reader: asyncio.StreamReader) -> bytes:
    """Reads one length-prefixed frame, or raises if the stream closed."""
    header = await reader.readexactly(LENGTH_HEADER)
    (length,) = struct.unpack(">I", header)
    if length == 0:
        return b""
    if length > MAX_FRAME_BYTES:
        raise ValueError(f"frame too large: {length} bytes")
    return await reader.readexactly(length)


async def write_frame(writer: asyncio.StreamWriter, payload: bytes) -> None:
    if len(payload) > MAX_FRAME_BYTES:
        raise ValueError("frame too large")
    writer.write(struct.pack(">I", len(payload)) + payload)
    await writer.drain()


# --- hub envelope -----------------------------------------------------------
#
# Types the hub cares about:
#   hello         — client announces itself + its public identity
#   hello_ok      — hub acknowledges, returns current roster
#   roster        — hub pushes an updated roster (someone came online/left)
#   pair_request  — a client asks the hub to broker a pairing by code
#   pair_offer    — the hub tells the other side to look at this code
#   pair_ack      — pairing agreed on both sides, exchange public keys
#   relay         — opaque peer-to-peer bytes, routed by `to`
#   error         — hub-generated problem the client should surface


@dataclass
class Envelope:
    type: str
    body: Dict[str, Any]

    def encode(self) -> bytes:
        return json.dumps({"type": self.type, "body": self.body}).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "Envelope":
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or "type" not in data:
            raise ValueError("malformed envelope")
        return cls(type=str(data["type"]), body=dict(data.get("body") or {}))


async def send_envelope(writer: asyncio.StreamWriter, env: Envelope) -> None:
    await write_frame(writer, env.encode())


async def read_envelope(reader: asyncio.StreamReader) -> Envelope:
    return Envelope.decode(await read_frame(reader))


# --- peer payload -----------------------------------------------------------
#
# Carried inside relay.body.ciphertext as hex. Hub never decodes this.


MSG_TYPE_TEXT = "text"
MSG_TYPE_ACK = "ack"


def build_peer_payload(msg_type: str, body: Dict[str, Any]) -> bytes:
    return json.dumps({"type": msg_type, "body": body}).encode("utf-8")


def parse_peer_payload(raw: bytes) -> Dict[str, Any]:
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or "type" not in data:
        raise ValueError("malformed peer payload")
    return data
