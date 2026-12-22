"""Signal-style X3DH + Double Ratchet.

Pure functions and a `RatchetState` dataclass; no I/O, no network. The
higher layers (`sessions.py`, `hub.py`, `tui.py`) persist state and ferry
headers; everything cryptographic lives here so the test suite can hit
it without a running hub.

Design notes:

- We use X25519 only. SecureHomeChat bootstraps trust through the pair
  flow and out-of-band safety-number comparison, so the X3DH signed
  prekey is not additionally Ed25519-signed in v1. A hub that swaps a
  prekey still cannot complete the handshake, because X3DH mixes in
  DH(initiator ephemeral, responder *identity*) — a term the hub has
  no private half of.
- AEAD is AES-256-GCM with a 12-byte random nonce.
- The replaceable "info" strings are domain-separated so a collision
  between ratchet message keys and X3DH output cannot happen.
- Skipped-message keys are capped per receiving chain to bound memory
  for an out-of-order flood; the overall skipped-key store is also
  capped. Beyond the cap, a late message is dropped rather than
  decrypted.

Wire format (header, serialized by `Header.encode()`):

    { "dh":  <32-byte ratchet pub, hex>,
      "pn":  <int, messages in the previous sending chain>,
      "n":   <int, message number in this sending chain>,
      "opk": <optional id of the one-time prekey this started from>,
      "x3dh": <optional X3DH payload, present only on the very first
              message of a session> }

The X3DH payload in turn is:

    { "ek":   <initiator ephemeral pub, hex>,
      "spk":  <id of the responder signed prekey the initiator used>,
      "opk":  <optional id of the responder one-time prekey used>,
      "ik":   <initiator identity pub, hex> }
"""

from __future__ import annotations

import copy
import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# --- domain-separation tags --------------------------------------------------

_X3DH_INFO = b"securechat/x3dh/v1"
_ROOT_INFO = b"securechat/root/v1"
_CHAIN_INFO = b"securechat/chain/v1"
_MSGKEY_INFO = b"securechat/msg/v1"

_PUBKEY_LEN = 32
_NONCE_LEN = 12
# Bound the per-receive-chain and global skipped-key stashes so a
# misbehaving peer cannot pin unbounded memory by skipping huge gaps.
MAX_SKIP = 128
MAX_SKIPPED_TOTAL = 2048


# --- small KDF helpers -------------------------------------------------------


def _hkdf(key: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(key)


def _kdf_rk(root_key: bytes, dh_out: bytes) -> Tuple[bytes, bytes]:
    """Root-key KDF step: RK, dh_out -> (new RK, chain key)."""
    out = _hkdf(dh_out, salt=root_key, info=_ROOT_INFO, length=64)
    return out[:32], out[32:]


def _kdf_ck(chain_key: bytes) -> Tuple[bytes, bytes]:
    """Chain-key KDF step: CK -> (next CK, message key)."""
    h = hmac.HMAC(chain_key, hashes.SHA256())
    h.update(b"\x01")
    mk = h.finalize()
    h = hmac.HMAC(chain_key, hashes.SHA256())
    h.update(b"\x02")
    next_ck = h.finalize()
    return next_ck, mk


# --- key helpers -------------------------------------------------------------


def _pub_bytes(key: x25519.X25519PublicKey) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _priv_bytes(key: x25519.X25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _load_pub(raw: bytes) -> x25519.X25519PublicKey:
    if len(raw) != _PUBKEY_LEN:
        raise ValueError("bad pubkey length")
    return x25519.X25519PublicKey.from_public_bytes(raw)


def _load_priv(raw: bytes) -> x25519.X25519PrivateKey:
    if len(raw) != _PUBKEY_LEN:
        raise ValueError("bad privkey length")
    return x25519.X25519PrivateKey.from_private_bytes(raw)


def generate_x25519() -> Tuple[bytes, bytes]:
    """New X25519 keypair as (private_raw, public_raw)."""
    priv = x25519.X25519PrivateKey.generate()
    return _priv_bytes(priv), _pub_bytes(priv.public_key())


def dh(priv_raw: bytes, pub_raw: bytes) -> bytes:
    return _load_priv(priv_raw).exchange(_load_pub(pub_raw))


# --- X3DH --------------------------------------------------------------------


@dataclass
class Prekeys:
    """A responder's publishable prekey bundle.

    `signed_prekey` rotates on a slow timer (e.g. weekly).
    `one_time_prekeys` is a small pool consumed once each; the hub
    hands out one per initiator fetch and deletes it.
    """

    identity_pub: bytes
    signed_prekey_id: str
    signed_prekey_pub: bytes
    one_time_prekeys: Dict[str, bytes] = field(default_factory=dict)

    def take_one_time(self) -> Tuple[Optional[str], Optional[bytes]]:
        if not self.one_time_prekeys:
            return None, None
        opk_id, opk_pub = next(iter(self.one_time_prekeys.items()))
        del self.one_time_prekeys[opk_id]
        return opk_id, opk_pub


@dataclass
class PrekeySecrets:
    """A responder's private counterparts to the bundle it published."""

    identity_priv: bytes
    signed_prekey_id: str
    signed_prekey_priv: bytes
    one_time_prekey_privs: Dict[str, bytes] = field(default_factory=dict)


def x3dh_initiate(
    initiator_identity_priv: bytes,
    initiator_identity_pub: bytes,
    responder_bundle: Prekeys,
    opk_id: Optional[str] = None,
    opk_pub: Optional[bytes] = None,
) -> Tuple[bytes, Dict[str, object]]:
    """Initiator half of X3DH.

    Returns `(shared_secret, prekey_header)` — the shared_secret becomes
    the initial root key, and the prekey_header is attached to the very
    first message so the responder can derive the same secret.
    """
    ek_priv, ek_pub = generate_x25519()

    # Signal's X3DH: DH1 = DH(IK_A, SPK_B), DH2 = DH(EK_A, IK_B),
    #                DH3 = DH(EK_A, SPK_B), DH4 = DH(EK_A, OPK_B)
    dh1 = dh(initiator_identity_priv, responder_bundle.signed_prekey_pub)
    dh2 = dh(ek_priv, responder_bundle.identity_pub)
    dh3 = dh(ek_priv, responder_bundle.signed_prekey_pub)
    material = dh1 + dh2 + dh3
    if opk_pub is not None:
        material += dh(ek_priv, opk_pub)

    shared = _hkdf(material, salt=b"\x00" * 32, info=_X3DH_INFO, length=32)

    header: Dict[str, object] = {
        "ek": ek_pub.hex(),
        "spk": responder_bundle.signed_prekey_id,
        "ik": initiator_identity_pub.hex(),
    }
    if opk_id is not None:
        header["opk"] = opk_id
    return shared, header


def x3dh_accept(
    secrets: PrekeySecrets,
    prekey_header: Dict[str, object],
    expected_initiator_identity_pub: bytes,
) -> bytes:
    """Responder half of X3DH.

    Validates the prekey header's referenced ids against our own
    secrets and returns the same shared secret the initiator derived.
    One-time prekeys must be deleted by the caller once this returns —
    we don't mutate `secrets` so the caller controls persistence.

    `expected_initiator_identity_pub` must match the `ik` field of the
    header — a constant-time compare against the already pinned
    contact's identity key. Required: SecureHomeChat only accepts a
    ratchet handshake from someone the local user has already paired
    with (see tui._on_prekey_message), so the caller always knows who
    the peer is. Removing the optional-default closes a fail-open path
    where a missed call-site would let the hub pivot an incoming
    prekey_message onto a stranger. For a hypothetical future
    first-contact path, add a distinctly named `x3dh_accept_unverified`
    rather than relaxing this check.
    """
    import hmac as _hmac

    spk_id = str(prekey_header.get("spk") or "")
    if spk_id != secrets.signed_prekey_id:
        raise ValueError("unknown signed prekey id")

    try:
        ek_pub = bytes.fromhex(str(prekey_header["ek"]))
        ik_pub = bytes.fromhex(str(prekey_header["ik"]))
    except (KeyError, ValueError) as err:
        raise ValueError(f"bad prekey header: {err}") from err

    if not _hmac.compare_digest(ik_pub, expected_initiator_identity_pub):
        raise ValueError("initiator identity does not match pinned contact")

    opk_priv: Optional[bytes] = None
    opk_id = prekey_header.get("opk")
    if opk_id is not None:
        opk_priv = secrets.one_time_prekey_privs.get(str(opk_id))
        if opk_priv is None:
            raise ValueError("unknown one-time prekey id")

    dh1 = dh(secrets.signed_prekey_priv, ik_pub)
    dh2 = dh(secrets.identity_priv, ek_pub)
    dh3 = dh(secrets.signed_prekey_priv, ek_pub)
    material = dh1 + dh2 + dh3
    if opk_priv is not None:
        material += dh(opk_priv, ek_pub)

    return _hkdf(material, salt=b"\x00" * 32, info=_X3DH_INFO, length=32)


# --- Double Ratchet ---------------------------------------------------------


@dataclass
class Header:
    dh: bytes          # sender's current ratchet public
    pn: int            # messages in the previous sending chain
    n: int             # message number in this sending chain
    x3dh: Optional[Dict[str, object]] = None  # present only on first message

    def encode(self) -> bytes:
        payload: Dict[str, object] = {
            "dh": self.dh.hex(),
            "pn": self.pn,
            "n": self.n,
        }
        if self.x3dh is not None:
            payload["x3dh"] = self.x3dh
        return json.dumps(payload, separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "Header":
        obj = json.loads(raw.decode("utf-8"))
        dh_pub = bytes.fromhex(str(obj["dh"]))
        if len(dh_pub) != _PUBKEY_LEN:
            raise ValueError("bad dh length")
        pn = int(obj["pn"])
        n = int(obj["n"])
        if pn < 0 or n < 0:
            raise ValueError("negative counter")
        x3dh = obj.get("x3dh")
        if x3dh is not None and not isinstance(x3dh, dict):
            raise ValueError("bad x3dh")
        return cls(dh=dh_pub, pn=pn, n=n, x3dh=x3dh)


def _skipped_key(dh_pub: bytes, n: int) -> str:
    return dh_pub.hex() + ":" + str(n)


@dataclass
class RatchetState:
    """Everything one side needs for the next encrypt or decrypt."""

    root_key: bytes
    # Sending side.
    dh_send_priv: bytes
    dh_send_pub: bytes
    chain_send: Optional[bytes]
    n_send: int
    # Receiving side.
    dh_recv_pub: Optional[bytes]
    chain_recv: Optional[bytes]
    n_recv: int
    # Messages sent in the previous sending chain (reported in the next
    # header so the peer can precompute skipped keys across the ratchet step).
    pn: int
    # Skipped message keys keyed by "<their dh pub hex>:<n>".
    skipped: Dict[str, bytes] = field(default_factory=dict)

    # --- serialization: used by sessions.py --------------------------------

    def to_json(self) -> Dict[str, object]:
        return {
            "root_key": self.root_key.hex(),
            "dh_send_priv": self.dh_send_priv.hex(),
            "dh_send_pub": self.dh_send_pub.hex(),
            "chain_send": self.chain_send.hex() if self.chain_send else None,
            "n_send": self.n_send,
            "dh_recv_pub": self.dh_recv_pub.hex() if self.dh_recv_pub else None,
            "chain_recv": self.chain_recv.hex() if self.chain_recv else None,
            "n_recv": self.n_recv,
            "pn": self.pn,
            "skipped": {k: v.hex() for k, v in self.skipped.items()},
        }

    @classmethod
    def from_json(cls, obj: Dict[str, object]) -> "RatchetState":
        def _b(v: object) -> Optional[bytes]:
            return bytes.fromhex(str(v)) if v else None

        return cls(
            root_key=bytes.fromhex(str(obj["root_key"])),
            dh_send_priv=bytes.fromhex(str(obj["dh_send_priv"])),
            dh_send_pub=bytes.fromhex(str(obj["dh_send_pub"])),
            chain_send=_b(obj.get("chain_send")),
            n_send=int(obj.get("n_send", 0)),
            dh_recv_pub=_b(obj.get("dh_recv_pub")),
            chain_recv=_b(obj.get("chain_recv")),
            n_recv=int(obj.get("n_recv", 0)),
            pn=int(obj.get("pn", 0)),
            skipped={
                str(k): bytes.fromhex(str(v))
                for k, v in (obj.get("skipped") or {}).items()  # type: ignore[union-attr]
            },
        )


# --- session initialisation --------------------------------------------------


def init_as_initiator(shared_secret: bytes, their_initial_dh_pub: bytes) -> RatchetState:
    """Called by the party that has the responder's prekey bundle.

    Does the first DH ratchet step immediately so the first encrypted
    message already carries forward secrecy over X3DH.
    """
    dh_priv, dh_pub = generate_x25519()
    root, chain = _kdf_rk(shared_secret, dh(dh_priv, their_initial_dh_pub))
    return RatchetState(
        root_key=root,
        dh_send_priv=dh_priv,
        dh_send_pub=dh_pub,
        chain_send=chain,
        n_send=0,
        dh_recv_pub=their_initial_dh_pub,
        chain_recv=None,
        n_recv=0,
        pn=0,
    )


def init_as_responder(
    shared_secret: bytes,
    our_initial_dh_priv: bytes,
    our_initial_dh_pub: bytes,
) -> RatchetState:
    """Called by the party whose prekey bundle was consumed.

    `our_initial_dh_priv/pub` is the signed-prekey pair that the X3DH
    exchange used — we re-use it as the first ratchet key so that the
    initiator's first encrypted message decrypts cleanly.
    """
    return RatchetState(
        root_key=shared_secret,
        dh_send_priv=our_initial_dh_priv,
        dh_send_pub=our_initial_dh_pub,
        chain_send=None,
        n_send=0,
        dh_recv_pub=None,
        chain_recv=None,
        n_recv=0,
        pn=0,
    )


# --- encrypt / decrypt ------------------------------------------------------


def encrypt(
    state: RatchetState,
    plaintext: bytes,
    aad: Optional[bytes] = None,
    x3dh_header: Optional[Dict[str, object]] = None,
) -> Tuple[Header, bytes]:
    """Advance the sending chain by one and seal a message.

    `x3dh_header` is included only on the very first outbound message of
    a brand-new session so the peer can derive the shared secret.
    """
    if state.chain_send is None:
        raise RuntimeError("cannot send before the first inbound DH step")

    state.chain_send, mk = _kdf_ck(state.chain_send)
    header = Header(
        dh=state.dh_send_pub,
        pn=state.pn,
        n=state.n_send,
        x3dh=x3dh_header,
    )
    state.n_send += 1

    nonce = os.urandom(_NONCE_LEN)
    ad = header.encode() + (b"|" + aad if aad else b"")
    ct = AESGCM(mk).encrypt(nonce, plaintext, ad)
    return header, nonce + ct


def decrypt(
    state: RatchetState,
    header: Header,
    blob: bytes,
    aad: Optional[bytes] = None,
) -> bytes:
    """Decrypt an inbound message, performing a DH step if needed and
    stashing any skipped keys for out-of-order arrivals.

    State is never mutated until the AEAD tag verifies: a forged or
    tampered message leaves the session exactly as it was, so an
    attacker who can inject frames cannot destroy a live session.
    """
    if len(blob) < _NONCE_LEN + 16:
        raise ValueError("ciphertext too short")
    nonce, ct = blob[:_NONCE_LEN], blob[_NONCE_LEN:]
    ad = header.encode() + (b"|" + aad if aad else b"")

    # Already-stashed skipped key? Try it first. Only drop the entry
    # once AEAD has succeeded, so a forged tag can't exhaust skipped
    # keys by presenting a valid key_id with a bogus ciphertext.
    key_id = _skipped_key(header.dh, header.n)
    mk = state.skipped.get(key_id)
    if mk is not None:
        pt = AESGCM(mk).decrypt(nonce, ct, ad)
        del state.skipped[key_id]
        return pt

    # Work on a deep copy; commit only after the tag verifies.
    work = copy.deepcopy(state)
    if work.dh_recv_pub is None or header.dh != work.dh_recv_pub:
        if work.chain_recv is not None:
            _skip_message_keys(work, header.pn)
        _dh_ratchet_step(work, header.dh)

    if header.n < work.n_recv:
        # Duplicate or long-expired message in the current chain. Treat
        # as a replay — the live `state.skipped` lookup above already
        # covers legitimate out-of-order arrivals.
        raise ValueError("duplicate or expired message")

    _skip_message_keys(work, header.n)
    if work.chain_recv is None:
        raise ValueError("no receiving chain")
    work.chain_recv, mk = _kdf_ck(work.chain_recv)
    work.n_recv += 1
    pt = AESGCM(mk).decrypt(nonce, ct, ad)  # raises before we commit
    # Commit the advanced state. Replace fields individually so any
    # external reference to `state` sees the update.
    state.root_key = work.root_key
    state.dh_send_priv = work.dh_send_priv
    state.dh_send_pub = work.dh_send_pub
    state.chain_send = work.chain_send
    state.n_send = work.n_send
    state.dh_recv_pub = work.dh_recv_pub
    state.chain_recv = work.chain_recv
    state.n_recv = work.n_recv
    state.pn = work.pn
    state.skipped = work.skipped
    return pt


def _skip_message_keys(state: RatchetState, until: int) -> None:
    if state.chain_recv is None:
        return
    if until - state.n_recv > MAX_SKIP:
        raise ValueError("too many skipped messages in one chain")
    while state.n_recv < until:
        state.chain_recv, mk = _kdf_ck(state.chain_recv)
        assert state.dh_recv_pub is not None
        state.skipped[_skipped_key(state.dh_recv_pub, state.n_recv)] = mk
        state.n_recv += 1
        # Global cap: drop the oldest skipped key if we are over budget.
        if len(state.skipped) > MAX_SKIPPED_TOTAL:
            oldest = next(iter(state.skipped))
            del state.skipped[oldest]


def _dh_ratchet_step(state: RatchetState, their_new_dh_pub: bytes) -> None:
    state.pn = state.n_send
    state.n_send = 0
    state.n_recv = 0
    state.dh_recv_pub = their_new_dh_pub
    state.root_key, state.chain_recv = _kdf_rk(
        state.root_key, dh(state.dh_send_priv, their_new_dh_pub)
    )
    new_priv, new_pub = generate_x25519()
    state.dh_send_priv = new_priv
    state.dh_send_pub = new_pub
    state.root_key, state.chain_send = _kdf_rk(
        state.root_key, dh(new_priv, their_new_dh_pub)
    )
