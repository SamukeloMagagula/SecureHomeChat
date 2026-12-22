"""Cryptographic primitives for SecureHomeChat.

Three things live here:
    * X25519 identity keypairs — long-term per device.
    * Session key derivation — HKDF over a deterministic DH between two
      identity keys, so a paired peer can talk to another paired peer
      without a handshake round trip. Authenticates both sides because
      only the holders of the private keys can derive the key; a MITM
      hub cannot.
    * AES-256-GCM framing — nonce prefixed, so a ciphertext decrypts
      with the key alone.

Forward secrecy is deliberately not here in v1. The design leaves room
for a Double Ratchet layer on top later — session_key() is only ever
called by the pairing module today, so swapping it for an ephemeral
handshake later touches one call site.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass
from typing import Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


PUBKEY_LEN = 32
NONCE_LEN = 12
HKDF_INFO = b"securechat-v1-session"
# Tag bound into AES-GCM AAD on every peer-to-peer message, so a ciphertext
# intended for a specific direction (from -> to) cannot be replayed in the
# other direction or reused outside this protocol.
AEAD_TAG = b"securechat-v1-peer"


# --- identity ---------------------------------------------------------------


@dataclass(frozen=True)
class Identity:
    """A device's long-term keys and the id it advertises on the hub."""

    private_key: x25519.X25519PrivateKey
    public_key: x25519.X25519PublicKey

    @property
    def public_bytes(self) -> bytes:
        return serialize_pubkey(self.public_key)

    @property
    def device_id(self) -> str:
        """Short, stable id derived from the public key. Shown to users."""
        return device_id_from_pubkey(self.public_bytes)


def generate_identity() -> Identity:
    priv = x25519.X25519PrivateKey.generate()
    return Identity(private_key=priv, public_key=priv.public_key())


def serialize_privkey(key: x25519.X25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_privkey(raw: bytes) -> x25519.X25519PrivateKey:
    if len(raw) != 32:
        raise ValueError("private key must be 32 bytes")
    return x25519.X25519PrivateKey.from_private_bytes(raw)


def serialize_pubkey(key: x25519.X25519PublicKey) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def load_pubkey(raw: bytes) -> x25519.X25519PublicKey:
    if len(raw) != PUBKEY_LEN:
        raise ValueError(f"public key must be {PUBKEY_LEN} bytes")
    return x25519.X25519PublicKey.from_public_bytes(raw)


def device_id_from_pubkey(pubkey: bytes) -> str:
    """First 16 hex chars of SHA-256(pubkey). Short enough to type."""
    return hashlib.sha256(pubkey).hexdigest()[:16]


# --- session keys -----------------------------------------------------------


def session_key(my_private: x25519.X25519PrivateKey, peer_pubkey: bytes) -> bytes:
    """Derives the per-pair AES key from the two identity keys.

    Deterministic: both sides compute the same key without an online
    handshake. The salt sorts the public keys so the direction of the
    conversation doesn't matter — a and b get the same key as b and a.
    """
    peer = load_pubkey(peer_pubkey)
    shared = my_private.exchange(peer)
    my_pub = serialize_pubkey(my_private.public_key())
    salt = b"".join(sorted([my_pub, peer_pubkey]))
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=HKDF_INFO,
    ).derive(shared)


# --- safety number ----------------------------------------------------------


SAFETY_GROUP_LEN = 5
SAFETY_GROUPS = 12  # 60-digit total, in 12 groups of 5


def safety_number(a_pubkey: bytes, b_pubkey: bytes) -> str:
    """A 60-digit code both sides read out of band to confirm no MITM.

    Deterministic in the two public keys and symmetric in their order,
    so both devices show the same number regardless of who paired first.
    """
    keys = sorted([a_pubkey, b_pubkey])
    digest = hashlib.sha256(b"".join(keys)).digest()
    # Take enough bytes of entropy to fill 60 decimal digits (~200 bits).
    # SHA-256 gives 256 bits, plenty.
    n = int.from_bytes(digest, "big")
    digits = f"{n:060d}"[-60:]
    return " ".join(
        digits[i * SAFETY_GROUP_LEN : (i + 1) * SAFETY_GROUP_LEN]
        for i in range(SAFETY_GROUPS)
    )


# --- AEAD -------------------------------------------------------------------


def encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> bytes:
    """Nonce-prefixed AES-GCM. Output: nonce || ciphertext."""
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    aead = AESGCM(key)
    nonce = os.urandom(NONCE_LEN)
    return nonce + aead.encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, blob: bytes, aad: bytes | None = None) -> bytes:
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    if len(blob) < NONCE_LEN + 16:  # 16 = GCM tag
        raise ValueError("ciphertext too short")
    aead = AESGCM(key)
    nonce, ciphertext = blob[:NONCE_LEN], blob[NONCE_LEN:]
    return aead.decrypt(nonce, ciphertext, aad)


def peer_aad(from_device_id: str, to_device_id: str) -> bytes:
    """AAD binding a ciphertext to a specific sender->recipient direction.

    Verified at decryption: a message from A->B cannot be reflected as B->A,
    and a ciphertext captured for one pair cannot be routed to another.
    """
    return AEAD_TAG + b"|" + from_device_id.encode("ascii") + b"|" + to_device_id.encode("ascii")


# --- pairing code -----------------------------------------------------------


# A short, memorable code the two devices show each other during pairing.
# Not a secret — only a rendezvous handle at the hub. Safety-number
# verification is what proves no MITM.
PAIR_CODE_WORDS = (
    # 64 short, unambiguous nouns. Picked to avoid confusables.
    "apple banjo cedar delta ember flint grape honey iris juno"
    " kite lemon mango nebula ocean piano quartz river sun terra"
    " umbra violet willow xenon yacht zebra amber basil cove dune"
    " echo frost ginger harbor ivory jasper koi lotus marble nova"
    " opal poppy quince rowan sage tulip ursa vial walnut yarrow"
    " zinc amber basalt clove drift elm feather glow hazel iris"
    " jet kelp"
).split()


def new_pair_code() -> str:
    """Two words + a 4-digit number. Collisions at the hub are rare and recoverable."""
    a = secrets.choice(PAIR_CODE_WORDS)
    b = secrets.choice(PAIR_CODE_WORDS)
    n = secrets.randbelow(10000)
    return f"{a}-{b}-{n:04d}"


def normalize_pair_code(code: str) -> str:
    return code.strip().lower().replace(" ", "-")
