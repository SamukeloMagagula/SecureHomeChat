# crypto_helpers.py
"""
Cryptographic helper functions for PiSecureChat.
Uses X25519 for key exchange and AES-256-GCM for message encryption.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization
import os
import base64


def generate_x25519_keypair():
    """Generate a fresh X25519 private/public key pair."""
    private_key = x25519.X25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_pubkey(pubkey: x25519.X25519PublicKey) -> bytes:
    """Serialize public key to 32 raw bytes."""
    return pubkey.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )


def load_pubkey(raw_bytes: bytes) -> x25519.X25519PublicKey:
    """Load public key from 32 raw bytes."""
    if len(raw_bytes) != 32:
        raise ValueError("Public key must be 32 bytes")
    return x25519.X25519PublicKey.from_public_bytes(raw_bytes)


def compute_shared_secret(
    my_private: x25519.X25519PrivateKey,
    peer_public: x25519.X25519PublicKey
) -> bytes:
    """Compute shared secret and derive 32-byte AES key using HKDF."""
    shared_secret = my_private.exchange(peer_public)
    
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"pisecurechat-2025",
    ).derive(shared_secret)
    
    return derived_key


def encrypt_message(message: str, key: bytes) -> bytes:
    """Encrypt message with AES-256-GCM. Returns nonce + ciphertext."""
    if len(key) != 32:
        raise ValueError("AES key must be 32 bytes")
    
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, message.encode("utf-8"), None)
    return nonce + ciphertext


def decrypt_message(encrypted: bytes, key: bytes) -> str:
    """Decrypt AES-256-GCM message. Expects nonce + ciphertext."""
    if len(key) != 32:
        raise ValueError("AES key must be 32 bytes")
    if len(encrypted) < 12:
        raise ValueError("Encrypted data too short")
    
    aesgcm = AESGCM(key)
    nonce = encrypted[:12]
    ciphertext = encrypted[12:]
    
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")
