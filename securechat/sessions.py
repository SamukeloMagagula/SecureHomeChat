"""On-disk persistence for Double Ratchet sessions and the local prekey pool.

Each paired contact has its own session file under
`~/.securechat/sessions/<device_id>.json`, holding a JSON-serialised
`RatchetState`. Session files are written private-then-rename atomically
at 0600 — the state carries live chain keys, so a world-readable mode
would be a disclosure, and a half-written file would brick the session.

The local prekey pool (one signed prekey + a small pool of one-time
prekeys) lives in a single `~/.securechat/prekeys.json` so topping it up
or publishing the public half is one read/write. The private halves
never leave this file; only the matching `Prekeys` bundle (public halves
only) goes to the hub.
"""

from __future__ import annotations

import json
import os
import re
import secrets
from pathlib import Path
from typing import Dict, Optional, Tuple

from .identity import _ensure_dir, default_home
from .ratchet import Prekeys, PrekeySecrets, RatchetState, generate_x25519


def _atomic_write_private(path: Path, data: str) -> None:
    """Write at 0600 via a sibling temp file + os.replace.

    Unlike `identity._write_private_file`, this never leaves the target
    missing — a crash mid-write leaves the previous good copy in place.
    Session state is unrecoverable if lost, so sessions.py uses this.
    """
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}-{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            payload = data.encode("utf-8")
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.name != "nt":
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        os.replace(tmp, path)
    except BaseException:
        # Never leave a half-written private-key file on disk.
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


# --- paths ------------------------------------------------------------------


def sessions_dir(home: Optional[Path] = None) -> Path:
    return (home or default_home()) / "sessions"


_SAFE_ID = re.compile(r"^[A-Za-z0-9_\-]+$")


def session_path(device_id: str, home: Optional[Path] = None) -> Path:
    # device_id is a hex-ish fingerprint; refuse anything that could
    # escape the sessions directory.
    if not _SAFE_ID.match(device_id):
        raise ValueError(f"bad device_id: {device_id!r}")
    return sessions_dir(home) / f"{device_id}.json"


def prekey_secrets_path(home: Optional[Path] = None) -> Path:
    return (home or default_home()) / "prekeys.json"


# --- per-contact session state ---------------------------------------------


def load_session(device_id: str, home: Optional[Path] = None) -> Optional[RatchetState]:
    path = session_path(device_id, home)
    if not path.exists():
        return None
    obj = json.loads(path.read_text(encoding="utf-8"))
    return RatchetState.from_json(obj)


def save_session(
    device_id: str, state: RatchetState, home: Optional[Path] = None
) -> Path:
    base = home or default_home()
    _ensure_dir(base)
    _ensure_dir(sessions_dir(base))
    path = session_path(device_id, base)
    _atomic_write_private(path, json.dumps(state.to_json(), indent=2))
    return path


def delete_session(device_id: str, home: Optional[Path] = None) -> None:
    path = session_path(device_id, home)
    try:
        path.unlink()
    except FileNotFoundError:
        pass


# --- local prekey pool ------------------------------------------------------


# Defaults chosen to match the memory note: one SPK and a small pool of
# OPKs. The hub consumes OPKs one per pairing; we top up on each
# `ensure_prekey_pool` call so a long-running responder never runs out.
DEFAULT_OPK_POOL = 20


def _new_opk_id() -> str:
    # 8 bytes of randomness is plenty — the id just has to be unique
    # within one responder's pool and short enough to fit in a header.
    return secrets.token_hex(8)


def _new_spk_id() -> str:
    return secrets.token_hex(8)


def load_prekey_secrets(home: Optional[Path] = None) -> Optional[PrekeySecrets]:
    path = prekey_secrets_path(home)
    if not path.exists():
        return None
    obj = json.loads(path.read_text(encoding="utf-8"))
    return PrekeySecrets(
        identity_priv=bytes.fromhex(str(obj["identity_priv"])),
        signed_prekey_id=str(obj["signed_prekey_id"]),
        signed_prekey_priv=bytes.fromhex(str(obj["signed_prekey_priv"])),
        one_time_prekey_privs={
            str(k): bytes.fromhex(str(v))
            for k, v in (obj.get("one_time_prekey_privs") or {}).items()
        },
    )


def save_prekey_secrets(
    secrets_obj: PrekeySecrets, home: Optional[Path] = None
) -> Path:
    base = home or default_home()
    _ensure_dir(base)
    path = prekey_secrets_path(base)
    payload = {
        "identity_priv": secrets_obj.identity_priv.hex(),
        "signed_prekey_id": secrets_obj.signed_prekey_id,
        "signed_prekey_priv": secrets_obj.signed_prekey_priv.hex(),
        "one_time_prekey_privs": {
            k: v.hex() for k, v in secrets_obj.one_time_prekey_privs.items()
        },
    }
    _atomic_write_private(path, json.dumps(payload, indent=2))
    return path


def ensure_prekey_pool(
    identity_priv: bytes,
    identity_pub: bytes,
    home: Optional[Path] = None,
    pool_size: int = DEFAULT_OPK_POOL,
) -> Tuple[PrekeySecrets, Prekeys]:
    """Load the local prekey pool, creating or topping it up as needed.

    Returns both the private secrets (for `x3dh_accept`) and the public
    bundle (to publish to the hub). An existing SPK is kept — rotation
    is a separate call so it can be driven by a timer.
    """
    secrets_obj = load_prekey_secrets(home)
    if secrets_obj is None:
        spk_priv, _ = generate_x25519()
        secrets_obj = PrekeySecrets(
            identity_priv=identity_priv,
            signed_prekey_id=_new_spk_id(),
            signed_prekey_priv=spk_priv,
            one_time_prekey_privs={},
        )
    elif secrets_obj.identity_priv != identity_priv:
        # Identity key changed under us. Treat the whole pool as stale.
        spk_priv, _ = generate_x25519()
        secrets_obj = PrekeySecrets(
            identity_priv=identity_priv,
            signed_prekey_id=_new_spk_id(),
            signed_prekey_priv=spk_priv,
            one_time_prekey_privs={},
        )

    opk_pubs: Dict[str, bytes] = {}
    for opk_id, opk_priv in secrets_obj.one_time_prekey_privs.items():
        opk_pubs[opk_id] = _derive_pub(opk_priv)

    while len(secrets_obj.one_time_prekey_privs) < pool_size:
        new_priv, new_pub = generate_x25519()
        new_id = _new_opk_id()
        secrets_obj.one_time_prekey_privs[new_id] = new_priv
        opk_pubs[new_id] = new_pub

    save_prekey_secrets(secrets_obj, home)

    bundle = Prekeys(
        identity_pub=identity_pub,
        signed_prekey_id=secrets_obj.signed_prekey_id,
        signed_prekey_pub=_derive_pub(secrets_obj.signed_prekey_priv),
        one_time_prekeys=opk_pubs,
    )
    return secrets_obj, bundle


def consume_opk(
    opk_id: str, home: Optional[Path] = None
) -> Optional[bytes]:
    """Remove a used OPK private from the pool and persist. Returns the
    private key the caller just used, or None if it's already gone (a
    duplicate `prekey_message` must not re-derive the same shared key).
    """
    secrets_obj = load_prekey_secrets(home)
    if secrets_obj is None:
        return None
    priv = secrets_obj.one_time_prekey_privs.pop(opk_id, None)
    if priv is None:
        return None
    save_prekey_secrets(secrets_obj, home)
    return priv


def rotate_signed_prekey(
    home: Optional[Path] = None,
) -> Optional[PrekeySecrets]:
    """Mint a fresh SPK, keeping the identity key and OPK pool.

    Returns the updated secrets, or None if no pool exists yet.
    """
    secrets_obj = load_prekey_secrets(home)
    if secrets_obj is None:
        return None
    new_priv, _ = generate_x25519()
    secrets_obj.signed_prekey_id = _new_spk_id()
    secrets_obj.signed_prekey_priv = new_priv
    save_prekey_secrets(secrets_obj, home)
    return secrets_obj


# --- internal ---------------------------------------------------------------


def _derive_pub(priv_raw: bytes) -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import x25519

    priv = x25519.X25519PrivateKey.from_private_bytes(priv_raw)
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
