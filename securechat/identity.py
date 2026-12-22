"""On-disk state: the device's identity, the contact list, and config.

All lives in ~/.securechat/, created at 0o700 with files at 0o600. The
identity file carries a private key, so a world-readable mode here is a
disclosure. The chmod runs unconditionally on POSIX because fs.writeFile
only applies `mode` on file creation — an overwrite of a loosened file
otherwise keeps the old mode.
"""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, Optional

from . import crypto


def default_home() -> Path:
    """`$SECURECHAT_HOME` wins over everything; otherwise ~/.securechat."""
    override = os.environ.get("SECURECHAT_HOME", "").strip()
    return Path(override) if override else Path.home() / ".securechat"


def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def _write_private_file(path: Path, data: str) -> None:
    """Writes a file at 0o600 by deleting-then-creating.

    `open(..., 'w')` honours an existing file's mode on overwrite, which
    is the same trap writeFile has in Node. Unlink first.
    """
    if path.exists():
        try:
            path.unlink()
        except OSError:
            pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data.encode("utf-8"))
    finally:
        os.close(fd)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


# --- identity ---------------------------------------------------------------


@dataclass
class StoredIdentity:
    display_name: str
    private_key_hex: str
    public_key_hex: str

    @property
    def device_id(self) -> str:
        return crypto.device_id_from_pubkey(bytes.fromhex(self.public_key_hex))

    def to_identity(self) -> crypto.Identity:
        priv = crypto.load_privkey(bytes.fromhex(self.private_key_hex))
        return crypto.Identity(private_key=priv, public_key=priv.public_key())


def identity_path(home: Optional[Path] = None) -> Path:
    return (home or default_home()) / "identity.json"


def load_identity(home: Optional[Path] = None) -> Optional[StoredIdentity]:
    path = identity_path(home)
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return StoredIdentity(
        display_name=data["display_name"],
        private_key_hex=data["private_key_hex"],
        public_key_hex=data["public_key_hex"],
    )


def save_identity(stored: StoredIdentity, home: Optional[Path] = None) -> Path:
    base = home or default_home()
    _ensure_dir(base)
    path = identity_path(base)
    _write_private_file(path, json.dumps(asdict(stored), indent=2))
    return path


def create_identity(display_name: str, home: Optional[Path] = None) -> StoredIdentity:
    identity = crypto.generate_identity()
    stored = StoredIdentity(
        display_name=display_name,
        private_key_hex=crypto.serialize_privkey(identity.private_key).hex(),
        public_key_hex=identity.public_bytes.hex(),
    )
    save_identity(stored, home)
    return stored


# --- contacts ---------------------------------------------------------------


@dataclass
class Contact:
    """One paired peer. `verified` is set once the user confirms the safety number.

    `protocol` carries which end-to-end scheme we use with this contact:
      - "v1-static"  — original static-keyed AEAD, no forward secrecy.
                        Default for legacy contacts persisted before the
                        Double Ratchet rollout.
      - "v2-ratchet" — Signal-style X3DH + Double Ratchet. The first
                        send upgrades the session if no state exists yet.
    """

    device_id: str
    display_name: str
    public_key_hex: str
    verified: bool = False
    protocol: str = "v1-static"

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, object]) -> "Contact":
        return cls(
            device_id=str(data["device_id"]),
            display_name=str(data["display_name"]),
            public_key_hex=str(data["public_key_hex"]),
            verified=bool(data.get("verified", False)),
            protocol=str(data.get("protocol", "v1-static")),
        )


def contacts_path(home: Optional[Path] = None) -> Path:
    return (home or default_home()) / "contacts.json"


def load_contacts(home: Optional[Path] = None) -> Dict[str, Contact]:
    path = contacts_path(home)
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {k: Contact.from_dict(v) for k, v in data.items()}


def save_contacts(contacts: Dict[str, Contact], home: Optional[Path] = None) -> None:
    base = home or default_home()
    _ensure_dir(base)
    path = contacts_path(base)
    _write_private_file(
        path,
        json.dumps({k: v.to_dict() for k, v in contacts.items()}, indent=2),
    )


# --- config -----------------------------------------------------------------


@dataclass
class ClientConfig:
    """Where to find the hub. Hostname first; mDNS-discovered Pis land as pi.local."""

    hub_host: str = "pi.local"
    hub_port: int = 55555


def config_path(home: Optional[Path] = None) -> Path:
    return (home or default_home()) / "config.json"


def load_config(home: Optional[Path] = None) -> ClientConfig:
    path = config_path(home)
    if not path.exists():
        return ClientConfig()
    data = json.loads(path.read_text(encoding="utf-8"))
    return ClientConfig(
        hub_host=str(data.get("hub_host", "pi.local")),
        hub_port=int(data.get("hub_port", 55555)),
    )


def save_config(config: ClientConfig, home: Optional[Path] = None) -> None:
    base = home or default_home()
    _ensure_dir(base)
    path = config_path(base)
    path.write_text(json.dumps(asdict(config), indent=2), encoding="utf-8")
