"""Tests for session + prekey-pool persistence."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from securechat import ratchet, sessions


DEVICE_ID = "abcdef0123456789"


def _make_state() -> ratchet.RatchetState:
    # A fully-populated state is simplest to build via a real X3DH + init.
    id_priv_i, id_pub_i = ratchet.generate_x25519()
    id_priv_r, id_pub_r = ratchet.generate_x25519()
    spk_priv, spk_pub = ratchet.generate_x25519()
    opk_priv, opk_pub = ratchet.generate_x25519()

    bundle = ratchet.Prekeys(
        identity_pub=id_pub_r,
        signed_prekey_id="spk1",
        signed_prekey_pub=spk_pub,
        one_time_prekeys={"opk1": opk_pub},
    )
    shared, _ = ratchet.x3dh_initiate(
        id_priv_i, id_pub_i, bundle, opk_id="opk1", opk_pub=opk_pub
    )
    return ratchet.init_as_initiator(shared, spk_pub)


def test_round_trip_session(tmp_path: Path) -> None:
    state = _make_state()
    sessions.save_session(DEVICE_ID, state, home=tmp_path)

    loaded = sessions.load_session(DEVICE_ID, home=tmp_path)
    assert loaded is not None
    assert loaded.root_key == state.root_key
    assert loaded.dh_send_priv == state.dh_send_priv
    assert loaded.chain_send == state.chain_send
    assert loaded.n_send == state.n_send


def test_session_file_mode_private(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("POSIX-only mode check")
    state = _make_state()
    path = sessions.save_session(DEVICE_ID, state, home=tmp_path)
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600


def test_load_missing_returns_none(tmp_path: Path) -> None:
    assert sessions.load_session(DEVICE_ID, home=tmp_path) is None


def test_bad_device_id_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        sessions.session_path("../evil", home=tmp_path)
    with pytest.raises(ValueError):
        sessions.session_path("a/b", home=tmp_path)


def test_delete_session(tmp_path: Path) -> None:
    sessions.save_session(DEVICE_ID, _make_state(), home=tmp_path)
    sessions.delete_session(DEVICE_ID, home=tmp_path)
    assert sessions.load_session(DEVICE_ID, home=tmp_path) is None
    # Second delete is a no-op.
    sessions.delete_session(DEVICE_ID, home=tmp_path)


def test_ensure_prekey_pool_creates_fresh(tmp_path: Path) -> None:
    id_priv, id_pub = ratchet.generate_x25519()
    secrets_obj, bundle = sessions.ensure_prekey_pool(
        id_priv, id_pub, home=tmp_path, pool_size=5
    )
    assert bundle.identity_pub == id_pub
    assert len(bundle.one_time_prekeys) == 5
    assert set(bundle.one_time_prekeys) == set(secrets_obj.one_time_prekey_privs)
    # SPK public must match its private.
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives import serialization

    spk_priv = x25519.X25519PrivateKey.from_private_bytes(
        secrets_obj.signed_prekey_priv
    )
    expected_pub = spk_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    assert bundle.signed_prekey_pub == expected_pub


def test_ensure_prekey_pool_tops_up(tmp_path: Path) -> None:
    id_priv, id_pub = ratchet.generate_x25519()
    sessions.ensure_prekey_pool(id_priv, id_pub, home=tmp_path, pool_size=5)
    # Simulate three being consumed by the hub.
    secrets_obj = sessions.load_prekey_secrets(home=tmp_path)
    assert secrets_obj is not None
    ids = list(secrets_obj.one_time_prekey_privs)[:3]
    for opk_id in ids:
        sessions.consume_opk(opk_id, home=tmp_path)

    secrets_obj, bundle = sessions.ensure_prekey_pool(
        id_priv, id_pub, home=tmp_path, pool_size=5
    )
    assert len(bundle.one_time_prekeys) == 5
    # The remaining original OPKs must still be present — top-up adds, not replaces.
    remaining = set(secrets_obj.one_time_prekey_privs) - set(ids)
    assert len(remaining) >= 2


def test_ensure_prekey_pool_rotates_on_identity_change(tmp_path: Path) -> None:
    id_priv_a, id_pub_a = ratchet.generate_x25519()
    sessions.ensure_prekey_pool(id_priv_a, id_pub_a, home=tmp_path, pool_size=3)
    id_priv_b, id_pub_b = ratchet.generate_x25519()
    secrets_obj, bundle = sessions.ensure_prekey_pool(
        id_priv_b, id_pub_b, home=tmp_path, pool_size=3
    )
    assert secrets_obj.identity_priv == id_priv_b
    # Pool was wiped and refilled to size.
    assert len(bundle.one_time_prekeys) == 3


def test_consume_opk_round_trip(tmp_path: Path) -> None:
    id_priv, id_pub = ratchet.generate_x25519()
    _, bundle = sessions.ensure_prekey_pool(
        id_priv, id_pub, home=tmp_path, pool_size=3
    )
    opk_id = next(iter(bundle.one_time_prekeys))
    priv = sessions.consume_opk(opk_id, home=tmp_path)
    assert priv is not None
    # Second consume returns None (prevents duplicate prekey_message reuse).
    assert sessions.consume_opk(opk_id, home=tmp_path) is None
    # Persisted state reflects the removal.
    secrets_obj = sessions.load_prekey_secrets(home=tmp_path)
    assert secrets_obj is not None
    assert opk_id not in secrets_obj.one_time_prekey_privs


def test_rotate_signed_prekey(tmp_path: Path) -> None:
    id_priv, id_pub = ratchet.generate_x25519()
    sessions.ensure_prekey_pool(id_priv, id_pub, home=tmp_path, pool_size=2)
    before = sessions.load_prekey_secrets(home=tmp_path)
    assert before is not None
    after = sessions.rotate_signed_prekey(home=tmp_path)
    assert after is not None
    assert after.signed_prekey_id != before.signed_prekey_id
    assert after.signed_prekey_priv != before.signed_prekey_priv
    # OPKs untouched.
    assert set(after.one_time_prekey_privs) == set(before.one_time_prekey_privs)


def test_rotate_without_pool_is_noop(tmp_path: Path) -> None:
    assert sessions.rotate_signed_prekey(home=tmp_path) is None


def test_prekey_bundle_round_trips_through_x3dh(tmp_path: Path) -> None:
    """End-to-end: pool -> bundle -> x3dh_initiate -> consume -> x3dh_accept."""
    id_priv_r, id_pub_r = ratchet.generate_x25519()
    secrets_obj, bundle = sessions.ensure_prekey_pool(
        id_priv_r, id_pub_r, home=tmp_path, pool_size=4
    )

    id_priv_i, id_pub_i = ratchet.generate_x25519()
    opk_id, opk_pub = bundle.take_one_time()
    assert opk_id is not None and opk_pub is not None
    shared_i, header = ratchet.x3dh_initiate(
        id_priv_i, id_pub_i, bundle, opk_id=opk_id, opk_pub=opk_pub
    )

    # Responder persists the consumption before handing bytes to x3dh_accept.
    sessions.consume_opk(opk_id, home=tmp_path)
    refreshed = sessions.load_prekey_secrets(home=tmp_path)
    assert refreshed is not None
    # The accept side still has the key cached in memory (consume_opk returned it)
    # — simulate by using `secrets_obj` which was built before consumption.
    shared_r = ratchet.x3dh_accept(
        secrets_obj, header, expected_initiator_identity_pub=id_pub_i
    )
    assert shared_i == shared_r
