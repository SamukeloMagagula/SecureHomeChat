"""End-to-end check mirroring the TUI's X3DH + ratchet wire flow.

Two prekey stores (initiator + responder) each live in their own home
directory. The initiator fetches the responder's bundle, runs X3DH,
sends a first message carrying the X3DH header, and the responder
accepts, consumes the OPK, init_as_responders, and decrypts. Then both
sides exchange ordinary messages. This is exactly what tui.py does;
testing it here guards the session/ratchet wiring without needing to
spin up the Textual app.
"""

from __future__ import annotations

from pathlib import Path

from securechat import ratchet, sessions


def test_full_x3dh_and_ratchet_roundtrip(tmp_path: Path) -> None:
    home_i = tmp_path / "initiator"
    home_r = tmp_path / "responder"
    home_i.mkdir()
    home_r.mkdir()

    # --- identities ---------------------------------------------------------
    id_priv_i, id_pub_i = ratchet.generate_x25519()
    id_priv_r, id_pub_r = ratchet.generate_x25519()

    # --- responder publishes a prekey pool ---------------------------------
    _, responder_bundle = sessions.ensure_prekey_pool(
        id_priv_r, id_pub_r, home=home_r, pool_size=4
    )

    # --- initiator takes one OPK and runs X3DH -----------------------------
    opk_id, opk_pub = responder_bundle.take_one_time()
    assert opk_id is not None and opk_pub is not None
    shared_i, x3dh_header = ratchet.x3dh_initiate(
        id_priv_i, id_pub_i, responder_bundle, opk_id=opk_id, opk_pub=opk_pub
    )
    state_i = ratchet.init_as_initiator(shared_i, responder_bundle.signed_prekey_pub)

    # First message carries the x3dh header.
    header_1, blob_1 = ratchet.encrypt(state_i, b"hello", aad=b"i->r", x3dh_header=x3dh_header)

    # Persist the initiator's session as the TUI would.
    sessions.save_session("resp0000", state_i, home=home_i)

    # --- responder accepts the handshake -----------------------------------
    # Matching what the TUI does on prekey_message receipt.
    secrets_r = sessions.load_prekey_secrets(home=home_r)
    assert secrets_r is not None
    assert header_1.x3dh is not None
    shared_r = ratchet.x3dh_accept(
        secrets_r, header_1.x3dh, expected_initiator_identity_pub=id_pub_i
    )
    assert shared_i == shared_r

    # Consume the OPK so a replay can't ride the same shared secret.
    sessions.consume_opk(opk_id, home=home_r)
    secrets_r = sessions.load_prekey_secrets(home=home_r)
    assert secrets_r is not None
    assert opk_id not in secrets_r.one_time_prekey_privs

    spk_priv = secrets_r.signed_prekey_priv
    spk_pub = sessions._derive_pub(spk_priv)
    state_r = ratchet.init_as_responder(shared_r, spk_priv, spk_pub)

    plaintext = ratchet.decrypt(state_r, header_1, blob_1, aad=b"i->r")
    assert plaintext == b"hello"

    # Persist responder session.
    sessions.save_session("init0000", state_r, home=home_r)

    # --- responder replies, initiator decrypts -----------------------------
    header_2, blob_2 = ratchet.encrypt(state_r, b"hi there", aad=b"r->i")
    state_i_live = sessions.load_session("resp0000", home=home_i)
    assert state_i_live is not None
    reply = ratchet.decrypt(state_i_live, header_2, blob_2, aad=b"r->i")
    assert reply == b"hi there"
    sessions.save_session("resp0000", state_i_live, home=home_i)

    # --- a third message the other way, after reload -----------------------
    state_i_live = sessions.load_session("resp0000", home=home_i)
    assert state_i_live is not None
    header_3, blob_3 = ratchet.encrypt(state_i_live, b"later", aad=b"i->r")
    sessions.save_session("resp0000", state_i_live, home=home_i)

    state_r_live = sessions.load_session("init0000", home=home_r)
    assert state_r_live is not None
    assert ratchet.decrypt(state_r_live, header_3, blob_3, aad=b"i->r") == b"later"
