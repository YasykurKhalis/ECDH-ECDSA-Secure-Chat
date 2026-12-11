"""Test protokol: handshake, penolakan (tanda tangan, fingerprint, titik, paket
rusak, replay), ACK, validasi format paket, dan file kunci identitas.

Semua berjalan di memori tanpa jaringan; "jaringan" disimulasikan dengan
json.dumps lalu protocol.parse_packet, persis seperti yang dilakukan client.
"""

import json
import os

import pytest

from chat import protocol
from chat.identity import Identity, create_identity, fingerprint, load_contacts, load_identity, valid_name
from chat.protocol import ProtocolError
from ecc import ecdh
from ecc.curve import P256


def new_identity(name):
    d, Q = ecdh.generate_keypair()
    return Identity(name, d, Q)


ALICE, BOB, MALLORY = new_identity("alice"), new_identity("bob"), new_identity("mallory")
CONTACTS = {"alice": ALICE.Q, "bob": BOB.Q}


def via_network(packet):
    return protocol.parse_packet(json.dumps(packet))


def handshake():
    """Handshake lengkap alice ↔ bob. Mengembalikan (sesi alice, sesi bob)."""
    eph_a, eph_b = protocol.new_ephemeral(), protocol.new_ephemeral()
    hello_a = via_network(protocol.make_hello(ALICE, "bob", eph_a))
    hello_b = via_network(protocol.make_hello(BOB, "alice", eph_b))
    session_a, identity_b = protocol.accept_hello("alice", eph_a, hello_b, CONTACTS)
    session_b, identity_a = protocol.accept_hello("bob", eph_b, hello_a, CONTACTS)
    assert (identity_a, identity_b) == (ALICE.Q, BOB.Q)
    return session_a, session_b


def mitm_hello(hello, resign_with=None):
    """Penyerang mengganti public key ECDH di hello (varian a). Jika resign_with
    diberikan, hello juga ditandatangani ulang dengan kunci identitas itu (varian b)."""
    attacker = protocol.new_ephemeral()
    if resign_with is None:
        return dict(hello, ecdh_pub=P256.encode_point(attacker.Q).hex())
    fake = Identity(hello["from"], resign_with.d, resign_with.Q)
    eph = protocol.Ephemeral(attacker.d, attacker.Q, bytes.fromhex(hello["nonce"]))
    return protocol.make_hello(fake, hello["to"], eph)


def alice_hello():
    return via_network(protocol.make_hello(ALICE, "bob", protocol.new_ephemeral()))


# ---------------------------------------------------------------- handshake


def test_handshake_gives_separate_key_per_direction():
    session_a, session_b = handshake()
    assert session_a.send_key == session_b.recv_key
    assert session_a.recv_key == session_b.send_key
    assert session_a.send_key != session_a.recv_key


def test_mitm_replaced_ecdh_key_rejected():
    with pytest.raises(ProtocolError, match="Tanda tangan ECDSA pada hello"):
        protocol.accept_hello("bob", protocol.new_ephemeral(), mitm_hello(alice_hello()), CONTACTS)


def test_mitm_resigned_with_fake_identity_rejected():
    forged = mitm_hello(alice_hello(), resign_with=MALLORY)
    with pytest.raises(ProtocolError, match="TIDAK COCOK") as error:
        protocol.accept_hello("bob", protocol.new_ephemeral(), forged, CONTACTS)
    assert fingerprint(MALLORY.Q) in str(error.value)  # UI bisa menampilkan fingerprint palsu


def test_insecure_mode_accepts_attacker_key():
    """Tanpa verifikasi ECDSA, kunci penyerang diterima begitu saja: inilah bahayanya."""
    forged = mitm_hello(alice_hello(), resign_with=MALLORY)
    _, identity = protocol.accept_hello("bob", protocol.new_ephemeral(), forged, CONTACTS, verify=False)
    assert identity == MALLORY.Q


def test_unknown_contact_rejected():
    carol_hello = protocol.make_hello(new_identity("carol"), "bob", protocol.new_ephemeral())
    with pytest.raises(ProtocolError, match="tidak ada di contacts"):
        protocol.accept_hello("bob", protocol.new_ephemeral(), carol_hello, CONTACTS)


@pytest.mark.parametrize("verify", [True, False])
def test_invalid_ecdh_point_rejected_even_in_insecure_mode(verify):
    hello = alice_hello()
    point = bytearray(bytes.fromhex(hello["ecdh_pub"]))
    point[-1] ^= 1  # ubah 1 bit koordinat y → titik di luar kurva
    hello["ecdh_pub"] = point.hex()
    with pytest.raises(ProtocolError, match="tidak terletak di kurva"):
        protocol.accept_hello("bob", protocol.new_ephemeral(), hello, CONTACTS, verify=verify)


# ---------------------------------------------------------------- pesan


def test_message_roundtrip_and_ack():
    session_a, session_b = handshake()
    packet, steps = session_a.encrypt("halo bob", ALICE)
    raw = json.dumps(packet)
    assert "halo bob" not in raw  # relay hanya melihat ciphertext
    text, _ = session_b.decrypt(protocol.parse_packet(raw), ALICE.Q)
    assert text == "halo bob"
    assert set(steps) == {"4. AES-256-GCM (enkripsi)", "5. ECDSA sign (seluruh paket)"}

    msg_id = packet["header"]["msg_id"]
    ack = via_network(protocol.make_ack(BOB, "alice", msg_id))
    assert protocol.check_ack(ack, BOB.Q) == msg_id


def test_forged_ack_rejected():
    forged = protocol.make_ack(Identity("bob", MALLORY.d, MALLORY.Q), "alice", "ab" * 16)
    with pytest.raises(ProtocolError, match="ACK"):
        protocol.check_ack(via_network(forged), BOB.Q)


@pytest.mark.parametrize("verify, reason", [(True, "Tanda tangan ECDSA pesan"), (False, "Tag AES-GCM")])
def test_flipped_ciphertext_bit_rejected(verify, reason):
    """1 bit ciphertext diubah: ditolak ECDSA, dan tetap ditolak tag GCM bila ECDSA dimatikan."""
    session_a, session_b = handshake()
    packet, _ = session_a.encrypt("transfer 100 ribu", ALICE)
    sealed = bytearray(bytes.fromhex(packet["ciphertext"]))
    sealed[0] ^= 1
    packet["ciphertext"] = sealed.hex()
    with pytest.raises(ProtocolError, match=reason):
        session_b.decrypt(via_network(packet), ALICE.Q, verify=verify)


@pytest.mark.parametrize("verify, reason", [(True, "Tanda tangan ECDSA pesan"), (False, "Tag AES-GCM")])
def test_modified_header_rejected(verify, reason):
    session_a, session_b = handshake()
    packet, _ = session_a.encrypt("halo", ALICE)
    packet["header"]["counter"] += 5  # header masuk AAD dan menentukan nonce
    with pytest.raises(ProtocolError, match=reason):
        session_b.decrypt(via_network(packet), ALICE.Q, verify=verify)


def test_replay_rejected():
    session_a, session_b = handshake()
    first, _ = session_a.encrypt("pesan pertama", ALICE)
    second, _ = session_a.encrypt("pesan kedua", ALICE)
    session_b.decrypt(via_network(first), ALICE.Q)
    session_b.decrypt(via_network(second), ALICE.Q)
    for old in (first, second):
        with pytest.raises(ProtocolError, match="Replay"):
            session_b.decrypt(via_network(old), ALICE.Q)


def test_message_signed_by_other_identity_rejected():
    session_a, session_b = handshake()
    packet, _ = session_a.encrypt("halo", MALLORY)  # ciphertext benar, tetapi ditandatangani kunci lain
    with pytest.raises(ProtocolError, match="Tanda tangan ECDSA pesan"):
        session_b.decrypt(via_network(packet), ALICE.Q)


def test_message_length_limit():
    session_a, _ = handshake()
    with pytest.raises(ProtocolError, match="Panjang pesan"):
        session_a.encrypt("x" * (protocol.MAX_TEXT_BYTES + 1), ALICE)
    with pytest.raises(ProtocolError, match="Panjang pesan"):
        session_a.encrypt("", ALICE)


# ---------------------------------------------------------------- validasi format

VALID_MSG = {
    "type": "msg",
    "from": "alice",
    "to": "bob",
    "header": {"msg_id": "ab" * 16, "counter": 1},
    "ciphertext": "cd" * 20,
    "signature": "ef" * 64,
}
BAD_PACKETS = {
    "bukan JSON": "{bukan json",
    "bukan objek": "[1, 2]",
    "jenis tak dikenal": {**VALID_MSG, "type": "hack"},
    "field kurang": {k: v for k, v in VALID_MSG.items() if k != "signature"},
    "field berlebih": {**VALID_MSG, "extra": 1},
    "counter bool": {**VALID_MSG, "header": {"msg_id": "ab" * 16, "counter": True}},
    "counter float": {**VALID_MSG, "header": {"msg_id": "ab" * 16, "counter": 1.0}},
    "counter nol": {**VALID_MSG, "header": {"msg_id": "ab" * 16, "counter": 0}},
    "counter string": {**VALID_MSG, "header": {"msg_id": "ab" * 16, "counter": "1"}},
    "header berlebih": {**VALID_MSG, "header": {"msg_id": "ab" * 16, "counter": 1, "x": 0}},
    "msg_id huruf besar": {**VALID_MSG, "header": {"msg_id": "AB" * 16, "counter": 1}},
    "signature terlalu pendek": {**VALID_MSG, "signature": "ef" * 63},
    "ciphertext ganjil": {**VALID_MSG, "ciphertext": "cd" * 20 + "c"},
    "ciphertext terlalu panjang": {**VALID_MSG, "ciphertext": "cd" * (protocol.MAX_TEXT_BYTES + 17)},
    "nama path traversal": {**VALID_MSG, "from": "../alice"},
    "paket terlalu besar": {**VALID_MSG, "ciphertext": "cd" * 40_000},
    "presence bukan list": {"type": "presence", "online": "alice"},
}


@pytest.mark.parametrize("bad", BAD_PACKETS.values(), ids=BAD_PACKETS.keys())
def test_malformed_packet_rejected(bad):
    raw = bad if isinstance(bad, str) else json.dumps(bad)
    with pytest.raises(ProtocolError):
        protocol.parse_packet(raw)


def test_valid_packet_accepted():
    assert protocol.parse_packet(json.dumps(VALID_MSG)) == VALID_MSG


# ---------------------------------------------------------------- file kunci identitas


def test_identity_files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    created = create_identity("alice")
    assert load_identity("alice") == created
    assert load_contacts() == {"alice": created.Q}
    if os.name == "posix":
        assert (tmp_path / "keys" / "alice.key").stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        create_identity("alice")  # kunci lama tidak boleh tertimpa
    groups = fingerprint(created.Q).split()
    assert len(groups) == 16 and all(len(group) == 4 for group in groups)
    with pytest.raises(ValueError):
        valid_name("../alice")
