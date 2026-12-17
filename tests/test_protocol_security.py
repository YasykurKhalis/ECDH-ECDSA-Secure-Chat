"""Suite uji keamanan protokol & identitas independen (adversarial protocol security).

Menguji pertahanan terhadap:
- Pengalihan tujuan hello lintas penerima (cross-recipient redirection / UKS)
- Refleksi hello & refleksi pesan lintas arah
- Replay paket hello & perlindungan cache dari peracunan paket palsu
- Pengikatan ACK ke sesi aktif (anti-replay ACK lintas sesi & ACK ganda)
- Batas counter, ketahanan terhadap counter-exhaustion DoS, & pengiriman tak berurutan
- Pengerasan parser JSON (kedalaman rekursi, NaN/Infinity, batas UTF-8 4096 byte)
- Validasi file kunci identitas & pencegahan path traversal
"""

import json

import pytest

from chat import protocol
from chat.identity import Identity, create_identity, load_contacts, load_identity, valid_name
from chat.protocol import HelloReplayCache, ProtocolError
from ecc import ecdh
from ecc.curve import P256


def _id(name):
    return Identity(name, *ecdh.generate_keypair())


ALICE = _id("alice")
BOB = _id("bob")
CAROL = _id("carol")
MALLORY = _id("mallory")
CONTACTS = {"alice": ALICE.Q, "bob": BOB.Q, "carol": CAROL.Q}


def _wire(packet):
    return protocol.parse_packet(json.dumps(packet))


def _handshake(seen_a=None, seen_b=None):
    eph_a, eph_b = protocol.new_ephemeral(), protocol.new_ephemeral()
    hello_a = _wire(protocol.make_hello(ALICE, "bob", eph_a))
    hello_b = _wire(protocol.make_hello(BOB, "alice", eph_b))
    sess_a, _ = protocol.accept_hello("alice", eph_a, hello_b, CONTACTS, seen_hellos=seen_a)
    sess_b, _ = protocol.accept_hello("bob", eph_b, hello_a, CONTACTS, seen_hellos=seen_b)
    return sess_a, sess_b, hello_a, hello_b


# ---------------------------------------------------------------- Cross-recipient & reflection hello


def test_hello_cross_recipient_redirection_rejected():
    """Regresi: hello Alice untuk Bob yang diubah `to`-nya menjadi Carol WAJIB ditolak Carol."""
    eph_a = protocol.new_ephemeral()
    hello_for_bob = _wire(protocol.make_hello(ALICE, "bob", eph_a))
    redirected_to_carol = _wire({**hello_for_bob, "to": "carol"})

    with pytest.raises(ProtocolError, match="TIDAK VALID"):
        protocol.accept_hello("carol", protocol.new_ephemeral(), redirected_to_carol, CONTACTS, verify=True)


def test_hello_self_reflection_rejected():
    """Hello dengan from == to atau hello Alice yang dipantulkan kembali ke Alice harus ditolak."""
    eph_a = protocol.new_ephemeral()
    hello_self = _wire(protocol.make_hello(ALICE, "alice", eph_a))
    with pytest.raises(ProtocolError, match="bukan untuk saya"):
        protocol.accept_hello("alice", protocol.new_ephemeral(), hello_self, CONTACTS)

    hello_for_bob = _wire(protocol.make_hello(ALICE, "bob", eph_a))
    with pytest.raises(ProtocolError, match="bukan untuk saya"):
        protocol.accept_hello("alice", protocol.new_ephemeral(), hello_for_bob, CONTACTS)


def test_hello_signed_data_delimiter_prevents_name_collision():
    """Pasangan (sender='a', recipient='bc') dan ('ab', 'c') tidak boleh menghasilkan byte yang sama."""
    pub = P256.encode_point(P256.G)
    nonce = b"\x11" * 16
    assert protocol.hello_signed_data(pub, nonce, "a", "bc") != protocol.hello_signed_data(pub, nonce, "ab", "c")


# ---------------------------------------------------------------- Anti-replay hello


def test_hello_replay_rejected_with_replay_cache():
    """Regresi: mengirim ulang paket hello lama dari Alice ke Bob harus ditolak."""
    seen_bob = HelloReplayCache()
    eph_a = protocol.new_ephemeral()
    hello_a = _wire(protocol.make_hello(ALICE, "bob", eph_a))

    protocol.accept_hello("bob", protocol.new_ephemeral(), hello_a, CONTACTS, seen_hellos=seen_bob)

    with pytest.raises(ProtocolError, match="Replay hello"):
        protocol.accept_hello("bob", protocol.new_ephemeral(), hello_a, CONTACTS, seen_hellos=seen_bob)


def test_forged_hello_does_not_poison_replay_cache():
    """Hello palsu yang gagal verifikasi tidak boleh meracuni seen_hellos untuk nonce asli."""
    seen_bob = HelloReplayCache()
    eph_a = protocol.new_ephemeral()
    genuine = _wire(protocol.make_hello(ALICE, "bob", eph_a))
    forged = _wire({**genuine, "ecdh_pub": P256.encode_point(P256.G).hex()})

    with pytest.raises(ProtocolError, match="TIDAK VALID"):
        protocol.accept_hello("bob", protocol.new_ephemeral(), forged, CONTACTS, seen_hellos=seen_bob)

    assert len(seen_bob) == 0
    # Hello asli dengan nonce yang sama masih diterima
    sess, _ = protocol.accept_hello("bob", protocol.new_ephemeral(), genuine, CONTACTS, seen_hellos=seen_bob)
    assert sess.peer == "alice"
    assert len(seen_bob) == 1


def test_hello_replay_cache_bounded_eviction_and_peer_isolation():
    """Cache replay punya batas kapasitas (anti memory DoS) dan memisahkan nonce per pengirim."""
    cache = HelloReplayCache(max_size=3)
    for i in range(5):
        cache.add(("alice", bytes([i]) * 16))
    assert len(cache) == 3
    assert ("alice", bytes([0]) * 16) not in cache
    assert ("alice", bytes([1]) * 16) not in cache
    assert ("alice", bytes([4]) * 16) in cache
    assert ("bob", bytes([4]) * 16) not in cache


# ---------------------------------------------------------------- ACK terikat sesi


def test_session_bound_ack_accepts_once_and_rejects_duplicate():
    """ACK sah diterima sekali untuk msg_id di sesi aktif; duplikatnya ditolak."""
    sess_a, sess_b, _, _ = _handshake()
    assert sess_a.session_id == sess_b.session_id

    pkt, _ = sess_a.encrypt("halo sesi 1", ALICE)
    _, _ = sess_b.decrypt(_wire(pkt), ALICE.Q)
    msg_id = pkt["header"]["msg_id"]

    ack = _wire(sess_b.make_ack(BOB, msg_id))
    assert sess_a.check_ack(ack, BOB.Q) == msg_id

    # Replay/duplikat ACK untuk msg_id yang sudah diakui harus ditolak
    with pytest.raises(ProtocolError, match="sudah diakui"):
        sess_a.check_ack(ack, BOB.Q)


def test_cross_session_ack_replay_rejected():
    """Regresi: ACK sah dari sesi 1 tidak boleh berlaku di sesi 2."""
    sess_a1, sess_b1, _, _ = _handshake()
    sess_a2, sess_b2, _, _ = _handshake()
    assert sess_a1.session_id != sess_a2.session_id

    # Kirim msg dengan msg_id sama di kedua sesi untuk menguji pengikatan session_id
    fixed_id = "aa" * 16
    pkt1, _ = sess_a1.encrypt("pesan 1", ALICE, msg_id=fixed_id)
    sess_b1.decrypt(_wire(pkt1), ALICE.Q)
    ack_session1 = _wire(sess_b1.make_ack(BOB, fixed_id))

    sess_a2.encrypt("pesan 2", ALICE, msg_id=fixed_id)
    with pytest.raises(ProtocolError, match="bukan untuk sesi aktif"):
        sess_a2.check_ack(ack_session1, BOB.Q)


def test_ack_for_unknown_msg_id_or_tampered_session_id_rejected():
    sess_a, sess_b, _, _ = _handshake()
    pkt, _ = sess_a.encrypt("halo", ALICE)
    msg_id = pkt["header"]["msg_id"]

    # ACK untuk msg_id yang tidak pernah dikirim di sesi ini
    unknown_ack = _wire(sess_b.make_ack(BOB, "ff" * 16))
    with pytest.raises(ProtocolError, match="tidak dikenal"):
        sess_a.check_ack(unknown_ack, BOB.Q)

    # session_id di ACK diubah tanpa tanda tangan ulang
    ack = _wire(sess_b.make_ack(BOB, msg_id))
    tampered = _wire({**ack, "session_id": "11" * 16})
    with pytest.raises(ProtocolError, match="bukan untuk sesi aktif"):
        sess_a.check_ack(tampered, BOB.Q)

    # Pengirim/penerima ACK salah
    wrong_sender = _wire(protocol.make_ack(CAROL, "alice", msg_id, session_id=sess_a.session_id))
    with pytest.raises(ProtocolError, match="bukan dari lawan"):
        sess_a.check_ack(wrong_sender, BOB.Q)


def test_ecdsa_malleated_signature_cannot_bypass_msg_or_ack_anti_replay():
    """Mengubah tanda tangan (r, s) menjadi (r, n - s) tidak boleh meloloskan replay msg maupun ACK."""
    from ecc import ecdsa

    sess_a, sess_b, _, _ = _handshake()
    pkt, _ = sess_a.encrypt("transfer 100 ribu", ALICE)
    assert sess_b.decrypt(_wire(pkt), ALICE.Q)[0] == "transfer 100 ribu"

    # Buat salinan msg dengan tanda tangan malleated (r, n - s) — secara matematis tetap valid ECDSA
    r, s = ecdsa.signature_from_bytes(bytes.fromhex(pkt["signature"]))
    malleated_sig = ecdsa.signature_to_bytes((r, P256.n - s)).hex()
    malleated_pkt = _wire({**pkt, "signature": malleated_sig})
    with pytest.raises(ProtocolError, match="Replay"):
        sess_b.decrypt(malleated_pkt, ALICE.Q)

    # Hal yang sama untuk ACK: ACK malleated setelah ACK asli diterima harus ditolak
    msg_id = pkt["header"]["msg_id"]
    ack = _wire(sess_b.make_ack(BOB, msg_id))
    assert sess_a.check_ack(ack, BOB.Q) == msg_id

    ar, a_s = ecdsa.signature_from_bytes(bytes.fromhex(ack["signature"]))
    malleated_ack = _wire({**ack, "signature": ecdsa.signature_to_bytes((ar, P256.n - a_s)).hex()})
    with pytest.raises(ProtocolError, match="sudah diakui"):
        sess_a.check_ack(malleated_ack, BOB.Q)


# ---------------------------------------------------------------- Transcript binding, forward secrecy, counter


def test_distinct_sessions_have_independent_keys_and_ids():
    """Setiap handshake menghasilkan kunci sesi & session_id baru (forward secrecy)."""
    s1_a, s1_b, _, _ = _handshake()
    s2_a, s2_b, _, _ = _handshake()
    assert s1_a.send_key == s1_b.recv_key
    assert s2_a.send_key == s2_b.recv_key
    assert len({s1_a.send_key, s1_a.recv_key, s2_a.send_key, s2_a.recv_key}) == 4
    assert s1_a.session_id != s2_a.session_id


def test_out_of_order_and_cross_direction_message_reflection_rejected():
    """Paket yang datang mundur (counter < terakhir) dan paket yang dipantulkan ke pengirim ditolak."""
    sess_a, sess_b, _, _ = _handshake()
    m1, _ = sess_a.encrypt("satu", ALICE)
    m2, _ = sess_a.encrypt("dua", ALICE)
    m3, _ = sess_a.encrypt("tiga", ALICE)

    assert sess_b.decrypt(_wire(m1), ALICE.Q)[0] == "satu"
    assert sess_b.decrypt(_wire(m3), ALICE.Q)[0] == "tiga"
    with pytest.raises(ProtocolError, match="Replay"):
        sess_b.decrypt(_wire(m2), ALICE.Q)

    # Refleksi paket Alice->Bob kembali ke Alice (asli maupun dibalik from/to)
    with pytest.raises(ProtocolError, match="bukan untuk sesi"):
        sess_a.decrypt(_wire(m1), BOB.Q)
    swapped = _wire({**m1, "from": "bob", "to": "alice"})
    with pytest.raises(ProtocolError, match="Tanda tangan ECDSA pesan"):
        sess_a.decrypt(swapped, BOB.Q)


def test_forged_high_counter_cannot_exhaust_recv_counter():
    """Counter-exhaustion DoS: paket palsu ber-counter MAX_COUNTER tidak boleh memajukan recv_counter."""
    sess_a, sess_b, _, _ = _handshake()
    m1, _ = sess_a.encrypt("pesan sah", ALICE)
    forged_high = _wire({**m1, "header": {"msg_id": m1["header"]["msg_id"], "counter": protocol.MAX_COUNTER}})

    for verify in (True, False):
        with pytest.raises(ProtocolError):
            sess_b.decrypt(forged_high, ALICE.Q, verify=verify)
        assert sess_b.recv_counter == 0

    # Pesan sah dengan counter 1 masih dapat didekripsi
    text, _ = sess_b.decrypt(_wire(m1), ALICE.Q)
    assert text == "pesan sah"
    assert sess_b.recv_counter == 1


def test_send_counter_overflow_prevented():
    """Counter tidak boleh melampaui MAX_COUNTER agar nonce GCM 12-byte tidak pernah berulang."""
    sess_a, _, _, _ = _handshake()
    sess_a.send_counter = protocol.MAX_COUNTER
    with pytest.raises(ProtocolError, match="Batas counter"):
        sess_a.encrypt("melampaui batas", ALICE)


def test_utf8_byte_length_boundaries():
    """Batas 4096 dihitung dalam BYTE UTF-8, bukan jumlah karakter."""
    sess_a, sess_b, _, _ = _handshake()
    # 1024 emoji 4-byte = persis 4096 byte → diterima
    max_emoji = "🔒" * 1024
    assert len(max_emoji.encode()) == protocol.MAX_TEXT_BYTES
    pkt, _ = sess_a.encrypt(max_emoji, ALICE)
    text, _ = sess_b.decrypt(_wire(pkt), ALICE.Q)
    assert text == max_emoji

    # 1025 emoji 4-byte = 4100 byte → ditolak
    with pytest.raises(ProtocolError, match="Panjang pesan"):
        sess_a.encrypt("🔒" * 1025, ALICE)


# ---------------------------------------------------------------- Pengerasan parser JSON & paket


@pytest.mark.parametrize(
    "raw",
    [
        b'{"type":"join","name":"alice"}',  # bukan str
        None,
        123,
        "[" * 20_000 + "]" * 20_000,  # recursion depth DoS
        '{"type":"msg","from":"alice","to":"bob","header":{"msg_id":"' + "ab" * 16 + '","counter":NaN},"ciphertext":"' + "cd" * 20 + '","signature":"' + "ef" * 64 + '"}',
        '{"type":"msg","from":"alice","to":"bob","header":{"msg_id":"' + "ab" * 16 + '","counter":Infinity},"ciphertext":"' + "cd" * 20 + '","signature":"' + "ef" * 64 + '"}',
        json.dumps({"type": "ack", "from": "bob", "to": "alice", "msg_id": "ab" * 16, "signature": "ef" * 64}),  # tanpa session_id
        json.dumps({"type": "ack", "from": "bob", "to": "alice", "msg_id": "ab" * 16, "session_id": "AB" * 16, "signature": "ef" * 64}),  # hex kapital
        json.dumps({"type": "presence", "online": [f"u{i}" for i in range(101)]}),  # > 100 nama
        json.dumps({"type": "reject", "from": "bob", "to": "alice", "reason": "x" * 501}),  # reason > 500
        json.dumps({"type": "msg", "from": "alice", "to": "bob", "header": {"msg_id": "ab" * 16, "counter": -1}, "ciphertext": "cd" * 20, "signature": "ef" * 64}),
        json.dumps({"type": "msg", "from": "alice", "to": "bob", "header": {"msg_id": "ab" * 16, "counter": protocol.MAX_COUNTER + 1}, "ciphertext": "cd" * 20, "signature": "ef" * 64}),
        json.dumps({"type": "join", "name": "alice\x00"}),
    ],
)
def test_parser_hardening_rejects_adversarial_inputs(raw):
    with pytest.raises(ProtocolError):
        protocol.parse_packet(raw)


# ---------------------------------------------------------------- Keamanan file identitas


@pytest.mark.parametrize("bad_name", ["", "../bob", "a/b", "a\\b", "Alice", "a" * 33, "alice\x00", "al ice", "user.1"])
def test_identity_functions_reject_invalid_names(tmp_path, monkeypatch, bad_name):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError):
        valid_name(bad_name)
    with pytest.raises(ValueError):
        create_identity(bad_name)
    with pytest.raises(ValueError):
        load_identity(bad_name)


@pytest.mark.parametrize("bad_hex", ["0" * 64, f"{P256.n:064x}", f"{P256.n + 1:064x}", "zzzz"])
def test_load_identity_rejects_corrupted_private_key_file(tmp_path, monkeypatch, bad_hex):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "alice.key").write_text(bad_hex + "\n")
    with pytest.raises(ValueError):
        load_identity("alice")


def test_load_contacts_rejects_off_curve_contact_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "contacts").mkdir()
    bad_point = bytearray(P256.encode_point(P256.G))
    bad_point[-1] ^= 1
    (tmp_path / "contacts" / "alice.pub").write_text(bad_point.hex() + "\n")
    with pytest.raises(ValueError):
        load_contacts()
