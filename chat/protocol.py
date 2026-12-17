"""Protokol Secure Chat: format paket, handshake, dan sesi terenkripsi.

Semua paket berupa objek JSON yang dikirim lewat relay:

    join     {name}                                            client → relay
    presence {online}                                          relay → client
    hello    {from, to, identity_pub, ecdh_pub, nonce, signature}
    msg      {from, to, header: {msg_id, counter}, ciphertext, signature}
    ack      {from, to, msg_id, signature}
    reject   {from, to, reason}

Relay bisa membaca dan mengubah paket apa pun. Karena itu setiap paket dari
jaringan divalidasi ketat (parse_packet), dan isinya dilindungi kriptografi:
- hello ditandatangani kunci identitas ECDSA → kunci ECDH tidak bisa ditukar;
- msg dienkripsi AES-256-GCM lalu ditandatangani ECDSA → tidak bisa dibaca/diubah;
- counter yang selalu naik → paket lama tidak bisa dikirim ulang (replay).
"""

from collections import OrderedDict
from dataclasses import dataclass, field
import hashlib
import json
import re
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ecc import ecdh, ecdsa
from ecc.curve import P256, Point, record_step
from ecc.kdf import hkdf

from .identity import NAME_PATTERN, fingerprint

MAX_PACKET_CHARS = 64 * 1024  # batas ukuran satu paket JSON
MAX_TEXT_BYTES = 4096  # batas panjang satu pesan chat (UTF-8)
MAX_COUNTER = 2**63 - 1
TAG_BYTES = 16  # panjang tag autentikasi AES-GCM
HKDF_LABEL = b"ECDH-ECDSA-Secure-Chat v1"

# Panjang field hex: 2 karakter per byte
POINT_HEX = 2 * 65  # titik P-256 uncompressed: 0x04 ‖ x ‖ y
NONCE_HEX = 2 * 16
SIGNATURE_HEX = 2 * 64  # r ‖ s
MSG_ID_HEX = 2 * 16
SESSION_ID_HEX = 2 * 16
DEFAULT_SESSION_ID = "00" * 16

FIELDS = {
    "join": {"name"},
    "presence": {"online"},
    "hello": {"from", "to", "identity_pub", "ecdh_pub", "nonce", "signature"},
    "msg": {"from", "to", "header", "ciphertext", "signature"},
    "ack": {"from", "to", "msg_id", "session_id", "signature"},
    "reject": {"from", "to", "reason"},
}
HEX = re.compile(r"[0-9a-f]*")


class ProtocolError(Exception):
    """Paket atau handshake ditolak. Pesannya ditampilkan apa adanya di UI."""


# ---------------------------------------------------------------- format paket


def _reject_constant(value):
    raise ValueError(f"Konstanta JSON tidak sah: {value}")


def parse_packet(raw):
    """Ubah teks JSON dari jaringan menjadi paket yang formatnya sudah diperiksa."""
    if not isinstance(raw, str):
        raise ProtocolError("Paket harus berupa teks JSON")
    if len(raw) > MAX_PACKET_CHARS:
        raise ProtocolError("Paket terlalu besar")
    try:
        packet = json.loads(raw, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise ProtocolError("Paket bukan JSON yang sah") from None
    validate_packet(packet)
    return packet


def validate_packet(packet):
    """Periksa jenis paket, kelengkapan field, tipe data, dan panjang setiap field."""
    if not isinstance(packet, dict) or packet.get("type") not in FIELDS:
        raise ProtocolError("Jenis paket tidak dikenal")
    kind = packet["type"]
    if set(packet) != FIELDS[kind] | {"type"}:
        raise ProtocolError(f"Field paket {kind} kurang atau berlebih")
    if not _values_ok(kind, packet):
        raise ProtocolError(f"Isi paket {kind} tidak sah")


def _values_ok(kind, p):
    if kind == "join":
        return _is_name(p["name"])
    if kind == "presence":
        return isinstance(p["online"], list) and len(p["online"]) <= 100 and all(map(_is_name, p["online"]))
    if not (_is_name(p["from"]) and _is_name(p["to"])):
        return False
    if kind == "hello":
        return (
            _is_hex(p["identity_pub"], POINT_HEX)
            and _is_hex(p["ecdh_pub"], POINT_HEX)
            and _is_hex(p["nonce"], NONCE_HEX)
            and _is_hex(p["signature"], SIGNATURE_HEX)
        )
    if kind == "msg":
        header = p["header"]
        return (
            isinstance(header, dict)
            and set(header) == {"msg_id", "counter"}
            and _is_hex(header["msg_id"], MSG_ID_HEX)
            and type(header["counter"]) is int  # bool dan float ditolak
            and 1 <= header["counter"] <= MAX_COUNTER
            and _is_hex(p["ciphertext"], 2 * (1 + TAG_BYTES), 2 * (MAX_TEXT_BYTES + TAG_BYTES))
            and _is_hex(p["signature"], SIGNATURE_HEX)
        )
    if kind == "ack":
        return (
            _is_hex(p["msg_id"], MSG_ID_HEX)
            and _is_hex(p["session_id"], SESSION_ID_HEX)
            and _is_hex(p["signature"], SIGNATURE_HEX)
        )
    return isinstance(p["reason"], str) and len(p["reason"]) <= 500  # reject


def _is_name(value):
    return isinstance(value, str) and NAME_PATTERN.fullmatch(value) is not None


def _is_hex(value, min_len, max_len=None):
    """String hex huruf kecil dengan panjang genap antara min_len dan max_len karakter."""
    max_len = max_len or min_len
    return (
        isinstance(value, str)
        and min_len <= len(value) <= max_len
        and len(value) % 2 == 0
        and HEX.fullmatch(value) is not None
    )


def canonical(obj):
    """JSON kanonik (key terurut, tanpa spasi): pengirim dan penerima mendapat byte yang sama."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sign_packet(packet, identity, record=None):
    """Tanda tangan ECDSA (hex) atas JSON kanonik paket yang belum punya field signature."""
    signature = ecdsa.sign(identity.d, canonical(packet), record=record)
    return ecdsa.signature_to_bytes(signature).hex()


def verify_packet(packet, public_key, record=None):
    """Verifikasi field signature terhadap JSON kanonik field-field lainnya."""
    unsigned = {key: value for key, value in packet.items() if key != "signature"}
    signature = ecdsa.signature_from_bytes(bytes.fromhex(packet["signature"]))
    return ecdsa.verify(public_key, canonical(unsigned), signature, record=record)


# ---------------------------------------------------------------- handshake


@dataclass
class Ephemeral:
    """Bahan handshake milik satu pihak untuk satu sesi; dibuat baru setiap sesi."""

    d: int  # kunci privat ECDH efemeral
    Q: Point  # kunci publik ECDH efemeral = d·G
    nonce: bytes  # 16 byte acak
    record: list = field(default_factory=list)  # langkah keygen untuk panel prosedur


def new_ephemeral():
    """Langkah 1 handshake: kunci ECDH efemeral baru dan nonce acak."""
    record = []
    d, Q = ecdh.generate_keypair(record=record)
    return Ephemeral(d, Q, secrets.token_bytes(16), record)


class HelloReplayCache:
    """Cache terbatas untuk menolak paket hello yang dikirim ulang (replay)."""

    def __init__(self, max_size=1024):
        self.max_size = max_size
        self._entries = OrderedDict()

    def __contains__(self, key):
        return key in self._entries

    def __len__(self):
        return len(self._entries)

    def add(self, key):
        self._entries[key] = None
        self._entries.move_to_end(key)
        while len(self._entries) > self.max_size:
            self._entries.popitem(last=False)


def hello_signed_data(ecdh_pub, nonce, sender, recipient):
    """Data yang ditandatangani di hello: label ‖ public key ECDH ‖ nonce ‖ pengirim ‖ penerima."""
    return b"hello\x00" + ecdh_pub + nonce + sender.encode() + b"\x00" + recipient.encode()


def make_hello(identity, to, eph):
    """Langkah 2 handshake: nama, public key ECDH, nonce, dan tanda tangan ECDSA-nya."""
    ecdh_pub = P256.encode_point(eph.Q)
    signature = ecdsa.sign(identity.d, hello_signed_data(ecdh_pub, eph.nonce, identity.name, to))
    return {
        "type": "hello",
        "from": identity.name,
        "to": to,
        "identity_pub": P256.encode_point(identity.Q).hex(),
        "ecdh_pub": ecdh_pub.hex(),
        "nonce": eph.nonce.hex(),
        "signature": ecdsa.signature_to_bytes(signature).hex(),
    }


def verify_hello(me, hello, contacts, verify=True, seen_hellos=None):
    """Langkah 3 handshake: validasi titik, anti-replay, contacts/, dan tanda tangan ECDSA.

    Dipisah dari accept_hello agar client dapat menolak hello palsu atau replay
    sebelum mereset sesi aktif atau mengirim hello balasan.
    """
    peer = hello["from"]
    if hello["to"] != me or peer == me:
        raise ProtocolError("Hello ini bukan untuk saya")
    ecdh_pub = bytes.fromhex(hello["ecdh_pub"])
    peer_nonce = bytes.fromhex(hello["nonce"])

    # Langkah 3a: titik harus di kurva dan bukan titik di tak hingga (selalu diperiksa)
    try:
        identity_pub = P256.decode_point(bytes.fromhex(hello["identity_pub"]))
        ecdh.validate_public_key(identity_pub)
        peer_ecdh_pub = P256.decode_point(ecdh_pub)
        ecdh.validate_public_key(peer_ecdh_pub)
    except ValueError as error:
        raise ProtocolError(f"Titik dari '{peer}' ditolak: {error}") from None

    # Anti-replay: nonce hello dari pengirim yang sama tidak boleh dipakai ulang
    if seen_hellos is not None and (peer, peer_nonce) in seen_hellos:
        raise ProtocolError(f"Replay hello terdeteksi dari '{peer}': nonce handshake sudah pernah dipakai")

    if verify:
        # Langkah 3b: kunci identitas di hello harus sama dengan yang ada di contacts/
        known = contacts.get(peer)
        if known is None:
            raise ProtocolError(f"'{peer}' tidak ada di contacts/, handshake ditolak")
        if identity_pub != known:
            raise ProtocolError(
                f"Kunci identitas '{peer}' TIDAK COCOK dengan contacts/{peer}.pub, kemungkinan serangan MITM. "
                f"Fingerprint diterima: {fingerprint(identity_pub)}. "
                f"Fingerprint di contacts/: {fingerprint(known)}."
            )
        # Langkah 3c: tanda tangan atas (public key ECDH ‖ nonce ‖ pengirim ‖ penerima) harus sah
        signature = ecdsa.signature_from_bytes(bytes.fromhex(hello["signature"]))
        if not ecdsa.verify(known, hello_signed_data(ecdh_pub, peer_nonce, peer, me), signature):
            raise ProtocolError(
                f"Tanda tangan ECDSA pada hello dari '{peer}' TIDAK VALID: "
                "public key ECDH atau tujuan hello telah diubah di tengah jalan (kemungkinan serangan MITM)"
            )
    return identity_pub, peer_ecdh_pub, ecdh_pub, peer_nonce


def accept_hello(me, eph, hello, contacts, verify=True, seen_hellos=None):
    """Langkah 3–5 handshake: periksa hello lawan, lalu turunkan kunci sesi.

    Mengembalikan (Session, kunci identitas lawan) atau melempar ProtocolError.
    verify=False adalah "mode tidak aman" untuk demo serangan: pencocokan
    contacts/ dan verifikasi ECDSA dilewati, tetapi titik tetap divalidasi.
    """
    peer = hello["from"]
    identity_pub, peer_ecdh_pub, ecdh_pub, peer_nonce = verify_hello(
        me, hello, contacts, verify=verify, seen_hellos=seen_hellos
    )

    # Langkah 5: S = d·Q_lawan → HKDF → kunci AES-256 terpisah untuk tiap arah
    record = {"1. Key generation (kunci ECDH efemeral)": eph.record, "2. ECDH": [], "3. HKDF-SHA256": []}
    S = ecdh.shared_secret(eph.d, peer_ecdh_pub, record=record["2. ECDH"])
    # Pihak dengan nama lebih kecil (urutan abjad) menjadi A, supaya kedua pihak
    # menyusun info dengan urutan yang sama persis.
    mine = (me, P256.encode_point(eph.Q), eph.nonce)
    theirs = (peer, ecdh_pub, peer_nonce)
    (name_a, pub_a, nonce_a), (name_b, pub_b, nonce_b) = (mine, theirs) if me < peer else (theirs, mine)
    info = HKDF_LABEL + b"\x00" + name_a.encode() + b"\x00" + name_b.encode() + b"\x00" + pub_a + pub_b + nonce_a + nonce_b
    hkdf_record = record["3. HKDF-SHA256"]
    okm = hkdf(S.x.to_bytes(32, "big"), b"", info, 64, record=hkdf_record)
    key_a_to_b, key_b_to_a = okm[:32], okm[32:]
    send_key, recv_key = (key_a_to_b, key_b_to_a) if me < peer else (key_b_to_a, key_a_to_b)
    session_id = hashlib.sha256(b"session-id\x00" + info).hexdigest()[:SESSION_ID_HEX]
    record_step(hkdf_record, f"kunci AES {me} → {peer} (untuk mengirim)", send_key, private=True)
    record_step(hkdf_record, f"kunci AES {peer} → {me} (untuk menerima)", recv_key, private=True)
    if seen_hellos is not None:
        seen_hellos.add((peer, peer_nonce))
    return Session(me, peer, send_key, recv_key, record, session_id=session_id), identity_pub


# ---------------------------------------------------------------- pesan


def gcm_nonce(counter):
    """Nonce AES-GCM 12 byte = counter.

    Nonce tidak pernah berulang untuk kunci yang sama karena counter selalu
    naik dan setiap arah memakai kunci sendiri.
    """
    return counter.to_bytes(12, "big")


class Session:
    """Sesi terenkripsi hasil handshake dengan satu lawan bicara."""

    def __init__(self, me, peer, send_key, recv_key, record, session_id=DEFAULT_SESSION_ID):
        self.me = me
        self.peer = peer
        self.send_key = send_key
        self.recv_key = recv_key
        self.send_counter = 0  # counter pesan terakhir yang dikirim
        self.recv_counter = 0  # counter pesan terakhir yang diterima (anti-replay)
        self.record = record  # langkah keygen, ECDH, dan HKDF untuk panel prosedur
        self.session_id = session_id  # pengikat ACK ke transkrip sesi aktif
        self.pending_acks = set()  # msg_id yang dikirim di sesi ini dan belum di-ACK

    def encrypt(self, text, identity, msg_id=None):
        """Enkripsi lalu tandatangani satu pesan. Mengembalikan (paket, langkah)."""
        plaintext = text.encode()
        if not 1 <= len(plaintext) <= MAX_TEXT_BYTES:
            raise ProtocolError(f"Panjang pesan harus 1–{MAX_TEXT_BYTES} byte")
        if self.send_counter >= MAX_COUNTER:
            raise ProtocolError("Batas counter sesi tercapai, lakukan handshake ulang")
        self.send_counter += 1
        actual_msg_id = msg_id or secrets.token_hex(16)
        header = {"msg_id": actual_msg_id, "counter": self.send_counter}
        nonce = gcm_nonce(self.send_counter)
        sealed = AESGCM(self.send_key).encrypt(nonce, plaintext, canonical(header))  # ciphertext ‖ tag
        packet = {"type": "msg", "from": self.me, "to": self.peer, "header": header, "ciphertext": sealed.hex()}

        aes_steps, sign_steps = [], []
        record_step(aes_steps, f"kunci AES {self.me} → {self.peer}", self.send_key, private=True)
        record_step(aes_steps, "nonce = counter (12 byte)", nonce)
        record_step(aes_steps, "AAD = header (msg_id, counter)", canonical(header).decode())
        record_step(aes_steps, "plaintext", text)
        record_step(aes_steps, "ciphertext", sealed[:-TAG_BYTES])
        record_step(aes_steps, "tag autentikasi GCM (16 byte)", sealed[-TAG_BYTES:])
        packet["signature"] = sign_packet(packet, identity, record=sign_steps)
        self.pending_acks.add(actual_msg_id)
        return packet, {"4. AES-256-GCM (enkripsi)": aes_steps, "5. ECDSA sign (seluruh paket)": sign_steps}

    def decrypt(self, packet, peer_identity_pub, verify=True):
        """Verifikasi tanda tangan → tolak replay → dekripsi. Mengembalikan (teks, langkah)."""
        if (packet["from"], packet["to"]) != (self.peer, self.me):
            raise ProtocolError("Paket bukan untuk sesi ini")
        verify_steps, aes_steps = [], []
        if not verify:
            record_step(verify_steps, "verifikasi DILEWATI (mode tidak aman)", False)
        elif not verify_packet(packet, peer_identity_pub, record=verify_steps):
            raise ProtocolError("Tanda tangan ECDSA pesan TIDAK VALID, pesan ditolak")

        header = packet["header"]
        if header["counter"] <= self.recv_counter:
            raise ProtocolError(f"Replay terdeteksi: counter {header['counter']} sudah pernah dipakai, pesan ditolak")
        nonce = gcm_nonce(header["counter"])
        sealed = bytes.fromhex(packet["ciphertext"])
        try:
            plaintext = AESGCM(self.recv_key).decrypt(nonce, sealed, canonical(header))
        except InvalidTag:
            raise ProtocolError("Tag AES-GCM tidak cocok: ciphertext/header telah diubah atau kunci sesinya berbeda, pesan ditolak") from None
        record_step(aes_steps, f"counter {header['counter']} > counter terakhir {self.recv_counter} (bukan replay)", True)
        self.recv_counter = header["counter"]
        text = plaintext.decode("utf-8", errors="replace")

        record_step(aes_steps, f"kunci AES {self.peer} → {self.me}", self.recv_key, private=True)
        record_step(aes_steps, "nonce = counter (12 byte)", nonce)
        record_step(aes_steps, "AAD = header (msg_id, counter)", canonical(header).decode())
        record_step(aes_steps, "ciphertext", sealed[:-TAG_BYTES])
        record_step(aes_steps, "tag autentikasi GCM (cocok)", sealed[-TAG_BYTES:])
        record_step(aes_steps, "plaintext", text)
        return text, {"4. ECDSA verify (seluruh paket)": verify_steps, "5. AES-256-GCM (dekripsi)": aes_steps}

    def make_ack(self, identity, msg_id):
        """Buat ACK bertanda tangan yang terikat pada sesi aktif ini."""
        return make_ack(identity, self.peer, msg_id, session_id=self.session_id)

    def check_ack(self, ack, peer_identity_pub, verify=True):
        """Verifikasi ACK terikat sesi ini dan pastikan msg_id memang menunggu ACK."""
        msg_id = check_ack(
            ack,
            peer_identity_pub,
            verify=verify,
            expected_session_id=self.session_id,
            expected_from=self.peer,
            expected_to=self.me,
        )
        if msg_id not in self.pending_acks:
            raise ProtocolError("ACK untuk msg_id yang tidak dikenal atau sudah diakui di sesi ini")
        self.pending_acks.remove(msg_id)
        return msg_id


def make_ack(identity, to, msg_id, session_id=DEFAULT_SESSION_ID):
    """ACK bertanda tangan: bukti dari penerima bahwa pesan msg_id berhasil didekripsi pada sesi ini."""
    ack = {"type": "ack", "from": identity.name, "to": to, "msg_id": msg_id, "session_id": session_id}
    ack["signature"] = sign_packet(ack, identity)
    return ack


def check_ack(ack, peer_identity_pub, verify=True, expected_session_id=None, expected_from=None, expected_to=None):
    """Verifikasi ACK dari lawan. Mengembalikan msg_id yang di-ACK."""
    if expected_from is not None and ack["from"] != expected_from:
        raise ProtocolError("ACK bukan dari lawan bicara sesi ini")
    if expected_to is not None and ack["to"] != expected_to:
        raise ProtocolError("ACK bukan ditujukan untuk saya")
    if expected_session_id is not None and ack["session_id"] != expected_session_id:
        raise ProtocolError("ACK bukan untuk sesi aktif")
    if verify and not verify_packet(ack, peer_identity_pub):
        raise ProtocolError("Tanda tangan ACK tidak valid")
    return ack["msg_id"]
