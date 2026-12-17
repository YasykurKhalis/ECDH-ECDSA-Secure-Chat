"""Penyerang Man-in-the-Middle (dipakai relay.py --mitm dan attacks/mitm.py).

Penyerang berada di relay, jadi ia bisa membaca, mengganti, dan menahan paket.
Serangannya: public key ECDH di setiap hello diganti dengan kunci milik
penyerang. Kalau korban menerimanya, user1 tanpa sadar membuat sesi dengan
penyerang (bukan dengan user2), begitu pula user2. Penyerang lalu bisa mendekripsi
pesan dari satu sisi, membaca atau mengubahnya, dan mengenkripsi ulang untuk
sisi lain.

Pertahanannya adalah tanda tangan ECDSA pada hello:
- varian keep-sig: tanda tangan asli dibiarkan → tidak cocok dengan kunci ECDH baru;
- varian resign: hello ditandatangani ulang dengan kunci identitas palsu →
  kunci identitasnya tidak cocok dengan contacts/ (fingerprint berbeda).
Serangan hanya berhasil jika korban mematikan verifikasi ECDSA (mode tidak aman).
"""

from ecc import ecdh
from ecc.curve import P256

from . import protocol
from .identity import Identity
from .protocol import ProtocolError

VARIANTS = {
    "keep-sig": "varian a: kunci ECDH diganti, tanda tangan asli dibiarkan",
    "resign": "varian b: kunci ECDH diganti, lalu ditandatangani ulang dengan kunci identitas palsu",
}


class MitmAttacker:
    def __init__(self, variant):
        self.variant = variant
        self.description = VARIANTS[variant]
        self.fake_key = ecdh.generate_keypair()  # (d, Q) kunci identitas palsu untuk varian resign
        self.real_hello = {}  # nama korban → hello asli terakhir darinya
        self.fake_eph = {}  # nama yang ditiru penyerang → Ephemeral palsu milik penyerang
        self.sessions = {}  # nama korban → Session penyerang dengan korban tersebut

    def fake_identity(self, name):
        """Identitas palsu: memakai nama korban, tetapi kunci milik penyerang."""
        return Identity(name, *self.fake_key)

    def intercept_hello(self, hello):
        """Ganti public key ECDH di hello dengan kunci penyerang; kembalikan hello palsu."""
        sender, receiver = hello["from"], hello["to"]
        self.real_hello[sender] = hello
        attacker = protocol.new_ephemeral()
        # Penyerang meniru `sender` di hadapan `receiver`; nonce asli tetap dipakai
        self.fake_eph[sender] = protocol.Ephemeral(attacker.d, attacker.Q, bytes.fromhex(hello["nonce"]))
        if self.variant == "resign":
            forged = protocol.make_hello(self.fake_identity(sender), receiver, self.fake_eph[sender])
        else:
            forged = dict(hello, ecdh_pub=P256.encode_point(attacker.Q).hex())
        self._derive_sessions()
        return forged

    def _derive_sessions(self):
        """Hitung sesi penyerang dengan setiap korban yang hello-nya sudah dicegat.

        Dengan user1, penyerang berperan sebagai user2: kunci efemeralnya adalah
        kunci palsu yang dikirim ke user1 atas nama user2, dan sebaliknya.
        """
        for victim, hello in self.real_hello.items():
            impersonated = hello["to"]
            eph = self.fake_eph.get(impersonated)
            if eph is not None:
                self.sessions[victim], _ = protocol.accept_hello(impersonated, eph, hello, {}, verify=False)

    def decrypt(self, packet):
        """Baca pesan korban. Mengembalikan plaintext, atau None jika gagal (korban tidak tertipu)."""
        session = self.sessions.get(packet["from"])
        if session is None:
            return None
        try:
            text, _ = session.decrypt(packet, None, verify=False)
        except ProtocolError:
            return None
        return text

    def reencrypt(self, packet, text):
        """Enkripsi ulang `text` (mungkin sudah diubah) untuk penerima asli."""
        session = self.sessions.get(packet["to"])
        if session is None:
            raise ProtocolError(f"Penyerang belum punya sesi dengan {packet['to']}")
        sender = self.fake_identity(packet["from"])
        forged, _ = session.encrypt(text, sender, msg_id=packet["header"]["msg_id"])
        if self.variant == "keep-sig":
            forged["signature"] = packet["signature"]  # tanda tangan asli, kini tidak cocok lagi
        return forged

    def intercept_ack(self, packet):
        """Sesuaikan session_id ACK agar cocok dengan sesi penyerang bersama penerima ACK."""
        session = self.sessions.get(packet["to"])
        if session is None:
            return packet
        forged = protocol.make_ack(
            self.fake_identity(packet["from"]), packet["to"], packet["msg_id"], session_id=session.session_id
        )
        if self.variant == "keep-sig":
            forged["signature"] = packet["signature"]
        return forged
