"""Serangan Man-in-the-Middle: relay jahat mengganti public key ECDH di handshake.

    python attacks/mitm.py

Memakai penyerang yang sama dengan `relay.py --mitm` (chat/mitm.py).
Hasil yang diharapkan: serangan GAGAL bila verifikasi ECDSA aktif (kedua
varian), dan BERHASIL bila verifikasi dimatikan (mode tidak aman).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # agar ecc/ dan chat/ ditemukan

from attacks.common import USER1, USER2, CONTACTS, conclude, expect_rejected, green, red, show, short, step, title
from chat import protocol
from chat.identity import fingerprint
from chat.mitm import VARIANTS, MitmAttacker


def intercepted_handshake(variant):
    """user1 dan user2 saling mengirim hello, tetapi keduanya dicegat penyerang."""
    attacker = MitmAttacker(variant)
    eph_a, eph_b = protocol.new_ephemeral(), protocol.new_ephemeral()
    to_user2 = attacker.intercept_hello(protocol.make_hello(USER1, "user2", eph_a))
    to_user1 = attacker.intercept_hello(protocol.make_hello(USER2, "user1", eph_b))
    return attacker, (eph_a, to_user1), (eph_b, to_user2)


def main():
    title(
        "Serangan Man-in-the-Middle (MITM) pada handshake ECDH",
        [
            "Relay jahat mengganti public key ECDH di hello user1 dan user2 dengan kunci miliknya.",
            "Jika berhasil, user1 dan user2 masing-masing berbagi kunci dengan penyerang, bukan satu sama lain.",
            f"Fingerprint asli  user1: {fingerprint(USER1.Q)}",
            f"                  user2: {fingerprint(USER2.Q)}",
        ],
    )

    results = []
    for number, variant in enumerate(VARIANTS, start=1):
        step(number, f"Verifikasi ECDSA AKTIF, {VARIANTS[variant]}")
        _, (eph_a, to_user1), (eph_b, to_user2) = intercepted_handshake(variant)
        results.append(expect_rejected("user2 memeriksa hello user1", lambda: protocol.accept_hello("user2", eph_b, to_user2, CONTACTS)))
        results.append(expect_rejected("user1 memeriksa hello user2", lambda: protocol.accept_hello("user1", eph_a, to_user1, CONTACTS)))

    step(3, "Verifikasi ECDSA DIMATIKAN (mode tidak aman), varian a")
    attacker, (eph_a, to_user1), (eph_b, to_user2) = intercepted_handshake("keep-sig")
    session_a, _ = protocol.accept_hello("user1", eph_a, to_user1, CONTACTS, verify=False)
    session_b, _ = protocol.accept_hello("user2", eph_b, to_user2, CONTACTS, verify=False)
    print(f"      {'user1 & user2 menerima hello':<28}: {red('DITERIMA ✗')}  (tidak ada yang memeriksa tanda tangan)")
    keys_differ = session_a.send_key != session_b.recv_key
    show("kunci kirim user1", short(session_a.send_key))
    show("kunci terima user2", short(session_b.recv_key) + ("  ← berbeda: masing-masing berbagi kunci dengan penyerang" if keys_differ else ""))

    original = "User2, tolong transfer 1 juta ke rekening 123-456"
    packet, _ = session_a.encrypt(original, USER1)
    show("user1 mengirim", f'"{original}"')
    stolen = attacker.decrypt(packet)
    show("penyerang membaca", red(f'"{stolen}"'))
    modified = stolen.replace("123-456", "999-000")
    received, _ = session_b.decrypt(attacker.reencrypt(packet, modified), None, verify=False)
    show("user2 menerima", red(f'"{received}"') + "  ← sudah diubah penyerang")
    attack_succeeded = keys_differ and stolen == original and received == modified

    conclude(
        all(results) and attack_succeeded,
        "dengan verifikasi ECDSA kedua varian MITM ditolak; tanpa verifikasi penyerang bisa membaca dan mengubah pesan.",
    )


if __name__ == "__main__":
    main()
