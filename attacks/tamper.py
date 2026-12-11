"""Serangan tamper: penyerang membalik 1 bit ciphertext di tengah jalan.

    python attacks/tamper.py

Pesan dilindungi dua lapis: tanda tangan ECDSA atas seluruh paket dan tag
autentikasi AES-GCM. Script ini menunjukkan keduanya menolak paket yang diubah.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # agar ecc/ dan chat/ ditemukan

from attacks.common import USER1, conclude, expect_rejected, green, handshake, show, short, step, title


def main():
    title(
        "Serangan tamper: mengubah 1 bit ciphertext",
        ["Penyerang di jaringan membalik satu bit ciphertext, berharap user2 menerima pesan yang berubah."],
    )

    step(1, "Handshake user1 ↔ user2 (terverifikasi ECDSA)")
    session_a, session_b = handshake()
    show("status", green("sesi aman terbentuk ✓"))

    message = "Transfer 100 ribu ke User2"
    step(2, f'user1 mengirim "{message}"')
    packet, _ = session_a.encrypt(message, USER1)
    original = bytes.fromhex(packet["ciphertext"])
    show("ciphertext ‖ tag", short(original))

    step(3, "Penyerang membalik bit terakhir dari byte pertama ciphertext")
    tampered = bytearray(original)
    tampered[0] ^= 0x01
    forged = dict(packet, ciphertext=tampered.hex())
    show("byte ke-0 sebelum → sesudah", f"{original[0]:08b} → {tampered[0]:08b}")
    show("ciphertext diubah", short(bytes(tampered)))

    step(4, "user2 menerima paket yang diubah (verifikasi ECDSA aktif)")
    by_ecdsa = expect_rejected("tanda tangan ECDSA", lambda: session_b.decrypt(forged, USER1.Q))

    step(5, "Seandainya verifikasi ECDSA dimatikan, masih ada lapis kedua")
    by_gcm = expect_rejected("tag AES-GCM", lambda: session_b.decrypt(forged, USER1.Q, verify=False))

    step(6, "Paket asli yang tidak diubah tetap diterima")
    text, _ = session_b.decrypt(packet, USER1.Q)
    show("user2 menerima", green(f'"{text}" ✓'))

    conclude(
        by_ecdsa and by_gcm and text == message,
        "perubahan 1 bit pun terdeteksi, oleh tanda tangan ECDSA maupun tag AES-GCM.",
    )


if __name__ == "__main__":
    main()
