"""Serangan replay: penyerang merekam paket sah lalu mengirimkannya ulang.

    python attacks/replay.py

Paket yang dikirim ulang masih punya tanda tangan dan tag GCM yang sah, jadi
pertahanannya adalah counter yang harus selalu naik, ditambah kunci sesi baru
di setiap handshake.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # agar ecc/ dan chat/ ditemukan

from attacks.common import USER1, conclude, expect_rejected, green, handshake, show, step, title


def main():
    title(
        "Serangan replay: mengirim ulang paket lama",
        ['Contoh: penyerang mengulang pesan "Transfer 100 ribu" agar user2 mentransfer dua kali.'],
    )

    step(1, "Handshake user1 ↔ user2 (terverifikasi ECDSA)")
    session_a, session_b = handshake()
    show("status", green("sesi aman terbentuk ✓"))

    step(2, "user1 mengirim pesan pertama, penyerang diam-diam merekamnya")
    recorded, _ = session_a.encrypt("Transfer 100 ribu ke User2", USER1)
    text, _ = session_b.decrypt(recorded, USER1.Q)
    show(f"counter {recorded['header']['counter']}", green(f'user2 menerima "{text}" ✓'))

    step(3, "Penyerang mengirim ulang paket yang sama persis (tanda tangan & tag masih sah)")
    results = [expect_rejected("user2", lambda: session_b.decrypt(recorded, USER1.Q))]

    step(4, "user1 mengirim pesan baru, lalu penyerang mencoba replay lagi")
    newer, _ = session_a.encrypt("Oke, makasih", USER1)
    text, _ = session_b.decrypt(newer, USER1.Q)
    show(f"counter {newer['header']['counter']}", green(f'user2 menerima "{text}" ✓'))
    results.append(expect_rejected("replay counter 1", lambda: session_b.decrypt(recorded, USER1.Q)))
    results.append(expect_rejected("replay counter 2", lambda: session_b.decrypt(newer, USER1.Q)))

    step(5, "Sesi baru (handshake ulang → kunci baru), penyerang memutar paket sesi lama")
    _, new_session_b = handshake()
    show("counter sesi baru", "mulai lagi dari 0, jadi counter 1 lolos pemeriksaan counter…")
    results.append(expect_rejected("user2 (sesi baru)", lambda: new_session_b.decrypt(recorded, USER1.Q)))

    conclude(
        all(results),
        "counter yang selalu naik menolak replay dalam satu sesi; kunci sesi baru menolak paket dari sesi lama.",
    )


if __name__ == "__main__":
    main()
