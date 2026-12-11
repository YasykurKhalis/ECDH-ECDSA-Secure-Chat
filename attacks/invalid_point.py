"""Serangan titik tidak valid: public key ECDH yang bukan titik sah di kurva.

    python attacks/invalid_point.py

Jika titik seperti ini diterima, d·Q dihitung di luar grup P-256 (di kurva lain
atau di subgrup kecil) dan hasilnya bisa membocorkan kunci privat d
(invalid-curve / small-subgroup attack). Pertahanannya: validasi titik.
"""

import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # agar ecc/ dan chat/ ditemukan

from attacks.common import USER1, CONTACTS, conclude, expect_rejected, show, step, title
from chat import protocol
from ecc import ecdh
from ecc.curve import INFINITY, P256, TOY, Point


def main():
    title(
        "Serangan titik tidak valid (invalid point)",
        ["Penyerang atau lawan jahat mengirim public key ECDH yang bukan titik sah di P-256."],
    )
    _, Q = ecdh.generate_keypair()
    valid = P256.encode_point(Q)
    off_curve = bytearray(valid)
    off_curve[-1] ^= 1

    step(1, "Bytes titik yang dirusak (diperiksa P256.decode_point)")
    cases = [
        ("y diubah 1 bit", bytes(off_curve)),
        ("koordinat ≥ p", b"\x04" + b"\xff" * 64),
        ("prefix 0x05, bukan 0x04", b"\x05" + valid[1:]),
        ("panjang 64 byte, bukan 65", valid[:-1]),
    ]
    results = [expect_rejected(label, lambda data=data: P256.decode_point(data)) for label, data in cases]

    step(2, "Titik di tak hingga O")
    results.append(expect_rejected("validate_public_key(O)", lambda: ecdh.validate_public_key(INFINITY)))

    step(3, "Lewat protokol: hello dengan tanda tangan SAH, tetapi ecdh_pub di luar kurva")
    bad_point = Point(P256.G.x, (P256.G.y + 1) % P256.p)
    hello = protocol.make_hello(USER1, "user2", protocol.Ephemeral(1, bad_point, secrets.token_bytes(16)))
    for verify in (True, False):
        label = "user2 (verifikasi aktif)" if verify else "user2 (mode tidak aman)"
        user2_eph = protocol.new_ephemeral()
        results.append(expect_rejected(label, lambda: protocol.accept_hello("user2", user2_eph, hello, CONTACTS, verify=verify)))

    step(4, "Mengapa berbahaya? Small-subgroup di kurva mainan y² = x³ + 2x + 3 mod 97")
    print("      Titik (30, 0) ada di kurva, tetapi berorde 2. Tanpa validasi, korban menghitung d·(30, 0):")
    for d in range(1, 5):
        R = TOY.multiply(d, Point(30, 0))
        show(f"d = {d}", f"d·(30, 0) = {'O' if R is INFINITY else f'({R.x}, {R.y})'}")
    print("      Hasilnya hanya O (d genap) atau (30, 0) (d ganjil): penyerang tahu d mod 2.")
    print("      Dengan beberapa titik berorde kecil, potongan-potongan ini bisa digabung (CRT) menjadi d.")
    results.append(expect_rejected("validasi (30, 0)", lambda: ecdh.validate_public_key(Point(30, 0), TOY)))

    conclude(all(results), "semua titik tidak valid ditolak sebelum dipakai untuk ECDH, bahkan dalam mode tidak aman.")


if __name__ == "__main__":
    main()
