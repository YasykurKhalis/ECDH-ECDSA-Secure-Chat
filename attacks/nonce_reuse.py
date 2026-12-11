"""Serangan nonce reuse pada ECDSA: k yang sama untuk dua pesan membocorkan kunci privat.

    python attacks/nonce_reuse.py

Dari s = k⁻¹·(z + r·d) mod n untuk dua pesan dengan k (dan r) yang sama:
    s1 − s2 = k⁻¹·(z1 − z2)   →   k = (z1 − z2) / (s1 − s2) mod n
    s1·k = z1 + r·d            →   d = (s1·k − z1) / r mod n
RFC 6979 mencegahnya karena k diturunkan dari d dan hash pesan: pesan berbeda
selalu mendapat k berbeda.
"""

import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # agar ecc/ dan chat/ ditemukan

from attacks.common import conclude, green, red, show, short, step, title
from ecc import ecdh, ecdsa
from ecc.curve import P256, inverse_mod

N = P256.n


def recover_private_key(z1, z2, signature1, signature2):
    """Rumus serangan: asumsikan kedua tanda tangan memakai k yang sama."""
    (r, s1), (_, s2) = signature1, signature2
    k = (z1 - z2) * inverse_mod(s1 - s2, N) % N
    d = (s1 * k - z1) * inverse_mod(r, N) % N
    return k, d


def main():
    title(
        "Serangan nonce reuse pada ECDSA",
        [
            "Jika k yang sama dipakai untuk dua pesan berbeda, siapa pun bisa menghitung kunci privat d:",
            "k = (z1 − z2) / (s1 − s2) mod n,   d = (s1·k − z1) / r mod n",
        ],
    )
    d, Q = ecdh.generate_keypair()
    m1, m2 = b"Transfer 100 ribu ke User2", b"Transfer 5 juta ke User2"
    z1, z2 = ecdsa.hash_message(m1), ecdsa.hash_message(m2)

    step(1, "Kunci privat korban (rahasia, hanya untuk pembanding)")
    show("d", short(d))

    step(2, "Penanda tangan CEROBOH memakai k yang sama untuk dua pesan")
    k = secrets.randbelow(N - 1) + 1
    sig1, sig2 = ecdsa.sign_with_k(d, z1, k), ecdsa.sign_with_k(d, z2, k)
    show("pesan 1", f'"{m1.decode()}"')
    show("  (r, s1)", f"({short(sig1[0])}, {short(sig1[1])})")
    show("pesan 2", f'"{m2.decode()}"')
    show("  (r, s2)", f"({short(sig2[0])}, {short(sig2[1])})")
    show("r1 == r2 ?", red("YA, r sama berarti k dipakai ulang") if sig1[0] == sig2[0] else "tidak")

    step(3, "Penyerang menghitung k dan d hanya dari data publik (z, r, s)")
    k_found, d_found = recover_private_key(z1, z2, sig1, sig2)
    show("k = (z1 − z2)/(s1 − s2)", short(k_found) + ("  (sama dengan k asli)" if k_found == k else ""))
    show("d = (s1·k − z1)/r", short(d_found))
    show("d hasil serangan == d ?", red("YA, KUNCI PRIVAT BOCOR!") if d_found == d else "tidak")
    fake = b"Saya setuju transfer 50 juta"
    forged_ok = ecdsa.verify(Q, fake, ecdsa.sign(d_found, fake))
    show("tanda tangan palsu", red(f'"{fake.decode()}" lolos verifikasi') if forged_ok else "ditolak")
    leaked = d_found == d and forged_ok

    step(4, "Penanda tangan yang benar: sign() dengan k deterministik RFC 6979")
    sig1, sig2 = ecdsa.sign(d, m1), ecdsa.sign(d, m2)
    show("r pesan 1", short(sig1[0]))
    show("r pesan 2", short(sig2[0]) + ("  (berbeda → k berbeda)" if sig1[0] != sig2[0] else "  (SAMA!)"))
    _, d_wrong = recover_private_key(z1, z2, sig1, sig2)
    show("rumus yang sama memberi", short(d_wrong) + (green("  ≠ d, serangan GAGAL ✓") if d_wrong != d else red("  = d!")))
    repeated = ecdsa.sign(d, m1) == sig1
    show("pesan 1 ditandatangani lagi", "tanda tangan identik (z sama → k sama): tidak ada informasi baru" if repeated else "berbeda")
    defended = sig1[0] != sig2[0] and d_wrong != d and repeated

    conclude(
        leaked and defended,
        "k yang dipakai ulang membocorkan d; RFC 6979 memberi k unik per pesan sehingga serangan gagal.",
    )


if __name__ == "__main__":
    main()
