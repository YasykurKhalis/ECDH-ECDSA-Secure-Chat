"""Benchmark: modul ECC buatan sendiri (pure Python) vs library `cryptography` (OpenSSL).

    python benchmark.py                  # ±1 detik per operasi per implementasi
    python benchmark.py --seconds 0.1    # cepat, untuk mencoba

Mengukur rata-rata waktu key generation, ECDH, ECDSA sign, dan ECDSA verify di
P-256, lalu menyimpan tabel ke results/benchmark.csv dan grafik ke
results/benchmark.png. Kunci disiapkan di luar pengukuran, dan kedua
implementasi memakai kunci serta pesan yang sama.
"""

import argparse
import csv
import platform
import time
from pathlib import Path

import cryptography
import matplotlib

matplotlib.use("Agg")  # render langsung ke file, tidak butuh layar
import matplotlib.pyplot as plt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from matplotlib.ticker import FuncFormatter

from ecc import ecdh, ecdsa
from ecc.curve import P256

RESULTS_DIR = Path("results")
MESSAGE = b"Halo User2, pesan ini dipakai untuk benchmark."

# Warna grafik: dua warna kategorikal yang lolos uji buta warna, tinta teks netral
COLOR_OURS = "#2a78d6"
COLOR_LIBRARY = "#eb6834"
SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK_SECONDARY = "#52514e"
INK_MUTED = "#898781"
GRIDLINE = "#e1e0d9"
BASELINE = "#c3c2b7"


def operations():
    """Daftar (nama operasi, fungsi modul kita, fungsi library), memakai kunci yang sama."""
    d_a, Q_a = ecdh.generate_keypair()
    _, Q_b = ecdh.generate_keypair()
    lib_a = ec.derive_private_key(d_a, ec.SECP256R1())
    lib_Q_a = lib_a.public_key()
    lib_Q_b = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), P256.encode_point(Q_b))
    algorithm = ec.ECDSA(hashes.SHA256())
    signature = ecdsa.sign(d_a, MESSAGE)
    lib_signature = lib_a.sign(MESSAGE, algorithm)

    # Pastikan yang diukur memang perhitungan yang setara dan berhasil
    assert ecdh.shared_secret(d_a, Q_b).x.to_bytes(32, "big") == lib_a.exchange(ec.ECDH(), lib_Q_b)
    assert ecdsa.verify(Q_a, MESSAGE, signature)
    lib_Q_a.verify(lib_signature, MESSAGE, algorithm)  # melempar InvalidSignature jika tidak valid

    return [
        ("Key generation", ecdh.generate_keypair, lambda: ec.generate_private_key(ec.SECP256R1())),
        ("ECDH", lambda: ecdh.shared_secret(d_a, Q_b), lambda: lib_a.exchange(ec.ECDH(), lib_Q_b)),
        ("ECDSA sign", lambda: ecdsa.sign(d_a, MESSAGE), lambda: lib_a.sign(MESSAGE, algorithm)),
        (
            "ECDSA verify",
            lambda: ecdsa.verify(Q_a, MESSAGE, signature),
            lambda: lib_Q_a.verify(lib_signature, MESSAGE, algorithm),
        ),
    ]


def measure(operation, seconds):
    """Ulangi `operation` selama ±`seconds` detik. Mengembalikan (rata-rata ms, jumlah iterasi)."""
    operation()  # pemanasan, tidak ikut diukur
    count = 0
    start = time.perf_counter()
    while True:
        operation()
        count += 1
        elapsed = time.perf_counter() - start
        if elapsed >= seconds:
            return elapsed / count * 1000, count


def run(seconds):
    print(f"{'Operasi':<16}{'ecc/ kita (ms)':>16}{'cryptography (ms)':>20}{'lebih lambat':>15}")
    rows = []
    for name, ours, library in operations():
        ours_ms, ours_count = measure(ours, seconds)
        library_ms, library_count = measure(library, seconds)
        slower = ours_ms / library_ms
        print(f"{name:<16}{ours_ms:>16.3f}{library_ms:>20.4f}{slower:>14.0f}×", flush=True)
        rows.append(
            {
                "operasi": name,
                "ecc_kita_ms": round(ours_ms, 6),
                "cryptography_ms": round(library_ms, 6),
                "kali_lebih_lambat": round(slower, 1),
                "iterasi_ecc_kita": ours_count,
                "iterasi_cryptography": library_count,
            }
        )
    return rows


def save_csv(rows, path):
    with path.open("w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def format_ms(value):
    return f"{value:.3g} ms"


def plot(rows, seconds, path):
    """Dumbbell di sumbu log: satu baris per operasi, titik kiri = library, titik kanan = modul kita.
    Di skala log, jarak kedua titik sebanding dengan rasio "berapa kali lebih lambat"."""
    y = list(range(len(rows)))[::-1]  # operasi pertama di paling atas
    ours = [row["ecc_kita_ms"] for row in rows]
    library = [row["cryptography_ms"] for row in rows]

    fig, ax = plt.subplots(figsize=(9, 4.8), dpi=200)
    fig.patch.set_facecolor(SURFACE)
    ax.set_facecolor(SURFACE)

    for yi, row, mine, theirs in zip(y, rows, ours, library):
        ax.plot([theirs, mine], [yi, yi], color=BASELINE, linewidth=1.6, solid_capstyle="round", zorder=1)
        middle = (mine * theirs) ** 0.5  # titik tengah di skala log
        ax.text(middle, yi + 0.17, f"{row['kali_lebih_lambat']:.0f}× lebih lambat", ha="center", va="bottom",
                color=INK, fontsize=9, fontweight="bold")
        ax.text(theirs / 1.35, yi, format_ms(theirs), ha="right", va="center", color=INK_SECONDARY, fontsize=8.5)
        ax.text(mine * 1.35, yi, format_ms(mine), ha="left", va="center", color=INK_SECONDARY, fontsize=8.5)
    dots = {"s": 70, "edgecolors": SURFACE, "linewidths": 1.5, "zorder": 2}
    ax.scatter(library, y, color=COLOR_LIBRARY, label="library cryptography (OpenSSL)", **dots)
    ax.scatter(ours, y, color=COLOR_OURS, label="ecc/ buatan sendiri (pure Python)", **dots)

    ax.set_xscale("log")
    low, high = min(library), max(ours)
    ax.set_xlim(low / 15, high * 15)  # ruang untuk label di kedua ujung
    ax.set_ylim(-0.6, len(rows) - 0.35)
    ax.set_yticks(y, [row["operasi"] for row in rows], fontsize=10, color=INK)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:g}"))
    ax.set_xlabel("waktu per operasi (milidetik, skala log)", color=INK_SECONDARY, fontsize=9)
    ax.tick_params(axis="x", which="both", colors=INK_MUTED, labelsize=8.5)
    ax.tick_params(axis="y", length=0)
    ax.grid(axis="x", which="major", color=GRIDLINE, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(BASELINE)

    fig.text(0.02, 0.94, "Waktu per operasi ECC di kurva P-256", fontsize=13, fontweight="bold", color=INK)
    fig.text(0.02, 0.895, "Makin ke kiri makin cepat. Jarak antara dua titik menunjukkan berapa kali lebih lambat.",
             fontsize=9.5, color=INK_SECONDARY)
    fig.legend(loc="upper left", bbox_to_anchor=(0.012, 0.875), ncols=2, frameon=False, fontsize=9,
               labelcolor=INK, handletextpad=0.2, columnspacing=1.6)
    footnote = (f"Rata-rata dari pengulangan ±{seconds:g} detik per operasi · Python {platform.python_version()} · "
                f"cryptography {cryptography.__version__} · {platform.system()} {platform.machine()}")
    fig.text(0.02, 0.025, footnote, fontsize=7.5, color=INK_MUTED)
    fig.subplots_adjust(left=0.15, right=0.97, top=0.79, bottom=0.18)
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description="Benchmark modul ECC sendiri vs library cryptography.")
    parser.add_argument("--seconds", type=float, default=1.0, help="lama pengukuran per operasi (detik)")
    args = parser.parse_args()
    if args.seconds <= 0:
        parser.error("--seconds harus lebih besar dari 0")

    rows = run(args.seconds)
    RESULTS_DIR.mkdir(exist_ok=True)
    save_csv(rows, RESULTS_DIR / "benchmark.csv")
    plot(rows, args.seconds, RESULTS_DIR / "benchmark.png")
    print(f"\nTersimpan: {RESULTS_DIR / 'benchmark.csv'} dan {RESULTS_DIR / 'benchmark.png'}")


if __name__ == "__main__":
    main()
