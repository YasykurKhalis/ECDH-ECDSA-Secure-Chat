"""Kunci identitas ECDSA jangka panjang dan daftar kontak.

- keys/<nama>.key     : kunci privat d (hex), hanya dibaca client pemiliknya
- contacts/<nama>.pub : kunci publik Q = d·G (hex, format 0x04 ‖ x ‖ y)

Kunci di contacts/ dianggap sudah ditukar lewat jalur aman di luar aplikasi,
misalnya bertemu langsung lalu mencocokkan fingerprint. Folder dibaca relatif
terhadap direktori kerja, jadi jalankan program dari folder proyek.
"""

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from ecc import ecdh
from ecc.curve import P256, Point

KEYS_DIR = Path("keys")
CONTACTS_DIR = Path("contacts")
NAME_PATTERN = re.compile(r"[a-z0-9_-]{1,32}")


@dataclass(frozen=True)
class Identity:
    """Kunci identitas milik satu pengguna."""

    name: str
    d: int  # kunci privat ECDSA
    Q: Point  # kunci publik ECDSA = d·G


def valid_name(name):
    """Nama pengguna: 1–32 karakter a-z, 0-9, _ atau -. Juga dipakai sebagai nama file."""
    if not NAME_PATTERN.fullmatch(name):
        raise ValueError(f"nama tidak sah: {name!r}")
    return name


def create_identity(name):
    """Buat kunci identitas baru dan simpan ke keys/ dan contacts/.

    Melempar FileExistsError jika kunci untuk nama ini sudah ada.
    """
    valid_name(name)
    KEYS_DIR.mkdir(exist_ok=True)
    CONTACTS_DIR.mkdir(exist_ok=True)
    key_path = KEYS_DIR / f"{name}.key"
    key_path.touch(mode=0o600, exist_ok=False)  # izin 600: hanya pemilik yang bisa membaca
    d, Q = ecdh.generate_keypair()
    key_path.write_text(f"{d:064x}\n")
    (CONTACTS_DIR / f"{name}.pub").write_text(P256.encode_point(Q).hex() + "\n")
    return Identity(name, d, Q)


def load_identity(name):
    """Baca keys/<nama>.key; kunci publik dihitung ulang sebagai Q = d·G."""
    valid_name(name)
    d = int((KEYS_DIR / f"{name}.key").read_text().strip(), 16)
    if not (1 <= d < P256.n):
        raise ValueError("kunci privat di file berada di luar rentang [1, n−1]")
    return Identity(name, d, P256.multiply(d, P256.G))


def load_contacts():
    """Baca semua contacts/*.pub menjadi {nama: kunci publik}. Titik divalidasi saat decode."""
    contacts = {}
    for path in sorted(CONTACTS_DIR.glob("*.pub")):
        valid_name(path.stem)
        Q = P256.decode_point(bytes.fromhex(path.read_text().strip()))
        ecdh.validate_public_key(Q)
        contacts[path.stem] = Q
    return contacts


def fingerprint(Q):
    """SHA-256 dari kunci publik, dikelompokkan per 4 digit hex agar mudah dicocokkan."""
    digest = hashlib.sha256(P256.encode_point(Q)).hexdigest().upper()
    return " ".join(digest[i : i + 4] for i in range(0, len(digest), 4))
