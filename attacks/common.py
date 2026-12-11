"""Alat bantu bersama script di attacks/: tampilan output dan handshake di memori.

Setiap script menyimulasikan user1, user2, dan penyerang di satu proses tanpa
jaringan, memakai modul protokol yang sama dengan aplikasi (chat/protocol.py).
Exit code 0 berarti hasil serangan sesuai harapan (pertahanan bekerja).
"""

import os
import sys

from chat import protocol
from chat.identity import Identity
from chat.protocol import ProtocolError
from ecc import ecdh

# Warna ANSI hanya saat output ke terminal; set NO_COLOR=1 untuk mematikannya.
USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ


def paint(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def green(text):
    return paint(text, "1;32")


def red(text):
    return paint(text, "1;31")


def bold(text):
    return paint(text, "1")


def title(text, explanation):
    print()
    print(bold(f"=== {text} ==="))
    for line in explanation:
        print(f"    {line}")


def step(number, text):
    print()
    print(bold(f"[{number}] {text}"))


def show(label, value):
    print(f"      {label:<28}: {value}")


def short(value):
    """Ringkas angka atau bytes panjang menjadi 0x1a2b3c4d…9e8f7a6b."""
    text = value.hex() if isinstance(value, bytes) else hex(value) if isinstance(value, int) else str(value)
    return text if len(text) <= 26 else f"{text[:14]}…{text[-8:]}"


def expect_rejected(label, action):
    """Jalankan `action`; berhasil ditangkal jika ProtocolError/ValueError dilempar."""
    try:
        action()
    except (ProtocolError, ValueError) as error:
        print(f"      {label:<28}: {green('DITOLAK ✓')}  {error}")
        return True
    print(f"      {label:<28}: {red('DITERIMA ✗')}")
    return False


def conclude(success, text):
    print()
    print(bold("KESIMPULAN: ") + (green(text) if success else red("hasil tidak sesuai harapan!")))
    print()
    sys.exit(0 if success else 1)


def new_identity(name):
    return Identity(name, *ecdh.generate_keypair())


USER1 = new_identity("user1")
USER2 = new_identity("user2")
CONTACTS = {"user1": USER1.Q, "user2": USER2.Q}  # dianggap sudah ditukar lewat jalur aman


def handshake():
    """Handshake lengkap user1 ↔ user2 dengan verifikasi ECDSA. Mengembalikan (sesi user1, sesi user2)."""
    eph_a, eph_b = protocol.new_ephemeral(), protocol.new_ephemeral()
    session_a, _ = protocol.accept_hello("user1", eph_a, protocol.make_hello(USER2, "user1", eph_b), CONTACTS)
    session_b, _ = protocol.accept_hello("user2", eph_b, protocol.make_hello(USER1, "user2", eph_a), CONTACTS)
    return session_a, session_b
