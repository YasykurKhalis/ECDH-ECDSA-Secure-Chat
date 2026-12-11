"""Buat kunci identitas ECDSA jangka panjang (P-256) untuk setiap pengguna.

    python keygen.py user1 user2

Hasilnya keys/<nama>.key (kunci privat, rahasia) dan contacts/<nama>.pub
(kunci publik). Di dunia nyata contacts/ diisi lewat jalur aman di luar
aplikasi, misalnya bertemu langsung lalu mencocokkan fingerprint.
"""

import argparse

from chat.identity import create_identity, fingerprint, valid_name


def main():
    parser = argparse.ArgumentParser(description="Buat kunci identitas ECDSA (P-256).")
    parser.add_argument("names", nargs="+", type=valid_name, help="nama pengguna, misalnya: user1 user2")
    for name in parser.parse_args().names:
        try:
            identity = create_identity(name)
        except FileExistsError:
            print(f"{name}: kunci sudah ada di keys/{name}.key, dilewati")
            continue
        print(f"{name}: dibuat keys/{name}.key dan contacts/{name}.pub")
        print(f"    fingerprint: {fingerprint(identity.Q)}")


if __name__ == "__main__":
    main()
