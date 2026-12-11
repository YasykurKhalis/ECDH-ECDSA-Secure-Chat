"""Implementasi Elliptic Curve Cryptography buatan sendiri (pure Python).

- curve.py : aritmetika titik pada kurva y² = x³ + a·x + b (mod p)
- ecdh.py  : pembangkitan kunci dan pertukaran kunci ECDH
- ecdsa.py : tanda tangan digital ECDSA dengan nonce deterministik RFC 6979
- kdf.py   : HKDF-SHA256 untuk menurunkan kunci AES dari rahasia ECDH
"""
