# Secure Chat ECDH + ECDSA

Chat dengan enkripsi end-to-end untuk Final Project mata kuliah Kriptografi (Elliptic Curve Cryptography).

- **Implementasi sendiri (pure Python) di `ecc/`:** aritmetika titik P-256, ECDH, ECDSA dengan nonce deterministik RFC 6979, dan HKDF.
- **Dari library `cryptography`:** hanya AES-256-GCM.

Demo berjalan di satu laptop dengan tiga tab browser: User1, User2, dan dashboard server. Dashboard menampilkan apa saja yang bisa dilihat relay.

## Fitur

- **Handshake terautentikasi.** Kunci ECDH efemeral ditandatangani dengan kunci identitas ECDSA, lalu dicocokkan dengan `contacts/`.
  - UI menampilkan fingerprint lawan dan status "Terverifikasi ECDSA ✓".
- **Pesan terenkripsi.** Setiap pesan dienkripsi AES-256-GCM dengan kunci terpisah per arah, lalu ditandatangani ECDSA.
  - Paket yang dikirim ulang (*replay*) ditolak lewat counter.
  - Penerima membalas dengan ACK bertanda tangan, sehingga pengirim melihat "Terkirim ✓".
- **Panel "Tampilkan prosedur ECC" di setiap pesan.** Panel ini menampilkan nilai-nilai sungguhan dari:
  - key generation, ECDH, dan HKDF;
  - AES-GCM;
  - ECDSA sign (z, k, R, r, s);
  - ECDSA verify (w, u1, u2, X, r == x(X) mod n).
  - Nilai privat disembunyikan dan angka panjang dipotong. Keduanya bisa ditampilkan lewat kotak centang.
- **Mode MITM di relay** (`relay.py --mitm`) dengan dua varian serangan. Lihat [bagian Mode MITM](#mode-mitm).
  - Mode tidak aman di client (verifikasi ECDSA dimatikan) membuktikan bahwa tanpa verifikasi, penyerang bisa membaca dan mengubah pesan langsung dari dashboard.
- **Script serangan, test, dan benchmark** untuk analisis keamanan (lihat di bawah).

## Menjalankan

Butuh Python 3.10 atau lebih baru.

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### Demo satu perintah

```bash
./run_demo.sh                      # Windows: run_demo.bat
```

Perintah ini membuat kunci untuk `user1` dan `user2` (jika belum ada), lalu menjalankan relay dan kedua client. Buka:

| Tab | Alamat |
|---|---|
| User1 | http://localhost:8001 |
| User2 | http://localhost:8002 |
| Dashboard server | http://localhost:9000 |

Argumen tambahan diteruskan ke relay, misalnya `./run_demo.sh --mitm resign`.

### Per proses (dipakai untuk video demo)

```bash
python keygen.py user1 user2                      # keys/<nama>.key + contacts/<nama>.pub
python relay.py --port 9000                     # terminal 1
python client.py --name user1 --port 8001       # terminal 2
python client.py --name user2 --port 8002         # terminal 3
```

Client tersambung ulang ke relay secara otomatis. Jadi relay bisa dimatikan (Ctrl+C) lalu dijalankan ulang dengan `--mitm` tanpa menutup tab chat. Setelah itu, cukup muat ulang tab dashboard.

### Mode MITM

| Perintah | Serangan | Hasil saat verifikasi aktif |
|---|---|---|
| `python relay.py --mitm` | **Varian a:** kunci ECDH di hello diganti, tanda tangan asli dibiarkan | Ditolak: tanda tangan TIDAK VALID |
| `python relay.py --mitm resign` | **Varian b:** kunci ECDH diganti, lalu ditandatangani ulang dengan identitas palsu | Ditolak: fingerprint TIDAK COCOK dengan `contacts/` |

Jika kedua client mencentang **"Mode tidak aman: matikan verifikasi ECDSA"**, handshake berhasil dan dashboard menampilkan badge "Berhasil membaca plaintext". Pesan ditahan di dashboard sampai penyerang menekan **"Ubah & teruskan"**.

## Struktur folder

```
ecc/            implementasi ECC sendiri (pure Python)
  curve.py      kurva, titik di tak hingga, add/double, invers (extended Euclid), double-and-add, encode/decode
  ecdh.py       pembangkitan kunci, validasi titik lawan, rahasia bersama
  ecdsa.py      SHA-256 + RFC 6979, sign, verify
  kdf.py        HKDF-SHA256 (RFC 5869)
chat/           protokol dan aplikasi
  identity.py   kunci identitas, contacts/, fingerprint
  protocol.py   format paket, validasi ketat, handshake, sesi AES-256-GCM, ACK
  mitm.py       penyerang MITM (dipakai relay.py --mitm dan attacks/mitm.py)
  ui.py         render HTML untuk UI client dan dashboard
web/            HTML, CSS, dan ±30 baris JavaScript tanpa kriptografi
client.py       client FastAPI: UI di browser + sambungan ke relay
relay.py        relay WebSocket + dashboard; opsi --mitm
keygen.py       membuat kunci identitas ECDSA
attacks/        script demonstrasi serangan (lihat di bawah)
benchmark.py    modul sendiri vs library → results/benchmark.csv, results/benchmark.png
tests/          pytest
docs/           protocol.md (desain + analisis keamanan), demo_script.md (alur video ≤ 5 menit)
```

`keys/` berisi kunci privat dan tidak boleh dibagikan. `keys/` dan `contacts/` masuk `.gitignore`.

## Pengujian

```bash
pytest                              # 209 test, ±20 detik
```

| File | Isi |
|---|---|
| `test_ecc.py` | Hitungan manual di kurva mainan y² = x³ + 2x + 3 mod 97, sifat grup P-256, vektor uji RFC 6979 (A.2.5) dan RFC 5869 |
| `test_vs_cryptography.py` | Public key, rahasia ECDH, dan HKDF identik dengan library `cryptography`; tanda tangan saling bisa diverifikasi; tanda tangan deterministik identik byte demi byte dengan OpenSSL |
| `test_protocol.py` | Handshake, MITM varian a dan b, mode tidak aman, kontak tak dikenal, titik tidak valid, ACK palsu, bit flip, header diubah, replay, penanda tangan salah, batas panjang, 17 paket cacat |
| `test_ui.py` | Escape HTML (XSS), cek Origin, panel prosedur, nilai privat tersembunyi |
| `test_e2e.py` | Proses relay + dua client sungguhan: chat, ACK, MITM ditolak, MITM berhasil di mode tidak aman lalu pesan diubah dari dashboard |
| `test_scripts.py` | Kelima script serangan selesai dengan exit code 0, benchmark menghasilkan CSV + grafik |
| `test_crypto_security.py` | Suite independen standar kriptografi: blok pemalsuan universal `Q = O`, batas kunci/nonce `d`/`k`, kurva twist, aksioma grup, RFC 5869 kasus 2, dan interoperabilitas kasus tepi |
| `test_protocol_security.py` | Suite independen protokol adversarial: blok pengalihan `hello` lintas penerima (`to`), anti-replay `hello`, ACK terikat sesi + anti-malleability, ketahanan counter-exhaustion DoS, batas UTF-8, pengerasan parser JSON, dan validasi file kunci |
| `test_network_security.py` | Suite independen jaringan/UI: pencegahan loop ping-pong handshake DoS, replay ACK lintas sesi di `ChatClient`, spoofing/duplikat join di `relay.py`, bypass Origin, CSP, dan XSS |

Test juga sudah dijalankan di Python 3.10 (versi minimum).

## Script serangan

Setiap script mensimulasikan User1, User2, dan penyerang dalam satu proses memakai modul protokol yang sama dengan aplikasi. Exit code 0 berarti hasilnya sesuai harapan.

| Perintah | Yang ditunjukkan |
|---|---|
| `python attacks/mitm.py` | Kedua varian MITM ditolak; tanpa verifikasi, penyerang membaca dan mengubah pesan |
| `python attacks/tamper.py` | Mengubah 1 bit ciphertext ditolak oleh ECDSA, dan juga oleh tag AES-GCM jika ECDSA dimatikan |
| `python attacks/replay.py` | Paket lama ditolak oleh counter; paket dari sesi lama ditolak karena kuncinya berbeda |
| `python attacks/invalid_point.py` | Titik di luar kurva, koordinat ≥ p, titik di tak hingga, dan titik berorde kecil ditolak |
| `python attacks/nonce_reuse.py` | k yang dipakai ulang membocorkan d = (s·k − z)/r mod n; RFC 6979 mencegahnya |

## Benchmark

```bash
python benchmark.py                 # ±1 detik per operasi; --seconds 5 untuk hasil lebih stabil
```

![Waktu per operasi ECC: modul sendiri vs cryptography](results/benchmark.png)

Hasil di laptop pengembang (Python 3.14, cryptography 51, Linux x86_64):

| Operasi | `ecc/` sendiri | `cryptography` (OpenSSL) | Lebih lambat |
|---|---|---|---|
| Key generation | 21.6 ms | 0.020 ms | ±1100× |
| ECDH | 21.9 ms | 0.062 ms | ±350× |
| ECDSA sign | 23.1 ms | 0.032 ms | ±730× |
| ECDSA verify | 42.7 ms | 0.083 ms | ±520× |

Verify sekitar dua kali lebih lama daripada sign karena menghitung dua perkalian skalar (u1·G + u2·Q).

Di library, key generation lebih cepat daripada ECDH karena OpenSSL memakai tabel prakomputasi untuk titik tetap G. Modul kita memakai double-and-add biasa untuk semua titik.

Selisih ratusan kali ini wajar untuk Python murni dengan koordinat affine, dan menjadi alasan mengapa produksi harus memakai library.

## Dokumentasi lanjutan

- [docs/protocol.md](docs/protocol.md): model ancaman, diagram handshake dan pesan, format paket, alasan desain, tabel serangan → pertahanan → bukti, dan keterbatasan.
- [docs/demo_script.md](docs/demo_script.md): naskah video demo ≤ 5 menit.

## Pemetaan ke rubrik

| Kriteria | Bukti |
|---|---|
| Kebenaran ECC (25%) | `ecc/` + `test_ecc.py` (kurva mainan, vektor RFC) + `test_vs_cryptography.py` (hasil identik dengan OpenSSL) |
| Implementasi & demo (25%) | `client.py`, `relay.py`, panel prosedur ECC, mode MITM, `run_demo.sh` |
| Analisis keamanan & pengujian (25%) | `attacks/`, `docs/protocol.md` §8–9, 209 test (termasuk 3 suite keamanan independen) |
| Laporan + video (25%) | `docs/protocol.md`, `docs/demo_script.md`, `results/benchmark.png` |

## Keterbatasan

- Modul `ecc/` **tidak constant-time** dan hanya untuk pembelajaran.
- Kepercayaan pada `contacts/` bergantung pada pertukaran kunci di luar aplikasi.
- Chat hanya untuk dua orang.

Rincian lengkap ada di [docs/protocol.md §9](docs/protocol.md#9-keterbatasan).
