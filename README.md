# Secure Chat ECDH + ECDSA: Aplikasi Pesan Terenkripsi End-to-End Berbasis Elliptic Curve Cryptography (P-256)

<p align="center">
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Language-Python%203.10+-3776AB?style=flat&logo=python&logoColor=white&labelColor=333333" alt="Language: Python 3.10+" /></a>
  <a href="https://cryptography.io/"><img src="https://img.shields.io/badge/AEAD-cryptography%20(AES--256--GCM)-721412?style=flat&logo=openssl&logoColor=white&labelColor=333333" alt="AEAD: cryptography (AES-256-GCM)" /></a>
  <a href="https://fastapi.tiangolo.com/"><img src="https://img.shields.io/badge/Backend-FastAPI-009688?style=flat&logo=fastapi&logoColor=white&labelColor=333333" alt="Backend: FastAPI" /></a>
  <a href="https://www.uvicorn.org/"><img src="https://img.shields.io/badge/Server-Uvicorn-499848?style=flat&labelColor=333333" alt="Server: Uvicorn" /></a>
  <br />
  <a href="https://websockets.readthedocs.io/"><img src="https://img.shields.io/badge/Realtime-WebSockets-010101?style=flat&labelColor=333333" alt="Realtime: WebSockets" /></a>
  <a href="https://developer.mozilla.org/en-US/docs/Web"><img src="https://img.shields.io/badge/Frontend-HTML5%20%2F%20CSS3%20%2F%20JS-E34F26?style=flat&logo=html5&logoColor=white&labelColor=333333" alt="Frontend: HTML5 / CSS3 / JS" /></a>
  <a href="https://docs.pytest.org/"><img src="https://img.shields.io/badge/Testing-pytest%20(209%20tests)-0A9EDC?style=flat&logo=pytest&logoColor=white&labelColor=333333" alt="Testing: pytest (209 tests)" /></a>
  <a href="https://matplotlib.org/"><img src="https://img.shields.io/badge/Benchmark-Matplotlib-11557C?style=flat&labelColor=333333" alt="Benchmark: Matplotlib" /></a>
</p>

---

## Daftar Isi

- [Latar Belakang](#latar-belakang)
- [Fitur Utama](#fitur-utama)
- [Arsitektur dan Alur Protokol](#arsitektur-dan-alur-protokol)
- [Pengerasan Keamanan](#pengerasan-keamanan)
- [Cara Menjalankan](#cara-menjalankan)
- [Struktur Proyek](#struktur-proyek)
- [Pengujian](#pengujian)
- [Script Serangan](#script-serangan)
- [Benchmark](#benchmark)
- [Dokumentasi Lanjutan](#dokumentasi-lanjutan)
- [Pemetaan ke Rubrik](#pemetaan-ke-rubrik)
- [Keterbatasan](#keterbatasan)

---

## Latar Belakang

Repositori ini adalah implementasi chat terenkripsi *end-to-end* (E2EE) untuk Final Project mata kuliah Kriptografi dengan topik **Elliptic Curve Cryptography (ECC)**.

Pada komunikasi melalui server relay yang tidak dipercaya, enkripsi saja tidak cukup untuk melindungi pesan. Tanpa autentikasi identitas dan tanda tangan digital, penyerang di tengah jalur (*Man-in-the-Middle* / MITM) dapat mengganti kunci pertukaran, membaca isi pesan, dan memodifikasinya tanpa diketahui pengirim maupun penerima. Proyek ini menggabungkan **ECDH** untuk negosiasi kunci sesi efemeral (*forward secrecy*) dan **ECDSA** untuk autentikasi identitas serta integritas setiap pesan.

Batas antara kode buatan sendiri dan library eksternal dijaga dengan jelas:

- **Implementasi sendiri (pure Python) di `ecc/`:** kurva P-256 (`secp256r1`), aritmetika titik, ECDH, ECDSA dengan nonce deterministik RFC 6979, dan HKDF-SHA256 (RFC 5869).
- **Library `cryptography`:** hanya digunakan untuk enkripsi terautentikasi **AES-256-GCM** (serta sebagai pembanding pada pengujian dan benchmark).

Demo berjalan secara lokal di satu laptop dengan tiga tab browser: **User1**, **User2**, dan **dashboard server**. Dashboard menampilkan seluruh paket yang dapat dilihat oleh relay.

---

## Fitur Utama

- **Handshake terautentikasi.** Kunci ECDH efemeral ditandatangani dengan kunci identitas ECDSA, lalu dicocokkan dengan `contacts/`.
  - UI menampilkan fingerprint lawan dan status `"Terverifikasi ECDSA ✓"`.
- **Pesan terenkripsi (*Encrypt-then-Sign*).** Setiap pesan dienkripsi AES-256-GCM dengan kunci terpisah per arah, lalu seluruh paket ditandatangani ECDSA.
  - Paket yang dikirim ulang (*replay*) ditolak lewat counter yang selalu naik.
  - Penerima membalas dengan ACK bertanda tangan, sehingga pengirim melihat `"Terkirim ✓"`.
- **Panel "Tampilkan prosedur ECC" di setiap pesan.** Panel ini menampilkan nilai-nilai sungguhan dari:
  - key generation, ECDH, dan HKDF;
  - AES-GCM (kunci, nonce, AAD, plaintext, ciphertext, tag autentikasi);
  - ECDSA sign (`z`, `k`, `R`, `r`, `s`);
  - ECDSA verify (`w`, `u1`, `u2`, `X`, `r == x(X) mod n`).
  - Nilai privat disembunyikan dan angka panjang dipotong secara default. Keduanya bisa ditampilkan lewat kotak centang.
- **Mode MITM di relay** (`relay.py --mitm`) dengan dua varian serangan. Lihat bagian [Mode MITM](#mode-mitm).
  - Mode tidak aman di client (verifikasi ECDSA dimatikan) membuktikan bahwa tanpa verifikasi, penyerang bisa membaca dan mengubah pesan langsung dari dashboard.
- **Script serangan, 209 pengujian otomatis, dan benchmark** untuk analisis keamanan dan perbandingan performa terhadap OpenSSL.

---

## Arsitektur dan Alur Protokol

Seluruh operasi kriptografi dijalankan di proses Python (`client.py`). Browser hanya merender potongan HTML yang dikirim lewat WebSocket dan `web/app.js` (±32 baris) tidak memuat kode kriptografi. Relay (`relay.py`) tidak memegang kunci apa pun dan hanya meneruskan paket JSON antar-client.

```mermaid
flowchart LR
    TA["Tab User1 (localhost:8001)"] <-->|"HTML / WebSocket"| CA["client.py user1 (Kriptografi)"]
    CA <-->|"JSON /relay"| R["relay.py :9000 (Tanpa Kunci)"]
    R <-->|"JSON /relay"| CB["client.py user2 (Kriptografi)"]
    CB <-->|"HTML / WebSocket"| TB["Tab User2 (localhost:8002)"]
    R -->|"Salinan Paket"| TD["Dashboard Server (localhost:9000)"]
```

Ringkasan empat tahap protokol:

1. **Setup Identitas:** `keygen.py` membangkitkan pasangan kunci identitas ECDSA P-256 jangka panjang (`keys/<nama>.key` dan `contacts/<nama>.pub`) beserta fingerprint SHA-256 untuk pencocokan manual di luar aplikasi.
2. **Handshake Terautentikasi:** Setiap pihak membuat kunci ECDH efemeral dan `nonce` baru, lalu menandatangani paket `hello` dengan kunci identitas. Penerima memvalidasi titik kurva, mencocokkan kunci identitas dengan `contacts/`, dan memverifikasi tanda tangan ECDSA. Rahasia bersama `x(S)` diturunkan dengan HKDF-SHA256 menjadi dua kunci AES-256 terpisah per arah.
3. **Pengiriman (*Encrypt-then-Sign*):** Counter dinaikkan dan dipakai sebagai nonce AES-GCM 12 byte dengan `header` (`msg_id`, `counter`) sebagai AAD. Plaintext dienkripsi menjadi `ciphertext || tag`, lalu seluruh paket JSON kanonik ditandatangani ECDSA (RFC 6979).
4. **Penerimaan & Konfirmasi:** Penerima memverifikasi tanda tangan ECDSA terlebih dahulu, memeriksa `counter` terhadap anti-replay, mendekripsi dan memverifikasi tag AES-GCM (counter baru diperbarui setelah dekripsi berhasil), lalu membalas dengan paket `ack` bertanda tangan.

---

## Pengerasan Keamanan

Repositori ini dilengkapi pengerasan keamanan berlapis yang diuji oleh tiga suite pengujian keamanan independen:

- **Kriptografi ([`tests/test_crypto_security.py`](tests/test_crypto_security.py)):** pencegahan pemalsuan universal titik di tak hingga (`Q = O`), validasi ketat batas kunci dan nonce (`d` / `k`), penolakan titik kurva twist dan subgrup kecil, verifikasi aksioma grup, vektor uji RFC 5869 kasus 2, dan interoperabilitas kasus tepi.
- **Protokol ([`tests/test_protocol_security.py`](tests/test_protocol_security.py)):** pengikatan penerima (`to`) dan anti-replay pada paket `hello`, pengikatan ACK ke sesi aktif serta anti-malleability, ketahanan terhadap *counter-exhaustion* DoS, batas panjang UTF-8, pengerasan parser JSON, dan validasi file kunci.
- **Jaringan & UI ([`tests/test_network_security.py`](tests/test_network_security.py)):** pencegahan loop ping-pong handshake DoS, pencegahan replay ACK lintas sesi di `ChatClient`, pencegahan spoofing dan duplikat `join` di `relay.py`, validasi header `Origin` (CSWSH), *Content Security Policy* (CSP), serta escape HTML penuh (anti-XSS).

---

## Cara Menjalankan

Prasyarat: **Python 3.10 atau lebih baru**.

### Instalasi Dependensi

**Windows (PowerShell):**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Demo Satu Perintah

Skrip berikut membuat kunci untuk `user1` dan `user2` (jika belum ada), lalu menjalankan relay dan kedua client.

**Windows:**

```powershell
.\run_demo.bat
```

**Linux / macOS:**

```bash
./run_demo.sh
```

Argumen tambahan diteruskan langsung ke relay, misalnya `.\run_demo.bat --mitm resign` atau `./run_demo.sh --mitm resign`.

Setelah berjalan, buka tiga tab browser berikut:

| Tab | Alamat |
|---|---|
| User1 | http://localhost:8001 |
| User2 | http://localhost:8002 |
| Dashboard server | http://localhost:9000 |

### Menjalankan Per Proses

Berguna untuk demonstrasi atau rekaman video agar relay dapat dimatikan dan dijalankan ulang dengan `--mitm` tanpa menutup tab chat:

```bash
python keygen.py user1 user2                      # keys/<nama>.key + contacts/<nama>.pub
python relay.py --port 9000                       # terminal 1
python client.py --name user1 --port 8001         # terminal 2
python client.py --name user2 --port 8002         # terminal 3
```

Client tersambung ulang ke relay secara otomatis. Jadi relay bisa dimatikan (`Ctrl+C`) lalu dijalankan ulang dengan `--mitm` tanpa menutup tab chat. Setelah itu, cukup muat ulang tab dashboard.

### Mode MITM

| Perintah | Serangan | Hasil saat verifikasi aktif |
|---|---|---|
| `python relay.py --mitm` | **Varian a (`keep-sig`):** kunci ECDH di hello diganti, tanda tangan asli dibiarkan | Ditolak: tanda tangan **TIDAK VALID** |
| `python relay.py --mitm resign` | **Varian b (`resign`):** kunci ECDH diganti, lalu ditandatangani ulang dengan identitas palsu | Ditolak: fingerprint **TIDAK COCOK** dengan `contacts/` |

Jika kedua client mencentang **"Mode tidak aman: matikan verifikasi ECDSA"**, handshake berhasil dan dashboard menampilkan badge **"Berhasil membaca plaintext"**. Pesan ditahan di dashboard sampai penyerang menekan **"Ubah & teruskan"**.

---

## Struktur Proyek

```text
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
web/            HTML, CSS, dan ±32 baris JavaScript tanpa kriptografi
client.py       client FastAPI: UI di browser + sambungan ke relay
relay.py        relay WebSocket + dashboard; opsi --mitm
keygen.py       membuat kunci identitas ECDSA
attacks/        script demonstrasi serangan (lihat di bawah)
benchmark.py    modul sendiri vs library -> results/benchmark.csv, results/benchmark.png
tests/          pytest (209 test, 9 file)
docs/           protocol.md (desain protokol + analisis keamanan)
```

`keys/` berisi kunci privat dan tidak boleh dibagikan. `keys/` dan `contacts/` masuk `.gitignore`.

---

## Pengujian

```bash
pytest                              # 209 test, ±20 detik
```

| File | Isi |
|---|---|
| [`test_ecc.py`](tests/test_ecc.py) | Hitungan manual di kurva mainan `y² = x³ + 2x + 3 mod 97`, sifat grup P-256, vektor uji RFC 6979 (A.2.5) dan RFC 5869 |
| [`test_vs_cryptography.py`](tests/test_vs_cryptography.py) | Public key, rahasia ECDH, dan HKDF identik dengan library `cryptography`; tanda tangan saling bisa diverifikasi; tanda tangan deterministik identik byte demi byte dengan OpenSSL |
| [`test_protocol.py`](tests/test_protocol.py) | Handshake, MITM varian a dan b, mode tidak aman, kontak tak dikenal, titik tidak valid, ACK palsu, bit flip, header diubah, replay, penanda tangan salah, batas panjang, 17 paket cacat |
| [`test_ui.py`](tests/test_ui.py) | Escape HTML (XSS), cek Origin, panel prosedur, nilai privat tersembunyi |
| [`test_e2e.py`](tests/test_e2e.py) | Proses relay + dua client sungguhan: chat, ACK, MITM ditolak, MITM berhasil di mode tidak aman lalu pesan diubah dari dashboard |
| [`test_scripts.py`](tests/test_scripts.py) | Kelima script serangan selesai dengan exit code 0, benchmark menghasilkan CSV + grafik |
| [`test_crypto_security.py`](tests/test_crypto_security.py) | Suite independen standar kriptografi: blok pemalsuan universal `Q = O`, batas kunci/nonce `d`/`k`, kurva twist, aksioma grup, RFC 5869 kasus 2, dan interoperabilitas kasus tepi |
| [`test_protocol_security.py`](tests/test_protocol_security.py) | Suite independen protokol adversarial: blok pengalihan `hello` lintas penerima (`to`), anti-replay `hello`, ACK terikat sesi + anti-malleability, ketahanan counter-exhaustion DoS, batas UTF-8, pengerasan parser JSON, dan validasi file kunci |
| [`test_network_security.py`](tests/test_network_security.py) | Suite independen jaringan/UI: pencegahan loop ping-pong handshake DoS, replay ACK lintas sesi di `ChatClient`, spoofing/duplikat join di `relay.py`, bypass Origin, CSP, dan XSS |

Test juga sudah dijalankan di Python 3.10 (versi minimum).

---

## Script Serangan

Setiap script mensimulasikan User1, User2, dan penyerang dalam satu proses memakai modul protokol yang sama dengan aplikasi. Exit code `0` berarti hasilnya sesuai harapan.

| Perintah | Yang ditunjukkan |
|---|---|
| `python attacks/mitm.py` | Kedua varian MITM ditolak; tanpa verifikasi, penyerang membaca dan mengubah pesan |
| `python attacks/tamper.py` | Mengubah 1 bit ciphertext ditolak oleh ECDSA, dan juga oleh tag AES-GCM jika ECDSA dimatikan |
| `python attacks/replay.py` | Paket lama ditolak oleh counter; paket dari sesi lama ditolak karena kuncinya berbeda |
| `python attacks/invalid_point.py` | Titik di luar kurva, koordinat `>= p`, titik di tak hingga, dan titik berorde kecil ditolak |
| `python attacks/nonce_reuse.py` | `k` yang dipakai ulang membocorkan `d = (s·k - z)/r mod n`; RFC 6979 mencegahnya |

---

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

Verify sekitar dua kali lebih lama daripada sign karena menghitung dua perkalian skalar (`u1·G + u2·Q`).

Di library, key generation lebih cepat daripada ECDH karena OpenSSL memakai tabel prakomputasi untuk titik tetap `G`. Modul kita memakai *double-and-add* biasa untuk semua titik.

Selisih ratusan kali ini wajar untuk Python murni dengan koordinat affine, dan menjadi alasan mengapa produksi harus memakai library.

---

## Dokumentasi Lanjutan

- [docs/protocol.md](docs/protocol.md): model ancaman, diagram handshake dan pesan, format paket, alasan desain, tabel serangan -> pertahanan -> bukti, dan keterbatasan.

---

## Pemetaan ke Rubrik

| Kriteria | Bukti |
|---|---|
| Kebenaran ECC (25%) | `ecc/` + [`test_ecc.py`](tests/test_ecc.py) (kurva mainan, vektor RFC) + [`test_vs_cryptography.py`](tests/test_vs_cryptography.py) (hasil identik dengan OpenSSL) |
| Implementasi & demo (25%) | [`client.py`](client.py), [`relay.py`](relay.py), panel prosedur ECC, mode MITM, [`run_demo.sh`](run_demo.sh) / [`run_demo.bat`](run_demo.bat) |
| Analisis keamanan & pengujian (25%) | `attacks/`, [docs/protocol.md](docs/protocol.md) §8–9, 209 test (termasuk 3 suite keamanan independen) |
| Laporan + video (25%) | [docs/protocol.md](docs/protocol.md), [results/benchmark.png](results/benchmark.png), dan video demo |

---

## Keterbatasan

- Modul `ecc/` **tidak constant-time** dan hanya untuk pembelajaran.
- Kepercayaan pada `contacts/` bergantung pada pertukaran kunci di luar aplikasi.
- Chat hanya untuk dua orang.

Rincian lengkap ada di [docs/protocol.md §9](docs/protocol.md#9-keterbatasan).
