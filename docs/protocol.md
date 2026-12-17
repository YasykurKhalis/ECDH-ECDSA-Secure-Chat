# Protokol Secure Chat ECDH + ECDSA

Dokumen ini menjelaskan desain protokol, alasan di balik setiap keputusan, analisis keamanan, dan keterbatasannya. Semua nama fungsi merujuk ke kode di repositori ini.

## 1. Ringkasan

1. Setiap pengguna punya **kunci identitas ECDSA** jangka panjang. Kunci publiknya ditukar di luar aplikasi ke folder `contacts/`.
2. Setiap sesi chat diawali **handshake**: kedua pihak membuat kunci **ECDH efemeral**, menandatanganinya dengan kunci identitas, lalu memverifikasi tanda tangan lawan.
3. Rahasia ECDH diturunkan dengan **HKDF-SHA256** menjadi dua kunci **AES-256-GCM**, satu untuk tiap arah.
4. Setiap pesan dienkripsi AES-256-GCM, lalu **seluruh paket ditandatangani ECDSA**. Penerima memverifikasi, menolak counter lama, mendekripsi, lalu membalas **ACK bertanda tangan**.

## 2. Model ancaman

**Pihak yang dipercaya**
- Proses `client.py` milik User1 dan User2, termasuk folder `keys/` masing-masing.

**Pihak yang tidak dipercaya**
- Relay dan siapa pun di jaringan. Mereka bisa membaca, mengubah, menyisipkan, menahan, memutar ulang (*replay*), dan membuang paket apa pun.
- `relay.py --mitm` memerankan penyerang ini.

**Asumsi**
- Isi `contacts/` didapat lewat jalur aman di luar aplikasi, misalnya bertemu langsung lalu mencocokkan fingerprint.
- Laptop client tidak disusupi.

**Tujuan keamanan**

| Tujuan | Mekanisme |
|---|---|
| Kerahasiaan pesan | AES-256-GCM |
| Integritas | Tag GCM + tanda tangan ECDSA |
| Autentikasi lawan bicara | ECDSA + `contacts/` |
| Anti-replay | Counter |
| *Forward secrecy* | ECDH efemeral |

**Bukan tujuan**
- Menyembunyikan metadata (siapa, kapan, panjang pesan).
- Menjamin ketersediaan: relay selalu bisa membuang paket.

## 3. Arsitektur

```mermaid
flowchart LR
    TA["Tab User1<br/>localhost:8001"] <-->|"HTML lewat WebSocket /ws"| CA["client.py user1<br/>(semua kriptografi)"]
    CA <-->|"paket JSON lewat /relay"| R["relay.py :9000<br/>(tidak memegang kunci)"]
    R <-->|"paket JSON lewat /relay"| CB["client.py user2<br/>(semua kriptografi)"]
    CB <-->|"HTML lewat WebSocket /ws"| TB["Tab User2<br/>localhost:8002"]
    R -->|"salinan setiap paket"| TD["Tab dashboard<br/>localhost:9000"]
```

Semua kriptografi berjalan di proses Python. Browser hanya menerima potongan HTML dari server, dan `web/app.js` (±30 baris) tidak berisi kriptografi.

Dengan cara ini kunci privat tidak pernah masuk ke browser. Panel prosedur pun menampilkan nilai yang benar-benar dipakai oleh kode Python.

## 4. Kunci yang dipakai

| Kunci | Jenis | Umur | Asal | Dipakai untuk |
|---|---|---|---|---|
| `d_id`, `Q_id` | ECDSA P-256 | Jangka panjang | `keygen.py` → `keys/<nama>.key`, `contacts/<nama>.pub` | Menandatangani hello, msg, dan ack |
| `d_eph`, `Q_eph` | ECDH P-256 | Satu sesi | `protocol.new_ephemeral()` | Rahasia bersama `S = d_eph·Q_eph_lawan` |
| `nonce` | 16 byte acak | Satu sesi | `protocol.new_ephemeral()` | Kesegaran handshake, masukan HKDF |
| `k_A→B`, `k_B→A` | AES-256 | Satu sesi | HKDF | Enkripsi satu arah |

**Fingerprint** = SHA-256 dari kunci publik identitas (format uncompressed 65 byte), ditulis dalam 16 kelompok 4 digit hex. Fingerprint ini dicetak oleh `keygen.py` dan ditampilkan di UI.

## 5. Handshake

```mermaid
sequenceDiagram
    autonumber
    participant A as User1 (client.py)
    participant R as Relay (tidak tepercaya)
    participant B as User2 (client.py)
    Note over A,B: contacts/user1.pub dan contacts/user2.pub sudah ditukar di luar aplikasi
    R-->>A: presence, online = user1, user2
    R-->>B: presence, online = user1, user2
    Note over A: buat (d_A, Q_A) efemeral + nonce_A
    Note over B: buat (d_B, Q_B) efemeral + nonce_B
    A->>R: hello (Q_A, nonce_A, identity_pub_A, sig_A)
    R->>B: hello User1
    B->>R: hello (Q_B, nonce_B, identity_pub_B, sig_B)
    R->>A: hello User2
    Note over A,B: validasi titik, cocokkan identity_pub dengan contacts/, verifikasi tanda tangan
    Note over A: S = d_A·Q_B
    Note over B: S = d_B·Q_A
    Note over A,B: HKDF(x(S), info) menghasilkan k_A→B dan k_B→A
```

Langkah handshake (`make_hello` dan `accept_hello` di `chat/protocol.py`):

1. **Kunci efemeral.** `d_eph` acak di [1, n−1], `Q_eph = d_eph·G`, dan `nonce` 16 byte acak.
2. **Hello.** Paket berisi nama, `Q_eph`, `nonce`, kunci publik identitas, dan
   `sig = ECDSA_sign(d_id, "hello\0" ‖ Q_eph ‖ nonce ‖ pengirim ‖ "\0" ‖ penerima)`.
3. **Pemeriksaan hello lawan** (`verify_hello`, dijalankan **sebelum** mereset sesi aktif atau mengirim `hello` balasan), berurutan:
   - a. Kedua titik harus terletak di kurva dan bukan titik di tak hingga. Pemeriksaan ini **selalu** dijalankan, juga di mode tidak aman.
   - b. Pasangan `(pengirim, nonce)` tidak boleh sudah pernah diterima (`HelloReplayCache`), untuk menolak replay `hello`.
   - c. `identity_pub` harus sama dengan `contacts/<lawan>.pub`. Jika tidak cocok, UI menampilkan kedua fingerprint.
   - d. Tanda tangan harus valid terhadap kunci di `contacts/` (termasuk verifikasi tujuan `penerima` agar `hello` tidak bisa dialihkan ke orang lain).

   Jika ada yang gagal pada saat sesi belum terbentuk, client mengirim paket `reject` berisi alasannya, dan **kedua** tab menampilkan peringatan merah. Jika sesi aktif sudah ada, `hello` palsu/replay ditolak tanpa memutus sesi aktif maupun mengirim `hello` baru.
4. **Fingerprint.** UI menampilkan fingerprint lawan per 4 digit beserta status "Terverifikasi ECDSA ✓".
5. **Kunci sesi.** `S = d_eph·Q_lawan`, lalu kunci diturunkan dengan HKDF-SHA256:
   - IKM = x(S), 32 byte.
   - salt = kosong. Sesuai RFC 5869, nilainya diganti 32 byte nol.
   - info = `"ECDH-ECDSA-Secure-Chat v1\0" ‖ A ‖ "\0" ‖ B ‖ "\0" ‖ Q_A ‖ Q_B ‖ nonce_A ‖ nonce_B`. A adalah nama yang lebih dulu menurut abjad, supaya kedua pihak menyusun byte yang sama.
   - Panjang OKM 64 byte: `OKM[0:32] = k_A→B` dan `OKM[32:64] = k_B→A`.
   - `session_id` = 16 byte pertama `SHA-256("session-id\0" ‖ info)` untuk mengikat paket `ack` ke transkrip sesi aktif.

**Siapa yang memulai.** Kedua pihak mengirim hello begitu melihat lawan online lewat paket `presence`, jadi handshake bersifat simetris.

**Handshake ulang.** Jika hello baru datang padahal sesi sudah ada (lawan restart atau mengganti mode), penerima membuang sesi lama dan melakukan handshake ulang dengan kunci efemeral baru.

## 6. Pesan dan ACK

```mermaid
sequenceDiagram
    autonumber
    participant A as User1
    participant R as Relay
    participant B as User2
    Note over A: counter + 1, header = (msg_id, counter)
    Note over A: ciphertext ‖ tag = AES-256-GCM(k_A→B, nonce = counter, AAD = header)
    Note over A: signature = ECDSA(d_id_A, seluruh paket)
    A->>R: msg (header, ciphertext, signature)
    Note over R: hanya melihat ciphertext
    R->>B: msg
    Note over B: verify ECDSA, lalu counter harus lebih besar dari counter terakhir, lalu dekripsi dan cek tag
    B->>R: ack (msg_id, signature)
    R->>A: ack
    Note over A: verify ACK, status pesan menjadi Terkirim ✓
```

**Pengirim** (`Session.encrypt`):
- Menaikkan counter dan membuat `msg_id` 16 byte acak.
- Nonce GCM = counter (12 byte big-endian). Nonce ini tidak dikirim karena bisa dihitung ulang dari header.
- AAD = JSON kanonik dari header.
- Tanda tangan ECDSA dibuat atas JSON kanonik semua field paket: `type`, `from`, `to`, `header`, dan `ciphertext`.

**Penerima** (`Session.decrypt`) memproses secara berurutan:
1. Memvalidasi format (`parse_packet`).
2. Memverifikasi ECDSA dengan kunci identitas lawan.
3. Menolak paket jika counter ≤ counter terakhir (replay).
4. Mendekripsi AES-GCM. Tag yang tidak cocok berarti paket ditolak.
5. Menyimpan counter baru. Counter **hanya** diperbarui setelah dekripsi berhasil.
6. Membalas `ack` bertanda tangan.

Pengirim memverifikasi ACK sebelum menampilkan "Terkirim ✓".

## 7. Format paket dan validasi

Semua paket berupa objek JSON. Paket dengan field kurang, berlebih, salah tipe, atau salah panjang langsung ditolak (`validate_packet`). Ukuran satu paket dibatasi 64 KiB, baik di `parse_packet` maupun di `ws_max_size` uvicorn.

| Jenis | Field | Arah |
|---|---|---|
| `join` | `name` | Client → relay |
| `presence` | `online` (≤ 100 nama) | Relay → client |
| `hello` | `from`, `to`, `identity_pub`, `ecdh_pub`, `nonce`, `signature` | Client → client |
| `msg` | `from`, `to`, `header {msg_id, counter}`, `ciphertext`, `signature` | Client → client |
| `ack` | `from`, `to`, `msg_id`, `session_id`, `signature` | Client → client |
| `reject` | `from`, `to`, `reason` (≤ 500 karakter) | Client → client |

| Field | Aturan |
|---|---|
| Nama | `[a-z0-9_-]{1,32}` |
| Titik (`identity_pub`, `ecdh_pub`) | Hex 65 byte, `04 ‖ x ‖ y` |
| `nonce`, `msg_id`, `session_id` | Hex 16 byte |
| `signature` | Hex 64 byte, `r ‖ s` |
| `counter` | Integer 1 … 2⁶³−1 (bool dan float ditolak) |
| `ciphertext` | Hex 17 … 4112 byte (plaintext 1–4096 byte + tag 16 byte) |

## 8. Analisis keamanan

### 8.1 Alasan desain

| Keputusan | Alasan |
|---|---|
| ECDH **efemeral** per sesi | *Forward secrecy.* Kunci identitas hanya dipakai untuk tanda tangan, jadi bocornya kunci itu di kemudian hari tidak membuka pesan lama. |
| Hello ditandatangani atas `"hello\0" ‖ Q_eph ‖ nonce ‖ pengirim ‖ "\0" ‖ penerima` | Mengikat kunci ECDH ke identitas pengirim **dan** tujuan penerima. Tanpa tanda tangan ini, relay bisa mengganti `Q_eph` (MITM) atau mengalihkan `hello` untuk Bob agar diterima Carol (*cross-recipient redirection*). |
| `nonce` di hello, `HelloReplayCache`, dan di HKDF | Kunci sesi unik untuk setiap handshake; `HelloReplayCache` menolak replay `hello` lama tanpa merusak sesi aktif. |
| `info` HKDF berisi nama kedua pihak + kedua kunci publik + kedua nonce | Kunci sesi dan `session_id` terikat pada seluruh transkrip handshake dan identitas pasangan. Label berversi memisahkan domain penggunaan. |
| Validasi defensif `Q` di `ecdsa.verify()` | `ecdsa.verify()` memanggil `validate_public_key(Q)` sebelum menghitung `u2·Q`, sehingga kebal terhadap pemalsuan universal (`Q = O`) bahkan saat modul `ecc/` dipakai terpisah. |
| `ack` mengikat `session_id` + `pending_acks` per sesi | ACK dari sesi lama tidak berlaku di sesi baru, dan ACK duplikat atau untuk `msg_id` tak dikenal ditolak. |
| Kunci AES **terpisah per arah** | Counter kedua pihak sama-sama mulai dari 1. Dengan satu kunci bersama, pesan ke-1 User1 dan pesan ke-1 User2 akan memakai pasangan (kunci, nonce) yang sama. Itu fatal untuk GCM karena keystream terulang dan kunci autentikasinya bocor. |
| Nonce GCM = counter | Tidak pernah berulang untuk kunci yang sama, tidak perlu dikirim, dan sekaligus menjadi nomor urut anti-replay. |
| Header di AAD | `msg_id` dan `counter` tidak dienkripsi, tetapi tidak bisa diubah tanpa ketahuan. |
| ECDSA atas **seluruh** paket | Setiap pesan diautentikasi dengan kunci identitas jangka panjang. Ini menjadi lapis kedua selain tag GCM (lihat `attacks/tamper.py`) dan membuat sign/verify terlihat di panel prosedur setiap pesan. |
| Urutan penerima: verify → counter → dekripsi | Paket yang bukan dari lawan ditolak sebelum didekripsi. Karena counter baru disimpan setelah dekripsi berhasil, paket palsu tidak bisa "menghabiskan" counter. |
| RFC 6979 | k diturunkan secara deterministik dari d dan hash pesan, sehingga tidak bergantung pada kualitas RNG saat menandatangani. Ini mencegah nonce reuse (`attacks/nonce_reuse.py`). |
| JSON kanonik (`sort_keys`, tanpa spasi) | Pengirim dan penerima menandatangani dan memverifikasi byte yang persis sama. |
| Validasi titik tetap aktif di mode tidak aman | Mode tidak aman hanya mematikan autentikasi untuk demo MITM, tanpa sekaligus membuka serangan invalid-curve. |

### 8.2 Serangan → pertahanan → bukti

| Serangan | Pertahanan | Bukti |
|---|---|---|
| Menyadap di relay/jaringan | AES-256-GCM; kunci hanya ada di client | Badge dashboard "Hanya melihat ciphertext", `test_e2e.py` |
| MITM varian a: ganti `Q_eph`, tanda tangan asli dibiarkan | Tanda tangan hello tidak cocok lagi | `relay.py --mitm`, `attacks/mitm.py`, `test_protocol.py`, `test_e2e.py` |
| MITM varian b: ganti `Q_eph`, tanda tangan ulang dengan identitas palsu | `identity_pub` ≠ `contacts/` (fingerprint berbeda) | `relay.py --mitm resign`, sumber bukti yang sama |
| MITM saat verifikasi dimatikan | Tidak ada. Serangan **berhasil**, dan ini membuktikan bahwa verifikasi ECDSA-lah yang mencegah MITM | Dashboard "Berhasil membaca plaintext" lalu "Ubah & teruskan", `test_e2e.py` |
| Mengubah ciphertext atau header | Tanda tangan ECDSA + tag GCM (header di AAD) | `attacks/tamper.py`, `test_protocol.py` |
| Replay dalam satu sesi | Counter harus selalu naik | `attacks/replay.py`, `test_protocol.py` |
| Replay paket dari sesi lama | Kunci sesi baru dari ECDH efemeral, sehingga tag GCM gagal | `attacks/replay.py` |
| Invalid-curve / small-subgroup / `Q = O` di ECDSA | Validasi titik di `decode_point`, `ecdh.validate_public_key`, dan `ecdsa.verify()` (termasuk `n·Q = O` bila $h > 1$) | `attacks/invalid_point.py`, `test_ecc.py`, `test_crypto_security.py`, `test_protocol.py` |
| Pengalihan tujuan `hello` lintas penerima | `to` ikut ditandatangani di `hello_signed_data` dengan pemisah `\0` | `test_protocol_security.py` |
| Replay `hello` & loop ping-pong handshake DoS | `verify_hello` + `HelloReplayCache` dijalankan sebelum reset sesi; batas balasan re-handshake memastikan konvergensi | `test_protocol_security.py`, `test_network_security.py` |
| Nonce reuse ECDSA | RFC 6979 | `attacks/nonce_reuse.py`, vektor uji RFC 6979 di `test_ecc.py`, `test_crypto_security.py` |
| ACK palsu, duplikat, atau replay lintas sesi | ACK ditandatangani dengan `session_id` transkrip sesi aktif dan dicocokkan dengan `pending_acks` | `test_protocol.py`, `test_protocol_security.py`, `test_network_security.py` |
| Paket cacat, JSON terlalu dalam, atau sangat besar | Validasi format ketat, tolak `NaN`/`Infinity`, tangkap `RecursionError`, batas 64 KiB | `test_protocol.py`, `test_protocol_security.py` |
| XSS lewat isi pesan, nama, atau banner error | Semua teks di-escape di server, ditambah CSP | `test_ui.py`, `test_network_security.py` |
| Situs lain menyambung ke `ws://localhost:8001/ws` (CSWSH) | Cek header Origin ketat; server hanya mendengar di 127.0.0.1 | `test_ui.py`, `test_e2e.py`, `test_network_security.py` |

### 8.3 Tambahan di luar spesifikasi

- **ACK ditandatangani.** Relay tidak bisa memalsukan status "Terkirim ✓".
- **Paket `reject`.** Alasan penolakan dikirim ke lawan, sehingga kedua tab menampilkan peringatan, bukan hanya tab yang mendeteksi.
- **Relay jujur membuang paket ber-`from` palsu.** Ini hanya kebersihan. Keamanan tetap bergantung pada verifikasi tanda tangan di client.
- **Pengamanan web:** cek Origin, bind ke 127.0.0.1, CSP, escape HTML, dan batas ukuran pesan WebSocket.
- **Reconnect otomatis + handshake ulang.** Relay bisa di-restart ke mode `--mitm` di tengah demo. Mengubah mode tidak aman juga memicu handshake ulang.

## 9. Keterbatasan

- **Tidak constant-time.**
  - Penyebabnya: double-and-add bercabang menurut bit kunci, inversi extended Euclid, dan big integer Python.
  - Akibatnya rentan *timing side-channel*. Modul `ecc/` hanya untuk pembelajaran; produksi harus memakai library seperti OpenSSL.
- **Lambat.** Koordinat affine tanpa prakomputasi membuat modul ini ±350–1100× lebih lambat daripada OpenSSL (`results/benchmark.png`).
- **Kepercayaan out-of-band.**
  - Keamanan bergantung pada keaslian `contacts/`. Tidak ada PKI atau TOFU; fingerprint harus dicocokkan manual.
  - Di demo, kedua kunci dibuat di satu laptop.
- **Kunci privat tanpa passphrase.** `keys/*.key` hanya dilindungi izin file 600.
- **Penghapusan kunci dari memori tidak terjamin.** Python tidak bisa menghapus kunci dari memori dengan pasti, jadi *forward secrecy* juga bergantung pada proses yang sudah berakhir.
- **Metadata terlihat oleh relay:** siapa berbicara dengan siapa, kapan, dan panjang pesan (panjang ciphertext = panjang plaintext + 16 byte).
- **Ketersediaan tidak dijamin.**
  - Relay bisa membuang atau menahan paket.
  - `presence` dan `reject` tidak diautentikasi. Relay bisa memalsukan `reject` untuk memutus sesi (DoS), meski tetap tidak bisa membaca atau mengubah pesan.
- **Hanya dua orang.** Lawan bicara = pengguna lain pertama yang online. Sesi hanya ada di memori; pesan yang sedang dikirim saat handshake ulang akan hilang.
- **Malleability ECDSA.** `(r, n − s)` juga merupakan tanda tangan yang valid. Ini tidak berbahaya di sini karena anti-replay pesan memakai counter dan anti-replay ACK memakai `pending_acks` per sesi, bukan keunikan tanda tangan.
- **Cache replay `hello` hanya di memori.** `HelloReplayCache` menyimpan hingga 1024 nonce terbaru selama proses client hidup; jika proses client di-restart dari awal, riwayat nonce lama tidak tersimpan di disk.
- **Mode tidak aman** hanya ada untuk demo dan diberi peringatan jelas di UI.
