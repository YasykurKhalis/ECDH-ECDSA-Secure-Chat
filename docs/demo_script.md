# Naskah video demo (≤ 5 menit)

## Persiapan (sebelum merekam)

1. Siapkan kunci dan catat fingerprint yang dicetak:
   ```bash
   pip install -r requirements.txt
   python keygen.py user1 user2
   ```
2. Jalankan tiga terminal. Relay sengaja dijalankan terpisah agar nanti bisa di-restart ke mode MITM tanpa menutup tab chat.
   ```bash
   python relay.py                                 # terminal 1
   python client.py --name user1 --port 8001       # terminal 2
   python client.py --name user2 --port 8002         # terminal 3
   ```
3. Atur browser:
   - Tab User1 (http://localhost:8001) dan tab User2 (http://localhost:8002) berdampingan.
   - Dashboard (http://localhost:9000) di jendela ketiga.
   - Zoom sekitar 90%.
4. Siapkan terminal keempat untuk `python attacks/nonce_reuse.py`. Jalankan `pytest` sekali agar hasilnya ("78 passed") bisa ditunjukkan.
5. Buka `results/benchmark.png`.

## Alur

| Waktu | Di layar | Narasi (inti) |
|---|---|---|
| 0:00–0:25 | Tiga tab: User1, User2, dashboard | "Ini chat end-to-end dengan ECDH dan ECDSA. Aritmetika kurva eliptik P-256, ECDH, ECDSA, dan HKDF kami tulis sendiri dalam Python; hanya AES-GCM yang memakai library. Relay di tengah hanya meneruskan paket dan tidak memegang kunci apa pun." |
| 0:25–1:10 | Header User1: "Terverifikasi ECDSA ✓" dan fingerprint User2. Bandingkan dengan output `keygen.py`. User1 mengirim "Halo User2, ini rahasia". User2 menerima, User1 melihat "Terkirim ✓". Di dashboard: baris MSG "Hanya melihat ciphertext". | "Saat handshake, masing-masing membuat kunci ECDH efemeral dan menandatanganinya dengan kunci identitas ECDSA. Tanda tangan diverifikasi dengan kunci publik di folder contacts, dan fingerprint-nya kami cocokkan di luar aplikasi. Server hanya melihat ciphertext dan tanda tangan." |
| 1:10–2:10 | User1: klik "Tampilkan prosedur ECC" pada pesan terkirim. Tunjukkan langkah 1–3 (keygen, ECDH, HKDF), 4 (AES-GCM), dan 5 (ECDSA sign: z, k, R, r, s). Centang "Tampilkan nilai privat". User2: buka panel pesan diterima, tunjukkan ECDSA verify (w, u1, u2, X, r == x(X) mod n ✓). | "Semua angka ini nilai sungguhan dari kode Python. Saat menandatangani, k berasal dari RFC 6979 dan r = x(k·G). User2 menghitung X = u1·G + u2·Q, dan tanda tangan sah karena x(X) mod n sama dengan r. Lihat: R di sisi User1 sama dengan X di sisi User2." |
| 2:10–2:45 | Terminal 1: Ctrl+C, lalu `python relay.py --mitm`, lalu muat ulang dashboard. Kedua tab menampilkan peringatan merah "TIDAK VALID". | "Sekarang relay menjadi penyerang. Ia mengganti kunci ECDH di hello dengan kunci miliknya. Tanda tangan aslinya tidak cocok lagi, jadi handshake ditolak." |
| 2:45–3:10 | Ctrl+C, lalu `python relay.py --mitm resign`. Peringatan berubah menjadi "TIDAK COCOK" dengan dua fingerprint yang berbeda. | "Penyerang yang lebih pintar menandatangani ulang dengan kunci identitasnya sendiri. Tanda tangannya valid, tetapi fingerprint-nya tidak cocok dengan contacts, jadi tetap ditolak." |
| 3:10–3:45 | Centang "Mode tidak aman" di User1, lalu di User2, sampai keduanya "TIDAK terverifikasi". User1 mengirim "User2, tolong transfer ke rekening 123-456". Dashboard: "Berhasil membaca plaintext". Ubah menjadi 999-000, lalu klik "Ubah & teruskan ke user2". User2 menerima versi yang sudah diubah, User1 tetap melihat "Terkirim ✓". | "Apa jadinya jika verifikasi dimatikan? Penyerang membaca pesan, mengubah nomor rekening, dan tidak ada yang sadar. Jadi yang mencegah MITM adalah verifikasi ECDSA, bukan enkripsinya." |
| 3:45–4:25 | Terminal 4: `python attacks/nonce_reuse.py`. Sebentar tunjukkan "78 passed" dari pytest. | "Kesalahan klasik ECDSA: k yang sama untuk dua pesan. Dari dua tanda tangan saja kunci privat bisa dihitung: k = (z1 − z2)/(s1 − s2) dan d = (s·k − z)/r. RFC 6979 mencegahnya karena k unik per pesan. Script lain menguji tamper, replay, dan titik tidak valid. Hasil modul kami juga identik dengan OpenSSL." |
| 4:25–5:00 | `results/benchmark.png` | "Implementasi Python murni kami ratusan kali lebih lambat dan tidak constant-time, jadi hanya untuk pembelajaran. Kepercayaan juga bergantung pada pertukaran contacts di luar aplikasi. Kesimpulannya: ECDH memberi kunci sesi, ECDSA memastikan kunci itu benar-benar milik lawan bicara." |

## Setelah segmen MITM

Hapus centang "Mode tidak aman" di kedua tab. Lalu Ctrl+C relay dan jalankan ulang `python relay.py` tanpa `--mitm`.

## Tips rekaman

- Perbesar font terminal dan sembunyikan bookmark bar.
- Ketik pesan yang sudah disiapkan agar tidak ada salah ketik.
- Jika handshake tampak tertahan setelah relay di-restart, tunggu ±1 detik: client tersambung ulang sendiri.
