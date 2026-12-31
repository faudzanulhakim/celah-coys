# Keamanan CELAH

CELAH menerima URL publik dari siapa saja tanpa login, jadi permukaan
serang utamanya adalah SSRF dan penyalahgunaan sebagai alat scan massal.
Dokumen ini jujur soal apa yang sudah ditegakkan dan apa batasnya.

## Yang ditegakkan

- Hanya target `http`/`https` publik. `localhost`, suffix internal
  (`.local`, `.internal`, `.lan`, dan sejenisnya), IP literal privat,
  loopback, link-local, CGNAT, multicast, dan rentang dokumentasi/
  benchmarking ditolak.
- Hostname di-resolve sebelum fetch; bila **salah satu** alamat hasil
  resolusi non-publik, target ditolak. Setiap redirect divalidasi ulang
  dengan aturan yang sama, maksimum 5 redirect.
- Setelah fetch, hostname di-resolve ulang; bila kini mengarah ke
  non-publik, respons dibuang (deteksi DNS rebinding).
- Probe sertifikat TLS dipin ke alamat publik tervalidasi dengan SNI
  hostname asli; host non-publik tidak di-probe.
- Webhook pantauan wajib HTTPS publik dan melewati validasi anti-SSRF
  yang sama; payload tidak pernah memuat token pemilik.
- Batas ukuran respons, timeout per fetch, dan jumlah aset yang diperiksa.
- Rate limit scan per IP, batas scan bersamaan global, cache hasil scan
  domain yang sama, dan batas umum permintaan per IP (lihat README).
- Laporan hanya bisa dibuka lewat token acak 64 hex; tidak ada daftar
  laporan publik. Menghapus laporan dan mengelola pantauan wajib token
  pemilik terpisah.
- Header keamanan pada respons web: CSP, `X-Content-Type-Options`,
  `X-Frame-Options: DENY`, `Referrer-Policy`.

## Batas yang diketahui

- **Pinning koneksi fetch belum penuh.** `fetch` di Bun tidak menyediakan
  opsi custom DNS lookup, jadi koneksi HTTP(S) ke target me-resolve
  hostname secara independen dari validasi kami. Mitigasinya berlapis
  (validasi sebelum fetch, validasi ulang tiap redirect, resolusi ulang
  setelah fetch dan respons dibuang bila berubah ke non-publik), tetapi
  penyerang yang mengendalikan DNS target secara teori masih bisa
  menjawab publik saat validasi, privat saat koneksi, dan publik lagi
  saat pemeriksaan ulang. Untuk deploy publik yang sensitif, jalankan
  CELAH di jaringan terisolasi tanpa akses ke layanan internal/metadata
  cloud, atau di belakang egress proxy yang menolak alamat privat.
- CELAH hanya melihat permukaan publik: homepage, aset yang dirujuk,
  beberapa halaman sitemap, `security.txt`, dan path identitas yang
  dikenal. Komponen di balik CDN/WAF atau yang tidak mengekspos versi
  ditandai **Belum terverifikasi**, bukan aman.
- Banner server tidak pernah menjadi CVE terkonfirmasi karena backport
  distro bisa menambal tanpa mengubah versi yang dilaporkan.

## Melaporkan kerentanan

Buka issue di repo ini dengan label `security`, atau hubungi pemilik repo
secara privat untuk temuan yang belum boleh publik. Sertakan langkah
reproduksi minimal dan dampaknya; jangan sertakan data pengguna lain.
