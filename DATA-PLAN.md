# Data Plan

## Context provenance
- `Buatkan prototype CELAH` (verbatim build request)
- `Temukan celah CVE di domain publikmu, lengkap dengan buktinya.` (tagline final dari blueprint ~/workspace/cve-web/BLUEPRINT.md, dipilih ADE 2026-12-30; dipakai apa adanya)
- Blueprint CELAH: fingerprint stack publik (server, CMS+plugin/theme, library JS, script pihak ketiga), versi dari bukti yang bisa diperiksa, CVE cocok dengan label keyakinan Terkonfirmasi/Kemungkinan/Belum terverifikasi/Tidak terdampak, banner server tidak boleh jadi CVE terkonfirmasi (backport), mode cepat publik tanpa brute force/payload, anti-SSRF wajib.
- Spesifikasi prototype dari parent: scan nyata saat runtime (tanpa data contoh/mock), bahasa Indonesia, satu halaman, daftar temuan datar bergaris tipis bukan card bertumpuk, progres per tahap, error jelas.

## Tested sources
### OSV.dev API (pencocokan CVE paket npm)
**Used by**: action scan (query batch per komponen JS berversi: jquery, react, vue, lodash, bootstrap, @angular/core)
**Test command**: `curl -s -X POST https://api.osv.dev/v1/query -H 'Content-Type: application/json' -d '{"package":{"name":"jquery","ecosystem":"npm"},"version":"1.12.4"}'`
**Sample output**: vulns[] berisi GHSA-6c3j-c64m-qhgq, aliases [CVE-2019-11358,...], summary, details, database_specific.severity=MODERATE, references. Query ecosystem WordPress untuk wordpress 6.4.2 mengembalikan `{}` — OSV tidak menutupi WordPress, jadi komponen WordPress ditampilkan dengan versi+bukti dan label pencocokan CVE belum tersedia, bukan diklaim aman.
**Processing**: ambil CVE ID dari aliases (fallback id GHSA), severity kualitatif + skor CVSS dihitung dari vektor severity[], versi perbaikan dari affected[].ranges[].events[].fixed, satu kalimat dampak dari summary.

### CISA KEV catalog
**Used by**: perkaya temuan CVE dengan status dieksploitasi aktif
**Test command**: `curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | head -c 600`
**Sample output**: catalogVersion 2026.12.29, count 1874, vulnerabilities[].cveID.
**Processing**: katalog besar; di-cache di DB (tabel kev_cache: daftar CVE ID + waktu ambil), refresh bila >24 jam; kegagalan fetch = temuan tampil tanpa label KEV, tidak dikarang.

### FIRST EPSS API
**Used by**: perkaya temuan CVE dengan probabilitas eksploitasi
**Test command**: `curl -s 'https://api.first.org/data/v1/epss?cve=CVE-2020-11022'`
**Sample output**: data[0] epss 0.99215, percentile 0.99937, date 2026-12-29.
**Processing**: satu query batch untuk semua CVE ID hasil scan; kegagalan = tampil tanpa EPSS.

### Target domain publik (diinput pengguna saat runtime)
**Used by**: action scan — fetch halaman utama + header, aset JS/CSS yang dirujuk (terbatas jumlah & ukuran), path identitas terbatas /wp-json/ dan readme.txt plugin WordPress yang sudah terdeteksi dari aset.
**Test command**: `curl -sI -A 'CELAH prototype' https://example.com` → 200, Server: cloudflare. `curl -s https://wordpress.org/ | grep wp-content` → aset plugin gutenberg + theme wporg-parent-2021 dengan query ?ver= terdeteksi.
**Processing**: fingerprint dari header Server/X-Powered-By, meta generator, pola /wp-content/plugins|themes/<slug>/, nama file CDN library JS, banner versi di awal file JS, script pihak ketiga + atribut integrity (SRI). Tiap komponen menyimpan bukti persis + keyakinan versi kuat/sedang/tidak diketahui.

### Resolusi DNS untuk anti-SSRF (probe lingkungan)
**Test command**: `bun -e lookup(...)` untuk localhost, wordpress.org, domain tak-ada.
**Sample output**: localhost → ::1, 127.0.0.1 (bisa diblokir). Nama publik → 198.18.138.x (IP placeholder proxy egress; bahkan domain tak-ada resolve ke rentang itu, lalu fetch yang gagal).
**Processing**: blokir hostname localhost/*.local/*.internal, IP literal privat/loopback/link-local/reserved, dan hasil resolusi yang seluruhnya privat/loopback/link-local; rentang 198.18.0.0/15 diperlakukan sebagai placeholder proxy (bukan target privat nyata). Setiap redirect divalidasi ulang dengan aturan sama, maks 5 redirect, timeout pendek, batas ukuran respons, user-agent jujur 'CELAH prototype'.

## Long-term data behavior
- **Refresh policy**: tidak ada refresh terjadwal; scan hanya saat pengguna menekan Scan. Katalog KEV di-cache 24 jam.
- **Growth**: tiap scan tersimpan satu baris riwayat (target, waktu, ringkasan vonis, hasil JSON); daftar riwayat menampilkan scan terakhir, bisa dibuka lagi dan dihapus.
- **Ordering**: temuan terurut risiko (KEV + severity + EPSS), lalu komponen belum terverifikasi, lalu stack terdeteksi.
- **Time semantics**: waktu scan adalah instants, ditampilkan waktu lokal penampil (Asia/Jakarta untuk ADE).

## Rejected approaches
- **Tried**: OSV ecosystem WordPress untuk CVE WordPress core/plugin.
  **Why rejected**: query nyata mengembalikan kosong untuk versi yang diketahui rentan; mengklaim 'tidak terdampak' dari kekosongan itu false negative. Komponen WordPress ditampilkan jujur sebagai belum tercocokkan CVE-nya di prototype.
- **Tried**: data contoh/demo agar halaman terlihat penuh.
  **Why rejected**: dilarang eksplisit; kosong berarti kosong, versi tak terbukti = 'Belum terverifikasi'.

## Detail expansion (2026-12-30, "terlalu polos, tambah detail")
- Kepala laporan: judul halaman + favicon terdeklarasi, URL final, HTTP, waktu, durasi, header Server mentah, jumlah aset dirujuk, jumlah berkas bukti diperiksa, jumlah komponen — semua dari respons target nyata.
- Temuan CVE diperluas dari payload OSV yang sama: vektor CVSS, rentang terdampak (events introduced/fixed/last_affected atau daftar versions), references advisory (maks 6, dedupe); EPSS kini membawa percentile; KEV kini menyimpan dateAdded per CVE (cache kev_cache format objek; cache array lama otomatis diperbarui).
- Permukaan publik: header keamanan (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy) dari respons final, rantai redirect per hop, script pihak ketiga + SRI terstruktur.
- Sertifikat TLS diambil nyata lewat privileged tlsProbe (node:tls, port 443, hanya hostname publik non-IP yang sudah lolos fetch halaman utama): issuer, subjek, masa berlaku, sisa hari, protokol, status verifikasi rantai. Gagal = ditampilkan tidak bisa diambil, tidak dikarang.
- Laporan lama tanpa field detail dinormalisasi dengan nilai kosong jujur saat dibuka dari riwayat.
