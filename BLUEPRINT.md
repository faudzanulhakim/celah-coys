# CELAH — Web Deteksi CVE Domain Publik

> Pengganti arah LOOPGUARD (keputusan ADE, 2026-12-30): bukan alat lokal, melainkan **web** untuk mendeteksi kerentanan CVE dari domain publik / web apps.
>
> Nama final: **CELAH** (dipilih ADE, 2026-12-30). Ketersediaan domain dan merek dagang belum dicek; cek sebelum repo/rilis publik.
>
> Tagline: **Temukan celah CVE di domain publikmu, lengkap dengan buktinya.**

## 1. Produk dalam satu kalimat

Pengguna memasukkan domain publik, web ini mem-fingerprint teknologi yang terlihat dari luar (web server, framework, CMS + plugin/theme, library JavaScript, script pihak ketiga), menentukan versinya dari bukti yang bisa diperiksa, lalu me-render CVE yang cocok dengan versi itu beserta severity, status eksploitasi aktif, dan versi perbaikannya.

Contoh hasil:

```text
BAHAYA  WordPress 6.4.2 · plugin Contact Form 7 5.8.3
        CVE-2024-XXXXX · High 8.8 · dieksploitasi aktif (KEV)
        Bukti versi: /wp-content/plugins/contact-form-7/readme.txt → Stable tag: 5.8.3
        Perbaiki: update plugin ke 5.8.4+
```

## 2. Bedanya dengan yang sudah ada

Fingerprint teknologi dan pencocokan CVE bukan hal baru: Wappalyzer/WhatWeb mengidentifikasi stack, Retire.js menandai library JS rentan, WPScan memeriksa WordPress, dan Nuclei menjalankan template CVE. Nilai produk ini bukan di daftar teknologinya, melainkan di tiga hal:

1. **Bukti di setiap klaim.** Tiap CVE menampilkan dari mana versi diketahui (header, file, hash aset, readme plugin), rentang versi terdampak, dan kenapa kondisi CVE-nya terpenuhi di domain ini. Tanpa bukti versi, tidak ada vonis CVE.
2. **Anti false positive.** Banner server tua tidak otomatis jadi belasan CVE: patch backport distro, versi yang disembunyikan CDN/WAF, dan library yang tidak terpakai harus menurunkan keyakinan, bukan menaikkan alarm.
3. **Pantau terus, bukan scan sekali.** Domain terverifikasi disimpan stack-nya; saat CVE baru terbit yang cocok dengan stack itu, pengguna diperingatkan tanpa scan agresif berulang.

Bedanya dengan VANTHEX: ini bukan pentest toolkit dan bukan OSINT. Satu fungsi saja — CVE dari permukaan publik domain — dibuat simpel rapih untuk pemilik web dan tim kecil.

## 3. Pengguna

- Pemilik website/UMKM/agency yang ingin tahu apakah webnya memakai komponen rentan.
- Developer yang merilis web apps dan ingin cek cepat sebelum/sesudah deploy.
- IT infrastructure yang memantau banyak domain perusahaan.
- Bug bounty hunter untuk triase awal domain in-scope (mode terverifikasi/izin tetap berlaku).

## 4. Dua mode scan

### Mode cepat (publik, tanpa login)

- Hanya mengambil yang memang publik: halaman utama, aset JS/CSS yang dirujuk, header respons, sertifikat TLS, DNS publik.
- Sejumlah kecil path identitas yang dikenal (mis. `/wp-json/`, favicon) dengan rate limit ketat.
- Tanpa brute force, tanpa enumerasi direktori, tanpa payload eksploitasi.
- Hasil: stack terdeteksi + CVE yang cocok dengan bukti versi yang terlihat.

### Mode terverifikasi (pemilik domain)

- Verifikasi kepemilikan via DNS TXT, file `/.well-known/`, atau meta tag.
- Membuka pemeriksaan lebih dalam: enumerasi plugin/theme CMS, inventaris subdomain dari sumber publik, riwayat scan, pemantauan CVE baru, dan alert.
- Scan terjadwal ringan; stack yang sama tidak di-scan ulang agresif, cukup dicocokkan ke CVE baru.

Mode cepat tidak boleh menjadi alat memetai web orang lain secara agresif: rate limit per domain dan per IP pengguna, antrean adil, dan blokir target non-publik.

## 5. Yang dideteksi

| Lapisan | Contoh | Sumber bukti versi |
| --- | --- | --- |
| Edge/server | nginx, Apache, IIS, Cloudflare | Header `Server`, halaman error, TLS |
| Runtime/framework | PHP, Laravel, Next.js, Nuxt, Django, Rails, Express | Header, cookie, pola aset, endpoint versi publik |
| CMS | WordPress, Drupal, Joomla, Magento | Meta generator, `/wp-json/`, file versi publik |
| Plugin/theme CMS | Contact Form 7, Elementor, WooCommerce | `readme.txt`, header file, hash aset |
| Library JS | jQuery, React, Angular, Vue, Lodash, Bootstrap | Nama file CDN, komentar versi, hash file, source map publik |
| Script pihak ketiga | analytics, chat widget, payment JS | URL script + versi, ada/tidak SRI |
| End-of-life | PHP 7.4, jQuery 1.x, WordPress lama | Versi terdeteksi vs data endoflife.date |

Di luar lingkup: port scanning, eksploitasi, bypass WAF, credential testing, dan kerentanan logika bisnis. Itu wilayah pentest, bukan produk ini.

## 6. Cara kerja

```text
Domain publik
   │
   ├─► Validasi target: DNS publik, blokir IP privat/loopback (anti-SSRF)
   ├─► Ambil halaman + aset yang dirujuk (rate-limited, tanpa JS execution berat)
   ├─► Fingerprint: header, HTML, cookie, URL aset, hash file, path identitas
   ├─► Tentukan versi + bukti + tingkat keyakinan
   ├─► Cocokkan CVE: OSV/GHSA/NVD per produk+versi, saring rentang & kondisi
   ├─► Perkaya: CISA KEV, EPSS, end-of-life, versi perbaikan
   └─► Render: vonis + kartu CVE + bukti + langkah perbaikan
```

Mesin fingerprint dibuat sendiri dengan signature sebagai data deklaratif. Tidak menginvokasi scanner siap pakai; library standar dan sumber data publik boleh dipakai.

## 7. Render CVE

Satu CVE, satu blok datar. Halaman hasil simpel rapih: ringkasan satu baris di atas, daftar temuan terurut risiko, detail dibuka saat diklik.

```text
BAHAYA   jQuery 1.12.4 · dimuat di halaman utama
         CVE-2020-11022 · Medium 6.9 · EPSS 0.31
         XSS lewat HTML yang tidak disanitasi pada .html()
         Bukti: /assets/jquery-1.12.4.min.js (hash cocok rilis resmi)
         Perbaiki: upgrade jQuery ke 3.5.0+
```

Aturan render:

- Baris pertama: vonis, komponen, versi, di mana ditemukan.
- Baris CVE: ID, severity, CVSS, KEV/EPSS bila ada.
- Satu kalimat dampak bahasa manusia.
- Bukti versi selalu tampil dan bisa diklik untuk detail mentahnya.
- Perbaikan konkret: versi aman dan langkah update-nya.
- Komponen aman/EOL/update tersedia diringkas terpisah, tidak dicampur alarm CVE.

## 8. Tingkat keyakinan (anti false positive)

| Label | Arti |
| --- | --- |
| **Terkonfirmasi terdampak** | Versi terbukti kuat, masuk rentang terdampak, kondisi CVE terpenuhi |
| **Kemungkinan terdampak** | Versi dari bukti sedang (banner/header), rentang cocok, tetapi backport/kondisi belum bisa dipastikan |
| **Belum terverifikasi** | Produk terdeteksi, versi tidak terbukti — CVE tidak diklaim |
| **Tidak terdampak** | Versi terbukti di luar rentang atau sudah versi perbaikan |
| **End-of-life** | Bukan CVE spesifik, tetapi versi tidak lagi menerima patch keamanan |

Aturan keras:

- Banner `Apache/2.4.6` di distro dengan backport tidak boleh dirender sebagai belasan CVE terkonfirmasi; maksimal `Kemungkinan` dengan catatan backport.
- Library yang ada di bundle tetapi tidak terbukti terpakai ditandai apa adanya, bukan dinaikkan jadi bahaya.
- Versi dari nama file yang bisa dipalsukan/diminifikasi tanpa hash cocok = bukti sedang, bukan kuat.
- CDN/WAF yang menyembunyikan origin membuat lapisan server `Belum terverifikasi`, bukan aman.
- Data CVE menampilkan tanggal sinkronisasi terakhir; hasil lama diberi label umur data.

## 9. Sumber data

- **OSV.dev + GitHub Advisory Database** — pencocokan paket/versi ekosistem (npm, Packagist, PyPI, dan lain-lain).
- **NVD** — CVE produk non-ekosistem (server, CMS) lewat CPE, dengan pemetaan produk yang dikurasi manual agar tidak salah pasang.
- **WPScan/advisory CMS** — data plugin/theme WordPress; perhatikan lisensi sumber sebelum dipakai komersial.
- **CISA KEV** — dieksploitasi aktif. **FIRST EPSS** — prioritas.
- **endoflife.date** — status dukungan versi.

Sinkronisasi berkala ke database lokal produk; scan tidak bergantung pada API eksternal saat itu juga.

## 10. Halaman web

```text
/                 Input domain + tombol Scan + contoh hasil
/hasil/<id>       Ringkasan, daftar temuan, detail CVE, ekspor laporan
/domain           Domain terverifikasi milik pengguna + status pantauan
/domain/<id>      Stack tersimpan, riwayat, alert CVE baru
```

Satu tombol utama di halaman depan. Tanpa dashboard ramai, tanpa card bertumpuk, tanpa teks penjelasan berlebihan. Laporan bisa diekspor HTML/PDF dan dibagikan lewat tautan terbatas.

## 11. Arsitektur

- **Frontend web** responsif, ringan, tanpa framework berat bila tidak perlu.
- **API + antrean worker** untuk scan; scan berjalan asinkron dengan progres yang jujur (tahap yang sedang berjalan, bukan spinner tanpa info).
- **Mesin fingerprint** signature deklaratif + pengambil aset yang aman.
- **Database** domain, stack, hasil scan, cache CVE; **sinkronisasi CVE** terjadwal.
- **Pemantauan** mencocokkan CVE baru ke stack tersimpan dan mengirim alert.

Keamanan produk sendiri (wajib, karena menerima URL dari publik):

- Anti-SSRF: resolusi DNS divalidasi, IP privat/loopback/link-local diblokir, redirect divalidasi ulang, batas ukuran dan waktu respons.
- Rate limit per pengguna, per IP, dan per domain target; antrean tidak bisa dibanjiri satu pihak.
- User-agent jujur dengan halaman penjelasan dan cara opt-out untuk pemilik domain.
- Hasil scan domain orang lain tidak dipublikasikan; tautan hasil memakai token acak.
- Tidak menyimpan isi halaman target melebihi bukti yang dibutuhkan.

## 12. Lingkup MVP

Masuk:

- Mode cepat publik + mode terverifikasi DNS TXT.
- Fingerprint: server header, PHP/Laravel, Next.js/Nuxt, WordPress core + plugin/theme populer, library JS populer, script pihak ketiga + SRI.
- Pencocokan CVE OSV/GHSA/NVD + KEV/EPSS + end-of-life.
- Render hasil dengan bukti dan tingkat keyakinan, ekspor laporan.
- Simpan domain terverifikasi + alert CVE baru via email/Telegram.

Di luar MVP: subdomain enumeration mendalam, CMS selain WordPress, scan terautentikasi, API publik, tim/multi-user.

## 13. Pengujian

- Fixture situs contoh dengan stack dan versi yang diketahui, termasuk kasus backport dan versi tersembunyi CDN.
- Uji anti-FP: versi aman tidak menghasilkan CVE, banner saja tidak jadi terkonfirmasi, library tak terpakai tidak jadi bahaya.
- Uji anti-SSRF: domain yang resolve ke IP privat, redirect ke internal, DNS rebinding.
- Uji beban antrean dan rate limit.
- Setiap signature baru wajib fixture positif dan negatif.

## 14. Roadmap

1. **Mesin inti** — pengambil aset aman, fingerprint WordPress + JS library + server, pencocokan CVE, halaman hasil.
2. **Verifikasi + pantau** — kepemilikan domain, stack tersimpan, alert CVE baru, riwayat.
3. **Perluas cakupan** — framework/CMS berikutnya, API, laporan tim.

## 15. Ukuran keberhasilan

- Pengguna menemukan komponen rentan nyata di domainnya pada scan pertama.
- CVE terkonfirmasi yang ternyata false positive mendekati nol; setiap laporan FP jadi fixture.
- Hasil bisa dipahami pemilik web non-teknis: apa yang rentan, buktinya apa, perbaiki bagaimana.
- Alert CVE baru sampai sebelum pengguna tahu dari berita.

## 16. Keputusan terbuka

1. Domain dan merek dagang CELAH.
2. Bahasa antarmuka default: Indonesia atau Inggris.
3. Sumber data plugin WordPress dan lisensinya.
4. Batas mode cepat tanpa login (jumlah scan, kedalaman) untuk mencegah penyalahgunaan.
