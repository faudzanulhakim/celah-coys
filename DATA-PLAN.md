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

## Redesign bidang kaca dampak (2026-12-30, "ga menarik ga modern gapunya ciri khas masih keliatan AI")
- Referensi shipped di luar centroid SaaS keamanan, screenshot diarsipkan di `.slopbane/refs/`: EarthquakeLiveMap https://earthquakelivemap.com/ (bidang observasi + angka kejadian), Teenage Engineering OP-1 https://teenage.engineering/products/op-1 (objek aluminium + label instrumen), foto kaca retak Wikimedia https://commons.wikimedia.org/wiki/File:Broken_car_window_truck_2015-09-14b.JPG (fraktur radial-konsentris), fisika forensik kaca https://www.beyondevidence.in/courses/forensic-physics?module=1 (aturan retak radial/konsentris).
- Sintesis di DESIGN.md (ditulis ulang dari nol, token persis theme.css): permukaan publik target = bidang kaca berbingkai aluminium, cabang retak dari data nyata (panjang CVSS, tebal EPSS, merah KEV), form di bingkai, rel arsip insiden, ledger bukti satu permukaan. Mesin scan dan data tidak berubah.

## Pelembutan UI (2026-12-30, "Jangan kakuu UI nya")
- Tampilan saja: bingkai aluminium/sekrup/tepi tajam dibuang, bidang kaca cair frosted membulat, retakan kurva organik bercahaya halus, kontrol membulat premium, spacing lega. Sumber data, mesin scan, dan isi laporan persis sama.

## Perluasan deteksi framework & library (2026-12-30, "Tambah deteksi framework dan library lebih banyak")
- Katalog LIB_DEFS 42 definisi (framework: Angular, AngularJS, Vue+Router/Vuex/Pinia, React, Svelte, Preact, Lit, Solid, Alpine.js, HTMX, Ember, Backbone, Qwik, Remix, Redux; library: jQuery UI, jQuery, Lodash, Underscore, Moment, Axios, Bootstrap, Popper v1/v2, Swiper, GSAP, Three.js, D3, Chart.js, Leaflet, Video.js, CKEditor, TinyMCE, DOMPurify, Handlebars, Mustache, Socket.IO, Tailwind CSS, Font Awesome). Token wajib segmen/nama file khas; token pendek (vue, react, d3, three, lit, ember, moment, alpine, redux, popper, tailwind, purify) wajib di nama file atau pola berversi token@versi / /token/versi/ / token-versi. Versi dari pola path, ?ver=, atau banner file tahap 2 (termasuk REVISION Three.js → 0.x.0, banner CSS Tailwind/Bootstrap/Font Awesome dari maks 3 CSS terkompilasi).
- 34 marker HTML khas (ng-version ber-versi kuat, _nghost-, data-reactroot, data-v-app, __NUXT__, __NEXT_DATA__, data-sveltekit/h, astro-island, ___gatsby, __remixContext, ember-view, x-data, hx-*, q:version ber-versi kuat, _$HY, __REDUX_DEVTOOLS, variabel --tw-*, class fa-solid, webpackChunk, parcelRequire, /@vite/client, drupalSettings, option=com_*, Mage.Cookies, Shopify.theme, csrfmiddlewaretoken, csrf-param authenticity_token, __VIEWSTATE, sf-toolbar, YII_CSRF_TOKEN, __docusaurus), 10 marker path aset (/_next/, /_nuxt/, /_astro/, /_app/immutable/, /page-data/, Drupal, Joomla, Magento, Ghost, cdn.shopify.com), Vite produksi dua sinyal (module ber-hash /assets/ + modulepreload), Tailwind Play CDN.
- Backend/CMS: generator dikenal 13 (WordPress, Drupal, Joomla, Ghost, Magento, Hugo, Jekyll, Astro, Gatsby, Docusaurus, VitePress, Next.js, Nuxt), X-Powered-By dikenal (Express, Next.js, ASP.NET, Nuxt), X-AspNet-Version, X-Drupal-Cache, X-Application-Context (Spring), Server Werkzeug→Flask, cookie khas (laravel_session, ci_session, csrftoken, ASP.NET_SessionId, _shopify_y, mage-cache-sessid). Spring hanya dari header khas; JSESSIONID polos tidak dipakai (terlalu generik).
- OSV npm teruji nyata untuk paket baru: moment@2.29.1, axios@0.21.0, dompurify@2.3.0, handlebars@4.7.6, underscore@1.12.0, @angular/core@16.0.0, next@14.0.0, svelte@4.0.0 semua mengembalikan vulns. Komponen ber-versi + paket npm jelas dicocokkan OSV+KEV+EPSS; tanpa versi/pemetaan = Belum terverifikasi, tanpa CVE karangan. CKEditor 5+ tidak dicocokkan ke paket ckeditor4.
- Stack terurut framework→CMS→plugin/theme→library→build tool→runtime→server→script; ringkasan meta menampilkan jumlah framework/library. Kind baru "build" (Vite/Webpack/Parcel). Batas bukti tahap 2 naik: banner JS maks 14, total maks 24, prioritas banner > CSS > WordPress.
- Verifikasi nyata 2026-12-30: getbootstrap.com/docs/3.4/ tetap Bahaya 6 CVE terkonfirmasi 1 KEV (jQuery 1.12.4 + Bootstrap 3.4.1 banner kuat); example.com bersih tanpa temuan karangan; react.dev Next.js dari path /_next/ (versi tidak terekspos, jujur belum terverifikasi); vuejs.org VitePress v2.0.0-alpha.17 dari generator, OSV diperiksa tanpa temuan; angular.dev Angular dari _nghost- tanpa versi terekspos; astro.build Astro v7.5.2 dari generator, OSV diperiksa; wordpress.org WordPress 7.3-alpha + plugin/theme seperti sebelumnya.
