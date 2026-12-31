# CELAH

[English](README.md) · [Bahasa Indonesia](README.id.md)

**Temukan celah CVE di domain publikmu, lengkap dengan buktinya.**

CELAH adalah web open source tanpa login yang memindai domain publik,
mem-fingerprint teknologi dan versi yang terekspos, lalu menampilkan CVE
yang cocok beserta bukti versinya. Siapa pun bisa memakai instance publik
atau menjalankan sendiri dalam hitungan menit.

UI-nya dwibahasa (Indonesia/Inggris): default mengikuti bahasa browser,
dan toggle ID | EN di kepala halaman menggantinya secara manual. Pilihanmu
tersimpan di localStorage browser.

## Fitur

- **Scan tanpa login** — isi domain publik, satu tombol Scan, empat tahap
  pemeriksaan dengan progres yang terlihat.
- **Fingerprint luas** — 300+ pola deteksi framework, library, CMS
  (termasuk plugin/theme WordPress), runtime, server, dan build tool,
  hanya dari bukti yang bisa diperiksa: nama file berversi, banner file,
  meta generator, marker HTML khas, path aset, header/cookie khas.
- **Render headless + analisis bundle JS** — dengan `CELAH_RENDER=1`
  (default di image GHCR yang menyertakan Chromium sistem) halaman
  utama benar-benar dirender Chromium headless dengan user agent jujur
  CELAH: semua request browser diintersep dan divalidasi anti-SSRF,
  download ditolak, tanpa klik/form submit, marker framework dan versi
  dibaca dari DOM hasil render. Bila render mati/gagal, deteksi SPA
  jatuh ke analisis bundle JS dan laporan melabeli metodenya apa
  adanya. Chromium membuat image jauh lebih besar (ratusan MB); setel
  `CELAH_RENDER=0` untuk melewati render.
- **Permukaan subdomain dari CT log** — nama subdomain hanya dari
  sertifikat publik di Certificate Transparency log crt.sh (cache 24
  jam, tanpa tebakan/enumerasi); 40 teratas dicek permukaan ringannya, yang menarik (hidup, stack berversi, judul publik admin/login) ditandai dan tampil dulu.
  Kegagalan crt.sh tidak menggagalkan laporan utama, dan CVE subdomain
  hanya terbukti lewat scan penuh per subdomain.
- **Pencocokan CVE** — OSV/GHSA untuk paket npm (alias GHSA ditampilkan
  eksplisit), advisory WPVulnerability untuk WordPress/PHP/nginx/Apache,
  dan NVD lewat peta CPE terkurasi untuk komponen non-ekosistem
  (nginx, Apache httpd, PHP, OpenSSL, Node.js, IIS, LiteSpeed, Tomcat,
  WordPress core), didedupe lintas sumber dengan sumber tercantum per
  temuan, diperkaya status eksploitasi aktif CISA KEV dan probabilitas
  eksploitasi FIRST EPSS. Respons NVD di-cache 24 jam di SQLite;
  `NVD_API_KEY` opsional.
- **Label keyakinan jujur** — Terkonfirmasi terdampak, Kemungkinan
  terdampak, Belum terverifikasi, Tidak terdampak, End-of-life. Banner
  server tidak pernah jadi CVE terkonfirmasi (backport distro), dan
  komponen tanpa bukti versi tidak diklaim rentan maupun aman.
- **Laporan detail** — vonis, cabang retak per temuan sebanding
  CVSS/EPSS/KEV, bukti versi persis, rentang terdampak, versi perbaikan,
  referensi, header keamanan, TLS, redirect, script pihak ketiga + SRI,
  `security.txt`, robots.txt, manifest PWA, service worker yang dirujuk,
  hash favicon, source map publik, referensi API/GraphQL/WebSocket yang
  dirujuk situs sendiri (hanya dicatat, tidak dipanggil), layanan pihak
  ketiga (analytics/payment/chat/font/captcha), dan halaman sitemap
  yang diperiksa.
- **Link laporan ber-token** — laporan dibagikan lewat token acak,
  tanpa daftar publik. Salin ringkasan, unduh JSON, ekspor PDF, dan
  badge SVG.
- **Pantauan domain tanpa login** — simpan stack sebagai baseline dengan
  token pemilik rahasia; CELAH memeriksa ulang ke sumber advisory secara
  berkala dan mengirim webhook hanya bila ada CVE baru yang cocok.
- **Mode pemilik terverifikasi** — buktikan domain milikmu (DNS TXT
  `_celah-verify.<domain>`, `/.well-known/celah-verify.txt`, atau meta
  tag `celah-verify`; token sekali pakai, verifikasi berlaku 30 hari,
  token pemilik rahasia tinggal di browser dan server hanya menyimpan
  hash-nya), putihkan user agent persis CELAH
  `CELAH/0.1 (+https://github.com/faudzanulhakim/celah-coys)` di WAF-mu
  sendiri, lalu scan dalam domainmu: sampai 30 halaman sitemap,
  inventaris aset lebih besar, dan versi plugin/theme yang sudah
  terdeteksi saja. Tanpa menyamar, tanpa bypass WAF — izinnya dari
  pemilik, dan verifikasi bisa dicabut kapan pun.
- **Badge dinamis** — SVG status dari scan terakhir per domain atau per
  token laporan, siap dipasang di README/website.
- **API publik** — scan penuh satu endpoint untuk CI/CD dan integrasi,
  plus CLI (lihat di bawah).
- **Anti-abuse bawaan** — rate limit per IP, batas scan bersamaan,
  cache hasil, anti-SSRF berlapis (lihat [SECURITY.md](SECURITY.md)).

## Privasi: riwayat dan retensi laporan

- **Riwayat hanya hidup di browsermu.** Riwayat scan tersimpan di
  localStorage browser yang menjalankan scan. Tidak ada daftar riwayat
  bersama — pengunjung lain tidak bisa melihat scan-mu, dan menghapus
  penyimpanan browser menghapus riwayatmu.
- **Laporan server bersifat temporary.** Laporan yang tersimpan di server
  terhapus otomatis setelah 24 jam secara default
  (`REPORT_RETENTION_HOURS=24`; isi `0` untuk mematikan). Link laporan
  berhenti bekerja setelah laporannya terhapus, jadi unduh JSON/PDF-nya
  bila butuh salinan yang awet.
- Laporan hanya bisa dibuka lewat token acaknya; tidak ada cara mendaftar
  atau menebak laporan orang lain.

## Menjalankan

### Docker (disarankan)

Image siap pakai dari GHCR, tanpa build:

```bash
docker run -d --name celah -p 3000:3000 -v celah-data:/data ghcr.io/faudzanulhakim/celah:latest
```

Atau build dari source:

```bash
git clone https://github.com/faudzanulhakim/celah-coys.git
cd celah-coys
docker compose up -d --build
```

Buka `http://localhost:3000`. Data SQLite tersimpan di volume
`celah-data`. Ganti port lewat `PORT=8080 docker compose up -d`.

### Lokal dengan Bun

Butuh [Bun](https://bun.sh) 1.3+.

```bash
bun install
bun run build
bun run start        # http://localhost:3000
```

Pengembangan: `bun run dev` (build client sekali, server watch).
Typecheck: `bun run typecheck`.

## Deploy VPS + reverse proxy

Jalankan container, lalu terminasi TLS di Caddy/Nginx:

```bash
TRUST_PROXY=1 docker compose up -d --build
```

Contoh Caddy:

```caddyfile
celah.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

Contoh Nginx:

```nginx
server {
    listen 443 ssl;
    server_name celah.example.com;
    # ssl_certificate ...; ssl_certificate_key ...;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Set `TRUST_PROXY=1` hanya bila proxy itu satu-satunya jalan masuk,
agar rate limit per IP membaca `X-Forwarded-For` dengan benar.
Untuk instance publik, jalankan CELAH di jaringan tanpa akses ke
layanan internal — baca batas pinning koneksi di
[SECURITY.md](SECURITY.md).

## Konfigurasi

Lihat [.env.example](.env.example). Yang utama:

| Env | Default | Arti |
| --- | --- | --- |
| `PORT` | `3000` | Port HTTP |
| `HOST` | `0.0.0.0` | Alamat bind |
| `DATA_DIR` | `./data` | Direktori SQLite |
| `RATE_LIMIT_PER_HOUR` | `10` | Scan nyata per IP per jam (`0` = tanpa batas) |
| `MAX_CONCURRENT_SCANS` | `3` | Scan bersamaan maksimum global |
| `SCAN_CACHE_TTL_MS` | `3600000` | Cache hasil scan domain sama (`0` = mati) |
| `TRUST_PROXY` | `0` | Percaya `X-Forwarded-For` dari reverse proxy |
| `MONITOR_REFRESH_MS` | `3600000` | Interval pemeriksaan pantauan (`0` = mati) |
| `REPORT_RETENTION_HOURS` | `24` | Jam sebelum laporan server terhapus otomatis (`0` = mati) |
| `CELAH_RENDER` | `1` di image GHCR, mati di luar itu | Render Chromium headless (`0` = analisis bundle saja) |
| `CELAH_CHROMIUM_PATH` | terdeteksi otomatis | Path binary Chromium sistem |
| `NVD_API_KEY` | kosong | API key NVD opsional untuk rate limit lebih longgar |

## API

```bash
# Scan penuh (tiga tahap di server)
curl -X POST https://celah.example.com/api/scan \
  -H 'content-type: application/json' \
  -d '{"target":"example.com"}'

# Buka laporan ber-token
curl https://celah.example.com/api/report/<token>

# Health check
curl https://celah.example.com/healthz
```

Respons scan berisi `result` (vonis, temuan, komponen, bukti) dan
`shareToken` untuk link laporan. Rate limit dan cache yang sama dengan
UI berlaku.

## CLI

`cli/celah.ts` adalah thin client untuk server CELAH, dibuat untuk gate
CI/CD:

```bash
# Scan ke server CELAH (default: $CELAH_API atau http://localhost:3000)
bun cli/celah.ts scan example.com --api https://celah.example.com

# Laporan JSON penuh
bun cli/celah.ts scan example.com --json

# Gagalkan build bila ada temuan dieksploitasi aktif (KEV), atau CVE apa pun
bun cli/celah.ts scan example.com --fail-on-kev
bun cli/celah.ts scan example.com --fail-on-cve
```

Kode keluar: `0` ok, `1` ambang terlampaui (`--fail-on-kev` /
`--fail-on-cve`), `2` kesalahan pemakaian atau jaringan.

Contoh CI (GitHub Actions), menahan deploy bila ada temuan KEV:

```yaml
- name: CELAH scan
  run: bun cli/celah.ts scan example.com --api https://celah.example.com --fail-on-kev
```

## Badge

Badge status dari scan terakhir sebuah domain:

```markdown
[![CELAH](https://celah.example.com/badge/example.com.svg)](https://celah.example.com)
```

Atau badge yang terikat ke satu laporan ber-token:

```markdown
[![CELAH](https://celah.example.com/badge/token/<token>.svg)](https://celah.example.com/?laporan=<token>)
```

Domain yang belum pernah discan menampilkan badge "Belum terverifikasi",
bukan klaim aman.

## Batasan yang jujur

- CELAH hanya membaca permukaan publik yang sopan: homepage, aset yang
  dirujuk, beberapa halaman sitemap, `security.txt`, dan path identitas
  yang dikenal. Tanpa brute force, tanpa enumerasi direktori, tanpa
  payload eksploitasi, tanpa kredensial.
- Target non-publik (localhost, alamat privat, suffix internal) selalu
  ditolak.
- Komponen yang versinya tidak terekspos, atau lapisan origin di balik
  CDN/WAF, ditandai **Belum terverifikasi** — bukan aman.
- Pinning koneksi fetch ke IP tervalidasi belum tersedia di runtime
  Bun; mitigasi dan rekomendasi deploy-nya ada di
  [SECURITY.md](SECURITY.md).
- Data CVE berasal dari OSV, WPVulnerability, CISA KEV, dan FIRST EPSS;
  kesegaran datanya mengikuti sumber-sumber itu.

## Kontribusi

Issue dan pull request diterima. Prinsip yang tidak bisa ditawar:

1. **Bukti sebelum klaim** — versi dan CVE hanya dari bukti yang bisa
   diperiksa; pola deteksi baru wajib khas dan anti-false-positive.
2. **Kosong berarti kosong** — tidak ada temuan, versi, atau skor karangan.
3. **Sopan ke target** — tanpa brute force, payload, atau enumerasi.
4. Jalankan `bun run typecheck` dan buktikan perubahan deteksi dengan
   scan nyata ke domain publik sebelum membuka PR.

Lihat `BLUEPRINT.md` untuk arah produk dan `DESIGN.md` untuk sistem visual.

## Lisensi

[MIT](LICENSE)
