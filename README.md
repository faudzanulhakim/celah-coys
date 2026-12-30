# CELAH

Temukan celah CVE di domain publikmu, lengkap dengan buktinya.

CELAH adalah prototype web yang memindai domain publik, mem-fingerprint teknologi web dan versi yang terekspos, lalu menampilkan CVE yang cocok beserta bukti versinya.

## Fitur prototype

- Input domain publik dan satu tombol Scan
- Fingerprint server, framework, CMS/plugin, dan library JavaScript
- Pencocokan CVE melalui OSV, diperkaya status KEV dan EPSS
- Label keyakinan: terkonfirmasi, kemungkinan, atau belum terverifikasi
- Detail CVSS, EPSS, KEV, rentang terdampak, referensi, dan langkah perbaikan
- Permukaan publik: header keamanan, redirect, dan script pihak ketiga
- Riwayat scan, salin ringkasan, dan unduh JSON
- Target non-publik seperti localhost dan alamat privat ditolak

## Catatan runtime

Prototype ini dibangun sebagai Muse Space. Source client dan server actions disertakan apa adanya; menjalankan di luar runtime Muse Space memerlukan adaptasi lapisan `@hatch/space-sdk` dan penyimpanan datanya.

## Batasan yang diketahui

- Pencocokan CVE WordPress, PHP, dan server belum tercakup; hasil ditandai belum terverifikasi, bukan aman.
- Mode pemilik terverifikasi, monitoring, dan alert belum dibangun.
- Perlindungan DNS rebinding pada safeFetch sudah dimitigasi, tetapi belum dipin penuh.

Lihat `BLUEPRINT.md` untuk arah produk dan `DESIGN.md` untuk sistem visual.
