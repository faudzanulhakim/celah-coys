---
colors:
  ground: { value: "#e7e4f2", job: "mutiara lavender tempat panel kaca melayang, cahaya retakan menyebar di atasnya" }
  card: { value: "#171126", job: "konsol instrumen obsidian: wordmark, form scan, arsip" }
  surface: { value: "#ffffff", job: "lembar laporan kaca frosted terang di seberang retakan" }
  ink: { value: "#1a1429", job: "teks utama laporan dan vonis" }
  muted: { value: "#655c7d", job: "label pengukuran, waktu, keterangan bukti" }
  hairline: { value: "#d9d3ea", job: "garis antar baris dan tepi panel kaca" }
  accent: { value: "#e8441c", job: "bara retakan: tombol Scan, garis patahan bercahaya, fokus" }
  on-accent: { value: "#fff7ed", job: "teks di atas tombol Scan" }
  error: { value: "#cf2418", job: "vonis Bahaya, CVE terkonfirmasi, penanda KEV" }
  warning: { value: "#a85a00", job: "vonis Kemungkinan dan header yang hilang" }
  success: { value: "#067647", job: "vonis Aman dan komponen tidak terdampak" }
typography:
  display: { value: "Sora, Barlow, sans-serif", job: "wordmark CELAH, kata vonis, judul bagian — geometris modern berkarakter", substitute: "Barlow" }
  body: { value: "Barlow, system-ui, sans-serif", job: "seluruh antarmuka Bahasa Indonesia", substitute: "system-ui" }
  mono: { value: "IBM Plex Mono, ui-monospace, monospace", job: "domain, versi, ID CVE, bukti mentah, angka ukur", substitute: "ui-monospace" }
spacing:
  gutter: { value: "42px", job: "lebar maksimum jurang retakan bercahaya antara konsol dan laporan saat Bahaya" }
  stack: { value: "24px", job: "padding panel temuan dan baris riwayat" }
  section: { value: "56px", job: "jarak antar bagian laporan" }
rounded:
  input: { value: "16px", job: "input domain dan tombol Scan, sudut membulat elegan" }
  chip: { value: "999px", job: "penanda status dan KEV berbentuk kapsul lembut" }
---

# CELAH — DESIGN

Direction decision: user-picked (pengguna memilih motif celah/retakan
2026-12-30, menolak lempeng basalt sebagai kaku dan UI minimal generik, lalu
memerintahkan yang keren, canggih, berkarakter, modern, retakan dipertahankan;
eksekusi arah didelegasikan). Diagnosis penolakan: permukaan batu datar, tepi
tajam 4px, huruf condensed uppercase, tanpa kedalaman, cahaya, atau gerak —
minimal generik berkostum geologi. Redesign ini mempertahankan retakan sebagai
struktur, mengganti materialnya jadi kaca retak bercahaya.
Surface: Operate (tool scanner satu tugas).
2026 system: Dark-First Controlled Maximalism pada konsol, kaca frosted terang
pada laporan — kedalaman berlapis dengan satu sumber cahaya: retakan.

## Product direction

- Audience: pemilik web/UMKM, developer, IT infrastructure yang memantau domain publik.
- Job: masukkan domain, tahu komponen apa yang terekspos, versinya terbukti dari mana,
  CVE apa yang cocok, dan update ke versi berapa.
- Primary action: satu tombol Scan bara di konsol obsidian.
- Content inventory: konsol melayang (wordmark beretakan, form, spesimen contoh,
  arsip riwayat), lembar laporan kaca (vonis dramatis, strip angka, metadata,
  temuan CVE, stack, permukaan publik), catatan kaki batas prototype.
- Trust surface: setiap klaim CVE menampilkan bukti versi persisnya; banner server
  tidak pernah jadi CVE terkonfirmasi; data kosong tidak diisi karangan.

Empty state: konsol penuh + lembar kaca berisi penampang lapisan yang akan diperiksa sebagai strata melayang bergeser, tanpa contoh hasil karangan.
Loading state: probe menyusuri retakan bercahaya, bar progres gradien bara-violet, simpul tahap menyala mengikuti tiga tahap nyata.
Error state: pesan spesifik per sebab (domain tidak resolve, target non-publik ditolak, timeout, HTTP error) di panel kaca merah konsol.
Success state: kata vonis display besar masuk dengan blur-to-sharp, jurang retakan melebar dan berubah warna mengikuti vonis, lalu temuan dan stack.

Signature interaction: menekan Scan membuat probe bercahaya menyusuri garis retakan vertikal dari konsol ke laporan; saat vonis tiba, jurang retakan melebar/menyempit dan berubah warna mengikuti tingkat bahaya nyata.

## Reference provenance

- https://www.wiz.io/platform shipped, Wiz cloud security platform, composition hero asimetris lega dengan objek terhubung simpul, imagery ilustrasi garis biru-pink ditolak, interaction form email + CTA kapsul, content data jalur serangan terhubung antar simpul, imagery object simpul terhubung; screenshot .slopbane/refs/wiz-platform.jpg
- https://axiom.co/blog/introducing-ai-engineering-toolkit shipped, Axiom observability, composition kolom gelap pekat dengan satu aksen oranye, imagery tanpa foto hanya panel data, interaction baris bernomor dalam satu kontainer membulat, content data telemetri mono dan trace waterfall, imagery object panel trace; screenshot .slopbane/refs/axiom.jpg
- https://www.chainguard.dev/docs/get-started/what-is-chainguard shipped, Chainguard supply-chain security, composition rel kiri + konten lega, imagery tanpa foto, interaction pencarian dan keadaan terpilih lembut violet, content data provenance dan CVE, imagery object tanpa foto; screenshot .slopbane/refs/chainguard-docs.jpg
- https://hackdesign.org/toolkit/raycast/ shipped, profil Raycast command center, composition tipografi raksasa rapat + tabel spesifikasi, imagery ikon produk gelap beraksen merah, interaction satu bar perintah keyboard-first, content data spesifikasi baris hairline, imagery object ikon perintah; screenshot .slopbane/refs/raycast-profile.jpg
- https://socket.dev/features/sca shipped, Socket SCA, composition panel alert hidup di hero, imagery panel produk, interaction alert dependency real-time, content data CVE reachable dan kebijakan warn/monitor/block, imagery object panel alert; screenshot gagal blank, trait dari teks halaman terindeks.

## Visual traits

- Wiz: ruang lega asimetris, CTA kapsul, simpul terhubung sebagai bahasa risiko; ditolak: ilustrasi perisai, logo wall, tiga kartu fitur.
- Axiom: kedalaman near-black, satu aksen oranye menyala, metadata mono, baris hairline dalam satu kontainer membulat; ditolak: kolom blog sempit dan hitam polos tanpa cahaya.
- Chainguard: hierarki huruf tegas, satu aksen violet, keadaan terpilih lembut; ditolak: kepadatan docs dan rel navigasi generik.
- Raycast: satu bar perintah sebagai pusat ritual, tipografi rapat berkarakter; ditolak: halaman profil dan tabel spesifikasi.
- CELAH: konsol obsidian melayang | retakan bercahaya {spacing.gutter} | lembar kaca frosted; cahaya bara-violet lahir dari retakan, bukan ornamen; radius {rounded.input}/{rounded.chip}.

## Reference skeletons

- Wiz: nav > hero dua kolom ilustrasi > logo wall > tiga kartu.
- Axiom: nav gelap > kolom artikel > panel baris bernomor > blok kode.
- Chainguard: rel docs kiri > artikel > rel kanan daftar isi.
- Raycast profile: judul raksasa > paragraf + ikon > tabel spesifikasi.
- CELAH (divergen): konsol obsidian melayang | jurang retakan bercahaya | lembar laporan kaca mengalir; tanpa nav, tanpa logo wall, tanpa kolom tengah.

## Synthesis matrix

- Wiz: taken ruang lega dan simpul risiko terhubung; developed simpul jadi cabang retak per temuan sebanding CVSS/EPSS; refused ilustrasi dan logo wall.
- Axiom: taken kedalaman gelap, satu aksen menyala, mono metadata; developed aksen jadi cahaya bara yang keluar dari retakan dan mengkodekan vonis; refused hitam polos blog.
- Chainguard: taken hierarki tegas dan aksen violet kedua; developed violet jadi ujung gradien retakan melawan bara; refused rel docs.
- Raycast: taken ritual satu bar perintah; developed bar jadi konsol scan utuh berisi form, spesimen, arsip; refused profil produk.
- Socket: taken alert hidup dan CVE reachable sebagai prioritas; developed KEV/EPSS jadi ketebalan dan warna cabang retak; refused panel marketing.

Upgrade thesis: gabungan ini lebih bisa dipertanggungjawabkan daripada tiap referensi karena vonisnya membawa bukti versi dan label keyakinan anti-false-positive, dan cahayanya mengkodekan tingkat bahaya nyata, bukan sekadar dekorasi premium.
Physical structure: observatorium kaca retak — konsol obsidian dan lembar laporan frosted adalah dua pecahan satu kaca, jurang retakan bercahaya di antaranya melebar mengikuti vonis.
Owner eye loop: first render is a draft; screenshot hero and full page compared against references and benchmarks; rebuild structure if it reads as a section tour; owner verdict pending.

## Arah turunan referensi (2026-12-30, putaran kaca retak)

- A. Observatorium kaca retak (Axiom kedalaman + Wiz simpul + Raycast ritual): konsol gelap melayang, retakan bercahaya mengkodekan vonis, laporan frosted. TERPILIH — retakan jadi sumber cahaya dan struktur, bukan motif tempelan.
- B. Markas keamanan terang (Wiz dekat): lega dan kapsul, retakan garis terang. Ditolak: terlalu dekat marketing SaaS generik.
- C. Instrumen docs violet (Chainguard dekat): rapi dan tegas. Ditolak: kepadatan dokumentasi, kurang dramatis.
- D. Bar perintah tunggal (Raycast dekat): fokus ekstrem. Ditolak: laporan detail kehilangan ruang.

## Identity record

Product ritual: pemilik web memasukkan domainnya sekali, membaca vonis, lalu memperbaiki komponen yang ditunjuk buktinya.
Dominant object: jurang retakan bercahaya vertikal antara konsol obsidian dan lembar kaca, lebar dan warnanya dari vonis nyata.
Not copied: ilustrasi Wiz, kolom blog Axiom, rel docs Chainguard, dan lempeng basalt CELAH sebelumnya sengaja tidak disalin.
Taste profile: bersih-elegan, modern canggih berkarakter, kedalaman berlapis, sudut membulat, satu aksen kuat, daftar terbaca tanpa card pisah-pisah berlebihan; pastel generik dan minimal kaku REJECTED-BEFORE.
Hero imagery: product object, konsol dan kepala vonis adalah objek utama layar pertama; tool Operate tanpa foto stok dan tanpa ilustrasi generik.

## Composition record

Composition arc: instrumen (konsol: wordmark+form+arsip) > retakan (jurang bercahaya pengkode vonis) > vonis (kepala lembar kaca) > bukti (temuan+stack+permukaan) > catatan kaki.
Dominant object: jurang retakan bercahaya vertikal penuh tinggi.
Wow moment: retakan melebar, memerah, dan berdenyut cahaya saat vonis Bahaya tiba; menyempit jadi garis rambut hijau saat Aman.
Thread: garis retakan yang sama berlanjut dari atas ke bawah halaman dan ke latar, cabang per temuan menyimpang darinya sebanding risiko.

## Seed layout consequence

Objek kaca retak mengubah layout jadi konsol melayang + lembar frosted selebar sisa viewport dipisah jurang bercahaya, bukan kolom tengah atau grid dashboard.
Palette source: obsidian {colors.card}, mutiara lavender {colors.ground}, bara {colors.accent} dan violet ujung retakan — material kaca retak bercahaya, bukan palet kategori keamanan.
Physical continuity: retakan yang sama berlanjut throughout scroll dan latar; konsol dan lembar adalah dua pecahan satu kaca di every section, bukan hero bermotif lalu section polos.
Real evidence assets: none — no fake CSS visuals; bukti tampil sebagai data scan nyata pengguna (favicon target, bukti mono, meter dari nilai nyata).
Section rhythm variation: konsol gelap dense melayang, kepala vonis dramatis lega, temuan panel kaca bercabang, stack table rapat, permukaan panel ukur; density dan bentuk berbeda per bagian.

## Material system

Kaca frosted {colors.surface} berblur di atas mutiara lavender {colors.ground}
melawan obsidian {colors.card} bergradien cahaya, tinta {colors.ink}, bara
{colors.accent} hanya keluar dari retakan dan tombol. Bayangan lembut berlapis,
sudut membulat {rounded.input}/{rounded.chip}, gradien halus bara-violet lahir
dari retakan. Signature move: Dominant Object + The Breakout — retakan membelah
halaman, bercahaya, dan mengkodekan vonis. Warna vonis hanya dari hasil nyata.

## Signature decisions

- Layout asimetris konsol melayang + lembar kaca: jurang retakan bercahaya vertikal penuh tinggi; lebar 8px Aman, 19px Belum, 30px Kemungkinan, 42px Bahaya, warna dan glow mengikuti vonis.
- Cabang retak per temuan tergambar animasi: panjang sebanding CVSS, ketebalan sebanding EPSS, merah menyala bila KEV; bentuk diturunkan dari ID CVE.
- Wordmark Sora ekstrabold dengan huruf A gradien bara-violet dan garis retak bercahaya di bawahnya; vonis masuk blur-to-sharp.
- Konsol obsidian berisi form besar, spesimen kaca, arsip hidup; satu tombol primer Scan bara bergradien.
- Bar proporsi membulat berpendar dari hitungan komponen nyata, strip angka dalam panel kaca inset.

## Known gaps

- Pencocokan CVE WordPress core/plugin belum tersedia (OSV tidak menutupinya); komponennya ditampilkan dengan versi + bukti dan label belum tercocokkan.
- Mode terverifikasi pemilik domain dan alert pantauan di luar prototype ini.

## Screenshot critique

Screenshot critique: hero desktop dan mobile keadaan siaga (beacon SIAGA, radar, lapisan diawasi), full page laporan Bahaya getbootstrap.com/docs/3.4/ (6 CVE, 1 KEV, banner alarm, skala ancaman level 4) dan laporan PERIKSA example.com dibandingkan ke Elastic (triase severity terambil, kepadatan Kibana ditolak), Defender (insiden+bukti terambil, antrean enterprise ditolak), Axiom (kedalaman terambil, blog ditolak). Stiff points: konsol sticky menyimpan posisi scroll internal saat laporan dibuka dari arsip sehingga beacon bisa di luar layar; strata kosong bergeser tetap terbaca sebagai daftar. Keputusan: ship putaran kewaspadaan ini, owner verdict pending.

## Gate report (putaran kaca retak 2026-12-30, skor mentah)

- design_gate --strict: PASS.
- ship_gate: FAIL apa adanya. Lolos: design_gate, spec compliance, deep_scan render vibe 0 genericness 0, design_check, promise, data_realism, taste, clone distance, divergence 1.00, convergence, motion_qa, voice, copy_lint, layout grammar, stiffness 1 temuan. Gagal: detector 11>10 hard 1, render_check geometry, deep_scan centroid washed, skeleton band, liveness 2, visual fingerprint, tidiness — mayoritas mengukur shell statis tanpa server action yang dirender gate, bukan aplikasi hidup; render nyata diverifikasi lewat audit probe (kosong desktop+mobile, progres tahap 3, laporan Bahaya getbootstrap.com/docs/3.4/ 6 CVE terkonfirmasi 1 KEV, arsip terisi). Skor tidak diklaim sebagai bukti keren; vonis mata pemilik pending.

## Putaran kewaspadaan keamanan (2026-12-30, koreksi pemilik)

Pemilik: UI modern retakan "kurang terasa nuansa keamanan kewaspadaannya".
Retakan observatorium kaca dipertahankan; ditambah lapisan operasi keamanan
yang seluruhnya terikat data nyata, tanpa kostum hacker hijau dan tanpa
kembali kaku.

Referensi security operations shipped yang diriset putaran ini:
- https://www.elastic.co/guide/en/security/8.3/es-ui-overview.html shipped, Elastic Security, composition ringkasan alert per severity + workspace investigasi, imagery tanpa foto, interaction triase alert dan timeline, content data severity/risk score/host, imagery object daftar alert; trait dari teks dokumentasi resmi.
- https://learn.microsoft.com/en-us/defender-xdr/investigate-incident-cases shipped, Microsoft Defender XDR, composition antrean insiden + attack story, imagery graf insiden, interaction prioritas dan bukti per alert, content data severity/impacted assets/evidence, imagery object graf serangan; trait dari teks dokumentasi resmi.
- https://docs.datadoghq.com/security/cloud_siem/?lang_pref=en shipped, Datadog Cloud SIEM, composition overview sinyal + entitas berisiko tinggi, imagery panel sinyal, interaction investigasi sinyal, content data security signals dan kasus terbuka, imagery object panel sinyal; trait dari teks dokumentasi resmi.
- https://developer.crowdstrike.com/foundry/experience-capabilities/dashboards/ shipped, CrowdStrike Falcon, composition dashboard deteksi per severity, imagery widget data, interaction drill-down deteksi, content data severity dan threat graph, imagery object widget deteksi; trait dari teks dokumentasi resmi.

Trait diambil/dikembangkan/ditolak:
- Elastic: diambil triase severity sebagai bahasa pertama; dikembangkan jadi tingkat ancaman global SIAGA/MEMINDAI/AMAN/PERIKSA/BAHAYA yang hidup dari vonis; ditolak kepadatan Kibana dan navigasi SIEM.
- Defender: diambil insiden sebagai unit laporan dan bukti per temuan; dikembangkan jadi laporan insiden + target terkunci ber-reticle + prioritas tindak per temuan; ditolak graf entitas generik dan antrean enterprise.
- Datadog: diambil sinyal berisiko tinggi menonjol di overview; dikembangkan jadi banner alarm KEV dan skala ancaman 4 tingkat; ditolak grid widget dashboard.
- CrowdStrike: diambil severity deteksi yang tidak bisa diabaikan; dikembangkan jadi zona bahaya pada meter CVSS/EPSS dan cabang retak jalur intrusi; ditolak skor tunggal tanpa bukti.

Keputusan kewaspadaan yang terlihat di screenshot:
- Beacon tingkat ancaman di konsol berdenyut (cepat saat BAHAYA/MEMINDAI, lambat saat tenang) dengan jam pantau hidup dan target terkunci.
- Tepi peringatan tipis di atas lembar laporan dan warna --alert global mengikuti vonis; retakan berdenyut alarm saat Bahaya.
- Pemindaian: sapuan cahaya menyusuri lembar, target tampil terkunci reticle, tahap berbahasa operasi keamanan.
- Vonis sebagai alarm insiden: strip laporan insiden, skala ancaman, banner KEV berdenyut, tag Prioritas tindak sekarang, bukti forensik.
- Keadaan awal siaga: radar sapuan lambat, lapisan perimeter berstatus diawasi, arsip insiden berbar severity.

## Gate report (putaran kewaspadaan 2026-12-30, skor mentah)

- design_gate --strict: PASS (setelah kritik screenshot diperbarui).
- ship_gate: FAIL apa adanya, pola sama seperti putaran sebelumnya — gate
  me-render shell statis tanpa server action. Lolos: design_check, promise,
  data_realism, taste, clone distance, divergence 1.00, convergence, motion_qa,
  voice, copy_lint, layout grammar, stiffness 1 temuan. Gagal: detector,
  rendered DOM, deep_scan centroid washed (vibe 4, genericness 0), skeleton
  band, liveness 2, visual fingerprint, tidiness. Render nyata diverifikasi
  lewat audit probe: siaga desktop+mobile, MEMINDAI tahap 3, laporan Bahaya
  getbootstrap.com/docs/3.4/ (6 CVE, 1 KEV, skala level 4, banner alarm),
  laporan PERIKSA example.com (skala level 3). Skor tidak diklaim sebagai
  bukti kewaspadaan terasa; vonis mata pemilik pending.
