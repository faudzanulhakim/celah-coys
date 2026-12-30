---
colors:
  ground: { value: "#e4e8e6", job: "kabut sejuk latar halaman, cahaya radial halus" }
  surface: { value: "#fbfcfb", job: "ledger bukti dan rel arsip, permukaan lembut membulat berbayangan halus" }
  ink: { value: "#16191d", job: "tinta utama di atas ledger" }
  muted: { value: "#5f666d", job: "label tenang, waktu, keterangan bukti" }
  hairline: { value: "#e0e5e0", job: "garis antar baris ledger" }
  accent: { value: "#e8321e", job: "cahaya merah dari titik dampak: tombol Scan, KEV, vonis Bahaya" }
  on-accent: { value: "#ffffff", job: "teks di atas tombol Scan" }
  error: { value: "#d92d20", job: "vonis Bahaya dan CVE terkonfirmasi" }
  warning: { value: "#b54708", job: "vonis Kemungkinan dan header yang hilang" }
  success: { value: "#067647", job: "vonis Aman dan komponen tidak terdampak" }
typography:
  display: { value: "Archivo, system-ui, sans-serif", job: "wordmark, vonis raksasa di bidang kaca, angka metrik dan CVSS; tracking rapat -0.032em", substitute: "system-ui" }
  body: { value: "Archivo, system-ui, sans-serif", job: "seluruh antarmuka Bahasa Indonesia", substitute: "system-ui" }
  mono: { value: "IBM Plex Mono, ui-monospace, monospace", job: "domain, ID CVE, bukti mentah, jam pantau saja", substitute: "ui-monospace" }
spacing:
  gutter: { value: "20px", job: "jarak bidang kaca ke rel arsip dan ledger, komposisi bernapas" }
  stack: { value: "16px", job: "padding baris temuan dan arsip" }
  section: { value: "40px", job: "jarak antar bagian ledger" }
rounded:
  input: { value: "16px", job: "input dan tombol Scan membulat lembut di bar frosted melayang" }
  chip: { value: "16px", job: "label cabang retak frosted membulat; penanda status kapsul penuh" }
---

# CELAH — DESIGN

Direction decision: user-picked (pengguna memilih motif celah/retakan
2026-12-30 dan menolak berurutan: dokumen polos, reskin lilac-magenta,
lempeng basalt kaku, kaca bercahaya norak, clean realistis jadul, dan hero
SaaS pine-koral sebagai "ga menarik ga modern gapunya ciri khas masih
keliatan AI"; eksekusi arah didelegasikan dengan perintah memaksimalkan
Slopbane). Diagnosis putaran ini: retakan sebelumnya hanya garis dekoratif
di atas kerangka template; sekarang retakan adalah struktur datanya.
Surface: Operate (tool scanner satu tugas).
2026 system: Tactile Realism — satu objek fisik dominan (bidang kaca
berbingkai aluminium) yang keadaannya berubah oleh data nyata.

## Product direction

- Audience: pemilik web/UMKM, developer, IT infrastructure yang memantau domain publik.
- Job: masukkan domain, tahu komponen apa yang terekspos, versinya terbukti dari mana,
  CVE apa yang cocok, dan update ke versi berapa.
- Primary action: satu tombol Scan merah di bingkai bawah bidang kaca.
- Content inventory: bidang kaca permukaan publik (titik dampak, cabang
  retak per temuan berlabel CVE, skala ancaman, form di bingkai), rel vonis
  + arsip insiden di tepi kanan, ledger bukti satu permukaan di bawah
  (temuan, stack, permukaan publik).
- Trust surface: setiap cabang retak adalah temuan nyata dengan bukti versi
  persisnya; banner server tidak pernah jadi CVE terkonfirmasi; kaca utuh
  berarti belum ada target, bukan klaim aman.

Empty state: bidang kaca utuh berbingkai aluminium, cincin tegangan konsentris di titik dampak, label lapisan terukir di kaca, arsip insiden kosong yang jujur.
Loading state: retakan menjalar bertahap dari titik dampak mengikuti tiga tahap scan nyata, sapuan cahaya menyusuri kaca, target tampil terkunci.
Error state: pesan spesifik per sebab (domain tidak resolve, target non-publik ditolak, timeout, HTTP error) di bingkai bawah bidang kaca.
Success state: vonis raksasa di kaca, cabang retak per temuan (panjang CVSS, tebal EPSS, merah KEV) berlabel CVE terpaku di ujung cabang, ledger bukti mengalir di bawah.

Signature interaction: tombol Scan di bingkai bawah bidang kaca — saat ditekan, titik dampak berdenyut, cabang retak SVG menggambar keluar (stroke-dashoffset) mengikuti tiga tahap, lalu label CVE di ujung cabang bisa diklik dan halaman scroll ke baris detail buktinya di ledger.

## Reference provenance

- https://earthquakelivemap.com/ shipped, peta gempa hidup di luar kategori keamanan, composition bidang observasi gelap mendominasi layar dengan angka magnitudo sebagai bahasa pertama, imagery peta/globe data nyata, interaction klik kejadian untuk terbang ke titiknya, content data magnitudo/waktu/kedalaman, imagery object globe seismik; screenshot .slopbane/refs/earthquakelivemap.jpg
- https://teenage.engineering/products/op-1 shipped, instrumen fisik OP-1 field, composition objek aluminium utuh di tengah ruang lega dengan label kecil tercetak, imagery foto produk nyata, interaction tombol fisik berlabel, content data spesifikasi instrumen, imagery object slab aluminium; screenshot .slopbane/refs/teenage-op1.jpg
- https://commons.wikimedia.org/wiki/File:Broken_car_window_truck_2015-09-14b.JPG shipped, foto material kaca kendaraan retak dari titik dampak, composition bidang kaca memenuhi bingkai, imagery foto fraktur nyata, interaction tidak ada, content data pola retak radial dan konsentris, imagery object kaca retak; screenshot .slopbane/refs/broken-car-window.jpg
- https://www.beyondevidence.in/courses/forensic-physics?module=1 shipped, fisika forensik kaca, composition modul belajar, imagery diagram fraktur, interaction diagram interaktif pola retak, content data aturan retak radial terbentuk lebih dulu dan konsentris mengelilingi titik dampak, imagery object diagram kaca; screenshot .slopbane/refs/beyond-evidence.jpg

## Visual traits

- EarthquakeLiveMap: bidang observasi mendominasi, angka kejadian terbesar jadi bahasa pertama, warna hanya mengkodekan magnitudo; ditolak: kartu kejadian bertumpuk dan pill filter.
- Teenage Engineering OP-1: objek fisik aluminium utuh, label instrumen kecil tercetak, satu titik merah, ruang lega tanpa dekorasi; ditolak: halaman marketing produk dan foto stok.
- Kaca retak Wikimedia: fraktur radial + konsentris dari satu titik dampak memenuhi bidang; ditolak: foto itu sendiri sebagai latar tempelan.
- Forensik kaca: retak radial menjalar keluar, konsentris mengelilingi dampak, urutan terbaca dari pola; ditolak: kostum kursus dan modal login.
- CELAH: bidang kaca {colors.ground} berbingkai aluminium | titik dampak terkunci | cabang retak data nyata berlabel {rounded.chip}; cahaya {colors.accent} hanya dari dampak dan KEV.

## Reference skeletons

- EarthquakeLiveMap: judul > kartu kejadian > peta globe > tabel.
- OP-1: nav label > kalimat produk > foto objek utuh > spesifikasi.
- Wikimedia: nav arsip > judul berkas > foto > metadata.
- Beyond Evidence: rel modul > materi > diagram.
- CELAH (divergen): strip instrumen > bidang kaca fraktur + rel arsip tepi > ledger bukti satu permukaan; tanpa nav, tanpa hero pemasaran, tanpa kolom tengah.

## Synthesis matrix

- EarthquakeLiveMap: taken bidang observasi dominan dan angka kejadian sebagai bahasa pertama; developed magnitudo jadi vonis + skala ancaman 4 tingkat di kaca; refused kartu kejadian dan pill.
- OP-1: taken objek aluminium utuh, label kecil tercetak, satu titik merah; developed bingkai aluminium + sekrup sudut + label lapisan terukir + form sebagai kontrol bingkai; refused marketing produk.
- Kaca retak Wikimedia: taken fraktur radial-konsentris memenuhi bidang; developed pola itu digambar ulang dari data scan, bukan foto; refused latar foto tempelan.
- Forensik kaca: taken aturan radial menjalar dan konsentris mengelilingi dampak; developed cincin tegangan sebanyak tingkat ancaman dan cabang per temuan; refused kostum kursus.

Upgrade thesis: gabungan ini lebih bisa dipertanggungjawabkan daripada tiap referensi karena pola frakturnya bukan ilustrasi — tiap cabang adalah CVE nyata yang panjang, tebal, dan warnanya diturunkan dari CVSS, EPSS, dan KEV, dengan bukti versi satu klik di ledger.
Physical structure: permukaan publik target sebagai bidang kaca/viewport besar berbingkai aluminium yang retak dari titik dampak; form terintegrasi di bingkai bawahnya, laporan mengalir peta fraktur lalu ledger bukti, riwayat rel tepi arsip insiden.
Owner eye loop: first render is a draft; screenshot hero and full page compared against references and benchmarks; rebuild structure if it reads as a section tour; owner verdict pending.

## Arah turunan referensi

- A. Bidang kaca dampak (peta gempa + OP-1 + fraktur forensik): kaca berasap berbingkai aluminium mendominasi, retakan data nyata, ledger terang. TERPILIH — satu objek fisik jadi struktur, retakan terlihat dari seberang ruangan.
- B. Globe permukaan (peta gempa dekat): target sebagai globe simpul. Ditolak: metafora geografi tidak cocok domain, risiko kostum dashboard.
- C. Slab instrumen terang penuh (OP-1 dekat): seluruh halaman aluminium terang. Ditolak: vonis Bahaya kehilangan bidang gelap tempat cahaya dampak terbaca.
- D. Foto kaca retak sebagai hero (Wikimedia dekat): dramatis tapi statis. Ditolak: retakan tidak berubah oleh hasil scan, jadi dekorasi.

## Identity record

Product ritual: pemilik web mengunci domainnya di titik dampak sekali, membaca peta frakturnya, lalu memperbaiki komponen yang ditunjuk cabangnya.
Dominant object: bidang kaca permukaan publik berbingkai aluminium dengan titik dampak dan cabang retak data nyata.
Not copied: globe dan kartu kejadian EarthquakeLiveMap, foto produk OP-1, foto kaca Wikimedia, dan hero SaaS CELAH sebelumnya sengaja tidak disalin.
Taste profile: bersih-elegan, modern canggih berkarakter, objek fisik sebagai struktur (Ruma Node, UMKM shopfront, Mahjong, slot demo), satu aksen kuat; pastel generik, minimal kaku, dan hero SaaS REJECTED-BEFORE.
Hero imagery: product object, bidang kaca fraktur adalah objek utama layar pertama; tool Operate tanpa foto stok dan tanpa ilustrasi generik.

## Composition record

Composition arc: strip instrumen (wordmark + jam pantau + status) > bidang kaca (dampak + fraktur + form bingkai) > rel tepi (vonis + arsip insiden) > ledger bukti (temuan + stack + permukaan).
Dominant object: bidang kaca berbingkai aluminium selebar sisa viewport.
Wow moment: retakan menjalar dari titik dampak selama scan dan berhenti sebagai peta fraktur berlabel CVE; KEV menyala merah penuh.
Thread: cabang retak yang sama berlanjut dari bidang kaca ke glyph cabang di tiap baris temuan ledger.

## Seed layout consequence

Objek kaca dampak mengubah layout jadi bidang full-bleed asimetris + rel arsip tepi + ledger satu permukaan, bukan kolom tengah 1240px atau grid dashboard.
Palette source: aluminium {colors.ground}, kaca berasap, ledger {colors.surface}, merah cahaya dampak {colors.accent} — material objeknya, bukan palet kategori keamanan.
Physical continuity: bidang kaca yang sama memegang keadaan kosong, memindai, dan vonis; glyph cabang berlanjut throughout ledger di every section, bukan hero bermotif lalu section polos.
Real evidence assets: none — no fake CSS visuals; bukti tampil sebagai data scan nyata pengguna (favicon target, bukti mono, cabang dari nilai nyata).
Section rhythm variation: bidang kaca gelap dramatis, rel vonis angka besar, temuan baris ledger ber-glyph cabang, stack tabel rapat, permukaan baris ukur; density dan bentuk berbeda per bagian.

## Material system

Aluminium {colors.ground} mengelilingi kaca berasap berbingkai tebal bersekrup
sudut, ledger {colors.surface} datar melawan tinta {colors.ink}, merah
{colors.accent} hanya keluar dari titik dampak, KEV, dan tombol Scan.
Kontrol bersudut tegas {rounded.input}/{rounded.chip}, tanpa kapsul, tanpa
kartu bertumpuk. Signature move: Dominant Object + The Breakout — fraktur
membelah bidang dan mengkodekan risiko. Warna vonis hanya dari hasil nyata.

## Signature decisions

- Bidang kaca berbingkai aluminium + sekrup sudut mendominasi layar pertama; form Scan terintegrasi di bingkai bawah kaca, bukan hero pemasaran terpisah.
- Cabang retak per temuan digambar dari data: panjang sebanding CVSS, tebal sebanding EPSS, merah penuh bila KEV, label CVE terpaku di ujung cabang dan bisa diklik ke detail.
- Cincin tegangan konsentris sebanyak tingkat ancaman nyata mengelilingi titik dampak terkunci ber-reticle dengan favicon target.
- Keadaan kosong adalah kaca utuh berlabel lapisan terukir; belum-terverifikasi tampil sebagai cabang abu berlabel komponen, bukan diklaim aman.
- Rel tepi arsip insiden berbar severity dan ledger bukti satu permukaan berhairline, tanpa kartu radius besar.

## Known gaps

- Pencocokan CVE WordPress core/plugin belum tersedia (OSV tidak menutupinya); komponennya ditampilkan dengan versi + bukti dan label belum tercocokkan.
- Mode terverifikasi pemilik domain dan alert pantauan di luar prototype ini.
- Celah teoretis DNS-rebinding TOCTOU pada pengambil halaman: validasi dan fetch me-resolve terpisah, mitigasi berlapis ada, pinning koneksi belum.

## Screenshot critique

Screenshot critique: hero desktop dan mobile keadaan kosong (kaca utuh, cincin tegangan, form bingkai, strip kunci uji) dan full page laporan dibandingkan ke EarthquakeLiveMap (bidang observasi terambil, kartu ditolak), OP-1 (objek aluminium + label terambil, marketing ditolak), dan benchmark objek-fisik pemilik (Ruma Node, UMKM, Mahjong, slot demo). Stiff points: rel legenda dan chip contoh putaran pertama dibuang atas kritik audit, label lapisan kini terukir di kaca; bidang kosong masih gelap dominan. Rebuild/ship decision: ship putaran ini setelah verifikasi laporan Bahaya dan belum-terverifikasi nyata, owner verdict pending.

## Gate report (putaran bidang kaca dampak 2026-12-30, skor mentah)

- design_gate --strict: PASS.
- detector source: 81/100 mentah atas App.tsx+theme.css, mayoritas false
  positive teritemisasi (example.com memang target contoh yang dipertahankan,
  label form htmlFor tidak terbaca detector, label ukiran 10-11px disengaja,
  arbitrary values Tailwind). Di dalam ship_gate detector terukur 11/100.
- ship_gate: FAIL apa adanya. Lolos: design_gate, spec compliance,
  deep_scan render vibe 0 genericness 0, design_check, promise,
  data_realism, taste, clone distance, divergence 1.00, convergence,
  motion_qa, voice, copy_lint, layout grammar, stiffness 1 temuan. Gagal:
  detector 11>10 hard 1, render_check geometry, deep_scan centroid washed,
  skeleton band, liveness 2, visual fingerprint, tidiness — gate me-render
  shell statis tanpa server action. Skor tidak diklaim sebagai bukti
  anti-slop atau keren; vonis mata pemilik pending.

## Pelembutan bahasa visual (2026-12-30, "Jangan kakuu UI nya")

Vonis pemilik atas putaran bidang kaca: bingkai aluminium bersekrup, tepi
tajam 0px, label mono uppercase terukir, strip uji tersegmentasi, dan
Chakra Petch terasa kaku. Identitas dipertahankan (bidang kaca permukaan
publik, cabang retak dari CVSS/EPSS/KEV nyata, nuansa siaga), eksekusi
dilembutkan: kaca cair frosted membulat 32px melayang tanpa bingkai dan
sekrup, cabang fraktur digambar kurva organik halus (Catmull-Rom) dengan
glow blur dan halo dampak bernapas, cahaya bidang mengikuti vonis, form
jadi bar frosted melayang berinput/tombol membulat besar, contoh target
chip kapsul ringkas, status siaga kapsul tenang, rel dan ledger permukaan
lembut 28px berbayangan berlapis, judul sentence-case, chip status kapsul,
spacing lega. Tipografi satu keluarga Archivo (display tracking rapat),
mono hanya untuk data mentah. Animasi: retakan mengalir 1,5s, label cabang
muncul berurutan, vonis naik halus, hover terangkat; reduced-motion
dihormati. Mesin scan, data, dan isi laporan tidak berubah.

Gate putaran pelembutan: design_gate --strict PASS (14 screenshot referensi terarsip). Skor tidak diklaim sebagai bukti tidak kaku; vonis mata pemilik pending.
