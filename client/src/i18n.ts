/* i18n CELAH: dua bahasa UI (Indonesia/Inggris), tanpa library tambahan.
   Default mengikuti bahasa browser; pilihan manual tersimpan di
   localStorage browser ini saja. Data hasil scan dari server (bukti,
   notes, ringkasan advisory) ditampilkan apa adanya dari server —
   yang diterjemahkan adalah label UI di sekitarnya. */

import { createContext, createElement, useContext, useEffect, useState, type ReactNode } from "react";
import type { Lang } from "./lang";

export type { Lang };
export { localeFor } from "./lang";
export const LANG_KEY = "celah-lang-v1";

export function detectLang(): Lang {
  try {
    const stored = window.localStorage.getItem(LANG_KEY);
    if (stored === "id" || stored === "en") return stored;
  } catch { /* penyimpanan lokal tidak tersedia; pakai bahasa browser */ }
  const candidates =
    typeof navigator !== "undefined"
      ? [...(navigator.languages ?? []), navigator.language].filter(Boolean)
      : [];
  for (const candidate of candidates) {
    const code = candidate.toLowerCase();
    if (code.startsWith("id") || code.startsWith("in")) return "id";
    if (code.startsWith("en")) return "en";
  }
  return "en";
}

const id = {
  tagline: "Temukan celah CVE di domain publikmu, lengkap dengan buktinya.",
  clockLabel: "Jam pantau",
  statusScanning: "MEMINDAI",
  statusReady: "SIAGA",
  statusLabel: (s: string) => `Status: ${s}`,
  langLabel: "Bahasa",
  openingReport: "Membuka laporan dari link…",
  reportNotFound:
    "Link laporan itu tidak ditemukan. Tokennya mungkin salah, atau laporannya sudah dihapus.",
  reportOpenFailed: "Laporan dari link gagal dibuka. Coba muat ulang halaman.",
  scanStartFailed: "Scan gagal dimulai.",
  scanAssetsFailed: "Pemeriksaan aset gagal.",
  scanMatchFailed: "Pencocokan CVE gagal.",
  scanFailed: "Scan gagal. Coba lagi.",
  reportGone: "Laporan itu sudah tidak ada.",
  reportOpenFailedShort: "Laporan gagal dibuka.",
  historyDeleteFailed: "Riwayat gagal dihapus.",
  fillDomain: "Isi domain atau URL dulu, misalnya example.com.",
  stages: [
    "Mengambil halaman utama, header, DNS, dan TLS",
    "Memeriksa bukti versi aset, security.txt, sitemap, dan CORS",
    "Mencocokkan CVE dari OSV, WPVulnerability, CISA KEV, dan FIRST EPSS",
  ],
  kind: {
    server: "Server", runtime: "Runtime", cms: "CMS", plugin: "Plugin",
    theme: "Theme", library: "Library JS", script: "Script pihak ketiga",
    framework: "Framework", build: "Build tool",
  },
  verdict: {
    bahaya: "Bahaya", kemungkinan: "Kemungkinan",
    belum: "Belum terverifikasi", aman: "Aman",
  },
  statusWord: {
    bahaya: "Bahaya", kemungkinan: "Kemungkinan",
    belum: "Belum terverifikasi", aman: "Tidak terdampak",
  },
  notRecorded: "tidak tercatat",
  seconds: (n: string) => `${n} detik`,
  branchUnmatched: "belum tercocokkan",
  branchUnmatchedV: (v: string) => `v${v} · belum tercocokkan`,
  paneAria: "Bidang permukaan publik target",
  viewDetail: (label: string) => `Lihat detail ${label}`,
  layers: [
    ["Server & runtime", "header, bukan vonis"],
    ["CMS, plugin, theme", "path aset + readme → advisory"],
    ["Library JS", "banner berkas → OSV"],
    ["Script pihak ketiga", "host + SRI"],
  ] as [string, string][],
  targetLocked: "Target terkunci",
  scanningWord: "Memindai",
  threatLevel: (n: number) => `Tingkat ancaman ${n}/4`,
  yourSurface: "Permukaan publik targetmu",
  glassLine1: "Kaca masih",
  glassLine2: "utuh",
  glassDesc:
    "Masukkan satu domain di bawah. Retakan yang muncul adalah CVE nyata — panjangnya CVSS, tebalnya EPSS, merahnya KEV.",
  threat: "ancaman",
  stageAria: (stage: number) => `Tahap ${stage} dari 3`,
  formLabel: "Domain atau URL publik",
  scanningBtn: "Memindai…",
  tryLabel: "Coba:",
  examplesAria: "Target contoh",

  summaryUnverified:
    "Tidak ada CVE cocok dari yang berhasil diperiksa, tetapi ada komponen yang belum bisa dicocokkan ke data CVE, jadi belum bisa dinyatakan aman.",
  summaryNone:
    "Tidak ada CVE yang cocok dengan komponen berversi yang berhasil diperiksa.",
  summaryCounts: (confirmed: number, possible: number, kev: number) =>
    `${confirmed} CVE terkonfirmasi, ${possible} kemungkinan terdampak${kev ? `, ${kev} di antaranya dieksploitasi aktif` : ""}.`,
  confidenceWord: { terkonfirmasi: "terkonfirmasi", kemungkinan: "kemungkinan" },
  fixTo: (v: string) => `perbaiki ke ${v}+`,
  scannedLine: (time: string, url: string) => `Di-scan ${time} · ${url}`,
  copyFailed: "Gagal menyalin otomatis — salin manual dari kolom di atas.",
  metricDanger: "Bahaya",
  metricPossible: "Kemungkinan",
  metricUnverified: "Belum terverifikasi",
  metricUnaffected: "Tidak terdampak",
  metricConfirmedCve: "CVE terkonfirmasi",
  metricKevActive: "KEV aktif",
  metaFinalUrl: "URL final",
  metaHttpStatus: "Status HTTP",
  metaScanTime: "Waktu scan",
  metaDuration: "Durasi",
  metaServer: "Server",
  metaAssets: "Aset dirujuk",
  metaAssetEvidence: "Bukti aset diperiksa",
  metaSitemapPages: "Halaman sitemap diperiksa",
  metaComponents: "Komponen terdeteksi",
  notAnnounced: "tidak diumumkan",
  assetsCount: (n: number) => `${n} aset`,
  filesCount: (n: number) => `${n} berkas`,
  noneWord: "tidak ada",
  presentWord: "ada",
  notFoundWord: "tidak ditemukan",
  pagesCount: (n: number) => `${n} halaman`,
  componentsCount: (n: number) => `${n} komponen`,
  frameworksCount: (n: number) => `${n} framework`,
  librariesCount: (n: number) => `${n} library`,
  verdictHeading: "Vonis",
  incidentReport: "laporan insiden",
  summaryAria: (target: string) => `Ringkasan ${target}`,
  kevAlertBold: (n: number) => `${n} CVE dieksploitasi aktif (CISA KEV).`,
  kevAlertRest:
    "Sudah dipakai penyerang di dunia nyata — prioritaskan perbaikannya hari ini.",
  shareHeading: "Bagikan laporan",
  shareDesc:
    "Link di bawah membuka laporan ini tanpa login. Tokennya acak dan tidak bisa ditebak — siapa pun yang memegang link bisa membacanya. Laporan di server bersifat temporary dan terhapus otomatis; simpan salinannya bila perlu.",
  shareLinkLabel: "Link laporan",
  shareLinkUnavailable: "Link belum tersedia untuk laporan ini",
  copiedLink: "Link tersalin ✓",
  copyLink: "Salin link laporan",
  downloadPdf: "Unduh PDF",
  badgeStatus: "Badge status",
  badgeAlt: (target: string, status: string) => `Badge CELAH ${target}: ${status}`,
  badgeDescBefore:
    "Badge ini statis dari laporan ini: unduh SVG-nya, simpan sebagai ",
  badgeDescAfter:
    " di repo, lalu tempel Markdown-nya di README. Badge dinamis menyusul di versi deploy publik.",
  copied: "Tersalin ✓",
  copyBadgeMd: "Salin Markdown badge",
  downloadBadgeSvg: "Unduh badge SVG",
  monitorHeading: "Pantau domain ini",
  monitorDesc:
    "Tanpa login. Stack berversi dan temuan laporan ini disimpan sebagai baseline, lalu dicocokkan ulang ke data CVE setiap hari. Alert hanya bila ada CVE baru yang cocok — lewat webhook milikmu sendiri bila diisi, tidak ada email/SMS. Perubahan stack di situs perlu scan ulang manual.",
  monitoredSince: (time: string, baseline: number, newCount: number) =>
    `sejak ${time} · baseline ${baseline} CVE · ${newCount} CVE baru sejak pantauan dimulai. Kelola di Panel Pantauan di bawah.`,
  monitoredWord: "Sedang dipantau",
  webhookLabel: "Webhook alert (opsional, HTTPS)",
  webhookPlaceholder: "Webhook alert opsional — https://… (Telegram/Discord/Slack)",
  activatingMonitor: "Mengaktifkan pantauan…",
  monitorTarget: (target: string) => `Pantau ${target}`,
  monitorTargetAria: (target: string) => `Pantau domain ${target}`,
  monitorNeedsToken:
    "Pantauan dibuat dari laporan ber-token; laporan ini belum punya token.",
  monitorNoToken:
    "Link laporan belum tersedia, pantauan belum bisa dibuat dari laporan ini.",
  monitorCreateFailed: "Pantauan gagal dibuat.",
  monitorExisted: (target: string) =>
    `${target} sudah dipantau dari browser ini. Baseline lama dipertahankan.`,
  monitorActive: (target: string, count: number, webhook: boolean) =>
    `Pantauan aktif untuk ${target}. Stack dan ${count} temuan saat ini jadi baseline; CVE baru yang cocok akan muncul di Panel Pantauan${webhook ? " dan dikirim ke webhook-mu" : ""}.`,
  copySummary: "Salin ringkasan",
  downloadJson: "Unduh JSON",

  panelAria: "Panel Pantauan",
  panelHeading: "Panel Pantauan",
  domainsAside: (n: number, newCount: number) =>
    `${n} domain${newCount > 0 ? ` · ${newCount} CVE baru` : ""}`,
  panelEmptyBefore:
    "Belum ada domain yang dipantau dari browser ini. Scan satu domain, lalu tekan ",
  panelEmptyBold: "Pantau domain ini",
  panelEmptyAfter:
    " di laporannya — tanpa login, cukup token pemilik rahasia yang tersimpan di browser ini.",
  loadingMonitors: "Memuat daftar pantauan…",
  panelEmptyWithToken:
    "Token pemilik tersimpan, tetapi belum ada domain yang dipantau. Scan domain lalu aktifkan pantauannya dari laporan.",
  ownerTokenTitle: "Token pemilik pantauan",
  ownerTokenDesc:
    "Token ini kunci daftar pantauanmu — tanpa login, siapa pun yang memegangnya bisa mengubah webhook atau berhenti memantau. Simpan untuk memindah pantauan ke browser lain; jangan bagikan ke publik.",
  tokenCopied: "Token tersalin ✓",
  copyOwnerToken: "Salin token pemilik",
  useOtherToken: "Pakai token pemilik lain",
  haveToken: "Sudah punya token pemilik? Pakai di browser ini",
  ownerTokenLabel: "Token pemilik pantauan",
  pasteOwnerToken: "Tempel token pemilik",
  useThisToken: "Pakai token ini",
  cancel: "Batal",
  restoreInvalid:
    "Token pemilik tidak terbaca. Tempel token lengkap dari browser tempat pantauan dibuat.",
  restoreApplied:
    "Token dipakai. Daftar pantauan token itu tampil di bawah; bila kosong, tokennya salah atau belum ada pantauan.",
  panelFooter:
    "Pemeriksaan berkala harian mencocokkan ulang stack tersimpan ke OSV, WPVulnerability, CISA KEV, dan FIRST EPSS tanpa scan ulang ke target. Alert hanya via webhook dan hanya bila ada CVE baru; tidak ada email/SMS. Stack yang berubah di situs perlu scan manual agar baseline-nya segar.",

  checkFailed: "Pemeriksaan gagal.",
  justNow: "baru saja",
  checkedNoNew: (time: string, incomplete: boolean) =>
    `Diperiksa ${time}: tidak ada CVE baru untuk stack tersimpan.${incomplete ? " Sebagian sumber advisory gagal dihubungi, hasil bisa belum lengkap." : ""} Tidak ada webhook dikirim.`,
  newCves: (n: number, list: string) => `${n} CVE baru: ${list}.`,
  webhookSent: "Alert terkirim ke webhook.",
  webhookFailedRetry: (err: string) =>
    `Webhook gagal: ${err}. Akan dicoba lagi pada pemeriksaan berikutnya.`,
  webhookNotConnected: "tidak terhubung",
  webhookNoneAlert: "Belum ada webhook, alert hanya tampil di panel ini.",
  webhookSaved: "Webhook alert tersimpan.",
  webhookRemoved: "Webhook dihapus; alert hanya tampil di panel ini.",
  webhookSaveFailed: "Webhook gagal disimpan.",
  testFailed: "Webhook uji gagal.",
  testSent: (status: number | null) =>
    `Webhook uji terkirim${status ? ` (HTTP ${status})` : ""}. Cek kanalmu untuk payload celah.webhook_uji.`,
  stopFailed: "Gagal berhenti memantau.",
  monitorMeta: (baseline: number, versioned: number, newCount: number) =>
    `baseline ${baseline} CVE · ${versioned} komponen berversi · ${newCount} CVE baru sejak pantauan`,
  lastChecked: (time: string | null, host: string | null) =>
    `Terakhir diperiksa ${time ?? "belum pernah"} · webhook ${host ?? "belum diisi"}`,
  alertLine: (time: string, n: number) => `Alert ${time}: ${n} CVE baru`,
  webhookLine: (status: string, error: string | null) =>
    `Webhook: ${status === "terkirim" ? "terkirim" : status === "gagal" ? `gagal${error ? ` — ${error}` : ""}` : "tidak diisi"}`,
  openAlertReport: "Buka laporan alert",
  openAlertAria: (target: string) => `Buka laporan alert ${target}`,
  webhookEditLabel: (target: string) =>
    `Webhook alert ${target} (HTTPS, kosongkan untuk menghapus)`,
  webhookEditPlaceholder: "https://… webhook Telegram/Discord/Slack milikmu",
  saving: "Menyimpan…",
  saveWebhook: "Simpan webhook",
  saveWebhookAria: (target: string) => `Simpan webhook ${target}`,
  checking: "Memeriksa…",
  checkNow: "Periksa sekarang",
  checkNowAria: (target: string) => `Periksa sekarang ${target}`,
  editWebhook: "Ubah webhook",
  editWebhookAria: (target: string) => `Ubah webhook ${target}`,
  sending: "Mengirim…",
  testWebhook: "Webhook uji",
  testAria: (target: string) => `Kirim webhook uji ${target}`,
  stopMonitoring: "Berhenti memantau",
  stopAria: (target: string) => `Berhenti memantau ${target}`,
  confirmStopAria: (target: string) => `Konfirmasi berhenti memantau ${target}`,
  stopping: "Menghentikan…",
  yesStop: "Ya, berhenti",
  keepMonitoring: "Tetap pantau",

  historyAria: "Riwayat scan",
  historyHeading: "Arsip insiden",
  reportsAside: (n: number, kev: number) =>
    `${n} laporan${kev > 0 ? ` · ${kev} KEV` : ""}`,
  historyEmpty:
    "Belum ada scan di browser ini. Hasil scan pertamamu tersimpan di sini, hanya di browser ini.",
  historyFooter:
    "Riwayat hanya tersimpan di browser ini (localStorage) — tidak ada daftar riwayat bersama yang bisa dilihat pengunjung lain. Laporan di server bersifat temporary dan terhapus otomatis. CVE dicocokkan untuk framework/library berpaket npm (OSV) serta WordPress, plugin/theme, PHP, nginx, dan Apache (WPVulnerability) yang versinya terbukti. Komponen lain terdeteksi beserta buktinya, statusnya belum terverifikasi — bukan aman.",
  noCveMatch: "tanpa CVE cocok",
  cveCount: (n: number) => `${n} CVE`,
  openReportAria: (target: string) => `Buka laporan ${target}`,
  deleteHistoryAria: (target: string) => `Hapus riwayat ${target}`,
  deleteWord: "Hapus",

  reportAria: (target: string) => `Laporan ${target}`,
  findingsAria: "Temuan CVE",
  findingsHeading: "Cabang retak — temuan CVE",
  findingsCount: (n: number) => `${n} temuan`,
  kevActive: (n: number) => ` · ${n} KEV aktif`,
  legendConfirmed: "Terkonfirmasi",
  legendConfirmedDesc: "versi terbukti dari berkas nyata",
  legendPossible: "Kemungkinan",
  legendPossibleDesc: "versi dari nama file/path",
  legendUnverified: "Belum terverifikasi",
  legendUnverifiedDesc: "belum bisa dicocokkan ke CVE",
  legendUnaffected: "Tidak terdampak",
  legendUnaffectedDesc: "sudah diperiksa, tidak ada CVE cocok.",
  confirmedChip: "▲ Terkonfirmasi",
  possibleChip: "◆ Kemungkinan",
  kevChip: "KEV · dieksploitasi aktif",
  priority: (n: number) => `Prioritas ${n}`,
  detail: "Detail +",
  close: "Tutup −",
  fixToLabel: "Perbaiki ke",
  evidenceLabel: "Bukti versi",
  affectedRange: "Rentang terdampak",
  notProvided: "tidak disediakan sumber data",
  scoreUnavailable: "skor tidak tersedia",
  epssDesc: (percentile: string | null) =>
    `probabilitas eksploitasi 30 hari${percentile !== null ? ` · persentil ${percentile}` : ""}`,
  notAvailable: "tidak tersedia",
  kevRegistered: (date: string | null) =>
    `Terdaftar, dieksploitasi aktif${date ? ` sejak ${date}` : ""}`,
  kevNotRegistered: "tidak terdaftar",
  fixLabel: "Perbaikan",
  fixText: (component: string, version: string | null, kev: boolean) =>
    version
      ? `Update ${component} ke ${version} atau lebih baru, lalu scan ulang untuk memastikan versi barunya terbaca.${kev ? " Karena CVE ini dieksploitasi aktif, prioritaskan hari ini juga." : ""}`
      : `Update ${component} ke versi terbaru yang tersedia, lalu scan ulang untuk verifikasi.`,
  fixUnconfirmedNote:
    "Versi berasal dari bukti sedang (nama file/path/header/banner), belum dikuatkan berkas nyata atau bisa tertambal backport — perlakukan sebagai kemungkinan, bukan vonis.",
  referencesLabel: "Referensi advisory",

  stackHeading: "Stack terekspos",
  sortAria: "Urutkan stack",
  sortModes: { risiko: "risiko", nama: "nama", lapisan: "lapisan" },
  stackEmpty:
    "Tidak ada teknologi yang bisa diidentifikasi dari permukaan publik halaman ini.",
  colComponent: "Komponen",
  colLayer: "Lapisan",
  colVersion: "Versi",
  colConfidence: "Keyakinan",
  colStatus: "Status CVE",
  evidenceWord: (confidence: string) => `bukti ${confidence}`,

  surfaceHeading: "Permukaan publik",
  secHeadersAside: (present: number, total: number) =>
    `Header keamanan ${present}/${total}`,
  secHeadersMissing: (n: number) => ` · ${n} belum ada`,
  secHeadersComplete: " · lengkap",
  tlsLabel: "Sertifikat TLS",
  tlsNone: "Tidak ada — halaman dilayani lewat HTTP",
  issuerUnreadable: "issuer tidak terbaca",
  expiresOn: (date: string) => `kedaluwarsa ${date}`,
  daysLeft: (n: number) => (n >= 0 ? `sisa ${n} hari` : `lewat ${-n} hari`),
  chainUnverified: "Rantai sertifikat tidak terverifikasi",
  tlsUnavailable: "tidak bisa diambil saat scan ini",
  secHeadersLabel: (present: number, total: number) =>
    `Header keamanan (${present}/${total})`,
  presentChip: "✓ Ada",
  absentChip: "◆ Tidak ada",
  securityTxtLabel: "security.txt",
  presentCapital: "Ada",
  contactWord: "kontak",
  expiresWord: "kedaluwarsa",
  notRecordedReport: "tidak tercatat di laporan ini",
  securityTxtNotFound:
    "Tidak ditemukan di /.well-known/security.txt maupun /security.txt",
  sitemapLabel: "Sitemap",
  sitemapPages: (n: number, list: string) =>
    `${n} halaman publik diperiksa untuk fingerprint tambahan: ${list}`,
  sitemapNoPages: "tidak ada halaman tambahan yang bisa diperiksa dari sitemap ini",
  sitemapNotFound: "tidak ditemukan sitemap publik",
  redirectLabel: "Redirect",
  noRedirect: "tidak ada redirect",
  thirdPartyLabel: "Script pihak ketiga",
  noneDetected: "tidak ada yang terdeteksi",
  scriptsCount: (n: number) => `${n} script`,
  sriMissing: " — sebagian tanpa Subresource Integrity",

  partialBadge: (status: number) =>
    `Laporan parsial · HTTP ${status} · target menolak halaman utama`,
  partialFallback: (status: number) =>
    `Target membalas HTTP ${status}; halaman utama tidak terbaca.`,
  partialBannerCves: (n: number) =>
    ` Dari banner header ada ${n} CVE kemungkinan, belum terkonfirmasi.`,
  metaReportType: "Jenis laporan",
  metaPartialValue: "parsial — target menolak",
  surfaceScoreHeading: "Skor permukaan",
  surfaceScoreAria: (score: number, label: string) =>
    `Skor permukaan ${score} dari 100, ${label}. Terpisah dari vonis CVE.`,
  surfaceScoreDesc:
    "Header, TLS, DNS & email, cookie, CORS, aset, security.txt — terpisah dari vonis CVE di atas, tidak mengubahnya.",
  surfaceStatus: {
    baik: "baik", perhatian: "perhatian", buruk: "buruk",
    "tidak diketahui": "tidak diketahui",
  } as Record<string, string>,
  surfaceItem: {
    header: "Header keamanan", tls: "TLS", dns: "DNS & email",
    cookie: "Cookie", cors: "CORS", aset: "Mixed content & SRI",
    securitytxt: "security.txt",
  } as Record<string, string>,
  surfaceLabel: {
    Kuat: "Kuat", Cukup: "Cukup", "Perlu perhatian": "Perlu perhatian", Lemah: "Lemah",
  } as Record<string, string>,
  certExpiredAgo: (n: number) =>
    `Sertifikat sudah kedaluwarsa ${n} hari lalu — perbarui sekarang.`,
  certExpiringSoon: (n: number) =>
    `Sertifikat mendekati kedaluwarsa (sisa ${n} hari) — jadwalkan perpanjangan.`,
  cdnOriginNote:
    "Origin di belakang lapisan ini tersembunyi; statusnya belum terverifikasi, bukan aman.",
  dnsEmailLabel: "DNS & email",
  dnsUnreadable: "tidak terbaca saat scan ini",
  mxNone: (domain: string) => `tidak ada untuk ${domain}`,
  spfNone: "tidak ada — email domain ini mudah dipalsukan",
  dmarcPolicyWord: "policy",
  dmarcNoneMode: " — mode pantau saja, belum menolak email palsu",
  dmarcNone: (domain: string) => `tidak ada di _dmarc.${domain}`,
  caaNone: "tidak ada — CA mana pun boleh menerbitkan sertifikat",
  dnssecUnreadable: "tidak bisa dibaca",
  dnssecActive: "aktif, tervalidasi",
  dnssecInactive: "tidak aktif",
  txtRecords: (n: number, domain: string) =>
    `${n} record TXT di ${domain} (termasuk SPF/verifikasi layanan).`,
  cookieLabel: "Cookie",
  cookieNone: "tidak ada cookie teramati dari halaman utama",
  cookieNoSecure: " — tanpa Secure di halaman HTTPS",
  cookieNote: "Hanya nama dan flag yang dicatat; nilai cookie tidak disimpan.",
  corsLabel: "CORS",
  corsNotChecked: "tidak diperiksa di laporan ini",
  mixedLabel: "Mixed content",
  mixedPartial: "tidak bisa diperiksa — halaman utama tidak terbaca",
  mixedNone: "Tidak ada aset http:// di halaman https ini",
  mixedCount: (n: number) => `${n} aset http:// dimuat di halaman https`,
  thirdPartyTotal: (scripts: number, hosts: number, sriOk: number, sriTotal: number) =>
    `Total ${scripts} script dari ${hosts} host · SRI ${sriOk}/${sriTotal}`,

  tooManyScans: "Terlalu banyak scan dari alamat ini. Tunggu sebentar, lalu coba lagi.",
  serverNoAnswer: "Server CELAH tidak menjawab. Coba lagi.",
};

export type Strings = typeof id;

const en: Strings = {
  tagline: "Find the CVE cracks in your public domain, evidence included.",
  clockLabel: "Watch clock",
  statusScanning: "SCANNING",
  statusReady: "READY",
  statusLabel: (s) => `Status: ${s}`,
  langLabel: "Language",
  openingReport: "Opening report from link…",
  reportNotFound:
    "That report link was not found. The token may be wrong, or the report has been deleted.",
  reportOpenFailed: "The report from that link failed to open. Try reloading the page.",
  scanStartFailed: "The scan failed to start.",
  scanAssetsFailed: "Asset inspection failed.",
  scanMatchFailed: "CVE matching failed.",
  scanFailed: "Scan failed. Try again.",
  reportGone: "That report no longer exists.",
  reportOpenFailedShort: "The report failed to open.",
  historyDeleteFailed: "History entry failed to delete.",
  fillDomain: "Enter a domain or URL first, e.g. example.com.",
  stages: [
    "Fetching the homepage, headers, DNS, and TLS",
    "Checking asset version evidence, security.txt, sitemap, and CORS",
    "Matching CVEs from OSV, WPVulnerability, CISA KEV, and FIRST EPSS",
  ],
  kind: {
    server: "Server", runtime: "Runtime", cms: "CMS", plugin: "Plugin",
    theme: "Theme", library: "JS library", script: "Third-party script",
    framework: "Framework", build: "Build tool",
  },
  verdict: {
    bahaya: "Danger", kemungkinan: "Likely affected",
    belum: "Unverified", aman: "Safe",
  },
  statusWord: {
    bahaya: "Danger", kemungkinan: "Likely affected",
    belum: "Unverified", aman: "Not affected",
  },
  notRecorded: "not recorded",
  seconds: (n) => `${n} s`,
  branchUnmatched: "not matched yet",
  branchUnmatchedV: (v) => `v${v} · not matched yet`,
  paneAria: "Target public surface pane",
  viewDetail: (label) => `View details for ${label}`,
  layers: [
    ["Server & runtime", "headers, not a verdict"],
    ["CMS, plugins, themes", "asset paths + readme → advisories"],
    ["JS libraries", "file banners → OSV"],
    ["Third-party scripts", "host + SRI"],
  ],
  targetLocked: "Target locked",
  scanningWord: "Scanning",
  threatLevel: (n) => `Threat level ${n}/4`,
  yourSurface: "Your target's public surface",
  glassLine1: "The glass is",
  glassLine2: "still intact",
  glassDesc:
    "Enter one domain below. The cracks that appear are real CVEs — length is CVSS, thickness is EPSS, red is KEV.",
  threat: "threat",
  stageAria: (stage) => `Stage ${stage} of 3`,
  formLabel: "Public domain or URL",
  scanningBtn: "Scanning…",
  tryLabel: "Try:",
  examplesAria: "Example targets",

  summaryUnverified:
    "No matching CVE among what could be checked, but some components could not be matched against CVE data, so this cannot be called safe yet.",
  summaryNone:
    "No CVE matches the versioned components that could be checked.",
  summaryCounts: (confirmed, possible, kev) =>
    `${confirmed} confirmed CVE${confirmed === 1 ? "" : "s"}, ${possible} likely affected${kev ? `, ${kev} of them actively exploited` : ""}.`,
  confidenceWord: { terkonfirmasi: "confirmed", kemungkinan: "likely" },
  fixTo: (v) => `fix by upgrading to ${v}+`,
  scannedLine: (time, url) => `Scanned ${time} · ${url}`,
  copyFailed: "Automatic copy failed — copy manually from the field above.",
  metricDanger: "Danger",
  metricPossible: "Likely affected",
  metricUnverified: "Unverified",
  metricUnaffected: "Not affected",
  metricConfirmedCve: "Confirmed CVEs",
  metricKevActive: "Active KEV",
  metaFinalUrl: "Final URL",
  metaHttpStatus: "HTTP status",
  metaScanTime: "Scan time",
  metaDuration: "Duration",
  metaServer: "Server",
  metaAssets: "Referenced assets",
  metaAssetEvidence: "Asset evidence checked",
  metaSitemapPages: "Sitemap pages checked",
  metaComponents: "Components detected",
  notAnnounced: "not announced",
  assetsCount: (n) => `${n} asset${n === 1 ? "" : "s"}`,
  filesCount: (n) => `${n} file${n === 1 ? "" : "s"}`,
  noneWord: "none",
  presentWord: "present",
  notFoundWord: "not found",
  pagesCount: (n) => `${n} page${n === 1 ? "" : "s"}`,
  componentsCount: (n) => `${n} component${n === 1 ? "" : "s"}`,
  frameworksCount: (n) => `${n} framework${n === 1 ? "" : "s"}`,
  librariesCount: (n) => `${n} librar${n === 1 ? "y" : "ies"}`,
  verdictHeading: "Verdict",
  incidentReport: "incident report",
  summaryAria: (target) => `Summary for ${target}`,
  kevAlertBold: (n) => `${n} CVE${n === 1 ? " is" : "s are"} actively exploited (CISA KEV).`,
  kevAlertRest:
    "Already used by attackers in the real world — prioritize fixing this today.",
  shareHeading: "Share report",
  shareDesc:
    "The link below opens this report without login. Its token is random and unguessable — anyone holding the link can read it. Reports on the server are temporary and deleted automatically; keep a copy if you need one.",
  shareLinkLabel: "Report link",
  shareLinkUnavailable: "No link available for this report yet",
  copiedLink: "Link copied ✓",
  copyLink: "Copy report link",
  downloadPdf: "Download PDF",
  badgeStatus: "Status badge",
  badgeAlt: (target, status) => `CELAH badge for ${target}: ${status}`,
  badgeDescBefore:
    "This badge is static, from this report: download the SVG, save it as ",
  badgeDescAfter:
    " in your repo, then paste the Markdown into your README. A dynamic badge follows in the public deploy.",
  copied: "Copied ✓",
  copyBadgeMd: "Copy badge Markdown",
  downloadBadgeSvg: "Download badge SVG",
  monitorHeading: "Monitor this domain",
  monitorDesc:
    "No login. This report's versioned stack and findings are stored as a baseline, then re-matched against CVE data daily. Alerts only when a new CVE matches — via your own webhook if you add one, no email/SMS. Stack changes on the site need a manual rescan.",
  monitoredSince: (time, baseline, newCount) =>
    `since ${time} · baseline ${baseline} CVE${baseline === 1 ? "" : "s"} · ${newCount} new CVE${newCount === 1 ? "" : "s"} since monitoring started. Manage it in the Monitoring Panel below.`,
  monitoredWord: "Being monitored",
  webhookLabel: "Alert webhook (optional, HTTPS)",
  webhookPlaceholder: "Optional alert webhook — https://… (Telegram/Discord/Slack)",
  activatingMonitor: "Activating monitoring…",
  monitorTarget: (target) => `Monitor ${target}`,
  monitorTargetAria: (target) => `Monitor domain ${target}`,
  monitorNeedsToken:
    "Monitoring is created from a tokenized report; this report has no token yet.",
  monitorNoToken:
    "The report link is not available yet, so monitoring cannot be created from this report.",
  monitorCreateFailed: "Monitoring failed to start.",
  monitorExisted: (target) =>
    `${target} is already monitored from this browser. The existing baseline is kept.`,
  monitorActive: (target, count, webhook) =>
    `Monitoring is active for ${target}. The current stack and ${count} finding${count === 1 ? "" : "s"} are the baseline; newly matching CVEs will appear in the Monitoring Panel${webhook ? " and be sent to your webhook" : ""}.`,
  copySummary: "Copy summary",
  downloadJson: "Download JSON",

  panelAria: "Monitoring Panel",
  panelHeading: "Monitoring Panel",
  domainsAside: (n, newCount) =>
    `${n} domain${n === 1 ? "" : "s"}${newCount > 0 ? ` · ${newCount} new CVE${newCount === 1 ? "" : "s"}` : ""}`,
  panelEmptyBefore:
    "No domain is monitored from this browser yet. Scan a domain, then press ",
  panelEmptyBold: "Monitor this domain",
  panelEmptyAfter:
    " in its report — no login, just a secret owner token stored in this browser.",
  loadingMonitors: "Loading monitored domains…",
  panelEmptyWithToken:
    "An owner token is stored, but no domain is monitored yet. Scan a domain and activate monitoring from its report.",
  ownerTokenTitle: "Monitoring owner token",
  ownerTokenDesc:
    "This token is the key to your monitoring list — without login, anyone holding it can change webhooks or stop monitoring. Keep it to move monitoring to another browser; do not share it publicly.",
  tokenCopied: "Token copied ✓",
  copyOwnerToken: "Copy owner token",
  useOtherToken: "Use a different owner token",
  haveToken: "Already have an owner token? Use it in this browser",
  ownerTokenLabel: "Monitoring owner token",
  pasteOwnerToken: "Paste owner token",
  useThisToken: "Use this token",
  cancel: "Cancel",
  restoreInvalid:
    "That owner token could not be read. Paste the full token from the browser where monitoring was created.",
  restoreApplied:
    "Token applied. That token's monitored domains appear below; if empty, the token is wrong or nothing is monitored yet.",
  panelFooter:
    "Daily scheduled checks re-match the stored stack against OSV, WPVulnerability, CISA KEV, and FIRST EPSS without rescanning the target. Alerts go only via webhook and only for new CVEs; there is no email/SMS. A stack that changed on the site needs a manual scan to refresh its baseline.",

  checkFailed: "Check failed.",
  justNow: "just now",
  checkedNoNew: (time, incomplete) =>
    `Checked ${time}: no new CVE for the stored stack.${incomplete ? " Some advisory sources could not be reached, so results may be incomplete." : ""} No webhook was sent.`,
  newCves: (n, list) => `${n} new CVE${n === 1 ? "" : "s"}: ${list}.`,
  webhookSent: "Alert sent to the webhook.",
  webhookFailedRetry: (err) =>
    `Webhook failed: ${err}. It will be retried on the next check.`,
  webhookNotConnected: "unreachable",
  webhookNoneAlert: "No webhook yet; the alert only shows in this panel.",
  webhookSaved: "Alert webhook saved.",
  webhookRemoved: "Webhook removed; alerts only show in this panel.",
  webhookSaveFailed: "Webhook failed to save.",
  testFailed: "Test webhook failed.",
  testSent: (status) =>
    `Test webhook sent${status ? ` (HTTP ${status})` : ""}. Check your channel for the celah.webhook_uji payload.`,
  stopFailed: "Failed to stop monitoring.",
  monitorMeta: (baseline, versioned, newCount) =>
    `baseline ${baseline} CVE${baseline === 1 ? "" : "s"} · ${versioned} versioned component${versioned === 1 ? "" : "s"} · ${newCount} new CVE${newCount === 1 ? "" : "s"} since monitoring`,
  lastChecked: (time, host) =>
    `Last checked ${time ?? "never"} · webhook ${host ?? "not set"}`,
  alertLine: (time, n) => `Alert ${time}: ${n} new CVE${n === 1 ? "" : "s"}`,
  webhookLine: (status, error) =>
    `Webhook: ${status === "terkirim" ? "sent" : status === "gagal" ? `failed${error ? ` — ${error}` : ""}` : "not set"}`,
  openAlertReport: "Open alert report",
  openAlertAria: (target) => `Open alert report for ${target}`,
  webhookEditLabel: (target) =>
    `Alert webhook for ${target} (HTTPS, clear to remove)`,
  webhookEditPlaceholder: "https://… your Telegram/Discord/Slack webhook",
  saving: "Saving…",
  saveWebhook: "Save webhook",
  saveWebhookAria: (target) => `Save webhook for ${target}`,
  checking: "Checking…",
  checkNow: "Check now",
  checkNowAria: (target) => `Check ${target} now`,
  editWebhook: "Edit webhook",
  editWebhookAria: (target) => `Edit webhook for ${target}`,
  sending: "Sending…",
  testWebhook: "Test webhook",
  testAria: (target) => `Send test webhook for ${target}`,
  stopMonitoring: "Stop monitoring",
  stopAria: (target) => `Stop monitoring ${target}`,
  confirmStopAria: (target) => `Confirm stopping monitoring for ${target}`,
  stopping: "Stopping…",
  yesStop: "Yes, stop",
  keepMonitoring: "Keep monitoring",

  historyAria: "Scan history",
  historyHeading: "Incident archive",
  reportsAside: (n, kev) =>
    `${n} report${n === 1 ? "" : "s"}${kev > 0 ? ` · ${kev} KEV` : ""}`,
  historyEmpty:
    "No scans in this browser yet. Your first scan result is stored here, only in this browser.",
  historyFooter:
    "History lives only in this browser (localStorage) — there is no shared history list other visitors can see. Reports on the server are temporary and deleted automatically. CVEs are matched for npm-packaged frameworks/libraries (OSV) and for WordPress, plugins/themes, PHP, nginx, and Apache (WPVulnerability) with proven versions. Other components are detected with their evidence and stay unverified — not safe.",
  noCveMatch: "no matching CVE",
  cveCount: (n) => `${n} CVE${n === 1 ? "" : "s"}`,
  openReportAria: (target) => `Open report for ${target}`,
  deleteHistoryAria: (target) => `Delete history for ${target}`,
  deleteWord: "Delete",

  reportAria: (target) => `Report for ${target}`,
  findingsAria: "CVE findings",
  findingsHeading: "Crack branches — CVE findings",
  findingsCount: (n) => `${n} finding${n === 1 ? "" : "s"}`,
  kevActive: (n) => ` · ${n} active KEV`,
  legendConfirmed: "Confirmed",
  legendConfirmedDesc: "version proven from a real file",
  legendPossible: "Likely affected",
  legendPossibleDesc: "version from a file name/path",
  legendUnverified: "Unverified",
  legendUnverifiedDesc: "could not be matched against CVE data",
  legendUnaffected: "Not affected",
  legendUnaffectedDesc: "checked, no matching CVE.",
  confirmedChip: "▲ Confirmed",
  possibleChip: "◆ Likely affected",
  kevChip: "KEV · actively exploited",
  priority: (n) => `Priority ${n}`,
  detail: "Details +",
  close: "Close −",
  fixToLabel: "Fix by upgrading to",
  evidenceLabel: "Version evidence",
  affectedRange: "Affected range",
  notProvided: "not provided by the data source",
  scoreUnavailable: "score unavailable",
  epssDesc: (percentile) =>
    `30-day exploitation probability${percentile !== null ? ` · percentile ${percentile}` : ""}`,
  notAvailable: "unavailable",
  kevRegistered: (date) =>
    `Listed, actively exploited${date ? ` since ${date}` : ""}`,
  kevNotRegistered: "not listed",
  fixLabel: "Fix",
  fixText: (component, version, kev) =>
    version
      ? `Update ${component} to ${version} or newer, then rescan to confirm the new version is read.${kev ? " Because this CVE is actively exploited, prioritize it today." : ""}`
      : `Update ${component} to the newest available version, then rescan to verify.`,
  fixUnconfirmedNote:
    "The version comes from medium evidence (file name/path/header/banner), not yet corroborated by a real file, or it may be backport-patched — treat it as likely, not a verdict.",
  referencesLabel: "Advisory references",

  stackHeading: "Exposed stack",
  sortAria: "Sort stack",
  sortModes: { risiko: "risk", nama: "name", lapisan: "layer" },
  stackEmpty:
    "No technology could be identified from this page's public surface.",
  colComponent: "Component",
  colLayer: "Layer",
  colVersion: "Version",
  colConfidence: "Confidence",
  colStatus: "CVE status",
  evidenceWord: (confidence) => `${confidence} evidence`,

  surfaceHeading: "Public surface",
  secHeadersAside: (present, total) => `Security headers ${present}/${total}`,
  secHeadersMissing: (n) => ` · ${n} missing`,
  secHeadersComplete: " · complete",
  tlsLabel: "TLS certificate",
  tlsNone: "None — the page is served over HTTP",
  issuerUnreadable: "issuer unreadable",
  expiresOn: (date) => `expires ${date}`,
  daysLeft: (n) => (n >= 0 ? `${n} day${n === 1 ? "" : "s"} left` : `${-n} day${n === -1 ? "" : "s"} overdue`),
  chainUnverified: "Certificate chain not verified",
  tlsUnavailable: "could not be fetched during this scan",
  secHeadersLabel: (present, total) => `Security headers (${present}/${total})`,
  presentChip: "✓ Present",
  absentChip: "◆ Missing",
  securityTxtLabel: "security.txt",
  presentCapital: "Present",
  contactWord: "contact",
  expiresWord: "expires",
  notRecordedReport: "not recorded in this report",
  securityTxtNotFound:
    "Not found at /.well-known/security.txt or /security.txt",
  sitemapLabel: "Sitemap",
  sitemapPages: (n, list) =>
    `${n} public page${n === 1 ? "" : "s"} checked for extra fingerprinting: ${list}`,
  sitemapNoPages: "no extra pages could be checked from this sitemap",
  sitemapNotFound: "no public sitemap found",
  redirectLabel: "Redirects",
  noRedirect: "no redirects",
  thirdPartyLabel: "Third-party scripts",
  noneDetected: "none detected",
  scriptsCount: (n) => `${n} script${n === 1 ? "" : "s"}`,
  sriMissing: " — some without Subresource Integrity",

  partialBadge: (status: number) =>
    `Partial report · HTTP ${status} · the target refused the homepage`,
  partialFallback: (status: number) =>
    `The target replied HTTP ${status}; the homepage could not be read.`,
  partialBannerCves: (n: number) =>
    ` From header banners there ${n === 1 ? "is" : "are"} ${n} likely CVE${n === 1 ? "" : "s"}, not yet confirmed.`,
  metaReportType: "Report type",
  metaPartialValue: "partial — target refused",
  surfaceScoreHeading: "Surface score",
  surfaceScoreAria: (score: number, label: string) =>
    `Surface score ${score} out of 100, ${label}. Separate from the CVE verdict.`,
  surfaceScoreDesc:
    "Headers, TLS, DNS & email, cookies, CORS, assets, security.txt — separate from the CVE verdict above; it does not change it.",
  surfaceStatus: {
    baik: "good", perhatian: "attention", buruk: "poor",
    "tidak diketahui": "unknown",
  } as Record<string, string>,
  surfaceItem: {
    header: "Security headers", tls: "TLS", dns: "DNS & email",
    cookie: "Cookies", cors: "CORS", aset: "Mixed content & SRI",
    securitytxt: "security.txt",
  } as Record<string, string>,
  surfaceLabel: {
    Kuat: "Strong", Cukup: "Fair", "Perlu perhatian": "Needs attention", Lemah: "Weak",
  } as Record<string, string>,
  certExpiredAgo: (n: number) =>
    `The certificate expired ${n} day${n === 1 ? "" : "s"} ago — renew it now.`,
  certExpiringSoon: (n: number) =>
    `The certificate is near expiry (${n} day${n === 1 ? "" : "s"} left) — schedule renewal.`,
  cdnOriginNote:
    "The origin behind this layer is hidden; its status is unverified, not safe.",
  dnsEmailLabel: "DNS & email",
  dnsUnreadable: "could not be read during this scan",
  mxNone: (domain: string) => `none for ${domain}`,
  spfNone: "missing — this domain's email is easy to spoof",
  dmarcPolicyWord: "policy",
  dmarcNoneMode: " — monitoring only, not yet rejecting spoofed email",
  dmarcNone: (domain: string) => `missing at _dmarc.${domain}`,
  caaNone: "missing — any CA may issue certificates",
  dnssecUnreadable: "could not be read",
  dnssecActive: "active, validated",
  dnssecInactive: "not active",
  txtRecords: (n: number, domain: string) =>
    `${n} TXT record${n === 1 ? "" : "s"} at ${domain} (including SPF/service verification).`,
  cookieLabel: "Cookies",
  cookieNone: "no cookies observed from the homepage",
  cookieNoSecure: " — no Secure flag on an HTTPS page",
  cookieNote: "Only names and flags are recorded; cookie values are not stored.",
  corsLabel: "CORS",
  corsNotChecked: "not checked in this report",
  mixedLabel: "Mixed content",
  mixedPartial: "could not be checked — the homepage could not be read",
  mixedNone: "No http:// assets on this https page",
  mixedCount: (n: number) => `${n} http:// asset${n === 1 ? "" : "s"} loaded on the https page`,
  thirdPartyTotal: (scripts: number, hosts: number, sriOk: number, sriTotal: number) =>
    `${scripts} script${scripts === 1 ? "" : "s"} from ${hosts} host${hosts === 1 ? "" : "s"} · SRI ${sriOk}/${sriTotal}`,

  tooManyScans: "Too many scans from this address. Wait a moment, then try again.",
  serverNoAnswer: "The CELAH server did not answer. Try again.",
};

export const STRINGS: Record<Lang, Strings> = { id, en };

interface LangContextValue {
  lang: Lang;
  setLang: (lang: Lang) => void;
  t: Strings;
}

const LangContext = createContext<LangContextValue>({
  lang: "en",
  setLang: () => undefined,
  t: en,
});

export function LanguageProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(detectLang);
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);
  function setLang(next: Lang) {
    setLangState(next);
    try {
      window.localStorage.setItem(LANG_KEY, next);
    } catch { /* pilihan bahasa sesi ini tetap berlaku */ }
  }
  return createElement(
    LangContext.Provider,
    { value: { lang, setLang, t: STRINGS[lang] } },
    children,
  );
}

export function useLang(): LangContextValue {
  return useContext(LangContext);
}

