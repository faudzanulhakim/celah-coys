/* Tipe bahasa bersama client + ekspor laporan. File ini sengaja tanpa
   DOM/React: standalone/server.ts mengimpor reportExport.ts untuk badge
   dinamis, jadi rantai impornya harus tetap ringan dan bebas browser. */

export type Lang = "id" | "en";

/* Locale tanggal/jam mengikuti bahasa UI. */
export function localeFor(lang: Lang): string {
  return lang === "id" ? "id-ID" : "en-GB";
}
