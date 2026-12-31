// Build client CELAH mandiri: Bun.build untuk JS + font CSS,
// Tailwind CLI untuk theme.css, lalu index.html digenerate dengan
// nama aset ber-hash.

import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";

const root = join(import.meta.dir, "..");
const outDir = join(root, "dist", "client");
const assetsDir = join(outDir, "assets");

rmSync(outDir, { recursive: true, force: true });
mkdirSync(assetsDir, { recursive: true });

const result = await Bun.build({
  entrypoints: [join(root, "client", "src", "main.tsx")],
  outdir: assetsDir,
  target: "browser",
  minify: true,
  naming: "[name]-[hash].[ext]",
  define: { "process.env.NODE_ENV": '"production"' },
});
if (!result.success) {
  for (const log of result.logs) console.error(log);
  process.exit(1);
}

const jsFile = result.outputs.find((o) => o.path.endsWith(".js"));
const cssFiles = result.outputs.filter((o) => o.path.endsWith(".css"));
if (!jsFile) {
  console.error("Bundle JS tidak dihasilkan.");
  process.exit(1);
}

// Tailwind v4: theme.css adalah sumber token + utility scan otomatis
// dari file sumber di repo.
const tailwind = Bun.spawnSync(
  [
    join(root, "node_modules", ".bin", "tailwindcss"),
    "-i",
    join(root, "client", "src", "theme.css"),
    "-o",
    join(assetsDir, "theme.css"),
    "--minify",
  ],
  { cwd: root, stdout: "inherit", stderr: "inherit" },
);
if (!tailwind.success) {
  console.error("Build Tailwind gagal.");
  process.exit(1);
}

const assetTags = [
  ...cssFiles.map((o) => `<link rel="stylesheet" href="./assets/${basename(o.path)}" />`),
  `<link rel="stylesheet" href="./assets/theme.css" />`,
  `<script type="module" src="./assets/${basename(jsFile.path)}"></script>`,
].join("\n    ");

const template = readFileSync(join(root, "client", "index.html"), "utf8");
writeFileSync(join(outDir, "index.html"), template.replace("<!--ASSETS-->", assetTags));
console.log(`Client terbangun: dist/client/index.html + ${result.outputs.length} aset`);
