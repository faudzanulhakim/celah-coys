// Build the standalone CELAH client: Bun.build for JS + font CSS, the
// Tailwind CLI for theme.css, then generate index.html with hashed
// asset names.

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
  console.error("JS bundle was not produced.");
  process.exit(1);
}

// Tailwind v4: theme.css is the token source + automatic utility scan
// over the source files in the repo.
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
  console.error("Tailwind build failed.");
  process.exit(1);
}

const assetTags = [
  ...cssFiles.map((o) => `<link rel="stylesheet" href="./assets/${basename(o.path)}" />`),
  `<link rel="stylesheet" href="./assets/theme.css" />`,
  `<script type="module" src="./assets/${basename(jsFile.path)}"></script>`,
].join("\n    ");

const template = readFileSync(join(root, "client", "index.html"), "utf8");
writeFileSync(join(outDir, "index.html"), template.replace("<!--ASSETS-->", assetTags));
console.log(`Client built: dist/client/index.html + ${result.outputs.length} assets`);
