// SPDX-License-Identifier: MIT

import * as esbuild from "esbuild";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const fake = process.argv.includes("--fake");
const outdir = path.join(root, fake ? "dist-fake" : "dist");
const nodePaths = [path.join(root, "node_modules")];

fs.rmSync(outdir, { recursive: true, force: true });
fs.mkdirSync(outdir, { recursive: true });

// JS: one bundle, no sourcemap (the Go binary embeds dist/).
await esbuild.build({
  absWorkingDir: root,
  entryPoints: { app: fake ? "src/main-fake.ts" : "src/main.ts" },
  bundle: true,
  outdir,
  minify: true,
  target: "es2020",
  nodePaths,
  legalComments: "none",
});

// CSS: web/style.css is imported from outside this package, so its
// @fontsource import must resolve from our node_modules. Fonts are emitted
// next to the stylesheet because the CSP only allows same-origin fonts.
await esbuild.build({
  absWorkingDir: root,
  entryPoints: { style: "src/style.css" },
  bundle: true,
  outdir,
  minify: true,
  nodePaths,
  loader: { ".woff2": "file", ".woff": "file" },
  assetNames: "[name]-[hash]",
});

fs.copyFileSync(path.join(root, "index.html"), path.join(outdir, "index.html"));
