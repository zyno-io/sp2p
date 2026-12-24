const esbuild = require("esbuild");
const fs = require("fs");
const path = require("path");
const { Marked } = require("marked");

const REPO_URL = "https://github.com/zyno-io/sp2p/blob/main/";

// Renders one of the repo's policy documents. The Markdown file stays the only
// copy of the text. Links relative to the repo point at GitHub, and headings
// get ids so sections can be linked.
function renderPolicy(file) {
  const md = new Marked({
    renderer: {
      heading({ tokens, depth, text }) {
        const id = text.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
        return `<h${depth} id="${id}">${this.parser.parseInline(tokens)}</h${depth}>\n`;
      },
    },
    walkTokens(token) {
      if (token.type === "link" && !/^(https?:|mailto:|#|\/)/.test(token.href)) {
        token.href = REPO_URL + token.href;
      }
    },
  });
  return md.parse(fs.readFileSync(path.join("..", file), "utf8"));
}

async function build() {
  // Clean dist.
  fs.rmSync("dist", { recursive: true, force: true });
  fs.mkdirSync("dist", { recursive: true });

  // Bundle JS.
  const jsResult = await esbuild.build({
    entryPoints: ["src/main.ts"],
    bundle: true,
    outdir: "dist",
    minify: true,
    sourcemap: true,
    target: "es2020",
    entryNames: "[name]-[hash]",
    metafile: true,
  });

  // Bundle CSS. Fonts are imported from @fontsource packages and emitted as
  // hashed files next to the stylesheet (the CSP only allows same-origin fonts).
  const cssResult = await esbuild.build({
    entryPoints: ["style.css"],
    bundle: true,
    outdir: "dist",
    minify: true,
    entryNames: "[name]-[hash]",
    assetNames: "[name]-[hash]",
    loader: { ".woff2": "file", ".woff": "file" },
    metafile: true,
  });

  // Extract hashed filenames from metafiles.
  const jsFile = Object.keys(jsResult.metafile.outputs)
    .find((f) => f.endsWith(".js") && !f.endsWith(".map"));
  const cssFile = Object.keys(cssResult.metafile.outputs)
    .find((f) => f.endsWith(".css"));

  const jsName = path.basename(jsFile);
  const cssName = path.basename(cssFile);

  // Copy HTML files with updated asset references.
  for (const html of ["index.html", "receive.html"]) {
    let content = fs.readFileSync(html, "utf8");
    content = content.replace("app.js", jsName);
    content = content.replace("style.css", cssName);
    fs.writeFileSync(path.join("dist", html), content);
  }

  // Public-service privacy policy, served at /privacy on sp2p.io only.
  fs.writeFileSync(
    path.join("dist", "privacy.html"),
    fs.readFileSync("privacy.html", "utf8")
      .replace("style.css", cssName)
      .replace("<!--SP2P_POLICY-->", () => renderPolicy("PRIVACY.md")),
  );

  // Copy favicon and the pre-paint theme script (loaded from <head>).
  fs.copyFileSync("favicon.svg", path.join("dist", "favicon.svg"));
  fs.copyFileSync("theme.js", path.join("dist", "theme.js"));

  // Open Graph share image (source: og/og-image.html, render: node og/render.js).
  fs.copyFileSync("og/og-image.png", path.join("dist", "og-image.png"));

  // Agent-facing Markdown is served directly by the Go server. Keep the
  // conventional full-context file generated from the same source so the two
  // documents cannot drift.
  fs.copyFileSync("llms.txt", path.join("dist", "llms.txt"));
  fs.copyFileSync("llm.md", path.join("dist", "llm.md"));
  fs.copyFileSync("llm.md", path.join("dist", "llms-full.txt"));

  console.log(`  ${jsName}`);
  console.log(`  ${cssName}`);
}

build().catch((err) => {
  console.error(err);
  process.exit(1);
});
