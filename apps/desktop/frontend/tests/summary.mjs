// SPDX-License-Identifier: MIT

// Writes a markdown table of the screenshot run to $GITHUB_STEP_SUMMARY
// (appended) or stdout. Never fails: a missing manifest only prints a note.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const manifestPath = path.join(root, "test-results", "screenshots", "manifest.json");

const lines = [];
let entries = null;
try {
  entries = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
} catch {
  lines.push("_No screenshot manifest found; the screenshot run did not produce one._");
}

if (Array.isArray(entries)) {
  const states = [];
  const byKey = new Map();
  for (const e of entries) {
    if (!states.includes(e.state)) states.push(e.state);
    byKey.set(`${e.state}/${e.theme}`, e.ok);
  }
  const mark = (ok) => (ok === undefined ? "-" : ok ? "✅" : "❌");
  lines.push("### Desktop UI screenshots", "");
  lines.push("| State | Light | Dark |", "| --- | --- | --- |");
  for (const s of states) {
    lines.push(`| ${s} | ${mark(byKey.get(`${s}/light`))} | ${mark(byKey.get(`${s}/dark`))} |`);
  }
  const url = process.env.ARTIFACT_URL;
  if (url) lines.push("", `[Download the screenshots](${url})`);
}

const text = lines.join("\n") + "\n";
const target = process.env.GITHUB_STEP_SUMMARY;
if (target) {
  try {
    fs.appendFileSync(target, text);
  } catch {
    process.stdout.write(text);
  }
} else {
  process.stdout.write(text);
}
