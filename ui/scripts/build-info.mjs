// Writes dist/build-info.json: a sha256 over the UI sources the build came from.
//
// The hash covers, in sorted order of their posix path relative to ui/:
// every file under src/, package.json, package-lock.json and vite.config.ts.
// For each file it feeds the path, a NUL byte, the content with CRLF turned into
// LF, and a NUL byte. A Python test recomputes it the same way.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const uiDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distDir = path.resolve(uiDir, "../src/redteam_ai_toolkit/static/dist");

function walk(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

const rel = (file) => path.relative(uiDir, file).split(path.sep).join("/");
const files = [
  ...walk(path.join(uiDir, "src")),
  path.join(uiDir, "package.json"),
  path.join(uiDir, "package-lock.json"),
  path.join(uiDir, "vite.config.ts"),
]
  .map((file) => ({ file, name: rel(file) }))
  .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

const hash = createHash("sha256");
for (const { file, name } of files) {
  const text = readFileSync(file).toString("latin1").replace(/\r\n/g, "\n");
  hash.update(name);
  hash.update(Buffer.from([0]));
  hash.update(Buffer.from(text, "latin1"));
  hash.update(Buffer.from([0]));
}

const info = {
  sourcesSha256: hash.digest("hex"),
  fileCount: files.length,
  covers: ["src/**", "package.json", "package-lock.json", "vite.config.ts"],
};
writeFileSync(path.join(distDir, "build-info.json"), JSON.stringify(info, null, 2) + "\n");
console.log(`build-info.json: ${info.sourcesSha256} over ${info.fileCount} files`);
