// Writes dist/THIRD_PARTY_NOTICES.txt: the license text of each vendored UI
// library (ui/LICENSES) and of every production dependency in node_modules.
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const uiDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distDir = path.resolve(uiDir, "../src/redteam_ai_toolkit/static/dist");
const bar = "=".repeat(78);

function readJson(file) {
  return JSON.parse(readFileSync(file, "utf8"));
}

// Walk the production dependency closure of package.json through node_modules.
function packageDir(name, fromDir) {
  for (let dir = fromDir; ; dir = path.dirname(dir)) {
    const candidate = path.join(dir, "node_modules", name);
    if (existsSync(path.join(candidate, "package.json"))) return candidate;
    if (path.dirname(dir) === dir) break;
  }
  return null;
}

const seen = new Map();
function visit(name, fromDir) {
  const dir = packageDir(name, fromDir);
  if (!dir || seen.has(dir)) return;
  const pkg = readJson(path.join(dir, "package.json"));
  seen.set(dir, pkg);
  for (const dep of Object.keys({ ...pkg.dependencies, ...pkg.optionalDependencies })) visit(dep, dir);
}
for (const dep of Object.keys(readJson(path.join(uiDir, "package.json")).dependencies)) visit(dep, uiDir);

const licenseFile = (dir) =>
  readdirSync(dir).find((f) => /^(licen[cs]e|copying)(\..*)?$/i.test(f));

const parts = [
  "Third-party notices for the red-team console UI.\n",
  "Part 1 lists the component libraries whose source is copied into the UI.\n" +
    "Part 2 lists the npm packages the UI is built from.\n",
  `${bar}\nPART 1: copied component libraries\n${bar}\n`,
];

const licenseDir = path.join(uiDir, "LICENSES");
for (const file of readdirSync(licenseDir).sort()) {
  parts.push(`--- ${file.replace(/\.txt$/, "")} ---\n\n${readFileSync(path.join(licenseDir, file), "utf8").trim()}\n`);
}

parts.push(`${bar}\nPART 2: npm packages\n${bar}\n`);
const entries = [...seen.entries()].sort((a, b) => (a[1].name < b[1].name ? -1 : 1));
const missing = [];
for (const [dir, pkg] of entries) {
  const lic = typeof pkg.license === "string" ? pkg.license : (pkg.license?.type ?? "see package");
  const file = licenseFile(dir);
  let text;
  if (file) text = readFileSync(path.join(dir, file), "utf8").trim();
  else {
    text = `(${pkg.name} ships no license file; package.json declares ${lic})`;
    missing.push(pkg.name);
  }
  parts.push(`--- ${pkg.name}@${pkg.version} (${lic}) ---\n\n${text}\n`);
}

// License files ship with mixed line endings; the notices are written with LF so every host builds the same bytes.
writeFileSync(path.join(distDir, "THIRD_PARTY_NOTICES.txt"), parts.join("\n").replace(/\r\n?/g, "\n"));
console.log(`THIRD_PARTY_NOTICES.txt: ${readdirSync(licenseDir).length} libraries, ${entries.length} packages`);
if (missing.length) console.log(`no license file in: ${missing.join(", ")}`);
