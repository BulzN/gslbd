// Writes the notices of everything bundled into the page (the npm packages
// that are not development-only, and the Arc components) to licenses.txt
// next to it. The minified bundle keeps no license comments, so this file is
// how their MIT, 0BSD and OFL notices travel with the binary. Run by npm run
// build, after vite build.
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const lock = JSON.parse(readFileSync("package-lock.json", "utf8"));
const parts = [
  "Third-party software in the gslbd operator page. gslbd itself is AGPL-3.0-or-later.",
  "",
  "==== Arc components (uiarc.dev), MIT",
  readFileSync("src/components/arc/LICENSE", "utf8").trim(),
];
const packages = Object.entries(lock.packages)
  .filter(([path, p]) => path !== "" && !p.dev)
  .map(([path, p]) => ({ path, name: path.replace(/^.*node_modules\//, ""), version: p.version, license: p.license }))
  .sort((a, b) => a.name.localeCompare(b.name));
for (const p of packages) {
  const file = existsSync(p.path) && readdirSync(p.path).find(f => /^(licen[cs]e|copying)(\.(md|txt))?$/i.test(f));
  if (!file) throw new Error(`${p.name}@${p.version}: no license file`);
  parts.push("", `==== ${p.name} ${p.version}, ${p.license}`, readFileSync(join(p.path, file), "utf8").trim());
}
writeFileSync("../internal/admin/ui/licenses.txt", parts.join("\n") + "\n");
console.log(`licenses.txt: ${packages.length} packages and the Arc components`);
