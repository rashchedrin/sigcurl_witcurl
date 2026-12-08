// Builds dist/: plain JavaScript that any Node from 20 on runs, with no
// TypeScript support needed at runtime. Types are stripped by Node's own
// stripTypeScriptTypes (the build machine needs Node 23.2+), the ".ts"
// imports become ".js", and the Bend-compiled core is copied as is.
//
//   node tools/build.mjs [outdir]

import * as fs from "node:fs";
import * as path from "node:path";
import { stripTypeScriptTypes } from "node:module";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const out = path.resolve(process.argv[2] ?? path.join(root, "dist"));
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(path.join(out, "src"), { recursive: true });
fs.mkdirSync(path.join(out, "laws"), { recursive: true });
fs.mkdirSync(path.join(out, "bin"), { recursive: true });

for (const f of fs.readdirSync(path.join(root, "src"))) {
  if (!f.endsWith(".ts")) continue;
  const ts = fs.readFileSync(path.join(root, "src", f), "utf8");
  const js = stripTypeScriptTypes(ts, { mode: "strip" }).replace(/(from\s+["']\.{1,2}\/[^"']+)\.ts(["'])/g, "$1.js$2");
  fs.writeFileSync(path.join(out, "src", f.replace(/\.ts$/, ".js")), js);
}
fs.copyFileSync(path.join(root, "laws", "core.mjs"), path.join(out, "laws", "core.mjs"));

// launchers that find dist/ through any symlink, e.g. /usr/bin/sigcurl
for (const [name, entry] of [["sigcurl", "cli.js"], ["witcurl", "witcurl_cli.js"]]) {
  fs.writeFileSync(path.join(out, "bin", name), `#!/bin/sh\nexec node "$(dirname "$(readlink -f "$0")")/../src/${entry}" "$@"\n`, { mode: 0o755 });
}
fs.writeFileSync(path.join(out, "package.json"), JSON.stringify({ type: "module", private: true }) + "\n");
console.log(`built ${out}`);
