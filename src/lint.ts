// ShellCheck on the verified bytes, before they run. ShellCheck is a
// linter: it finds bugs (unquoted variables, `rm -rf $DIR/` with an empty
// DIR, broken conditions), not malice; a deliberately evil script passes
// it clean. So it sits outside the proven core and can only make sigcurl
// stricter: `warn` (the default) prints what it finds, `strict` refuses a
// script with errors or warnings, `off` skips it. ShellCheck itself parses
// untrusted input, so it runs in the same bubblewrap sandbox as scripts.

import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";

export type LintMode = "off" | "warn" | "strict";

export type Finding = { level: string; code: number; line: number; message: string };

export type LintResult =
  | { available: false; why: string }
  | { available: true; findings: Finding[] };

export function lintMode(s: string | undefined, fallback: LintMode = "warn"): LintMode {
  const m = s ?? fallback;
  if (m !== "off" && m !== "warn" && m !== "strict") throw new Error(`--lint off|warn|strict, not ${m}`);
  return m;
}

function findShellcheck(): string | null {
  const env = process.env.SIGCURL_SHELLCHECK;
  if (env) return fs.existsSync(env) ? path.resolve(env) : null;
  for (const d of (process.env.PATH ?? "").split(":")) {
    const p = path.join(d, "shellcheck");
    if (d && fs.existsSync(p)) return fs.realpathSync(p);
  }
  return null;
}

export function lint(blob: Buffer): LintResult {
  const bin = findShellcheck();
  if (!bin) return { available: false, why: "shellcheck is not installed (sudo apt install shellcheck)" };
  // ShellCheck reads the shebang; a script without one is checked as sh
  const shell = blob.subarray(0, 2).toString() === "#!" ? [] : ["--shell=sh"];
  const args = [
    "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
    "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
    ...(bin.startsWith("/usr/") ? [] : ["--ro-bind", bin, bin]),
    "--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--setenv", "PATH", "/usr/bin",
    bin, "--format=json1", ...shell, "-",
  ];
  const r = spawnSync("bwrap", args, { input: blob, timeout: 30_000, maxBuffer: 16 << 20 });
  if (r.error) return { available: false, why: `shellcheck: ${r.error.message}` };
  // exit 0: clean, 1: findings; anything else is ShellCheck failing
  if (r.status !== 0 && r.status !== 1) return { available: false, why: `shellcheck failed: ${r.stderr.toString().slice(0, 300)}` };
  try {
    const j = JSON.parse(r.stdout.toString()) as { comments: { level: string; code: number; line: number; message: string }[] };
    return { available: true, findings: j.comments.map(({ level, code, line, message }) => ({ level, code, line, message })) };
  } catch {
    return { available: false, why: "shellcheck gave no JSON" };
  }
}

// prints the findings; answers whether the script may go on
export function lintGate(blob: Buffer, mode: LintMode, say: (s: string) => void = (s) => console.error(s)): boolean {
  if (mode === "off") return true;
  const r = lint(blob);
  if (!r.available) {
    say(`  lint: ${r.why}`);
    if (mode === "strict") say("sigcurl: REFUSED: --lint strict needs ShellCheck");
    return mode !== "strict";
  }
  const serious = r.findings.filter((f) => f.level === "error" || f.level === "warning");
  for (const f of r.findings) say(`  lint ${f.level} SC${f.code} line ${f.line}: ${f.message}`);
  say(`  lint: ShellCheck ${r.findings.length === 0 ? "found nothing" : `found ${serious.length} error(s)/warning(s), ${r.findings.length - serious.length} note(s)`} (a linter: it finds bugs, not malice)`);
  if (mode === "strict" && serious.length > 0) {
    say("sigcurl: REFUSED: --lint strict and ShellCheck found errors or warnings");
    return false;
  }
  return true;
}
