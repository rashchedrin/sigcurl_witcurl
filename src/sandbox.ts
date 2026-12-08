// Runs a verified script under bubblewrap: a fresh mount, PID, IPC, UTS
// and network namespace, /usr read-only, an empty /tmp, no home directory,
// a clean environment, and one writable work directory. Verification says
// who published the bytes; the sandbox limits what those bytes can do.

import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

export type SandboxOpts = {
  net?: boolean; // share the host network (off by default)
  rw?: string[]; // host directories to bind read-write, at the same path
  ro?: string[]; // host directories to bind read-only, at the same path
  shell?: string; // interpreter, /bin/sh by default
  // nested lcurl inside the sandbox: dcurl and node read-only, a copy of
  // the user's dcurl home (so a script cannot edit the real trust store),
  // and the depth the rewritten calls carry
  lcurl?: { home: string; depth: number };
};

const DCURL_DIR = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

export function bwrapArgs(work: string, script: string, args: string[], o: SandboxOpts = {}): string[] {
  const a = [
    "--ro-bind", "/usr", "/usr",
    "--symlink", "usr/bin", "/bin",
    "--symlink", "usr/lib", "/lib",
    "--symlink", "usr/lib64", "/lib64",
    "--symlink", "usr/sbin", "/sbin",
    "--proc", "/proc",
    "--dev", "/dev",
    "--tmpfs", "/tmp",
    "--bind", work, "/work",
    "--chdir", "/work",
    "--unshare-all",
    "--die-with-parent",
    "--new-session",
    "--clearenv",
    "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
    "--setenv", "HOME", "/work",
    "--setenv", "TMPDIR", "/tmp",
  ];
  if (o.net) {
    a.push("--share-net");
    for (const f of ["/etc/resolv.conf", "/etc/hosts", "/etc/ssl", "/etc/ca-certificates", "/etc/nsswitch.conf"]) a.push("--ro-bind-try", f, f);
  }
  if (o.lcurl) {
    const nodeRoot = path.dirname(path.dirname(fs.realpathSync(process.execPath)));
    a.push("--ro-bind", DCURL_DIR, DCURL_DIR, "--ro-bind", nodeRoot, nodeRoot);
    a.push("--bind", o.lcurl.home, "/dcurl-home", "--setenv", "DCURL_HOME", "/dcurl-home", "--setenv", "DCURL_DEPTH", String(o.lcurl.depth));
    a.push("--setenv", "PATH", `${DCURL_DIR}/bin:${nodeRoot}/bin:/usr/local/bin:/usr/bin:/bin`);
  }
  for (const d of o.ro ?? []) a.push("--ro-bind", path.resolve(d), path.resolve(d));
  for (const d of o.rw ?? []) a.push("--bind", path.resolve(d), path.resolve(d));
  a.push(o.shell ?? "/bin/sh", "/work/" + script, ...args);
  return a;
}

// a throwaway copy of the user's dcurl home for nested lcurl calls
export function homeCopy(home: string, work: string): string {
  const dst = path.join(work, ".dcurl-home");
  fs.mkdirSync(dst, { recursive: true });
  for (const f of ["config.json", "trust.json", "moderators.json"]) {
    if (fs.existsSync(path.join(home, f))) fs.copyFileSync(path.join(home, f), path.join(dst, f));
  }
  return dst;
}

export function runSandboxed(blob: Buffer, args: string[], o: SandboxOpts & { home?: string; depth?: number } = {}): number {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "dcurl-"));
  try {
    if (o.home !== undefined && o.net) o = { ...o, lcurl: { home: homeCopy(o.home, work), depth: o.depth ?? 1 } };
    fs.writeFileSync(path.join(work, "script"), blob, { mode: 0o500 });
    const r = spawnSync("bwrap", bwrapArgs(work, "script", args, o), { stdio: "inherit" });
    if (r.error) throw new Error(`bwrap: ${r.error.message} (install bubblewrap)`);
    return r.status ?? 1;
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}
