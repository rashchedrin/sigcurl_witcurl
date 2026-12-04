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
};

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
  for (const d of o.ro ?? []) a.push("--ro-bind", path.resolve(d), path.resolve(d));
  for (const d of o.rw ?? []) a.push("--bind", path.resolve(d), path.resolve(d));
  a.push(o.shell ?? "/bin/sh", "/work/" + script, ...args);
  return a;
}

export function runSandboxed(blob: Buffer, args: string[], o: SandboxOpts = {}): number {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "dcurl-"));
  try {
    fs.writeFileSync(path.join(work, "script"), blob, { mode: 0o500 });
    const r = spawnSync("bwrap", bwrapArgs(work, "script", args, o), { stdio: "inherit" });
    if (r.error) throw new Error(`bwrap: ${r.error.message} (install bubblewrap)`);
    return r.status ?? 1;
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}
