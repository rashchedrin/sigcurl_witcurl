// Runs a verified script under bubblewrap: a fresh mount, PID, IPC, UTS
// and network namespace, /usr read-only, an empty /tmp, no home directory,
// a clean environment, and one writable work directory. Verification says
// who published the bytes; the sandbox limits what those bytes can do.

import { spawn, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { RELAY, type WitnessProxy } from "./mitm.ts";

export type SandboxOpts = {
  net?: boolean; // share the host network (off by default)
  rw?: string[]; // host directories to bind read-write, at the same path
  ro?: string[]; // host directories to bind read-only, at the same path
  shell?: string; // interpreter: by default the script's #! line, else /bin/sh
  env?: Record<string, string>; // variables the user set (--env K=V); nothing else from the host
  // nested witcurl inside the sandbox: sigcurl and node read-only, and a copy
  // of the user's sigcurl home (so a script cannot edit the real trust
  // store); the rewritten calls carry their own SIGCURL_CHAIN
  witcurl?: { home: string };
  // the witnessed network (mitm.ts): no network namespace of its own, only
  // a relay on loopback to the proxy's socket in sockDir, and the run's CA
  // (caFile) as the only certificate authority the sandbox trusts
  proxy?: { sockDir: string; caFile: string };
};

// where the relay listens inside the sandbox
export const PROXY_PORT = 3128;
// every place programs look for the system's CA list, and the variables
// that point elsewhere: inside the sandbox all of them name the run's CA
const CA_PATHS = ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem"];
const CA_VARS = ["SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "PIP_CERT", "AWS_CA_BUNDLE", "CARGO_HTTP_CAINFO"];

const SIGCURL_DIR = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

// What runs the script: the shell asked for (a name like bash, or a path),
// else its own #! line, else /bin/sh. Only what /usr holds exists inside the
// sandbox, so an interpreter must be there; #!/usr/bin/env NAME means NAME.
export function interpreter(blob: Buffer, shell?: string): string[] {
  const where = (name: string) => {
    if (!/^[A-Za-z0-9._+-]+$/.test(name)) throw new Error(`no such interpreter: ${name}`);
    for (const d of ["/usr/bin", "/usr/local/bin", "/usr/sbin"]) if (fs.existsSync(path.join(d, name))) return path.join(d, name);
    throw new Error(`the script asks for ${name}, which is not installed (only /usr is in the sandbox)`);
  };
  const inside = (p: string) => {
    const q = p.replace(/^\/(bin|sbin|lib)\//, "/usr/$1/");
    if (!q.startsWith("/usr/")) throw new Error(`the interpreter ${p} is outside /usr, so not in the sandbox`);
    if (!fs.existsSync(q)) throw new Error(`the script asks for ${p}, which is not installed`);
    return p;
  };
  if (shell) return [shell.includes("/") ? inside(shell) : where(shell)];
  const first = blob.subarray(0, 256).toString("latin1").split("\n")[0];
  if (!first.startsWith("#!")) return ["/bin/sh"];
  const [prog, ...rest] = first.slice(2).trim().split(/\s+/);
  if (!prog) return ["/bin/sh"];
  if (/\/env$/.test(prog)) {
    const args = rest.filter((x) => x !== "-S");
    if (!args.length) throw new Error(`a #! line with env and nothing to run: ${first}`);
    return [where(args[0]), ...args.slice(1)];
  }
  return [inside(prog), ...rest];
}

const ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/;

// --env K=V, repeatable: what curl | K=V sh would set
export function parseEnv(kv: string[] = []): Record<string, string> {
  const out: Record<string, string> = {};
  for (const x of kv) {
    const i = x.indexOf("=");
    if (i < 1 || !ENV_KEY.test(x.slice(0, i))) throw new Error(`--env ${x}: give NAME=value`);
    out[x.slice(0, i)] = x.slice(i + 1);
  }
  return out;
}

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
  // the user's variables first: the network settings below win over them
  for (const [k, v] of Object.entries(o.env ?? {})) a.push("--setenv", k, v);
  if (o.net) {
    a.push("--share-net");
    for (const f of ["/etc/resolv.conf", "/etc/hosts", "/etc/ssl", "/etc/ca-certificates", "/etc/nsswitch.conf"]) a.push("--ro-bind-try", f, f);
  }
  if (o.witcurl) {
    const nodeRoot = path.dirname(path.dirname(fs.realpathSync(process.execPath)));
    a.push("--ro-bind", SIGCURL_DIR, SIGCURL_DIR, "--ro-bind", nodeRoot, nodeRoot);
    a.push("--bind", o.witcurl.home, "/sigcurl-home", "--setenv", "SIGCURL_HOME", "/sigcurl-home");
    a.push("--setenv", "PATH", `${SIGCURL_DIR}/bin:${nodeRoot}/bin:/usr/local/bin:/usr/bin:/bin`);
  }
  let relay: string[] = [];
  if (o.proxy && !o.net) {
    const nodeBin = fs.realpathSync(process.execPath);
    const nodeRoot = path.dirname(path.dirname(nodeBin));
    if (!nodeBin.startsWith("/usr/")) a.push("--ro-bind", nodeRoot, nodeRoot);
    a.push("--bind", o.proxy.sockDir, "/run/witcurl");
    for (const f of CA_PATHS) a.push("--ro-bind", o.proxy.caFile, f);
    for (const v of CA_VARS) a.push("--setenv", v, CA_PATHS[0]);
    a.push("--setenv", "SSL_CERT_DIR", "/etc/ssl/certs");
    const proxy = `http://127.0.0.1:${PROXY_PORT}`;
    for (const v of ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"]) a.push("--setenv", v, proxy);
    a.push("--setenv", "no_proxy", "localhost,127.0.0.1");
    a.push("--setenv", "WITCURL_SOCK", "/run/witcurl/proxy.sock", "--setenv", "WITCURL_PORT", String(PROXY_PORT));
    relay = [nodeBin, "-e", RELAY];
  }
  for (const d of o.ro ?? []) a.push("--ro-bind", path.resolve(d), path.resolve(d));
  for (const d of o.rw ?? []) a.push("--bind", path.resolve(d), path.resolve(d));
  const run = o.shell ? interpreter(Buffer.alloc(0), o.shell) : interpreter(fs.existsSync(path.join(work, script)) ? fs.readFileSync(path.join(work, script)) : Buffer.alloc(0));
  a.push(...relay, ...run, "/work/" + script, ...args);
  return a;
}

// a throwaway copy of the user's sigcurl home for nested witcurl calls
export function homeCopy(home: string, work: string): string {
  const dst = path.join(work, ".sigcurl-home");
  fs.mkdirSync(dst, { recursive: true });
  for (const f of ["config.json", "trust.json", "moderators.json"]) {
    if (fs.existsSync(path.join(home, f))) fs.copyFileSync(path.join(home, f), path.join(dst, f));
  }
  return dst;
}

// the same, with the witnessed network: the proxy must keep serving while
// the script runs, so this one does not block
export async function runWitnessed(blob: Buffer, args: string[], o: SandboxOpts & { proxy: WitnessProxy }): Promise<number> {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "sigcurl-"));
  const run = fs.mkdtempSync(path.join(os.tmpdir(), "witcurl-net-"));
  try {
    fs.writeFileSync(path.join(work, "script"), blob, { mode: 0o500 });
    const caFile = path.join(run, "ca.pem");
    fs.writeFileSync(caFile, o.proxy.ca.cert);
    const sockDir = path.join(run, "sock");
    fs.mkdirSync(sockDir, { mode: 0o700 });
    await o.proxy.listen(path.join(sockDir, "proxy.sock"));
    const p = spawn("bwrap", bwrapArgs(work, "script", args, { ...o, net: false, proxy: { sockDir, caFile } }), { stdio: "inherit" });
    return await new Promise<number>((ok, fail) => {
      p.on("error", (err) => fail(new Error(`bwrap: ${err.message} (install bubblewrap)`)));
      p.on("close", (code) => ok(code ?? 1));
    });
  } finally {
    await o.proxy.close();
    fs.rmSync(work, { recursive: true, force: true });
    fs.rmSync(run, { recursive: true, force: true });
  }
}

export function runSandboxed(blob: Buffer, args: string[], o: SandboxOpts & { home?: string } = {}): number {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "sigcurl-"));
  try {
    if (o.home !== undefined && o.net) o = { ...o, witcurl: { home: homeCopy(o.home, work) } };
    fs.writeFileSync(path.join(work, "script"), blob, { mode: 0o500 });
    const r = spawnSync("bwrap", bwrapArgs(work, "script", args, o), { stdio: "inherit" });
    if (r.error) throw new Error(`bwrap: ${r.error.message} (install bubblewrap)`);
    return r.status ?? 1;
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}
