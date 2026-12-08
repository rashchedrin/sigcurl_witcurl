// dcurl: run a script from the web only once independent logs agree that
// its publisher published exactly these bytes. Usage: dcurl help.

import * as fs from "node:fs";
import * as path from "node:path";

import { generateKey, isHex, keyId, type KeyPair } from "./crypto.ts";
import { Home, readLock, resolve, writeLock, type Resolution } from "./client.ts";
import { LogNode, type Peer } from "./node.ts";
import * as Pub from "./publisher.ts";
import { lintGate, lintMode } from "./lint.ts";
import { runSandboxed } from "./sandbox.ts";
import type { PublishBody } from "./events.ts";

const HELP = `dcurl: a verified replacement for curl | sh

Versions: <name>, <name>@latest, <name>@<n>, <name>@sha256:<hex>.

Client:
  dcurl log add <url> <log-pubkey>       trust a log (add several)
  dcurl log list
  dcurl quorum <n>                       logs that must agree (default 2)
  dcurl trust <publisher-id> [label]     trust a publisher
  dcurl untrust <publisher-id>
  dcurl verify <name>[@<v>]              verify, print the report, run nothing
  dcurl fetch <name>[@<v>] -o <file>     verify, then save the bytes
  dcurl cat <name>[@<v>]                 verify, then print the bytes (for | sh)
  dcurl <name>[@<v>]                     the same as cat: dcurl service/file | sh
  dcurl run <name>[@<v>] [opts] [-- args] verify, then run in a bwrap sandbox
      --net            give the script the network
      --rw <dir>       bind <dir> read-write (repeatable)
      --ro <dir>       bind <dir> read-only (repeatable)
  dcurl lock <name>[@<v>]                verify, then pin it in ./dcurl.lock
  Common: --lock <file> (default ./dcurl.lock when present)
          --lint off|warn|strict  ShellCheck before cat/run/verify (default warn;
                   strict refuses errors and warnings). It finds bugs, not malice.

Publisher:
  dcurl keygen <out.json>                a new Ed25519 key pair
  dcurl genesis --root <root.json>       create the publisher identity
  dcurl key add|revoke|rotate <pubkey> --root <root.json>
  dcurl publish <file> --name <n> --version <v> --key <signer.json> --publisher <id>
  dcurl withdraw <name>@<v> --key <signer.json> --publisher <id> [--reason text]
                                         withdraw one release, for good

Log node:
  dcurl node --dir <dir> --port <p> [--host 127.0.0.1] [--peer <url>=<pubkey>]... [--gossip-ms 10000]
             [--allow-private-targets 1]   (lcurl may witness private addresses: tests only)

Environment: DCURL_HOME (default ~/.config/dcurl).`;

type Args = { pos: string[]; flags: Map<string, string[]>; rest: string[] };

const BOOL_FLAGS = new Set(["net"]);

function parse(argv: string[]): Args {
  const a: Args = { pos: [], flags: new Map(), rest: [] };
  for (let i = 0; i < argv.length; i++) {
    const x = argv[i];
    if (x === "--") {
      a.rest = argv.slice(i + 1);
      break;
    }
    if (x.startsWith("--") || x === "-o") {
      const k = x === "-o" ? "out" : x.slice(2);
      const v = BOOL_FLAGS.has(k) ? "1" : argv[++i];
      if (v === undefined) throw new Error(`${x} needs a value`);
      a.flags.set(k, [...(a.flags.get(k) ?? []), v]);
    } else a.pos.push(x);
  }
  return a;
}

const flag = (a: Args, k: string) => a.flags.get(k)?.at(-1);
const need = (a: Args, k: string) => {
  const v = flag(a, k);
  if (v === undefined) throw new Error(`--${k} is required`);
  return v;
};

function loadKey(f: string): KeyPair {
  const k = JSON.parse(fs.readFileSync(f, "utf8")) as KeyPair;
  if (!isHex(k.pub, 32) || !isHex(k.priv, 32)) throw new Error(`${f} is not a dcurl key`);
  return k;
}

function target(s: string | undefined): { name: string; version?: number; content?: string } {
  if (!s) throw new Error("which package? <name>[@<version>|@latest|@sha256:<hex>]");
  const [name, v] = s.split("@");
  if (v === undefined || v === "latest") return { name };
  if (v.startsWith("sha256:")) {
    if (!isHex(v.slice(7), 32)) throw new Error(`bad hash ${v}`);
    return { name, content: v.slice(7) };
  }
  const version = Number(v);
  if (!Number.isSafeInteger(version) || version < 1) throw new Error(`bad version ${v}`);
  return { name, version };
}

function lockFile(a: Args): string | undefined {
  const f = flag(a, "lock");
  if (f) return f;
  return fs.existsSync("dcurl.lock") ? "dcurl.lock" : undefined;
}

function report(r: Resolution): void {
  const b = r.event?.body as PublishBody | undefined;
  if (b) {
    console.error(`dcurl: ${b.name}@${b.version}  sha256 ${b.content}`);
    console.error(`       publisher ${b.publisher}`);
  }
  if (r.event) for (const [k, v] of Object.entries(r.checks)) console.error(`  ${v ? "ok  " : "FAIL"} ${k}`);
  for (const n of r.notes) console.error(`  note: ${n}`);
  if (!r.event) console.error(`dcurl: REFUSED: no verifiable release of ${r.name}`);
  else console.error(r.verdict.run ? "dcurl: VERIFIED" : `dcurl: REFUSED: ${r.verdict.reason}`);
}

async function verified(home: Home, a: Args): Promise<Resolution> {
  const t = target(a.pos[1]);
  const lf = lockFile(a);
  const r = await resolve(home, t.name, { version: t.version, content: t.content, lock: lf ? readLock(lf) : undefined });
  report(r);
  return r;
}

export async function main(argv: string[]): Promise<number> {
  const a = parse(argv);
  const cmd = a.pos[0];
  const home = new Home();
  switch (cmd) {
    case undefined:
    case "help":
    case "--help":
      console.log(HELP);
      return 0;
    case "log": {
      const cfg = home.config();
      if (a.pos[1] === "add") {
        const [url, key] = [a.pos[2], a.pos[3]];
        if (!url || !isHex(key, 32)) throw new Error("dcurl log add <url> <64-hex log key>");
        cfg.logs = [...cfg.logs.filter((l) => l.url !== url), { url: url.replace(/\/$/, ""), key }];
        home.setConfig(cfg);
      }
      for (const l of cfg.logs) console.log(`${l.url}  ${keyId(l.key)}`);
      console.log(`quorum ${cfg.quorum} of ${cfg.logs.length}`);
      return 0;
    }
    case "quorum": {
      const n = Number(a.pos[1]);
      if (!Number.isSafeInteger(n) || n < 1) throw new Error("dcurl quorum <n>");
      home.setConfig({ ...home.config(), quorum: n });
      return 0;
    }
    case "trust": {
      const id = a.pos[1];
      if (!isHex(id, 32)) throw new Error("dcurl trust <64-hex publisher id>");
      home.setTrust({ ...home.trust(), [id]: a.pos[2] ?? "" });
      return 0;
    }
    case "untrust": {
      const t = home.trust();
      delete t[a.pos[1]];
      home.setTrust(t);
      return 0;
    }
    case "verify": {
      const r = await verified(home, a);
      if (!r.verdict.run) return 1;
      return lintGate(r.blob!, lintMode(flag(a, "lint"))) ? 0 : 1;
    }
    case "cat": {
      // dcurl cat service/file | sh: verified bytes on stdout, nothing if refused
      const r = await verified(home, a);
      if (!r.verdict.run || !lintGate(r.blob!, lintMode(flag(a, "lint")))) return 1;
      process.stdout.write(r.blob!);
      return 0;
    }
    case "fetch": {
      const r = await verified(home, a);
      if (!r.verdict.run) return 1;
      fs.writeFileSync(need(a, "out"), r.blob!);
      return 0;
    }
    case "lock": {
      const r = await verified(home, a);
      if (!r.verdict.run) return 1;
      const b = r.event!.body as PublishBody;
      const f = flag(a, "lock") ?? "dcurl.lock";
      const lock = readLock(f);
      lock.packages[b.name] = { publisher: b.publisher, version: b.version, content: b.content, event: r.hash! };
      writeLock(f, lock);
      console.error(`dcurl: pinned ${b.name}@${b.version} in ${f}`);
      return 0;
    }
    case "run": {
      const r = await verified(home, a);
      if (!r.verdict.run || !lintGate(r.blob!, lintMode(flag(a, "lint")))) return 1;
      return runSandboxed(r.blob!, a.rest, { net: flag(a, "net") === "1", rw: a.flags.get("rw"), ro: a.flags.get("ro") });
    }
    case "keygen": {
      const out = a.pos[1];
      if (!out) throw new Error("dcurl keygen <out.json>");
      if (fs.existsSync(out)) throw new Error(`${out} exists`);
      const k = generateKey();
      fs.writeFileSync(out, JSON.stringify(k) + "\n", { mode: 0o600 });
      console.log(`pubkey ${k.pub}\nid     ${keyId(k.pub)}`);
      return 0;
    }
    case "genesis": {
      const id = await Pub.genesis(home.config(), loadKey(need(a, "root")));
      console.log(`publisher ${id}`);
      return 0;
    }
    case "key": {
      const op = a.pos[1];
      if (op !== "add" && op !== "revoke" && op !== "rotate") throw new Error("dcurl key add|revoke|rotate <pubkey> --root <root.json>");
      const key = a.pos[2];
      if (!isHex(key, 32)) throw new Error("bad pubkey");
      const root = loadKey(need(a, "root"));
      await Pub.keyOp(home.config(), flag(a, "publisher") ?? keyId(root.pub), root, op, key);
      return 0;
    }
    case "publish": {
      const file = a.pos[1];
      if (!file) throw new Error("dcurl publish <file> ...");
      const e = await Pub.publish(home.config(), need(a, "publisher"), loadKey(need(a, "key")), need(a, "name"), Number(need(a, "version")), fs.readFileSync(file));
      const b = e.body as PublishBody;
      console.log(`published ${b.name}@${b.version} sha256 ${b.content}`);
      return 0;
    }
    case "withdraw": {
      const t = target(a.pos[1]);
      if (t.version === undefined) throw new Error("dcurl withdraw <name>@<version>");
      const ev = await Pub.withdraw(home.config(), need(a, "publisher"), loadKey(need(a, "key")), t.name, t.version, flag(a, "reason") ?? "");
      console.log(`withdrew ${t.name}@${t.version} (event ${ev})`);
      return 0;
    }
    case "node": {
      const peers: Peer[] = (a.flags.get("peer") ?? []).map((p) => {
        const i = p.lastIndexOf("=");
        return { url: p.slice(0, i).replace(/\/$/, ""), key: p.slice(i + 1) };
      });
      // --allow-private-targets 1: let lcurl witness private addresses (tests, LANs only)
      const n = new LogNode(path.resolve(need(a, "dir")), peers, flag(a, "allow-private-targets") === "1");
      const port = Number(need(a, "port"));
      await n.listen(port, flag(a, "host") ?? "127.0.0.1", Number(flag(a, "gossip-ms") ?? 10_000));
      console.log(`dcurl log ${n.id}\n  key ${n.key.pub}\n  at  http://${flag(a, "host") ?? "127.0.0.1"}:${port}`);
      return new Promise(() => {});
    }
    default:
      // a bare name: the drop-in for curl ... | sh
      if (cmd.includes("/") || cmd.includes("@")) return main(["cat", ...argv]);
      throw new Error(`unknown command ${cmd}; dcurl help`);
  }
}

if (import.meta.main) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err) => {
      console.error(`dcurl: ${(err as Error).message}`);
      process.exit(2);
    },
  );
}
