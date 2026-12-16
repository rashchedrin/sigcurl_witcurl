// sigcurl: run a script from the web only once independent logs agree that
// its publisher published exactly these bytes. Usage: sigcurl help.

import * as fs from "node:fs";

import { atTty, isMain, ttyAsk } from "./main.ts";
import { NODE_HELP, nodeCli } from "./nodeinstall.ts";
import { nodeFetch, registerPin } from "./tls.ts";
import * as path from "node:path";

import { generateKey, isHex, isPriv, isPub, keyId, pubArg, type KeyPair } from "./crypto.ts";
import { Home, quorumOf, readLock, resolve, writeLock, type Resolution } from "./client.ts";
import { LogNode, type Peer } from "./node.ts";
import * as Pub from "./publisher.ts";
import { lintGate, lintMode } from "./lint.ts";
import { prepare } from "./rewrite.ts";
import * as WitcurlCli from "./witcurl_cli.ts";
import { parseEnv, runSandboxed, runWitnessed } from "./sandbox.ts";
import { describe, WitnessProxy, type Conn } from "./mitm.ts";
import { SignedCache } from "./signednet.ts";
import * as Needs from "./needs.ts";
import { seal, type PublishBody, type TakedownBody } from "./events.ts";

const HELP = `sigcurl: a verified replacement for curl | sh

Versions: <name>, <name>@latest, <name>@<n>, <name>@sha256:<hex>.

Client:
  sigcurl log add <url> <log-pubkey>       trust a log (add several); a key or a
           [--old <key> --since <time>]    file holding it; --old: its key before
                                           its switch, counted for what it signed
                                           before --since
  sigcurl log list
  sigcurl quorum <n>|auto                  logs that must agree (default auto: all of up
                                         to 3 logs, two thirds of more)
  sigcurl trust <publisher-id> [label]     trust a publisher
  sigcurl untrust <publisher-id>
  sigcurl verify <name>[@<v>]              verify, print the report, run nothing
  sigcurl fetch <name>[@<v>] -o <file>     verify, then save the bytes
  sigcurl cat <name>[@<v>]                 verify, then print the bytes (for | sh)
  sigcurl <name>[@<v>]                     the same as cat: sigcurl service/file | sh
  sigcurl run <name>[@<v>] [opts] [-- args] verify, then run in a bwrap sandbox
      --net-none       no network (the default)
      --net-signed     hermetic: no network, only the releases the script
                       declares in its signed bytes ("# sigcurl-needs: <name>
                       [@<v>] [sha256:<hex>] [<url> ...]"), checked like the
                       script and fetched before it starts, then served at
                       those URLs and at https://sc.invalid/<name>[@<v>];
                       anything else is refused at once. A publisher you do
                       not trust yet: at a terminal you are asked (yes trusts
                       it for good); otherwise the script does not run, and
                       you get the command to trust it. Every request is
                       listed, and saved in $SIGCURL_HOME/runs/
      --net-raw        give the script the host's network, as it is
                       (--net, the old name, still works)
      --rw <dir>       bind <dir> read-write (repeatable)
      --ro <dir>       bind <dir> read-only (repeatable)
      --env K=V        set a variable for the script (repeatable), as in
                       curl | K=V sh; nothing else comes from your environment
      --shell <name>   bash, zsh, sh or a path; by default the script's #!
                       line, else /bin/sh
      Arguments after -- go to the script, as with curl | sh -s -- args.
      The script runs as you, never as root: an installer that needs sudo
      cannot run in the sandbox.
  sigcurl lock <name>[@<v>]                verify, then pin it in ./sigcurl.lock
  Common: --lock <file> (default ./sigcurl.lock when present)
          --min-reputation <n>  also count moderators your moderators rate >= n
          --no-rewrite     keep nested curl | sh as is (default: rewritten to witcurl)
          --lint off|warn|strict  ShellCheck before cat/run/verify (default warn;
                   strict refuses errors and warnings). It finds bugs, not malice.

Moderators (shared with witcurl):
  sigcurl mod trust <pubkey> [label] | untrust <pubkey> | list
  sigcurl mark <sha256> malicious|clean --key <mod.json> [--note text]
  sigcurl rate <moderator-pubkey> <-1|0|1> --key <you.json>

Publisher:
  sigcurl keygen <out.json>                a new key pair (ML-DSA-87 + ECDSA P-384);
                                           the public key also goes to <out>.pub
  sigcurl genesis --root <root.json>       create the publisher identity
  sigcurl key add|revoke|rotate <pubkey> --root <root.json>
  sigcurl publish <file> --name <n> --version <v> --key <signer.json> --publisher <id>
  sigcurl needs record <file> [--write|--check] [--latest] [-- args]
                                           run your installer in the sandbox with
                                           the witnessed network, and print what it
                                           downloads as "# sigcurl-needs:" lines
                                           (the releases with those exact bytes,
                                           pinned by sha256; --latest: by name);
                                           --write puts them after the #! line,
                                           --check exits 1 if the file's lines
                                           are out of date. Then sign and publish
                                           it, and sigcurl run --net-signed runs it
  sigcurl withdraw <name>@<v> --key <signer.json> --publisher <id> [--reason text]
                                         withdraw one release, for good

Log node:
${NODE_HELP.replace(/^  node/gm, "  sigcurl node")}
  sigcurl node --dir <dir> --port <p> [--host 127.0.0.1] [--peer <url>=<pubkey>]... [--gossip-ms 10000]
             [--allow-private-targets 1]   (witcurl may witness private addresses: tests only)
             [--pow-bits 20] [--refresh-pow-bits 16] [--watch-pow-bits 20] [--max-watched 2000] [--max-blob-mb 16] [--disk-quota-gb 10] [--publisher-quota-mb 512]
             [--tls 0]   (plain http; by default https on the node's own key, which clients pin: no CA)
             [--web-port 9443 --web-cert <fullchain.pem> --web-key <privkey.pem>]   (a second https
             port for web pages, with a CA certificate; pages check every answer's signature)
             [--denylist <file of sha256>] [--trust-proxy loopback|fly]   (behind a TLS proxy on this machine, or Fly.io)
             [--fetch-proxy socks5h://127.0.0.1:9050] [--fetch-interface <addr>]   (how witnesses
             fetch, with curl: through Tor, or from another local address)
             [--max-fetch-mb 512] [--fetch-gb-per-hour 32]   (witcurl downloads: the largest one a
             witness hashes as it streams, and all fetches an hour; 4 GB an hour from one address)
             [--keep-evidence 1 [--archive-moderator <pubkey>]...]   (an archive of your own:
             small text scripts, never served, kept past 90 days only for your moderators)
  sigcurl takedown <sha256> --node-dir <dir> --node <url> --reason <text>
                                         operator: drop bytes from your mirror, in public

Environment: SIGCURL_HOME (default ~/.config/sigcurl).`;

type Args = { pos: string[]; flags: Map<string, string[]>; rest: string[] };

const BOOL_FLAGS = new Set(["net-none", "net-raw", "net-signed", "no-rewrite", "write", "check", "latest", "no-web", "dry-run", "yes", "purge"]);
// old flag names, still taken: --net could be read as on, off or isolated
const RENAMED: Record<string, string> = { net: "net-raw" };

function parse(argv: string[]): Args {
  const a: Args = { pos: [], flags: new Map(), rest: [] };
  for (let i = 0; i < argv.length; i++) {
    const x = argv[i];
    if (x === "--") {
      a.rest = argv.slice(i + 1);
      break;
    }
    if (x.startsWith("--") || x === "-o") {
      let k = x === "-o" ? "out" : x.slice(2);
      if (RENAMED[k]) {
        console.error(`sigcurl: --${k} is now --${RENAMED[k]}; the old name still works`);
        k = RENAMED[k];
      }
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
  if (!isPub(k.pub) || !isPriv(k.priv)) throw new Error(`${f} is not a sigcurl key`);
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
  return fs.existsSync("sigcurl.lock") ? "sigcurl.lock" : undefined;
}

function report(r: Resolution): void {
  const b = r.event?.body as PublishBody | undefined;
  if (b) {
    console.error(`sigcurl: ${b.name}@${b.version}  sha256 ${b.content}`);
    console.error(`       publisher ${b.publisher}`);
  }
  if (r.event) for (const [k, v] of Object.entries(r.checks)) console.error(`  ${v ? "ok  " : "FAIL"} ${k}`);
  for (const m of r.marks) console.error(`  mark ${m.malicious ? "MALICIOUS" : "clean"} by ${keyId(m.moderator).slice(0, 16)}${m.trusted ? " (trusted)" : ""}${m.current ? "" : " (superseded)"}${m.note ? ": " + m.note : ""}`);
  for (const n of r.notes) console.error(`  note: ${n}`);
  if (!r.event) console.error(`sigcurl: REFUSED: no verifiable release of ${r.name}`);
  else console.error(r.verdict.run ? "sigcurl: VERIFIED" : `sigcurl: REFUSED: ${r.verdict.reason}`);
}

async function verified(home: Home, a: Args): Promise<Resolution> {
  const t = target(a.pos[1]);
  const lf = lockFile(a);
  const min = flag(a, "min-reputation");
  const r = await resolve(home, t.name, { version: t.version, content: t.content, lock: lf ? readLock(lf) : undefined, minReputation: min === undefined ? undefined : Number(min) });
  report(r);
  return r;
}

export async function main(argv: string[]): Promise<number> {
  const a = parse(argv);
  const cmd = a.pos[0];
  // the client's home; `sigcurl node` never touches it
  const home = cmd === "node" ? (null as unknown as Home) : new Home();
  switch (cmd) {
    case undefined:
    case "help":
    case "--help":
      console.log(HELP);
      return 0;
    case "log": {
      const cfg = home.config();
      if (a.pos[1] === "add") {
        const url = a.pos[2];
        const key = pubArg(a.pos[3]);
        if (!url || !key) throw new Error("sigcurl log add <url> <log key, or a file holding it> [--old <key> --since <time>]");
        // the node's keys from before its switch, and when it switched
        const old = (a.flags.get("old") ?? []).map((k) => pubArg(k) ?? "");
        if (old.some((k) => !k)) throw new Error("--old: give a key, or a file holding it");
        const since = flag(a, "since") === undefined ? undefined : /^\d+$/.test(flag(a, "since")!) ? Number(flag(a, "since")) : Date.parse(flag(a, "since")!);
        if (old.length && (since === undefined || !Number.isSafeInteger(since))) throw new Error("--old needs --since <time of the node's switch, ms or ISO>");
        cfg.logs = [...cfg.logs.filter((l) => l.url !== url), { url: url.replace(/\/$/, ""), key, ...(old.length ? { old, since } : {}) }];
        home.setConfig(cfg);
      }
      for (const l of cfg.logs) console.log(`${l.url}  ${keyId(l.key)}`);
      console.log(`quorum ${quorumOf(cfg)} of ${cfg.logs.length}${cfg.quorum > 0 ? "" : " (automatic)"}`);
      if (cfg.logs.length > 0 && quorumOf(cfg) < 2) console.log("warning: a quorum of 1 trusts a single log; add more logs, run by other people");
      return 0;
    }
    case "quorum": {
      const n = a.pos[1] === "auto" ? 0 : Number(a.pos[1]);
      if (!Number.isSafeInteger(n) || n < 0) throw new Error("sigcurl quorum <n>|auto");
      home.setConfig({ ...home.config(), quorum: n });
      return 0;
    }
    case "trust": {
      const id = a.pos[1];
      if (!isHex(id, 32)) throw new Error("sigcurl trust <64-hex publisher id>");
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
      // sigcurl cat service/file | sh: verified bytes on stdout, nothing if refused
      const r = await verified(home, a);
      const body = r.verdict.run ? prepare(r.blob!, flag(a, "no-rewrite") !== "1") : null;
      if (!body || !lintGate(body, lintMode(flag(a, "lint")))) return 1;
      // a pipe hands the script to a shell outside the sandbox: say so
      if (!process.stdout.isTTY) console.error("sigcurl: verified, but `| sh` runs it with your full permissions, outside the sandbox; `sigcurl run ...` runs it sandboxed");
      process.stdout.write(body);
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
      const f = flag(a, "lock") ?? "sigcurl.lock";
      const lock = readLock(f);
      lock.packages[b.name] = { publisher: b.publisher, version: b.version, content: b.content, event: r.hash! };
      writeLock(f, lock);
      console.error(`sigcurl: pinned ${b.name}@${b.version} in ${f}`);
      return 0;
    }
    case "run": {
      const modes = ["net-none", "net-raw", "net-signed"].filter((k) => flag(a, k) === "1");
      if (modes.length > 1) throw new Error(`${modes.map((k) => `--${k}`).join(" or ")}, not both`);
      const signed = modes[0] === "net-signed";
      const r = await verified(home, a);
      // with the signed network every download is checked where it happens,
      // so nested curl | sh need no rewriting
      const body = r.verdict.run ? prepare(r.blob!, !signed && flag(a, "no-rewrite") !== "1") : null;
      if (!body || !lintGate(body, lintMode(flag(a, "lint")))) return 1;
      if (!signed) return runSandboxed(body, a.rest, { net: modes[0] === "net-raw", rw: a.flags.get("rw"), ro: a.flags.get("ro"), shell: flag(a, "shell"), env: parseEnv(a.flags.get("env")), home: home.dir });
      // everything the release declares, checked and fetched before it runs
      const cache = new SignedCache(home, process.stdin.isTTY && process.stderr.isTTY ? ttyAsk : undefined);
      const p = await cache.prepare(r);
      if (!p.ok) {
        for (const x of p.problems) console.error(`sigcurl: ${x}`);
        if (p.trust.size) {
          console.error("sigcurl: to run it, trust these publishers first:");
          for (const [id, name] of p.trust) console.error(`  sigcurl trust ${id} ${name}`);
        }
        console.error("sigcurl: not run");
        return 1;
      }
      for (const x of p.served) console.error(`sigcurl: needs ${x.release} (publisher ${x.publisher.slice(0, 16)}…): verified, ${x.body.length} bytes`);
      // the proxy answers from that cache alone: it never opens a connection
      const proxy = new WitnessProxy({ unwitnessed: "refuse", say: (l) => console.error(`sigcurl net: ${l}`), signed: (u) => cache.decide(u) });
      console.error("sigcurl: no network; the script gets only the signed releases above (a CA for this run only)");
      const code = await runWitnessed(body, a.rest, { rw: a.flags.get("rw"), ro: a.flags.get("ro"), shell: flag(a, "shell"), env: parseEnv(a.flags.get("env")), proxy });
      signedReport(home, r, proxy.log, code);
      return code;
    }
    case "keygen": {
      const out = a.pos[1];
      if (!out) throw new Error("sigcurl keygen <out.json>");
      if (fs.existsSync(out)) throw new Error(`${out} exists`);
      const k = generateKey();
      fs.writeFileSync(out, JSON.stringify(k) + "\n", { mode: 0o600 });
      // the public key alone, to hand out: commands that take a key take this file
      const pub = out.replace(/\.json$/, "") + ".pub";
      if (!fs.existsSync(pub)) fs.writeFileSync(pub, k.pub + "\n");
      console.log(`id     ${keyId(k.pub)}\npubkey ${pub} (hybrid ML-DSA-87 + ECDSA P-384, 3.6 KB)`);
      return 0;
    }
    case "genesis": {
      const id = await Pub.genesis(home.config(), loadKey(need(a, "root")));
      console.log(`publisher ${id}`);
      return 0;
    }
    case "key": {
      const op = a.pos[1];
      if (op !== "add" && op !== "revoke" && op !== "rotate") throw new Error("sigcurl key add|revoke|rotate <pubkey> --root <root.json>");
      const key = pubArg(a.pos[2]);
      if (!key) throw new Error("bad pubkey: give the key, or a file holding it");
      const root = loadKey(need(a, "root"));
      await Pub.keyOp(home.config(), flag(a, "publisher") ?? keyId(root.pub), root, op, key);
      return 0;
    }
    case "needs": {
      if (a.pos[1] !== "record" || !a.pos[2]) throw new Error("sigcurl needs record <file> [--write|--check] [--latest] [-- args]");
      const file = a.pos[2];
      const text = fs.readFileSync(file, "utf8");
      const r = await Needs.record(home, Buffer.from(text), a.rest, {
        latest: flag(a, "latest") === "1",
        rw: a.flags.get("rw"),
        ro: a.flags.get("ro"),
        shell: flag(a, "shell"),
        env: parseEnv(a.flags.get("env")),
        say: (l) => console.error(`sigcurl net: ${l}`),
      });
      Needs.report(r, (l) => console.error(l));
      const complete = r.refused.length === 0 && r.unpublished.length === 0;
      const next = Needs.withNeeds(text, r.lines);
      if (flag(a, "check") === "1") {
        if (next === text && complete && r.code === 0) return 0;
        console.error(r.code !== 0 ? `sigcurl needs: the script failed (exit ${r.code}), so what it downloads may be missing` : complete ? `sigcurl needs: ${file} is out of date: sigcurl needs record ${file} --write` : "sigcurl needs: not every download is a release yet (above)");
        return 1;
      }
      for (const l of r.lines) console.log(l);
      if (!complete) {
        if (flag(a, "write") === "1") console.error(`sigcurl needs: ${file} not written: every download must be a signed release first`);
        return 1;
      }
      if (flag(a, "write") === "1") {
        if (next !== text) fs.writeFileSync(file, next);
        console.error(next === text ? `sigcurl needs: ${file} is up to date` : `sigcurl needs: wrote ${r.lines.length} line(s) to ${file}; sign and publish it next`);
      }
      return r.code === 0 ? 0 : 1;
    }
    case "publish": {
      const file = a.pos[1];
      if (!file) throw new Error("sigcurl publish <file> ...");
      const e = await Pub.publish(home.config(), need(a, "publisher"), loadKey(need(a, "key")), need(a, "name"), Number(need(a, "version")), fs.readFileSync(file));
      const b = e.body as PublishBody;
      console.log(`published ${b.name}@${b.version} sha256 ${b.content}`);
      return 0;
    }
    case "takedown": {
      // signed with the node's own key, logged like any entry
      const content = a.pos[1];
      if (!isHex(content, 32)) throw new Error("sigcurl takedown <sha256> --node-dir <dir> --node <url> --reason <text>");
      const key = loadKey(path.join(need(a, "node-dir"), "log-key.json"));
      const body: TakedownBody = { kind: "takedown", content, reason: need(a, "reason"), signer: key.pub, time: Date.now() };
      registerPin(need(a, "node"), key.pub);
      const r = await nodeFetch(`${need(a, "node")}/v1/submit`, { method: "POST", body: JSON.stringify(seal(body, key.priv)), headers: { "content-type": "application/json" } });
      const j = (await r.json()) as { error?: string };
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      console.log(`took down ${content}; the takedown is logged`);
      return 0;
    }
    case "mod":
    case "mark":
    case "rate":
    case "rewrite":
      // the same moderator commands as witcurl's, on the same logs
      return WitcurlCli.main(argv);
    case "withdraw": {
      const t = target(a.pos[1]);
      if (t.version === undefined) throw new Error("sigcurl withdraw <name>@<version>");
      const ev = await Pub.withdraw(home.config(), need(a, "publisher"), loadKey(need(a, "key")), t.name, t.version, flag(a, "reason") ?? "");
      console.log(`withdrew ${t.name}@${t.version} (event ${ev})`);
      return 0;
    }
    case "node": {
      if (["install", "status", "uninstall"].includes(a.pos[1] ?? "")) return nodeCli(a.pos[1], (k) => flag(a, k), (k) => a.flags.get(k), home.config().logs, atTty() ? ttyAsk : undefined);
      const peers: Peer[] = (a.flags.get("peer") ?? []).map((p) => {
        const i = p.lastIndexOf("=");
        return { url: p.slice(0, i).replace(/\/$/, ""), key: p.slice(i + 1) };
      });
      // --allow-private-targets 1: let witcurl witness private addresses (tests, LANs only)
      const num = (k: string, scale: number) => (flag(a, k) === undefined ? undefined : Number(flag(a, k)) * scale);
      const opts = Object.fromEntries(Object.entries({
        allowPrivate: flag(a, "allow-private-targets") === "1",
        powBits: num("pow-bits", 1),
        refreshPowBits: num("refresh-pow-bits", 1),
        watchPowBits: num("watch-pow-bits", 1),
        maxWatched: num("max-watched", 1),
        maxBlob: num("max-blob-mb", 1 << 20),
        // witcurl downloads: the largest one a witness fetches, and the node's hourly total
        maxFetch: num("max-fetch-mb", 1 << 20),
        fetchBytesPerHour: num("fetch-gb-per-hour", 1 << 30),
        diskQuota: num("disk-quota-gb", 1 << 30),
        publisherQuota: num("publisher-quota-mb", 1 << 20),
        keepEvidence: flag(a, "keep-evidence") === "1" ? true : undefined,
        // witnesses fetch from this local address, or through a proxy (Tor)
        fetchIface: flag(a, "fetch-interface"),
        fetchProxy: flag(a, "fetch-proxy"),
        trustProxy: (() => {
          const t = flag(a, "trust-proxy");
          if (t === undefined) return undefined;
          if (t !== "loopback" && t !== "fly") throw new Error("--trust-proxy loopback|fly");
          return t;
        })(),
        // the moderators whose malicious verdicts keep an archived script
        archiveModerators: a.flags.get("archive-moderator") ? new Set(a.flags.get("archive-moderator")) : undefined,
        // one sha256 per line; # comments allowed
        denylist: flag(a, "denylist") === undefined ? undefined
          : new Set(fs.readFileSync(flag(a, "denylist")!, "utf8").split("\n").map((l) => l.replace(/#.*/, "").trim()).filter((l) => isHex(l, 32))),
      }).filter(([, v]) => v !== undefined));
      const n = new LogNode(path.resolve(need(a, "dir")), peers, opts);
      const port = Number(need(a, "port"));
      // https on the node's own key unless --tls 0 (behind a TLS proxy, or tests)
      const useTls = flag(a, "tls") !== "0";
      await n.listen(port, flag(a, "host") ?? "127.0.0.1", Number(flag(a, "gossip-ms") ?? 10_000), useTls);
      console.log(`sigcurl log ${n.id}\n  key ${n.key.pub}\n  at  ${useTls ? "https" : "http"}://${flag(a, "host") ?? "127.0.0.1"}:${port}`);
      // the browser port: started once its CA certificate is there (the
      // certificate may arrive after the node, from certbot)
      const webPort = flag(a, "web-port");
      if (webPort !== undefined) {
        const cert = need(a, "web-cert");
        const key = need(a, "web-key");
        const start = () => {
          if (!fs.existsSync(cert) || !fs.existsSync(key)) return void setTimeout(start, 5 * 60_000);
          n.listenWeb(Number(webPort), flag(a, "host") ?? "127.0.0.1", cert, key).then(
            () => console.log(`  web https://${flag(a, "host") ?? "127.0.0.1"}:${webPort} (CA certificate, for browsers)`),
            (err) => console.error(`web port: ${(err as Error).message}`),
          );
        };
        start();
      }
      return new Promise(() => {});
    }
    default:
      // a bare name: the drop-in for curl ... | sh
      if (cmd.includes("/") || cmd.includes("@")) return main(["cat", ...argv]);
      throw new Error(`unknown command ${cmd}; sigcurl help`);
  }
}

// run as a program (not imported by a test); import.meta.main needs Node 24
if (isMain(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err) => {
      console.error(`sigcurl: ${(err as Error).message}`);
      process.exit(2);
    },
  );
}

// what the script asked for with --net-signed: listed and saved
function signedReport(home: Home, root: Resolution, log: Conn[], code: number): void {
  const b = root.event!.body as PublishBody;
  const dir = path.join(home.dir, "runs");
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `${new Date().toISOString().replace(/[:.]/g, "-")}-${b.content.slice(0, 12)}.json`);
  fs.writeFileSync(file, JSON.stringify({ script: { release: `${b.name}@${b.version}`, publisher: b.publisher, sha256: b.content }, exit: code, connections: log }, null, 1));
  const signed = log.filter((c) => c.result === "signed").length;
  console.error(`sigcurl: ${b.name}@${b.version} made ${log.length} connection(s): ${signed} signed, ${log.length - signed} refused`);
  for (const c of log) console.error(`  ${c.n}. ${describe(c)}`);
  console.error(`sigcurl: the list is saved in ${file}`);
}
