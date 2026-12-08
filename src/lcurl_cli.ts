// lcurl: curl | sh, witnessed. Usage: lcurl help.

import * as fs from "node:fs";

import { isHex, keyId, type KeyPair } from "./crypto.ts";
import { Home, syncLog } from "./client.ts";
import { lcurl, mark, moderators, prove, rate, reputation, setModerators, type LcurlResult } from "./lcurl.ts";
import { lintGate, lintMode } from "./lint.ts";
import { prepare, rewritePath } from "./rewrite.ts";
import { runSandboxed } from "./sandbox.ts";

const HELP = `lcurl: curl | sh, witnessed by the dcurl log network

  lcurl <url> | sh                     fetch; print it only once the network
                                       witnessed the same bytes (else nothing)
  lcurl run <url> [--net] [--rw d] [-- args]   the same, run in the sandbox
  lcurl check <url>                    the report only
      --page <url>       the page that tells you to curl | sh it (same host)
      --min-reputation <n>  also trust moderators your moderators rate >= n
      --lint off|warn|strict  ShellCheck first (default warn; strict refuses
                         errors and warnings). A linter: bugs, not malice.

      --no-keep          do not keep a copy in $DCURL_HOME/evidence/ (kept by
                         default: the network stores only hashes)
      --no-rewrite       keep nested curl | sh calls as they are (by default
                         they are rewritten to lcurl, at every level)
  lcurl prove <file>                   show the signed witnesses of these exact
                                       bytes: which URL served them, and when
  lcurl rewrite <file-or-dir> [--write]  rewrite curl | sh, wget | bash,
                                       sh -c "$(curl ..)", bash <(curl ..) in
                                       your scripts to lcurl (dry run by default)

  lcurl mod trust <pubkey> [label]     count this moderator's marks
  lcurl mod untrust <pubkey>
  lcurl mod list                       trusted moderators, with reputation
  lcurl mark <sha256> malicious|clean --key <mod.json> [--note text]
  lcurl rate <moderator-pubkey> <-1|0|1> --key <you.json>

lcurl uses dcurl's logs and quorum (dcurl log add, dcurl quorum). It proves
that everyone was served the same bytes, and when; it cannot tell you who
wrote them. Prefer dcurl wherever the publisher offers it.`;

type Args = { pos: string[]; flags: Map<string, string[]>; rest: string[] };

function parse(argv: string[]): Args {
  const a: Args = { pos: [], flags: new Map(), rest: [] };
  for (let i = 0; i < argv.length; i++) {
    const x = argv[i];
    if (x === "--") {
      a.rest = argv.slice(i + 1);
      break;
    }
    if (x.startsWith("--")) {
      const k = x.slice(2);
      const v = ["net", "no-rewrite", "write", "no-keep"].includes(k) ? "1" : argv[++i];
      if (v === undefined) throw new Error(`${x} needs a value`);
      a.flags.set(k, [...(a.flags.get(k) ?? []), v]);
    } else a.pos.push(x);
  }
  return a;
}

const flag = (a: Args, k: string) => a.flags.get(k)?.at(-1);

function loadKey(f: string | undefined): KeyPair {
  if (!f) throw new Error("--key <file.json> is required (dcurl keygen makes one)");
  const k = JSON.parse(fs.readFileSync(f, "utf8")) as KeyPair;
  if (!isHex(k.pub, 32) || !isHex(k.priv, 32)) throw new Error(`${f} is not a dcurl key`);
  return k;
}

function report(r: LcurlResult): void {
  console.error(`lcurl: ${r.url}  sha256 ${r.own}`);
  for (const w of r.witnesses) console.error(`  ${w.content === r.own ? "same" : "DIFF"} ${w.node}`);
  console.error(`  ${r.logged} witness(es) provably logged`);
  for (const m of r.marks) console.error(`  mark ${m.malicious ? "MALICIOUS" : "clean"} by ${keyId(m.moderator).slice(0, 16)}${m.trusted ? " (trusted)" : ""}${m.current ? "" : " (superseded)"}${m.note ? ": " + m.note : ""}`);
  for (const n of r.notes) console.error(`  note: ${n}`);
  console.error(r.verdict.run ? "lcurl: WITNESSED (same bytes for everyone; authorship unknown)" : `lcurl: REFUSED: ${r.verdict.reason}`);
}

async function witnessed(home: Home, a: Args, url: string | undefined): Promise<LcurlResult> {
  if (!url) throw new Error("lcurl <url>");
  const min = flag(a, "min-reputation");
  const r = await lcurl(home, url, { page: flag(a, "page"), minReputation: min === undefined ? undefined : Number(min), keep: flag(a, "no-keep") !== "1" });
  report(r);
  return r;
}

export async function main(argv: string[]): Promise<number> {
  const a = parse(argv);
  const home = new Home();
  const cmd = a.pos[0];
  switch (cmd) {
    case undefined:
    case "help":
      console.log(HELP);
      return 0;
    case "check": {
      const r = await witnessed(home, a, a.pos[1]);
      if (!r.verdict.run) return 1;
      return lintGate(r.body, lintMode(flag(a, "lint"))) ? 0 : 1;
    }
    case "run": {
      const r = await witnessed(home, a, a.pos[1]);
      const body = r.verdict.run ? prepare(r.body, flag(a, "no-rewrite") !== "1") : null;
      if (!body || !lintGate(body, lintMode(flag(a, "lint")))) return 1;
      return runSandboxed(body, a.rest, { net: flag(a, "net") === "1", rw: a.flags.get("rw"), ro: a.flags.get("ro"), home: home.dir });
    }
    case "prove": {
      // these bytes: which logs signed that some URL served them, and when
      const f = a.pos[1];
      if (!f) throw new Error("lcurl prove <file>");
      const r = await prove(home, fs.readFileSync(f));
      for (const n of r.notes) console.error(`  note: ${n}`);
      for (const p of r.proofs) console.log(`${new Date(p.time).toISOString()}  ${p.url}  witnessed by ${p.node}`);
      console.log(r.proofs.length ? `sha256 ${r.content}: ${r.proofs.length} signed witness(es)` : `sha256 ${r.content}: no witness in the logs`);
      return r.proofs.length ? 0 : 1;
    }
    case "rewrite": {
      // curl | sh in your own scripts, rewritten to lcurl
      if (!a.pos[1]) throw new Error("lcurl rewrite <file-or-dir> [--write]");
      rewritePath(a.pos[1], flag(a, "write") === "1");
      return 0;
    }
    case "mod": {
      const m = moderators(home);
      if (a.pos[1] === "trust") {
        if (!isHex(a.pos[2], 32)) throw new Error("lcurl mod trust <64-hex pubkey>");
        setModerators(home, { ...m, [a.pos[2]]: a.pos[3] ?? "" });
      } else if (a.pos[1] === "untrust") {
        delete m[a.pos[2]];
        setModerators(home, m);
      } else {
        const cfg = home.config();
        const views = (await Promise.all(cfg.logs.map((l) => syncLog(home, l, cfg.max_age_s)))).filter((v) => v.ok);
        const rep = reputation(views, new Set(Object.keys(m)));
        for (const [k, label] of Object.entries(m)) console.log(`${k}  ${label}  reputation ${rep.get(k) ?? 0}`);
        for (const [k, r] of rep) if (!(k in m)) console.log(`${k}  (not trusted)  reputation ${r}`);
      }
      return 0;
    }
    case "mark": {
      const [content, what] = [a.pos[1], a.pos[2]];
      if (!isHex(content, 32) || (what !== "malicious" && what !== "clean")) throw new Error("lcurl mark <sha256> malicious|clean --key <mod.json>");
      const n = await mark(home, loadKey(flag(a, "key")), content, what === "malicious", flag(a, "note") ?? "");
      console.error(`lcurl: logged by ${n} node(s)`);
      return n > 0 ? 0 : 1;
    }
    case "rate": {
      const score = Number(a.pos[2]);
      if (!isHex(a.pos[1], 32) || ![-1, 0, 1].includes(score)) throw new Error("lcurl rate <pubkey> <-1|0|1> --key <you.json>");
      const n = await rate(home, loadKey(flag(a, "key")), a.pos[1], score);
      console.error(`lcurl: logged by ${n} node(s)`);
      return n > 0 ? 0 : 1;
    }
    default: {
      // lcurl <url> | sh
      if (!/^https?:\/\//.test(cmd)) throw new Error(`unknown command ${cmd}; lcurl help`);
      const r = await witnessed(home, a, cmd);
      const body = r.verdict.run ? prepare(r.body, flag(a, "no-rewrite") !== "1") : null;
      if (!body || !lintGate(body, lintMode(flag(a, "lint")))) return 1;
      process.stdout.write(body);
      return 0;
    }
  }
}

if (import.meta.main) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err) => {
      console.error(`lcurl: ${(err as Error).message}`);
      process.exit(2);
    },
  );
}
