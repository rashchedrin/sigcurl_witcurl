// witcurl: curl | sh, witnessed. Usage: witcurl help.

import * as fs from "node:fs";
import * as path from "node:path";
import * as readline from "node:readline/promises";

import { atTty, isMain, ttyAsk } from "./main.ts";
import { NODE_HELP, nodeCli } from "./nodeinstall.ts";
import { parseCommand, runArgs, shellQuote, type Parsed } from "./parse.ts";

import { isHex, isPriv, isPub, keyId, pubArg, type KeyPair } from "./crypto.ts";
import { Home, syncLog } from "./client.ts";
import { alarms, deepAlarms, deepHistory, HIGH, urlHistory } from "./alarms.ts";
import { witcurl, mark, moderators, prove, rate, reputation, scriptsOnPage, setModerators, type WitcurlResult } from "./witcurl.ts";
import { lintGate, lintMode } from "./lint.ts";
import { prepare, rewritePath } from "./rewrite.ts";
import { parseEnv, runSandboxed, runWitnessed } from "./sandbox.ts";
import { describe, WitnessProxy, type Conn } from "./mitm.ts";
import { MAX_DOWNLOAD, MAX_SCRIPT } from "./witness.ts";

const HELP = `witcurl: curl | sh, witnessed by the sigcurl log network

  witcurl <url> | sh                     fetch; print it only once the network
                                       witnessed the same bytes (else nothing)
  witcurl run <url> [--net-none|--net-raw] [--rw d] [-- args]   the same, run in the sandbox
                         with the witnessed network (by default):
      --net-witnessed    network for the script, witnessed: everything it
                         downloads, at any depth and by any program, is let
                         through only once the network witnessed the same
                         bytes (the same check as the script itself); https
                         is opened with a CA made for this run, trusted only
                         inside the sandbox, its key never on disk. Every
                         connection is listed, and saved in
                         $SIGCURL_HOME/runs/
      --unwitnessed refuse|allow   what nobody can witness (a POST, a URL
                         with ?query, a cookie or token, a program that pins
                         its certificate, a connection that is not HTTP):
                         refused by default; allow lets it through, recorded.
                         Bytes witnesses saw differently are never let through
      --net-none         no network at all (nested curl | sh still go
                         through witcurl)
      --net-raw          the host's network as it is, nothing witnessed past
                         the script (nested curl | sh still go through witcurl)
      (--net and --net-direct, the old names of --net-witnessed and
      --net-raw, still work)
      --rw <dir>, --ro <dir>   bind <dir> read-write / read-only (repeatable)
      --env K=V          set a variable for the script (repeatable), as in
                         curl | K=V sh; nothing else comes from your
                         environment
      --shell <name>     bash, zsh, sh or a path; by default the script's #!
                         line, else /bin/sh
      Arguments after -- go to the script: curl ... | sh -s -- -y becomes
      witcurl run URL -- -y. The script runs as you, never as root: an
      installer that needs sudo (curl ... | sudo sh) cannot run in the
      sandbox; witcurl check URL tells you whether its bytes can be trusted.
      --allow-http       a plain http:// URL (refused by default, as with
                         curl --proto =https)
  witcurl --parse ["<command>"] [--dry-run] [run options]
                                       the install page's command, as it is
                                       (curl … | sh, sh -c "$(curl …)", bash <(…),
                                       curl -o f && sh f, with -s -- args, K=V,
                                       sudo), run as the witcurl run it maps to;
                                       anything it does not fully understand is
                                       refused. No command: read it from stdin
                                       (paste, then Ctrl-D), so no quoting.
                                       --dry-run prints the witcurl run line
  witcurl check <url>                    the report only
      --page <url>       instead of <url>: the install page; witcurl finds
                         the curl | sh line on it (and asks, if there are
                         several and you are at a terminal)
                         URLs with ?query or #fragment are not witnessed
      --min-reputation <n>  also trust moderators your moderators rate >= n
      --lint off|warn|strict  ShellCheck first (default warn; strict refuses
                         errors and warnings). A linter: bugs, not malice.

      --accept-fresh     run a version that has not settled yet (by default a
                         version must be the only one witnesses saw at the
                         URL for an hour; a quick swap never settles)
      --no-keep          do not keep a copy in $SIGCURL_HOME/evidence/ (kept by
                         default: the network stores only hashes)
      --no-rewrite       keep nested curl | sh calls as they are (by default
                         they are rewritten to witcurl, at every level)
  witcurl alarms [--domain d] [--ip a] [--url u] [--since 7d] [--all] [--deep]
                                       has the network seen anything wrong: a
                                       version shown only for a while (FLASH),
                                       two versions served at once (SPLIT), bytes
                                       marked malicious or taken down, a log
                                       showing two histories; at all, or at one
                                       domain, address or URL. --all adds plain
                                       updates. Exit 1 if there is an alarm.
                                       Free: one signed answer per node; --deep
                                       works it out from full log mirrors
  witcurl history <url> | --domain d | --ip a  [--since 7d] [--raw] [--json] [--deep]
                                       the hashes the witnesses saw at a URL
                                       (or at every URL of a domain or address),
                                       oldest first: when, how often, by which
                                       nodes, from which address
  witcurl prove <file>                   show the signed witnesses of these exact
                                       bytes: which URL served them, and when
${NODE_HELP.replace(/^  node/gm, "  witcurl node")}
  witcurl rewrite <file-or-dir> [--write]  rewrite curl | sh, wget | bash,
                                       sh -c "$(curl ..)", bash <(curl ..) in
                                       your scripts to witcurl (dry run by default)

  witcurl mod trust <pubkey> [label]     count this moderator's marks
  witcurl mod untrust <pubkey>
  witcurl mod list                       trusted moderators, with reputation
  witcurl mark <sha256> malicious|clean --key <mod.json> [--note text]
  witcurl rate <moderator-pubkey> <-1|0|1> --key <you.json>

witcurl uses sigcurl's logs and quorum (sigcurl log add, sigcurl quorum). It proves
that everyone was served the same bytes, and when; it cannot tell you who
wrote them. Prefer sigcurl wherever the publisher offers it.`;

type Args = { pos: string[]; flags: Map<string, string[]>; rest: string[] };

// old flag names, still taken: --net could be read as on, off or isolated
const RENAMED: Record<string, string> = { net: "net-witnessed", "net-direct": "net-raw" };

function parse(argv: string[]): Args {
  const a: Args = { pos: [], flags: new Map(), rest: [] };
  for (let i = 0; i < argv.length; i++) {
    const x = argv[i];
    if (x === "--") {
      a.rest = argv.slice(i + 1);
      break;
    }
    if (x.startsWith("--")) {
      let k = x.slice(2);
      if (RENAMED[k]) {
        console.error(`witcurl: --${k} is now --${RENAMED[k]}; the old name still works`);
        k = RENAMED[k];
      }
      const v = ["net-witnessed", "net-none", "net-raw", "allow-http", "no-web", "dry-run", "yes", "purge", "no-rewrite", "write", "no-keep", "accept-fresh", "all", "json", "raw", "deep"].includes(k) ? "1" : argv[++i];
      if (v === undefined) throw new Error(`${x} needs a value`);
      a.flags.set(k, [...(a.flags.get(k) ?? []), v]);
    } else a.pos.push(x);
  }
  return a;
}

const flag = (a: Args, k: string) => a.flags.get(k)?.at(-1);

function loadKey(f: string | undefined): KeyPair {
  if (!f) throw new Error("--key <file.json> is required (sigcurl keygen makes one)");
  const k = JSON.parse(fs.readFileSync(f, "utf8")) as KeyPair;
  if (!isPub(k.pub) || !isPriv(k.priv)) throw new Error(`${f} is not a sigcurl key`);
  return k;
}

function report(r: WitcurlResult): void {
  console.error(`witcurl: ${r.url}  sha256 ${r.own}`);
  for (const w of r.witnesses) console.error(`  ${w.content === r.own ? "same" : "DIFF"} ${w.node}`);
  console.error(`  ${r.logged} witness(es) provably logged`);
  for (const m of r.marks) console.error(`  mark ${m.malicious ? "MALICIOUS" : "clean"} by ${keyId(m.moderator).slice(0, 16)}${m.trusted ? " (trusted)" : ""}${m.current ? "" : " (superseded)"}${m.note ? ": " + m.note : ""}`);
  for (const n of r.notes) console.error(`  note: ${n}`);
  console.error(r.verdict.run ? "witcurl: WITNESSED (same bytes for everyone; authorship unknown)" : `witcurl: REFUSED: ${r.verdict.reason}`);
  for (const l of r.why) console.error(`  ${l}`);
}

// no url but a page: the script the page tells people to curl | sh; if it
// names several, ask (only at a terminal: never when the output is piped)
async function fromPage(page: string, interactive: boolean): Promise<string> {
  const { same, other } = await scriptsOnPage(page);
  if (same.length === 0) {
    const unusable = other.length ? `; the ones it has carry a query string or fragment, which the network does not witness:\n  ${other.join("\n  ")}` : "";
    throw new Error(`${page} has no \`curl ... | sh\` line witcurl can use${unusable}`);
  }
  if (same.length === 1) {
    console.error(`witcurl: ${page} says: curl ${same[0]} | sh`);
    return same[0];
  }
  const list = same.map((u, i) => `  ${i + 1}) ${u}`).join("\n");
  if (!interactive) throw new Error(`${page} names ${same.length} scripts; pick one:\n${list}\nwitcurl <url> --page ${page}`);
  console.error(`witcurl: ${page} names ${same.length} scripts:\n${list}`);
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  try {
    const n = Number((await rl.question(`which one (1-${same.length})? `)).trim());
    if (!Number.isInteger(n) || n < 1 || n > same.length) throw new Error("no script chosen");
    return same[n - 1];
  } finally {
    rl.close();
  }
}

const atTerminal = () => Boolean(process.stdin.isTTY && process.stdout.isTTY && process.stderr.isTTY);

function witcurlOpts(a: Args) {
  const min = flag(a, "min-reputation");
  return { onWait: (m: string) => console.error(`witcurl: ${m}`), minReputation: min === undefined ? undefined : Number(min), keep: flag(a, "no-keep") !== "1", acceptFresh: flag(a, "accept-fresh") === "1" };
}

async function witnessed(home: Home, a: Args, url: string | undefined): Promise<WitcurlResult> {
  const page = flag(a, "page");
  if (!url && page) url = await fromPage(page, atTerminal());
  if (!url) throw new Error("witcurl <url>");
  // the URL you typed must be https, as with curl --proto =https; a nested
  // call (SIGCURL_CHAIN) keeps what the outer script asked for
  if (/^http:/i.test(url) && flag(a, "allow-http") !== "1" && !process.env.SIGCURL_CHAIN) {
    throw new Error(`${url} is plain http: anyone on the way can change it for everyone (--allow-http to take it anyway)`);
  }
  const r = await witcurl(home, url, witcurlOpts(a));
  report(r);
  return r;
}

// witcurl --parse ["<command from an install page>"]: without one, from stdin
async function parseAndRun(argv: string[], at: number): Promise<number> {
  const given = argv[at + 1] !== undefined && !argv[at + 1].startsWith("--") ? argv[at + 1] : undefined;
  const rest = [...argv.slice(0, at), ...argv.slice(at + (given === undefined ? 1 : 2))];
  if (given === undefined && process.stdin.isTTY) console.error("witcurl: paste the install command, then press Ctrl-D");
  const text = given ?? fs.readFileSync(0, "utf8");
  let p: Parsed;
  try {
    p = parseCommand(text);
  } catch (err) {
    throw new Error(`could not parse the command, so nothing runs: ${(err as Error).message}`);
  }
  const a = parse(rest);
  const run = runArgs(p);
  const extra = rest.filter((x) => !["--dry-run", "--yes"].includes(x));
  const dashes = run.indexOf("--");
  const full = dashes < 0 ? [...run, ...extra] : [...run.slice(0, dashes), ...extra, ...run.slice(dashes)];
  for (const n of p.notes) console.error(`witcurl: note: ${n}`);
  console.error(`witcurl: the same, in the sandbox: witcurl ${shellQuote(full)}`);
  if (flag(a, "dry-run") === "1") {
    console.log(`witcurl ${shellQuote(full)}`);
    return 0;
  }
  if (p.sudo && flag(a, "yes") !== "1" && !(atTty() && (await ttyAsk("The page runs it as root; witcurl runs it as you. Go on?")))) {
    console.error("witcurl: not run (--yes to run it as you anyway)");
    return 1;
  }
  return main(full);
}

export async function main(argv: string[]): Promise<number> {
  if (argv.includes("--parse")) return parseAndRun(argv, argv.indexOf("--parse"));
  const a = parse(argv);
  const home = new Home();
  const cmd = a.pos[0];
  switch (cmd) {
    case undefined:
      if (flag(a, "page")) return pipeOut(home, a, undefined);
      console.log(HELP);
      return 0;
    case "help":
      console.log(HELP);
      return 0;
    case "node":
      return nodeCli(a.pos[1] ?? "", (k) => flag(a, k), (k) => a.flags.get(k), home.config().logs, atTty() ? ttyAsk : undefined);
    case "check": {
      const r = await witnessed(home, a, a.pos[1]);
      if (!r.verdict.run) return 1;
      return lintGate(r.body, lintMode(flag(a, "lint"))) ? 0 : 1;
    }
    case "run": {
      // the network: witnessed unless you say otherwise
      const asked = ["net-witnessed", "net-none", "net-raw"].filter((k) => flag(a, k) === "1");
      if (asked.length > 1) throw new Error(`${asked.map((k) => `--${k}`).join(" or ")}, not both`);
      const net = asked.length === 0 || asked[0] === "net-witnessed";
      const direct = asked[0] === "net-raw";
      const unw = flag(a, "unwitnessed") ?? "refuse";
      if (unw !== "refuse" && unw !== "allow") throw new Error("--unwitnessed refuse|allow");
      const r = await witnessed(home, a, a.pos[1]);
      // with the witnessed network every download is checked where it
      // happens, so nested curl | sh need no rewriting (loops are still refused)
      const body = r.verdict.run ? prepare(r.body, !net && flag(a, "no-rewrite") !== "1") : null;
      if (!body || !lintGate(body, lintMode(flag(a, "lint")))) return 1;
      if (!net) return runSandboxed(body, a.rest, { net: direct, rw: a.flags.get("rw"), ro: a.flags.get("ro"), shell: flag(a, "shell"), env: parseEnv(a.flags.get("env")), home: home.dir });
      const o = witcurlOpts(a);
      const proxy = new WitnessProxy({
        unwitnessed: unw,
        say: (l) => console.error(`witcurl net: ${l}`),
        witness: (u) => witcurl(home, u, { ...o, max: MAX_DOWNLOAD, keepMax: MAX_SCRIPT }),
      });
      console.error(`witcurl: network through the witness proxy (unwitnessed: ${unw}); a CA for this run only`);
      const code = await runWitnessed(body, a.rest, { rw: a.flags.get("rw"), ro: a.flags.get("ro"), shell: flag(a, "shell"), env: parseEnv(a.flags.get("env")), proxy });
      netReport(home, r, proxy.log, code);
      return code;
    }
    case "prove": {
      // these bytes: which logs signed that some URL served them, and when
      const f = a.pos[1];
      if (!f) throw new Error("witcurl prove <file>");
      const r = await prove(home, fs.readFileSync(f));
      for (const n of r.notes) console.error(`  note: ${n}`);
      for (const p of r.proofs) console.log(`${new Date(p.time).toISOString()}  ${p.url}  witnessed by ${p.node}`);
      console.log(r.proofs.length ? `sha256 ${r.content}: ${r.proofs.length} signed witness(es)` : `sha256 ${r.content}: no witness in the logs`);
      return r.proofs.length ? 0 : 1;
    }
    case "alarms": {
      const since = flag(a, "since");
      const m = since?.match(/^(\d+)([dhm])$/);
      if (since && !m) throw new Error("--since <n>d|h|m");
      const back = m ? Number(m[1]) * { d: 86400_000, h: 3600_000, m: 60_000 }[m[2] as "d" | "h" | "m"] : undefined;
      const f = { domain: flag(a, "domain"), ip: flag(a, "ip"), url: flag(a, "url"), since: back === undefined ? undefined : Date.now() - back, all: flag(a, "all") === "1" };
      const deep = flag(a, "deep") === "1";
      const r = deep ? { ...(await deepAlarms(home, f)), nodes: 0 } : await alarms(home, f);
      for (const n of r.notes) console.error(`  note: ${n}`);
      const scope = [f.domain && `domain ${f.domain}`, f.ip && `address ${f.ip}`, f.url && `url ${f.url}`].filter(Boolean).join(", ") || "anywhere";
      const at = scope === "anywhere" ? scope : `at ${scope}`;
      const high = r.alarms.filter((x) => HIGH.has(x.kind)).length;
      const when = since ? ` in the last ${since}` : "";
      const basis = deep ? `${r.witnesses} witnesses checked in full log mirrors` : `answers from ${r.nodes} of ${home.config().logs.length} nodes`;
      console.log(high ? `${high} alarm(s) ${at}${when} (${basis})` : `no alarms seen by the network ${at}${when} (${basis})`);
      for (const x of r.alarms) {
        const where = x.url ? `${x.domain}  ${x.ips.length ? x.ips.join(",") : "ip unknown"}  ${x.url}` : "(the log network)";
        console.log(`${new Date(x.time).toISOString().slice(0, 16).replace("T", " ")}Z  ${x.kind.padEnd(12)} ${where}\n    ${x.what}${x.nodes.length ? `  [${x.nodes.map((k) => k.slice(0, 8)).join(" ")}]` : ""}`);
      }
      if (f.ip) console.log("(only witnesses that recorded an address can match --ip; older ones did not)");
      return high ? 1 : 0;
    }
    case "history": {
      const since = flag(a, "since");
      const m = since?.match(/^(\d+)([dhm])$/);
      if (since && !m) throw new Error("--since <n>d|h|m");
      const target = { url: a.pos[1], domain: flag(a, "domain"), ip: flag(a, "ip"), since: m ? Date.now() - Number(m[1]) * { d: 86400_000, h: 3600_000, m: 60_000 }[m[2] as "d" | "h" | "m"] : undefined };
      if (!target.url && !target.domain && !target.ip) throw new Error("witcurl history <url> | --domain <d> | --ip <address>");
      const r = flag(a, "deep") === "1" ? await deepHistory(home, target) : await urlHistory(home, target);
      for (const n of r.notes) console.error(`  note: ${n}`);
      if (flag(a, "json") === "1") {
        console.log(JSON.stringify(r.histories, null, 2));
        return 0;
      }
      if (!r.histories.length) {
        console.log(`no witnesses of ${target.url ?? target.domain ?? target.ip} in the logs`);
        return 1;
      }
      const at = (t: number) => new Date(t).toISOString().slice(0, 16).replace("T", " ") + "Z";
      const kept = (c: string) => fs.existsSync(path.join(home.dir, "evidence", c));
      for (const h of r.histories) {
        console.log(`${h.url}  (${h.versions} version(s), ${h.witnesses} witness(es))`);
        if (flag(a, "raw") === "1") {
          for (const o of h.raw) console.log(`  ${at(o.time)}  ${o.node.slice(0, 8)}  ${o.ip ?? "-"}  sha256 ${o.content}${o.size !== undefined ? `  ${o.size} bytes` : ""}`);
          continue;
        }
        for (const x of h.runs) {
          const span = x.first === x.last ? at(x.first) : `${at(x.first)} .. ${at(x.last)}`;
          console.log(`  ${span}  sha256 ${x.content}${x === h.runs.at(-1) ? "  (current)" : ""}${kept(x.content) ? "  (you have a copy)" : ""}`);
          console.log(`      ${x.witnesses} witness(es) by ${x.nodes.map((k) => k.slice(0, 8)).join(" ")}${x.ips.length ? `  from ${x.ips.join(", ")}` : ""}${x.size !== undefined ? `  ${x.size} bytes` : ""}`);
          for (const f of x.flags) console.log(`      ! ${f}`);
        }
      }
      return 0;
    }
    case "rewrite": {
      // curl | sh in your own scripts, rewritten to witcurl
      if (!a.pos[1]) throw new Error("witcurl rewrite <file-or-dir> [--write]");
      rewritePath(a.pos[1], flag(a, "write") === "1");
      return 0;
    }
    case "mod": {
      const m = moderators(home);
      if (a.pos[1] === "trust") {
        const mod = pubArg(a.pos[2]);
        if (!mod) throw new Error("witcurl mod trust <pubkey, or a file holding it>");
        setModerators(home, { ...m, [mod]: a.pos[3] ?? "" });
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
      if (!isHex(content, 32) || (what !== "malicious" && what !== "clean")) throw new Error("witcurl mark <sha256> malicious|clean --key <mod.json>");
      const n = await mark(home, loadKey(flag(a, "key")), content, what === "malicious", flag(a, "note") ?? "");
      console.error(`witcurl: logged by ${n} node(s)`);
      return n > 0 ? 0 : 1;
    }
    case "rate": {
      const score = Number(a.pos[2]);
      const who = pubArg(a.pos[1]);
      if (!who || ![-1, 0, 1].includes(score)) throw new Error("witcurl rate <pubkey or file> <-1|0|1> --key <you.json>");
      const n = await rate(home, loadKey(flag(a, "key")), who, score);
      console.error(`witcurl: logged by ${n} node(s)`);
      return n > 0 ? 0 : 1;
    }
    default: {
      // witcurl <url> | sh
      if (!/^https?:\/\//.test(cmd)) throw new Error(`unknown command ${cmd}; witcurl help`);
      return pipeOut(home, a, cmd);
    }
  }
}

// every connection the script made, directly or through anything it ran,
// in order: on stderr, and as JSON in $SIGCURL_HOME/runs/
function netReport(home: Home, root: WitcurlResult, log: Conn[], code: number): void {
  const count = (k: Conn["result"]) => log.filter((c) => c.result === k).length;
  const blocked = log.filter((c) => !c.passed).length;
  const dir = path.join(home.dir, "runs");
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `${new Date().toISOString().replace(/[:.]/g, "-")}-${root.own.slice(0, 12)}.json`);
  fs.writeFileSync(file, JSON.stringify({ script: { url: root.url, sha256: root.own, witnesses: root.witnesses.filter((w) => w.content === root.own).length, quorum: root.quorum }, exit: code, connections: log }, null, 1));
  console.error(`witcurl: ${root.url} made ${log.length} connection(s): ${count("witnessed")} witnessed, ${count("refused")} refused, ${count("unwitnessed")} not witnessable, ${count("error")} failed; ${blocked} kept from the script`);
  for (const c of log) console.error(`  ${c.n}. ${describe(c)}`);
  console.error(`witcurl: the list is saved in ${file}`);
}

// witcurl <url> | sh: the bytes on stdout, only once witnessed
async function pipeOut(home: Home, a: Args, url: string | undefined): Promise<number> {
  const r = await witnessed(home, a, url);
  const body = r.verdict.run ? prepare(r.body, flag(a, "no-rewrite") !== "1") : null;
  if (!body || !lintGate(body, lintMode(flag(a, "lint")))) return 1;
  // a pipe hands the script to a shell outside the sandbox: say so
  if (!process.stdout.isTTY) console.error("witcurl: verified, but `| sh` runs it with your full permissions, outside the sandbox; `witcurl run ...` runs it sandboxed");
  process.stdout.write(body);
  return 0;
}

// run as a program (not imported by a test); import.meta.main needs Node 24
if (isMain(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err) => {
      console.error(`witcurl: ${(err as Error).message}`);
      process.exit(2);
    },
  );
}
