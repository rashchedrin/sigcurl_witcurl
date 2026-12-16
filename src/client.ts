// The verifying client. It trusts no single log: it mirrors every
// configured log, checks each new head against the last one it saw by a
// consistency proof and by recomputing the root over every entry, asks the
// other nodes which heads they have seen (gossip), and only then reads the
// publication events, with a quorum of logs required to agree. The verdict
// itself comes from the Bend core (src/core.ts).

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { isHybrid, keyId, sha256hex } from "./crypto.ts";
import { nodeFetch, registerPins } from "./tls.ts";
import * as Core from "./core.ts";
import { entryBytes, entryHash, legacyAllowed, replayKeys, shapeError, sigOk, sthOk, type Envelope, type PublishBody, type STH, type WithdrawBody } from "./events.ts";
import * as M from "./merkle.ts";
import { moderation, type Mark } from "./moderation.ts";

// old: the node's keys from before its switch to a hybrid key (Ed25519), and
// since: when it switched. What an old key signed still counts as that
// node's, if dated before since, so a node's history survives its new key.
export type LogConf = { url: string; key: string; old?: string[]; since?: number };

// the configured node that signed this: by its key, or by an old key for
// what it signed before its switch; null for anyone else
export function signerNode(logs: LogConf[], signer: string, time: number): LogConf | null {
  for (const l of logs) {
    if (l.key === signer) return l;
    if (l.old?.includes(signer) && l.since !== undefined && time < l.since) return l;
  }
  return null;
}
// settle_s: how long a version must be the only thing witnesses see at a
// URL before witcurl runs it (an hour by default)
// quorum: how many logs must agree; 0 means automatic (quorumOf)
export type Config = { logs: LogConf[]; quorum: number; max_age_s: number; settle_s?: number };

// The quorum in force. Automatic by default: every configured log when
// there are three or fewer, two thirds of them beyond that. A log that is
// down or blocked then makes sigcurl and witcurl refuse instead of quietly
// counting on fewer, which a network attacker could arrange.
export function quorumOf(cfg: Config): number {
  if (cfg.quorum > 0) return cfg.quorum;
  const n = cfg.logs.length;
  return n <= 3 ? Math.max(n, 1) : Math.ceil((2 * n) / 3);
}

export const DEFAULT_MAX_AGE_S = 600;
export type LockEntry = { publisher: string; version: number; content: string; event: string };
export type Lock = { packages: Record<string, LockEntry> };

export class Home {
  dir: string;
  constructor(dir = process.env.SIGCURL_HOME ?? path.join(os.homedir(), ".config", "sigcurl")) {
    this.dir = dir;
    fs.mkdirSync(path.join(dir, "state"), { recursive: true });
  }
  private read<T>(f: string, d: T): T {
    const p = path.join(this.dir, f);
    return fs.existsSync(p) ? (JSON.parse(fs.readFileSync(p, "utf8")) as T) : d;
  }
  private write(f: string, v: unknown): void {
    const p = path.join(this.dir, f);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p + ".tmp", JSON.stringify(v, null, 2) + "\n");
    fs.renameSync(p + ".tmp", p);
  }
  config(): Config {
    const c = this.read<Config>("config.json", { logs: [], quorum: 0, max_age_s: DEFAULT_MAX_AGE_S });
    // https to a log is pinned to the log's key (src/tls.ts)
    registerPins(c.logs);
    return c;
  }
  setConfig(c: Config): void {
    this.write("config.json", c);
  }
  trust(): Record<string, string> {
    return this.read("trust.json", { publishers: {} as Record<string, string> }).publishers;
  }
  setTrust(t: Record<string, string>): void {
    this.write("trust.json", { publishers: t });
  }
  lastSTH(log: string): STH | null {
    return this.read(`state/${log}/sth.json`, null);
  }
  setSTH(s: STH): void {
    this.write(`state/${s.log}/sth.json`, s);
  }
  cached(log: string): Envelope[] {
    const p = path.join(this.dir, "state", log, "entries.jsonl");
    if (!fs.existsSync(p)) return [];
    return fs.readFileSync(p, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  }
  cache(log: string, es: Envelope[]): void {
    const p = path.join(this.dir, "state", log, "entries.jsonl");
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.appendFileSync(p, es.map((e) => JSON.stringify(e) + "\n").join(""));
  }
}

export function readLock(file: string): Lock {
  return fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : { packages: {} };
}

export function writeLock(file: string, lock: Lock): void {
  fs.writeFileSync(file, JSON.stringify(lock, null, 2) + "\n");
}

// a response body, refused past max bytes: a hostile log or mirror
// cannot make the client buffer gigabytes
export async function readCapped(r: Response, max: number): Promise<Buffer> {
  const declared = Number(r.headers.get("content-length") ?? 0);
  if (declared > max) throw new Error(`response too large (${declared} bytes)`);
  const parts: Buffer[] = [];
  let n = 0;
  if (!r.body) return Buffer.alloc(0);
  for await (const c of r.body as unknown as AsyncIterable<Uint8Array>) {
    n += c.length;
    if (n > max) throw new Error("response too large");
    parts.push(Buffer.from(c));
  }
  return Buffer.concat(parts);
}

export async function getJson<T>(url: string): Promise<T> {
  const r = await nodeFetch(url, { signal: AbortSignal.timeout(30_000) });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return JSON.parse((await readCapped(r, 64 << 20)).toString()) as T;
}

// Mirroring a log
// ---------------

export type View = {
  conf: LogConf;
  id: string;
  ok: boolean;
  why: string;
  sth?: STH;
  entries: Envelope[];
  leaves: Buffer[];
};

// a log's new head against the last one this client saw: signed, fresh,
// never shrinking, never two roots for one size, and consistent with the
// last (by a consistency proof). On success it becomes the last one seen.
// Answers read from the head (info.ts) need no more than this.
export async function checkHead(home: Home, conf: LogConf, s: STH, maxAgeS: number, now = Date.now()): Promise<string | null> {
  if (!sthOk(s, conf.key)) return "tree head signature does not verify";
  if (now - s.time > maxAgeS * 1000) return `tree head is stale (${Math.round((now - s.time) / 1000)}s old): frozen log?`;
  if (s.time > now + 300_000) return "tree head is from the future";
  const old = home.lastSTH(s.log);
  if (old) {
    if (s.size < old.size) return `log shrank from ${old.size} to ${s.size}: rollback`;
    if (s.size === old.size && s.root !== old.root) return "same size, different root: equivocation";
    if (s.size > old.size && old.size > 0) {
      const { proof } = await getJson<{ proof: string[] }>(`${conf.url}/v1/proof/consistency?first=${old.size}&second=${s.size}`);
      if (!M.verifyConsistency(old.size, s.size, Buffer.from(old.root, "hex"), Buffer.from(s.root, "hex"), proof.map((x) => Buffer.from(x, "hex")))) return "new head is not consistent with the last one: history rewritten";
    }
  }
  if (!old || s.size >= old.size) home.setSTH(s);
  return null;
}

export async function syncLog(home: Home, conf: LogConf, maxAgeS: number, now = Date.now()): Promise<View> {
  const id = keyId(conf.key);
  const v: View = { conf, id, ok: false, why: "", entries: [], leaves: [] };
  try {
    const s = await getJson<STH>(`${conf.url}/v1/sth`);
    if (!sthOk(s, conf.key)) return { ...v, why: "tree head signature does not verify" };
    if (now - s.time > maxAgeS * 1000) return { ...v, sth: s, why: `tree head is stale (${Math.round((now - s.time) / 1000)}s old): frozen log?` };
    if (s.time > now + 300_000) return { ...v, sth: s, why: "tree head is from the future" };
    const old = home.lastSTH(id);
    if (old) {
      if (s.size < old.size) return { ...v, sth: s, why: `log shrank from ${old.size} to ${s.size}: rollback` };
      if (s.size === old.size && s.root !== old.root) return { ...v, sth: s, why: "same size, different root: equivocation" };
      if (s.size > old.size && old.size > 0) {
        const { proof } = await getJson<{ proof: string[] }>(`${conf.url}/v1/proof/consistency?first=${old.size}&second=${s.size}`);
        const ok = M.verifyConsistency(old.size, s.size, Buffer.from(old.root, "hex"), Buffer.from(s.root, "hex"), proof.map((x) => Buffer.from(x, "hex")));
        if (!ok) return { ...v, sth: s, why: "new head is not consistent with the last one: history rewritten" };
      }
    }
    let entries = home.cached(id).slice(0, old?.size ?? 0);
    const fresh: Envelope[] = [];
    while (entries.length + fresh.length < s.size) {
      const start = entries.length + fresh.length;
      const r = await getJson<{ entries: Envelope[] }>(`${conf.url}/v1/entries?start=${start}&end=${s.size}`);
      if (r.entries.length === 0) return { ...v, sth: s, why: "log withholds entries" };
      fresh.push(...r.entries);
    }
    entries = [...entries, ...fresh.slice(0, s.size - entries.length)];
    for (const e of entries) if (shapeError(e)) return { ...v, sth: s, why: "malformed entry" };
    const leaves = entries.map((e) => M.leafHash(entryBytes(e)));
    if (M.rootOf(leaves).toString("hex") !== s.root) return { ...v, sth: s, why: "entries do not hash to the signed root" };
    if (!old || s.size !== old.size) {
      // the cache holds exactly the first old.size entries before this
      const p = path.join(home.dir, "state", id, "entries.jsonl");
      if (fs.existsSync(p)) fs.rmSync(p);
      home.cache(id, entries);
    }
    home.setSTH(s);
    return { ...v, ok: true, sth: s, entries: afterTransition(entries), leaves };
  } catch (err) {
    return { ...v, why: (err as Error).message };
  }
}

// Once a log holds its first hybrid-signed entry, an Ed25519 signature
// after it proves nothing: a quantum attacker could have made it, and an
// honest node no longer takes them (node.ts check). Such entries stay in the
// tree (leaves, proofs) but count for nothing, one root rotation aside
// (legacyAllowed). Entries before it keep their Ed25519 signatures: they
// were in the log, under its signed heads, before anyone could forge one.
export function afterTransition(entries: Envelope[]): Envelope[] {
  const first = entries.findIndex((e) => isHybrid(e.sig));
  if (first < 0) return entries;
  return entries.map((e, i) => (i > first && !isHybrid(e.sig) && !legacyAllowed(e) ? ({ body: { kind: "ignored" }, sig: e.sig } as unknown as Envelope) : e));
}

// Gossip
// ------
// Every node keeps the heads it has seen of every log. A head of log L,
// signed by L, that our own mirror of L contradicts is proof that L showed
// different histories to different parties.

export async function gossip(views: View[]): Promise<string[]> {
  const problems: string[] = [];
  for (const v of views) {
    if (!v.ok || !v.sth) continue;
    for (const n of views) {
      try {
        await nodeFetch(`${n.conf.url}/v1/gossip`, { method: "POST", body: JSON.stringify(v.sth), headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(15_000) });
        const { sths } = await getJson<{ sths: STH[] }>(`${n.conf.url}/v1/gossip?log=${v.id}`);
        for (const s of sths) {
          if (!sthOk(s, v.conf.key) || s.size > v.sth.size) continue;
          if (M.rootOf(v.leaves.slice(0, s.size)).toString("hex") !== s.root) {
            problems.push(`log ${v.conf.url} equivocates: ${n.conf.url} holds its signed head of size ${s.size} with another root`);
          }
        }
        const { equivocations } = await getJson<{ equivocations: { log: string; a: STH; b: STH }[] }>(`${n.conf.url}/v1/equivocations`);
        for (const q of equivocations) {
          if (q.log !== v.id || !sthOk(q.a, v.conf.key) || !sthOk(q.b, v.conf.key)) continue;
          const sameSize = q.a.size === q.b.size && q.a.root !== q.b.root;
          const mine = [q.a, q.b].some((s) => s.size <= v.sth!.size && M.rootOf(v.leaves.slice(0, s.size)).toString("hex") !== s.root);
          if (sameSize || mine) problems.push(`log ${v.conf.url} equivocates: ${n.conf.url} holds two conflicting signed heads`);
        }
      } catch {
        // an unreachable node is not evidence of anything
      }
    }
  }
  return [...new Set(problems)];
}

// Reading a log
// -------------

// the name's publication events, in log order, that continue a valid chain
export function releases(v: View, name: string): { e: Envelope; index: number }[] {
  const out: { e: Envelope; index: number }[] = [];
  let prev: string | null = null;
  let owner: string | null = null;
  let last = 0;
  v.entries.forEach((e, index) => {
    const b = e.body;
    if (b.kind !== "publish" || b.name !== name) return;
    if (b.prev !== prev || b.version <= last || (owner && b.publisher !== owner)) return;
    owner = b.publisher;
    prev = entryHash(e);
    last = b.version;
    out.push({ e, index });
  });
  return out;
}

// the release events of name that its publisher validly withdrew in this
// view: signed by a key active in the publisher's key history now
export function withdrawals(v: View, name: string): Set<string> {
  const out = new Set<string>();
  const owner = releases(v, name)[0]?.e.body as PublishBody | undefined;
  if (!owner) return out;
  const live = new Set(releases(v, name).map((r) => entryHash(r.e)));
  let ks: ReturnType<typeof replayKeys> | null = null;
  try {
    ks = replayKeys(owner.publisher, keyEvents(v, owner.publisher));
  } catch {
    return out;
  }
  for (const e of v.entries) {
    const b = e.body as WithdrawBody;
    if (b.kind !== "withdraw" || b.name !== name || b.publisher !== owner.publisher || !live.has(b.event) || !sigOk(e)) continue;
    const id = ks.ids.get(b.signer);
    if (id !== undefined && Core.keyActive(ks.ops, id)) out.add(b.event);
  }
  return out;
}

export function keyEvents(v: View, publisher: string): Envelope[] {
  return v.entries.filter((e) => e.body.kind === "key" && e.body.publisher === publisher);
}

// Resolving
// ---------

export type Resolution = {
  name: string;
  event?: Envelope;
  hash?: string;
  blob?: Buffer;
  checks: Core.Checks;
  verdict: Core.Verdict;
  notes: string[];
  marks: Mark[];
};

export type ResolveOpts = { version?: number; content?: string; lock?: Lock; now?: number; minReputation?: number };

export async function resolve(home: Home, name: string, opts: ResolveOpts = {}): Promise<Resolution> {
  const cfg = home.config();
  const notes: string[] = [];
  const withdrawnAnywhere = new Set<string>();
  const checks: Core.Checks = { sig: false, incl: false, quorum: false, trusted: false, key: false, hash: false, fresh: false, lock: false, ver: false, live: false, clean: false };
  let marks: Mark[] = [];
  const done = (event?: Envelope, hash?: string, blob?: Buffer): Resolution => ({ name, event, hash, blob, checks, verdict: Core.decide(checks), notes, marks });
  if (cfg.logs.length === 0) {
    notes.push("no logs configured: sigcurl log add <url> <key>");
    return done();
  }
  const views = await Promise.all(cfg.logs.map((l) => syncLog(home, l, cfg.max_age_s, opts.now)));
  for (const v of views) if (!v.ok) notes.push(`log ${v.conf.url}: ${v.why}`);
  const problems = await gossip(views);
  notes.push(...problems);
  const bad = new Set(problems.map((p) => p.split(" ")[1]));
  const good = views.filter((v) => v.ok && !bad.has(v.conf.url));

  // tally what each good log says the release is
  const tally = new Map<string, { e: Envelope; views: { v: View; index: number }[] }>();
  for (const v of good) {
    const rs = releases(v, name);
    // latest skips withdrawn releases; an explicit version or hash does not,
    // so asking for a withdrawn one is refused, not silently swapped
    const gone = withdrawals(v, name);
    for (const h of gone) withdrawnAnywhere.add(h);
    const pick = opts.content !== undefined
      ? rs.findLast((r) => (r.e.body as PublishBody).content === opts.content)
      : opts.version === undefined ? rs.findLast((r) => !gone.has(entryHash(r.e))) : rs.find((r) => (r.e.body as PublishBody).version === opts.version);
    if (!pick) continue;
    const h = entryHash(pick.e);
    if (!tally.has(h)) tally.set(h, { e: pick.e, views: [] });
    tally.get(h)!.views.push({ v, index: pick.index });
  }
  const cands = [...tally.entries()].sort((a, b) => (b[1].e.body as PublishBody).version - (a[1].e.body as PublishBody).version);
  if (cands.length === 0) {
    notes.push(`no log knows ${name}${opts.version ? "@" + opts.version : ""}`);
    return done();
  }
  if (cands.length > 1) notes.push(`logs disagree on ${name}: ${cands.map(([h, c]) => `v${(c.e.body as PublishBody).version} (${c.views.length} logs)`).join(", ")}`);
  const withQuorum = cands.find(([, c]) => c.views.length >= quorumOf(cfg));
  const [hash, chosen] = withQuorum ?? cands[0];
  const ev = chosen.e;
  const b = ev.body as PublishBody;

  // a pinned version or hash asks for that release, so only latest needs the newest
  checks.quorum = withQuorum !== undefined && (opts.version !== undefined || opts.content !== undefined || cands[0][0] === hash);
  if (withQuorum && cands[0][0] !== hash) notes.push(`a newer v${(cands[0][1].e.body as PublishBody).version} lacks a quorum; not taking it, and not taking an older one either`);
  checks.fresh = problems.length === 0 && views.filter((v) => v.ok).length >= quorumOf(cfg);
  checks.sig = sigOk(ev);

  // inclusion: a Merkle proof from each agreeing log, against its verified head
  let incl = chosen.views.length > 0;
  for (const { v, index } of chosen.views) {
    try {
      const { proof } = await getJson<{ proof: string[] }>(`${v.conf.url}/v1/proof/inclusion?index=${index}&size=${v.sth!.size}`);
      incl &&= M.verifyInclusion(index, v.sth!.size, M.leafHash(entryBytes(ev)), proof.map((x) => Buffer.from(x, "hex")), Buffer.from(v.sth!.root, "hex"));
    } catch {
      incl = false;
    }
  }
  checks.incl = incl;

  // the key must be active in every good log's view of the key history:
  // one honest log is enough to carry a revocation
  let key = true;
  for (const v of good) {
    try {
      const ks = replayKeys(b.publisher, keyEvents(v, b.publisher));
      const id = ks.ids.get(b.signer);
      key &&= id !== undefined && Core.keyActive(ks.ops, id);
    } catch (err) {
      notes.push(`log ${v.conf.url}: ${(err as Error).message}`);
      key = false;
    }
  }
  checks.key = key;

  const locked = opts.lock?.packages[name];
  checks.trusted = b.publisher in home.trust() || locked?.publisher === b.publisher;
  if (!checks.trusted) notes.push(`publisher ${b.publisher} is not trusted: sigcurl trust ${b.publisher}`);
  checks.lock = !locked || (locked.publisher === b.publisher && (locked.version !== b.version || (locked.content === b.content && locked.event === hash)));
  checks.ver = Core.versionOk(locked?.version ?? 0, b.version);
  // one honest log carrying the withdrawal is enough, as with key revocation
  const evIds = new Map<string, number>([[hash, 0]]);
  const evId = (h: string) => (evIds.has(h) ? evIds.get(h)! : (evIds.set(h, evIds.size), evIds.size - 1));
  checks.live = Core.releaseLive([...withdrawnAnywhere].map(evId), 0);
  // moderators the user trusts, on these exact bytes
  const mod = moderation(home, good, b.content, opts.minReputation);
  marks = mod.marks;
  checks.clean = !mod.flagged;
  if (!checks.live) notes.push(`${name}@${b.version} was withdrawn by its publisher`);

  // the bytes, from any log's mirror, by content hash
  let blob: Buffer | undefined;
  for (const v of good) {
    try {
      const r = await nodeFetch(`${v.conf.url}/v1/blob/${b.content}`, { signal: AbortSignal.timeout(60_000) });
      if (!r.ok) continue;
      const data = await readCapped(r, b.size);
      if (sha256hex(data) === b.content) {
        blob = data;
        break;
      }
      notes.push(`log ${v.conf.url} served bytes that do not match the content hash`);
    } catch {
      // try the next mirror
    }
  }
  checks.hash = blob !== undefined;
  return done(ev, hash, blob);
}
