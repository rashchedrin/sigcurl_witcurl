// lcurl: "logging curl", for sites that only offer curl | sh. It cannot
// tell who wrote the script, so it gives weaker guarantees than dcurl:
// only that everybody gets the same bytes, and that a public, signed,
// append-only record says which bytes and when. lcurl fetches the URL itself
// and asks every log node to fetch it too. Each node signs what it saw and
// logs it, and the witnesses are cross-logged across the nodes. lcurl
// runs nothing until a quorum of nodes saw exactly its bytes, their
// testimony is provably in the logs, and no moderator you trust flagged
// the bytes. The verdict comes from the Bend core.

import * as fs from "node:fs";
import * as path from "node:path";

import { sha256hex, type KeyPair } from "./crypto.ts";
import * as Core from "./core.ts";
import { gossip, syncLog, type Home, type View } from "./client.ts";
import { entryBytes, seal, sigOk, type Envelope, type RatingBody, type VerdictBody, type WitnessBody } from "./events.ts";
import * as M from "./merkle.ts";
import { guardedGet, WINDOW_MS } from "./witness.ts";

export type Witness = { node: string; w: Envelope; content: string };

export type LcurlResult = {
  url: string;
  own: string;
  body: Buffer;
  witnesses: Witness[];
  logged: number;
  marks: { moderator: string; malicious: boolean; note: string; trusted: boolean }[];
  verdict: Core.LVerdict;
  notes: string[];
};

export type LcurlOpts = { page?: string; minReputation?: number; now?: number };

async function post<T>(url: string, v: unknown): Promise<T> {
  const r = await fetch(url, { method: "POST", body: JSON.stringify(v), headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(60_000) });
  const j = (await r.json()) as T & { error?: string };
  if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
  return j;
}

// Moderators
// ----------

export function moderators(home: Home): Record<string, string> {
  const f = path.join(home.dir, "moderators.json");
  return fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, "utf8")) : {};
}

export function setModerators(home: Home, m: Record<string, string>): void {
  fs.writeFileSync(path.join(home.dir, "moderators.json"), JSON.stringify(m, null, 2) + "\n");
}

// a moderator's reputation: the sum of the latest rating each trusted
// moderator gave it. Ratings are logged, so anyone can recompute it.
export function reputation(views: View[], trusted: Set<string>): Map<string, number> {
  const latest = new Map<string, { time: number; score: number }>();
  for (const v of views) {
    for (const e of v.entries) {
      const b = e.body as RatingBody;
      if (b.kind !== "rating" || !trusted.has(b.signer) || b.signer === b.moderator || !sigOk(e)) continue;
      const k = b.signer + ">" + b.moderator;
      const old = latest.get(k);
      if (!old || old.time < b.time) latest.set(k, { time: b.time, score: b.score });
    }
  }
  const rep = new Map<string, number>();
  for (const [k, { score }] of latest) {
    const m = k.split(">")[1];
    rep.set(m, (rep.get(m) ?? 0) + score);
  }
  return rep;
}

export async function mark(home: Home, mod: KeyPair, content: string, malicious: boolean, note: string): Promise<number> {
  const body: VerdictBody = { kind: "verdict", content, malicious, note, signer: mod.pub, time: Date.now() };
  return submitEverywhere(home, seal(body, mod.priv));
}

export async function rate(home: Home, rater: KeyPair, moderator: string, score: number): Promise<number> {
  const body: RatingBody = { kind: "rating", moderator, score, signer: rater.pub, time: Date.now() };
  return submitEverywhere(home, seal(body, rater.priv));
}

async function submitEverywhere(home: Home, e: Envelope): Promise<number> {
  let n = 0;
  for (const l of home.config().logs) {
    try {
      await post(`${l.url}/v1/submit`, e);
      n++;
    } catch {
      // count only the logs that took it
    }
  }
  return n;
}

// Fetching
// --------

export async function lcurl(home: Home, url: string, opts: LcurlOpts = {}): Promise<LcurlResult> {
  const cfg = home.config();
  const now = opts.now ?? Date.now();
  const notes: string[] = [];
  // our own copy first: the one we would run
  const { body } = await guardedGet(url, { allowPrivate: true, userAgent: "lcurl/1" });
  const own = sha256hex(body);

  // every node fetches it too, and signs and logs what it saw
  const witnesses: Witness[] = [];
  await Promise.all(cfg.logs.map(async (l) => {
    try {
      const { witness: w } = await post<{ witness: Envelope }>(`${l.url}/v1/witness`, { url, page: opts.page });
      const b = w.body as WitnessBody;
      if (b.kind !== "witness" || b.url !== url || b.signer !== l.key || !sigOk(w)) return void notes.push(`${l.url}: bad witness`);
      if (Math.abs(now - b.time) > 2 * WINDOW_MS + 60_000) return void notes.push(`${l.url}: stale witness`);
      witnesses.push({ node: l.url, w, content: b.content });
    } catch (err) {
      notes.push(`${l.url}: ${(err as Error).message}`);
    }
  }));

  // the network keeps everyone's testimony: cross-log every witness
  for (const { w } of witnesses) {
    for (const l of cfg.logs) {
      await post(`${l.url}/v1/submit`, w).catch(() => undefined);
    }
  }

  // check the testimony is in the logs, by full mirror and Merkle proofs
  const views = await Promise.all(cfg.logs.map((l) => syncLog(home, l, cfg.max_age_s, now)));
  for (const v of views) if (!v.ok) notes.push(`log ${v.conf.url}: ${v.why}`);
  const problems = await gossip(views);
  notes.push(...problems);
  let logged = 0;
  for (const { node, w } of witnesses) {
    const v = views.find((x) => x.conf.url === node);
    if (!v?.ok || problems.some((p) => p.includes(node))) continue;
    const index = v.entries.findIndex((e) => e.sig === w.sig);
    if (index < 0) continue;
    try {
      const r = await fetch(`${node}/v1/proof/inclusion?index=${index}&size=${v.sth!.size}`, { signal: AbortSignal.timeout(15_000) });
      const { proof } = (await r.json()) as { proof: string[] };
      if (M.verifyInclusion(index, v.sth!.size, M.leafHash(entryBytes(w)), proof.map((x) => Buffer.from(x, "hex")), Buffer.from(v.sth!.root, "hex"))) logged++;
    } catch {
      // not provably logged
    }
  }

  // name each distinct hash by a small id, ours 0
  const ids = new Map<string, number>([[own, 0]]);
  const idOf = (h: string) => (ids.has(h) ? ids.get(h)! : (ids.set(h, ids.size), ids.size - 1));
  const ws = witnesses.map((x) => idOf(x.content));
  for (const x of witnesses) if (x.content !== own) notes.push(`${x.node} saw sha256 ${x.content}, you got ${own}`);
  if (witnesses.some((x) => x.content !== own)) {
    // keep our copy: it is half of the evidence
    const dir = path.join(home.dir, "evidence");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, own), body);
    notes.push(`your copy is kept in ${path.join(dir, own)}; the nodes' signed witnesses are in their logs`);
  }

  // moderators: marks on these bytes, from anyone; only trusted ones count
  const good = views.filter((v) => v.ok);
  const trusted = new Set(Object.keys(moderators(home)));
  if (opts.minReputation !== undefined) {
    for (const [m, r] of reputation(good, new Set(trusted))) if (r >= opts.minReputation) trusted.add(m);
  }
  const seen = new Set<string>();
  const marks: LcurlResult["marks"] = [];
  for (const v of good) {
    for (const e of v.entries) {
      const b = e.body as VerdictBody;
      if (b.kind !== "verdict" || b.content !== own || seen.has(e.sig) || !sigOk(e)) continue;
      seen.add(e.sig);
      marks.push({ moderator: b.signer, malicious: b.malicious, note: b.note, trusted: trusted.has(b.signer) });
    }
  }
  const modIds = new Map<string, number>();
  const modId = (k: string) => (modIds.has(k) ? modIds.get(k)! : (modIds.set(k, modIds.size), modIds.size - 1));
  const isFlagged = Core.flagged(marks.map((m) => ({ moderator: modId(m.moderator), malicious: m.malicious })), [...trusted].map(modId));

  const verdict = Core.lcurlDecide(0, ws, cfg.quorum, logged >= cfg.quorum, isFlagged);
  return { url, own, body, witnesses, logged, marks, verdict, notes };
}

