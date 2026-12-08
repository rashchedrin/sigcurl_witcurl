// witcurl: "logging curl", for sites that only offer curl | sh. It cannot
// tell who wrote the script, so it gives weaker guarantees than sigcurl:
// only that everybody gets the same bytes, and that a public, signed,
// append-only record says which bytes and when. witcurl fetches the URL itself
// and asks every log node to fetch it too. Each node signs what it saw and
// logs it, and the witnesses are cross-logged across the nodes. witcurl
// runs nothing until a quorum of nodes saw exactly its bytes, their
// testimony is provably in the logs, and no moderator you trust flagged
// the bytes. The verdict comes from the Bend core.

import * as fs from "node:fs";
import * as path from "node:path";

import { sha256hex } from "./crypto.ts";
import * as Core from "./core.ts";
import { gossip, readCapped, syncLog, type Home, type View } from "./client.ts";
import { entryBytes, sigOk, type Envelope, type WitnessBody } from "./events.ts";
import * as M from "./merkle.ts";
import { guardedGet, WINDOW_MS } from "./witness.ts";
import { moderation, type Mark } from "./moderation.ts";

export type Witness = { node: string; w: Envelope; content: string };

export { mark, moderators, rate, reputation, setModerators } from "./moderation.ts";

export type WitcurlResult = {
  url: string;
  own: string;
  body: Buffer;
  witnesses: Witness[];
  logged: number;
  marks: Mark[];
  verdict: Core.LVerdict;
  notes: string[];
};

export type WitcurlOpts = { page?: string; minReputation?: number; now?: number; keep?: boolean };

async function post<T>(url: string, v: unknown): Promise<T> {
  const r = await fetch(url, { method: "POST", body: JSON.stringify(v), headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(60_000) });
  const j = JSON.parse((await readCapped(r, 64 << 20)).toString()) as T & { error?: string };
  if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
  return j;
}

// Fetching
// --------

export async function witcurl(home: Home, url: string, opts: WitcurlOpts = {}): Promise<WitcurlResult> {
  const cfg = home.config();
  const now = opts.now ?? Date.now();
  const notes: string[] = [];
  // our own copy first: the one we would run
  const { body } = await guardedGet(url, { allowPrivate: true, userAgent: "witcurl/1" });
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
      const { proof } = JSON.parse((await readCapped(r, 64 << 20)).toString()) as { proof: string[] };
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
  // keep our own copy of every script we were served: the network keeps
  // only hashes, so the bytes are the user's to keep and to show later
  if (opts.keep !== false) {
    const dir = path.join(home.dir, "evidence");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, own), body);
    if (witnesses.some((x) => x.content !== own)) notes.push(`your copy is kept in ${path.join(dir, own)}; the nodes' signed witnesses are in their logs`);
  }

  // moderators: marks on these bytes, from anyone; only trusted ones count
  const { marks, flagged: isFlagged } = moderation(home, views.filter((v) => v.ok), own, opts.minReputation);

  const verdict = Core.witcurlDecide(0, ws, cfg.quorum, logged >= cfg.quorum, isFlagged);
  return { url, own, body, witnesses, logged, marks, verdict, notes };
}


// Proving
// -------

export type Proof = { node: string; url: string; time: number; content: string };

// which logs hold signed witnesses that some url served exactly these
// bytes: checks the bytes' hash against fully verified log mirrors
export async function prove(home: Home, data: Buffer): Promise<{ content: string; proofs: Proof[]; notes: string[] }> {
  const cfg = home.config();
  const content = sha256hex(data);
  const notes: string[] = [];
  const views = await Promise.all(cfg.logs.map((l) => syncLog(home, l, cfg.max_age_s)));
  const proofs: Proof[] = [];
  const seen = new Set<string>();
  for (const v of views) {
    if (!v.ok) {
      notes.push(`log ${v.conf.url}: ${v.why}`);
      continue;
    }
    for (const e of v.entries) {
      const b = e.body as WitnessBody;
      if (b.kind !== "witness" || b.content !== content || seen.has(e.sig) || !sigOk(e)) continue;
      // a witness counts when its signer is one of the configured logs
      const node = cfg.logs.find((l) => l.key === b.signer);
      if (!node) continue;
      seen.add(e.sig);
      proofs.push({ node: node.url, url: b.url, time: b.time, content });
    }
  }
  return { content, proofs, notes };
}
