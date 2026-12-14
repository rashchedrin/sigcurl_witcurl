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
import { nodeFetch } from "./tls.ts";
import * as Core from "./core.ts";
import { gossip, quorumOf, readCapped, syncLog, type Home, type View } from "./client.ts";
import { entryBytes, sigOk, type Envelope, type WitnessBody } from "./events.ts";
import * as M from "./merkle.ts";
import { guardedGet, MAX_PAGE, pipedUrls, registrable, sameSite, WINDOW_MS } from "./witness.ts";
import { moderation, type Mark } from "./moderation.ts";
import { solveWitness } from "./pow.ts";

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
  quorum: number;
  failed: { node: string; why: string }[]; // nodes that gave no witness, and why
  why: string[]; // a refusal, in plain words, and what to try
};

export type WitcurlOpts = { page?: string; minReputation?: number; now?: number; keep?: boolean; acceptFresh?: boolean };

export const DEFAULT_SETTLE_S = 3600;
// an older version still seen up to the settling time after the new one
// appeared reads as an uneven rollout (CDN caches), not as a revert

async function post<T>(url: string, v: unknown): Promise<T> {
  const r = await nodeFetch(url, { method: "POST", body: JSON.stringify(v), headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(60_000) });
  const j = JSON.parse((await readCapped(r, 64 << 20)).toString()) as T & { error?: string };
  if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
  return j;
}

// Fetching
// --------

// the scripts a page tells people to curl | sh: on its own site (the same
// registrable domain: the only ones it can vouch for), and elsewhere
export async function scriptsOnPage(page: string): Promise<{ same: string[]; other: string[] }> {
  const { body } = await guardedGet(page, { allowPrivate: true, proxyEnv: true, max: MAX_PAGE, truncate: true });
  const all = pipedUrls(body.toString("utf8"));
  return { same: all.filter((u) => sameSite(u, page)), other: all.filter((u) => !sameSite(u, page)) };
}

export async function witcurl(home: Home, url: string, opts: WitcurlOpts = {}): Promise<WitcurlResult> {
  const cfg = home.config();
  const now = opts.now ?? Date.now();
  const notes: string[] = [];
  // our own copy first: the one we would run
  // fetched by curl, as `curl -fsSL URL` would, through your proxy if you set one
  const { body } = await guardedGet(url, { allowPrivate: true, proxyEnv: true });
  const own = sha256hex(body);

  // every node fetches it too, and signs and logs what it saw
  const witnesses: Witness[] = [];
  const failed: { node: string; why: string }[] = [];
  await Promise.all(cfg.logs.map(async (l) => {
    try {
      // proof of work, if the node asks for it (older nodes do not)
      const info = await nodeFetch(`${l.url}/v1/info`, { signal: AbortSignal.timeout(15_000) }).then(async (r) => JSON.parse((await readCapped(r, 1 << 16)).toString()) as { witnessPowBits?: number }).catch(() => ({} as { witnessPowBits?: number }));
      const bits = Math.min(info.witnessPowBits ?? 0, 28);
      const pow = bits > 0 ? solveWitness(l.key, url, opts.page, bits, Date.now()) : undefined;
      const { witness: w } = await post<{ witness: Envelope }>(`${l.url}/v1/witness`, { url, page: opts.page, pow });
      const b = w.body as WitnessBody;
      if (b.kind !== "witness" || b.url !== url || b.signer !== l.key || !sigOk(w)) return void notes.push(`${l.url}: bad witness`);
      if (Math.abs(now - b.time) > 2 * WINDOW_MS + 60_000) return void notes.push(`${l.url}: stale witness`);
      witnesses.push({ node: l.url, w, content: b.content });
    } catch (err) {
      notes.push(`${l.url}: ${(err as Error).message}`);
      failed.push({ node: l.url, why: (err as Error).message });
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
      const r = await nodeFetch(`${node}/v1/proof/inclusion?index=${index}&size=${v.sth!.size}`, { signal: AbortSignal.timeout(15_000) });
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

  // updates versus swaps: what every node has seen at this URL, over time
  const settleMs = (cfg.settle_s ?? DEFAULT_SETTLE_S) * 1000;
  const obs = history(views.filter((v) => v.ok), url, cfg.logs.map((l) => l.key));
  const q = quorumOf(cfg);
  const obsIds = anchored(obs, own, q).map((o) => ({ hash: idOf(o.content), time: o.time }));
  // the clock at decision time: the witnesses just made count as seen
  const at = opts.now ?? Date.now();
  let isSettled = Core.settled(obsIds, 0, at - settleMs);
  notes.push(...explain(obs, own, at, settleMs));
  if (!isSettled && opts.acceptFresh) {
    notes.push("--accept-fresh: running a version that has not settled yet");
    isSettled = true;
  }

  const verdict = Core.witcurlDecide(0, ws, q, logged >= q, isFlagged, isSettled);
  const why = verdict.run ? [] : whyRefused(verdict.code, url, opts.page, q, witnesses.length, logged, cfg.logs.length, failed);
  return { url, own, body, witnesses, logged, marks, verdict, notes, quorum: q, failed, why };
}

// a refusal for want of witnesses, in plain words: the nodes' reasons grouped,
// each with what to try
export function whyRefused(code: number, url: string, page: string | undefined, quorum: number, got: number, logged: number, total: number, failed: { why: string }[]): string[] {
  if (code !== 2 && code !== 3) return [];
  const out = [code === 2 ? `needs ${quorum} witness(es), got ${got} from ${total} log node(s)` : `needs ${quorum} provably logged witness(es), got ${logged}`];
  const groups = new Map<string, number>();
  for (const f of failed) {
    const kind = /does not tell users/.test(f.why) ? "endorse" : /denylist/.test(f.why) ? "deny" : /rate limit|budget|busy/.test(f.why) ? "busy" : /own host/.test(f.why) ? "old" : /HTTP \d|own site|redirect|too large|curl/.test(f.why) ? "site" : "reach";
    groups.set(kind, (groups.get(kind) ?? 0) + 1);
  }
  const n = (k: string) => (groups.get(k) === total ? (total === 1 ? "the log node" : `all ${total} log nodes`) : `${groups.get(k)} of ${total} log nodes`);
  const u = new URL(url);
  if (groups.has("endorse")) {
    const where = page ?? `${u.protocol}//${u.host}/${registrable(u.host) !== u.hostname ? ` (and ${u.protocol}//${registrable(u.host)}/)` : ""}`;
    out.push(`why: ${n("endorse")} refused to fetch it. A node fetches a script only if the script's own site tells people to pipe it into a shell, and ${where} has no line like \`curl ${url} | sh\`.`);
    out.push(page
      ? `try: another page on ${registrable(u.host)} that shows the command: witcurl ${url} --page <that page>`
      : `try: find the page on ${registrable(u.host)} that shows the \`curl ... | sh\` command (install or download instructions) and name it: witcurl ${url} --page ${u.protocol}//${registrable(u.host)}/<that page>`);
  }
  if (groups.has("old")) out.push(`why: ${n("old")} run an older version that accepts only a page on the script's exact host (${u.host}); a page elsewhere on ${registrable(u.host)} counts once they are updated. try: ask the operators to update, or name a page on ${u.host}.`);
  if (groups.has("deny")) out.push(`why: ${n("deny")} keep this URL on a denylist: an operator blocked it.`);
  if (groups.has("busy")) out.push(`why: ${n("busy")} hit a rate limit or are busy. try: again in a few minutes.`);
  if (groups.has("site")) out.push(`why: ${n("site")} could not fetch it from ${u.host} (see the notes above).`);
  if (groups.has("reach")) out.push(`why: ${n("reach")} did not answer (see the notes above). try: again later, or lower the quorum: sigcurl quorum <n>`);
  if (code === 3) out.push("why: the witnesses are not yet in the logs' signed trees. try: again in a minute.");
  return out;
}


// Updates and swaps
// -----------------

export type Seen = { content: string; time: number; node: string };

// every witness of url from the configured nodes, oldest first
export function history(views: View[], url: string, nodeKeys: string[]): Seen[] {
  const out: Seen[] = [];
  const seen = new Set<string>();
  for (const v of views) {
    for (const e of v.entries) {
      const b = e.body as WitnessBody;
      if (b.kind !== "witness" || b.url !== url || seen.has(e.sig) || !nodeKeys.includes(b.signer) || !sigOk(e)) continue;
      seen.add(e.sig);
      out.push({ content: b.content, time: b.time, node: b.signer });
    }
  }
  return out.sort((a, b) => a.time - b.time);
}

// A version counts as seen only from the moment a quorum of distinct nodes
// had seen it: its earlier observations are moved to that moment. One node
// alone, however it dates its witnesses, cannot make a version look old
// enough to have settled. Other versions keep their times, so any one
// node's sighting of something else still holds settling back.
export function anchored(obs: Seen[], own: string, quorum: number): Seen[] {
  const first = new Map<string, number>();
  for (const o of obs) if (o.content === own && !first.has(o.node)) first.set(o.node, o.time);
  const times = [...first.values()].sort((a, b) => a - b);
  const confirmed = times.length >= quorum ? times[quorum - 1] : Number.MAX_SAFE_INTEGER;
  return obs.map((o) => (o.content === own ? { ...o, time: Math.max(o.time, confirmed) } : o));
}

// what the history says about the version we got, in words
export function explain(obs: Seen[], own: string, now: number, settleMs: number): string[] {
  const notes: string[] = [];
  const mins = (ms: number) => `${Math.max(1, Math.round(ms / 60_000))} min`;
  const mine = obs.filter((o) => o.content === own);
  const others = obs.filter((o) => o.content !== own);
  const lastOther = others.at(-1)?.time ?? -Infinity;
  const anchor = mine.find((o) => o.time > lastOther);
  if (anchor && now - anchor.time < settleMs) notes.push(`this version is settling: ${mins(settleMs - (now - anchor.time))} left (--accept-fresh to run it now)`);
  const firstMine = mine[0]?.time ?? now;
  for (const h of new Set(others.map((o) => o.content))) {
    const xs = others.filter((o) => o.content === h);
    const first = xs[0].time;
    const last = xs.at(-1)!.time;
    if (first < firstMine && last - firstMine <= settleMs) {
      notes.push(`update: the previous version ${h.slice(0, 12)} was last seen ${mins(now - last)} ago (an uneven rollout is fine)`);
    } else if (first < firstMine) {
      notes.push(`revert or swap: the previous version ${h.slice(0, 12)} was seen again ${mins(last - firstMine)} after this one appeared`);
    } else {
      notes.push(`swap: another version ${h.slice(0, 12)} appeared after this one for ${mins(last - first + 1)} and then this one came back; its signed witnesses are in the logs`);
    }
  }
  return notes;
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
