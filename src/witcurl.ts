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
import { checkHead, getJson, quorumOf, readCapped, signerNode, syncLog, type Home, type LogConf, type View } from "./client.ts";
import { normUrl, sigOk, unwitnessable, urlHash, witnessKey, witnessOrigin, type Envelope, type WitnessBody } from "./events.ts";
import { checkUrlAnswer, type Signed, type UrlAnswer } from "./info.ts";
import { guardedGet, MAX_PAGE, pipedUrls } from "./witness.ts";
import { moderation, type Mark } from "./moderation.ts";
import { solveWitness, witnessPrefix, WITNESS_PROTOCOL, type Tier, type WitnessPow } from "./pow.ts";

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

// onWait: told when a step will take a while (the proof of work to have a
// node watch a new url)
// max: the largest body to accept (a script by default; witcurl's proxy
// takes downloads up to MAX_DOWNLOAD); keepMax: the largest copy kept as
// evidence when every witness agrees (a mismatch is always kept)
export type WitcurlOpts = { minReputation?: number; now?: number; keep?: boolean; acceptFresh?: boolean; onWait?: (msg: string) => void; max?: number; keepMax?: number };

// how far back info answers go: a week of a url's history is enough to see
// what it served lately, and whether the version we got has settled
export const HISTORY_MS = 7 * 24 * 3600_000;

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

// the scripts a page tells people to curl | sh: the ones the network can
// witness, and the ones it cannot (a query string, a fragment)
export async function scriptsOnPage(page: string): Promise<{ same: string[]; other: string[] }> {
  const { body } = await guardedGet(page, { allowPrivate: true, proxyEnv: true, max: MAX_PAGE, truncate: true });
  const all = pipedUrls(body.toString("utf8"));
  return { same: all.filter((u) => !unwitnessable(u)), other: all.filter((u) => unwitnessable(u)) };
}

// the urls this client has asked about, by hash: the log holds only hashes,
// so this is how a listing names the paths it knows
export function knownUrls(home: Home): Record<string, string> {
  try {
    return JSON.parse(fs.readFileSync(path.join(home.dir, "urls.json"), "utf8")) as Record<string, string>;
  } catch {
    return {};
  }
}

export function rememberUrl(home: Home, url: string): void {
  const k = knownUrls(home);
  if (k[urlHash(url)] === url) return;
  k[urlHash(url)] = url;
  fs.mkdirSync(home.dir, { recursive: true });
  fs.writeFileSync(path.join(home.dir, "urls.json"), JSON.stringify(k, null, 1));
}

export async function witcurl(home: Home, url: string, opts: WitcurlOpts = {}): Promise<WitcurlResult> {
  const cfg = home.config();
  const now = opts.now ?? Date.now();
  const notes: string[] = [];
  const no = unwitnessable(url);
  if (no) throw new Error(no);
  url = normUrl(url);
  const key = urlHash(url);
  rememberUrl(home, url);
  // our own copy first: the one we would run
  // fetched by curl, as `curl -fsSL URL` would, through your proxy if you set one
  const { body } = await guardedGet(url, { allowPrivate: true, proxyEnv: true, ...(opts.max ? { max: opts.max } : {}) });
  const own = sha256hex(body);

  // 1. info, for free: what every node has seen at this url this week, each
  //    answer checked against the node's signed head by inclusion proofs
  const ask = () => Promise.all(cfg.logs.map((l) => askUrl(home, l, key, now - HISTORY_MS, cfg.max_age_s)));
  let answers = await ask();
  const failed: { node: string; why: string }[] = [];
  // 2. a node whose latest witness is not what we got (a new version, or
  //    bytes aimed at us) is asked to look now: a refresh if it watches the
  //    url, else a request to watch it, each with its proof of work
  const latestOf = (as: typeof answers) => latestWitnesses(as, cfg.logs);
  const stale = cfg.logs.filter((l) => {
    const a = answers.find((x) => x.conf === l)!;
    return a.ok && !a.denied.includes(own) && latestOf(answers).get(l.key)?.content !== own;
  });
  if (stale.length) {
    const fresh = await Promise.all(stale.map(async (l) => {
      const a = answers.find((x) => x.conf === l)!;
      const tier: Tier = a.watched ? "refresh" : "watch";
      try {
        const bits = Math.min(a.pow?.[tier] ?? 0, 28);
        if (tier === "watch" && bits >= 18) opts.onWait?.(`${l.url}: first time this node is asked about this url; proof of work (${bits} bits, a few seconds)`);
        const pow = bits > 0 ? await solveAsync(l.key, tier, key, bits) : undefined;
        const { witness: w } = await post<{ witness: Envelope }>(`${l.url}/v1/witness`, { url, tier, pow });
        return w;
      } catch (err) {
        notes.push(`${l.url}: ${(err as Error).message}`);
        failed.push({ node: l.url, why: (err as Error).message });
        return null;
      }
    }));
    // the network keeps everyone's testimony: cross-log every new witness
    for (const w of fresh) if (w) for (const l of cfg.logs) await post(`${l.url}/v1/submit`, w).catch(() => undefined);
    answers = await ask();
  }
  for (const a of answers) if (a.ok && a.denied.includes(own)) {
    notes.push(`${a.conf.url}: this content is on this log's denylist; not witnessed`);
    failed.push({ node: a.conf.url, why: "denylist" });
  }
  for (const a of answers) if (!a.ok) {
    notes.push(`${a.conf.url}: ${a.why}`);
    if (!failed.some((f) => f.node === a.conf.url)) failed.push({ node: a.conf.url, why: a.why });
  }
  // every node's latest witness, as its node's own log proves it
  const latest = latestOf(answers);
  const witnesses: Witness[] = cfg.logs.flatMap((l) => {
    const w = latest.get(l.key);
    return w ? [{ node: l.url, w: w.e, content: w.content }] : [];
  });
  const logged = witnesses.length;
  // pseudo-views of what the answers prove, for the parts that read views
  const views = answers.filter((a) => a.ok).map((a) => ({ conf: a.conf, id: a.conf.key, ok: true, why: "", entries: [...a.witnesses, ...a.verdicts], leaves: [] }) as View);

  // name each distinct hash by a small id, ours 0
  const ids = new Map<string, number>([[own, 0]]);
  const idOf = (h: string) => (ids.has(h) ? ids.get(h)! : (ids.set(h, ids.size), ids.size - 1));
  const ws = witnesses.map((x) => idOf(x.content));
  for (const x of witnesses) if (x.content !== own) notes.push(`${x.node} saw sha256 ${x.content}, you got ${own}`);
  // keep our own copy of every script we were served: the network keeps
  // only hashes, so the bytes are the user's to keep and to show later
  const differs = witnesses.some((x) => x.content !== own);
  if (opts.keep !== false && (differs || body.length <= (opts.keepMax ?? Infinity))) {
    const dir = path.join(home.dir, "evidence");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, own), body);
    if (witnesses.some((x) => x.content !== own)) notes.push(`your copy is kept in ${path.join(dir, own)}; the nodes' signed witnesses are in their logs`);
  }

  // moderators: marks on these bytes, from anyone; only trusted ones count
  // (reputation needs every rating in the logs: only then a full mirror)
  const modViews = opts.minReputation === undefined ? views : (await Promise.all(cfg.logs.map((l) => syncLog(home, l, cfg.max_age_s, now)))).filter((v) => v.ok);
  const { marks, flagged: isFlagged } = moderation(home, modViews, own, opts.minReputation);

  // updates versus swaps: what every node has seen at this URL, over time
  const settleMs = (cfg.settle_s ?? DEFAULT_SETTLE_S) * 1000;
  const obs = history(views, url, cfg.logs);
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
  const why = verdict.run ? [] : whyRefused(verdict.code, url, q, witnesses.length, logged, cfg.logs.length, failed);
  return { url, own, body, witnesses, logged, marks, verdict, notes, quorum: q, failed, why };
}

// a refusal for want of witnesses, in plain words: the nodes' reasons grouped,
// each with what to try
export function whyRefused(code: number, url: string, quorum: number, got: number, logged: number, total: number, failed: { why: string }[]): string[] {
  if (code !== 2 && code !== 3) return [];
  const out = [code === 2 ? `needs ${quorum} witness(es), got ${got} from ${total} log node(s)` : `needs ${quorum} provably logged witness(es), got ${logged}`];
  const groups = new Map<string, number>();
  for (const f of failed) {
    const kind = /version mismatch|needs proof of work|does not tell users|own host|own site/.test(f.why) ? "old" : /denylist/.test(f.why) ? "deny" : /rate limit|budget|busy/.test(f.why) ? "busy" : /HTTP \d|redirect|too large|curl/.test(f.why) ? "site" : "reach";
    groups.set(kind, (groups.get(kind) ?? 0) + 1);
  }
  const n = (k: string) => (groups.get(k) === total ? (total === 1 ? "the log node" : `all ${total} log nodes`) : `${groups.get(k)} of ${total} log nodes`);
  const u = new URL(url);
  if (groups.has("old")) out.push(`why: ${n("old")} run a different version of the witness protocol than this client, so they cannot work together. try: update both to the same version (the operators redeploy the nodes; you update the client, e.g. git pull).`);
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

// every witness of url from the configured nodes, oldest first; node is the
// node's key now, also for what it signed with an old key
export function history(views: View[], url: string, logs: LogConf[]): Seen[] {
  const key = urlHash(url);
  const out: Seen[] = [];
  const seen = new Set<string>();
  for (const v of views) {
    for (const e of v.entries) {
      const b = e.body as WitnessBody;
      const node = b.kind === "witness" ? signerNode(logs, b.signer, b.time) : null;
      if (!node || witnessKey(b) !== key || seen.has(e.sig) || !sigOk(e)) continue;
      seen.add(e.sig);
      out.push({ content: b.content, time: b.time, node: node.key });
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

export type Proof = { node: string; url: string; time: number; content: string }; // url: as known, else origin and hash

// which logs hold signed witnesses that some url served exactly these
// bytes: checks the bytes' hash against fully verified log mirrors
export async function prove(home: Home, data: Buffer): Promise<{ content: string; proofs: Proof[]; notes: string[] }> {
  const cfg = home.config();
  const content = sha256hex(data);
  const notes: string[] = [];
  const views = await Promise.all(cfg.logs.map((l) => syncLog(home, l, cfg.max_age_s)));
  const proofs: Proof[] = [];
  const seen = new Set<string>();
  const known = knownUrls(home);
  for (const v of views) {
    if (!v.ok) {
      notes.push(`log ${v.conf.url}: ${v.why}`);
      continue;
    }
    for (const e of v.entries) {
      const b = e.body as WitnessBody;
      if (b.kind !== "witness" || b.content !== content || seen.has(e.sig) || !sigOk(e)) continue;
      // a witness counts when its signer is one of the configured logs
      const node = signerNode(cfg.logs, b.signer, b.time);
      if (!node) continue;
      seen.add(e.sig);
      proofs.push({ node: node.url, url: b.url ?? known[witnessKey(b)] ?? hashedUrl(b), time: b.time, content });
    }
  }
  return { content, proofs, notes };
}

// a url the client does not know, as the log has it: its origin and hash
export function hashedUrl(b: WitnessBody): string {
  return `${witnessOrigin(b)}/<path sha256 ${witnessKey(b).slice(0, 16)}>`;
}

// Asking nodes
// ------------

export type NodeInfo = { witnessProtocol?: number; witnessPowBits?: number; witnessPow?: Partial<Record<Tier | "info", number>> };

// a node's /v1/info, and whether it speaks our witness protocol
export async function nodeInfo(l: LogConf): Promise<NodeInfo> {
  const info = await getJson<NodeInfo>(`${l.url}/v1/info`);
  // a node that names no protocol but asks for work runs protocol 1
  const proto = info.witnessProtocol ?? (info.witnessPowBits ? 1 : undefined);
  if (proto !== WITNESS_PROTOCOL) throw new Error(`version mismatch: this node speaks witness protocol ${proto ?? "unknown"}, this client ${WITNESS_PROTOCOL}`);
  return info;
}

export type UrlInfo = { conf: LogConf; ok: boolean; why: string; watched: boolean; witnesses: Envelope[]; verdicts: Envelope[]; denied: string[]; pow?: NodeInfo["witnessPow"] };

// one node's free answer about a url (by its hash), checked: the head
// against the last one we saw, the answer's signature, and every entry by
// its inclusion proof
export async function askUrl(home: Home, l: LogConf, key: string, since: number, maxAgeS: number): Promise<UrlInfo> {
  const none: UrlInfo = { conf: l, ok: false, why: "", watched: false, witnesses: [], verdicts: [], denied: [] };
  try {
    const info = await nodeInfo(l);
    const r = await getJson<Signed<UrlAnswer>>(`${l.url}/v1/info/url?hash=${key}&since=${since}`);
    const c = checkUrlAnswer(r, l.key, key);
    const bad = await checkHead(home, l, r.sth, maxAgeS);
    if (bad) return { ...none, why: bad };
    return { conf: l, ok: true, why: "", watched: c.answer.watched, witnesses: c.witnesses.filter((w) => (w.body as WitnessBody).time >= since), verdicts: c.verdicts, denied: c.answer.denied ?? [], pow: info.witnessPow };
  } catch (err) {
    return { ...none, why: (err as Error).message };
  }
}

// each configured node's latest witness, from all the answers together (a
// node's witnesses are cross-logged, so any node's answer may prove them);
// a node that refuses to vouch for those bytes (its denylist) has none
export function latestWitnesses(answers: UrlInfo[], logs: LogConf[]): Map<string, { e: Envelope; content: string; time: number }> {
  const out = new Map<string, { e: Envelope; content: string; time: number }>();
  const denies = (node: string, content: string) => answers.some((a) => a.conf.key === node && a.denied.includes(content));
  for (const a of answers) {
    for (const e of a.witnesses) {
      const b = e.body as WitnessBody;
      const node = signerNode(logs, b.signer, b.time)?.key;
      if (!node || denies(node, b.content)) continue;
      const cur = out.get(node);
      if (!cur || b.time > cur.time) out.set(node, { e, content: b.content, time: b.time });
    }
  }
  return out;
}

// the work for a watch request takes seconds: done off the main thread, one
// worker per node, so asking several nodes takes as long as asking one
const SOLVER = `
const { parentPort, workerData: d } = require("node:worker_threads");
const { createHash } = require("node:crypto");
const pre = createHash("sha256").update(d.prefix);
const zero = (h) => { let n = 0; for (const b of h) { if (b === 0) { n += 8; continue; } return n + Math.clz32(b) - 24; } return n; };
for (let i = 0; ; i++) { const nonce = i.toString(16); if (zero(pre.copy().update(nonce).digest()) >= d.bits) { parentPort.postMessage(nonce); break; } }
`;

export async function solveAsync(node: string, tier: Tier, key: string, bits: number): Promise<WitnessPow> {
  const now = Date.now();
  if (bits < 18) return solveWitness(node, tier, key, bits, now);
  const { Worker } = await import("node:worker_threads");
  const minute = Math.floor(now / 60_000);
  const nonce = await new Promise<string>((ok, fail) => {
    const w = new Worker(SOLVER, { eval: true, workerData: { prefix: witnessPrefix(node, tier, key, minute), bits } });
    w.once("message", (n: string) => {
      ok(n);
      void w.terminate();
    });
    w.once("error", fail);
  });
  return { minute, nonce };
}
