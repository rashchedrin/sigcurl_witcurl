// Info: what a node knows about URLs, answered at once and for free.
//
// A node keeps an index of its log as entries arrive: witnesses by URL
// hash, host, registrable domain and address, the alarms each URL's history
// gives, and moderators' and nodes' marks on bytes. A question (has anything
// gone wrong at this domain? which bytes did this URL serve this week?) is
// answered from the index, and the answer is kept until the log grows.
//
// Nothing in an answer is taken on trust. The node signs it, and it names
// the signed tree head it was read from. A URL's history comes with the
// witness entries themselves and a Merkle inclusion proof for each, so the
// client checks it against the head without downloading the log. What a
// proof cannot show is that nothing was left out: the client asks every
// node it trusts and compares, and a signed answer that leaves out a
// witness another node proves is evidence against its signer.

import { verify, sign, type KeyPair } from "./crypto.ts";
import { entryBytes, shapeError, sigOk, sthOk, witnessKey, witnessOrigin, type Envelope, type STH, type TakedownBody, type VerdictBody, type WitnessBody } from "./events.ts";
import { filterAlarms, urlAlarms, type Alarm, type AlarmFilter, type Seen } from "./insight.ts";
import * as M from "./merkle.ts";
import { registrable } from "./witness.ts";

export const ANSWER_DOMAIN = "sigcurl-answer-v1";
export const DEFAULT_SETTLE_MS = 3600_000;
// a url's alarms are worked out again when its history changes, or when
// this old (an alarm such as FLASH depends on how long ago things were)
const ALARMS_TTL_MS = 5 * 60_000;
// answers about time ("since") are kept per hour: the answer holds the whole
// hour, the client drops what it did not ask for
export const SINCE_STEP_MS = 3600_000;

// the hashed form of a witness's url, as a node shows it (it never shows urls)
export function shownUrl(b: WitnessBody): string {
  return `${witnessOrigin(b)}/<path sha256 ${witnessKey(b).slice(0, 16)}>`;
}

export type UrlSummary = { hash: string; origin: string; versions: number; witnesses: number; first: number; last: number; current: string; watched: boolean };

// The answers. Each is signed by the node over its body; size and root name
// the tree head it was read from.
// denied: bytes witnessed at this url that this node's operator refuses to
// vouch for (its denylist): its witnesses of them do not count
export type UrlAnswer = { kind: "url"; node: string; hash: string; since: number; size: number; root: string; watched: boolean; witnesses: number[]; verdicts: number[]; denied: string[] };
export type AlarmsAnswer = { kind: "alarms"; node: string; filter: AlarmFilter; size: number; root: string; alarms: Alarm[] };
export type UrlsAnswer = { kind: "urls"; node: string; filter: { domain?: string; ip?: string }; size: number; root: string; urls: UrlSummary[] };
export type Proven = { index: number; entry: Envelope; proof: string[] };
export type Signed<A> = { answer: A; sig: string; sth: STH; entries?: Proven[] };

export function signAnswer<A>(a: A, key: KeyPair, sth: STH, entries?: Proven[]): Signed<A> {
  // signed as it travels: JSON drops undefined fields
  const answer = JSON.parse(JSON.stringify(a)) as A;
  return { answer, sig: sign(ANSWER_DOMAIN, answer as never, key.priv), sth, ...(entries ? { entries } : {}) };
}

// The node's index
// ----------------

type Mark = { index: number; content: string; signer: string; time: number; note: string; malicious: boolean };

export class InfoIndex {
  private seen = new Map<string, Seen[]>(); // url hash -> witnesses, oldest first
  private at = new Map<string, { index: number; time: number }[]>(); // url hash -> witness entries
  private byHost = new Map<string, Set<string>>();
  private byDomain = new Map<string, Set<string>>();
  private byIp = new Map<string, Set<string>>();
  private byContent = new Map<string, Set<string>>(); // bytes -> url hashes that served them
  private marks = new Map<string, Mark[]>(); // bytes -> verdicts on them
  private takedowns: { content: string; signer: string; time: number; reason: string }[] = [];
  private alarmsOf = new Map<string, { at: number; alarms: Alarm[] }>();
  private dirty = new Set<string>();

  add(e: Envelope, index: number): void {
    const b = e.body;
    if (b.kind === "witness") {
      const w = b as WitnessBody;
      const key = witnessKey(w);
      const origin = witnessOrigin(w);
      const s: Seen = { key, origin, url: shownUrl(w), content: w.content, time: w.time, node: w.signer, ip: w.ip, size: w.size };
      const xs = this.seen.get(key) ?? [];
      xs.push(s);
      // usually in order; a peer's witness may arrive a little late
      if (xs.length > 1 && xs[xs.length - 2].time > s.time) xs.sort((a, b) => a.time - b.time);
      this.seen.set(key, xs);
      const at = this.at.get(key) ?? [];
      at.push({ index, time: w.time });
      this.at.set(key, at);
      const host = new URL(origin).hostname.toLowerCase();
      const put = (m: Map<string, Set<string>>, k: string) => m.set(k, (m.get(k) ?? new Set()).add(key));
      put(this.byHost, host);
      put(this.byDomain, registrable(host));
      if (w.ip) put(this.byIp, w.ip);
      put(this.byContent, w.content);
      this.dirty.add(key);
    } else if (b.kind === "verdict") {
      const v = b as VerdictBody;
      this.marks.set(v.content, [...(this.marks.get(v.content) ?? []), { index, content: v.content, signer: v.signer, time: v.time, note: v.note, malicious: v.malicious }]);
    } else if (b.kind === "takedown") {
      const t = b as TakedownBody;
      this.takedowns.push({ content: t.content, signer: t.signer, time: t.time, reason: t.reason });
    }
  }

  // witness entries at a url since a time, the verdicts on what they saw,
  // and which of those bytes the node refuses to vouch for
  url(key: string, since: number, denied: (content: string) => boolean): { witnesses: number[]; verdicts: number[]; denied: string[] } {
    const xs = (this.at.get(key) ?? []).filter((x) => x.time >= since);
    const contents = new Set((this.seen.get(key) ?? []).filter((s) => s.time >= since).map((s) => s.content));
    return { witnesses: xs.map((x) => x.index), verdicts: [...contents].flatMap((c) => (this.marks.get(c) ?? []).map((m) => m.index)), denied: [...contents].filter(denied) };
  }

  hashes(): string[] {
    return [...this.seen.keys()];
  }

  // every url's alarms, kept and worked out again only when needed
  private urlAlarmsOf(key: string, now: number): Alarm[] {
    const c = this.alarmsOf.get(key);
    if (c && !this.dirty.has(key) && now - c.at < ALARMS_TTL_MS) return c.alarms;
    const alarms = urlAlarms(this.seen.get(key)!, DEFAULT_SETTLE_MS, now);
    this.alarmsOf.set(key, { at: now, alarms });
    this.dirty.delete(key);
    return alarms;
  }

  private keysFor(f: { domain?: string; ip?: string; key?: string }): string[] {
    if (f.key) return this.seen.has(f.key) ? [f.key] : [];
    if (f.ip) return [...(this.byIp.get(f.ip) ?? [])];
    if (f.domain) {
      const d = f.domain.toLowerCase().replace(/\.$/, "");
      const out = new Set([...(this.byHost.get(d) ?? []), ...(this.byDomain.get(d) ?? [])]);
      // subdomains of d that are not d's own registrable domain (d is a host)
      for (const [h, ks] of this.byHost) if (h.endsWith("." + d)) for (const k of ks) out.add(k);
      return [...out];
    }
    return [...this.seen.keys()];
  }

  alarms(f: AlarmFilter & { key?: string }, problems: string[], now: number): Alarm[] {
    const out: Alarm[] = [];
    const keys = this.keysFor(f);
    for (const k of keys) out.push(...this.urlAlarmsOf(k, now));
    // marks on bytes: one alarm at every url (in scope) that served them
    const scope = new Set(keys);
    const place = (content: string) => [...(this.byContent.get(content) ?? [])].filter((k) => scope.has(k)).map((k) => {
      const xs = this.seen.get(k)!.filter((s) => s.content === content);
      const host = new URL(xs[0].origin).host;
      return { url: xs[0].url, key: k, host, domain: registrable(host), ips: [...new Set(xs.map((s) => s.ip).filter((i): i is string => !!i))] };
    });
    for (const [content, ms] of this.marks) {
      // a moderator's latest verdict counts; on a tie the malicious one
      const latest = new Map<string, Mark>();
      for (const m of ms) {
        const cur = latest.get(m.signer);
        if (!cur || m.time > cur.time || (m.time === cur.time && m.malicious && !cur.malicious)) latest.set(m.signer, m);
      }
      for (const m of latest.values()) if (m.malicious) for (const w of place(content)) out.push({ kind: "MALICIOUS", time: m.time, ...w, hashes: [content], nodes: [m.signer], what: `marked malicious by moderator ${m.signer.slice(0, 16)}${m.note ? ": " + m.note : ""}` });
    }
    for (const t of this.takedowns) for (const w of place(t.content)) out.push({ kind: "TAKEDOWN", time: t.time, ...w, hashes: [t.content], nodes: [t.signer], what: `taken down by node ${t.signer.slice(0, 16)}: ${t.reason}` });
    for (const p of problems) out.push({ kind: "EQUIVOCATION", time: now, ips: [], hashes: [], nodes: [], what: p });
    // the scope is applied already; the rest of the filter (kinds, time)
    return filterAlarms(out.sort((a, b) => b.time - a.time), { ...f, domain: undefined, ip: undefined, url: undefined });
  }

  urls(f: { domain?: string; ip?: string }, watched: (key: string) => boolean): UrlSummary[] {
    return this.keysFor(f).map((key) => {
      const xs = this.seen.get(key)!;
      return { hash: key, origin: xs[0].origin, versions: new Set(xs.map((s) => s.content)).size, witnesses: xs.length, first: xs[0].time, last: xs.at(-1)!.time, current: xs.at(-1)!.content, watched: watched(key) };
    }).sort((a, b) => a.origin.localeCompare(b.origin) || a.hash.localeCompare(b.hash));
  }
}

// Checking answers (the client)
// -----------------------------

function checkSigned<A extends { node: string; size: number; root: string }>(r: Signed<A>, nodeKey: string): A {
  if (!r || !r.answer || !sthOk(r.sth, nodeKey)) throw new Error("answer: tree head does not verify");
  if (!verify(ANSWER_DOMAIN, r.answer as never, r.sig, nodeKey) || r.answer.node !== nodeKey) throw new Error("answer: signature does not verify");
  if (r.answer.size !== r.sth.size || r.answer.root !== r.sth.root) throw new Error("answer: not read from the head it names");
  return r.answer;
}

// a url answer, checked: every entry it names, in the log under the signed
// head (by its inclusion proof), and nothing else
export function checkUrlAnswer(r: Signed<UrlAnswer>, nodeKey: string, hash: string): { answer: UrlAnswer; witnesses: Envelope[]; verdicts: Envelope[] } {
  const a = checkSigned(r, nodeKey);
  if (a.kind !== "url" || a.hash !== hash) throw new Error("answer: not about this url");
  const named = new Set([...a.witnesses, ...a.verdicts]);
  const got = r.entries ?? [];
  if (got.length !== named.size || got.some((p) => !named.has(p.index))) throw new Error("answer: entries do not match what it names");
  const byIndex = new Map(got.map((p) => [p.index, p]));
  const root = Buffer.from(a.root, "hex");
  for (const p of got) {
    if (shapeError(p.entry) || !sigOk(p.entry)) throw new Error("answer: a malformed or unsigned entry");
    if (!M.verifyInclusion(p.index, a.size, M.leafHash(entryBytes(p.entry)), p.proof.map((x) => Buffer.from(x, "hex")), root)) throw new Error(`answer: entry ${p.index} is not in the log`);
  }
  const witnesses = a.witnesses.map((i) => byIndex.get(i)!.entry);
  const verdicts = a.verdicts.map((i) => byIndex.get(i)!.entry);
  for (const w of witnesses) if (w.body.kind !== "witness" || witnessKey(w.body as WitnessBody) !== hash) throw new Error("answer: a witness of another url");
  for (const v of verdicts) if (v.body.kind !== "verdict") throw new Error("answer: a verdict that is not one");
  return { answer: a, witnesses, verdicts };
}

export function checkAlarmsAnswer(r: Signed<AlarmsAnswer>, nodeKey: string): AlarmsAnswer {
  const a = checkSigned(r, nodeKey);
  if (a.kind !== "alarms" || !Array.isArray(a.alarms)) throw new Error("answer: not an alarms answer");
  return a;
}

export function checkUrlsAnswer(r: Signed<UrlsAnswer>, nodeKey: string): UrlsAnswer {
  const a = checkSigned(r, nodeKey);
  if (a.kind !== "urls" || !Array.isArray(a.urls)) throw new Error("answer: not a urls answer");
  return a;
}
