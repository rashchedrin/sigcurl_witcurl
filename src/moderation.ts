// Moderators, shared by sigcurl and witcurl. Anyone may be a moderator: a key
// that logs verdicts on content hashes. A user counts the marks of the
// moderators they trust, and optionally of those their moderators rate
// well. Only each moderator's latest verdict counts. The Bend core's
// `flagged` makes the call on those, and by law a trusted malicious
// verdict is never outweighed by other moderators' marks.

import * as fs from "node:fs";
import * as path from "node:path";

import type { KeyPair } from "./crypto.ts";
import { nodeFetch } from "./tls.ts";
import * as Core from "./core.ts";
import type { Home, View } from "./client.ts";
import { seal, sigOk, type Envelope, type RatingBody, type VerdictBody } from "./events.ts";
import { solve } from "./pow.ts";
import { powBits } from "./publisher.ts";

// current: this is the moderator's latest verdict on the content. A
// moderator changes their mind by logging a new verdict; the old ones stay
// in the log as history, and only the latest counts.
export type Mark = { moderator: string; malicious: boolean; note: string; trusted: boolean; time: number; current: boolean };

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
  return submitEverywhere(home, solve(seal(body, mod.priv), await powBits(home.config())));
}

export async function rate(home: Home, rater: KeyPair, moderator: string, score: number): Promise<number> {
  const body: RatingBody = { kind: "rating", moderator, score, signer: rater.pub, time: Date.now() };
  return submitEverywhere(home, solve(seal(body, rater.priv), await powBits(home.config())));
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


async function post(url: string, v: unknown): Promise<void> {
  const r = await nodeFetch(url, { method: "POST", body: JSON.stringify(v), headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(30_000) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
}

// the marks on content in the good views, and whether a trusted one flags it
export function moderation(home: Home, good: View[], content: string, minReputation?: number): { marks: Mark[]; flagged: boolean } {
  const trusted = new Set(Object.keys(moderators(home)));
  if (minReputation !== undefined) {
    for (const [m, r] of reputation(good, new Set(trusted))) if (r >= minReputation) trusted.add(m);
  }
  const seen = new Set<string>();
  const marks: Mark[] = [];
  for (const v of good) {
    for (const e of v.entries) {
      const b = e.body as VerdictBody;
      if (b.kind !== "verdict" || b.content !== content || seen.has(e.sig) || !sigOk(e)) continue;
      seen.add(e.sig);
      marks.push({ moderator: b.signer, malicious: b.malicious, note: b.note, trusted: trusted.has(b.signer), time: b.time, current: false });
    }
  }
  // each moderator's latest verdict, by its signed time; on a tie the
  // malicious one wins, so a moderator cannot hide a flag behind a twin
  const latest = new Map<string, Mark>();
  for (const m of marks) {
    const cur = latest.get(m.moderator);
    if (!cur || m.time > cur.time || (m.time === cur.time && m.malicious && !cur.malicious)) latest.set(m.moderator, m);
  }
  for (const m of latest.values()) m.current = true;
  const ids = new Map<string, number>();
  const id = (k: string) => (ids.has(k) ? ids.get(k)! : (ids.set(k, ids.size), ids.size - 1));
  const flagged = Core.flagged([...latest.values()].map((m) => ({ moderator: id(m.moderator), malicious: m.malicious })), [...trusted].map(id));
  return { marks, flagged };
}
