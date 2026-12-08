// The bridge to the proven core. laws/core.mjs is compiled from
// laws/core.bend (`./run.sh build-core`); the decisions below are made by
// that code, the code LAWS.bend's laws are proven about, not by a
// TypeScript twin of it.

import Core from "../laws/core.mjs";

import type { KeyOp } from "./events.ts";

export type Checks = {
  sig: boolean; // the event's signature verifies under its signer key
  incl: boolean; // the event is in every log we used, by a verified Merkle proof
  quorum: boolean; // enough independent logs name this same event
  trusted: boolean; // the publisher is in the trust store or the lockfile
  key: boolean; // the signer key is active in the publisher's key history
  hash: boolean; // the fetched bytes hash to the event's content hash
  fresh: boolean; // log heads are fresh, consistent, and not equivocating
  lock: boolean; // the lockfile's pin, if any, agrees
  ver: boolean; // the version is not older than the pinned one
  live: boolean; // the publisher has not withdrawn this release
  clean: boolean; // no moderator the user trusts marked the bytes malicious
};

export const REASONS: Record<number, string> = {
  1: "bad publisher signature",
  2: "not provably in the logs",
  3: "no quorum of logs agrees on this release",
  4: "untrusted publisher",
  5: "signing key is not active (revoked, rotated out, or never added)",
  6: "content hash mismatch",
  7: "stale, inconsistent or equivocating log",
  8: "does not match the lockfile",
  9: "rollback: older than the pinned version",
  10: "withdrawn by its publisher",
  11: "flagged as malicious by a moderator you trust",
};

export type Verdict = { run: true } | { run: false; code: number; reason: string };

type BendVal = { $: string; [k: string]: unknown };

const C = Core as unknown as Record<string, (...a: unknown[]) => unknown>;

export function decide(c: Checks): Verdict {
  const v = C.decide(c.sig, c.incl, c.quorum, c.trusted, c.key, c.hash, c.fresh, c.lock, c.ver, c.live, c.clean) as BendVal;
  if (v.$ === "Run") return { run: true };
  const code = Number(v.code);
  return { run: false, code, reason: REASONS[code] ?? `refused (${code})` };
}

export function versionOk(pinned: number, offered: number): boolean {
  return C.version_ok(pinned, offered) as boolean;
}

// ev and withdrawn are ids of release events: equal ids, equal events
export function releaseLive(withdrawn: number[], ev: number): boolean {
  return C.release_live(list(withdrawn), ev) as boolean;
}

function list(xs: unknown[]): unknown {
  let r: unknown = { $: "Nil" };
  for (let i = xs.length - 1; i >= 0; i--) r = { $: "Con", head: xs[i], tail: r };
  return r;
}

export function keyActive(ops: KeyOp[], id: number): boolean {
  const xs = ops.map((o) => (o.op === "add" ? { $: "Add", id: o.id } : { $: "Revoke", id: o.id }));
  return C.key_active(list(xs), id) as boolean;
}

// witcurl
// -----

export const WREASONS: Record<number, string> = {
  1: "a witness saw different bytes than you: someone is serving different scripts to different people",
  2: "too few log nodes witnessed this URL",
  3: "the witnesses are not provably logged",
  4: "flagged as malicious by a moderator you trust",
  5: "this version has not settled yet: it is new, or another version was seen at this URL within the settling time",
};

export type LVerdict = { run: true } | { run: false; code: number; reason: string };

// own and ws are ids of content hashes: equal ids, equal hashes
export function witcurlDecide(own: number, ws: number[], quorum: number, logged: boolean, flagged: boolean, settled: boolean): LVerdict {
  const v = C.witcurl_decide(own, list(ws), quorum, logged, flagged, settled) as BendVal;
  if (v.$ === "LRun") return { run: true };
  const code = Number(v.code);
  return { run: false, code, reason: WREASONS[code] ?? `refused (${code})` };
}

export function flagged(marks: { moderator: number; malicious: boolean }[], trusted: number[]): boolean {
  return C.flagged(list(marks.map((m) => ({ $: "Mark", moderator: m.moderator, malicious: m.malicious }))), list(trusted)) as boolean;
}

// Rate limits
// -----------

// one more request fits in a window that already admitted used of budget
export function admit(used: number, budget: number): boolean {
  return C.admit(used, budget) as boolean;
}

// the version with id h has settled at cutoff: some observation of it at
// or before cutoff was followed only by observations of it (law
// settled_quiet: then nothing else was seen from cutoff on)
export function settled(obs: { hash: number; time: number }[], h: number, cutoff: number): boolean {
  // Bend compares Nats in time linear in their size, and settled only ever
  // compares times, so each time is replaced by its rank among all of them
  // (cutoff included): same order, same answer, small numbers
  const ranks = new Map([...new Set([...obs.map((o) => o.time), cutoff])].sort((a, b) => a - b).map((t, i) => [t, i]));
  const rank = (t: number) => ranks.get(t)!;
  return C.settled(list(obs.map((o) => ({ $: "Obs", hash: o.hash, time: rank(o.time) }))), h, rank(cutoff)) as boolean;
}
