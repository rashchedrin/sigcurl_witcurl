// Proof of work for entries anyone can make for free. A few seconds of CPU
// per new identity, verdict or rating costs an honest user nothing and
// makes flooding the logs with millions of them expensive.

import { createHash } from "node:crypto";

import { canonical, keyId, sha256, type Json } from "./crypto.ts";
import type { Envelope } from "./events.ts";

export const DEFAULT_POW_BITS = 20;

function zeroBits(h: Buffer): number {
  let n = 0;
  for (const byte of h) {
    if (byte === 0) {
      n += 8;
      continue;
    }
    return n + Math.clz32(byte) - 24;
  }
  return n;
}

function work(e: Envelope, nonce: string): Buffer {
  return sha256("sigcurl-pow-v1\n" + canonical({ body: e.body, sig: e.sig } as unknown as Json) + "\n" + nonce);
}

export function powOk(e: Envelope, bits: number): boolean {
  return bits <= 0 || (typeof e.pow === "string" && zeroBits(work(e, e.pow)) >= bits);
}

export function solve(e: Envelope, bits: number): Envelope {
  if (bits <= 0) return e;
  for (let i = 0; ; i++) {
    const nonce = i.toString(16);
    if (zeroBits(work(e, nonce)) >= bits) return { ...e, pow: nonce };
  }
}

// the kinds of entry a node asks proof of work for
export function needsPow(e: Envelope): boolean {
  const b = e.body;
  return (b.kind === "key" && b.op === "genesis") || b.kind === "verdict" || b.kind === "rating";
}

// Proof of work for witness requests, in three tiers (DESIGN.md, "What a
// request costs"):
//   info     free: answered from the node's index, nothing is fetched
//   refresh  a URL the node already watches, fetched again now: a little
//            work, enough to cost the client more than the fetch costs the
//            node; asked again within a minute, it is answered from cache,
//            for free
//   watch    a URL the node does not watch yet: more work, since it takes
//            one of a limited number of places on the node's watch list
// The work is bound to the node's key (by its id), the tier, the url's hash and the
// minute: work done for one node is no use on another, so asking N nodes
// costs N times the work, and it cannot be saved up or reused.
export type Tier = "refresh" | "watch";
export const DEFAULT_REFRESH_POW_BITS = 16;
export const DEFAULT_WATCH_POW_BITS = 20;
export type WitnessPow = { minute: number; nonce: string };
// the witness protocol: nodes say it in /v1/info, so a client and a node
// that differ find out before any work is wasted (1: the work also bound an
// endorsement page; 2: one tier, the url in clear; 3: three tiers, the url's
// hash, info answers; 4: hybrid post-quantum signatures, the work bound to
// the node's key id)
export const WITNESS_PROTOCOL = 4;

export function witnessPrefix(node: string, tier: Tier, urlHash: string, minute: number): string {
  return `sigcurl-witness-pow-v4\n${keyId(node)}\n${tier}\n${urlHash}\n${minute}\n`;
}

// the current minute or the one before, so a request made at :59 still counts
export function witnessPowOk(node: string, tier: Tier, urlHash: string, pow: unknown, bits: number, now: number): boolean {
  if (bits <= 0) return true;
  const p = pow as WitnessPow | undefined;
  if (!p || typeof p !== "object" || typeof p.nonce !== "string" || p.nonce.length > 64 || !Number.isInteger(p.minute)) return false;
  const m = Math.floor(now / 60_000);
  if (p.minute !== m && p.minute !== m - 1) return false;
  return zeroBits(sha256(witnessPrefix(node, tier, urlHash, p.minute) + p.nonce)) >= bits;
}

export function solveWitness(node: string, tier: Tier, urlHash: string, bits: number, now: number): WitnessPow {
  const minute = Math.floor(now / 60_000);
  const pre = createHash("sha256").update(witnessPrefix(node, tier, urlHash, minute));
  for (let i = 0; ; i++) {
    const nonce = i.toString(16);
    if (zeroBits(pre.copy().update(nonce).digest()) >= bits) return { minute, nonce };
  }
}
