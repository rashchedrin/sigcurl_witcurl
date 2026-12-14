// Proof of work for entries anyone can make for free. A few seconds of CPU
// per new identity, verdict or rating costs an honest user nothing and
// makes flooding the logs with millions of them expensive.

import { canonical, sha256, type Json } from "./crypto.ts";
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

// Proof of work for a witness request. One request makes a node fetch from
// someone else's site, so it is paid for per node: the work is bound to the
// node's key, the url and the minute, and cannot be reused on
// another node or later. Asking N nodes costs N times the work.
export const DEFAULT_WITNESS_POW_BITS = 16;
// the witness protocol: nodes say it in /v1/info, so a client and a node
// that differ find out before any work is wasted (1: the work also bound an
// endorsement page, and the log held the url; 2: no page, url hashed)
export const WITNESS_PROTOCOL = 2;
export type WitnessPow = { minute: number; nonce: string };

function witnessWork(node: string, url: string, minute: number, nonce: string): Buffer {
  return sha256(`sigcurl-witness-pow-v2\n${node}\n${url}\n${minute}\n${nonce}`);
}

// the current minute or the one before, so a request made at :59 still counts
export function witnessPowOk(node: string, url: string, pow: unknown, bits: number, now: number): boolean {
  if (bits <= 0) return true;
  const p = pow as WitnessPow | undefined;
  if (!p || typeof p !== "object" || typeof p.nonce !== "string" || p.nonce.length > 64 || !Number.isInteger(p.minute)) return false;
  const m = Math.floor(now / 60_000);
  if (p.minute !== m && p.minute !== m - 1) return false;
  return zeroBits(witnessWork(node, url, p.minute, p.nonce)) >= bits;
}

export function solveWitness(node: string, url: string, bits: number, now: number): WitnessPow {
  const minute = Math.floor(now / 60_000);
  for (let i = 0; ; i++) {
    const nonce = i.toString(16);
    if (zeroBits(witnessWork(node, url, minute, nonce)) >= bits) return { minute, nonce };
  }
}
