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
