// The Bend-compiled core against a plain model of what LAWS.bend says.
// The laws are proven; this checks the compiled JS and the bridge.

import { test } from "node:test";
import assert from "node:assert/strict";

import * as Core from "../src/core.ts";
import type { KeyOp } from "../src/events.ts";

const NAMES = ["sig", "incl", "quorum", "trusted", "key", "hash", "fresh", "lock", "ver"] as const;

test("decide runs exactly when all nine checks pass, else names the first failure", () => {
  for (let m = 0; m < 512; m++) {
    const c = Object.fromEntries(NAMES.map((k, i) => [k, ((m >> i) & 1) === 1])) as Core.Checks;
    const v = Core.decide(c);
    const first = NAMES.findIndex((k) => !c[k]);
    if (first < 0) assert.deepEqual(v, { run: true });
    else assert.equal(v.run === false && v.code, first + 1);
  }
});

test("version_ok is offered >= pinned", () => {
  for (let p = 0; p < 40; p++) for (let o = 0; o < 40; o++) assert.equal(Core.versionOk(p, o), o >= p, `${p} ${o}`);
});

test("key_active matches a model, and revocation is forever", () => {
  let seed = 7;
  const rnd = (n: number) => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n);
  for (let t = 0; t < 2000; t++) {
    const ops: KeyOp[] = Array.from({ length: rnd(12) }, () => ({ op: rnd(2) ? "add" : "revoke", id: rnd(5) }));
    const active = new Set<number>();
    const revoked = new Set<number>();
    for (const o of ops) {
      if (o.op === "add" && !revoked.has(o.id)) active.add(o.id);
      if (o.op === "revoke") (active.delete(o.id), revoked.add(o.id));
    }
    for (let k = 0; k < 5; k++) assert.equal(Core.keyActive(ops, k), active.has(k), JSON.stringify(ops));
  }
});
