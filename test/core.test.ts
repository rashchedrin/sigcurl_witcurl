// The Bend-compiled core against a plain model of what LAWS.bend says.
// The laws are proven; this checks the compiled JS and the bridge.

import { test } from "node:test";
import assert from "node:assert/strict";

import * as Core from "../src/core.ts";
import type { KeyOp } from "../src/events.ts";

const NAMES = ["sig", "incl", "quorum", "trusted", "key", "hash", "fresh", "lock", "ver", "live", "clean"] as const;

test("decide runs exactly when all eleven checks pass, else names the first failure", () => {
  for (let m = 0; m < 2048; m++) {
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

test("witcurl_decide runs exactly when all witnesses agree, enough of them, logged, unflagged", () => {
  let seed = 11;
  const rnd = (n: number) => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n);
  for (let t = 0; t < 3000; t++) {
    const ws = Array.from({ length: rnd(6) }, () => (rnd(5) === 0 ? 1 + rnd(2) : 0));
    const q = rnd(5);
    const logged = rnd(2) === 1;
    const flag = rnd(2) === 1;
    const settled = rnd(3) > 0;
    const expect = ws.every((w) => w === 0) && ws.length >= q && logged && !flag && settled;
    assert.equal(Core.witcurlDecide(0, ws, q, logged, flag, settled).run, expect, JSON.stringify({ ws, q, logged, flag, settled }));
  }
});

test("flagged: any malicious mark by a trusted moderator, nothing else", () => {
  let seed = 3;
  const rnd = (n: number) => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n);
  for (let t = 0; t < 2000; t++) {
    const marks = Array.from({ length: rnd(6) }, () => ({ moderator: rnd(5), malicious: rnd(2) === 1 }));
    const trusted = Array.from({ length: rnd(4) }, () => rnd(5));
    const expect = marks.some((m) => m.malicious && trusted.includes(m.moderator));
    assert.equal(Core.flagged(marks, trusted), expect);
  }
});

test("release_live is false exactly for withdrawn ids", () => {
  for (let n = 0; n < 200; n++) {
    const ws = Array.from({ length: n % 6 }, (_, i) => (i * 7 + n) % 9);
    for (let ev = 0; ev < 9; ev++) assert.equal(Core.releaseLive(ws, ev), !ws.includes(ev));
  }
});

test("settled matches its definition, and implies nothing else was seen from the cutoff on", () => {
  let seed = 5;
  const rnd = (n: number) => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n);
  for (let t = 0; t < 3000; t++) {
    const obs = Array.from({ length: rnd(7) }, () => ({ hash: rnd(3), time: rnd(20) }));
    const cutoff = rnd(20);
    const quietFrom = (since: number) => obs.every((o) => o.time < since || o.hash === 0);
    const expect = obs.some((o) => o.hash === 0 && o.time <= cutoff && quietFrom(o.time));
    const got = Core.settled(obs, 0, cutoff);
    assert.equal(got, expect, JSON.stringify({ obs, cutoff }));
    if (got) assert.ok(quietFrom(cutoff));
  }
});
