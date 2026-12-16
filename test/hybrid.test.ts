// Hybrid post-quantum signatures: ML-DSA and ECDSA P-384, both always; the
// switch from Ed25519 for logs and publishers
import { test, after } from "node:test";
import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";

import { generateEd25519Key, generateKey, isPub, keyId, PARAMS, sign, verify } from "../src/crypto.ts";
import { afterTransition, Home, resolve, syncLog } from "../src/client.ts";
import { entryHash, LEGACY_ROTATE_UNTIL, seal, sigOk, urlHash, type Envelope } from "../src/events.ts";
import * as Pub from "../src/publisher.ts";
import { LogNode } from "../src/node.ts";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sigcurl-hybrid-"));
const servers: Server[] = [];
after(() => {
  for (const s of servers) s.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("a hybrid signature verifies only with both halves, for its own domain and body", () => {
  const k = generateKey();
  const sig = sign("d", { a: 1 }, k.priv);
  assert.ok(verify("d", { a: 1 }, sig, k.pub));
  assert.ok(!verify("e", { a: 1 }, sig, k.pub), "another domain");
  assert.ok(!verify("d", { a: 2 }, sig, k.pub), "another body");
  assert.ok(!verify("d", { a: 1 }, sig, generateKey().pub), "another key");
  // forge either half: refused
  const p = PARAMS.pq1;
  const raw = Buffer.from(sig.slice(4), "base64url");
  const other = Buffer.from(sign("d", { a: 1 }, generateKey().priv).slice(4), "base64url");
  const mixed = (m: Buffer, e: Buffer) => `pq1:${Buffer.concat([m, e]).toString("base64url")}`;
  assert.ok(!verify("d", { a: 1 }, mixed(other.subarray(0, p.mldsaSig), raw.subarray(p.mldsaSig)), k.pub), "ML-DSA half forged");
  assert.ok(!verify("d", { a: 1 }, mixed(raw.subarray(0, p.mldsaSig), other.subarray(p.mldsaSig)), k.pub), "ECDSA half forged");
  // an ECDSA-only signature with the right key, padded: still refused
  const ecOnly = crypto.sign("sha384", Buffer.from("d\n" + JSON.stringify({ a: 1 })), { key: crypto.createPrivateKey({ key: Buffer.from(k.priv.slice(4), "base64url").subarray(32), format: "der", type: "pkcs8" }), dsaEncoding: "ieee-p1363" });
  assert.ok(!verify("d", { a: 1 }, mixed(Buffer.alloc(p.mldsaSig), ecOnly), k.pub), "ECDSA alone");
  // the parameter sets do not mix, and ids differ by kind
  const k2 = generateKey("pq2");
  assert.ok(verify("d", { a: 1 }, sign("d", { a: 1 }, k2.priv), k2.pub));
  assert.ok(!verify("d", { a: 1 }, sign("d", { a: 1 }, k2.priv), k.pub));
  assert.ok(isPub(k.pub) && isPub(k2.pub) && isPub(generateEd25519Key().pub));
  assert.notEqual(keyId(k.pub), keyId(k2.pub));
});

test("an Ed25519 log key gives way to a hybrid one, once, with a transition entry signed by both", async () => {
  const dir = path.join(tmp, "migrate");
  fs.mkdirSync(dir, { recursive: true });
  const old = generateEd25519Key();
  fs.writeFileSync(path.join(dir, "log-key.json"), JSON.stringify(old));
  // an old entry, Ed25519-signed, already in the log
  const pubOld = generateEd25519Key();
  fs.writeFileSync(path.join(dir, "entries.jsonl"), JSON.stringify(seal({ kind: "verdict", content: "ab".repeat(32), malicious: false, note: "old", signer: pubOld.pub, time: 1 }, pubOld.priv)) + "\n");
  const n = new LogNode(dir, [], { powBits: 0 });
  assert.ok(n.key.pub.startsWith("pq1:"));
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, "log-key.ed25519.json"), "utf8")), old);
  assert.equal(n.entries.length, 2);
  const t = n.entries[1];
  assert.equal(t.body.kind, "transition");
  assert.ok(sigOk(t));
  // a second start changes nothing
  const again = new LogNode(dir, [], { powBits: 0 });
  assert.equal(again.key.pub, n.key.pub);
  assert.equal(again.entries.length, 2);
  // from now on Ed25519 signs nothing new
  const late = seal({ kind: "verdict", content: "cd".repeat(32), malicious: true, note: "late", signer: pubOld.pub, time: Date.now() }, pubOld.priv);
  assert.match(n.check(late) ?? "", /no longer taken/);
  const hy = generateKey();
  assert.equal(n.check(seal({ kind: "verdict", content: "cd".repeat(32), malicious: true, note: "new", signer: hy.pub, time: Date.now() }, hy.priv)), null);
});

test("clients count Ed25519 entries before the log's first hybrid one, and ignore them after it", async () => {
  const ed = generateEd25519Key();
  const hy = generateKey();
  const v = (signer: { pub: string; priv: string }, note: string, time = 1) => seal({ kind: "verdict", content: "ab".repeat(32), malicious: false, note, signer: signer.pub, time }, signer.priv);
  const root = generateEd25519Key();
  const rotate = seal({ kind: "key", op: "rotate", publisher: keyId(root.pub), seq: 1, prev: "00".repeat(32), key: hy.pub, signer: root.pub, time: LEGACY_ROTATE_UNTIL - 1 }, root.priv);
  const es: Envelope[] = [v(ed, "before"), v(hy, "first hybrid"), v(ed, "forged later"), rotate];
  const out = afterTransition(es);
  assert.deepEqual(out.map((e) => e.body.kind), ["verdict", "verdict", "ignored", "key"]);
  const lateRotate = seal({ ...(rotate.body as never), time: LEGACY_ROTATE_UNTIL + 1 }, root.priv);
  assert.equal(afterTransition([...es, lateRotate]).at(-1)!.body.kind, "ignored");
});

test("a migrated log serves its whole history to a client that holds the new key", async () => {
  const dir = path.join(tmp, "served");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "log-key.json"), JSON.stringify(generateEd25519Key()));
  const n = new LogNode(dir, [], { powBits: 0 });
  const s = await n.listen(0, "127.0.0.1", 0);
  servers.push(s);
  const h = new Home(fs.mkdtempSync(path.join(tmp, "home-")));
  const v = await syncLog(h, { url: `http://127.0.0.1:${(s.address() as AddressInfo).port}`, key: n.key.pub }, 3600);
  assert.ok(v.ok, v.why);
  assert.equal(v.entries.length, 1);
  assert.equal(v.entries[0].body.kind, "transition");
});

test("an Ed25519 publisher keeps its old releases, hands its root to a hybrid key, and publishes on", async () => {
  // a log from before the switch: an Ed25519 publisher with one release
  const dir = path.join(tmp, "publisher");
  fs.mkdirSync(path.join(dir, "blobs"), { recursive: true });
  fs.writeFileSync(path.join(dir, "log-key.json"), JSON.stringify(generateEd25519Key()));
  const root = generateEd25519Key();
  const signer = generateEd25519Key();
  const publisher = keyId(root.pub);
  const v1 = Buffer.from("#!/bin/sh\necho v1\n");
  fs.writeFileSync(path.join(dir, "blobs", crypto.createHash("sha256").update(v1).digest("hex")), v1);
  const g = seal({ kind: "key", publisher, seq: 0, op: "genesis", key: root.pub, signer: root.pub, prev: null, time: 1 }, root.priv);
  const add = seal({ kind: "key", publisher, seq: 1, op: "add", key: signer.pub, signer: root.pub, prev: entryHash(g), time: 2 }, root.priv);
  const p1 = seal({ kind: "publish", name: "old/tool", version: 1, content: crypto.createHash("sha256").update(v1).digest("hex"), size: v1.length, publisher, signer: signer.pub, prev: null, time: 3 }, signer.priv);
  fs.writeFileSync(path.join(dir, "entries.jsonl"), [g, add, p1].map((e) => JSON.stringify(e) + "\n").join(""));
  // the node switches; a client with its new key
  const n = new LogNode(dir, [], { powBits: 0 });
  const s = await n.listen(0, "127.0.0.1", 0);
  servers.push(s);
  const cfg = { logs: [{ url: `http://127.0.0.1:${(s.address() as AddressInfo).port}`, key: n.key.pub }], quorum: 1, max_age_s: 3600 };
  const h = new Home(fs.mkdtempSync(path.join(tmp, "home-")));
  h.setConfig(cfg);
  h.setTrust({ [publisher]: "old" });
  assert.deepEqual((await resolve(h, "old/tool")).verdict, { run: true }, "a release from before the switch still runs");
  // Ed25519 signs nothing new, but the root may hand itself to a hybrid key
  await assert.rejects(Pub.publish(cfg, publisher, signer, "old/tool", 2, Buffer.from("#!/bin/sh\necho v2\n")), /no longer taken/);
  const newRoot = generateKey();
  const newSigner = generateKey();
  await Pub.keyOp(cfg, publisher, root, "rotate", newRoot.pub);
  await Pub.keyOp(cfg, publisher, newRoot, "add", newSigner.pub);
  await Pub.publish(cfg, publisher, newSigner, "old/tool", 2, Buffer.from("#!/bin/sh\necho v2\n"));
  const r = await resolve(h, "old/tool");
  assert.deepEqual(r.verdict, { run: true }, r.notes.join("\n"));
  assert.equal((r.event!.body as { version: number }).version, 2);
  // the old root, now replaced, can do nothing more
  await assert.rejects(Pub.keyOp(cfg, publisher, root, "add", generateKey().pub));
});

test("the website's verifier agrees with the node: hybrid, either half forged, Ed25519, key ids", async () => {
  // @ts-expect-error plain JavaScript for browsers
  const V = await import("../site/verify.js");
  const k = generateKey();
  const sig = sign("sigcurl-event-v1", { a: 1 }, k.priv);
  assert.equal(await V.verify("sigcurl-event-v1", { a: 1 }, sig, k.pub), true);
  assert.equal(await V.verify("sigcurl-sth-v1", { a: 1 }, sig, k.pub), false);
  const p = PARAMS.pq1;
  const raw = Buffer.from(sig.slice(4), "base64url");
  const other = Buffer.from(sign("sigcurl-event-v1", { a: 1 }, generateKey().priv).slice(4), "base64url");
  const mixed = (m: Buffer, e: Buffer) => `pq1:${Buffer.concat([m, e]).toString("base64url")}`;
  assert.equal(await V.verify("sigcurl-event-v1", { a: 1 }, mixed(other.subarray(0, p.mldsaSig), raw.subarray(p.mldsaSig)), k.pub), false);
  assert.equal(await V.verify("sigcurl-event-v1", { a: 1 }, mixed(raw.subarray(0, p.mldsaSig), other.subarray(p.mldsaSig)), k.pub), false);
  const ed = generateEd25519Key();
  assert.equal(await V.verify("d", { a: 1 }, sign("d", { a: 1 }, ed.priv), ed.pub), true);
  assert.equal(await V.keyId(k.pub), keyId(k.pub));
  assert.equal(await V.keyId(ed.pub), keyId(ed.pub));
});

test("a node's witnesses under its old key still count as its own, if made before its switch", async () => {
  const { history, latestWitnesses } = await import("../src/witcurl.ts");
  const { signerNode } = await import("../src/client.ts");
  const old = generateEd25519Key();
  const now = generateKey();
  const since = 1_000_000;
  const logs = [{ url: "https://n.example", key: now.pub, old: [old.pub], since }];
  const url = "https://a.example/i.sh";
  const w = (k: { pub: string; priv: string }, time: number, content = "ab".repeat(32)) =>
    seal({ kind: "witness", origin: "https://a.example", url_hash: urlHash(url), content, size: 1, signer: k.pub, time }, k.priv);
  const es = [w(old, since - 3_600_000), w(old, since - 10), w(now, since + 10), w(old, since + 20, "cd".repeat(32))];
  assert.equal(signerNode(logs, old.pub, since - 1)?.key, now.pub);
  assert.equal(signerNode(logs, old.pub, since + 1), null, "an old key signs nothing after the switch");
  const obs = history([{ conf: logs[0], id: "x", ok: true, why: "", entries: es, leaves: [] }], url, logs);
  // the old witnesses settle the version as before; the late old-key one is not counted
  assert.deepEqual(obs.map((o) => [o.node === now.pub, o.time]), [[true, since - 3_600_000], [true, since - 10], [true, since + 10]]);
  const latest = latestWitnesses([{ conf: logs[0], ok: true, why: "", witnesses: es.slice(0, 2), verdicts: [], denied: [], watched: false } as never], logs);
  assert.deepEqual([...latest.keys()], [now.pub]);
});
