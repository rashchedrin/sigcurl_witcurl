// End to end: three log nodes, a publisher, a client, and the attacks the
// design is meant to stop.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import { generateKey, keyId, sha256hex } from "../src/crypto.ts";
import { Home, resolve, type Config, type Lock } from "../src/client.ts";
import { seal, type PublishBody } from "../src/events.ts";
import { LogNode } from "../src/node.ts";
import * as Pub from "../src/publisher.ts";
import { mark, rate, setModerators } from "../src/moderation.ts";
import { bwrapArgs } from "../src/sandbox.ts";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sigcurl-test-"));
// cheap proof of work and roomy rate limits: these tests are not about abuse
const TEST_OPTS = { powBits: 8, limitScale: 1000 };
const nodes: LogNode[] = [];
const servers: Server[] = [];
let cfg: Config;
const root = generateKey();
const signer = generateKey();
const publisher = keyId(root.pub);
const SCRIPT_V1 = Buffer.from("#!/bin/sh\necho hello v1 \"$@\"\n");
const SCRIPT_V2 = Buffer.from("#!/bin/sh\necho hello v2\n");

async function serve(n: LogNode): Promise<string> {
  const s = await n.listen(0, "127.0.0.1", 0);
  servers.push(s);
  return `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
}

function home(conf: Partial<Config> = {}, trust = true): Home {
  const h = new Home(fs.mkdtempSync(path.join(tmp, "home-")));
  h.setConfig({ ...cfg, ...conf });
  if (trust) h.setTrust({ [publisher]: "test" });
  return h;
}

before(async () => {
  for (let i = 0; i < 3; i++) nodes.push(new LogNode(path.join(tmp, `log${i}`), [], TEST_OPTS));
  const urls = [];
  for (const n of nodes) urls.push(await serve(n));
  nodes.forEach((n, i) => (n.peers = nodes.map((m, j) => ({ url: urls[j], key: m.key.pub })).filter((_, j) => j !== i)));
  cfg = { logs: nodes.map((n, i) => ({ url: urls[i], key: n.key.pub })), quorum: 2, max_age_s: 3600 };
  await Pub.genesis(cfg, root);
  await Pub.keyOp(cfg, publisher, root, "add", signer.pub);
  await Pub.publish(cfg, publisher, signer, "hello", 1, SCRIPT_V1);
});

after(() => {
  for (const s of servers) s.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("a published script verifies and its bytes come back", async () => {
  const r = await resolve(home(), "hello");
  assert.deepEqual(r.verdict, { run: true }, r.notes.join("\n"));
  assert.ok(r.blob!.equals(SCRIPT_V1));
});

test("an untrusted publisher is refused", async () => {
  const r = await resolve(home({}, false), "hello");
  assert.equal(r.verdict.run, false);
  assert.equal(r.verdict.run === false && r.verdict.code, 4);
});

test("the logs refuse a lower version, a name takeover and a bad signature", async () => {
  const b = (await resolve(home(), "hello")).event!.body as PublishBody;
  await assert.rejects(Pub.publish(cfg, publisher, signer, "hello", 1, SCRIPT_V2), /not above/);
  const thief = generateKey();
  await Pub.genesis(cfg, thief);
  await assert.rejects(Pub.publish(cfg, keyId(thief.pub), thief, "hello", 99, SCRIPT_V2), /another publisher/);
  const forged = seal({ ...b, version: 50 }, signer.priv);
  // one character changed inside the signature (past its "pq1:" prefix)
  forged.sig = forged.sig.slice(0, 100) + (forged.sig[100] === "A" ? "B" : "A") + forged.sig.slice(101);
  await assert.rejects(Pub.submitAll(cfg, forged), /bad signature/);
});

test("a lockfile pins content and refuses rollback", async () => {
  const h = home();
  const r1 = await resolve(h, "hello");
  const b1 = r1.event!.body as PublishBody;
  const lock: Lock = { packages: { hello: { publisher, version: 1, content: b1.content, event: r1.hash! } } };
  assert.equal((await resolve(h, "hello", { lock })).verdict.run, true);
  // same version, other bytes in the lock: refused
  const wrong: Lock = { packages: { hello: { ...lock.packages.hello, content: sha256hex("x") } } };
  const r2 = await resolve(h, "hello", { lock: wrong });
  assert.equal(r2.verdict.run === false && r2.verdict.code, 8);
  // pinned at v5: v1 is a rollback
  const ahead: Lock = { packages: { hello: { ...lock.packages.hello, version: 5 } } };
  const r3 = await resolve(h, "hello", { lock: ahead });
  assert.equal(r3.verdict.run === false && r3.verdict.code, 9);
});

test("bytes that do not match the hash are never used", async () => {
  await Pub.publish(cfg, publisher, signer, "tamper", 1, SCRIPT_V1);
  const content = sha256hex(SCRIPT_V1);
  // one mirror serves evil bytes: the client takes another
  fs.writeFileSync(path.join(nodes[0].dir, "blobs", content), "rm -rf ~\n");
  const r = await resolve(home(), "tamper");
  assert.equal(r.verdict.run, true);
  assert.ok(r.blob!.equals(SCRIPT_V1));
  // every mirror does: refused
  for (const n of nodes) fs.writeFileSync(path.join(n.dir, "blobs", content), "rm -rf ~\n");
  const r2 = await resolve(home(), "tamper");
  assert.equal(r2.verdict.run === false && r2.verdict.code, 6);
  for (const n of nodes) fs.writeFileSync(path.join(n.dir, "blobs", content), SCRIPT_V1);
});

test("a revoked key's releases stop verifying", async () => {
  const k = generateKey();
  await Pub.keyOp(cfg, publisher, root, "add", k.pub);
  await Pub.publish(cfg, publisher, k, "stolen", 1, SCRIPT_V1);
  assert.equal((await resolve(home(), "stolen")).verdict.run, true);
  await Pub.keyOp(cfg, publisher, root, "revoke", k.pub);
  const r = await resolve(home(), "stolen");
  assert.equal(r.verdict.run === false && r.verdict.code, 5);
  // and the logs refuse new events signed by it
  await assert.rejects(Pub.publish(cfg, publisher, k, "stolen", 2, SCRIPT_V2), /not active/);
  // re-adding a revoked key does not bring it back
  await Pub.keyOp(cfg, publisher, root, "add", k.pub);
  assert.equal((await resolve(home(), "stolen")).verdict.run, false);
});

test("a rotated root can still manage keys; the old root cannot", async () => {
  const root2 = generateKey();
  const pubr = generateKey();
  await Pub.genesis(cfg, pubr);
  const id = keyId(pubr.pub);
  await Pub.keyOp(cfg, id, pubr, "rotate", root2.pub);
  await assert.rejects(Pub.keyOp(cfg, id, pubr, "add", generateKey().pub), /current root/);
  const s = generateKey();
  await Pub.keyOp(cfg, id, root2, "add", s.pub);
  await Pub.publish(cfg, id, s, "rotated", 1, SCRIPT_V1);
  const h = home();
  h.setTrust({ [id]: "r" });
  assert.equal((await resolve(h, "rotated")).verdict.run, true);
});

test("a frozen log is outvoted; too many frozen logs refuse", async () => {
  const later = Date.now() + 2 * 3600_000;
  const r = await resolve(home(), "hello", { now: later });
  assert.equal(r.verdict.run, false); // every head is now 2h old
  nodes[0].now = () => later;
  nodes[0].head = null;
  const r2 = await resolve(home({ max_age_s: 3600 }), "hello", { now: later });
  assert.equal(r2.verdict.run === false && r2.verdict.code, 3, r2.notes.join("\n"));
  nodes[0].now = Date.now;
  nodes[0].head = null;
});

test("a log withholding a newer release cannot force the older one", async () => {
  // publish v2 to logs 1 and 2 only: log 0 is "frozen" at v1
  const one = { ...cfg, logs: cfg.logs.slice(1) };
  await Pub.publish(one, publisher, signer, "hello", 2, SCRIPT_V2);
  const r = await resolve(home(), "hello");
  assert.equal(r.verdict.run, true);
  assert.equal((r.event!.body as PublishBody).version, 2);
  // with quorum 3, neither v2 (2 logs) nor the stale v1 is taken
  const r3 = await resolve(home({ quorum: 3 }), "hello");
  assert.equal(r3.verdict.run, false);
});

test("a log that shows two histories is caught", async () => {
  // fork log 2: same key, a copy of its history, then a different entry
  const forkDir = path.join(tmp, "fork");
  fs.cpSync(nodes[2].dir, forkDir, { recursive: true });
  const fork = new LogNode(forkDir, [], TEST_OPTS);
  const forkUrl = await serve(fork);
  await Pub.publish({ ...cfg, logs: [{ url: forkUrl, key: fork.key.pub }], quorum: 1 }, publisher, signer, "hello", 3, SCRIPT_V2);
  await Pub.publish({ ...cfg, logs: [cfg.logs[2]], quorum: 1 }, publisher, signer, "hello", 3, SCRIPT_V1);
  // a client that saw the fork, then the honest log: same size, other root
  const h = home({ logs: [{ url: forkUrl, key: fork.key.pub }], quorum: 1 });
  assert.equal((await resolve(h, "hello")).verdict.run, true);
  h.setConfig({ ...h.config(), logs: [cfg.logs[2]] });
  const r = await resolve(h, "hello");
  assert.equal(r.verdict.run, false);
  assert.match(r.notes.join("\n"), /equivocation|not consistent/);
  // a fresh client of the honest logs, with a node that gossiped the fork's head
  await nodes[0].ingest(fork.sth());
  const r2 = await resolve(home(), "hello");
  assert.equal(r2.verdict.run, false, r2.notes.join("\n"));
  assert.equal(r2.checks.fresh, false);
  assert.match(r2.notes.join("\n"), /equivocates/);
  nodes[0].seen.delete(fork.id);
  nodes[0].equivocations = [];
});

test("the sandbox has no network, no home, and a read-only /usr", () => {
  const work = fs.mkdtempSync(path.join(tmp, "work-"));
  fs.writeFileSync(path.join(work, "s"), [
    "(exec 3<>/dev/tcp/1.1.1.1/80) 2>/dev/null && echo NET",
    "touch /usr/x 2>/dev/null && echo USRW",
    `ls ${os.homedir()} 2>/dev/null && echo HOME`,
    "echo ok > /work/out && echo WORK",
  ].join("\n"));
  const r = spawnSync("bwrap", bwrapArgs(work, "s", [], { shell: "/bin/bash" }), { encoding: "utf8" });
  assert.equal(r.stdout.trim(), "WORK", r.stderr);
});

test("namespaced names and sha256 pins resolve", async () => {
  await Pub.publish(cfg, publisher, signer, "acme/install", 1, SCRIPT_V1);
  await Pub.publish(cfg, publisher, signer, "acme/install", 2, SCRIPT_V2);
  const r = await resolve(home(), "acme/install", { content: sha256hex(SCRIPT_V1) });
  assert.equal(r.verdict.run, true, r.notes.join("\n"));
  assert.equal((r.event!.body as PublishBody).version, 1);
  const latest = await resolve(home(), "acme/install");
  assert.equal((latest.event!.body as PublishBody).version, 2);
});

test("a publisher can withdraw one release for good", async () => {
  await Pub.publish(cfg, publisher, signer, "wd", 1, SCRIPT_V1);
  await Pub.publish(cfg, publisher, signer, "wd", 2, SCRIPT_V2);
  const r0 = await resolve(home(), "wd");
  const lock: Lock = { packages: { wd: { publisher, version: 2, content: sha256hex(SCRIPT_V2), event: r0.hash! } } };
  await Pub.withdraw(cfg, publisher, signer, "wd", 2, "broken installer");
  // latest skips it
  const r = await resolve(home(), "wd");
  assert.equal(r.verdict.run, true, r.notes.join("\n"));
  assert.equal((r.event!.body as PublishBody).version, 1);
  // asking for it by version is refused
  const r2 = await resolve(home(), "wd", { version: 2 });
  assert.equal(r2.verdict.run === false && r2.verdict.code, 10);
  // pinned at the withdrawn v2: v1 is still a rollback, so nothing runs
  const r3 = await resolve(home(), "wd", { lock });
  assert.equal(r3.verdict.run === false && r3.verdict.code, 9);
  // nobody else can withdraw it, and a withdrawal needs a real release
  const thief = generateKey();
  await assert.rejects(Pub.withdraw(cfg, publisher, thief, "wd", 1, "x"), /not active/);
  await assert.rejects(Pub.withdraw(cfg, publisher, signer, "wd", 7, "x"), /no release/);
});

test("sigcurl counts moderators too: a trusted malicious mark blocks a signed release", async () => {
  await Pub.publish(cfg, publisher, signer, "modded", 1, SCRIPT_V1);
  const h = home();
  const mod = generateKey();
  await mark(h, mod, sha256hex(SCRIPT_V1), true, "backdoor in v1");
  const r = await resolve(h, "modded");
  assert.equal(r.verdict.run, true, r.notes.join("\n"));
  assert.equal(r.marks.length, 1);
  setModerators(h, { [mod.pub]: "lab" });
  const r2 = await resolve(h, "modded");
  assert.equal(r2.verdict.run === false && r2.verdict.code, 11);
  // reputation: a newcomer vouched for by a trusted moderator counts with --min-reputation
  const h2 = home();
  const lab = generateKey();
  setModerators(h2, { [lab.pub]: "lab" });
  await rate(h2, lab, mod.pub, 1);
  assert.equal((await resolve(h2, "modded")).verdict.run, true);
  assert.equal((await resolve(h2, "modded", { minReputation: 1 })).verdict.run, false);
});

test("a moderator can change their verdict: the latest one counts, the history stays", async () => {
  await Pub.publish(cfg, publisher, signer, "remod", 1, SCRIPT_V2);
  const h = home();
  const mod = generateKey();
  setModerators(h, { [mod.pub]: "lab" });
  await mark(h, mod, sha256hex(SCRIPT_V2), true, "looked bad");
  assert.equal((await resolve(h, "remod")).verdict.run, false);
  await new Promise((ok) => setTimeout(ok, 5));
  await mark(h, mod, sha256hex(SCRIPT_V2), false, "false alarm, retracted");
  const r = await resolve(h, "remod");
  assert.equal(r.verdict.run, true, r.notes.join("\n"));
  assert.equal(r.marks.length, 2);
  assert.deepEqual(r.marks.map((m) => m.current).sort(), [false, true]);
});
