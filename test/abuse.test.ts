// Abuse and failure: storage abuse, floods against a node, a node used
// against others, spam, and hostile responses.

import { test, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import type { AddressInfo } from "node:net";

import { generateKey, keyId, sha256hex } from "../src/crypto.ts";
import { readCapped } from "../src/client.ts";
import { seal, shapeError, urlHash, type KeyBody, type PublishBody, type WitnessBody } from "../src/events.ts";
import { Limiter } from "../src/limits.ts";
import { clientAddress, isShellText, LogNode } from "../src/node.ts";
import { solve } from "../src/pow.ts";
import { guardedGet, pipedUrls, registrable, WitnessDesk, HOST_PER_HOUR, IP_PER_HOUR, MAX_PAGE } from "../src/witness.ts";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "abuse-test-"));
const servers: http.Server[] = [];
after(() => {
  for (const s of servers) s.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

let n = 0;
function node(opts = {}): LogNode {
  return new LogNode(path.join(tmp, `n${n++}`), [], { powBits: 8, limitScale: 1000, jitterMs: 0, ...opts });
}

// a publisher with a genesis and a signing key on node x
function publisherOn(x: LogNode) {
  const root = generateKey();
  const id = keyId(root.pub);
  const g: KeyBody = { kind: "key", publisher: id, seq: 0, op: "genesis", key: root.pub, signer: root.pub, prev: null, time: 1 };
  x.submit(solve(seal(g, root.priv), x.opts.powBits));
  return { root, id };
}

function release(x: LogNode, p: { root: ReturnType<typeof generateKey>; id: string }, name: string, version: number, data: Buffer, prev: string | null = null) {
  const b: PublishBody = { kind: "publish", name, version, content: sha256hex(data), size: data.length, publisher: p.id, signer: p.root.pub, prev, time: 1 };
  return x.submit(seal(b, p.root.priv));
}

async function serve(x: LogNode): Promise<string> {
  const s = await x.listen(0, "127.0.0.1", 0);
  servers.push(s);
  return `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
}

test("a node serves a blob only once a logged event names it, and only as a download", async () => {
  const x = node();
  const url = await serve(x);
  const data = Buffer.from("<html><script>alert(1)</script></html>");
  const h = sha256hex(data);
  x.putBlob(h, data);
  assert.equal((await fetch(`${url}/v1/blob/${h}`)).status, 404); // not a free file host
  const p = publisherOn(x);
  release(x, p, "page", 1, data);
  const r = await fetch(`${url}/v1/blob/${h}`);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("content-type"), "application/octet-stream");
  assert.match(r.headers.get("content-disposition") ?? "", /^attachment/);
  assert.equal(r.headers.get("x-content-type-options"), "nosniff");
  assert.match(r.headers.get("content-security-policy") ?? "", /sandbox/);
});

test("uploads nobody publishes are deleted after an hour; published ones stay", () => {
  const x = node();
  let t = 1_000_000;
  x.now = () => t;
  const orphan = Buffer.from("stash");
  const kept = Buffer.from("#!/bin/sh\necho ok\n");
  x.putBlob(sha256hex(orphan), orphan);
  x.putBlob(sha256hex(kept), kept);
  release(x, publisherOn(x), "kept", 1, kept);
  t += 2 * 3600_000;
  assert.deepEqual(x.gc(), [sha256hex(orphan)]);
  assert.ok(!fs.existsSync(x.blobPath(sha256hex(orphan))));
  assert.ok(fs.existsSync(x.blobPath(sha256hex(kept))));
});

test("an operator's archive: text scripts only, never served, kept only for the operator's moderators", async () => {
  const chosen = generateKey();
  const stranger = generateKey();
  const x = node({ keepEvidence: true, archiveModerators: new Set([chosen.pub]), allowPrivate: true });
  let t = 5_000;
  x.now = () => t;
  const a = Buffer.from("#!/bin/sh\necho a\n");
  const b = Buffer.from("#!/bin/sh\necho b\n");
  const c = Buffer.from("#!/bin/sh\necho c\n");
  for (const d of [a, b, c]) {
    x.putBlob(sha256hex(d), d);
    x.submit(seal({ kind: "witness", origin: "https://x.example", url_hash: urlHash("https://x.example/i.sh"), content: sha256hex(d), size: d.length, signer: x.key.pub, time: t } as WitnessBody, x.key.priv));
  }
  const verdict = (k: typeof chosen, d: Buffer) =>
    x.submit(solve(seal({ kind: "verdict", content: sha256hex(d), malicious: true, note: "", signer: k.pub, time: t }, k.priv), 8));
  verdict(chosen, b);
  verdict(stranger, c); // an anonymous moderator cannot make this node keep anything
  assert.ok(!x.servable(sha256hex(a)));
  t += 91 * 24 * 3600_000;
  assert.deepEqual(x.gc().sort(), [sha256hex(a), sha256hex(c)].sort());
  assert.ok(fs.existsSync(x.blobPath(sha256hex(b))));
});

test("the archive takes only small text shell scripts", () => {
  assert.ok(isShellText(Buffer.from("#!/bin/bash\nset -e\n"), 1000));
  assert.ok(!isShellText(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 1, 2]), 1000)); // a PNG
  assert.ok(!isShellText(Buffer.from("#!/bin/sh\n" + "x".repeat(2000)), 1000));
  assert.ok(!isShellText(Buffer.from("just some words about a picture"), 1000));
});

test("size caps, the disk quota and the per-publisher quota hold", () => {
  const x = node({ maxBlob: 1000, diskQuota: 2500, publisherQuota: 1500 });
  const big = Buffer.alloc(1001, 1);
  assert.throws(() => x.putBlob(sha256hex(big), big), /too large/);
  const a = Buffer.alloc(900, 2);
  const b = Buffer.alloc(900, 3);
  const c = Buffer.alloc(900, 4);
  x.putBlob(sha256hex(a), a);
  x.putBlob(sha256hex(b), b);
  assert.throws(() => x.putBlob(sha256hex(c), c), /storage is full/);
  const p = publisherOn(x);
  const r1 = release(x, p, "q", 1, a);
  assert.throws(() => release(x, p, "q", 2, b, r1.hash), /quota/);
});

test("a takedown removes the bytes for good, in public, and survives a restart", async () => {
  const x = node();
  const url = await serve(x);
  const data = Buffer.from("illegal bytes");
  const h = sha256hex(data);
  x.putBlob(h, data);
  const p = publisherOn(x);
  release(x, p, "bad", 1, data);
  const td = x.takedown(h, "court order 123");
  assert.ok(!fs.existsSync(x.blobPath(h)));
  const r = await fetch(`${url}/v1/blob/${h}`);
  assert.equal(r.status, 404);
  assert.match(((await r.json()) as { error: string }).error, /taken down/);
  assert.throws(() => x.putBlob(h, data), /taken down/);
  // the history is intact: the release and the takedown are both logged
  assert.ok(x.entries.some((e) => e.body.kind === "publish" && e.body.content === h));
  assert.ok(x.entries.some((e) => e.sig === td.sig));
  const again = new LogNode(x.dir, [], { powBits: 8 });
  assert.ok(again.taken.has(h));
  assert.throws(() => again.putBlob(h, data), /taken down/);
  // only the node's own key (or a peer's) can take bytes down
  const stranger = generateKey();
  assert.throws(() => x.submit(seal({ kind: "takedown", content: h, reason: "x", signer: stranger.pub, time: 1 }, stranger.priv)), /unknown node/);
});

test("free-to-make entries need proof of work", () => {
  const x = node({ powBits: 12 });
  const root = generateKey();
  const g: KeyBody = { kind: "key", publisher: keyId(root.pub), seq: 0, op: "genesis", key: root.pub, signer: root.pub, prev: null, time: 1 };
  assert.throws(() => x.submit(seal(g, root.priv)), /proof of work/);
  x.submit(solve(seal(g, root.priv), 12));
  const mod = generateKey();
  const v = seal({ kind: "verdict", content: "a".repeat(64), malicious: true, note: "", signer: mod.pub, time: 1 }, mod.priv);
  assert.throws(() => x.submit(v), /proof of work/);
  assert.throws(() => x.submit(solve(v, 4)), /proof of work/);
});

test("envelopes cannot smuggle extra fields", () => {
  const k = generateKey();
  const e = { ...seal({ kind: "rating", moderator: k.pub, score: 1, signer: k.pub, time: 1 }, k.priv), blob: "x".repeat(5000) };
  assert.match(shapeError(e) ?? "", /unknown envelope field/);
});

test("one client cannot flood a node: writes are capped per minute", async () => {
  const x = new LogNode(path.join(tmp, "flood"), [], { powBits: 8 });
  const url = await serve(x);
  const codes: number[] = [];
  for (let i = 0; i < 65; i++) codes.push((await fetch(`${url}/v1/submit`, { method: "POST", body: "{}" })).status);
  assert.equal(codes.filter((c) => c === 429).length, 5);
  // reads are a separate, larger budget
  assert.equal((await fetch(`${url}/v1/sth`)).status, 200);
});

test("the limiter admits exactly its budget per window", () => {
  const l = new Limiter();
  let t = 0;
  l.now = () => t;
  const lim = { budget: 7, windowMs: 1000 };
  assert.equal(Array.from({ length: 50 }, () => l.take("k", lim)).filter(Boolean).length, 7);
  t = 1000;
  assert.equal(l.take("k", lim), true);
});

test("redirects to another host are charged to that host's budget; endorsement pages must stay put", async () => {
  let victimHits = 0;
  const victim = http.createServer((_, res) => {
    victimHits++;
    res.end("#!/bin/sh\necho from the release host\n");
  });
  servers.push(victim);
  await new Promise<void>((ok) => victim.listen(0, "localhost", () => ok()));
  const victimBase = `http://localhost:${(victim.address() as AddressInfo).port}`;
  const site = http.createServer((req, res) => {
    const u = new URL(req.url ?? "/", "http://x");
    if (u.pathname === "/") return void res.end(Array.from({ length: 40 }, (_, i) => `curl -fsSL ${base}/s${i}.sh | sh`).join("\n") + `\ncurl ${base}/away.sh | sh\n`);
    if (u.pathname === "/away.sh") return void res.writeHead(302, { location: `${victimBase}/install.sh` }).end();
    res.end("#!/bin/sh\necho hi\n");
  });
  servers.push(site);
  await new Promise<void>((ok) => site.listen(0, "127.0.0.1", () => ok()));
  const base = `http://127.0.0.1:${(site.address() as AddressInfo).port}`;
  // a page used for endorsement may not redirect away
  await assert.rejects(guardedGet(`${base}/away.sh`, { allowPrivate: true, sameHost: true }), /another host/);
  const desk = new WitnessDesk(true, {}, 0);
  // a script redirecting to a release host is fetched, and that host is charged
  const got = await desk.fetch(`${base}/away.sh`);
  assert.match(got.body.toString(), /release host/);
  assert.equal(victimHits, 1);
  let failed = 0;
  for (let i = 0; i < 40; i++) {
    try {
      await desk.fetch(`${base}/s${i}.sh`);
    } catch (err) {
      assert.match((err as Error).message, /rate limit/);
      failed++;
    }
  }
  // the site's own budget: away.sh, then scripts up to HOST_PER_HOUR
  assert.equal(40 - failed, HOST_PER_HOUR - 1);
});

test("many names for one address share its budget", async () => {
  // two hosts (two ports) on one address: each has its own host budget,
  // but together they get one address budget
  const sites: string[] = [];
  for (let k = 0; k < 2; k++) {
    const site = http.createServer((req, res) => {
      const me = `http://127.0.0.1:${(site.address() as AddressInfo).port}`;
      if (req.url === "/") return void res.end(Array.from({ length: 25 }, (_, i) => `curl -fsSL ${me}/s${i}.sh | sh`).join("\n"));
      res.end("#!/bin/sh\necho hi\n");
    });
    servers.push(site);
    await new Promise<void>((ok) => site.listen(0, "127.0.0.1", () => ok()));
    sites.push(`http://127.0.0.1:${(site.address() as AddressInfo).port}`);
  }
  const desk = new WitnessDesk(true, {}, 0);
  let ok = 0;
  let last = "";
  for (const b of sites) {
    for (let i = 0; i < 25; i++) {
      try {
        await desk.fetch(`${b}/s${i}.sh`);
        ok++;
      } catch (err) {
        last = (err as Error).message;
      }
    }
  }
  // scripts until the address is spent
  assert.equal(ok, IP_PER_HOUR);
  assert.match(last, /rate limit for (address )?127\.0\.0\.1/);
});

test("registrable domains, approximately", () => {
  assert.equal(registrable("a.b.example.com"), "example.com");
  assert.equal(registrable("x.y.example.co.uk"), "example.co.uk");
  assert.equal(registrable("me.github.io"), "me.github.io");
  assert.equal(registrable("1-2-3-4.sslip.io"), "sslip.io");
  assert.equal(registrable("a1.evil.com:8443"), "evil.com");
  assert.equal(registrable("127.0.0.1:80"), "127.0.0.1");
  assert.equal(registrable("[::1]:443"), "::1");
});

test("an endorsement page is read only up to MAX_PAGE", async () => {
  const url = "https://get.example.com/install.sh";
  const site = http.createServer((req, res) => {
    const line = `<pre>curl -fsSL ${url} | sh</pre>`;
    const pad = "<div>" + "x".repeat(1 << 20) + "</div>";
    if (req.url === "/missing") return void res.writeHead(404).end(pad + pad);
    res.end(req.url === "/early" ? line + pad + pad : pad + pad + line);
  });
  servers.push(site);
  await new Promise<void>((ok) => site.listen(0, "127.0.0.1", () => ok()));
  const base = `http://127.0.0.1:${(site.address() as AddressInfo).port}`;
  const early = await guardedGet(`${base}/early`, { allowPrivate: true, max: MAX_PAGE, truncate: true });
  assert.equal(early.body.length, MAX_PAGE);
  assert.deepEqual(pipedUrls(early.body.toString()), [url]);
  const late = await guardedGet(`${base}/late`, { allowPrivate: true, max: MAX_PAGE, truncate: true });
  assert.deepEqual(pipedUrls(late.body.toString()), []);
  // cut short, a status other than 200 still fails
  await assert.rejects(guardedGet(`${base}/missing`, { allowPrivate: true, max: MAX_PAGE, truncate: true }), /HTTP 404/);
});

test("hostile responses cannot make the client buffer without bound", async () => {
  const s = http.createServer((_, res) => res.end(Buffer.alloc(2 << 20)));
  servers.push(s);
  await new Promise<void>((ok) => s.listen(0, "127.0.0.1", () => ok()));
  const r = await fetch(`http://127.0.0.1:${(s.address() as AddressInfo).port}/`);
  await assert.rejects(readCapped(r, 1 << 20), /too large/);
});

test("behind a trusted proxy, limits are kept per real client", () => {
  const req = (remote: string, headers: Record<string, string>) => ({ socket: { remoteAddress: remote }, headers }) as unknown as http.IncomingMessage;
  assert.equal(clientAddress(req("127.0.0.1", { "x-forwarded-for": "6.6.6.6, 1.2.3.4" }), "loopback"), "1.2.3.4");
  assert.equal(clientAddress(req("127.0.0.1", { "x-forwarded-for": "1.2.3.4" }), false), "127.0.0.1");
  // a client on the internet cannot pick its own address
  assert.equal(clientAddress(req("9.9.9.9", { "x-forwarded-for": "1.2.3.4" }), "loopback"), "9.9.9.9");
  // behind Caddy, a forged Fly header counts for nothing
  assert.equal(clientAddress(req("127.0.0.1", { "fly-client-ip": "5.5.5.5", "x-forwarded-for": "1.2.3.4" }), "loopback"), "1.2.3.4");
  assert.equal(clientAddress(req("172.16.0.2", { "fly-client-ip": "5.5.5.5" }), "fly"), "5.5.5.5");
});
