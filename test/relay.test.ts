// Peers pass on what they already witnessed, and never fetch because of it:
// a node's new witness goes into its peers' logs, and a node relays its
// peers' own signed answers to a page that can reach only it
import { test, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import type { AddressInfo } from "node:net";

import { generateKey } from "../src/crypto.ts";
import { seal, urlHash } from "../src/events.ts";
import { LogNode, type NodeOpts } from "../src/node.ts";
// @ts-expect-error plain JavaScript for browsers
import * as V from "../site/verify.js";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sigcurl-relay-"));
const servers: http.Server[] = [];
after(() => {
  for (const s of servers) s.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

let hits = 0; // every fetch of the site, by any node
async function startSite(): Promise<string> {
  const srv = http.createServer((req, res) => {
    hits++;
    res.end(`#!/bin/sh\necho ${req.url}\n`);
  });
  servers.push(srv);
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", ok));
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
}

let n = 0;
async function pair(o: Partial<NodeOpts> = {}): Promise<{ a: LogNode; b: LogNode; base: string }> {
  const opts = { allowPrivate: true, jitterMs: 0, powBits: 8, ...o };
  const a = new LogNode(path.join(tmp, `a${++n}`), [], opts);
  const b = new LogNode(path.join(tmp, `b${n}`), [], opts);
  const urls: string[] = [];
  for (const x of [a, b]) {
    const s = await x.listen(0, "127.0.0.1", 0, false);
    servers.push(s);
    urls.push(`http://127.0.0.1:${(s.address() as AddressInfo).port}`);
  }
  a.peers = [{ url: urls[1], key: b.key.pub }];
  b.peers = [{ url: urls[0], key: a.key.pub }];
  return { a, b, base: urls[0] };
}

const signedBy = (x: LogNode, hash: string) => (x.witnessed.get(hash) ?? []).map((i) => (x.entries[i].body as { signer: string }).signer);

async function until(f: () => boolean): Promise<void> {
  for (let i = 0; i < 100 && !f(); i++) await new Promise((ok) => setTimeout(ok, 20));
  assert.ok(f());
}

test("a node's new witness goes into its peers' logs, and the peers fetch nothing", async () => {
  const site = await startSite();
  const { a, b } = await pair();
  const url = `${site}/install.sh`;
  const hash = urlHash(url);
  hits = 0;
  await a.witness(url);
  await until(() => signedBy(b, hash).includes(a.key.pub));
  assert.equal(hits, 1, "only the asked node fetched");
  assert.deepEqual(signedBy(b, hash), [a.key.pub]);
  // asked again within the window: the logged witness, nothing new to pass on
  await a.witness(url);
  await new Promise((ok) => setTimeout(ok, 100));
  assert.equal(b.witnessed.get(hash)?.length, 1);
});

test("a witness from a node that is not a peer is refused", async () => {
  const { b } = await pair();
  const stranger = generateKey();
  const w = seal({ kind: "witness", origin: "https://example.com", url_hash: "ab".repeat(32), content: "cd".repeat(32), size: 1, signer: stranger.pub, time: Date.now() } as never, stranger.priv);
  assert.throws(() => b.submit(w), /unknown node/);
});

test("a node relays its peers' own signed answers; the page checks them against the peer's key; nobody fetches", async () => {
  const site = await startSite();
  const { a, b, base } = await pair();
  const url = `${site}/relayed.sh`;
  const hash = urlHash(url);
  await b.witness(url); // b saw it before: its testimony exists
  hits = 0;
  const r = await fetch(`${base}/v1/info/peers?hash=${hash}&since=0`, { headers: { origin: "https://example.github.io" } });
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("access-control-allow-origin"), "*");
  const { answers } = (await r.json()) as { answers: { node: string; url: unknown; alarms: unknown }[] };
  assert.equal(answers.length, 1);
  assert.equal(answers[0].node, b.key.pub);
  const c = await V.checkUrlAnswer(answers[0].url, b.key.pub, hash);
  assert.deepEqual(c.witnesses.map((w: { body: { signer: string } }) => w.body.signer), [b.key.pub]);
  await V.checkAlarmsAnswer(answers[0].alarms, b.key.pub);
  assert.equal(hits, 0, "a relayed question makes no node fetch");
  assert.equal(signedBy(a, hash).length, 1, "a holds b's pushed witness, and made none of its own");
  // a relay that changed the answer is caught
  const forged = structuredClone(answers[0].url) as { answer: { watched: boolean } };
  forged.answer.watched = !forged.answer.watched;
  await assert.rejects(V.checkUrlAnswer(forged, b.key.pub, hash));
  // nor does it pass for another node's answer
  await assert.rejects(V.checkUrlAnswer(answers[0].url, a.key.pub, hash));
});

test("relayed questions are kept a minute and capped for all askers together", async () => {
  const { a, b, base } = await pair({ limitScale: 2 / 120 }); // two relays a minute
  let asked = 0;
  const route = b.handler();
  // count what reaches b
  const s = http.createServer((req, res) => {
    if (req.url?.startsWith("/v1/info/url")) asked++;
    route(req, res);
  });
  servers.push(s);
  await new Promise<void>((ok) => s.listen(0, "127.0.0.1", ok));
  a.peers = [{ url: `http://127.0.0.1:${(s.address() as AddressInfo).port}`, key: b.key.pub }];
  const ask = async (h: string) => ((await (await fetch(`${base}/v1/info/peers?hash=${h}`)).json()) as { answers: { error?: string }[] }).answers[0];
  const h1 = "11".repeat(32);
  assert.equal((await ask(h1)).error, undefined);
  assert.equal((await ask(h1)).error, undefined); // from the cache
  assert.equal(asked, 1);
  assert.equal((await ask("22".repeat(32))).error, undefined);
  assert.match((await ask("33".repeat(32))).error ?? "", /few questions a minute/);
  assert.equal(asked, 2);
});
