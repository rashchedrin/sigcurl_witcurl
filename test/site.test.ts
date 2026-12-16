// The website checks what nodes say with its own code (site/verify.js,
// site/pow-worker.js): it must agree with the node and the CLI byte for byte
import { test, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import type { AddressInfo } from "node:net";

import { LogNode } from "../src/node.ts";
import { urlHash } from "../src/events.ts";
import { witnessPrefix } from "../src/pow.ts";
// @ts-expect-error plain JavaScript for browsers
import * as V from "../site/verify.js";
// @ts-expect-error plain JavaScript for browsers
import { solve } from "../site/pow-worker.js";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sigcurl-site-"));
const servers: http.Server[] = [];
after(() => {
  for (const s of servers) s.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("the page verifies a node's url and alarms answers, refuses tampered ones, and its proof of work is accepted", async () => {
  const site = http.createServer((_, res) => res.end("#!/bin/sh\necho hi\n"));
  await new Promise<void>((ok) => site.listen(0, "127.0.0.1", ok));
  servers.push(site);
  const url = `http://127.0.0.1:${(site.address() as AddressInfo).port}/install.sh`;
  const node = new LogNode(path.join(tmp, "n"), [], { allowPrivate: true, jitterMs: 0, watchPowBits: 12 });
  const s = await node.listen(0, "127.0.0.1", 0, false);
  servers.push(s);
  const base = `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  const key = node.key.pub;
  const hash = await V.urlHash(url);
  assert.equal(hash, urlHash(url));

  // a witness request paid with the page's proof of work
  const minute = Math.floor(Date.now() / 60_000);
  const nonce = solve(witnessPrefix(key, "watch", hash, minute), 12);
  const r = await fetch(`${base}/v1/witness`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url, tier: "watch", pow: { minute, nonce } }) });
  const j = await r.json();
  assert.equal(r.status, 200, j.error);
  await V.checkWitness(j.witness, key, hash);

  const answer = await (await fetch(`${base}/v1/info/url?hash=${hash}&since=0`)).json();
  const c = await V.checkUrlAnswer(answer, key, hash);
  assert.equal(c.witnesses.length, 1);
  assert.equal(c.answer.watched, true);
  const alarms = await (await fetch(`${base}/v1/info/alarms?hash=${hash}&all=1`)).json();
  assert.ok(Array.isArray((await V.checkAlarmsAnswer(alarms, key)).alarms));
  assert.equal(await V.sthOk(answer.sth, key), true);

  // tampering: another key, another answer, another entry, another url
  await assert.rejects(V.checkUrlAnswer(answer, "00".repeat(32), hash));
  await assert.rejects(V.checkUrlAnswer({ ...answer, answer: { ...answer.answer, watched: false } }, key, hash));
  const e = structuredClone(answer);
  e.entries[0].entry.body.content = "00".repeat(32);
  await assert.rejects(V.checkUrlAnswer(e, key, hash));
  await assert.rejects(V.checkUrlAnswer(answer, key, "11".repeat(32)));
  await assert.rejects(V.checkAlarmsAnswer({ ...alarms, sig: "00".repeat(64) }, key));
});

test("the page's URL rules are the node's", async () => {
  for (const u of ["https://sh.rustup.rs", "https://a.example/x?y=1", "https://u:p@a.example/", "ftp://a.example/", "https://a.example/#x"]) {
    const { unwitnessable } = await import("../src/events.ts");
    assert.equal(V.unwitnessable(u), unwitnessable(u), u);
  }
  assert.equal(V.normUrl("https://sh.rustup.rs"), "https://sh.rustup.rs/");
});

test("the install section: a panel for every system, signed packages first, no made-up key", () => {
  const html = fs.readFileSync(new URL("../site/index.html", import.meta.url), "utf8");
  const tabs = [...html.matchAll(/data-os="([a-z]+)"/g)].map((m) => m[1]);
  const panels = [...html.matchAll(/data-os-panel="([a-z]+)"/g)].map((m) => m[1]);
  assert.deepEqual(panels, tabs);
  assert.ok(tabs.length >= 6 && tabs.at(-1) === "src", "building from source comes last");
  // every package download is checked with gpg before it is installed
  for (const os of ["deb", "rpm", "tar"]) {
    const panel = html.split(`data-os-panel="${os}"`)[1].split("</div>")[0];
    assert.ok(panel.indexOf("gpg --verify") > 0 && panel.indexOf("gpg --verify") < panel.search(/apt install|dnf install|make install/), os);
  }
  // until the release key exists, the page says so instead of showing a fingerprint
  assert.ok(!/[0-9A-F]{40}/.test(html.replace(/\s/g, "")), "no fingerprint before the key exists");
  assert.match(html, /FINGERPRINT-PENDING/);
  assert.match(html, /Not released yet/);
});
