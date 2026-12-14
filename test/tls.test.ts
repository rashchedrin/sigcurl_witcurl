// TLS pinned to a log node's own key: no CA, no DNS name
import { test, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { AddressInfo } from "node:net";
import * as http from "node:http";

import { generateKey } from "../src/crypto.ts";
import { Home, syncLog } from "../src/client.ts";
import { LogNode } from "../src/node.ts";
import { nodeFetch, registerPin } from "../src/tls.ts";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sigcurl-tls-"));
const servers: http.Server[] = [];
after(() => {
  for (const s of servers) s.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

async function start(): Promise<{ node: LogNode; url: string }> {
  const node = new LogNode(path.join(tmp, `n${servers.length}`), [], { powBits: 8 });
  const s = await node.listen(0, "127.0.0.1", 0, true);
  servers.push(s);
  return { node, url: `https://127.0.0.1:${(s.address() as AddressInfo).port}` };
}

test("a client reaches a node over https by its key alone, and mirrors its log", async () => {
  const { node, url } = await start();
  const home = new Home(fs.mkdtempSync(path.join(tmp, "home-")));
  home.setConfig({ logs: [{ url, key: node.key.pub }], quorum: 0, max_age_s: 600 });
  const cfg = home.config(); // registers the pin
  const v = await syncLog(home, cfg.logs[0], cfg.max_age_s);
  assert.equal(v.ok, true, v.why);
});

test("a node whose TLS key is not the pinned key is refused", async () => {
  const { url } = await start();
  registerPin(url, generateKey().pub);
  await assert.rejects(nodeFetch(`${url}/v1/sth`), /neither this node's key nor valid/);
});

test("without a pin, a self-signed node is refused like any invalid certificate", async () => {
  const { url } = await start();
  await assert.rejects(fetch(`${url.replace("127.0.0.1", "localhost")}/v1/sth`));
});

test("peers gossip over pinned https, POST bodies included", async () => {
  const a = await start();
  const b = await start();
  a.node.peers = [{ url: b.url, key: b.node.key.pub }];
  b.node.peers = [{ url: a.url, key: a.node.key.pub }];
  await a.node.gossipOnce();
  const r = await nodeFetch(`${b.url}/v1/gossip?log=${a.node.id}`);
  const seen = JSON.stringify(await r.json());
  assert.ok(seen.includes(a.node.id), seen.slice(0, 200));
});
