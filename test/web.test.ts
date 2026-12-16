// Web pages and nodes: CORS on the browser paths, and the browser port
import { test, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as https from "node:https";
import * as os from "node:os";
import * as path from "node:path";
import type { AddressInfo } from "node:net";
import type * as http from "node:http";

import { generateKey } from "../src/crypto.ts";
import { LogNode } from "../src/node.ts";
import { selfSignedCert } from "../src/tls.ts";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sigcurl-web-"));
const servers: http.Server[] = [];
after(() => {
  for (const s of servers) s.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

const port = (s: http.Server) => (s.address() as AddressInfo).port;

test("browser paths carry CORS headers and answer a preflight; the rest do not", async () => {
  const node = new LogNode(path.join(tmp, "a"), [], { powBits: 8 });
  const s = await node.listen(0, "127.0.0.1", 0, false);
  servers.push(s);
  const base = `http://127.0.0.1:${port(s)}`;
  for (const p of ["/v1/sth", "/v1/info", "/v1/info/alarms"]) {
    const r = await fetch(base + p, { headers: { origin: "https://example.github.io" } });
    assert.equal(r.status, 200, p);
    assert.equal(r.headers.get("access-control-allow-origin"), "*", p);
  }
  const pre = await fetch(base + "/v1/witness", { method: "OPTIONS", headers: { origin: "https://example.github.io", "access-control-request-method": "POST", "access-control-request-headers": "content-type" } });
  assert.equal(pre.status, 204);
  assert.match(pre.headers.get("access-control-allow-methods") ?? "", /POST/);
  assert.match(pre.headers.get("access-control-allow-headers") ?? "", /content-type/);
  const entries = await fetch(base + "/v1/entries?start=0&end=1");
  assert.equal(entries.headers.get("access-control-allow-origin"), null);
  // the etag of an info answer is readable from a page
  const a = await fetch(base + "/v1/info/alarms");
  assert.match(a.headers.get("access-control-expose-headers") ?? "", /etag/);
  assert.ok(a.headers.get("etag"));
});

function get(url: string): Promise<{ status: number; cors: string | undefined }> {
  return new Promise((ok, fail) => {
    https.get(url, { rejectUnauthorized: false }, (res) => {
      res.resume();
      res.on("end", () => ok({ status: res.statusCode ?? 0, cors: res.headers["access-control-allow-origin"] as string | undefined }));
    }).on("error", fail);
  });
}

test("the browser port serves the page's paths only, with the certificate from the files", async () => {
  const node = new LogNode(path.join(tmp, "b"), [], { powBits: 8 });
  // any certificate will do for the test; a real node has Let's Encrypt's
  const k = generateKey();
  const { cert, key } = selfSignedCert(k.pub, k.priv);
  fs.writeFileSync(path.join(tmp, "cert.pem"), cert);
  fs.writeFileSync(path.join(tmp, "key.pem"), key);
  const s = await node.listenWeb(0, "127.0.0.1", path.join(tmp, "cert.pem"), path.join(tmp, "key.pem"));
  servers.push(s);
  const base = `https://127.0.0.1:${port(s)}`;
  assert.deepEqual(await get(base + "/v1/info"), { status: 200, cors: "*" });
  assert.deepEqual(await get(base + "/v1/info/alarms"), { status: 200, cors: "*" });
  assert.equal((await get(base + "/v1/entries?start=0&end=1")).status, 404);
  assert.equal((await get(base + "/v1/gossip?log=x")).status, 404);
});
