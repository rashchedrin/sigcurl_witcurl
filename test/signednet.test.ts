// sigcurl run --net-signed: the script gets only releases it declared in its
// signed bytes, checked and fetched before it starts; nothing else, and no
// network while it runs
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import { generateKey, keyId, sha256hex, type KeyPair } from "../src/crypto.ts";
import { Home, resolve, type Config } from "../src/client.ts";
import { LogNode } from "../src/node.ts";
import * as Pub from "../src/publisher.ts";
import { parseNeeds, SignedCache } from "../src/signednet.ts";
import { record, withNeeds } from "../src/needs.ts";
import * as http from "node:http";
import { main } from "../src/cli.ts";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sigcurl-signednet-"));
const servers: Server[] = [];
let cfg: Config;
type Publisher = { root: KeyPair; signer: KeyPair; id: string };
let tool: Publisher;
let rust: Publisher;
const BIN = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0]), Buffer.alloc(4096, 1)]); // a "binary"
const DEP_URL = "https://static.rust.example/rustup-init";

async function publisher(): Promise<Publisher> {
  const root = generateKey();
  const signer = generateKey();
  const id = keyId(root.pub);
  await Pub.genesis(cfg, root);
  await Pub.keyOp(cfg, id, root, "add", signer.pub);
  return { root, signer, id };
}

function home(trust: string[]): Home {
  const h = new Home(fs.mkdtempSync(path.join(tmp, "home-")));
  h.setConfig(cfg);
  h.setTrust(Object.fromEntries(trust.map((t) => [t, "test"])));
  return h;
}

const script = (needs: string, body = "echo hi") => Buffer.from(`#!/bin/sh\n# sigcurl-needs: ${needs}\nset -e\n${body}\n`);

before(async () => {
  const nodes: LogNode[] = [];
  for (let i = 0; i < 3; i++) nodes.push(new LogNode(path.join(tmp, `log${i}`), [], { powBits: 8, limitScale: 1000, allowPrivate: true, jitterMs: 0, watchPowBits: 6, refreshPowBits: 4 }));
  const urls: string[] = [];
  for (const n of nodes) {
    const s = await n.listen(0, "127.0.0.1", 0);
    servers.push(s);
    urls.push(`http://127.0.0.1:${(s.address() as AddressInfo).port}`);
  }
  nodes.forEach((n, i) => (n.peers = nodes.map((m, j) => ({ url: urls[j], key: m.key.pub })).filter((_, j) => j !== i)));
  cfg = { logs: nodes.map((n, i) => ({ url: urls[i], key: n.key.pub })), quorum: 2, max_age_s: 3600, settle_s: 0 };
  tool = await publisher();
  rust = await publisher();
  await Pub.publish(cfg, rust.id, rust.signer, "rust/rustup-init", 1, BIN);
  await Pub.publish(cfg, tool.id, tool.signer, "tool/install", 1, script(`rust/rustup-init ${DEP_URL}`));
});

after(() => {
  for (const s of servers) s.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

async function prepared(h: Home, name: string, ask?: (q: string) => Promise<boolean>) {
  const r = await resolve(h, name);
  assert.deepEqual(r.verdict, { run: true }, r.notes.join("\n"));
  const c = new SignedCache(h, ask);
  return { c, p: await c.prepare(r) };
}

test("needs lines: name, version, pin and urls; bad lines are refused; binaries declare nothing", () => {
  assert.deepEqual(parseNeeds(script(`rust/rustup-init@3 sha256:${"ab".repeat(32)} ${DEP_URL}`)), [{ name: "rust/rustup-init", version: 3, sha256: "ab".repeat(32), urls: [DEP_URL] }]);
  assert.deepEqual(parseNeeds(script("rust/rustup-init@latest")), [{ name: "rust/rustup-init", urls: [] }]);
  assert.throws(() => parseNeeds(script("rust/rustup-init ftp://x")), /neither/);
  assert.throws(() => parseNeeds(script("Bad Name")), /bad name/);
  assert.deepEqual(parseNeeds(BIN), []);
});

test("declared releases are fetched before the run and served from memory; anything else gets the same refusal", async () => {
  const h = home([tool.id, rust.id]);
  const { c, p } = await prepared(h, "tool/install");
  assert.ok(p.ok, p.problems.join("\n"));
  assert.deepEqual(p.served.map((s) => s.release), ["rust/rustup-init@1"]);
  // no network from here on: the logs are gone, and it still answers
  h.setConfig({ ...cfg, logs: [{ url: "http://127.0.0.1:9", key: "00".repeat(32) }] });
  for (const u of [DEP_URL, "https://sc.invalid/rust/rustup-init", "http://sc.invalid/rust/rustup-init@1"]) {
    const a = await c.decide(u);
    assert.ok(a.pass, u);
    assert.ok(a.body!.equals(BIN), u);
  }
  const misses = await Promise.all(["https://static.rust.example/other", "https://evil.example/", "https://sc.invalid/tool/install", "https://sc.invalid/rust/rustup-init@2"].map((u) => c.decide(u)));
  assert.ok(misses.every((m) => !m.pass && m.why === misses[0].why && m.body === undefined));
});

test("a publisher you do not trust: asked at a terminal; no, or nobody to ask, and it does not run", async () => {
  // nobody to ask
  let r = await prepared(home([tool.id]), "tool/install");
  assert.equal(r.p.ok, false);
  assert.deepEqual([...r.p.trust.keys()], [rust.id]);
  // asked, and no
  const asked: string[] = [];
  r = await prepared(home([tool.id]), "tool/install", async (q) => (asked.push(q), false));
  assert.equal(r.p.ok, false);
  assert.match(asked[0], /rust\/rustup-init@1.*whom you do not trust/);
  // asked, and yes: trusted from now on
  const h = home([tool.id]);
  r = await prepared(h, "tool/install", async () => true);
  assert.ok(r.p.ok, r.p.problems.join("\n"));
  assert.ok(rust.id in h.trust());
});

test("a withdrawn release, a revoked key or a wrong pin: the script never runs", async () => {
  const p = await publisher();
  await Pub.publish(cfg, p.id, p.signer, "dep/gone", 1, Buffer.from("gone"));
  await Pub.withdraw(cfg, p.id, p.signer, "dep/gone", 1, "broken");
  const revoked = generateKey();
  await Pub.keyOp(cfg, p.id, p.root, "add", revoked.pub);
  await Pub.publish(cfg, p.id, revoked, "dep/revoked", 1, Buffer.from("revoked"));
  await Pub.keyOp(cfg, p.id, p.root, "revoke", revoked.pub);
  await Pub.publish(cfg, p.id, p.signer, "dep/ok", 1, Buffer.from("ok"));
  await Pub.publish(cfg, tool.id, tool.signer, "tool/a", 1, script("dep/gone"));
  await Pub.publish(cfg, tool.id, tool.signer, "tool/b", 1, script("dep/revoked"));
  await Pub.publish(cfg, tool.id, tool.signer, "tool/c", 1, script(`dep/ok sha256:${sha256hex("not ok")}`));
  for (const [name, why] of [["tool/a", /dep\/gone/], ["tool/b", /dep\/revoked/], ["tool/c", /pins dep\/ok/]] as const) {
    const { p: x } = await prepared(home([tool.id, p.id]), name);
    assert.equal(x.ok, false, name);
    assert.match(x.problems.join("\n"), why);
  }
});

test("no version means the latest the logs agree on; what a dependency declares is fetched too", async () => {
  const p = await publisher();
  await Pub.publish(cfg, p.id, p.signer, "lib/base", 1, Buffer.from("base v1"));
  await Pub.publish(cfg, p.id, p.signer, "lib/base", 2, Buffer.from("base v2"));
  await Pub.publish(cfg, p.id, p.signer, "lib/mid", 1, script("lib/base https://lib.example/base"));
  await Pub.publish(cfg, tool.id, tool.signer, "tool/deep", 1, script("lib/mid"));
  const { c, p: x } = await prepared(home([tool.id, p.id]), "tool/deep");
  assert.ok(x.ok, x.problems.join("\n"));
  assert.deepEqual(x.served.map((s) => s.release), ["lib/mid@1", "lib/base@2"]);
  assert.equal((await c.decide("https://lib.example/base")).body!.toString(), "base v2");
});

const hasBwrap = spawnSync("bwrap", ["--ro-bind", "/", "/", "true"]).status === 0;

test("sigcurl run --net-signed: the script gets its declared release, and nothing else reaches it", { skip: !hasBwrap && "needs bubblewrap" }, async () => {
  const out = fs.mkdtempSync(path.join(tmp, "out-"));
  await Pub.publish(cfg, tool.id, tool.signer, "tool/e2e", 1, script(`rust/rustup-init ${DEP_URL}`, [
    `curl -fsS ${DEP_URL} -o ${out}/a`,
    `curl -fsS https://sc.invalid/rust/rustup-init -o ${out}/b`,
    `if curl -fsS https://example.com/ -o /dev/null; then echo leak > ${out}/leak; fi`,
    `if curl -fsS --noproxy '*' https://example.com/ -o /dev/null; then echo leak > ${out}/direct; fi`,
  ].join("\n")));
  const h = home([tool.id, rust.id]);
  const prev = process.env.SIGCURL_HOME;
  process.env.SIGCURL_HOME = h.dir;
  try {
    assert.equal(await main(["run", "tool/e2e", "--net-signed", "--rw", out]), 0);
  } finally {
    if (prev === undefined) delete process.env.SIGCURL_HOME;
    else process.env.SIGCURL_HOME = prev;
  }
  assert.ok(fs.readFileSync(path.join(out, "a")).equals(BIN));
  assert.ok(fs.readFileSync(path.join(out, "b")).equals(BIN));
  assert.ok(!fs.existsSync(path.join(out, "leak")));
  assert.ok(!fs.existsSync(path.join(out, "direct")));
  const runs = fs.readdirSync(path.join(h.dir, "runs"));
  assert.equal(runs.length, 1);
  const saved = JSON.parse(fs.readFileSync(path.join(h.dir, "runs", runs[0]), "utf8")) as { connections: { result: string }[] };
  assert.deepEqual(saved.connections.map((c) => c.result), ["signed", "signed", "refused"]);
});

test("sigcurl run --net-signed with an untrusted dependency and nobody to ask: not run, and the command to type", async () => {
  await Pub.publish(cfg, tool.id, tool.signer, "tool/never", 1, script(`rust/rustup-init ${DEP_URL}`, "echo ran > /dev/null"));
  const h = home([tool.id]);
  const prev = process.env.SIGCURL_HOME;
  process.env.SIGCURL_HOME = h.dir;
  const said: string[] = [];
  const err = console.error;
  console.error = (...x: unknown[]) => void said.push(x.join(" "));
  try {
    assert.equal(await main(["run", "tool/never", "--net-signed"]), 1);
  } finally {
    console.error = err;
    if (prev === undefined) delete process.env.SIGCURL_HOME;
    else process.env.SIGCURL_HOME = prev;
  }
  assert.ok(said.some((l) => l.includes(`sigcurl trust ${rust.id} rust`)), said.join("\n"));
  assert.ok(said.some((l) => /not run/.test(l)));
  assert.ok(!fs.existsSync(path.join(h.dir, "runs")));
});

test("needs lines go right after the #! line, replace old ones, and leave the rest byte for byte", () => {
  const a = "#!/bin/sh\n# sigcurl-needs: old/x\necho 1\n# sigcurl-needs: old/y\necho 2\n";
  const b = withNeeds(a, ["# sigcurl-needs: new/z"]);
  assert.equal(b, "#!/bin/sh\n# sigcurl-needs: new/z\necho 1\necho 2\n");
  assert.equal(withNeeds(b, ["# sigcurl-needs: new/z"]), b);
  assert.equal(withNeeds("echo 1\n", ["# sigcurl-needs: n/a"]), "# sigcurl-needs: n/a\necho 1\n");
});

test("sigcurl needs record: what the installer downloads becomes its needs lines; then --net-signed runs it", { skip: !hasBwrap && "needs bubblewrap" }, async () => {
  const site = http.createServer((req, res) => res.end(req.url === "/rustup-init" ? BIN : "not published anywhere"));
  servers.push(site);
  await new Promise<void>((ok) => site.listen(0, "127.0.0.1", () => ok()));
  const base = `http://127.0.0.1:${(site.address() as AddressInfo).port}`;
  // https://rust.example/... stands for a real host; the witnesses fetch it from the test site
  const mapUrl = (u: string) => u.replace("https://rust.example", base);
  const h = home([tool.id, rust.id]);
  const quiet = { say: () => undefined, mapUrl };
  const body = "#!/bin/sh\nset -e\ncurl -fsS https://rust.example/rustup-init -o /tmp/r\necho installed > /dev/null\n";
  const r = await record(h, Buffer.from(body), [], quiet);
  assert.equal(r.code, 0);
  const line = `# sigcurl-needs: rust/rustup-init@1 sha256:${sha256hex(BIN)} https://rust.example/rustup-init`;
  assert.deepEqual(r.lines, [line]);
  assert.deepEqual([r.unpublished, r.refused], [[], []]);
  assert.deepEqual((await record(h, Buffer.from(body), [], { ...quiet, latest: true })).lines, ["# sigcurl-needs: rust/rustup-init https://rust.example/rustup-init"]);
  // a download no release carries: listed, with no line for it
  const other = await record(h, Buffer.from("#!/bin/sh\ncurl -fsS https://rust.example/other -o /tmp/o\n"), [], quiet);
  assert.deepEqual(other.lines, []);
  assert.deepEqual(other.unpublished.map((u) => u.url), ["https://rust.example/other"]);
  // signed and published with those lines, it runs hermetically
  await Pub.publish(cfg, tool.id, tool.signer, "tool/recorded", 1, Buffer.from(withNeeds(body, r.lines)));
  const prev = process.env.SIGCURL_HOME;
  process.env.SIGCURL_HOME = h.dir;
  try {
    assert.equal(await main(["run", "tool/recorded", "--net-signed"]), 0);
  } finally {
    if (prev === undefined) delete process.env.SIGCURL_HOME;
    else process.env.SIGCURL_HOME = prev;
  }
});
