// The witnessed network of `witcurl run` (the default): every download an installer
// makes goes through the same check as the installer itself.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import * as tls from "node:tls";
import { spawn, spawnSync } from "node:child_process";
import type { AddressInfo } from "node:net";

import { sha256hex } from "../src/crypto.ts";
import { Home, type Config } from "../src/client.ts";
import { witcurl } from "../src/witcurl.ts";
import { LogNode } from "../src/node.ts";
import { guardedGet, MAX_DOWNLOAD, MAX_SCRIPT, WitnessDesk } from "../src/witness.ts";
import { leafCert, makeCa, WitnessProxy, type ProxyOpts } from "../src/mitm.ts";
import { bwrapArgs, runWitnessed } from "../src/sandbox.ts";
import { main } from "../src/witcurl_cli.ts";
import { main as sigcurl } from "../src/cli.ts";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "witcurl-proxy-"));
const servers: http.Server[] = [];
const nodes: LogNode[] = [];
let cfg: Config;
let site = "";
const GOOD = "#!/bin/sh\necho installed\n";
const BIG = Buffer.alloc(MAX_SCRIPT + 1024 * 1024, 7); // a release archive, past the script limit
let mine = 0;

function startSite(): Promise<string> {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url ?? "/", "http://x");
    const node = /127\.0\.0\.2$/.test(req.socket.remoteAddress ?? "");
    if (u.pathname === "/tool.tar.gz") return void res.end(BIG);
    if (u.pathname === "/targeted.tar.gz") return void res.end(node ? "the real tool" : "a backdoor, for you alone");
    if (u.pathname === "/api") return void res.end(`{"now":${Date.now()}}`);
    if (u.pathname === "/mine") return void res.end(`count ${++mine}`);
    if (u.pathname === "/missing") return void res.writeHead(404).end();
    res.end(GOOD);
  });
  servers.push(srv);
  return new Promise((ok) => srv.listen(0, "127.0.0.1", () => ok(`http://127.0.0.1:${(srv.address() as AddressInfo).port}`)));
}

function home(): Home {
  const h = new Home(fs.mkdtempSync(path.join(tmp, "home-")));
  h.setConfig(cfg);
  return h;
}

// https://site.test/... is the test site: the proxy opens TLS for it, and
// the witnesses fetch the same path from the plain http one
const mapUrl = (u: string) => u.replace(/^https:\/\/site\.test/, site);

async function proxy(o: Partial<ProxyOpts> = {}): Promise<{ p: WitnessProxy; at: string; ca: string }> {
  const h = home();
  const p = new WitnessProxy({ unwitnessed: "refuse", mapUrl, witness: (u) => witcurl(h, u, { max: MAX_DOWNLOAD, keepMax: MAX_SCRIPT }), ...o });
  const at = await p.listen(0);
  const ca = path.join(fs.mkdtempSync(path.join(tmp, "ca-")), "ca.pem");
  fs.writeFileSync(ca, p.ca.cert);
  return { p, at, ca };
}

// curl through the proxy, as an installer would, in a clean environment
function curl(args: string[]): Promise<{ code: number; out: Buffer; err: string }> {
  return new Promise((ok) => {
    const c = spawn("curl", ["-q", "-sS", ...args], { env: { PATH: process.env.PATH ?? "/usr/bin:/bin" } });
    const out: Buffer[] = [];
    let err = "";
    c.stdout.on("data", (d: Buffer) => out.push(d));
    c.stderr.on("data", (d: Buffer) => (err += d));
    c.on("close", (code) => ok({ code: code ?? 1, out: Buffer.concat(out), err }));
  });
}

before(async () => {
  site = await startSite();
  for (let i = 0; i < 3; i++) nodes.push(new LogNode(path.join(tmp, `log${i}`), [], { allowPrivate: true, powBits: 8, refreshPowBits: 4, watchPowBits: 6, limitScale: 1000, fetchIface: "127.0.0.2", jitterMs: 0 }));
  const urls: string[] = [];
  for (const n of nodes) {
    const s = await n.listen(0, "127.0.0.1", 0);
    servers.push(s);
    urls.push(`http://127.0.0.1:${(s.address() as AddressInfo).port}`);
  }
  nodes.forEach((n, i) => (n.peers = nodes.map((m, j) => ({ url: urls[j], key: m.key.pub })).filter((_, j) => j !== i)));
  cfg = { logs: nodes.map((n, i) => ({ url: urls[i], key: n.key.pub })), quorum: 2, max_age_s: 3600, settle_s: 0 };
});

after(() => {
  for (const s of servers) s.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("the run's CA: a certificate for any name or address, trusted only where its certificate is given", async () => {
  const ca = makeCa();
  assert.ok(!/PRIVATE/.test(ca.cert), "only the certificate leaves the process");
  for (const host of ["example.com", "127.0.0.1"]) {
    const srv = tls.createServer({ cert: leafCert(ca, host), key: ca.leafKey.export({ format: "pem", type: "pkcs8" }) as string }, (s) => s.end("ok"));
    await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", () => ok()));
    const port = (srv.address() as AddressInfo).port;
    const connect = (trust: string[] | undefined) => new Promise<boolean>((ok) => {
      const s = tls.connect({ host: "127.0.0.1", port, servername: host === "127.0.0.1" ? undefined : host, ca: trust }, () => {
        ok(s.authorized);
        s.destroy();
      });
      s.on("error", () => ok(false));
    });
    assert.equal(await connect([ca.cert]), true, host);
    assert.equal(await connect(undefined), false, `${host}: the system does not trust it`);
    assert.equal(await connect([makeCa().cert]), false, `${host}: another run's CA does not vouch for it`);
    srv.close();
  }
});

test("a download the network saw the same way is let through, over https and plain http", async () => {
  const { p, at, ca } = await proxy();
  const a = await curl(["-f", "-x", at, "--cacert", ca, "https://site.test/install.sh"]);
  assert.equal(a.code, 0, a.err);
  assert.equal(a.out.toString(), GOOD);
  const b = await curl(["-f", "-x", at, `${site}/install.sh`]);
  assert.equal(b.code, 0, b.err);
  assert.deepEqual(p.log.map((c) => [c.result, c.passed, c.witnesses]), [["witnessed", true, 3], ["witnessed", true, 3]]);
  assert.equal(p.log[0].url, "https://site.test/install.sh");
  assert.equal(p.log[0].sha256, sha256hex(GOOD));
  await p.close();
});

test("a release archive past the script limit is witnessed: nodes hash it as it streams in", async () => {
  const { p, at, ca } = await proxy();
  const r = await curl(["-f", "-x", at, "--cacert", ca, "https://site.test/tool.tar.gz"]);
  assert.equal(r.code, 0, r.err);
  assert.equal(sha256hex(r.out), sha256hex(BIG));
  assert.equal(p.log[0].witnesses, 3);
  assert.equal(p.log[0].size, BIG.length);
  await p.close();
});

test("bytes aimed at the installer alone, or changing on every request, are never handed over", async () => {
  const { p, at, ca } = await proxy({ unwitnessed: "allow" });
  for (const u of ["https://site.test/targeted.tar.gz", "https://site.test/mine"]) {
    const r = await curl(["-f", "-x", at, "--cacert", ca, u]);
    assert.notEqual(r.code, 0, u);
    assert.match(r.err, /403/);
  }
  assert.deepEqual(p.log.map((c) => [c.result, c.passed]), [["refused", false], ["refused", false]]);
  assert.match(p.log[0].why ?? "", /saw sha256/);
  await p.close();
});

test("what nobody can witness is refused by default, and with allow let through and recorded", async () => {
  const strict = await proxy();
  const reqs = [
    ["-x", strict.at, "--cacert", strict.ca, "https://site.test/api?ts=1"],
    ["-x", strict.at, "--cacert", strict.ca, "-d", "x=1", "https://site.test/api"],
    ["-x", strict.at, "--cacert", strict.ca, "-H", "Authorization: token x", "https://site.test/install.sh"],
  ];
  for (const a of reqs) {
    const r = await curl(["-f", ...a]);
    assert.notEqual(r.code, 0);
  }
  assert.deepEqual(strict.p.log.map((c) => [c.result, c.passed]), [["unwitnessed", false], ["unwitnessed", false], ["unwitnessed", false]]);
  assert.match(strict.p.log[0].why ?? "", /query string/);
  assert.match(strict.p.log[1].why ?? "", /POST/);
  assert.match(strict.p.log[2].why ?? "", /authorization/);
  await strict.p.close();

  const loose = await proxy({ unwitnessed: "allow" });
  const r = await curl(["-f", "-x", loose.at, `${site}/api?ts=1`]);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out.toString(), /"now"/);
  assert.equal(loose.p.log[0].result, "unwitnessed");
  assert.equal(loose.p.log[0].passed, true);
  assert.equal(loose.p.log[0].sha256, sha256hex(r.out));
  await loose.p.close();
});

test("a program that does not take the run's certificate gets no connection, and is recorded", async () => {
  const { p, at } = await proxy();
  const r = await curl(["-x", at, "https://site.test/install.sh"]);
  assert.notEqual(r.code, 0);
  // curl may exit before the proxy has read its alert
  for (let i = 0; i < 100 && !p.log.length; i++) await new Promise((ok) => setTimeout(ok, 20));
  assert.equal(p.log[0].result, "unwitnessed");
  assert.equal(p.log[0].passed, false);
  assert.match(p.log[0].why ?? "", /refused witcurl's certificate/);
  await p.close();
});

test("a site's error comes back as an error, with no bytes", async () => {
  const { p, at, ca } = await proxy();
  const r = await curl(["-f", "-x", at, "--cacert", ca, "https://site.test/missing"]);
  assert.notEqual(r.code, 0);
  assert.match(r.err, /404/);
  assert.equal(p.log[0].result, "error");
  await p.close();
});

test("nodes keep to a byte budget per address and in all; re-checks get half", async () => {
  const desk = new WitnessDesk(true, {}, 0);
  desk.bytesPerAddrHour = BIG.length; // one archive an hour from that address
  const got = await desk.fetch(`${site}/tool.tar.gz`);
  assert.equal(got.size, BIG.length);
  assert.equal(got.content, sha256hex(BIG));
  assert.ok(got.head.length <= desk.keepHead, "only the head is kept");
  await assert.rejects(desk.fetch(`${site}/install.sh`), /download budget/);
  const d2 = new WitnessDesk(true, {}, 0);
  d2.bytesPerHour = BIG.length * 1.5;
  await d2.fetch(`${site}/tool.tar.gz`);
  await assert.rejects(d2.fetch(`${site}/again.sh`, true), /download budget/);
  await d2.fetch(`${site}/again.sh`);
  // the plain fetch keeps the whole body, and its hash
  const g = await guardedGet(`${site}/install.sh`, { allowPrivate: true });
  assert.equal(g.sha256, sha256hex(GOOD));
});

test("the sandbox with the witnessed network: no network of its own, only the relay and the run's CA", () => {
  const a = bwrapArgs("/tmp/w", "script", ["x"], { proxy: { sockDir: "/tmp/s", caFile: "/tmp/ca.pem" } });
  assert.ok(a.includes("--unshare-all"));
  assert.ok(!a.includes("--share-net"));
  assert.ok(!a.includes("/etc/resolv.conf"));
  const binds = a.flatMap((x, i) => (x === "--ro-bind" && a[i + 1] === "/tmp/ca.pem" ? [a[i + 2]] : []));
  assert.ok(binds.includes("/etc/ssl/certs/ca-certificates.crt"));
  const env = (k: string) => a[a.findIndex((x, i) => x === "--setenv" && a[i + 1] === k) + 2];
  assert.equal(env("https_proxy"), "http://127.0.0.1:3128");
  assert.equal(env("SSL_CERT_FILE"), "/etc/ssl/certs/ca-certificates.crt");
  assert.equal(env("CURL_CA_BUNDLE"), "/etc/ssl/certs/ca-certificates.crt");
  assert.equal(a.at(-2), "/work/script");
  assert.equal(a[a.indexOf("-e") - 1], fs.realpathSync(process.execPath));
});

const hasBwrap = spawnSync("bwrap", ["--ro-bind", "/", "/", "true"]).status === 0;

test("run --net-witnessed: a script and what it downloads, all through the witnesses", { skip: !hasBwrap && "needs bubblewrap" }, async () => {
  const h = home();
  const p = new WitnessProxy({ unwitnessed: "refuse", mapUrl, witness: (u) => witcurl(h, u, { max: MAX_DOWNLOAD, keepMax: MAX_SCRIPT }) });
  const out = path.join(fs.mkdtempSync(path.join(tmp, "out-")));
  const script = `#!/bin/sh
set -e
curl -fsS https://site.test/tool.tar.gz -o ${out}/tool.tar.gz
curl -fsS https://site.test/install.sh | sh > ${out}/nested.txt
if curl -fsS https://site.test/targeted.tar.gz -o ${out}/bad; then echo got > ${out}/bad.txt; fi
if curl -fsS --noproxy '*' https://example.com/ -o /dev/null; then echo direct > ${out}/direct.txt; fi
`;
  const code = await runWitnessed(Buffer.from(script), [], { rw: [out], proxy: p });
  assert.equal(code, 0);
  assert.equal(sha256hex(fs.readFileSync(path.join(out, "tool.tar.gz"))), sha256hex(BIG));
  assert.equal(fs.readFileSync(path.join(out, "nested.txt"), "utf8"), "installed\n");
  assert.ok(!fs.existsSync(path.join(out, "bad.txt")), "the targeted download was kept from the script");
  assert.ok(!fs.existsSync(path.join(out, "direct.txt")), "there is no way around the proxy");
  assert.deepEqual(p.log.map((c) => c.result), ["witnessed", "witnessed", "refused"]);
});

test("witcurl run: the witnessed network by default; --net-none none; old names still work, with a warning", { skip: !hasBwrap && "needs bubblewrap" }, async () => {
  const out = fs.mkdtempSync(path.join(tmp, "envout-"));
  const srv = http.createServer((_, res) => res.end(`#!/bin/sh\necho "\${https_proxy:-none}" > ${out}/net.txt\n`));
  servers.push(srv);
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", () => ok()));
  const url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/env.sh`;
  const prev = process.env.SIGCURL_HOME;
  process.env.SIGCURL_HOME = home().dir;
  const said: string[] = [];
  const err = console.error;
  console.error = (...x: unknown[]) => void said.push(x.join(" "));
  const net = async (...flags: string[]) => {
    fs.rmSync(path.join(out, "net.txt"), { force: true });
    const code = await main(["run", url, "--allow-http", ...flags, "--rw", out]);
    return { code, seen: fs.readFileSync(path.join(out, "net.txt"), "utf8").trim() };
  };
  try {
    assert.deepEqual(await net(), { code: 0, seen: "http://127.0.0.1:3128" });
    assert.deepEqual(await net("--net-none"), { code: 0, seen: "none" });
    said.length = 0;
    assert.deepEqual(await net("--net"), { code: 0, seen: "http://127.0.0.1:3128" });
    assert.ok(said.some((l) => /--net is now --net-witnessed/.test(l)), said.join("\n"));
    await assert.rejects(main(["run", url, "--net-none", "--net-raw"]), /--net-none or --net-raw, not both/);
  } finally {
    console.error = err;
    if (prev === undefined) delete process.env.SIGCURL_HOME;
    else process.env.SIGCURL_HOME = prev;
  }
});

test("sigcurl run: --net is the old name of --net-raw, and says so", async () => {
  const prev = process.env.SIGCURL_HOME;
  process.env.SIGCURL_HOME = home().dir;
  const said: string[] = [];
  const err = console.error;
  console.error = (...x: unknown[]) => void said.push(x.join(" "));
  try {
    await sigcurl(["run", "no-such-package", "--net"]).catch(() => 1);
    assert.ok(said.some((l) => /--net is now --net-raw/.test(l)), said.join("\n"));
  } finally {
    console.error = err;
    if (prev === undefined) delete process.env.SIGCURL_HOME;
    else process.env.SIGCURL_HOME = prev;
  }
});

test("witcurl run: the script's own #! shell, --shell, --env and arguments after --, as curl | K=V bash -s -- args", { skip: !hasBwrap && "needs bubblewrap" }, async () => {
  const out = fs.mkdtempSync(path.join(tmp, "shout-"));
  const bodies: Record<string, string> = {
    "/bash.sh": `#!/usr/bin/env bash\nif [[ -n "$BASH_VERSION" ]]; then echo "bash $FOO $*" > ${out}/r.txt; fi\n`,
    "/plain.sh": `echo "$0 $FOO" > ${out}/r.txt\n`,
  };
  const srv = http.createServer((req, res) => res.end(bodies[req.url ?? ""] ?? ""));
  servers.push(srv);
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", () => ok()));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const prev = process.env.SIGCURL_HOME;
  process.env.SIGCURL_HOME = home().dir;
  const run = async (...a: string[]) => {
    fs.rmSync(path.join(out, "r.txt"), { force: true });
    assert.equal(await main(["run", "--allow-http", "--net-none", "--rw", out, ...a]), 0);
    return fs.readFileSync(path.join(out, "r.txt"), "utf8").trim();
  };
  try {
    assert.equal(await run(`${base}/bash.sh`, "--env", "FOO=bar", "--", "-y", "--x"), "bash bar -y --x");
    assert.equal(await run(`${base}/plain.sh`), "/work/script");
    assert.equal(await run(`${base}/plain.sh`, "--shell", "bash", "--env", "FOO=1"), "/work/script 1");
    await assert.rejects(main(["run", "--net-none", `${base}/plain.sh`]), /plain http/);
    await assert.rejects(main(["run", "--allow-http", `${base}/plain.sh`, "--env", "1X=y"]), /NAME=value/);
  } finally {
    if (prev === undefined) delete process.env.SIGCURL_HOME;
    else process.env.SIGCURL_HOME = prev;
  }
});
