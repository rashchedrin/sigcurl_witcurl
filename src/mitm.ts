// The witnessed network of `witcurl run` (--net-witnessed, the default). An installer rarely stops at
// itself: it downloads an archive, a binary, another script, which may
// download more. Each of those downloads would be one server's word again.
// So the sandbox gets no network at all, only this proxy, and the proxy
// hands an installer nothing that the log network has not witnessed: every
// download, at any depth, by whichever program makes it, goes through the
// same witcurl check as the first script (every witness got the same bytes,
// a quorum of them, provably logged, not flagged, settled).
//
// HTTPS is opened here with a certificate authority made for this one run.
// Its key lives only in this process's memory and dies with it; its
// certificate is the only one the sandbox trusts (a bind-mounted CA file
// and the usual variables), so nothing outside the sandbox ever trusts it,
// and inside it every https connection is either through this proxy or
// fails. A program that refuses the certificate (one that pins its own, or
// carries a built-in CA list) gets no connection, and is recorded as not
// witnessed.
//
// What cannot be witnessed (a POST, a URL with a query string, a request
// with a cookie or a token, a connection that is not HTTP) is refused by
// default; `--unwitnessed allow` lets it through and records it as such.
// Bytes that the network saw differently, or that a trusted moderator
// flagged, are never handed over.

import * as crypto from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import * as tls from "node:tls";

import { unwitnessable } from "./events.ts";
import type { SignedAnswer } from "./signednet.ts";
import type { WitcurlResult } from "./witcurl.ts";

// Certificates
// ------------

function der(tag: number, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  const n = body.length;
  const len = n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : n < 0x10000 ? Buffer.from([0x82, n >> 8, n & 0xff]) : Buffer.from([0x83, n >> 16, (n >> 8) & 0xff, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
}
const seq = (...p: Buffer[]) => der(0x30, ...p);
const oid = (hex: string) => der(0x06, Buffer.from(hex, "hex"));
const octets = (b: Buffer) => der(0x04, b);
const ECDSA_SHA256 = seq(oid("2a8648ce3d040302")); // 1.2.840.10045.4.3.2
const name = (cn: string) => seq(der(0x31, seq(oid("550403"), der(0x0c, Buffer.from(cn, "utf8")))));
const ext = (id: string, critical: boolean, value: Buffer) => seq(oid(id), ...(critical ? [der(0x01, Buffer.from([0xff]))] : []), octets(value));

function utcTime(t: number): Buffer {
  const d = new Date(t);
  const p = (n: number) => String(n).padStart(2, "0");
  return der(0x17, Buffer.from(`${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`, "ascii"));
}

function serial(): Buffer {
  const s = crypto.randomBytes(16);
  s[0] = (s[0] & 0x7f) | 0x01; // positive, no leading zero
  return der(0x02, s);
}

const pem = (label: string, b: Buffer) => `-----BEGIN ${label}-----\n${b.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END ${label}-----\n`;

function ipBytes(ip: string): Buffer {
  if (net.isIPv4(ip)) return Buffer.from(ip.split(".").map(Number));
  const [a, b = ""] = ip.split("::");
  const head = a ? a.split(":") : [];
  const tail = ip.includes("::") ? (b ? b.split(":") : []) : [];
  const groups = ip.includes("::") ? [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail] : head;
  return Buffer.from(groups.flatMap((g) => [parseInt(g, 16) >> 8, parseInt(g, 16) & 0xff]));
}

export type Ca = {
  cert: string; // PEM: what the sandbox trusts
  key: crypto.KeyObject; // never written anywhere
  ski: Buffer;
  subject: Buffer;
  leafKey: crypto.KeyObject; // one key for every host's certificate in this run
  leafSpki: Buffer;
  notBefore: number;
  notAfter: number;
};

// a certificate authority for one run: valid for a day, its key in memory only
export function makeCa(now = Date.now()): Ca {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const ski = crypto.createHash("sha1").update(spki).digest();
  const subject = name(`witcurl run ${crypto.randomBytes(4).toString("hex")} (this run only)`);
  const notBefore = now - 3600_000;
  const notAfter = now + 24 * 3600_000;
  const tbs = seq(
    der(0xa0, der(0x02, Buffer.from([2]))),
    serial(),
    ECDSA_SHA256,
    subject,
    seq(utcTime(notBefore), utcTime(notAfter)),
    subject,
    spki,
    der(0xa3, seq(
      ext("551d13", true, seq(der(0x01, Buffer.from([0xff])), der(0x02, Buffer.from([0])))), // CA, no sub-CAs
      ext("551d0f", true, der(0x03, Buffer.from([0x01, 0x06]))), // keyCertSign, cRLSign
      ext("551d0e", false, octets(ski)),
    )),
  );
  const cert = seq(tbs, ECDSA_SHA256, der(0x03, Buffer.from([0]), crypto.sign("sha256", tbs, privateKey)));
  const leaf = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return { cert: pem("CERTIFICATE", cert), key: privateKey, ski, subject, leafKey: leaf.privateKey, leafSpki: leaf.publicKey.export({ format: "der", type: "spki" }) as Buffer, notBefore, notAfter };
}

// a server certificate for host (a name or an address), signed by the run's CA
export function leafCert(ca: Ca, host: string): string {
  const h = host.replace(/^\[|\]$/g, "");
  const san = net.isIP(h) ? der(0x87, ipBytes(h)) : der(0x82, Buffer.from(h.toLowerCase(), "ascii"));
  const tbs = seq(
    der(0xa0, der(0x02, Buffer.from([2]))),
    serial(),
    ECDSA_SHA256,
    ca.subject,
    seq(utcTime(ca.notBefore), utcTime(ca.notAfter)),
    name("witcurl proxy"),
    ca.leafSpki,
    der(0xa3, seq(
      ext("551d13", true, seq()), // not a CA
      ext("551d0f", true, der(0x03, Buffer.from([0x07, 0x80]))), // digitalSignature
      ext("551d25", false, seq(oid("2b06010505070301"))), // serverAuth
      ext("551d11", false, seq(san)),
      ext("551d23", false, seq(der(0x80, ca.ski))),
    )),
  );
  return pem("CERTIFICATE", seq(tbs, ECDSA_SHA256, der(0x03, Buffer.from([0]), crypto.sign("sha256", tbs, ca.key))));
}

// The proxy
// ---------

export type Conn = {
  n: number;
  time: number;
  method: string;
  url: string; // for a tunnel that is not HTTP: host:port
  // witnessed: the network saw these bytes, the same for everyone; refused:
  // it did not (different bytes, too few witnesses, flagged, not settled);
  // error: the site gave no bytes (404, timeout); unwitnessed: nobody can
  // witness this request; signed: a release your trusted publisher signed
  // (sigcurl run --net-signed, see signednet.ts)
  result: "witnessed" | "refused" | "error" | "unwitnessed" | "signed";
  passed: boolean; // whether the installer got the answer
  why?: string;
  sha256?: string;
  size?: number;
  witnesses?: number; // nodes that saw exactly these bytes
  quorum?: number;
  release?: string; // --net-signed: the release these bytes are, name@version
};

export type ProxyOpts = {
  witness?: (url: string) => Promise<WitcurlResult>;
  // instead of witness: only bytes a trusted publisher signed (signednet.ts)
  signed?: (url: string) => Promise<SignedAnswer>;
  unwitnessed: "refuse" | "allow";
  say?: (line: string) => void; // told of each connection as it is decided
  mapUrl?: (url: string) => string; // tests: where the witnessed url really lives
};

type Target = { scheme: "http" | "https"; authority: string };
const TARGET = Symbol("witcurl target");
const ASKED = Symbol("witcurl asked"); // a request came on this connection

// why nobody else could witness this request, or null
export function unwitnessableRequest(method: string, url: string, headers: http.IncomingHttpHeaders): string | null {
  if (method !== "GET" && method !== "HEAD") return `a ${method} request: only downloads (GET) are witnessed`;
  const no = unwitnessable(url);
  if (no) return no;
  for (const h of ["authorization", "cookie", "proxy-authorization"]) if (headers[h]) return `the request carries a ${h} header: its answer is personal, so nobody else can witness it`;
  if (headers.upgrade) return `an upgrade to ${headers.upgrade}: a live connection, not a download`;
  return null;
}

function hostPort(target: string): { host: string; port: number } | null {
  const m = target.match(/^(\[[0-9a-fA-F:.]+\]|[^:\[\]]+):(\d{1,5})$/);
  if (!m) return null;
  const port = Number(m[2]);
  return port > 0 && port < 65536 ? { host: m[1], port } : null;
}

export class WitnessProxy {
  readonly ca: Ca;
  readonly log: Conn[] = [];
  private outer: http.Server;
  private inner: http.Server;
  private results = new Map<string, Promise<WitcurlResult>>();
  private signedAnswers = new Map<string, Promise<SignedAnswer>>();
  private contexts = new Map<string, tls.SecureContext>();
  private refusedTls = new Set<string>(); // host:port whose client would not take our certificate
  private sockets = new Set<net.Socket>();
  private o: ProxyOpts;

  constructor(o: ProxyOpts) {
    this.o = o;
    this.ca = makeCa();
    const handle = (req: http.IncomingMessage, res: http.ServerResponse) => {
      void this.request(req, res).catch((err) => {
        if (!res.headersSent) res.writeHead(502, { "content-type": "text/plain" });
        res.end(`witcurl: ${(err as Error).message}\n`);
      });
    };
    this.outer = http.createServer(handle);
    this.inner = http.createServer(handle);
    this.outer.on("connect", (req: http.IncomingMessage, sock: net.Socket, head: Buffer) => this.connect(req, sock, head));
    for (const s of [this.outer, this.inner]) s.on("connection", (c: net.Socket) => {
      this.sockets.add(c);
      c.on("close", () => this.sockets.delete(c));
    });
  }

  // a unix socket path (the sandbox reaches it through a relay), or a port on loopback
  listen(at: string | number): Promise<string> {
    return new Promise((ok, fail) => {
      this.outer.once("error", fail);
      const done = () => {
        const a = this.outer.address();
        ok(typeof a === "string" ? a : `http://127.0.0.1:${(a as net.AddressInfo).port}`);
      };
      if (typeof at === "string") this.outer.listen(at, done);
      else this.outer.listen(at, "127.0.0.1", done);
    });
  }

  close(): Promise<void> {
    for (const s of this.sockets) s.destroy();
    return new Promise((ok) => this.outer.close(() => ok()));
  }

  private record(c: Omit<Conn, "n" | "time">): Conn {
    const x: Conn = { n: this.log.length + 1, time: Date.now(), ...c };
    this.log.push(x);
    this.o.say?.(describe(x));
    return x;
  }

  private context(host: string): tls.SecureContext {
    let c = this.contexts.get(host);
    if (!c) {
      c = tls.createSecureContext({ cert: leafCert(this.ca, host), key: this.ca.leafKey.export({ format: "pem", type: "pkcs8" }) as string, minVersion: "TLSv1.2" });
      this.contexts.set(host, c);
    }
    return c;
  }

  // CONNECT host:port: look at the first bytes, then open TLS ourselves, or
  // read plain HTTP, or (not HTTP at all) refuse or pass it through
  private connect(req: http.IncomingMessage, sock: net.Socket, head: Buffer): void {
    const target = req.url ?? "";
    const hp = hostPort(target);
    sock.on("error", () => undefined);
    if (!hp) return void sock.end("HTTP/1.1 400 Bad Request\r\n\r\n");
    const allow = this.o.unwitnessed === "allow";
    if (allow && this.refusedTls.has(target)) {
      // this program would not take our certificate: let it through as it is
      sock.write("HTTP/1.1 200 Connection established\r\n\r\n");
      this.record({ method: "CONNECT", url: target, result: "unwitnessed", passed: true, why: "the program refused witcurl's certificate earlier (it pins its own, or brings its own CA list); tunnelled as it is" });
      return this.tunnel(sock, hp, head);
    }
    sock.write("HTTP/1.1 200 Connection established\r\n\r\n");
    const go = (first: Buffer) => {
      const authority = (scheme: "http" | "https") => (hp.port === (scheme === "https" ? 443 : 80) ? hp.host : target);
      if (first[0] === 0x16) {
        const t = new tls.TLSSocket(sock, { isServer: true, secureContext: this.context(hp.host), ALPNProtocols: ["http/1.1"] });
        let refused = false;
        const refuse = (how: string) => {
          if (refused) return;
          refused = true;
          this.refusedTls.add(target);
          this.record({ method: "CONNECT", url: `https://${authority("https")}`, result: "unwitnessed", passed: false, why: `the program refused witcurl's certificate (it pins its own, or brings its own CA list): ${how}${allow ? "; a retry is let through" : ""}` });
          sock.destroy();
        };
        let ok = false;
        t.once("secure", () => {
          ok = true;
          (t as unknown as Record<symbol, Target>)[TARGET] = { scheme: "https", authority: authority("https") };
          this.inner.emit("connection", t);
        });
        t.on("error", (err) => {
          if (!ok) refuse(err.message.match(/alert [a-z ]+|[^:\n]+$/)?.[0]?.trim() ?? err.message);
        });
        // with TLS 1.3 our side of the handshake is done before the program
        // checks our certificate: one that refuses it just hangs up, with no
        // request
        t.once("close", () => {
          if (ok && !(t as unknown as Record<symbol, boolean>)[ASKED]) refuse("it hung up before asking for anything");
        });
        return;
      }
      if (/^[A-Z]{3,10} \S+ HTTP\/1/.test(first.subarray(0, 64).toString("latin1"))) {
        (sock as unknown as Record<symbol, Target>)[TARGET] = { scheme: "http", authority: authority("http") };
        this.inner.emit("connection", sock);
        return;
      }
      this.record({ method: "CONNECT", url: target, result: "unwitnessed", passed: allow, why: "not HTTP: nobody can witness what flows here" });
      if (allow) this.tunnel(sock, hp, Buffer.alloc(0));
      else sock.destroy();
    };
    if (head.length) {
      sock.unshift(head);
      go(head);
    } else {
      sock.once("data", (d: Buffer) => {
        sock.pause();
        sock.unshift(d);
        go(d);
      });
    }
  }

  private tunnel(sock: net.Socket, hp: { host: string; port: number }, head: Buffer): void {
    const up = net.connect(hp.port, hp.host.replace(/^\[|\]$/g, ""));
    up.on("error", () => sock.destroy());
    sock.on("error", () => up.destroy());
    if (head.length) up.write(head);
    sock.pipe(up);
    up.pipe(sock);
    sock.resume();
  }

  private async request(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const method = req.method ?? "GET";
    const t = (req.socket as unknown as Record<symbol, Target | undefined>)[TARGET];
    (req.socket as unknown as Record<symbol, boolean>)[ASKED] = true;
    let url: string;
    try {
      url = new URL(t ? `${t.scheme}://${t.authority}${req.url}` : (req.url ?? "")).href;
    } catch {
      res.writeHead(400, { "content-type": "text/plain" });
      return void res.end("witcurl: this is a proxy; ask it for an absolute URL\n");
    }
    if (!/^https?:$/.test(new URL(url).protocol)) {
      res.writeHead(400, { "content-type": "text/plain" });
      return void res.end("witcurl: only http and https go through this proxy\n");
    }
    const no = unwitnessableRequest(method, url, req.headers);
    if (this.o.signed) return this.signed(res, method, url, no);
    if (no) {
      if (this.o.unwitnessed === "allow") return this.pass(req, res, method, url, no);
      this.record({ method, url, result: "unwitnessed", passed: false, why: no });
      res.writeHead(403, { "content-type": "text/plain" });
      return void res.end(`witcurl: not witnessed, so not let through: ${no}\n(witcurl run --unwitnessed allow lets such requests through, and records them)\n`);
    }
    // the same url asked twice in one run gets the same, single answer
    let p = this.results.get(url);
    if (!p) {
      p = this.o.witness!(this.o.mapUrl ? this.o.mapUrl(url) : url);
      this.results.set(url, p);
    }
    let r: WitcurlResult;
    try {
      r = await p;
    } catch (err) {
      const msg = (err as Error).message;
      const status = Number(msg.match(/HTTP (\d{3})\b/)?.[1] ?? 502);
      this.record({ method, url, result: "error", passed: false, why: msg });
      res.writeHead(status >= 400 && status < 600 ? status : 502, { "content-type": "text/plain" });
      return void res.end(`witcurl: ${msg}\n`);
    }
    const same = r.witnesses.filter((w) => w.content === r.own).length;
    if (!r.verdict.run) {
      const why = [r.verdict.reason, ...r.why, ...r.notes.filter((n) => /saw sha256|settling|swap|revert|denylist/.test(n))].join("; ");
      this.record({ method, url, result: "refused", passed: false, why, sha256: r.own, size: r.body.length, witnesses: same, quorum: r.quorum });
      res.writeHead(403, { "content-type": "text/plain" });
      return void res.end(`witcurl: refused ${url}: ${why}\n`);
    }
    this.record({ method, url, result: "witnessed", passed: true, sha256: r.own, size: r.body.length, witnesses: same, quorum: r.quorum });
    res.writeHead(200, { "content-type": "application/octet-stream", "content-length": String(r.body.length) });
    res.end(method === "HEAD" ? undefined : r.body);
  }

  // --net-signed: only a release a trusted publisher signed, nothing else
  private async signed(res: http.ServerResponse, method: string, url: string, no: string | null): Promise<void> {
    const refuse = (why: string, status = 403, x: Partial<Conn> = {}) => {
      this.record({ method, url, result: "refused", passed: false, why, ...x });
      res.writeHead(status, { "content-type": "text/plain" });
      res.end(`sigcurl: refused ${url}: ${why}\n`);
    };
    if (no) return refuse(`${no}; only signed downloads get through`);
    let p = this.signedAnswers.get(url);
    if (!p) {
      p = this.o.signed!(url);
      this.signedAnswers.set(url, p);
    }
    let a: SignedAnswer;
    try {
      a = await p;
    } catch (err) {
      return refuse((err as Error).message, 502);
    }
    if (!a.pass || !a.body) return refuse(a.why ?? "not signed", 403, { sha256: a.sha256, release: a.release });
    this.record({ method, url, result: "signed", passed: true, sha256: a.sha256, size: a.body.length, release: a.release, why: `publisher ${a.publisher}` });
    res.writeHead(200, { "content-type": "application/octet-stream", "content-length": String(a.body.length) });
    res.end(method === "HEAD" ? undefined : a.body);
  }

  // --unwitnessed allow: forward the request as it is, and record what came back
  private pass(req: http.IncomingMessage, res: http.ServerResponse, method: string, url: string, why: string): void {
    const u = new URL(url);
    const headers = { ...req.headers };
    for (const h of ["proxy-connection", "proxy-authorization", "connection", "keep-alive"]) delete headers[h];
    headers.host = u.host;
    const hash = crypto.createHash("sha256");
    let size = 0;
    const up = (u.protocol === "https:" ? https : http).request(u, { method, headers }, (ur) => {
      res.writeHead(ur.statusCode ?? 502, ur.headers);
      ur.on("data", (c: Buffer) => {
        hash.update(c);
        size += c.length;
      });
      ur.on("end", () => this.record({ method, url, result: "unwitnessed", passed: true, why: `${why} (HTTP ${ur.statusCode})`, sha256: hash.digest("hex"), size }));
      ur.pipe(res);
    });
    up.on("error", (err) => {
      this.record({ method, url, result: "unwitnessed", passed: false, why: `${why}; ${err.message}` });
      if (!res.headersSent) res.writeHead(502, { "content-type": "text/plain" });
      res.end(`witcurl: ${err.message}\n`);
    });
    req.pipe(up);
  }
}

export function describe(c: Conn): string {
  const label = { witnessed: "WITNESSED", signed: "SIGNED", refused: "REFUSED", error: "ERROR", unwitnessed: c.passed ? "UNWITNESSED, let through" : "UNWITNESSED, blocked" }[c.result];
  const what = c.method === "GET" || c.method === "CONNECT" ? c.url : `${c.method} ${c.url}`;
  const hash = c.sha256 ? `  sha256 ${c.sha256.slice(0, 16)}  ${c.size} bytes` : "";
  const wit = c.witnesses !== undefined ? `  ${c.witnesses} witness(es), quorum ${c.quorum}` : c.release ? `  ${c.release}` : "";
  return `${label}  ${what}${hash}${wit}${c.why ? `\n      ${c.why}` : ""}`;
}

// Inside the sandbox: the network namespace has only loopback. This relay
// (plain JavaScript, run with `node -e`) listens there on WITCURL_PORT,
// carries every connection to the proxy's unix socket, and runs the script
// as its child; it exits with the script's status.
export const RELAY = `
const net = require("node:net");
const { spawn } = require("node:child_process");
const sock = process.env.WITCURL_SOCK;
const srv = net.createServer((c) => {
  const u = net.connect(sock);
  c.on("error", () => u.destroy());
  u.on("error", () => c.destroy());
  c.pipe(u);
  u.pipe(c);
});
srv.listen(Number(process.env.WITCURL_PORT), "127.0.0.1", () => {
  // Node programs the script runs use the proxy too (Node 24+)
  const p = spawn(process.argv[1], process.argv.slice(2), { stdio: "inherit", env: { ...process.env, NODE_USE_ENV_PROXY: "1" } });
  for (const s of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(s, () => p.kill(s));
  p.on("exit", (code, sig) => process.exit(code ?? (sig ? 128 + (require("node:os").constants.signals[sig] || 1) : 1)));
});
`;
