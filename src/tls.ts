// TLS without certificate authorities. A log node's identity is its key, which every client and peer already holds from `sigcurl log add` or
// `--peer url=key`. So a node serves TLS itself, with a self-signed
// certificate on that same key, and a client accepts the connection only if
// the certificate carries the key it expects: pinning, as SSH does. No CA,
// no Let's Encrypt, no DNS name: a bare IP address is enough.
//
// TLS here buys privacy only. Integrity never depended on it: every tree
// head, entry and witness a node serves is signed with its key and checked
// by the client. Reusing that key for TLS is safe because the two kinds of
// signature never share a message format: TLS 1.3 signs 64 spaces, a
// context string and a transcript hash; sigcurl signs "<domain>\n<json>".
// A hybrid key's certificate carries its ECDSA P-384 half (the ML-DSA half
// is in no browser or TLS stack yet); the key exchange is X25519MLKEM768,
// post-quantum, wherever both ends have OpenSSL 3.5 (Node 24+).

import * as crypto from "node:crypto";
import * as http from "node:http";
import * as tls from "node:tls";
import { Readable } from "node:stream";

import { ecPrivateKey, ecPublicKey, isHybrid } from "./crypto.ts";

const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

// DER, just what one certificate needs
function der(tag: number, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  const n = body.length;
  const len = n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
}
const seq = (...p: Buffer[]) => der(0x30, ...p);
const ED25519 = seq(der(0x06, Buffer.from([0x2b, 0x65, 0x70]))); // 1.3.101.112
const ECDSA_SHA384 = seq(der(0x06, Buffer.from("2a8648ce3d040303", "hex"))); // 1.2.840.10045.4.3.3
const name = (cn: string) => seq(der(0x31, seq(der(0x06, Buffer.from([0x55, 0x04, 0x03])), der(0x0c, Buffer.from(cn, "utf8")))));
const time = (s: string) => der(0x18, Buffer.from(s, "ascii")); // GeneralizedTime

// the certificate key a node with this key presents, as DER SPKI
export function tlsSpki(pub: string): Buffer {
  return isHybrid(pub) ? (ecPublicKey(pub).export({ format: "der", type: "spki" }) as Buffer) : Buffer.concat([SPKI_PREFIX, Buffer.from(pub, "hex")]);
}

// a self-signed X.509 v3 certificate for a node's key pair: on the ECDSA
// half of a hybrid key, or on an Ed25519 key
export function selfSignedCert(pub: string, priv: string): { cert: string; key: string } {
  const hybrid = isHybrid(pub);
  const privKey = hybrid ? ecPrivateKey(priv) : crypto.createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(priv, "hex")]), format: "der", type: "pkcs8" });
  const alg = hybrid ? ECDSA_SHA384 : ED25519;
  const spki = tlsSpki(pub);
  const serial = Buffer.from(crypto.createHash("sha256").update(spki).digest().subarray(0, 16));
  serial[0] &= 0x7f; // a positive INTEGER
  const tbs = seq(
    der(0xa0, der(0x02, Buffer.from([2]))), // v3
    der(0x02, serial),
    alg,
    name("sigcurl log node"),
    seq(time("20260101000000Z"), time("99991231235959Z")),
    name("sigcurl log node"),
    spki,
  );
  const sig = crypto.sign(hybrid ? "sha384" : null, tbs, privKey);
  const certDer = seq(tbs, alg, der(0x03, Buffer.from([0]), sig));
  const pem = (label: string, b: Buffer) => `-----BEGIN ${label}-----\n${b.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END ${label}-----\n`;
  return { cert: pem("CERTIFICATE", certDer), key: privKey.export({ format: "pem", type: "pkcs8" }) as string };
}

// Pins: which key each node origin (https://host:port) must present
const pins = new Map<string, string>();

export function registerPin(url: string, key: string): void {
  try {
    const u = new URL(url);
    if (u.protocol === "https:") pins.set(u.origin, key);
  } catch {
    // not a URL: nothing to pin
  }
}

export function registerPins(nodes: { url: string; key: string }[]): void {
  for (const n of nodes) registerPin(n.url, n.key);
}

// The TLS connection to a pinned node: accepted when the certificate's key
// is the node's key, or else (a node behind a proxy with a CA certificate)
// only when the certificate is valid for the host in the usual way.
function connectPinned(u: URL, key: string, signal?: AbortSignal): Promise<tls.TLSSocket> {
  const host = u.hostname.replace(/^\[|\]$/g, "");
  return new Promise((ok, fail) => {
    const s = tls.connect({
      host,
      port: Number(u.port || 443),
      servername: /^[\d.]+$|:/.test(host) ? undefined : host,
      rejectUnauthorized: false,
      ALPNProtocols: ["http/1.1"],
      minVersion: "TLSv1.2",
    });
    const abort = () => s.destroy(new Error("aborted"));
    signal?.addEventListener("abort", abort, { once: true });
    s.once("secureConnect", () => {
      signal?.removeEventListener("abort", abort);
      const got = s.getPeerX509Certificate()?.publicKey.export({ format: "der", type: "spki" }) as Buffer | undefined;
      const want = tlsSpki(key);
      if (got && got.equals(want)) return ok(s);
      if (s.authorized) return ok(s);
      s.destroy();
      fail(new Error(`${u.origin}: TLS certificate is neither this node's key nor valid (${s.authorizationError ?? "unknown"})`));
    });
    s.once("error", fail);
  });
}

export type NodeInit = { method?: string; body?: string | Buffer; headers?: Record<string, string>; signal?: AbortSignal };

// fetch() for talking to log nodes: https to a node whose key is known goes
// over a pinned connection; anything else is the ordinary fetch
export async function nodeFetch(url: string, init: NodeInit = {}): Promise<Response> {
  const u = new URL(url);
  const key = u.protocol === "https:" ? pins.get(u.origin) : undefined;
  if (!key) return fetch(url, init as RequestInit);
  const socket = await connectPinned(u, key, init.signal);
  return new Promise((ok, fail) => {
    const body = init.body === undefined ? undefined : Buffer.from(init.body);
    const req = http.request(
      {
        method: init.method ?? "GET",
        host: u.hostname,
        path: u.pathname + u.search,
        headers: { host: u.host, ...(init.headers ?? {}), ...(body ? { "content-length": String(body.length) } : {}) },
        createConnection: () => socket,
        signal: init.signal,
      },
      (res) => {
        const headers = new Headers();
        for (const [k, v] of Object.entries(res.headers)) if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(", ") : v);
        const status = res.statusCode ?? 0;
        const stream = status === 204 || status === 304 ? null : (Readable.toWeb(res) as ReadableStream<Uint8Array>);
        ok(new Response(stream, { status, headers }));
      },
    );
    req.on("error", fail);
    req.end(body);
  });
}
