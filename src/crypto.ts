// Hashing, canonical encoding and signatures. Everything here is a
// thin wrapper over node:crypto (OpenSSL); sigcurl implements no primitive.

import * as crypto from "node:crypto";
import * as fs from "node:fs";

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

export function sha256(data: Uint8Array | string): Buffer {
  return crypto.createHash("sha256").update(data).digest();
}

export function sha256hex(data: Uint8Array | string): string {
  return sha256(data).toString("hex");
}

// Canonical JSON: object keys sorted, no whitespace, integers only. Two
// parties that agree on a value agree on its bytes, so signatures and
// hashes are over canonical(value).
export function canonical(v: Json): string {
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error(`canonical: non-integer number ${v}`);
    return String(v);
  }
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  const keys = Object.keys(v).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonical(v[k] as Json)).join(",") + "}";
}

export function isHex(s: unknown, bytes: number): s is string {
  return typeof s === "string" && s.length === bytes * 2 && /^[0-9a-f]+$/.test(s);
}

// Signatures
// ----------
//
// Hybrid post-quantum: ML-DSA (FIPS 204, with the signature's domain as its
// context string) AND ECDSA (SHA-384) over the same message; a signature
// verifies only when both halves do. ML-DSA holds against a quantum
// computer; ECDSA holds if a flaw turns up in the young ML-DSA. A key or
// signature names its parameter set in a prefix ("pq1:"), so the set can
// change without guessing. Ed25519 keys and signatures (64 and 128 hex
// characters) still verify, for entries logged before the switch; new keys
// are hybrid (see verifyLegacyBefore in client.ts for where old ones count).

type Params = { mldsa: string; mldsaPub: number; mldsaSig: number; curve: string; hash: string; ecPub: number; ecSig: number };

// the parameter sets, by prefix; HYBRID is the one new keys use
export const PARAMS: Record<string, Params> = {
  pq1: { mldsa: "ml-dsa-87", mldsaPub: 2592, mldsaSig: 4627, curve: "P-384", hash: "sha384", ecPub: 97, ecSig: 96 },
  pq2: { mldsa: "ml-dsa-65", mldsaPub: 1952, mldsaSig: 3309, curve: "P-384", hash: "sha384", ecPub: 97, ecSig: 96 },
};
export const HYBRID = "pq1";

export type KeyPair = { pub: string; priv: string };

const b64 = (b: Buffer) => b.toString("base64url");
const unb64 = (s: string) => Buffer.from(s, "base64url");
// what DER wraps around a raw key, per algorithm
const SPKI = new Map<string, Buffer>();
const PKCS8_SEED = new Map<string, Buffer>();
function prefixes(alg: string): { spki: Buffer; pkcs8: Buffer } {
  if (!SPKI.has(alg)) {
    const k = crypto.generateKeyPairSync(alg as "ml-dsa-87");
    const raw = Buffer.from(k.publicKey.export({ format: "jwk" }).pub as string, "base64url");
    const spki = k.publicKey.export({ format: "der", type: "spki" });
    const pkcs8 = k.privateKey.export({ format: "der", type: "pkcs8" });
    SPKI.set(alg, spki.subarray(0, spki.length - raw.length));
    PKCS8_SEED.set(alg, pkcs8.subarray(0, pkcs8.length - 32));
  }
  return { spki: SPKI.get(alg)!, pkcs8: PKCS8_SEED.get(alg)! };
}
const EC_SPKI = Buffer.from("3076301006072a8648ce3d020106052b81040022036200", "hex"); // P-384

function split(s: unknown): { tag: string; p: Params; bytes: Buffer } | null {
  if (typeof s !== "string" || s.length > 16384) return null;
  const m = s.match(/^(pq\d+):([A-Za-z0-9_-]+)$/);
  if (!m || !PARAMS[m[1]]) return null;
  return { tag: m[1], p: PARAMS[m[1]], bytes: unb64(m[2]) };
}

export function generateKey(tag = HYBRID): KeyPair {
  const p = PARAMS[tag];
  const m = crypto.generateKeyPairSync(p.mldsa as "ml-dsa-87");
  const e = crypto.generateKeyPairSync("ec", { namedCurve: p.curve });
  const mPub = Buffer.from(m.publicKey.export({ format: "jwk" }).pub as string, "base64url");
  const ePub = e.publicKey.export({ format: "der", type: "spki" }).subarray(EC_SPKI.length);
  const seed = m.privateKey.export({ format: "der", type: "pkcs8" }).subarray(prefixes(p.mldsa).pkcs8.length);
  const ePriv = e.privateKey.export({ format: "der", type: "pkcs8" });
  return { pub: `${tag}:${b64(Buffer.concat([mPub, ePub]))}`, priv: `${tag}:${b64(Buffer.concat([seed, ePriv]))}` };
}

// a public key, hybrid or (from before the switch) Ed25519
export function isPub(s: unknown): s is string {
  if (isHex(s, 32)) return true;
  const x = split(s);
  return x !== null && x.bytes.length === x.p.mldsaPub + x.p.ecPub && x.bytes[x.p.mldsaPub] === 4;
}

// a signature's shape (verify() decides whether it holds)
export function isSig(s: unknown): s is string {
  if (isHex(s, 64)) return true;
  const x = split(s);
  return x !== null && x.bytes.length === x.p.mldsaSig + x.p.ecSig;
}

// a public key given on the command line: the key itself, or a file that
// holds it (a key pair's .json, or the key alone), since a hybrid key is
// 3.6 KB of text
export function pubArg(x: string | undefined): string | null {
  if (x === undefined) return null;
  if (isPub(x)) return x;
  try {
    const t = fs.readFileSync(x, "utf8").trim();
    const k = t.startsWith("{") ? (JSON.parse(t) as { pub?: unknown }).pub : t;
    return isPub(k) ? k : null;
  } catch {
    return null;
  }
}

export function isPriv(s: unknown): s is string {
  if (isHex(s, 32)) return true;
  const x = split(s);
  return x !== null && x.bytes.length > 32;
}

export const isHybrid = (s: unknown): boolean => typeof s === "string" && /^pq\d+:/.test(s);

function hybridPub(pub: string): { p: Params; m: crypto.KeyObject; e: crypto.KeyObject } {
  const x = split(pub);
  if (!x || !isPub(pub)) throw new Error("bad public key");
  const m = crypto.createPublicKey({ key: Buffer.concat([prefixes(x.p.mldsa).spki, x.bytes.subarray(0, x.p.mldsaPub)]), format: "der", type: "spki" });
  const e = crypto.createPublicKey({ key: Buffer.concat([EC_SPKI, x.bytes.subarray(x.p.mldsaPub)]), format: "der", type: "spki" });
  return { p: x.p, m, e };
}

function hybridPriv(priv: string): { p: Params; m: crypto.KeyObject; e: crypto.KeyObject } {
  const x = split(priv);
  if (!x || x.bytes.length < 33) throw new Error("bad private key");
  const m = crypto.createPrivateKey({ key: Buffer.concat([prefixes(x.p.mldsa).pkcs8, x.bytes.subarray(0, 32)]), format: "der", type: "pkcs8" });
  const e = crypto.createPrivateKey({ key: x.bytes.subarray(32), format: "der", type: "pkcs8" });
  return { p: x.p, m, e };
}

// the ECDSA half of a hybrid key: what a node's TLS certificate carries (tls.ts)
export function ecPublicKey(pub: string): crypto.KeyObject {
  return hybridPub(pub).e;
}
export function ecPrivateKey(priv: string): crypto.KeyObject {
  return hybridPriv(priv).e;
}

// Ed25519, for what was signed before the switch
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export function generateEd25519Key(): KeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "der", type: "spki" }).subarray(SPKI_PREFIX.length);
  const priv = privateKey.export({ format: "der", type: "pkcs8" }).subarray(PKCS8_PREFIX.length);
  return { pub: Buffer.from(pub).toString("hex"), priv: Buffer.from(priv).toString("hex") };
}

function pubKey(pub: string): crypto.KeyObject {
  if (!isHex(pub, 32)) throw new Error("bad ed25519 public key");
  return crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(pub, "hex")]), format: "der", type: "spki" });
}

function privKey(priv: string): crypto.KeyObject {
  if (!isHex(priv, 32)) throw new Error("bad ed25519 private key");
  return crypto.createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, Buffer.from(priv, "hex")]), format: "der", type: "pkcs8" });
}

// A key's id: the sha256 of its raw Ed25519 key, or of "<prefix>\n" and the
// hybrid key's bytes (so ids of different kinds never collide)
export function keyId(pub: string): string {
  if (isHex(pub, 32)) return sha256hex(Buffer.from(pub, "hex"));
  const x = split(pub);
  if (!x) throw new Error("bad public key");
  return sha256hex(Buffer.concat([Buffer.from(x.tag + "\n"), x.bytes]));
}

// Every signature is over "<domain>\n<canonical body>", so a signature made
// for one purpose (an event, a tree head) never verifies as another; ML-DSA
// also takes the domain as its context.
export function sign(domain: string, body: Json, priv: string): string {
  const msg = Buffer.from(domain + "\n" + canonical(body));
  if (isHex(priv, 32)) return crypto.sign(null, msg, privKey(priv)).toString("hex");
  const k = hybridPriv(priv);
  const m = crypto.sign(null, msg, { key: k.m, context: Buffer.from(domain) });
  const e = crypto.sign(k.p.hash, msg, { key: k.e, dsaEncoding: "ieee-p1363" });
  return `${split(priv)!.tag}:${b64(Buffer.concat([m, e]))}`;
}

export function verify(domain: string, body: Json, sig: unknown, pub: string): boolean {
  try {
    const msg = Buffer.from(domain + "\n" + canonical(body));
    if (isHex(pub, 32)) return isHex(sig, 64) && crypto.verify(null, msg, pubKey(pub), Buffer.from(sig, "hex"));
    const x = split(sig);
    const k = hybridPub(pub);
    if (!x || x.p !== k.p || x.bytes.length !== k.p.mldsaSig + k.p.ecSig) return false;
    // both halves, always both: neither alone is enough
    const m = crypto.verify(null, msg, { key: k.m, context: Buffer.from(domain) }, x.bytes.subarray(0, k.p.mldsaSig));
    const e = crypto.verify(k.p.hash, msg, { key: k.e, dsaEncoding: "ieee-p1363" }, x.bytes.subarray(k.p.mldsaSig));
    return m && e;
  } catch {
    return false;
  }
}
