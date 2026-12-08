// Hashing, canonical encoding and Ed25519 signatures. Everything here is a
// thin wrapper over node:crypto (OpenSSL); sigcurl implements no primitive.

import * as crypto from "node:crypto";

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

// Ed25519
// -------

export type KeyPair = { pub: string; priv: string }; // raw 32-byte keys, hex

const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export function generateKey(): KeyPair {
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

// A key's id is the sha256 of its raw public key.
export function keyId(pub: string): string {
  return sha256hex(Buffer.from(pub, "hex"));
}

// Every signature is over "<domain>\n<canonical body>", so a signature made
// for one purpose (an event, a tree head) never verifies as another.
export function sign(domain: string, body: Json, priv: string): string {
  const msg = Buffer.from(domain + "\n" + canonical(body));
  return crypto.sign(null, msg, privKey(priv)).toString("hex");
}

export function verify(domain: string, body: Json, sig: unknown, pub: string): boolean {
  if (!isHex(sig, 64)) return false;
  try {
    const msg = Buffer.from(domain + "\n" + canonical(body));
    return crypto.verify(null, msg, pubKey(pub), Buffer.from(sig, "hex"));
  } catch {
    return false;
  }
}
