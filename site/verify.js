// What the page checks, as witcurl checks it (src/crypto.ts, src/events.ts,
// src/merkle.ts, src/info.ts): canonical JSON, signatures on tree heads,
// answers and entries, and Merkle inclusion proofs. Nothing a node or the
// snapshot says is shown as checked unless it passes here.
//
// Signatures are hybrid (ML-DSA and ECDSA P-384, both must hold; see
// src/crypto.ts), or Ed25519 on entries from before the switch. ECDSA and
// Ed25519 come from the browser (WebCrypto; Ed25519 needs Chrome 137+,
// Firefox 129+, Safari 17+). ML-DSA is in no browser yet: it comes from
// vendor/noble (audited, MIT, pinned: vendor/noble/VENDORED.md), loaded only
// when a hybrid signature is checked.

export const EVENT_DOMAIN = "sigcurl-event-v1";
export const STH_DOMAIN = "sigcurl-sth-v1";
export const ANSWER_DOMAIN = "sigcurl-answer-v1";

const enc = new TextEncoder();

export const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (h) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
export const isHex = (s, bytes) => typeof s === "string" && s.length === bytes * 2 && /^[0-9a-f]+$/.test(s);

export async function sha256(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", typeof data === "string" ? enc.encode(data) : data));
}
export const sha256hex = async (data) => hex(await sha256(data));

// object keys sorted, no whitespace, integers only: the bytes every party signs
export function canonical(v) {
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error(`canonical: non-integer number ${v}`);
    return String(v);
  }
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}

const keys = new Map();
function edKey(pub) {
  if (!keys.has(pub)) keys.set(pub, crypto.subtle.importKey("raw", unhex(pub), { name: "Ed25519" }, false, ["verify"]));
  return keys.get(pub);
}

export async function ed25519Supported() {
  try {
    await edKey("3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29");
    return true;
  } catch {
    return false;
  }
}

// the hybrid parameter sets, as in src/crypto.ts
const PARAMS = {
  pq1: { mldsa: "ml_dsa87", mldsaPub: 2592, mldsaSig: 4627, ecPub: 97, ecSig: 96 },
  pq2: { mldsa: "ml_dsa65", mldsaPub: 1952, mldsaSig: 3309, ecPub: 97, ecSig: 96 },
};
const EC_SPKI = unhex("3076301006072a8648ce3d020106052b81040022036200"); // P-384
const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
function split(s) {
  const m = typeof s === "string" && s.length < 16384 ? s.match(/^(pq\d+):([A-Za-z0-9_-]+)$/) : null;
  return m && PARAMS[m[1]] ? { tag: m[1], p: PARAMS[m[1]], bytes: unb64(m[2]) } : null;
}
export function isPub(s) {
  if (isHex(s, 32)) return true;
  const x = split(s);
  return !!x && x.bytes.length === x.p.mldsaPub + x.p.ecPub && x.bytes[x.p.mldsaPub] === 4;
}
let mldsa = null; // the vendored ML-DSA, once a hybrid signature is checked
const ecKeys = new Map();

export async function verify(domain, body, sig, pub) {
  try {
    const msg = enc.encode(domain + "\n" + canonical(body));
    if (isHex(pub, 32)) return isHex(sig, 64) && (await crypto.subtle.verify({ name: "Ed25519" }, await edKey(pub), unhex(sig), msg));
    const k = split(pub);
    const x = split(sig);
    if (!k || !isPub(pub) || !x || x.p !== k.p || x.bytes.length !== k.p.mldsaSig + k.p.ecSig) return false;
    // both halves, always both
    if (!ecKeys.has(pub)) ecKeys.set(pub, crypto.subtle.importKey("spki", cat(EC_SPKI, k.bytes.subarray(k.p.mldsaPub)), { name: "ECDSA", namedCurve: "P-384" }, false, ["verify"]));
    const e = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-384" }, await ecKeys.get(pub), x.bytes.subarray(k.p.mldsaSig), msg);
    if (!e) return false;
    mldsa ??= import("./vendor/noble/post-quantum/ml-dsa.js");
    const m = (await mldsa)[k.p.mldsa];
    return m.verify(x.bytes.subarray(0, k.p.mldsaSig), msg, k.bytes.subarray(0, k.p.mldsaPub), { context: enc.encode(domain) });
  } catch {
    return false;
  }
}

// as src/crypto.ts keyId: an Ed25519 key's raw bytes, or "<prefix>\n" and a hybrid key's
export async function keyId(pub) {
  if (isHex(pub, 32)) return sha256hex(unhex(pub));
  const x = split(pub);
  if (!x) throw new Error("bad public key");
  return sha256hex(cat(enc.encode(x.tag + "\n"), x.bytes));
}

export async function sthOk(s, pub) {
  if (!s || typeof s !== "object" || (await keyId(pub)) !== s.log || !Number.isSafeInteger(s.size) || s.size < 0 || !isHex(s.root, 32)) return false;
  const { sig, ...body } = s;
  return verify(STH_DOMAIN, body, sig, pub);
}

export function sigOk(e) {
  return !!e && typeof e === "object" && !!e.body && isPub(e.body.signer) && verify(EVENT_DOMAIN, e.body, e.sig, e.body.signer);
}

// Merkle trees, RFC 9162
const cat = (...xs) => {
  const out = new Uint8Array(xs.reduce((n, x) => n + x.length, 0));
  let i = 0;
  for (const x of xs) {
    out.set(x, i);
    i += x.length;
  }
  return out;
};
export const leafHash = (bytes) => sha256(cat(new Uint8Array([0]), bytes));
const nodeHash = (l, r) => sha256(cat(new Uint8Array([1]), l, r));
export const entryBytes = (e) => enc.encode(canonical(e));

export async function verifyInclusion(index, size, leaf, path, root) {
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(size) || index < 0 || index >= size) return false;
  let fn = BigInt(index);
  let sn = BigInt(size - 1);
  let r = leaf;
  for (const p of path) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      r = await nodeHash(p, r);
      if ((fn & 1n) === 0n) {
        while (!((fn & 1n) === 1n || fn === 0n)) {
          fn >>= 1n;
          sn >>= 1n;
        }
      }
    } else {
      r = await nodeHash(r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return sn === 0n && hex(r) === hex(root);
}

// URLs, as witcurl and the nodes hash them
export function unwitnessable(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return "not a URL";
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return "only http(s) URLs are witnessed";
  if (url.length > 2048) return "URL too long";
  if (u.username || u.password) return "URLs with a user or password are not witnessed";
  if (url.includes("?") || url.includes("#")) return "URLs with a query string or fragment (?... or #...) are not witnessed: such links can confirm, unsubscribe or carry a token";
  return null;
}
export const normUrl = (url) => new URL(url).href;
export const urlHash = (url) => sha256hex(normUrl(url));

// Signed answers (src/info.ts)
async function checkSigned(r, nodeKey) {
  if (!r || !r.answer || !(await sthOk(r.sth, nodeKey))) throw new Error("tree head does not verify");
  if (r.answer.node !== nodeKey || !(await verify(ANSWER_DOMAIN, r.answer, r.sig, nodeKey))) throw new Error("answer signature does not verify");
  if (r.answer.size !== r.sth.size || r.answer.root !== r.sth.root) throw new Error("answer not read from the head it names");
  return r.answer;
}

export async function checkAlarmsAnswer(r, nodeKey) {
  const a = await checkSigned(r, nodeKey);
  if (a.kind !== "alarms" || !Array.isArray(a.alarms)) throw new Error("not an alarms answer");
  return a;
}

// a url answer: every entry it names is in the log under the signed head
// (by its inclusion proof), signed by its signer, about this url
export async function checkUrlAnswer(r, nodeKey, hash) {
  const a = await checkSigned(r, nodeKey);
  if (a.kind !== "url" || a.hash !== hash) throw new Error("answer is not about this URL");
  const named = new Set([...a.witnesses, ...a.verdicts]);
  const got = r.entries ?? [];
  if (got.length !== named.size || got.some((p) => !named.has(p.index))) throw new Error("entries do not match what the answer names");
  const byIndex = new Map(got.map((p) => [p.index, p]));
  const root = unhex(a.root);
  for (const p of got) {
    if (!(await sigOk(p.entry))) throw new Error(`entry ${p.index} is not signed by its signer`);
    if (!(await verifyInclusion(p.index, a.size, await leafHash(entryBytes(p.entry)), p.proof.map(unhex), root))) throw new Error(`entry ${p.index} is not in the log`);
  }
  const witnesses = a.witnesses.map((i) => byIndex.get(i).entry);
  const verdicts = a.verdicts.map((i) => byIndex.get(i).entry);
  for (const w of witnesses) {
    const b = w.body;
    if (b.kind !== "witness" || (b.url_hash ?? (b.url ? await urlHash(b.url) : "")) !== hash) throw new Error("a witness of another URL");
  }
  for (const v of verdicts) if (v.body.kind !== "verdict") throw new Error("a verdict that is not one");
  return { answer: a, witnesses, verdicts };
}

// a witness a node just made for us
export async function checkWitness(e, nodeKey, hash) {
  if (!(await sigOk(e))) throw new Error("witness signature does not verify");
  if (e.body.kind !== "witness" || e.body.signer !== nodeKey) throw new Error("not this node's witness");
  if (e.body.url_hash !== hash) throw new Error("a witness of another URL");
  return e;
}
