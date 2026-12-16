// The objects a log holds. The core object is the publication event: a
// publisher's signed statement "name@version is the blob with this sha256".
// Key events let a publisher's root key add, revoke and rotate keys. Every
// log entry is a signed envelope; its leaf bytes are canonical(envelope).

import * as net from "node:net";

import { canonical, isHex, isHybrid, isPub, isSig, keyId, sha256hex, sign, verify, type Json } from "./crypto.ts";

export const EVENT_DOMAIN = "sigcurl-event-v1";
export const STH_DOMAIN = "sigcurl-sth-v1";

export type PublishBody = {
  kind: "publish";
  name: string;
  version: number; // a release number: strictly increasing per name
  content: string; // sha256 of the artifact, hex
  size: number;
  publisher: string; // id of the publisher's genesis root key
  signer: string; // public key that signed this event
  prev: string | null; // hash of this name's previous publish event
  time: number; // ms since epoch, informational
};

export type KeyBody = {
  kind: "key";
  publisher: string;
  seq: number; // 0, 1, 2, ... per publisher
  op: "genesis" | "add" | "revoke" | "rotate";
  key: string; // the key the op is about; for genesis and rotate, the new root
  signer: string; // the root key that signed this op
  prev: string | null; // hash of the publisher's previous key event
  time: number;
};

// witcurl: a log node's signed testimony "at time, url served these bytes".
// The log is public, so it does not hold the URL: only its origin (scheme,
// host, port), for looking up a site or an address, and the SHA-256 of the
// whole URL, which anyone who knows the URL can compute. Witnesses made
// before this held the url itself; they are still read.
export type WitnessBody = {
  kind: "witness";
  origin?: string; // https://host[:port]
  url_hash?: string; // sha256 of the normalized url (urlHash)
  url?: string; // older witnesses only
  content: string; // sha256 of what the node received
  size: number;
  signer: string; // the witnessing node's log key
  time: number;
  ip?: string; // the address the bytes came from (absent through a proxy, and on older witnesses)
};

// a moderator's judgement of some bytes; anyone may be a moderator
export type VerdictBody = {
  kind: "verdict";
  content: string;
  malicious: boolean;
  note: string;
  signer: string; // the moderator's key
  time: number;
};

// one key's rating of a moderator, from -1 to 1; reputation is built from these
export type RatingBody = {
  kind: "rating";
  moderator: string;
  score: number;
  signer: string;
  time: number;
};

// a publisher withdrawing one of its releases: logged, permanent, and
// signed by a key that is active when the client checks
export type WithdrawBody = {
  kind: "withdraw";
  publisher: string;
  name: string;
  event: string; // hash of the publish event withdrawn
  reason: string;
  signer: string;
  time: number;
};

// a log operator removed some bytes from its mirror (illegal content,
// a court order). The hash and this record stay in the log for good; only
// that operator's copy of the bytes is gone.
export type TakedownBody = {
  kind: "takedown";
  content: string;
  reason: string;
  signer: string; // the log node's key
  time: number;
};

// A log node moving from an Ed25519 key to a hybrid one says so once, in its
// own log: signed by the new key (signer), with the old key's signature on
// the new key (old_sig) for the record. Clients learn the new key from their
// config, never from this entry.
export type TransitionBody = {
  kind: "transition";
  old: string; // the Ed25519 key
  old_sig: string; // the old key's signature on { new, time } (TRANSITION_DOMAIN)
  signer: string; // the new, hybrid key
  time: number;
};
export const TRANSITION_DOMAIN = "sigcurl-transition-v1";

// Until then, a publisher whose root key is Ed25519 may hand its root to a
// hybrid key with an Ed25519-signed rotate; after it, Ed25519 signs nothing
// new. Before the cutoff a quantum attacker could forge such a rotate, so
// publishers should rotate early.
export const LEGACY_ROTATE_UNTIL = Date.UTC(2027, 6, 1);

// whether an entry may carry an Ed25519 signature in a log that has gone
// hybrid: only a publisher's root rotating to a hybrid key, before the cutoff
export function legacyAllowed(e: Envelope): boolean {
  const b = e.body;
  return b.kind === "key" && b.op === "rotate" && isHybrid(b.key) && b.time < LEGACY_ROTATE_UNTIL;
}

export type Body = PublishBody | KeyBody | WitnessBody | VerdictBody | RatingBody | WithdrawBody | TakedownBody | TransitionBody;
// pow: a proof-of-work nonce, required by nodes for the entries anyone can
// make for free (a new publisher, a moderator's verdict, a rating)
export type Envelope = { body: Body; sig: string; pow?: string };

// "service/file": an optional namespace, then a name
export const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}(\/[a-z0-9][a-z0-9._-]{0,63})?$/;

export function entryBytes(e: Envelope): Buffer {
  return Buffer.from(canonical(e as unknown as Json));
}

export function entryHash(e: Envelope): string {
  return sha256hex(entryBytes(e));
}

export function seal(body: Body, priv: string): Envelope {
  return { body, sig: sign(EVENT_DOMAIN, body as unknown as Json, priv) };
}

export function sigOk(e: Envelope): boolean {
  return verify(EVENT_DOMAIN, e.body as unknown as Json, e.sig, e.body.signer);
}

// Shape check, so later code can trust field types. Returns an error or null.
export function shapeError(e: unknown): string | null {
  const x = e as Envelope;
  if (!x || typeof x !== "object" || !x.body || typeof x.body !== "object") return "not an envelope";
  if (!isSig(x.sig)) return "bad sig";
  if (Object.keys(x).some((k) => k !== "body" && k !== "sig" && k !== "pow")) return "unknown envelope field";
  if (x.pow !== undefined && (typeof x.pow !== "string" || !/^[0-9a-f]{1,32}$/.test(x.pow))) return "bad pow";
  const b = x.body as Body;
  const keys = Object.keys(b).sort().join(",");
  const nat = (n: unknown) => Number.isSafeInteger(n) && (n as number) >= 0;
  const hashOrNull = (h: unknown) => h === null || isHex(h, 32);
  if (b.kind === "publish") {
    if (keys !== "content,kind,name,prev,publisher,signer,size,time,version") return "bad publish fields";
    if (typeof b.name !== "string" || !NAME_RE.test(b.name)) return "bad name";
    if (!nat(b.version) || b.version < 1) return "bad version";
    if (!isHex(b.content, 32) || !nat(b.size)) return "bad content";
    if (!isHex(b.publisher, 32) || !isPub(b.signer) || !hashOrNull(b.prev) || !nat(b.time)) return "bad publish";
    return null;
  }
  if (b.kind === "key") {
    if (keys !== "key,kind,op,prev,publisher,seq,signer,time") return "bad key fields";
    if (!["genesis", "add", "revoke", "rotate"].includes(b.op)) return "bad op";
    if (!nat(b.seq) || !isPub(b.key) || !isPub(b.signer) || !isHex(b.publisher, 32)) return "bad key event";
    if (!hashOrNull(b.prev) || !nat(b.time)) return "bad key event";
    return null;
  }
  if (b.kind === "takedown") {
    if (keys !== "content,kind,reason,signer,time") return "bad takedown fields";
    if (!isHex(b.content, 32) || typeof b.reason !== "string" || b.reason.length > 500 || !isPub(b.signer) || !nat(b.time)) return "bad takedown";
    return null;
  }
  if (b.kind === "withdraw") {
    if (keys !== "event,kind,name,publisher,reason,signer,time") return "bad withdraw fields";
    if (typeof b.name !== "string" || !NAME_RE.test(b.name) || !isHex(b.event, 32) || !isHex(b.publisher, 32)) return "bad withdraw";
    if (typeof b.reason !== "string" || b.reason.length > 500 || !isPub(b.signer) || !nat(b.time)) return "bad withdraw";
    return null;
  }
  if (b.kind === "witness") {
    const k = keys.replace(",ip,", ",");
    if (k !== "content,kind,origin,signer,size,time,url_hash" && k !== "content,kind,signer,size,time,url") return "bad witness fields";
    if (b.ip !== undefined && (typeof b.ip !== "string" || b.ip.length > 45 || net.isIP(b.ip) === 0)) return "bad witness ip";
    if (b.url !== undefined && (typeof b.url !== "string" || b.url.length > 2048 || !/^https?:\/\//.test(b.url))) return "bad url";
    if (b.url_hash !== undefined && !isHex(b.url_hash, 32)) return "bad url hash";
    if (b.origin !== undefined && (typeof b.origin !== "string" || b.origin.length > 300 || !/^https?:\/\//.test(b.origin) || originOf(b.origin) !== b.origin)) return "bad origin";
    if (!isHex(b.content, 32) || !nat(b.size) || !isPub(b.signer) || !nat(b.time)) return "bad witness";
    return null;
  }
  if (b.kind === "verdict") {
    if (keys !== "content,kind,malicious,note,signer,time") return "bad verdict fields";
    if (!isHex(b.content, 32) || typeof b.malicious !== "boolean" || typeof b.note !== "string" || b.note.length > 1000) return "bad verdict";
    if (!isPub(b.signer) || !nat(b.time)) return "bad verdict";
    return null;
  }
  if (b.kind === "transition") {
    if (keys !== "kind,old,old_sig,signer,time") return "bad transition fields";
    if (!isHex(b.old, 32) || !isHex(b.old_sig, 64) || !isHybrid(b.signer) || !isPub(b.signer) || !nat(b.time)) return "bad transition";
    if (!verify(TRANSITION_DOMAIN, { new: b.signer, time: b.time }, b.old_sig, b.old)) return "the old key did not sign this transition";
    return null;
  }
  if (b.kind === "rating") {
    if (keys !== "kind,moderator,score,signer,time") return "bad rating fields";
    if (!isPub(b.moderator) || ![-1, 0, 1].includes(b.score) || !isPub(b.signer) || !nat(b.time)) return "bad rating";
    return null;
  }
  return "unknown kind";
}

// Key history
// -----------
// A publisher is named by the id of its genesis root key. Its key events
// form a hash chain (seq, prev), each signed by the root key current at
// that point. A rotate hands the root to a new key. A revoked key is
// revoked for good, its past signatures included: a compromised key's
// events stop verifying once its owner revokes it.

export type KeyOp = { op: "add" | "revoke"; id: number };

export type KeyState = {
  publisher: string;
  root: string;
  ids: Map<string, number>; // key -> small Nat id, in order of first mention
  ops: KeyOp[]; // the add/revoke history, as the Bend core reads it
  head: string | null; // hash of the last key event
  seq: number;
};

// Replays a publisher's key events in log order; throws on a broken chain.
export function replayKeys(publisher: string, events: Envelope[]): KeyState {
  const st: KeyState = { publisher, root: "", ids: new Map(), ops: [], head: null, seq: 0 };
  const idOf = (k: string) => {
    if (!st.ids.has(k)) st.ids.set(k, st.ids.size);
    return st.ids.get(k)!;
  };
  for (const e of events) {
    const b = e.body as KeyBody;
    if (b.kind !== "key" || b.publisher !== publisher) throw new Error("not this publisher's key event");
    if (b.seq !== st.seq || b.prev !== st.head) throw new Error(`key chain broken at seq ${b.seq}`);
    if (!sigOk(e)) throw new Error(`bad signature on key event ${b.seq}`);
    if (b.seq === 0) {
      if (b.op !== "genesis" || b.key !== b.signer || keyId(b.key) !== publisher) throw new Error("bad genesis");
      st.root = b.key;
      st.ops.push({ op: "add", id: idOf(b.key) });
    } else {
      if (b.signer !== st.root) throw new Error(`key event ${b.seq} not signed by the current root`);
      if (b.op === "genesis") throw new Error("second genesis");
      if (b.op === "add") st.ops.push({ op: "add", id: idOf(b.key) });
      if (b.op === "revoke") st.ops.push({ op: "revoke", id: idOf(b.key) });
      if (b.op === "rotate") {
        st.ops.push({ op: "revoke", id: idOf(st.root) });
        st.ops.push({ op: "add", id: idOf(b.key) });
        st.root = b.key;
      }
    }
    st.head = entryHash(e);
    st.seq++;
  }
  if (!st.root) throw new Error("publisher has no genesis");
  return st;
}

// Signed tree heads
// -----------------

export type STHBody = { log: string; size: number; root: string; time: number };
export type STH = STHBody & { sig: string };

export function signSTH(body: STHBody, priv: string): STH {
  return { ...body, sig: sign(STH_DOMAIN, body, priv) };
}

export function sthOk(s: STH, logPub: string): boolean {
  if (!s || keyId(logPub) !== s.log || !Number.isSafeInteger(s.size) || s.size < 0 || !isHex(s.root, 32)) return false;
  const { sig, ...body } = s;
  return verify(STH_DOMAIN, body, sig, logPub);
}

// URLs in witnesses
// -----------------

// the form every party hashes: what URL parsing makes of it
export function normUrl(url: string): string {
  return new URL(url).href;
}

export function urlHash(url: string): string {
  return sha256hex(normUrl(url));
}

export function originOf(url: string): string | null {
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

// a witness's url hash and origin, for either form
export function witnessKey(b: WitnessBody): string {
  return b.url_hash ?? urlHash(b.url!);
}

export function witnessOrigin(b: WitnessBody): string {
  return b.origin ?? new URL(b.url!).origin;
}

// why a url cannot be witnessed, or null: only plain https (or http) URLs,
// no query string or fragment (links that confirm, unsubscribe or carry a
// token are not for a public network to follow), no user or password
export function unwitnessable(url: string): string | null {
  let u: URL;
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
