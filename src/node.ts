// A log node: an append-only, CT-style log of publication and key events,
// a content-addressed blob mirror, and a gossip peer. A node's own checks
// on submit only keep its log tidy; clients trust none of them and verify
// everything again from the entries.
//
// Abuse limits, so a node is neither a free file host nor a flood target:
//  - every client address gets a budget of reads, writes and witness asks
//    per minute (the windows are the Bend core's, see src/limits.ts);
//  - entries are small (8 KB), blobs capped (16 MB) and only stored for a
//    publisher with quota left, the whole store capped by a disk quota;
//  - a blob is served only once a logged publish names it, as a download,
//    never as a web page; an upload nobody publishes is deleted after an
//    hour;
//  - witcurl witnesses keep only the hash and the signed record, never the
//    bytes: users get scripts from the site itself, and keep their own
//    copies. An operator may opt in to an archive of its own (small text
//    shell scripts only, never served), kept past its retention only for
//    verdicts by moderators that operator chose; nobody else's verdict
//    makes a node store anything;
//  - a denylist of hashes (takedowns plus an operator's list) is neither
//    stored, served, published nor witnessed;
//  - free-to-make entries (new publishers, verdicts, ratings) carry proof
//    of work;
//  - the operator can take bytes down: the takedown is itself a logged,
//    signed entry, so removal is public and the history stays intact.

import * as fs from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import * as path from "node:path";

import { generateKey, isHex, isHybrid, keyId, sha256hex, sign, type KeyPair } from "./crypto.ts";
import { nodeFetch, registerPins, selfSignedCert } from "./tls.ts";
import * as Core from "./core.ts";
import { entryBytes, entryHash, legacyAllowed, normUrl, replayKeys, seal, shapeError, signSTH, sigOk, sthOk, TRANSITION_DOMAIN, unwitnessable, urlHash, witnessKey, type Envelope, type PublishBody, type STH, type TakedownBody, type TransitionBody, type WitnessBody } from "./events.ts";
import { readCapped } from "./client.ts";
import { Limiter, type Limit } from "./limits.ts";
import { DEFAULT_POW_BITS, DEFAULT_REFRESH_POW_BITS, DEFAULT_WATCH_POW_BITS, needsPow, powOk, WITNESS_PROTOCOL, witnessPowOk } from "./pow.ts";
import { InfoIndex, SINCE_STEP_MS, signAnswer, type AlarmsAnswer, type UrlAnswer, type UrlsAnswer } from "./info.ts";
import { BYTES_PER_HOUR, JITTER_MS, MAX_DOWNLOAD, registrable, WitnessDesk } from "./witness.ts";
import * as M from "./merkle.ts";

// an entry: a hybrid signature is 6.3 KB and a hybrid key 3.6 KB as text,
// and a key event carries two keys
export const MAX_ENTRY = 32 * 1024;
// The watch list: the urls this node re-checks on its own. Places on it are
// limited, so adding one costs the most work (pow.ts), and:
export const WATCH_TTL_MS = 30 * 24 * 3600_000; // dropped unless a refresh or a watch request renews it
export const WATCH_EVERY_MS = 10 * 60_000; // re-checked this often at best, at random times
export const RECHECK_PER_HOUR = 300; // re-checks of all urls together (half the node's fetch budget)
export const MAX_WATCHED = 2000;
export const WATCHED_PER_DOMAIN = 50; // per registrable domain
export const NEW_WATCHES_PER_IP_DAY = 20;
export const MIN_HOLD_MS = 24 * 3600_000; // a place is never taken over within a day of being paid for
// a witness whose time is further than this from the node's clock is refused,
// so no node can backdate a witness to make a version look settled
export const MAX_WITNESS_SKEW_MS = 2 * 60_000;

export type NodeOpts = {
  allowPrivate: boolean; // witcurl may witness private addresses (tests only)
  powBits: number;
  refreshPowBits: number; // work a client pays to have a watched url fetched again now
  watchPowBits: number; // work a client pays to add a url to the watch list
  maxWatched: number;
  maxBlob: number;
  diskQuota: number; // all blobs together
  publisherQuota: number; // all of one publisher's releases together
  orphanTtlMs: number; // an uploaded blob nobody published
  evidenceTtlMs: number; // how long the operator's archive keeps a script
  keepEvidence: boolean; // the operator's archive: keep (never serve) witnessed scripts
  archiveModerators: Set<string>; // whose malicious verdicts keep a script past retention
  maxEvidence: number; // largest script the archive keeps
  denylist: Set<string>; // sha256 hashes this operator refuses outright
  limitScale: number; // multiplies every per-client budget (tests raise it)
  // behind a TLS proxy on this machine (Caddy) or a platform edge (Fly.io):
  // take the client's address from the proxy's header, but only when the
  // request really comes from loopback or carries the platform's header
  trustProxy: false | "loopback" | "fly";
  // how witnesses fetch: from this local address, through this proxy (Tor:
  // socks5h://127.0.0.1:9050), after a random delay of up to jitterMs
  fetchIface?: string;
  fetchProxy?: string;
  jitterMs: number;
  // the largest download a witness fetches (hashed as it streams, never
  // kept), and the bytes the node fetches an hour in all
  maxFetch: number;
  fetchBytesPerHour: number;
};

export const DEFAULTS: NodeOpts = {
  allowPrivate: false,
  powBits: DEFAULT_POW_BITS,
  refreshPowBits: DEFAULT_REFRESH_POW_BITS,
  watchPowBits: DEFAULT_WATCH_POW_BITS,
  maxWatched: MAX_WATCHED,
  maxBlob: 16 * 1024 * 1024,
  diskQuota: 10 * 1024 ** 3,
  publisherQuota: 512 * 1024 ** 2,
  orphanTtlMs: 3600_000,
  evidenceTtlMs: 90 * 24 * 3600_000,
  keepEvidence: false,
  archiveModerators: new Set(),
  maxEvidence: 256 * 1024,
  denylist: new Set(),
  limitScale: 1,
  jitterMs: JITTER_MS,
  trustProxy: false,
  maxFetch: MAX_DOWNLOAD,
  fetchBytesPerHour: BYTES_PER_HOUR,
};

// per client address, per minute
const READS: Limit = { budget: 1200, windowMs: 60_000 };
const WRITES: Limit = { budget: 60, windowMs: 60_000 };
const WITNESS: Limit = { budget: 20, windowMs: 60_000 };
const INFO: Limit = { budget: 300, windowMs: 60_000 }; // free questions
const NEW_WATCH: Limit = { budget: NEW_WATCHES_PER_IP_DAY, windowMs: 24 * 3600_000 };
const BLOB_MB: Limit = { budget: 512, windowMs: 60_000 }; // megabytes served
// questions this node relays to its peers (/v1/info/peers), from all clients
// together, so a page cannot turn the network into a crowd of askers
const PEER_PULLS: Limit = { budget: 120, windowMs: 60_000 };
const PEER_CACHE_MS = 60_000;

export type Peer = { url: string; key: string };

// a peer's own signed answers about a url, relayed as they came: the asker
// checks them against that peer's key, so the relay cannot change them
export type PeerAnswer = { node: string; url?: unknown; alarms?: unknown; error?: string };

export type Equivocation = { log: string; a: STH; b: STH; why: string };

// a url on the watch list: paid is when a refresh or a watch request last
// paid for it (it renews the place), next when it is due a re-check
export type Watch = { url: string; added: number; paid: number; next: number };

export class LogNode {
  dir: string;
  key: KeyPair;
  id: string;
  opts: NodeOpts;
  entries: Envelope[] = [];
  tree = new M.Tree();
  sigs = new Set<string>();
  names = new Map<string, number[]>();
  publishers = new Map<string, number[]>();
  witnessed = new Map<string, number[]>(); // url hash -> witness entries
  judged = new Map<string, number[]>(); // content hash -> verdict entries
  rated = new Map<string, number[]>(); // moderator -> rating entries
  withdrawn = new Map<string, number[]>(); // name -> withdraw entries
  published = new Set<string>(); // content hashes some publish event names
  evidence = new Map<string, number>(); // content hash -> time first witnessed
  taken = new Set<string>(); // content hashes this operator took down
  used = new Map<string, number>(); // publisher -> bytes of its releases
  uploads = new Map<string, number>(); // unpublished blob -> upload time
  bytes = 0; // all blobs on disk
  desk: WitnessDesk;
  limiter = new Limiter();
  peers: Peer[];
  seen = new Map<string, STH[]>(); // signed heads of every known log, ours included
  checked = new Set<string>(); // head pairs already compared
  equivocations: Equivocation[] = [];
  head: STH | null = null;
  // the watch list, by url hash; kept on disk (watch.json), the only place a
  // node keeps urls in clear, since it must fetch them
  watched = new Map<string, Watch>();
  info = new InfoIndex();
  private answers = new Map<string, { head: string; body: string; etag: string }>();
  private relayed = new Map<string, { at: number; got: Promise<PeerAnswer> }>(); // peer + question -> its answer
  now: () => number = Date.now;

  constructor(dir: string, peers: Peer[] = [], opts: Partial<NodeOpts> | boolean = {}) {
    this.opts = { ...DEFAULTS, ...(typeof opts === "boolean" ? { allowPrivate: opts } : opts) };
    this.desk = new WitnessDesk(this.opts.allowPrivate, { iface: this.opts.fetchIface, proxy: this.opts.fetchProxy }, this.opts.jitterMs);
    this.desk.maxFetch = this.opts.maxFetch;
    this.desk.keepHead = this.opts.maxEvidence;
    this.desk.bytesPerHour = this.opts.fetchBytesPerHour;
    this.dir = dir;
    this.peers = peers;
    fs.mkdirSync(path.join(dir, "blobs"), { recursive: true });
    const kf = path.join(dir, "log-key.json");
    if (!fs.existsSync(kf)) fs.writeFileSync(kf, JSON.stringify(generateKey()), { mode: 0o600 });
    this.key = JSON.parse(fs.readFileSync(kf, "utf8"));
    // an Ed25519 log key gives way to a hybrid one: the old one is kept
    // aside, and signs the transition entry below (once the log is loaded)
    let old: KeyPair | null = null;
    if (!isHybrid(this.key.pub)) {
      old = this.key;
      fs.writeFileSync(path.join(dir, "log-key.ed25519.json"), JSON.stringify(old), { mode: 0o600 });
      this.key = generateKey();
      fs.writeFileSync(kf + ".tmp", JSON.stringify(this.key), { mode: 0o600 });
      fs.renameSync(kf + ".tmp", kf);
    }
    this.id = keyId(this.key.pub);
    const blobs = path.join(dir, "blobs");
    for (const f of fs.readdirSync(blobs)) this.bytes += fs.statSync(path.join(blobs, f)).size;
    const ef = path.join(dir, "entries.jsonl");
    if (fs.existsSync(ef)) {
      for (const line of fs.readFileSync(ef, "utf8").split("\n")) if (line) this.index(JSON.parse(line));
    }
    if (old) {
      const time = this.now();
      const body: TransitionBody = { kind: "transition", old: old.pub, old_sig: sign(TRANSITION_DOMAIN, { new: this.key.pub, time }, old.priv), signer: this.key.pub, time };
      this.submit(seal(body, this.key.priv));
    }
    const wf = path.join(dir, "watch.json");
    if (fs.existsSync(wf)) for (const w of JSON.parse(fs.readFileSync(wf, "utf8")) as Watch[]) this.watched.set(urlHash(w.url), w);
    // blobs on disk that no entry names are uploads waiting to be published
    for (const f of fs.readdirSync(blobs)) {
      if (isHex(f, 32) && !this.published.has(f) && !this.evidence.has(f)) this.uploads.set(f, fs.statSync(path.join(blobs, f)).mtimeMs);
    }
  }

  get leaves(): Buffer[] {
    return this.tree.leaves;
  }

  private index(e: Envelope): void {
    const i = this.entries.length;
    this.entries.push(e);
    this.tree.push(M.leafHash(entryBytes(e)));
    this.sigs.add(e.sig);
    const b = e.body;
    if (b.kind === "publish") {
      this.published.add(b.content);
      this.uploads.delete(b.content);
      this.used.set(b.publisher, (this.used.get(b.publisher) ?? 0) + b.size);
    }
    if (b.kind === "witness" && !this.evidence.has(b.content)) {
      this.evidence.set(b.content, b.time);
      this.uploads.delete(b.content);
    }
    if (b.kind === "takedown" && b.signer === this.key.pub) {
      this.taken.add(b.content);
      this.unlink(b.content);
    }
    const [map, k] =
      b.kind === "publish" ? [this.names, b.name]
      : b.kind === "key" ? [this.publishers, b.publisher]
      : b.kind === "witness" ? [this.witnessed, witnessKey(b)]
      : b.kind === "verdict" ? [this.judged, b.content]
      : b.kind === "withdraw" ? [this.withdrawn, b.name]
      : b.kind === "rating" ? [this.rated, b.moderator]
      : [null, ""];
    if (map) {
      if (!map.has(k)) map.set(k, []);
      map.get(k)!.push(i);
    }
    this.info.add(e, i);
    this.head = null;
  }

  // Submitting
  // ----------

  // the problem with e, or null when it may be appended
  check(e: Envelope): string | null {
    const shape = shapeError(e);
    if (shape) return shape;
    if (entryBytes(e).length > MAX_ENTRY) return "entry too large";
    if (!sigOk(e)) return "bad signature";
    if (this.sigs.has(e.sig)) return "already logged";
    // a hybrid log takes hybrid signatures only (one Ed25519 root rotation
    // aside, until the cutoff: see legacyAllowed)
    if (isHybrid(this.key.pub) && !isHybrid(e.sig) && !legacyAllowed(e)) return "Ed25519 signatures are no longer taken: sign with a hybrid post-quantum key (sigcurl keygen; a publisher rotates its root: sigcurl key rotate)";
    if (needsPow(e) && !powOk(e, this.opts.powBits)) return `needs proof of work (${this.opts.powBits} bits)`;
    const b = e.body;
    if (b.kind === "witness") {
      // a witness from this node or a known peer: the network keeps every
      // node's testimony, not just its own
      if (b.signer !== this.key.pub && !this.peers.some((p) => p.key === b.signer)) return "witness from an unknown node";
      // the url stays out of the public log from now on (older entries keep theirs)
      if (b.url !== undefined) return "a witness must carry the url's origin and hash, not the url";
      if (Math.abs(this.now() - b.time) > MAX_WITNESS_SKEW_MS) return "witness time is too far from this node's clock";
      return null;
    }
    if (b.kind === "transition") {
      // this node's own key change, once
      if (b.signer !== this.key.pub) return "a transition is the node's own";
      return null;
    }
    if (b.kind === "takedown") {
      // our operator's takedowns, and peers' for the record
      if (b.signer !== this.key.pub && !this.peers.some((p) => p.key === b.signer)) return "takedown from an unknown node";
      return null;
    }
    if (b.kind === "withdraw") {
      const hist = (this.publishers.get(b.publisher) ?? []).map((i) => this.entries[i]);
      if (hist.length === 0) return "unknown publisher";
      const ks = replayKeys(b.publisher, hist);
      const sid = ks.ids.get(b.signer);
      if (sid === undefined || !Core.keyActive(ks.ops, sid)) return "signer key is not active";
      const rel = (this.names.get(b.name) ?? []).map((i) => this.entries[i]).find((x) => entryHash(x) === b.event);
      if (!rel || (rel.body as PublishBody).publisher !== b.publisher) return "no such release of this publisher";
      return null;
    }
    if (b.kind === "verdict" || b.kind === "rating") return null;
    if (b.kind === "key") {
      const hist = (this.publishers.get(b.publisher) ?? []).map((i) => this.entries[i]);
      try {
        replayKeys(b.publisher, [...hist, e]);
      } catch (err) {
        return (err as Error).message;
      }
      return null;
    }
    const hist = (this.publishers.get(b.publisher) ?? []).map((i) => this.entries[i]);
    if (hist.length === 0) return "unknown publisher: log its genesis key event first";
    const ks = replayKeys(b.publisher, hist);
    const sid = ks.ids.get(b.signer);
    if (sid === undefined || !Core.keyActive(ks.ops, sid)) return "signer key is not active";
    const prior = (this.names.get(b.name) ?? []).map((i) => this.entries[i].body as PublishBody);
    const last = prior[prior.length - 1];
    if (last && last.publisher !== b.publisher) return `name ${b.name} belongs to another publisher`;
    if (last && b.version <= last.version) return `version ${b.version} is not above ${last.version}`;
    const lastIdx = this.names.get(b.name)?.at(-1);
    const prev = lastIdx === undefined ? null : entryHash(this.entries[lastIdx]);
    if (b.prev !== prev) return "prev does not name this name's last event";
    if (this.denied(b.content)) return "these bytes were taken down by this log's operator";
    if ((this.used.get(b.publisher) ?? 0) + b.size > this.opts.publisherQuota) return "publisher storage quota exceeded";
    const blob = this.blobPath(b.content);
    if (!fs.existsSync(blob) || fs.statSync(blob).size !== b.size) return "upload the blob first";
    return null;
  }

  submit(e: Envelope): { index: number; hash: string } {
    const err = this.check(e);
    if (err) throw new Error(err);
    fs.appendFileSync(path.join(this.dir, "entries.jsonl"), JSON.stringify(e) + "\n");
    this.index(e);
    return { index: this.entries.length - 1, hash: entryHash(e) };
  }

  blobPath(hash: string): string {
    if (!isHex(hash, 32)) throw new Error("bad hash");
    return path.join(this.dir, "blobs", hash);
  }

  private unlink(hash: string): void {
    const f = this.blobPath(hash);
    if (!fs.existsSync(f)) return;
    this.bytes -= fs.statSync(f).size;
    fs.rmSync(f);
  }

  private store(hash: string, data: Buffer): void {
    if (this.denied(hash)) throw new Error("these bytes were taken down by this log's operator");
    if (data.length > this.opts.maxBlob) throw new Error("blob too large");
    if (fs.existsSync(this.blobPath(hash))) return;
    if (this.bytes + data.length > this.opts.diskQuota) throw new Error("this log's storage is full");
    fs.writeFileSync(this.blobPath(hash), data);
    this.bytes += data.length;
  }

  putBlob(hash: string, data: Buffer): void {
    if (sha256hex(data) !== hash) throw new Error("blob does not match its hash");
    this.store(hash, data);
    if (!this.published.has(hash) && !this.evidence.has(hash)) this.uploads.set(hash, this.now());
  }

  // refused outright: taken down here, or on the operator's denylist
  denied(hash: string): boolean {
    return this.taken.has(hash) || this.opts.denylist.has(hash);
  }

  // a blob may be served once a logged publish names it, unless denied
  servable(hash: string): boolean {
    return this.published.has(hash) && !this.denied(hash);
  }

  // deletes uploads nobody published, and old witcurl evidence nobody marked
  gc(): string[] {
    const t = this.now();
    const gone: string[] = [];
    for (const [h, at] of this.uploads) {
      if (t - at > this.opts.orphanTtlMs && !this.published.has(h)) {
        this.unlink(h);
        this.uploads.delete(h);
        gone.push(h);
      }
    }
    for (const [h, at] of this.evidence) {
      if (t - at > this.opts.evidenceTtlMs && !this.published.has(h) && !this.archivedFor(h) && fs.existsSync(this.blobPath(h))) {
        this.unlink(h);
        gone.push(h);
      }
    }
    return gone;
  }

  // the archive outlives its retention only for a malicious verdict by a
  // moderator this operator chose; anyone else's verdicts count for nothing
  private archivedFor(hash: string): boolean {
    return (this.judged.get(hash) ?? []).some((i) => {
      const b = this.entries[i].body;
      return b.kind === "verdict" && b.malicious && this.opts.archiveModerators.has(b.signer);
    });
  }

  // witcurl: fetch url (at most once per window) and log a signed witness of
  // what came back; the bytes go to the operator's archive only if kept
  // recheck: one of this node's own re-checks of a watched url
  async witness(url: string, recheck = false): Promise<{ witness: Envelope; index: number }> {
    if (typeof url !== "string") throw new Error("bad url");
    const no = unwitnessable(url);
    if (no) throw new Error(no);
    url = normUrl(url);
    // a large download is hashed as it streams in: only its head is kept
    const { head, content, size, at, ip } = await this.desk.fetch(url, recheck);
    // denied bytes are not witnessed, so witcurl cannot gather a quorum for them
    if (this.denied(content)) throw new Error("this content is on this log's denylist; not witnessed");
    if (this.opts.keepEvidence && size === head.length && isShellText(head, this.opts.maxEvidence)) this.store(content, head);
    // one witness per (url, content, window): repeated asks get the logged one
    const key = urlHash(url);
    for (const i of [...(this.witnessed.get(key) ?? [])].reverse()) {
      const w = this.entries[i].body as WitnessBody;
      if (w.signer === this.key.pub && w.content === content && w.time === at) return { witness: this.entries[i], index: i };
    }
    // the public log holds the origin and the url's hash, never the url
    const body: WitnessBody = { kind: "witness", origin: new URL(url).origin, url_hash: key, content, size, signer: this.key.pub, time: at, ...(ip ? { ip } : {}) };
    const r = this.submit(seal(body, this.key.priv));
    void this.share(this.entries[r.index]);
    return { witness: this.entries[r.index], index: r.index };
  }

  // A new witness of ours goes into every peer's log too, as witcurl does
  // with the witnesses it gathers. A peer only appends it (check: signed by
  // a peer it knows, fresh); it never fetches anything because of it.
  async share(e: Envelope): Promise<void> {
    registerPins(this.peers);
    await Promise.all(this.peers.map((p) =>
      nodeFetch(`${p.url}/v1/submit`, { method: "POST", body: JSON.stringify(e), headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(15_000) })
        .then((r) => r.body?.cancel())
        .catch(() => undefined), // a peer that is down gets it from the next witcurl user
    ));
  }

  // What the peers already know about a url hash: each peer's own signed
  // answers (/v1/info/url and its alarms), asked through this node for a
  // page that can reach only this node. Read-only questions: no peer fetches
  // or watches anything because of them. Kept a minute; PEER_PULLS caps them.
  async peerAnswers(hash: string, since: number): Promise<PeerAnswer[]> {
    registerPins(this.peers);
    const t = this.now();
    for (const [k, v] of this.relayed) if (t - v.at > PEER_CACHE_MS) this.relayed.delete(k);
    return Promise.all(this.peers.map((p) => {
      const k = `${p.key} ${hash} ${since}`;
      const hit = this.relayed.get(k);
      if (hit) return hit.got;
      if (!this.limiter.take("peer-pulls", { budget: PEER_PULLS.budget * this.opts.limitScale, windowMs: PEER_PULLS.windowMs })) {
        return Promise.resolve({ node: p.key, error: "this node relays few questions a minute; try again soon" });
      }
      const ask = async (path: string): Promise<unknown> => {
        const r = await nodeFetch(`${p.url}${path}`, { signal: AbortSignal.timeout(10_000) });
        const j = JSON.parse((await readCapped(r, 32 << 20)).toString()) as { error?: string };
        if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
        return j;
      };
      const got: Promise<PeerAnswer> = Promise.all([ask(`/v1/info/url?hash=${hash}&since=${since}`), ask(`/v1/info/alarms?hash=${hash}&all=1`)])
        .then(([url, alarms]) => ({ node: p.key, url, alarms }))
        .catch((err) => {
          this.relayed.delete(k); // an error is not kept
          return { node: p.key, error: (err as Error).message };
        });
      this.relayed.set(k, { at: t, got });
      return got;
    }));
  }

  // A witness request, by tier (pow.ts): a refresh of a url this node
  // watches, or a request to watch a new one. who: the client's address.
  async request(url: unknown, tier: unknown, pow: unknown, who: string): Promise<{ witness: Envelope; index: number }> {
    if (typeof url !== "string") throw new Error("bad url");
    if (tier !== "refresh" && tier !== "watch") throw new Error("tier must be refresh or watch");
    const no = unwitnessable(url);
    if (no) throw new Error(no);
    url = normUrl(url);
    const key = urlHash(url);
    const w = this.watched.get(key);
    const t = this.now();
    if (tier === "refresh" && !w) throw Object.assign(new Error("this node does not watch this url: ask with tier watch"), { status: 409 });
    // fetched within the last minute: the same answer for everyone, for free
    if (w && this.desk.isFresh(url)) return this.witness(url);
    const bits = tier === "refresh" ? this.opts.refreshPowBits : this.opts.watchPowBits;
    if (!witnessPowOk(this.key.pub, tier, key, pow, bits, t)) throw new Error(`needs proof of work (${tier}: ${bits} bits, see /v1/info witnessPow)`);
    if (!w) this.admit(url, key, who);
    let r: { witness: Envelope; index: number };
    try {
      r = await this.witness(url);
    } catch (err) {
      // a url whose first fetch fails takes no place on the list
      if (!w) this.watched.delete(key);
      throw err;
    }
    const x = this.watched.get(key);
    if (x) x.paid = t;
    this.saveWatch();
    return r;
  }

  // a new url on the watch list, within its limits: per registrable domain,
  // per client address a day, and the whole list, where the place paid for
  // longest ago is given up, but never within a day of being paid for
  private admit(url: string, key: string, who: string): void {
    const t = this.now();
    const dom = registrable(new URL(url).host);
    if ([...this.watched.values()].filter((w) => registrable(new URL(w.url).host) === dom).length >= WATCHED_PER_DOMAIN) throw Object.assign(new Error(`this node already watches ${WATCHED_PER_DOMAIN} urls on ${dom}`), { status: 429 });
    if (this.watched.size >= this.opts.maxWatched) {
      const [oldKey, old] = [...this.watched.entries()].sort((a, b) => a[1].paid - b[1].paid)[0];
      if (t - old.paid < MIN_HOLD_MS) throw Object.assign(new Error("this node's watch list is full; try again tomorrow"), { status: 429 });
      this.watched.delete(oldKey);
    }
    this.limiter.now = this.now;
    if (!this.limiter.take(`watch:${who}`, { budget: NEW_WATCH.budget * this.opts.limitScale, windowMs: NEW_WATCH.windowMs })) throw Object.assign(new Error(`at most ${NEW_WATCHES_PER_IP_DAY} new urls a day from one address`), { status: 429 });
    this.watched.set(key, { url, added: t, paid: t, next: this.nextCheck() });
  }

  saveWatch(): void {
    const f = path.join(this.dir, "watch.json");
    fs.writeFileSync(f + ".tmp", JSON.stringify([...this.watched.values()]));
    fs.renameSync(f + ".tmp", f);
  }

  // when to re-check a url next: every WATCH_EVERY_MS at best, less often
  // when the list is long, so all re-checks together stay within
  // RECHECK_PER_HOUR; at a random time, so the site cannot recognise the
  // node by a regular schedule
  private nextCheck(): number {
    const every = Math.max(WATCH_EVERY_MS, (this.watched.size * 3600_000) / RECHECK_PER_HOUR);
    return this.now() + Math.round(every * (0.5 + Math.random()));
  }

  // one round of re-checks: every watched url that is due (each counts
  // against the same per-host and per-node fetch budgets as any witness);
  // a place not paid for in WATCH_TTL_MS is given up
  async watchTick(all = false): Promise<void> {
    const t = this.now();
    let changed = false;
    for (const [key, w] of this.watched) {
      if (t - w.paid > WATCH_TTL_MS) {
        this.watched.delete(key);
        changed = true;
        continue;
      }
      if (!all && t < w.next) continue;
      w.next = this.nextCheck();
      try {
        await this.witness(w.url, true);
      } catch {
        // a down site or a spent budget just skips this round
      }
    }
    if (changed) this.saveWatch();
  }


  // the operator removes bytes from this mirror, in public
  takedown(content: string, reason: string): Envelope {
    const body: TakedownBody = { kind: "takedown", content, reason, signer: this.key.pub, time: this.now() };
    const e = seal(body, this.key.priv);
    this.submit(e);
    return e;
  }

  // Tree heads
  // ----------

  // a signed head of the current tree, re-signed when 30s old, so a
  // client can tell a live log from a frozen one
  sth(): STH {
    const t = this.now();
    if (!this.head || this.head.size !== this.entries.length || t - this.head.time > 30_000) {
      this.head = signSTH({ log: this.id, size: this.entries.length, root: this.tree.root().toString("hex"), time: t }, this.key.priv);
      this.remember(this.head);
    }
    return this.head;
  }

  rootAt(size: number): string {
    return this.tree.root(size).toString("hex");
  }

  // Gossip
  // ------

  private remember(s: STH): void {
    if (!this.seen.has(s.log)) this.seen.set(s.log, []);
    const xs = this.seen.get(s.log)!;
    if (!xs.some((x) => x.sig === s.sig)) xs.push(s);
    if (xs.length > 64) xs.splice(0, xs.length - 64);
  }

  private logKey(id: string): string | null {
    if (id === this.id) return this.key.pub;
    return this.peers.find((p) => keyId(p.key) === id)?.key ?? null;
  }

  private logUrl(id: string): string | null {
    return this.peers.find((p) => keyId(p.key) === id)?.url ?? null;
  }

  // takes in a head of any known log; records an equivocation when it
  // conflicts with a head seen before. Answers the conflicts found.
  async ingest(s: STH): Promise<Equivocation[]> {
    const pub = s && typeof s.log === "string" ? this.logKey(s.log) : null;
    if (!pub || !sthOk(s, pub)) throw new Error("unknown log or bad signature");
    const found: Equivocation[] = [];
    for (const old of this.seen.get(s.log) ?? []) {
      // each pair of heads is compared once, so replaying heads cannot
      // make this node hammer a peer with proof requests
      const pair = [old.size, old.root, s.size, s.root].join(":");
      if (this.checked.has(pair)) continue;
      const why = await this.conflict(old, s);
      if (!why) this.checked.add(pair);
      if (why) found.push({ log: s.log, a: old, b: s, why });
    }
    if (this.checked.size > 100_000) this.checked.clear();
    this.remember(s);
    for (const f of found) {
      if (!this.equivocations.some((x) => x.a.sig === f.a.sig && x.b.sig === f.b.sig)) this.equivocations.push(f);
    }
    return found;
  }

  private async conflict(a: STH, b: STH): Promise<string | null> {
    if (a.size === b.size) return a.root === b.root ? null : "two roots for one size";
    const [lo, hi] = a.size < b.size ? [a, b] : [b, a];
    if (lo.size === 0) return null;
    if (a.log === this.id) {
      // our own heads: we hold the leaves
      if (hi.size > this.entries.length) return "head beyond our history";
      return this.rootAt(lo.size) === lo.root && this.rootAt(hi.size) === hi.root ? null : "head not in our history";
    }
    const url = this.logUrl(a.log);
    if (!url) return null;
    registerPins(this.peers);
    try {
      const r = await nodeFetch(`${url}/v1/proof/consistency?first=${lo.size}&second=${hi.size}`, { signal: AbortSignal.timeout(15_000) });
      if (!r.ok) return null; // unreachable is not evidence
      const { proof } = JSON.parse((await readCapped(r, 64 << 20)).toString()) as { proof: string[] };
      const ok = M.verifyConsistency(lo.size, hi.size, Buffer.from(lo.root, "hex"), Buffer.from(hi.root, "hex"), proof.map((x) => Buffer.from(x, "hex")));
      return ok ? null : "heads are not consistent";
    } catch {
      return null;
    }
  }

  // one round: pull every peer's head, push ours to every peer
  async gossipOnce(): Promise<void> {
    registerPins(this.peers);
    const mine = this.sth();
    for (const p of this.peers) {
      try {
        const r = await nodeFetch(`${p.url}/v1/sth`, { signal: AbortSignal.timeout(15_000) });
        if (r.ok) await this.ingest(JSON.parse((await readCapped(r, 64 << 20)).toString()) as STH);
        await nodeFetch(`${p.url}/v1/gossip`, { method: "POST", body: JSON.stringify(mine), headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(15_000) });
      } catch {
        // a peer being down is normal
      }
    }
  }

  // HTTP
  // ----

  // web: only what a web page needs (the browser port, see listenWeb)
  handler(web = false): http.RequestListener {
    return (req, res) => {
      if (cors(req, res)) return;
      if (web && !browserPath(req)) return send(res, 404, { error: "not served on this port: use the node's main port" });
      this.route(req, res).catch((err) => send(res, (err as { status?: number }).status ?? 400, { error: (err as Error).message }));
    };
  }

  private limit(req: http.IncomingMessage, cls: string, l: Limit, cost = 1): void {
    const who = clientAddress(req, this.opts.trustProxy);
    const scaled = { budget: l.budget * this.opts.limitScale, windowMs: l.windowMs };
    for (let i = 0; i < cost; i++) {
      if (!this.limiter.take(`${cls}:${who}`, scaled)) throw Object.assign(new Error(`rate limit (${cls}); slow down`), { status: 429 });
    }
  }

  // an info answer: made once per head, then served as it is (with an etag,
  // so a client that has it gets a 304)
  private answer(req: http.IncomingMessage, res: http.ServerResponse, key: string, make: (sth: STH) => unknown): void {
    const sth = this.sth();
    let a = this.answers.get(key);
    if (!a || a.head !== sth.sig) {
      const body = JSON.stringify(make(sth));
      a = { head: sth.sig, body, etag: `"${sha256hex(body).slice(0, 32)}"` };
      if (this.answers.size > 10_000) this.answers.clear();
      this.answers.set(key, a);
    }
    if (req.headers["if-none-match"] === a.etag) {
      res.writeHead(304, { etag: a.etag });
      return void res.end();
    }
    res.writeHead(200, { "content-type": "application/json", "x-content-type-options": "nosniff", etag: a.etag, "cache-control": "no-cache" });
    res.end(a.body);
  }

  private async route(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const u = new URL(req.url ?? "/", "http://x");
    const q = (k: string) => {
      const v = Number(u.searchParams.get(k));
      if (!Number.isSafeInteger(v) || v < 0) throw new Error(`bad ${k}`);
      return v;
    };
    const p = u.pathname;
    const write = req.method !== "GET";
    this.limit(req, write ? "write" : "read", write ? WRITES : READS);
    if (req.method === "GET" && p === "/v1/sth") return send(res, 200, this.sth());
    if (req.method === "GET" && p === "/v1/info") return send(res, 200, { log: this.id, key: this.key.pub, peers: this.peers, powBits: this.opts.powBits, witnessProtocol: WITNESS_PROTOCOL, witnessPow: { info: 0, refresh: this.opts.refreshPowBits, watch: this.opts.watchPowBits } });
    // info: free, from the index, kept until the log grows (see info.ts)
    if (req.method === "GET" && p.startsWith("/v1/info/")) {
      this.limit(req, "info", INFO);
      const kind = p.slice(9);
      const ask = (k: string) => u.searchParams.get(k) ?? undefined;
      let key: string;
      let make: (sth: STH) => unknown;
      if (kind === "url") {
        const hash = ask("hash") ?? "";
        if (!isHex(hash, 32)) throw new Error("bad hash");
        const since = Math.floor((Number(ask("since") ?? 0) || 0) / SINCE_STEP_MS) * SINCE_STEP_MS;
        key = `url ${hash} ${since} ${this.opts.denylist.size} ${this.watched.has(hash)}`;
        make = (sth) => {
          const { witnesses, verdicts, denied } = this.info.url(hash, since, (c) => this.denied(c));
          const a: UrlAnswer = { kind: "url", node: this.key.pub, hash, since, size: sth.size, root: sth.root, watched: this.watched.has(hash), witnesses, verdicts, denied };
          const proven = [...new Set([...witnesses, ...verdicts])].map((i) => ({ index: i, entry: this.entries[i], proof: this.tree.inclusion(i, sth.size).map((x) => x.toString("hex")) }));
          return signAnswer(a, this.key, sth, proven);
        };
      } else if (kind === "peers") {
        const hash = ask("hash") ?? "";
        if (!isHex(hash, 32)) throw new Error("bad hash");
        const since = Math.floor((Number(ask("since") ?? 0) || 0) / SINCE_STEP_MS) * SINCE_STEP_MS;
        return send(res, 200, { answers: await this.peerAnswers(hash, since) });
      } else if (kind === "alarms") {
        const f = { domain: ask("domain"), ip: ask("ip"), key: ask("hash"), since: ask("since") === undefined ? undefined : Number(ask("since")), all: ask("all") === "1" };
        key = `alarms ${JSON.stringify(f)}`;
        make = (sth) => {
          const problems = this.equivocations.map((q) => `log ${q.log.slice(0, 16)} showed two histories: ${q.why}`);
          const a: AlarmsAnswer = { kind: "alarms", node: this.key.pub, filter: f, size: sth.size, root: sth.root, alarms: this.info.alarms(f, problems, this.now()) };
          return signAnswer(a, this.key, sth);
        };
      } else if (kind === "urls") {
        const f = { domain: ask("domain"), ip: ask("ip") };
        if (!f.domain && !f.ip) throw new Error("ask by domain or ip");
        key = `urls ${JSON.stringify(f)}`;
        make = (sth) => signAnswer({ kind: "urls", node: this.key.pub, filter: f, size: sth.size, root: sth.root, urls: this.info.urls(f, (k) => this.watched.has(k)) } as UrlsAnswer, this.key, sth);
      } else return send(res, 404, { error: "not found" });
      return this.answer(req, res, key, make);
    }
    if (req.method === "GET" && p === "/v1/entries") {
      const start = q("start");
      const end = Math.min(q("end"), this.entries.length, start + 1000);
      return send(res, 200, { entries: this.entries.slice(start, end) });
    }
    if (req.method === "GET" && p === "/v1/proof/inclusion") {
      const index = q("index");
      const size = q("size");
      if (size > this.entries.length || index >= size) throw new Error("out of range");
      return send(res, 200, { proof: this.tree.inclusion(index, size).map((x) => x.toString("hex")) });
    }
    if (req.method === "GET" && p === "/v1/proof/consistency") {
      const first = q("first");
      const second = q("second");
      if (second > this.entries.length || first > second) throw new Error("out of range");
      const proof = first === 0 ? [] : this.tree.consistency(first, second);
      return send(res, 200, { proof: proof.map((x) => x.toString("hex")) });
    }
    if (req.method === "GET" && p.startsWith("/v1/name/")) {
      return send(res, 200, { indices: this.names.get(decodeURIComponent(p.slice(9))) ?? [] });
    }
    if (req.method === "GET" && p.startsWith("/v1/publisher/")) {
      return send(res, 200, { indices: this.publishers.get(p.slice(14)) ?? [] });
    }
    if (req.method === "GET" && p.startsWith("/v1/blob/")) {
      const h = p.slice(9);
      const f = this.blobPath(h);
      if (!this.servable(h) || !fs.existsSync(f)) return send(res, 404, { error: this.denied(h) ? "taken down by this log's operator" : "no such blob" });
      const data = fs.readFileSync(f);
      this.limit(req, "blob-mb", BLOB_MB, Math.max(1, Math.ceil(data.length / (1 << 20))));
      // bytes to verify and run, never a page to render
      res.writeHead(200, {
        "content-type": "application/octet-stream",
        "content-disposition": `attachment; filename="${h}"`,
        "x-content-type-options": "nosniff",
        "content-security-policy": "sandbox; default-src 'none'",
      });
      res.end(data);
      return;
    }
    if (req.method === "PUT" && p.startsWith("/v1/blob/")) {
      this.putBlob(p.slice(9), await body(req, this.opts.maxBlob));
      return send(res, 200, { ok: true });
    }
    if (req.method === "POST" && p === "/v1/submit") {
      return send(res, 200, this.submit(JSON.parse((await body(req, MAX_ENTRY * 2)).toString())));
    }
    if (req.method === "POST" && p === "/v1/witness") {
      this.limit(req, "witness", WITNESS);
      const { url, tier, pow } = JSON.parse((await body(req, 1 << 14)).toString()) as { url: unknown; tier: unknown; pow?: unknown };
      return send(res, 200, await this.request(url, tier, pow, clientAddress(req, this.opts.trustProxy)));
    }
    if (req.method === "GET" && p === "/v1/witnessed") {
      // by the url's hash (?hash=), or by the url, hashed here (?url=)
      const url = u.searchParams.get("url");
      const key = u.searchParams.get("hash") ?? (url && !unwitnessable(url) ? urlHash(url) : "");
      return send(res, 200, { indices: this.witnessed.get(key) ?? [] });
    }
    if (req.method === "GET" && p.startsWith("/v1/judged/")) {
      return send(res, 200, { indices: this.judged.get(p.slice(11)) ?? [] });
    }
    if (req.method === "POST" && p === "/v1/gossip") {
      const found = await this.ingest(JSON.parse((await body(req, 1 << 16)).toString()));
      return send(res, 200, { equivocations: found });
    }
    if (req.method === "GET" && p === "/v1/gossip") {
      const log = u.searchParams.get("log") ?? "";
      return send(res, 200, { sths: this.seen.get(log) ?? [] });
    }
    if (req.method === "GET" && p === "/v1/equivocations") return send(res, 200, { equivocations: this.equivocations.slice(-100) });
    send(res, 404, { error: "not found" });
  }

  // tls: serve https with a self-signed certificate on this node's own key;
  // clients and peers pin that key (src/tls.ts), so no CA or DNS name is needed
  listen(port: number, host = "127.0.0.1", gossipMs = 10_000, tls = false): Promise<http.Server> {
    const so = { requestTimeout: 30_000, headersTimeout: 10_000, keepAliveTimeout: 5_000, maxHeaderSize: 16 * 1024 };
    const srv: http.Server = tls
      ? https.createServer({ ...so, ...selfSignedCert(this.key.pub, this.key.priv), minVersion: "TLSv1.2" }, this.handler())
      : http.createServer(so, this.handler());
    srv.maxConnections = 1024;
    srv.maxHeadersCount = 50;
    const timer = gossipMs > 0 ? setInterval(() => void this.gossipOnce(), gossipMs) : null;
    const gc = setInterval(() => void this.gc(), 10 * 60_000);
    const watch = gossipMs > 0 ? setInterval(() => void this.watchTick(), 60_000) : null;
    srv.on("close", () => {
      if (timer) clearInterval(timer);
      if (watch) clearInterval(watch);
      clearInterval(gc);
    });
    return new Promise((ok) => srv.listen(port, host, () => ok(srv)));
  }

  // A second https port, for web browsers. A browser cannot pin a key, so
  // this port shows a certificate from a CA for the node's IP address (Let's
  // Encrypt, see deploy/install-vm.sh). That gives the CA no say over what
  // a page believes: the page checks every tree head, answer and witness
  // against the node keys it ships with, as the CLI does. A CA that misissued
  // could read which URL hashes a visitor asks about, or block the page;
  // it could not make the page accept a forged answer. Only what a page
  // needs is served here (browserPath). The certificate files are read
  // again every hour: Let's Encrypt's IP certificates live six days.
  async listenWeb(port: number, host: string, certFile: string, keyFile: string): Promise<https.Server> {
    const read = () => ({ cert: fs.readFileSync(certFile), key: fs.readFileSync(keyFile) });
    const so = { requestTimeout: 30_000, headersTimeout: 10_000, keepAliveTimeout: 5_000, maxHeaderSize: 16 * 1024 };
    const srv = https.createServer({ ...so, ...read(), minVersion: "TLSv1.2" }, this.handler(true));
    srv.maxConnections = 1024;
    srv.maxHeadersCount = 50;
    const reload = setInterval(() => {
      try {
        srv.setSecureContext({ ...read(), minVersion: "TLSv1.2" });
      } catch {
        // keep the certificate we have until the files are back
      }
    }, 3600_000);
    srv.on("close", () => clearInterval(reload));
    await new Promise<void>((ok) => srv.listen(port, host, () => ok()));
    return srv;
  }
}

// What a web page may ask from any origin (CORS): the tree head, the node's
// info and its free signed answers (its peers' too, relayed), and witness
// requests. Nodes keep no
// cookies or sessions, so "*" shows a page nothing that curl could not get.
const BROWSER_PATH = /^\/v1\/(sth|info|info\/(url|alarms|urls|peers)|witness)$/;

export function browserPath(req: http.IncomingMessage): boolean {
  return BROWSER_PATH.test(new URL(req.url ?? "/", "http://x").pathname);
}

// sets the CORS headers on browser paths; answers a preflight (true)
export function cors(req: http.IncomingMessage, res: http.ServerResponse): boolean {
  if (!browserPath(req)) return false;
  res.setHeader("access-control-allow-origin", "*");
  res.setHeader("access-control-expose-headers", "etag");
  if (req.method !== "OPTIONS") return false;
  res.writeHead(204, { "access-control-allow-methods": "GET, POST", "access-control-allow-headers": "content-type, if-none-match", "access-control-max-age": "86400" });
  res.end();
  return true;
}

// small, valid UTF-8 text with no NUL that reads as a shell script: the
// only thing an archive keeps, so it cannot hold images, archives or media
export function isShellText(data: Buffer, max: number): boolean {
  if (data.length === 0 || data.length > max || data.includes(0)) return false;
  const text = data.toString("utf8");
  if (Buffer.from(text, "utf8").length !== data.length || text.includes("\uFFFD")) return false;
  return /^#!.*\b(sh|bash|zsh|dash|ksh)\b/.test(text) || /^\s*(#|set |export |if |echo |[a-zA-Z_]+=)/m.test(text);
}

// the address rate limits are kept for. "loopback": a proxy on this
// machine (Caddy) appends the client's address to X-Forwarded-For; "fly":
// Fly.io's edge sets Fly-Client-IP and nothing reaches the app around it.
// Each trusts only its own header, so a client cannot pick its address.
export function clientAddress(req: http.IncomingMessage, trustProxy: false | "loopback" | "fly"): string {
  const direct = req.socket.remoteAddress ?? "?";
  if (trustProxy === "fly") {
    const fly = req.headers["fly-client-ip"];
    return typeof fly === "string" && fly ? fly : direct;
  }
  if (trustProxy === "loopback") {
    const loopback = direct === "127.0.0.1" || direct === "::1" || direct === "::ffff:127.0.0.1";
    const xff = req.headers["x-forwarded-for"];
    // the proxy appends the address it saw: the last entry is the trusted one
    if (loopback && typeof xff === "string" && xff) return xff.split(",").at(-1)!.trim();
  }
  return direct;
}

function send(res: http.ServerResponse, code: number, v: unknown): void {
  if (res.headersSent) return void res.end();
  res.writeHead(code, { "content-type": "application/json", "x-content-type-options": "nosniff" });
  res.end(JSON.stringify(v));
}

function body(req: http.IncomingMessage, max: number): Promise<Buffer> {
  const declared = Number(req.headers["content-length"] ?? 0);
  if (declared > max) {
    req.destroy();
    return Promise.reject(new Error("body too large"));
  }
  return new Promise((ok, fail) => {
    const parts: Buffer[] = [];
    let n = 0;
    req.on("data", (c: Buffer) => {
      n += c.length;
      if (n > max) {
        fail(new Error("body too large"));
        req.destroy();
      } else parts.push(c);
    });
    req.on("end", () => ok(Buffer.concat(parts)));
    req.on("error", fail);
  });
}
