// A log node: an append-only, CT-style log of publication and key events,
// a content-addressed blob mirror, and a gossip peer. A node's own checks
// on submit only keep its log tidy; clients trust none of them and verify
// everything again from the entries.

import * as fs from "node:fs";
import * as http from "node:http";
import * as path from "node:path";

import { generateKey, isHex, keyId, sha256hex, type KeyPair } from "./crypto.ts";
import * as Core from "./core.ts";
import { entryBytes, entryHash, replayKeys, seal, shapeError, signSTH, sigOk, sthOk, type Envelope, type KeyBody, type PublishBody, type STH, type WitnessBody } from "./events.ts";
import { WitnessDesk } from "./witness.ts";
import * as M from "./merkle.ts";

export const MAX_BLOB = 64 * 1024 * 1024;

export type Peer = { url: string; key: string };

export type Equivocation = { log: string; a: STH; b: STH; why: string };

export class LogNode {
  dir: string;
  key: KeyPair;
  id: string;
  entries: Envelope[] = [];
  leaves: Buffer[] = [];
  names = new Map<string, number[]>();
  publishers = new Map<string, number[]>();
  witnessed = new Map<string, number[]>(); // url -> witness entries
  judged = new Map<string, number[]>(); // content hash -> verdict entries
  rated = new Map<string, number[]>(); // moderator -> rating entries
  withdrawn = new Map<string, number[]>(); // name -> withdraw entries
  desk: WitnessDesk;
  peers: Peer[];
  seen = new Map<string, STH[]>(); // signed heads of every known log, ours included
  equivocations: Equivocation[] = [];
  head: STH | null = null;
  now: () => number = Date.now;

  constructor(dir: string, peers: Peer[] = [], allowPrivate = false) {
    this.desk = new WitnessDesk(allowPrivate);
    this.dir = dir;
    this.peers = peers;
    fs.mkdirSync(path.join(dir, "blobs"), { recursive: true });
    const kf = path.join(dir, "log-key.json");
    if (!fs.existsSync(kf)) fs.writeFileSync(kf, JSON.stringify(generateKey()), { mode: 0o600 });
    this.key = JSON.parse(fs.readFileSync(kf, "utf8"));
    this.id = keyId(this.key.pub);
    const ef = path.join(dir, "entries.jsonl");
    if (fs.existsSync(ef)) {
      for (const line of fs.readFileSync(ef, "utf8").split("\n")) if (line) this.index(JSON.parse(line));
    }
  }

  private index(e: Envelope): void {
    const i = this.entries.length;
    this.entries.push(e);
    this.leaves.push(M.leafHash(entryBytes(e)));
    const b = e.body;
    const [map, k] =
      b.kind === "publish" ? [this.names, b.name]
      : b.kind === "key" ? [this.publishers, b.publisher]
      : b.kind === "witness" ? [this.witnessed, b.url]
      : b.kind === "verdict" ? [this.judged, b.content]
      : b.kind === "withdraw" ? [this.withdrawn, b.name]
      : [this.rated, b.moderator];
    if (!map.has(k)) map.set(k, []);
    map.get(k)!.push(i);
    this.head = null;
  }

  // Submitting
  // ----------

  // the problem with e, or null when it may be appended
  check(e: Envelope): string | null {
    const shape = shapeError(e);
    if (shape) return shape;
    if (!sigOk(e)) return "bad signature";
    const b = e.body;
    if (b.kind === "witness") {
      // a witness from this node or a known peer: the network keeps every
      // node's testimony, not just its own
      if (b.signer !== this.key.pub && !this.peers.some((p) => p.key === b.signer)) return "witness from an unknown node";
      if (this.entries.some((x) => x.sig === e.sig)) return "already logged";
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
      if (this.entries.some((x) => x.sig === e.sig)) return "already logged";
      return null;
    }
    if (b.kind === "verdict" || b.kind === "rating") {
      if (this.entries.some((x) => x.sig === e.sig)) return "already logged";
      return null;
    }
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

  putBlob(hash: string, data: Buffer): void {
    if (sha256hex(data) !== hash) throw new Error("blob does not match its hash");
    fs.writeFileSync(this.blobPath(hash), data);
  }

  // lcurl: fetch url (at most once per window), keep the bytes as
  // evidence, and log a signed witness of what came back
  async witness(url: string, page?: string): Promise<{ witness: Envelope; index: number }> {
    if (typeof url !== "string" || url.length > 2048) throw new Error("bad url");
    const { body: data, at } = await this.desk.fetch(url, page);
    const content = sha256hex(data);
    if (!fs.existsSync(this.blobPath(content))) fs.writeFileSync(this.blobPath(content), data);
    // one witness per (url, content, window): repeated asks get the logged one
    for (const i of [...(this.witnessed.get(url) ?? [])].reverse()) {
      const w = this.entries[i].body as WitnessBody;
      if (w.signer === this.key.pub && w.content === content && w.time === at) return { witness: this.entries[i], index: i };
    }
    const body: WitnessBody = { kind: "witness", url, content, size: data.length, signer: this.key.pub, time: at };
    const r = this.submit(seal(body, this.key.priv));
    return { witness: this.entries[r.index], index: r.index };
  }

  // Tree heads
  // ----------

  // a signed head of the current tree, re-signed when 30s old, so a
  // client can tell a live log from a frozen one
  sth(): STH {
    const t = this.now();
    if (!this.head || this.head.size !== this.entries.length || t - this.head.time > 30_000) {
      this.head = signSTH({ log: this.id, size: this.entries.length, root: M.rootOf(this.leaves).toString("hex"), time: t }, this.key.priv);
      this.remember(this.head);
    }
    return this.head;
  }

  rootAt(size: number): string {
    return M.rootOf(this.leaves.slice(0, size)).toString("hex");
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
      const why = await this.conflict(old, s);
      if (why) found.push({ log: s.log, a: old, b: s, why });
    }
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
      return this.rootAt(lo.size) === lo.root && this.rootAt(hi.size) === hi.root ? null : "head not in our history";
    }
    const url = this.logUrl(a.log);
    if (!url) return null;
    try {
      const r = await fetch(`${url}/v1/proof/consistency?first=${lo.size}&second=${hi.size}`);
      if (!r.ok) return null; // unreachable is not evidence
      const { proof } = (await r.json()) as { proof: string[] };
      const ok = M.verifyConsistency(lo.size, hi.size, Buffer.from(lo.root, "hex"), Buffer.from(hi.root, "hex"), proof.map((x) => Buffer.from(x, "hex")));
      return ok ? null : "heads are not consistent";
    } catch {
      return null;
    }
  }

  // one round: pull every peer's head, push ours to every peer
  async gossipOnce(): Promise<void> {
    const mine = this.sth();
    for (const p of this.peers) {
      try {
        const r = await fetch(`${p.url}/v1/sth`);
        if (r.ok) await this.ingest((await r.json()) as STH);
        await fetch(`${p.url}/v1/gossip`, { method: "POST", body: JSON.stringify(mine), headers: { "content-type": "application/json" } });
      } catch {
        // a peer being down is normal
      }
    }
  }

  // HTTP
  // ----

  handler(): http.RequestListener {
    return (req, res) => {
      this.route(req, res).catch((err) => send(res, 400, { error: (err as Error).message }));
    };
  }

  private async route(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const u = new URL(req.url ?? "/", "http://x");
    const q = (k: string) => {
      const v = Number(u.searchParams.get(k));
      if (!Number.isSafeInteger(v) || v < 0) throw new Error(`bad ${k}`);
      return v;
    };
    const p = u.pathname;
    if (req.method === "GET" && p === "/v1/sth") return send(res, 200, this.sth());
    if (req.method === "GET" && p === "/v1/info") return send(res, 200, { log: this.id, key: this.key.pub, peers: this.peers });
    if (req.method === "GET" && p === "/v1/entries") {
      const start = q("start");
      const end = Math.min(q("end"), this.entries.length, start + 1000);
      return send(res, 200, { entries: this.entries.slice(start, end) });
    }
    if (req.method === "GET" && p === "/v1/proof/inclusion") {
      const index = q("index");
      const size = q("size");
      if (size > this.entries.length || index >= size) throw new Error("out of range");
      return send(res, 200, { proof: M.inclusionProof(index, this.leaves.slice(0, size)).map((x) => x.toString("hex")) });
    }
    if (req.method === "GET" && p === "/v1/proof/consistency") {
      const first = q("first");
      const second = q("second");
      if (second > this.entries.length || first > second) throw new Error("out of range");
      const proof = first === 0 ? [] : M.consistencyProof(first, this.leaves.slice(0, second));
      return send(res, 200, { proof: proof.map((x) => x.toString("hex")) });
    }
    if (req.method === "GET" && p.startsWith("/v1/name/")) {
      return send(res, 200, { indices: this.names.get(decodeURIComponent(p.slice(9))) ?? [] });
    }
    if (req.method === "GET" && p.startsWith("/v1/publisher/")) {
      return send(res, 200, { indices: this.publishers.get(p.slice(14)) ?? [] });
    }
    if (req.method === "GET" && p.startsWith("/v1/blob/")) {
      const f = this.blobPath(p.slice(9));
      if (!fs.existsSync(f)) return send(res, 404, { error: "no such blob" });
      res.writeHead(200, { "content-type": "application/octet-stream" });
      res.end(fs.readFileSync(f));
      return;
    }
    if (req.method === "PUT" && p.startsWith("/v1/blob/")) {
      this.putBlob(p.slice(9), await body(req, MAX_BLOB));
      return send(res, 200, { ok: true });
    }
    if (req.method === "POST" && p === "/v1/submit") {
      return send(res, 200, this.submit(JSON.parse((await body(req, 1 << 20)).toString())));
    }
    if (req.method === "POST" && p === "/v1/witness") {
      const { url, page } = JSON.parse((await body(req, 1 << 14)).toString()) as { url: string; page?: string };
      return send(res, 200, await this.witness(url, page));
    }
    if (req.method === "GET" && p === "/v1/witnessed") {
      return send(res, 200, { indices: this.witnessed.get(u.searchParams.get("url") ?? "") ?? [] });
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
    if (req.method === "GET" && p === "/v1/equivocations") return send(res, 200, { equivocations: this.equivocations });
    send(res, 404, { error: "not found" });
  }

  listen(port: number, host = "127.0.0.1", gossipMs = 10_000): Promise<http.Server> {
    const srv = http.createServer(this.handler());
    const timer = gossipMs > 0 ? setInterval(() => void this.gossipOnce(), gossipMs) : null;
    srv.on("close", () => timer && clearInterval(timer));
    return new Promise((ok) => srv.listen(port, host, () => ok(srv)));
  }
}

function send(res: http.ServerResponse, code: number, v: unknown): void {
  res.writeHead(code, { "content-type": "application/json" });
  res.end(JSON.stringify(v));
}

function body(req: http.IncomingMessage, max: number): Promise<Buffer> {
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
