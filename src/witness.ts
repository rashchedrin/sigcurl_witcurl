// How a log node fetches a URL for witcurl, without becoming a weapon.
//  - Only http(s), never private, loopback or link-local addresses (checked
//    at connect time, per redirect hop, so DNS rebinding cannot slip by).
//  - No query string, fragment or credentials in the URL (events.ts
//    unwitnessable): a node does not follow links that confirm, unsubscribe
//    or carry a token. The node never hands the bytes out, only their hash.
//  - Each URL is fetched at most once per window per node, however many
//    clients ask; each host at most HOST_PER_HOUR times an hour, each
//    registrable domain DOMAIN_PER_HOUR, and each address the node connects
//    to IP_PER_HOUR, so many names pointed at one victim (wildcard DNS,
//    sslip.io) share one budget.
//  - A script may redirect to another host (installers often point at
//    GitHub Releases or a CDN), but each host it lands on is charged from
//    its own hourly budget, so no URL can aim the network at a victim for
//    more than that budget.
//  - The whole node fetches at most GLOBAL_PER_HOUR scripts an hour and
//    MAX_INFLIGHT at a time, and a client pays proof of work for every
//    request to every node (pow.ts).
//  - Size and time are capped.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import * as dns from "node:dns";
import * as net from "node:net";

import { Limiter } from "./limits.ts";

export const MAX_SCRIPT = 5 * 1024 * 1024;
// a download an installer makes (a release archive, a binary): what a node
// witnesses at most, hashing as it reads and keeping none of it, and what
// witcurl's proxy hands an installer at most
export const MAX_DOWNLOAD = 512 * 1024 * 1024;
// bytes a node fetches an hour: from one address, and in all; re-checks of
// watched urls may use only half of the node's total
export const BYTES_PER_ADDR_HOUR = 4 * 1024 ** 3;
export const BYTES_PER_HOUR = 32 * 1024 ** 3;
export const MAX_PAGE = 256 * 1024; // a page the client reads for its curl | sh lines
export const WINDOW_MS = 60_000;
export const HOST_PER_HOUR = 30;
export const DOMAIN_PER_HOUR = 60;
export const IP_PER_HOUR = 30;
export const GLOBAL_PER_HOUR = 600;
export const MAX_INFLIGHT = 8;
// a node waits a random 0..JITTER_MS before it fetches, so its request does
// not land a fixed few milliseconds after the client's
export const JITTER_MS = 3_000;

// Every fetch, the client's and the witnesses', is made by the system curl
// binary, not by Node: the site sees the same User-Agent, headers, TLS
// handshake (JA3/JA4) and HTTP/2 settings as from `curl -fsSL URL | sh`, so
// it cannot serve witnesses one script and curl users another by looking at
// the request. SIGCURL_CURL names another binary.
export const CURL = process.env.SIGCURL_CURL || "curl";

// onHop: called with each redirect target's host before it is fetched, so a
// redirect is charged to the host it lands on
// iface: the local address to fetch from (curl --interface)
// proxy: fetch through this proxy (curl --proxy), e.g. socks5h://127.0.0.1:9050 for Tor
// proxyEnv: honour the user's http(s)_proxy / all_proxy, as curl itself would
// onAddr: called with the address each request connects to, before it is
// made (not through a proxy, which resolves the name itself)
// truncate: past max, keep the first max bytes and stop reading, instead of failing
// digest: hash the whole body as it streams in and keep only its first
// `digest` bytes, so a node can witness a large download without holding it
export type FetchOpts = { allowPrivate?: boolean; max?: number; sameHost?: boolean; onHop?: (host: string) => void; onAddr?: (addr: string) => void; truncate?: boolean; iface?: string; proxy?: string; proxyEnv?: boolean; digest?: number };

export type Fetched = { url: string; body: Buffer; sha256: string; size: number };

// the registrable domain of a host, approximately: the last two labels, or
// three under a few well-known multi-label suffixes. Without the full Public
// Suffix List some sites share a budget they should not (and the reverse),
// which only moves where a limit bites; the per-address budget is the bound.
const SUFFIXES = new Set(["co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "co.in", "co.nz", "co.za", "com.tr", "com.mx", "github.io", "gitlab.io", "pages.dev", "vercel.app", "netlify.app", "herokuapp.com"]);
export function registrable(host: string): string {
  const h = host.replace(/:\d+$/, "").replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  if (net.isIP(h)) return h;
  const l = h.split(".");
  return l.slice(SUFFIXES.has(l.slice(-2).join(".")) ? -3 : -2).join(".");
}

export function isPrivate(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || a >= 224;
  }
  const x = ip.toLowerCase();
  if (x.startsWith("::ffff:")) return isPrivate(x.slice(7));
  return x === "::" || x === "::1" || x.startsWith("fc") || x.startsWith("fd") || x.startsWith("fe8") || x.startsWith("fe9")
    || x.startsWith("fea") || x.startsWith("feb") || x.startsWith("ff");
}

// the address to connect to: resolved here, refused if any answer is
// private, and handed to curl with --resolve, so curl connects exactly to
// the address that was checked (no second lookup, so no DNS rebinding)
async function pinAddress(host: string, allowPrivate: boolean): Promise<string | null> {
  const bare = host.replace(/^\[|\]$/g, "");
  if (net.isIP(bare)) {
    if (isPrivate(bare) && !allowPrivate) throw new Error(`refusing private address ${bare}`);
    return null; // an IP literal needs no resolving
  }
  const list = await dns.promises.lookup(bare, { all: true });
  const bad = list.find((a) => isPrivate(a.address));
  if (bad && !allowPrivate) throw new Error(`refusing private address ${bad.address}`);
  if (list.length === 0) throw new Error(`${bare}: no address`);
  return list[0].family === 6 ? `[${list[0].address}]` : list[0].address;
}

// GET with the guard, up to 3 redirects, a size cap and a timeout (15 s for
// a script; a large download may take longer while it keeps moving)
export async function guardedGet(url: string, o: FetchOpts = {}): Promise<Fetched> {
  let u = new URL(url);
  for (let hop = 0; hop < 4; hop++) {
    if (u.protocol !== "https:" && !(u.protocol === "http:" && o.allowPrivate)) throw new Error(`only https URLs: ${u.href}`);
    const r = await get1(u, o);
    if (r.status >= 300 && r.status < 400 && r.location) {
      const next = new URL(r.location, u);
      if (o.sameHost && next.host !== u.host) throw new Error(`redirect to another host (${next.host}) refused`);
      if (next.host !== u.host) o.onHop?.(next.host);
      u = next;
      continue;
    }
    if (r.status !== 200) throw new Error(`${u.href}: HTTP ${r.status}`);
    return { url: u.href, body: r.body, sha256: r.sha256 ?? createHash("sha256").update(r.body).digest("hex"), size: r.size ?? r.body.length };
  }
  throw new Error("too many redirects");
}

const MARK = "@@sigcurl-status ";

async function get1(u: URL, o: FetchOpts): Promise<{ status: number; location?: string; body: Buffer; sha256?: string; size?: number }> {
  const max = o.max ?? MAX_SCRIPT;
  // a script must arrive within 15 s; a large download may take up to 10
  // minutes, but is dropped once it moves slower than 64 KB/s for 20 s
  const time = max > MAX_SCRIPT ? ["--max-time", "600", "--speed-limit", "65536", "--speed-time", "20"] : ["--max-time", "15"];
  const args = ["-q", "--silent", "--show-error", "--globoff", "--proto", o.allowPrivate ? "=http,https" : "=https", "--max-redirs", "0", ...time, ...(o.truncate ? ["--include"] : ["--max-filesize", String(max)]), "--output", "-", "--write-out", `%{stderr}\n${MARK}%{http_code} %{redirect_url}\n`];
  // through a proxy (Tor) the proxy resolves the name; otherwise pin the checked address
  if (!o.proxy) {
    const ip = await pinAddress(u.hostname, o.allowPrivate ?? false);
    o.onAddr?.((ip ?? u.hostname).replace(/^\[|\]$/g, ""));
    if (ip) args.push("--resolve", `${u.hostname}:${u.port || (u.protocol === "https:" ? 443 : 80)}:${ip}`);
  } else args.push("--proxy", o.proxy);
  if (o.iface) args.push("--interface", o.iface);
  args.push("--", u.href);
  // a clean environment: no curlrc (-q), no proxy unless asked
  const env: Record<string, string> = { PATH: process.env.PATH ?? "/usr/bin:/bin" };
  if (o.proxyEnv) for (const k of ["http_proxy", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"]) if (process.env[k]) env[k] = process.env[k]!;
  return new Promise((ok, fail) => {
    const p = spawn(CURL, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    // truncate: the headers come first in the output (--include), then up to max of body
    const cap = o.truncate ? max + 64 * 1024 : max;
    const parts: Buffer[] = [];
    let n = 0;
    let err = "";
    let tooBig = false;
    let cut = false;
    const hash = o.digest !== undefined && !o.truncate ? createHash("sha256") : null;
    p.stdout.on("data", (c: Buffer) => {
      if (tooBig || cut) return;
      if (hash && n + c.length <= cap) {
        // keep only the head; the hash sees every byte
        hash.update(c);
        if (n < o.digest!) parts.push(c.subarray(0, o.digest! - n));
        n += c.length;
        return;
      }
      if (n + c.length > cap) {
        if (o.truncate) {
          parts.push(c.subarray(0, cap - n));
          cut = true;
        } else tooBig = true;
        p.kill("SIGKILL");
      } else parts.push(c);
      n += c.length;
    });
    p.stderr.on("data", (c: Buffer) => {
      if (err.length < 64 * 1024) err += c.toString("utf8");
    });
    p.on("error", (e) => fail(new Error(`cannot run ${CURL} (witcurl fetches with curl): ${e.message}`)));
    p.on("close", (code) => {
      if (tooBig) return fail(new Error("response too large"));
      const line = err.split("\n").find((l) => l.startsWith(MARK));
      const msg = err.split("\n").filter((l) => l && !l.startsWith(MARK)).join("; ");
      if (o.truncate) {
        // split off the header blocks (a 1xx may precede the real one)
        let out = Buffer.concat(parts);
        let status = "";
        let location: string | undefined;
        while (out.subarray(0, 5).toString() === "HTTP/") {
          const end = out.indexOf("\r\n\r\n");
          if (end < 0) return fail(new Error(`${u.href}: headers too large`));
          const head = out.subarray(0, end).toString("latin1");
          status = head.match(/^HTTP\/[\d.]+ (\d{3})/)?.[1] ?? "";
          location = head.match(/^location:\s*(.+)$/im)?.[1].trim();
          out = out.subarray(end + 4);
        }
        if (!cut && code !== 0) return fail(new Error(msg || `curl exited with ${code}`));
        if (!status) return fail(new Error(`${u.href}: no HTTP status`));
        return ok({ status: Number(status), location: location && new URL(location, u).href, body: out.subarray(0, max) });
      }
      if (code === 63) return fail(new Error("response too large"));
      if (code !== 0 || !line) return fail(new Error(msg || `curl exited with ${code}`));
      const [status, ...loc] = line.slice(MARK.length).split(" ");
      const location = loc.join(" ").trim();
      const body = Buffer.concat(parts);
      ok({ status: Number(status), location: location || undefined, body, ...(hash ? { sha256: hash.digest("hex"), size: n } : {}) });
    });
  });
}

// the lines of page text that pipe a download into a shell
function shellLines(page: string): string[] {
  // block tags end a line: minified pages put everything on one line
  const lines = page.slice(0, MAX_PAGE).replace(/<\/?(p|div|pre|code|li|br|tr|td|h[1-6]|button|section|article|header|footer|main|nav|table|blockquote|script|style)\b[^>]*>/gi, "\n").replace(/<[^>]*>/g, " ").replace(/&amp;/g, "&").replace(/&#x27;|&#39;/g, "'").replace(/&quot;/g, '"').split(/\n/);
  const pipe = /\|\s*(sudo\s+(-\S+\s+)*)?(env\s+\S+\s+)*(sh|bash|zsh|dash|ksh)\b/;
  return lines.filter((l) => l.length <= 4096 && pipe.test(l) && /\b(curl|wget|fetch)\b/.test(l));
}

// every URL the page tells people to pipe into a shell, in page order
export function pipedUrls(page: string): string[] {
  const out = new Set<string>();
  for (const l of shellLines(page)) {
    for (const m of l.matchAll(/https?:\/\/[^\s'"`<>|;)]+/g)) {
      const raw = m[0].replace(/[.,]+$/, "");
      try {
        out.add(new URL(raw).href);
      } catch {
        // not a URL after all
      }
    }
  }
  return [...out];
}

export type Seen = { head: Buffer; content: string; size: number; at: number; ip?: string };

export class WitnessDesk {
  allowPrivate: boolean;
  now: () => number = Date.now;
  private recent = new Map<string, { at: number; p: Promise<Seen> }>();
  // bytes fetched this hour: by address, in all, and by re-checks
  private bytes = new Map<string, { start: number; used: number }>();
  private limiter = new Limiter();
  private inflight = 0;
  fetches = 0; // how many times this node actually fetched a script

  fetchOpts: Pick<FetchOpts, "iface" | "proxy">;
  jitterMs: number;
  maxFetch = MAX_DOWNLOAD; // the largest body this node witnesses
  keepHead = 256 * 1024; // how much of the body is kept (for the operator's archive)
  bytesPerAddrHour = BYTES_PER_ADDR_HOUR;
  bytesPerHour = BYTES_PER_HOUR;

  constructor(allowPrivate = false, fetchOpts: Pick<FetchOpts, "iface" | "proxy"> = {}, jitterMs = JITTER_MS) {
    this.allowPrivate = allowPrivate;
    this.fetchOpts = fetchOpts;
    this.jitterMs = jitterMs;
  }

  // every outbound request counts against its host and the whole node
  private hit(host: string): void {
    this.limiter.now = this.now;
    if (!this.limiter.take(`host:${host}`, { budget: HOST_PER_HOUR, windowMs: 3600_000 })) throw new Error(`rate limit for ${host}`);
    const dom = registrable(host);
    if (!this.limiter.take(`dom:${dom}`, { budget: DOMAIN_PER_HOUR, windowMs: 3600_000 })) throw new Error(`rate limit for ${dom}`);
    if (!this.limiter.take("global", { budget: GLOBAL_PER_HOUR, windowMs: 3600_000 })) throw new Error("this node's hourly fetch budget is spent");
  }

  // the address a request is about to connect to: however many names lead
  // there, it is one victim
  private hitAddr(addr: string): void {
    this.limiter.now = this.now;
    if (!this.limiter.take(`ip:${addr}`, { budget: IP_PER_HOUR, windowMs: 3600_000 })) throw new Error(`rate limit for address ${addr}`);
  }

  private used(key: string): number {
    const w = this.bytes.get(key);
    return w && this.now() - w.start < 3600_000 ? w.used : 0;
  }

  private spend(key: string, n: number): void {
    const t = this.now();
    let w = this.bytes.get(key);
    if (!w || t - w.start >= 3600_000) this.bytes.set(key, (w = { start: t, used: 0 }));
    w.used += n;
  }

  // a byte budget is checked before a fetch and charged after it, so one
  // fetch can overshoot it by at most maxFetch
  private checkBytes(key: string, budget: number, what: string): void {
    if (this.used(key) >= budget) throw new Error(`rate limit: ${what} has used its download budget for this hour`);
  }

  // fetched (or being fetched) within the window: asking again costs nothing
  isFresh(url: string): boolean {
    const r = this.recent.get(url);
    return !!r && this.now() - r.at < WINDOW_MS;
  }

  // what url served, fetched at most once per window by this node: the
  // hash and size of the whole body, and its first keepHead bytes
  // ip: the address the bytes came from (the last hop), unless fetched through a proxy
  // recheck: a re-check of a watched url, which may use only half the node's byte budget
  async fetch(url: string, recheck = false): Promise<Seen> {
    const t = this.now();
    const r = this.recent.get(url);
    if (r && t - r.at < WINDOW_MS) return r.p;
    if (this.inflight >= MAX_INFLIGHT) throw new Error("this node is busy fetching; try again shortly");
    this.checkBytes("global", recheck ? this.bytesPerHour / 2 : this.bytesPerHour, "this node");
    this.inflight++;
    const p = (async () => {
      try {
        this.hit(new URL(url).host);
        this.fetches++;
        if (this.jitterMs > 0) await new Promise((r) => setTimeout(r, Math.random() * this.jitterMs));
        // installers often redirect to a release host (GitHub, a CDN): allowed,
        // but every host on the way pays from its own hourly budget
        let ip: string | undefined;
        const addrs: string[] = [];
        const got = await guardedGet(url, { ...this.fetchOpts, allowPrivate: this.allowPrivate, max: this.maxFetch, digest: this.keepHead, onHop: (h) => this.hit(h), onAddr: (a) => {
          this.checkBytes(`ip:${a}`, this.bytesPerAddrHour, `address ${a}`);
          this.hitAddr(a);
          addrs.push(a);
          ip = net.isIP(a) ? a : undefined;
        } });
        // charged to the address the body came from, and to the node
        this.spend(`ip:${addrs.at(-1) ?? new URL(got.url).host}`, got.size);
        this.spend("global", got.size);
        return { head: got.body, content: got.sha256, size: got.size, at: this.now(), ip };
      } finally {
        this.inflight--;
      }
    })();
    this.recent.set(url, { at: t, p });
    p.catch(() => this.recent.delete(url));
    return p;
  }
}
