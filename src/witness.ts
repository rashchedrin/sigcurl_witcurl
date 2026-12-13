// How a log node fetches a URL for witcurl, without becoming a weapon.
//  - Only http(s), never private, loopback or link-local addresses (checked
//    at connect time, per redirect hop, so DNS rebinding cannot slip by).
//  - Only URLs the site itself tells people to pipe into a shell: the page
//    the user names (same host) or the site's front page must mention the
//    URL next to `| sh` or `| bash`. witcurl is not a free fetch-anything proxy.
//  - Each URL is fetched at most once per window per node, however many
//    clients ask; each host at most HOST_PER_HOUR times an hour.
//  - A script may redirect to another host (installers often point at
//    GitHub Releases or a CDN), but each host it lands on is charged from
//    its own hourly budget, so an endorsed page cannot aim the network at
//    a victim for more than that budget. Endorsement pages themselves must
//    stay on their host.
//  - The whole node fetches at most GLOBAL_PER_HOUR scripts an hour and
//    MAX_INFLIGHT at a time; a host that does not endorse a URL is not
//    asked again for ten minutes.
//  - Size and time are capped.

import * as dns from "node:dns";
import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";

import { Limiter } from "./limits.ts";

export const MAX_SCRIPT = 5 * 1024 * 1024;
export const MAX_PAGE = 2 * 1024 * 1024;
export const WINDOW_MS = 60_000;
export const HOST_PER_HOUR = 30;
export const ENDORSE_TTL_MS = 24 * 3600_000;
export const NEGATIVE_TTL_MS = 10 * 60_000;
export const PAGE_TTL_MS = 5 * 60_000;
export const GLOBAL_PER_HOUR = 600;
export const MAX_INFLIGHT = 8;

// onHop: called with each redirect target's host before it is fetched, so a
// redirect is charged to the host it lands on
export type FetchOpts = { allowPrivate?: boolean; userAgent?: string; max?: number; sameHost?: boolean; onHop?: (host: string) => void };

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

// a dns lookup that refuses private answers, used for the actual connection
function guardedLookup(allowPrivate: boolean): net.LookupFunction {
  return (host, opts, cb) => {
    dns.lookup(host, { ...opts, all: true }, (err, addrs) => {
      if (err) return (cb as (e: Error | null, a: string, f: number) => void)(err, "", 0);
      const list = addrs as dns.LookupAddress[];
      const bad = list.find((a) => isPrivate(a.address));
      if (bad && !allowPrivate) return (cb as (e: Error | null, a: string, f: number) => void)(new Error(`refusing private address ${bad.address}`), "", 0);
      if ((opts as dns.LookupOptions).all) return (cb as unknown as (e: null, a: dns.LookupAddress[]) => void)(null, list);
      (cb as (e: null, a: string, f: number) => void)(null, list[0].address, list[0].family);
    });
  };
}

// GET with the guard, up to 3 redirects, a size cap and a 15s timeout
export async function guardedGet(url: string, o: FetchOpts = {}): Promise<{ url: string; body: Buffer }> {
  let u = new URL(url);
  for (let hop = 0; hop < 4; hop++) {
    if (u.protocol !== "https:" && !(u.protocol === "http:" && o.allowPrivate)) throw new Error(`only https URLs: ${u.href}`);
    if (net.isIP(u.hostname.replace(/^\[|\]$/g, "")) && isPrivate(u.hostname.replace(/^\[|\]$/g, "")) && !o.allowPrivate) throw new Error(`refusing private address ${u.hostname}`);
    const r = await get1(u, o);
    if (r.status >= 300 && r.status < 400 && r.location) {
      const next = new URL(r.location, u);
      if (o.sameHost && next.host !== u.host) throw new Error(`redirect to another host (${next.host}) refused`);
      if (next.host !== u.host) o.onHop?.(next.host);
      u = next;
      continue;
    }
    if (r.status !== 200) throw new Error(`${u.href}: HTTP ${r.status}`);
    return { url: u.href, body: r.body };
  }
  throw new Error("too many redirects");
}

function get1(u: URL, o: FetchOpts): Promise<{ status: number; location?: string; body: Buffer }> {
  const mod = u.protocol === "https:" ? https : http;
  const max = o.max ?? MAX_SCRIPT;
  return new Promise((ok, fail) => {
    const req = mod.request(u, { method: "GET", lookup: guardedLookup(o.allowPrivate ?? false), timeout: 15_000, headers: { "user-agent": o.userAgent ?? "witcurl-witness/1" } }, (res) => {
      const parts: Buffer[] = [];
      let n = 0;
      res.on("data", (c: Buffer) => {
        n += c.length;
        if (n > max) {
          req.destroy(new Error("response too large"));
        } else parts.push(c);
      });
      res.on("end", () => ok({ status: res.statusCode ?? 0, location: res.headers.location, body: Buffer.concat(parts) }));
      res.on("error", fail);
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", fail);
    req.end();
  });
}

// does page text tell people to pipe this URL into a shell?
export function endorses(page: string, url: string): boolean {
  const u = new URL(url);
  const forms = new Set([url, u.href, u.host + u.pathname + u.search, u.pathname + u.search].filter((s) => s.length > 1));
  const lines = page.slice(0, MAX_PAGE).replace(/<[^>]*>/g, " ").replace(/&amp;/g, "&").replace(/&#x27;|&#39;/g, "'").replace(/&quot;/g, '"').split(/\n/);
  const pipe = /\|\s*(sudo\s+(-\S+\s+)*)?(env\s+\S+\s+)*(sh|bash|zsh|dash|ksh)\b/;
  return lines.some((l) => l.length <= 4096 && pipe.test(l) && /\b(curl|wget|fetch)\b/.test(l) && [...forms].some((f) => l.includes(f)));
}

export class WitnessDesk {
  allowPrivate: boolean;
  now: () => number = Date.now;
  private recent = new Map<string, { at: number; p: Promise<{ body: Buffer; at: number }> }>();
  private endorsed = new Map<string, number>();
  private refused = new Map<string, number>(); // url -> when the host did not endorse it
  private pages = new Map<string, { body: string; at: number }>();
  private limiter = new Limiter();
  private inflight = 0;
  fetches = 0; // how many times this node actually fetched a script

  constructor(allowPrivate = false) {
    this.allowPrivate = allowPrivate;
  }

  private async checkEndorsed(url: string, page: string | undefined): Promise<void> {
    const u = new URL(url);
    const key = url + " " + (page ?? "/");
    const t = this.endorsed.get(key);
    if (t !== undefined && this.now() - t < ENDORSE_TTL_MS) return;
    const no = this.refused.get(key);
    if (no !== undefined && this.now() - no < NEGATIVE_TTL_MS) throw new Error(`${u.host} does not tell users to pipe ${url} into a shell; witcurl will not fetch it`);
    const pages = page ? [page] : [`${u.protocol}//${u.host}/`];
    for (const p of pages) {
      if (new URL(p).host !== u.host) throw new Error("the page must be on the script's own host");
      // one fetch of a page serves every URL checked against it for a while
      let text = this.pages.get(p);
      if (!text || this.now() - text.at > PAGE_TTL_MS) {
        this.hit(u.host);
        const { body } = await guardedGet(p, { allowPrivate: this.allowPrivate, max: MAX_PAGE, sameHost: true });
        text = { body: body.toString("utf8"), at: this.now() };
        this.pages.set(p, text);
        if (this.pages.size > 10_000) this.pages.clear();
      }
      if (endorses(text.body, url)) {
        this.endorsed.set(key, this.now());
        return;
      }
    }
    this.refused.set(key, this.now());
    if (this.refused.size > 100_000) this.refused.clear();
    throw new Error(`${u.host} does not tell users to pipe ${url} into a shell; witcurl will not fetch it`);
  }

  // every outbound request counts against its host and the whole node
  private hit(host: string): void {
    this.limiter.now = this.now;
    if (!this.limiter.take(`host:${host}`, { budget: HOST_PER_HOUR, windowMs: 3600_000 })) throw new Error(`rate limit for ${host}`);
    if (!this.limiter.take("global", { budget: GLOBAL_PER_HOUR, windowMs: 3600_000 })) throw new Error("this node's hourly fetch budget is spent");
  }

  // the bytes at url, fetched at most once per window by this node
  async fetch(url: string, page?: string): Promise<{ body: Buffer; at: number }> {
    if (page !== undefined && new URL(page).host !== new URL(url).host) throw new Error("the page must be on the script's own host");
    const t = this.now();
    const r = this.recent.get(url);
    if (r && t - r.at < WINDOW_MS) return r.p;
    if (this.inflight >= MAX_INFLIGHT) throw new Error("this node is busy fetching; try again shortly");
    this.inflight++;
    const p = (async () => {
      try {
        await this.checkEndorsed(url, page);
        this.hit(new URL(url).host);
        this.fetches++;
        // installers often redirect to a release host (GitHub, a CDN): allowed,
        // but every host on the way pays from its own hourly budget
        const { body } = await guardedGet(url, { allowPrivate: this.allowPrivate, onHop: (h) => this.hit(h) });
        return { body, at: this.now() };
      } finally {
        this.inflight--;
      }
    })();
    this.recent.set(url, { at: t, p });
    p.catch(() => this.recent.delete(url));
    return p;
  }
}
