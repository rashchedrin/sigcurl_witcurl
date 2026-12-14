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

import { spawn } from "node:child_process";
import * as dns from "node:dns";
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
export type FetchOpts = { allowPrivate?: boolean; max?: number; sameHost?: boolean; onHop?: (host: string) => void; iface?: string; proxy?: string; proxyEnv?: boolean };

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

// GET with the guard, up to 3 redirects, a size cap and a 15s timeout
export async function guardedGet(url: string, o: FetchOpts = {}): Promise<{ url: string; body: Buffer }> {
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
    return { url: u.href, body: r.body };
  }
  throw new Error("too many redirects");
}

const MARK = "@@sigcurl-status ";

async function get1(u: URL, o: FetchOpts): Promise<{ status: number; location?: string; body: Buffer }> {
  const max = o.max ?? MAX_SCRIPT;
  const args = ["-q", "--silent", "--show-error", "--globoff", "--proto", o.allowPrivate ? "=http,https" : "=https", "--max-redirs", "0", "--max-time", "15", "--max-filesize", String(max), "--output", "-", "--write-out", `%{stderr}\n${MARK}%{http_code} %{redirect_url}\n`];
  // through a proxy (Tor) the proxy resolves the name; otherwise pin the checked address
  if (!o.proxy) {
    const ip = await pinAddress(u.hostname, o.allowPrivate ?? false);
    if (ip) args.push("--resolve", `${u.hostname}:${u.port || (u.protocol === "https:" ? 443 : 80)}:${ip}`);
  } else args.push("--proxy", o.proxy);
  if (o.iface) args.push("--interface", o.iface);
  args.push("--", u.href);
  // a clean environment: no curlrc (-q), no proxy unless asked
  const env: Record<string, string> = { PATH: process.env.PATH ?? "/usr/bin:/bin" };
  if (o.proxyEnv) for (const k of ["http_proxy", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"]) if (process.env[k]) env[k] = process.env[k]!;
  return new Promise((ok, fail) => {
    const p = spawn(CURL, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    const parts: Buffer[] = [];
    let n = 0;
    let err = "";
    let tooBig = false;
    p.stdout.on("data", (c: Buffer) => {
      n += c.length;
      if (n > max) {
        tooBig = true;
        p.kill("SIGKILL");
      } else parts.push(c);
    });
    p.stderr.on("data", (c: Buffer) => {
      if (err.length < 64 * 1024) err += c.toString("utf8");
    });
    p.on("error", (e) => fail(new Error(`cannot run ${CURL} (witcurl fetches with curl): ${e.message}`)));
    p.on("close", (code) => {
      if (tooBig) return fail(new Error("response too large"));
      const line = err.split("\n").find((l) => l.startsWith(MARK));
      const msg = err.split("\n").filter((l) => l && !l.startsWith(MARK)).join("; ");
      if (code === 63) return fail(new Error("response too large"));
      if (code !== 0 || !line) return fail(new Error(msg || `curl exited with ${code}`));
      const [status, ...loc] = line.slice(MARK.length).split(" ");
      const location = loc.join(" ").trim();
      ok({ status: Number(status), location: location || undefined, body: Buffer.concat(parts) });
    });
  });
}

// does page text tell people to pipe this URL into a shell?
export function endorses(page: string, url: string): boolean {
  const u = new URL(url);
  const forms = new Set([url, u.href, u.host + u.pathname + u.search, u.pathname + u.search].filter((s) => s.length > 1));
  // block tags end a line: minified pages put everything on one line
  const lines = page.slice(0, MAX_PAGE).replace(/<\/?(p|div|pre|code|li|br|tr|td|h[1-6]|button|section|article|header|footer|main|nav|table|blockquote|script|style)\b[^>]*>/gi, "\n").replace(/<[^>]*>/g, " ").replace(/&amp;/g, "&").replace(/&#x27;|&#39;/g, "'").replace(/&quot;/g, '"').split(/\n/);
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

  fetchOpts: Pick<FetchOpts, "iface" | "proxy">;
  jitterMs: number;

  constructor(allowPrivate = false, fetchOpts: Pick<FetchOpts, "iface" | "proxy"> = {}, jitterMs = JITTER_MS) {
    this.allowPrivate = allowPrivate;
    this.fetchOpts = fetchOpts;
    this.jitterMs = jitterMs;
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
        const { body } = await guardedGet(p, { ...this.fetchOpts, allowPrivate: this.allowPrivate, max: MAX_PAGE, sameHost: true });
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
        if (this.jitterMs > 0) await new Promise((r) => setTimeout(r, Math.random() * this.jitterMs));
        // installers often redirect to a release host (GitHub, a CDN): allowed,
        // but every host on the way pays from its own hourly budget
        const { body } = await guardedGet(url, { ...this.fetchOpts, allowPrivate: this.allowPrivate, onHop: (h) => this.hit(h) });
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
