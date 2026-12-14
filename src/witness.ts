// How a log node fetches a URL for witcurl, without becoming a weapon.
//  - Only http(s), never private, loopback or link-local addresses (checked
//    at connect time, per redirect hop, so DNS rebinding cannot slip by).
//  - Only URLs the site itself tells people to pipe into a shell: the page
//    the user names (on the same site: the same registrable domain, so
//    rustup.rs may vouch for sh.rustup.rs) or the front page of the script's
//    host or of its site must mention the URL next to `| sh` or `| bash`.
//    witcurl is not a free fetch-anything proxy.
//  - Each URL is fetched at most once per window per node, however many
//    clients ask; each host at most HOST_PER_HOUR times an hour, each
//    registrable domain DOMAIN_PER_HOUR, and each address the node connects
//    to IP_PER_HOUR, so many names pointed at one victim (wildcard DNS,
//    sslip.io) share one budget.
//  - A script may redirect to another host (installers often point at
//    GitHub Releases or a CDN), but each host it lands on is charged from
//    its own hourly budget, so an endorsed page cannot aim the network at
//    a victim for more than that budget. Endorsement pages themselves must
//    stay on their host.
//  - The whole node fetches at most GLOBAL_PER_HOUR scripts an hour and
//    MAX_INFLIGHT at a time; a host that does not endorse a URL is not
//    asked again for ten minutes.
//  - Size and time are capped; an endorsement page is read only up to
//    MAX_PAGE and the rest is never downloaded.

import { spawn } from "node:child_process";
import * as dns from "node:dns";
import * as net from "node:net";

import { Limiter } from "./limits.ts";

export const MAX_SCRIPT = 5 * 1024 * 1024;
export const MAX_PAGE = 256 * 1024;
export const WINDOW_MS = 60_000;
export const HOST_PER_HOUR = 30;
export const DOMAIN_PER_HOUR = 60;
export const IP_PER_HOUR = 30;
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
// onAddr: called with the address each request connects to, before it is
// made (not through a proxy, which resolves the name itself)
// truncate: past max, keep the first max bytes and stop reading, instead of failing
export type FetchOpts = { allowPrivate?: boolean; max?: number; sameHost?: boolean; onHop?: (host: string) => void; onAddr?: (addr: string) => void; truncate?: boolean; iface?: string; proxy?: string; proxyEnv?: boolean };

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
  const args = ["-q", "--silent", "--show-error", "--globoff", "--proto", o.allowPrivate ? "=http,https" : "=https", "--max-redirs", "0", "--max-time", "15", ...(o.truncate ? ["--include"] : ["--max-filesize", String(max)]), "--output", "-", "--write-out", `%{stderr}\n${MARK}%{http_code} %{redirect_url}\n`];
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
    p.stdout.on("data", (c: Buffer) => {
      if (tooBig || cut) return;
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
      ok({ status: Number(status), location: location || undefined, body: Buffer.concat(parts) });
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

// does page text tell people to pipe this URL into a shell?
export function endorses(page: string, url: string): boolean {
  const u = new URL(url);
  const forms = new Set([url, u.href, u.host + u.pathname + u.search, u.pathname + u.search].filter((s) => s.length > 1));
  // a bare https://host (pathname "/") is written without the slash
  if (u.pathname === "/" && !u.search) forms.add(`${u.protocol}//${u.host}`);
  // a form counts only where the URL ends: /install.sh is not /install.sh.bak
  const at = (l: string, f: string) => {
    for (let i = l.indexOf(f); i >= 0; i = l.indexOf(f, i + 1)) if (!/[\w/.~%?=&#-]/.test(l[i + f.length] ?? "")) return true;
    return false;
  };
  return shellLines(page).some((l) => [...forms].some((f) => at(l, f)));
}

// a page may vouch for scripts on its own site: the same registrable domain
export function sameSite(a: string, b: string): boolean {
  return registrable(new URL(a).host) === registrable(new URL(b).host);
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

export class WitnessDesk {
  allowPrivate: boolean;
  now: () => number = Date.now;
  private recent = new Map<string, { at: number; p: Promise<{ body: Buffer; at: number; ip?: string }> }>();
  private endorsed = new Map<string, number>();
  private refused = new Map<string, number>(); // url -> when the host did not endorse it
  private pages = new Map<string, { body: string; at: number }>();
  private limiter = new Limiter();
  private inflight = 0;
  fetches = 0; // how many times this node actually fetched a script

  fetchOpts: Pick<FetchOpts, "iface" | "proxy">;
  // shared refusals: how many peers (enough of them) found no endorsement,
  // and what to do when this node finds none
  peersRefused: (url: string, page: string | undefined) => number = () => 0;
  onUnendorsed: (url: string, page: string | undefined) => void = () => undefined;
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
    const peers = this.peersRefused(url, page);
    if (peers > 0) throw new Error(`${u.host} does not tell users to pipe ${url} into a shell (${peers} peer nodes checked); witcurl will not fetch it`);
    // no page named: the front page of the script's host, then of its site
    const site = `${u.protocol}//${registrable(u.host)}/`;
    const pages = page ? [page] : [...new Set([`${u.protocol}//${u.host}/`, net.isIP(registrable(u.host)) ? `${u.protocol}//${u.host}/` : site])];
    for (const p of pages) {
      if (!sameSite(p, url)) throw new Error("the page must be on the script's own site");
      // one fetch of a page serves every URL checked against it for a while
      let text = this.pages.get(p);
      if (!text || this.now() - text.at > PAGE_TTL_MS) {
        this.hit(new URL(p).host);
        const { body } = await guardedGet(p, { ...this.fetchOpts, allowPrivate: this.allowPrivate, max: MAX_PAGE, truncate: true, sameHost: true, onAddr: (a) => this.hitAddr(a) });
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
    this.onUnendorsed(url, page);
    throw new Error(`${u.host} does not tell users to pipe ${url} into a shell; witcurl will not fetch it`);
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

  // the bytes at url, fetched at most once per window by this node
  // ip: the address the bytes came from (the last hop), unless fetched through a proxy
  async fetch(url: string, page?: string): Promise<{ body: Buffer; at: number; ip?: string }> {
    if (page !== undefined && !sameSite(page, url)) throw new Error("the page must be on the script's own site");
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
        let ip: string | undefined;
        const { body } = await guardedGet(url, { ...this.fetchOpts, allowPrivate: this.allowPrivate, onHop: (h) => this.hit(h), onAddr: (a) => {
          this.hitAddr(a);
          ip = net.isIP(a) ? a : undefined;
        } });
        return { body, at: this.now(), ip };
      } finally {
        this.inflight--;
      }
    })();
    this.recent.set(url, { at: t, p });
    p.catch(() => this.recent.delete(url));
    return p;
  }
}
