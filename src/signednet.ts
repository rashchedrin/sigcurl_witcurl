// The hermetic network of `sigcurl run --net-signed`: every byte the script
// can read from outside was signed by a publisher you trust, and nothing
// from the internet reaches it while it runs, not even a refusal or a delay.
//
// A release declares what it will download in its own signed bytes, one
// line each (so the logs, the nodes and old clients need no change):
//
//   # sigcurl-needs: <name>[@<version>] [sha256:<hex>] [<url> ...]
//
// e.g. "# sigcurl-needs: rust/rustup-init sha256:… https://static.rust-lang.org/rustup/…".
// No version means the latest, as the logs say. Before the script starts,
// sigcurl resolves every one (and what each declares in turn) with the same
// checks as the script itself, asks about publishers you do not trust yet,
// and fetches every blob from the logs' mirrors by its hash. Any failure and
// the script never runs.
//
// Then the script runs with no network but loopback, and the proxy in
// mitm.ts answers from that cache alone: a declared URL, or a release by
// name at https://sc.invalid/<name>[@<version>] (.invalid is reserved, RFC
// 2606), gets its signed bytes; anything else gets the same refusal at
// once. The proxy never opens a connection.

import { resolve, type Home, type Resolution } from "./client.ts";
import { isHex } from "./crypto.ts";
import { NAME_RE, type PublishBody } from "./events.ts";

export const SIGNED_HOST = "sc.invalid";
const NEEDS_LINE = /^#\s*sigcurl-needs:(.*)$/gm;
const MAX_DEPS = 64;

export type Need = { name: string; version?: number; sha256?: string; urls: string[] };

export type SignedAnswer = {
  pass: boolean;
  why?: string;
  body?: Buffer;
  sha256?: string;
  release?: string; // name@version
  publisher?: string;
};

export type Served = { body: Buffer; sha256: string; release: string; publisher: string };

// the dependencies a release declares; none for bytes that are not text
export function parseNeeds(blob: Buffer): Need[] {
  if (blob.subarray(0, 8192).includes(0)) return [];
  const out: Need[] = [];
  for (const m of blob.toString("utf8").matchAll(NEEDS_LINE)) {
    const [spec, ...rest] = m[1].trim().split(/\s+/);
    const at = (spec ?? "").match(/^(.+?)(?:@(latest|\d+))?$/);
    if (!at || !NAME_RE.test(at[1])) throw new Error(`sigcurl-needs: bad name in "${m[0]}"`);
    const need: Need = { name: at[1], urls: [] };
    if (at[2] && at[2] !== "latest") need.version = Number(at[2]);
    for (const x of rest) {
      if (x.startsWith("sha256:") && isHex(x.slice(7), 32)) need.sha256 = x.slice(7);
      else if (/^https?:\/\//.test(x)) need.urls.push(new URL(x).href);
      else throw new Error(`sigcurl-needs: "${x}" is neither sha256:<hex> nor a URL, in "${m[0]}"`);
    }
    out.push(need);
  }
  return out;
}

// what a request is looked up by: the exact URL, or a release by name
function key(url: string): string {
  const u = new URL(url);
  return u.hostname === SIGNED_HOST ? `name ${decodeURIComponent(u.pathname.slice(1))}` : `url ${u.href}`;
}

// every check passed except trust in the publisher
function onlyUntrusted(r: Resolution): boolean {
  const c = r.checks;
  return !c.trusted && c.sig && c.incl && c.quorum && c.key && c.hash && c.fresh && c.lock && c.ver && c.live && c.clean;
}

const label = (b: PublishBody) => `${b.name}@${b.version}`;

export type Prepared = {
  ok: boolean;
  problems: string[];
  trust: Map<string, string>; // publisher -> a label, to trust before running again
  served: Served[];
};

// Before the run: everything the release needs, resolved, checked and in
// memory. ask: a question at the terminal (none: nobody to ask).
export class SignedCache {
  private home: Home;
  private ask?: (question: string) => Promise<boolean>;
  private byKey = new Map<string, Served>();

  constructor(home: Home, ask?: (question: string) => Promise<boolean>) {
    this.home = home;
    this.ask = ask;
  }

  async prepare(root: Resolution): Promise<Prepared> {
    const p: Prepared = { ok: true, problems: [], trust: new Map(), served: [] };
    const fail = (why: string) => {
      p.ok = false;
      p.problems.push(why);
    };
    const rb = root.event!.body as PublishBody;
    const done = new Map<string, string>([[rb.name, label(rb)]]); // name -> the release taken
    const todo: { need: Need; from: string }[] = [];
    const add = (blob: Buffer, from: string) => {
      try {
        for (const need of parseNeeds(blob)) todo.push({ need, from });
      } catch (err) {
        fail(`${from}: ${(err as Error).message}`);
      }
    };
    add(root.blob!, label(rb));
    while (todo.length) {
      const { need, from } = todo.shift()!;
      const want = need.version ? `${need.name}@${need.version}` : need.name;
      if (done.has(need.name)) {
        const had = done.get(need.name)!;
        if (need.version && had !== want) fail(`${from} needs ${want}, but ${had} is already needed: one version of a name per run`);
        if (need.urls.length || need.sha256) this.bind(need, this.byKey.get(`name ${had}`), from, fail);
        continue;
      }
      if (done.size >= MAX_DEPS) {
        fail(`more than ${MAX_DEPS} releases needed`);
        break;
      }
      done.set(need.name, want);
      let r = await resolve(this.home, need.name, need.version ? { version: need.version } : {});
      if (!r.verdict.run && r.event && onlyUntrusted(r)) {
        const b = r.event.body as PublishBody;
        const yes = this.ask ? await this.ask(`${from} needs ${label(b)}, signed by publisher ${b.publisher}, whom you do not trust. Trust this publisher from now on?`) : false;
        if (yes) {
          this.home.setTrust({ ...this.home.trust(), [b.publisher]: b.name.split("/")[0] });
          r = await resolve(this.home, need.name, need.version ? { version: need.version } : {});
        } else {
          p.trust.set(b.publisher, b.name.split("/")[0]);
          fail(`${from} needs ${label(b)}, signed by publisher ${b.publisher}, whom you do not trust`);
          continue;
        }
      }
      if (!r.verdict.run) {
        fail(`${from} needs ${want}: ${[r.verdict.reason, ...r.notes].filter(Boolean).join("; ")}`);
        continue;
      }
      const b = r.event!.body as PublishBody;
      const s: Served = { body: r.blob!, sha256: b.content, release: label(b), publisher: b.publisher };
      done.set(need.name, s.release);
      p.served.push(s);
      this.byKey.set(`name ${s.release}`, s);
      this.byKey.set(`name ${b.name}`, s);
      this.bind(need, s, from, fail);
      add(s.body, s.release);
    }
    return p;
  }

  // a need's pin and URLs, onto the release taken for its name
  private bind(need: Need, s: Served | undefined, from: string, fail: (why: string) => void): void {
    if (!s) return;
    if (need.sha256 && need.sha256 !== s.sha256) return fail(`${from} pins ${need.name} to sha256 ${need.sha256.slice(0, 16)}, but ${s.release} is ${s.sha256.slice(0, 16)}`);
    for (const u of need.urls) {
      const k = key(u);
      const had = this.byKey.get(k);
      if (had && had !== s) return fail(`${u} is declared for both ${had.release} and ${s.release}`);
      this.byKey.set(k, s);
    }
  }

  // during the run: the cache, and nothing else. Every miss gets the same
  // answer at once, so a refusal tells the script nothing from outside.
  decide(url: string): Promise<SignedAnswer> {
    let s: Served | undefined;
    try {
      s = this.byKey.get(key(url));
    } catch {
      s = undefined;
    }
    if (!s) return Promise.resolve({ pass: false, why: "not among the signed releases this run declared" });
    return Promise.resolve({ pass: true, body: s.body, sha256: s.sha256, release: s.release, publisher: s.publisher });
  }
}
