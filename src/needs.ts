// sigcurl needs record: for a publisher, what an installer downloads, as
// the "# sigcurl-needs:" lines that --net-signed runs it with (signednet.ts).
// The script runs in the sandbox with the witnessed network (mitm.ts), so
// every download is one the witnesses saw the same way; each is then looked
// up in the logs by its hash. A download no release carries yet is listed
// with what to do; a refused one is never written down.

import { syncLog, type Home } from "./client.ts";
import { describe, WitnessProxy, type Conn } from "./mitm.ts";
import type { PublishBody } from "./events.ts";
import { runWitnessed, type SandboxOpts } from "./sandbox.ts";
import { witcurl } from "./witcurl.ts";
import { MAX_DOWNLOAD, MAX_SCRIPT } from "./witness.ts";

export type Recorded = {
  code: number;
  log: Conn[];
  lines: string[]; // the needs lines, one per release
  unpublished: { url: string; sha256: string }[];
  refused: Conn[];
};

const NEEDS_LINE = /^#\s*sigcurl-needs:.*\n?/gm;

export async function record(home: Home, script: Buffer, args: string[], o: SandboxOpts & { latest?: boolean; say?: (l: string) => void; mapUrl?: (u: string) => string } = {}): Promise<Recorded> {
  const proxy = new WitnessProxy({
    unwitnessed: "refuse",
    say: o.say,
    mapUrl: o.mapUrl,
    // the first look at a URL counts: a publisher records, nobody runs this
    witness: (u) => witcurl(home, u, { acceptFresh: true, max: MAX_DOWNLOAD, keepMax: MAX_SCRIPT }),
  });
  const code = await runWitnessed(script, args, { ...o, proxy });
  const got = proxy.log.filter((c) => c.passed && c.result === "witnessed" && c.sha256);
  const refused = proxy.log.filter((c) => !c.passed);
  // the releases that published each hash
  const cfg = home.config();
  const views = await Promise.all(cfg.logs.map((l) => syncLog(home, l, cfg.max_age_s)));
  const byHash = new Map<string, PublishBody>();
  for (const v of views) {
    if (!v.ok) continue;
    for (const e of v.entries) {
      const b = e.body;
      if (b.kind !== "publish") continue;
      const had = byHash.get(b.content);
      if (!had || (had.name === b.name && b.version > had.version)) byHash.set(b.content, b);
    }
  }
  const urls = new Map<string, { b: PublishBody; urls: string[] }>();
  const unpublished: Recorded["unpublished"] = [];
  for (const c of got) {
    const b = byHash.get(c.sha256!);
    if (!b) {
      if (!unpublished.some((x) => x.url === c.url)) unpublished.push({ url: c.url, sha256: c.sha256! });
      continue;
    }
    const k = `${b.name}@${b.version}`;
    if (!urls.has(k)) urls.set(k, { b, urls: [] });
    if (!urls.get(k)!.urls.includes(c.url)) urls.get(k)!.urls.push(c.url);
  }
  const lines = [...urls.values()].map(({ b, urls: us }) =>
    `# sigcurl-needs: ${o.latest ? b.name : `${b.name}@${b.version} sha256:${b.content}`} ${us.join(" ")}`);
  return { code, log: proxy.log, lines, unpublished, refused };
}

// the script with exactly these needs lines, right after its #! line; the
// rest of the file byte for byte
export function withNeeds(script: string, lines: string[]): string {
  const rest = script.replace(NEEDS_LINE, "");
  const block = lines.map((l) => l + "\n").join("");
  if (!rest.startsWith("#!")) return block + rest;
  const nl = rest.indexOf("\n");
  return nl < 0 ? `${rest}\n${block}` : rest.slice(0, nl + 1) + block + rest.slice(nl + 1);
}

export function report(r: Recorded, say: (l: string) => void): void {
  say(`sigcurl needs: the script made ${r.log.length} request(s), exit ${r.code}`);
  for (const c of r.log) say(`  ${c.n}. ${describe(c)}`);
  for (const c of r.refused) say(`sigcurl needs: not recorded: ${c.url}: ${c.why ?? c.result}`);
  for (const u of r.unpublished) {
    say(`sigcurl needs: ${u.url} (sha256 ${u.sha256}) is in no release yet: publish it (sigcurl publish), or have a publisher you trust sign it as a mirror, then record again`);
  }
}
