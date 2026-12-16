// The observatory's snapshot: what every node says now, taken by GitHub
// Actions every few minutes and published with the site (site/), so the
// crowd that opens the page reads GitHub's CDN, not the nodes.
//
// The snapshot keeps the nodes' answers as signed: the page checks every
// tree head, answer and entry against the node keys in site/nodes.json,
// so a snapshot no node signed shows up as a failed check, not as data.
// Here the nodes are reached as the CLI reaches them, pinned to their keys.
//
//   node tools/snapshot.ts site/nodes.json site/data/snapshot.json

import * as fs from "node:fs";

import { readCapped } from "../src/client.ts";
import { nodeFetch, registerPins } from "../src/tls.ts";

type NodeConf = { name: string; url: string; key: string };

// the latest entries of each log, for the page's "recently witnessed"
const RECENT = 300;

async function get(url: string): Promise<unknown> {
  const r = await nodeFetch(url, { signal: AbortSignal.timeout(20_000) });
  const text = (await readCapped(r, 32 << 20)).toString();
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status} ${text.slice(0, 200)}`);
  return JSON.parse(text);
}

async function one(n: NodeConf): Promise<Record<string, unknown>> {
  try {
    const info = await get(`${n.url}/v1/info`);
    const sth = (await get(`${n.url}/v1/sth`)) as { size: number };
    const alarms = await get(`${n.url}/v1/info/alarms?all=1`);
    const start = Math.max(0, sth.size - RECENT);
    const recent: unknown[] = [];
    // /v1/entries answers at most 1000 at a time
    for (let i = start; i < sth.size; ) {
      const { entries } = (await get(`${n.url}/v1/entries?start=${i}&end=${sth.size}`)) as { entries: unknown[] };
      if (!entries.length) break;
      recent.push(...entries);
      i += entries.length;
    }
    const equivocations = await get(`${n.url}/v1/equivocations`).catch(() => ({ equivocations: [] }));
    return { key: n.key, ok: true, info, sth, alarms, recentStart: start, recent, equivocations };
  } catch (err) {
    return { key: n.key, ok: false, error: (err as Error).message };
  }
}

const [conf, out] = process.argv.slice(2);
if (!conf || !out) throw new Error("usage: node tools/snapshot.ts site/nodes.json site/data/snapshot.json");
const nodes = (JSON.parse(fs.readFileSync(conf, "utf8")) as { nodes: NodeConf[] }).nodes;
registerPins(nodes);
const snap = { made: Date.now(), nodes: await Promise.all(nodes.map(one)) };
fs.writeFileSync(out + ".tmp", JSON.stringify(snap));
fs.renameSync(out + ".tmp", out);
for (const n of snap.nodes) console.log(`${n.key.slice(0, 16)} ${n.ok ? "ok" : "FAILED: " + n.error}`);
