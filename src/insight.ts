// What the witnesses say, worked out: alarms and runs of the same bytes at a
// URL. Pure functions over witnesses, shared by the node, which keeps them
// as a live index for its info answers, and the client, which checks a
// node's answers or works them out itself from full log mirrors.
//
//   FLASH        a version appeared and the one before came back: a swap
//                shown for a while (to everyone, or to some nodes only)
//   SPLIT        two versions served side by side for longer than the
//                settling time: different people get different bytes
//   MALICIOUS    a moderator marked witnessed bytes malicious
//   TAKEDOWN     a node took down witnessed bytes
//   EQUIVOCATION a log showed two different histories
//   CHANGE       an update (info, --all)
//   ROLLOUT      old and new mixed while settling, as CDNs do (info, --all)

import { urlHash } from "./events.ts";
import { registrable } from "./witness.ts";

export type Kind = "FLASH" | "SPLIT" | "MALICIOUS" | "TAKEDOWN" | "EQUIVOCATION" | "CHANGE" | "ROLLOUT";
export const HIGH = new Set<Kind>(["FLASH", "SPLIT", "MALICIOUS", "TAKEDOWN", "EQUIVOCATION"]);

export type Alarm = {
  kind: Kind;
  time: number;
  url?: string; // as this client knows it, else the origin and the path's hash
  key?: string; // the url's hash
  host?: string;
  domain?: string;
  ips: string[];
  hashes: string[];
  nodes: string[]; // signer keys
  what: string;
};

// key: the url's hash, as the log holds it; url: for display (the url, if
// this client knows it, else the origin and the hash)
export type Seen = { key: string; origin: string; url: string; content: string; time: number; node: string; ip?: string; size?: number };
export type Judgement = { content: string; time: number; signer: string; note: string; trusted: boolean };
export type Takedown = { content: string; time: number; signer: string; reason: string };

const mins = (ms: number) => `${Math.max(1, Math.round(ms / 60_000))} min`;

// one url's history, as alarms: each pair of versions, older first
export function urlAlarms(obs: Seen[], settleMs: number, now: number): Alarm[] {
  const { url, key } = obs[0];
  const out: Alarm[] = [];
  const v = new Map<string, Seen[]>();
  for (const o of obs) v.set(o.content, [...(v.get(o.content) ?? []), o]);
  const vs = [...v.entries()].map(([content, xs]) => ({ content, xs, first: xs[0].time, last: xs.at(-1)!.time })).sort((a, b) => a.first - b.first);
  const host = new URL(obs[0].origin).host;
  const base = (y: typeof vs[0], x: typeof vs[0]) => ({
    url,
    key,
    host,
    domain: registrable(host),
    ips: [...new Set([...y.xs, ...x.xs].map((o) => o.ip).filter((i): i is string => !!i))],
    hashes: [y.content, x.content],
    nodes: [...new Set([...y.xs, ...x.xs].map((o) => o.node))],
  });
  for (let i = 0; i < vs.length; i++) {
    for (let j = i + 1; j < vs.length; j++) {
      const [y, x] = [vs[i], vs[j]]; // y appeared first
      const after = y.xs.filter((o) => o.time > x.last);
      // x is gone and y came back (for longer than a rollout's stragglers):
      // x was shown only for a while
      if (after.length && (now - x.last > settleMs || after.at(-1)!.time - x.last > 5 * 60_000)) {
        out.push({ kind: "FLASH", time: x.first, ...base(y, x), what: `${x.content.slice(0, 12)} was served for ${mins(x.last - x.first)}, then ${y.content.slice(0, 12)} came back` });
      } else if (y.last > x.first) {
        const overlap = Math.min(y.last, x.last) - x.first;
        if (overlap > settleMs) out.push({ kind: "SPLIT", time: x.first, ...base(y, x), what: `${y.content.slice(0, 12)} and ${x.content.slice(0, 12)} were both served for ${mins(overlap)}` });
        else out.push({ kind: "ROLLOUT", time: x.first, ...base(y, x), what: `${y.content.slice(0, 12)} -> ${x.content.slice(0, 12)}, mixed for ${mins(overlap)} while rolling out` });
      } else if (j === i + 1) {
        out.push({ kind: "CHANGE", time: x.first, ...base(y, x), what: `${y.content.slice(0, 12)} -> ${x.content.slice(0, 12)}` });
      }
    }
  }
  return out;
}

export function findAlarms(seen: Seen[], verdicts: Judgement[], takedowns: Takedown[], problems: string[], settleMs: number, now: number): Alarm[] {
  const out: Alarm[] = [];
  const byUrl = new Map<string, Seen[]>();
  for (const s of [...seen].sort((a, b) => a.time - b.time)) byUrl.set(s.key, [...(byUrl.get(s.key) ?? []), s]);
  for (const obs of byUrl.values()) out.push(...urlAlarms(obs, settleMs, now));
  // bytes are tied to domains and addresses through the witnesses of them:
  // one alarm at every url that served them (or one at no url, if none did)
  const where = (content: string) => {
    const xs = seen.filter((s) => s.content === content);
    const keys = [...new Set(xs.map((s) => s.key))];
    if (!keys.length) return [{ ips: [] as string[] }];
    return keys.map((key) => {
      const at = xs.filter((s) => s.key === key);
      const host = new URL(at[0].origin).host;
      return { url: at[0].url, key, host, domain: registrable(host), ips: [...new Set(at.map((s) => s.ip).filter((i): i is string => !!i))] };
    });
  };
  for (const v of verdicts) for (const w of where(v.content)) out.push({ kind: "MALICIOUS", time: v.time, ...w, hashes: [v.content], nodes: [v.signer], what: `marked malicious by ${v.trusted ? "a moderator you trust" : "an untrusted moderator"} ${v.signer.slice(0, 16)}${v.note ? ": " + v.note : ""}` });
  for (const t of takedowns) for (const w of where(t.content)) out.push({ kind: "TAKEDOWN", time: t.time, ...w, hashes: [t.content], nodes: [t.signer], what: `taken down by node ${t.signer.slice(0, 16)}: ${t.reason}` });
  for (const p of problems) out.push({ kind: "EQUIVOCATION", time: now, ips: [], hashes: [], nodes: [], what: p });
  return out.sort((a, b) => b.time - a.time);
}

export type AlarmFilter = { domain?: string; ip?: string; url?: string; key?: string; since?: number; all?: boolean };

// --domain matches the host, its subdomains, or its registrable domain;
// network-wide alarms (a log equivocating) always show
export function filterAlarms(xs: Alarm[], f: AlarmFilter): Alarm[] {
  const d = f.domain?.toLowerCase().replace(/\.$/, "");
  return xs.filter((a) => {
    if (!f.all && !HIGH.has(a.kind)) return false;
    if (a.kind === "EQUIVOCATION") return true;
    if (f.since !== undefined && a.time < f.since) return false;
    const k = f.key ?? (f.url ? urlHash(f.url) : undefined);
    if (k && a.key !== k) return false;
    if (f.ip && !a.ips.includes(f.ip)) return false;
    if (d) {
      const h = a.host?.replace(/:\d+$/, "").toLowerCase();
      if (!h || !(h === d || h.endsWith("." + d) || a.domain === d)) return false;
    }
    return true;
  });
}

// History
// -------

// a stretch of time in which every witness of a url saw the same bytes
export type Run = { content: string; first: number; last: number; witnesses: number; nodes: string[]; ips: string[]; size?: number; flags: string[] };
export type UrlHistory = { url: string; key: string; runs: Run[]; versions: number; witnesses: number; raw: Seen[] };

// one url's witnesses, oldest first, as runs of the same bytes: A, B, A is
// three runs, so a swap that came and went is plain to see
export function runsOf(obs: Seen[], flags: Map<string, string[]>): Run[] {
  const runs: Run[] = [];
  for (const o of [...obs].sort((a, b) => a.time - b.time)) {
    const r = runs.at(-1);
    if (r && r.content === o.content) {
      r.last = o.time;
      r.witnesses++;
      if (!r.nodes.includes(o.node)) r.nodes.push(o.node);
      if (o.ip && !r.ips.includes(o.ip)) r.ips.push(o.ip);
    } else {
      runs.push({ content: o.content, first: o.time, last: o.time, witnesses: 1, nodes: [o.node], ips: o.ip ? [o.ip] : [], size: o.size, flags: flags.get(o.content) ?? [] });
    }
  }
  return runs;
}
