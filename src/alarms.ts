// Alarms: has the network seen anything wrong, anywhere or at one domain or
// address? Computed here, from the logs' signed entries in fully verified
// mirrors, so no node's word is taken for it.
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

import { gossip, syncLog, type Home, type View } from "./client.ts";
import { sigOk, type TakedownBody, type VerdictBody, type WitnessBody } from "./events.ts";
import { moderators } from "./moderation.ts";
import { registrable } from "./witness.ts";

export type Kind = "FLASH" | "SPLIT" | "MALICIOUS" | "TAKEDOWN" | "EQUIVOCATION" | "CHANGE" | "ROLLOUT";
export const HIGH = new Set<Kind>(["FLASH", "SPLIT", "MALICIOUS", "TAKEDOWN", "EQUIVOCATION"]);

export type Alarm = {
  kind: Kind;
  time: number;
  url?: string;
  host?: string;
  domain?: string;
  ips: string[];
  hashes: string[];
  nodes: string[]; // signer keys
  what: string;
};

export type Seen = { url: string; content: string; time: number; node: string; ip?: string };
export type Judgement = { content: string; time: number; signer: string; note: string; trusted: boolean };
export type Takedown = { content: string; time: number; signer: string; reason: string };

const mins = (ms: number) => `${Math.max(1, Math.round(ms / 60_000))} min`;

// one url's history, as alarms: each pair of versions, older first
function urlAlarms(url: string, obs: Seen[], settleMs: number, now: number): Alarm[] {
  const out: Alarm[] = [];
  const v = new Map<string, Seen[]>();
  for (const o of obs) v.set(o.content, [...(v.get(o.content) ?? []), o]);
  const vs = [...v.entries()].map(([content, xs]) => ({ content, xs, first: xs[0].time, last: xs.at(-1)!.time })).sort((a, b) => a.first - b.first);
  const host = new URL(url).host;
  const base = (y: typeof vs[0], x: typeof vs[0]) => ({
    url,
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
  for (const s of [...seen].sort((a, b) => a.time - b.time)) byUrl.set(s.url, [...(byUrl.get(s.url) ?? []), s]);
  for (const [url, obs] of byUrl) out.push(...urlAlarms(url, obs, settleMs, now));
  // bytes are tied to a domain and address through the witnesses of them
  const where = (content: string) => {
    const xs = seen.filter((s) => s.content === content);
    const url = xs[0]?.url;
    const host = url ? new URL(url).host : undefined;
    return { url, host, domain: host ? registrable(host) : undefined, ips: [...new Set(xs.map((s) => s.ip).filter((i): i is string => !!i))] };
  };
  for (const v of verdicts) out.push({ kind: "MALICIOUS", time: v.time, ...where(v.content), hashes: [v.content], nodes: [v.signer], what: `marked malicious by ${v.trusted ? "a moderator you trust" : "an untrusted moderator"} ${v.signer.slice(0, 16)}${v.note ? ": " + v.note : ""}` });
  for (const t of takedowns) out.push({ kind: "TAKEDOWN", time: t.time, ...where(t.content), hashes: [t.content], nodes: [t.signer], what: `taken down by node ${t.signer.slice(0, 16)}: ${t.reason}` });
  for (const p of problems) out.push({ kind: "EQUIVOCATION", time: now, ips: [], hashes: [], nodes: [], what: p });
  return out.sort((a, b) => b.time - a.time);
}

export type AlarmFilter = { domain?: string; ip?: string; url?: string; since?: number; all?: boolean };

// --domain matches the host, its subdomains, or its registrable domain;
// network-wide alarms (a log equivocating) always show
export function filterAlarms(xs: Alarm[], f: AlarmFilter): Alarm[] {
  const d = f.domain?.toLowerCase().replace(/\.$/, "");
  return xs.filter((a) => {
    if (!f.all && !HIGH.has(a.kind)) return false;
    if (a.kind === "EQUIVOCATION") return true;
    if (f.since !== undefined && a.time < f.since) return false;
    if (f.url && a.url !== f.url) return false;
    if (f.ip && !a.ips.includes(f.ip)) return false;
    if (d) {
      const h = a.host?.replace(/:\d+$/, "").toLowerCase();
      if (!h || !(h === d || h.endsWith("." + d) || a.domain === d)) return false;
    }
    return true;
  });
}

// everything the configured logs hold, from verified mirrors
export async function alarms(home: Home, f: AlarmFilter, now = Date.now()): Promise<{ alarms: Alarm[]; notes: string[]; witnesses: number }> {
  const cfg = home.config();
  const keys = cfg.logs.map((l) => l.key);
  const trusted = new Set(Object.keys(moderators(home)));
  const views: View[] = await Promise.all(cfg.logs.map((l) => syncLog(home, l, cfg.max_age_s, now)));
  const notes = views.filter((v) => !v.ok).map((v) => `log ${v.conf.url}: ${v.why}`);
  const ok = views.filter((v) => v.ok);
  const sigs = new Set<string>();
  const seen: Seen[] = [];
  const verdicts: Judgement[] = [];
  const takedowns: Takedown[] = [];
  for (const v of ok) {
    for (const e of v.entries) {
      if (sigs.has(e.sig) || !sigOk(e)) continue;
      sigs.add(e.sig);
      const b = e.body;
      if (b.kind === "witness" && keys.includes(b.signer)) {
        const w = b as WitnessBody;
        seen.push({ url: w.url, content: w.content, time: w.time, node: w.signer, ip: w.ip });
      } else if (b.kind === "verdict" && (b as VerdictBody).malicious) {
        const x = b as VerdictBody;
        verdicts.push({ content: x.content, time: x.time, signer: x.signer, note: x.note, trusted: trusted.has(x.signer) });
      } else if (b.kind === "takedown" && keys.includes(b.signer)) {
        const x = b as TakedownBody;
        takedowns.push({ content: x.content, time: x.time, signer: x.signer, reason: x.reason });
      }
    }
  }
  // the later verdict of a moderator on the same bytes wins: drop the ones it superseded
  const latest = new Map<string, number>();
  for (const v of ok) for (const e of v.entries) if (e.body.kind === "verdict") {
    const x = e.body as VerdictBody;
    const k = x.signer + x.content;
    latest.set(k, Math.max(latest.get(k) ?? 0, x.time));
  }
  const current = verdicts.filter((v) => latest.get(v.signer + v.content) === v.time);
  const problems = await gossip(ok);
  const settleMs = (cfg.settle_s ?? 3600) * 1000;
  const xs = filterAlarms(findAlarms(seen, current, takedowns, problems, settleMs, now), f);
  return { alarms: xs, notes, witnesses: seen.length };
}
