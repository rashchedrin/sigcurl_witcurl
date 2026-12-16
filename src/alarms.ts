// Alarms and history, for the client. By default each node answers from
// its index, for free (info.ts): the client checks every answer's signature
// and head, works out witness-based alarms again from entries the node
// proves, and notes where nodes disagree. --deep reads full verified log
// mirrors instead and works everything out here, taking no node's word for
// anything (slow: it downloads every log).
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

import { checkHead, getJson, gossip, signerNode, syncLog, type Home, type LogConf, type View } from "./client.ts";
import { normUrl, sigOk, urlHash, witnessKey, witnessOrigin, type Envelope, type TakedownBody, type VerdictBody, type WitnessBody } from "./events.ts";
import { checkAlarmsAnswer, checkUrlsAnswer, type AlarmsAnswer, type Signed, type UrlsAnswer } from "./info.ts";
import { filterAlarms, findAlarms, runsOf, urlAlarms, type Alarm, type AlarmFilter, type Judgement, type Run, type Seen, type Takedown } from "./insight.ts";
import { askUrl, hashedUrl, HISTORY_MS, knownUrls, nodeInfo } from "./witcurl.ts";
import { moderators } from "./moderation.ts";
import { registrable } from "./witness.ts";

export { HIGH, findAlarms, filterAlarms, runsOf, type Alarm, type AlarmFilter, type Kind, type Run, type Seen } from "./insight.ts";
export type UrlHistory = { url: string; key: string; runs: Run[]; versions: number; witnesses: number; raw: Seen[] };


// everything the configured logs hold, from verified mirrors
async function collect(home: Home, now: number): Promise<{ ok: View[]; notes: string[]; seen: Seen[]; verdicts: Judgement[]; takedowns: Takedown[] }> {
  const cfg = home.config();
  const trusted = new Set(Object.keys(moderators(home)));
  const known = knownUrls(home);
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
      if (b.kind === "witness" && signerNode(cfg.logs, b.signer, b.time)) {
        const w = b as WitnessBody;
        const key = witnessKey(w);
        seen.push({ key, origin: witnessOrigin(w), url: w.url ?? known[key] ?? hashedUrl(w), content: w.content, time: w.time, node: signerNode(cfg.logs, w.signer, w.time)!.key, ip: w.ip, size: w.size });
      } else if (b.kind === "verdict" && (b as VerdictBody).malicious) {
        const x = b as VerdictBody;
        verdicts.push({ content: x.content, time: x.time, signer: x.signer, note: x.note, trusted: trusted.has(x.signer) });
      } else if (b.kind === "takedown" && signerNode(cfg.logs, b.signer, b.time)) {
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
  return { ok, notes, seen: seen.sort((a, b) => a.time - b.time), verdicts: verdicts.filter((v) => latest.get(v.signer + v.content) === v.time), takedowns };
}

export async function deepAlarms(home: Home, f: AlarmFilter, now = Date.now()): Promise<{ alarms: Alarm[]; notes: string[]; witnesses: number }> {
  const { ok, notes, seen, verdicts, takedowns } = await collect(home, now);
  const problems = await gossip(ok);
  const settleMs = (home.config().settle_s ?? 3600) * 1000;
  const xs = filterAlarms(findAlarms(seen, verdicts, takedowns, problems, settleMs, now), f);
  return { alarms: xs, notes, witnesses: seen.length };
}

// History
// -------


// the hash history of a url, or of every url at a domain (host, subdomain or
// registrable domain) or address
export async function deepHistory(home: Home, target: { url?: string; domain?: string; ip?: string; since?: number }, now = Date.now()): Promise<{ histories: UrlHistory[]; notes: string[] }> {
  const c = await collect(home, now);
  const { notes, verdicts, takedowns } = c;
  const seen = c.seen.filter((s) => target.since === undefined || s.time >= target.since);
  const flags = new Map<string, string[]>();
  const add = (c: string, f: string) => flags.set(c, [...(flags.get(c) ?? []), f]);
  for (const v of verdicts) add(v.content, `marked malicious by ${v.trusted ? "a trusted" : "an untrusted"} moderator ${v.signer.slice(0, 8)}`);
  for (const t of takedowns) add(t.content, `taken down by node ${t.signer.slice(0, 8)}`);
  const d = target.domain?.toLowerCase().replace(/\.$/, "");
  const want = target.url ? urlHash(target.url) : undefined;
  const keys = [...new Set(seen.map((s) => s.key))].filter((k) => {
    if (want) return k === want;
    if (target.ip) return seen.some((s) => s.key === k && s.ip === target.ip);
    const h = new URL(seen.find((s) => s.key === k)!.origin).hostname.toLowerCase();
    return !!d && (h === d || h.endsWith("." + d) || registrable(h) === d);
  });
  const histories = keys.map((key) => {
    const obs = seen.filter((s) => s.key === key);
    // a url named on the command line is known, even if never asked before
    const url = want === key ? normUrl(target.url!) : obs[0].url;
    return { url, key, runs: runsOf(obs, flags), versions: new Set(obs.map((o) => o.content)).size, witnesses: obs.length, raw: obs };
  }).sort((a, b) => a.url.localeCompare(b.url));
  return { histories, notes };
}

// From the nodes' answers
// -----------------------

// a witness envelope, as the client shows it
function seenOf(e: Envelope, known: Record<string, string>, logs: LogConf[]): Seen {
  const w = e.body as WitnessBody;
  const key = witnessKey(w);
  return { key, origin: witnessOrigin(w), url: w.url ?? known[key] ?? hashedUrl(w), content: w.content, time: w.time, node: signerNode(logs, w.signer, w.time)?.key ?? w.signer, ip: w.ip, size: w.size };
}

// a signed answer from every node, each checked; a failure is a note
async function fromEvery<A>(home: Home, path: string, check: (r: Signed<A>, key: string) => A): Promise<{ got: { conf: LogConf; a: A }[]; notes: string[] }> {
  const cfg = home.config();
  const notes: string[] = [];
  const got: { conf: LogConf; a: A }[] = [];
  await Promise.all(cfg.logs.map(async (l) => {
    try {
      await nodeInfo(l);
      const r = await getJson<Signed<A>>(`${l.url}${path}`);
      const a = check(r, l.key);
      const bad = await checkHead(home, l, r.sth, cfg.max_age_s);
      if (bad) throw new Error(bad);
      got.push({ conf: l, a });
    } catch (err) {
      notes.push(`${l.url}: ${(err as Error).message}`);
    }
  }));
  return { got, notes };
}

// has the network seen anything wrong: every node's answer from its index,
// merged; the alarms a url's witnesses give are checked against the
// witnesses the node proves, and an alarm only some nodes report is noted
export async function alarms(home: Home, f: AlarmFilter, now = Date.now()): Promise<{ alarms: Alarm[]; notes: string[]; witnesses: number; nodes: number }> {
  const cfg = home.config();
  const known = knownUrls(home);
  const trusted = new Set(Object.keys(moderators(home)));
  const q = new URLSearchParams();
  if (f.domain) q.set("domain", f.domain);
  if (f.ip) q.set("ip", f.ip);
  if (f.url) q.set("hash", urlHash(f.url));
  if (f.since !== undefined) q.set("since", String(f.since));
  if (f.all) q.set("all", "1");
  const { got, notes } = await fromEvery<AlarmsAnswer>(home, `/v1/info/alarms?${q}`, checkAlarmsAnswer);
  const merged = new Map<string, Alarm & { by: string[] }>();
  for (const { conf, a } of got) {
    for (const x of filterAlarms(a.alarms, f)) {
      const k = x.kind === "EQUIVOCATION" ? `${x.kind} ${x.what}` : `${x.kind} ${x.key ?? ""} ${x.hashes.join(",")} ${x.nodes.join(",")}`;
      const m = merged.get(k);
      if (m) {
        if (!m.by.includes(conf.url)) m.by.push(conf.url);
        continue;
      }
      const url = x.key ? (known[x.key] ?? x.url) : x.url;
      const what = x.kind === "MALICIOUS" ? x.what.replace("by moderator", trusted.has(x.nodes[0]) ? "by a moderator you trust" : "by an untrusted moderator") : x.what;
      merged.set(k, { ...x, url, what, by: [conf.url] });
    }
  }
  // witness-based alarms: worked out again from what each reporting node proves
  const checked = new Set<string>();
  for (const m of merged.values()) {
    if (!m.key || !["FLASH", "SPLIT", "ROLLOUT", "CHANGE"].includes(m.kind) || checked.size >= 20) continue;
    for (const by of m.by) {
      const conf = cfg.logs.find((l) => l.url === by)!;
      const tag = `${by} ${m.key}`;
      if (checked.has(tag)) continue;
      checked.add(tag);
      const u = await askUrl(home, conf, m.key, 0, cfg.max_age_s);
      if (!u.ok) continue;
      const again = urlAlarms(u.witnesses.map((e) => seenOf(e, known, cfg.logs)).sort((a, b) => a.time - b.time), (cfg.settle_s ?? 3600) * 1000, now);
      if (!again.some((x) => x.kind === m.kind && x.hashes.join() === m.hashes.join())) notes.push(`${by} reports ${m.kind} at ${m.url}, which the witnesses it proves do not show`);
    }
  }
  for (const m of merged.values()) if (got.length > 1 && m.by.length < got.length && HIGH_KINDS.has(m.kind)) notes.push(`${m.kind} at ${m.url ?? "the log network"}: reported by ${m.by.length} of ${got.length} nodes`);
  const xs = [...merged.values()].sort((a, b) => b.time - a.time);
  return { alarms: xs, notes, witnesses: 0, nodes: got.length };
}

const HIGH_KINDS = new Set(["FLASH", "SPLIT", "MALICIOUS", "TAKEDOWN", "EQUIVOCATION"]);

// the hash history of a url (from every node's proven answer), or of every
// url at a domain or address (the nodes list them, then each is asked)
export async function urlHistory(home: Home, target: { url?: string; domain?: string; ip?: string; since?: number }, now = Date.now()): Promise<{ histories: UrlHistory[]; notes: string[] }> {
  const cfg = home.config();
  const known = knownUrls(home);
  const trusted = new Set(Object.keys(moderators(home)));
  const notes: string[] = [];
  const since = target.since ?? now - HISTORY_MS;
  let keys: string[];
  if (target.url) keys = [urlHash(target.url)];
  else {
    const q = new URLSearchParams(target.domain ? { domain: target.domain } : { ip: target.ip ?? "" });
    const r = await fromEvery<UrlsAnswer>(home, `/v1/info/urls?${q}`, checkUrlsAnswer);
    notes.push(...r.notes);
    keys = [...new Set(r.got.flatMap((g) => g.a.urls.filter((u) => u.last >= since).map((u) => u.hash)))].slice(0, 100);
  }
  const histories: UrlHistory[] = [];
  for (const key of keys) {
    const answers = await Promise.all(cfg.logs.map((l) => askUrl(home, l, key, since, cfg.max_age_s)));
    for (const a of answers) if (!a.ok && !notes.some((n) => n.startsWith(a.conf.url))) notes.push(`${a.conf.url}: ${a.why}`);
    const sigs = new Set<string>();
    const obs: Seen[] = [];
    const flags = new Map<string, string[]>();
    for (const a of answers) {
      for (const e of a.witnesses) if (!sigs.has(e.sig) && signerNode(cfg.logs, (e.body as WitnessBody).signer, (e.body as WitnessBody).time)) {
        sigs.add(e.sig);
        obs.push(seenOf(e, known, cfg.logs));
      }
      for (const v of a.verdicts) {
        const b = v.body as VerdictBody;
        if (!b.malicious || sigs.has(v.sig)) continue;
        sigs.add(v.sig);
        flags.set(b.content, [...(flags.get(b.content) ?? []), `marked malicious by ${trusted.has(b.signer) ? "a trusted" : "an untrusted"} moderator ${b.signer.slice(0, 8)}`]);
      }
    }
    if (!obs.length) continue;
    obs.sort((a, b) => a.time - b.time);
    const url = target.url && urlHash(target.url) === key ? normUrl(target.url) : obs[0].url;
    if (target.ip && !obs.some((o) => o.ip === target.ip)) continue;
    histories.push({ url, key, runs: runsOf(obs, flags), versions: new Set(obs.map((o) => o.content)).size, witnesses: obs.length, raw: obs });
  }
  histories.sort((a, b) => a.url.localeCompare(b.url));
  return { histories, notes };
}
