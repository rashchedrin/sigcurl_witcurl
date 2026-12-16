// The witcurl observatory: asks the witness nodes, checks what they sign,
// shows it. Everything shown as checked was verified in this browser
// (verify.js) against the node keys in nodes.json. The page itself is
// static (GitHub Pages); the crowd reads data/snapshot.json from GitHub's
// CDN, and only a check of a URL, or "live", goes to the nodes.

import * as V from "./verify.js";
import { LAND } from "./world.js";

const SETTLE_MS = 3600_000; // a new version must stay this long (witcurl's settling time)
const FRESH_MS = 600_000; // witcurl wants a witness this recent (max_age)
const HISTORY_MS = 7 * 24 * 3600_000;
const SNAPSHOT_STALE_MS = 30 * 60_000;
const HIGH = new Set(["FLASH", "SPLIT", "MALICIOUS", "TAKEDOWN", "EQUIVOCATION"]);
const KIND_TEXT = {
  FLASH: "a version appeared and the one before came back: a swap shown for a while",
  SPLIT: "two versions served side by side: different people got different bytes",
  MALICIOUS: "a moderator marked these bytes malicious",
  TAKEDOWN: "a node took these bytes down",
  EQUIVOCATION: "a log showed two different histories",
  CHANGE: "an update",
  ROLLOUT: "old and new mixed while settling, as CDNs do",
};

const $ = (s, root = document) => root.querySelector(s);

// a DOM builder: text is always text, never HTML
function h(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(tag === "svg" || attrs.svg ? "http://www.w3.org/2000/svg" : "http://www.w3.org/1999/xhtml", tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "svg" || v === undefined || v === false || v === null) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.setAttribute("class", v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of kids.flat(Infinity)) if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}
const s = (tag, attrs = {}, ...kids) => h(tag, { ...attrs, svg: true }, ...kids);

const short = (x, n = 12) => (x ? x.slice(0, n) + "…" : "");
function ago(t, now = Date.now()) {
  const d = Math.max(0, now - t) / 1000;
  if (d < 90) return `${Math.round(d)} s ago`;
  if (d < 5400) return `${Math.round(d / 60)} min ago`;
  if (d < 172800) return `${Math.round(d / 3600)} h ago`;
  return `${Math.round(d / 86400)} days ago`;
}
function span(ms) {
  const d = ms / 1000;
  if (d < 90) return `${Math.round(d)} s`;
  if (d < 5400) return `${Math.round(d / 60)} min`;
  if (d < 172800) return `${Math.round(d / 3600)} h`;
  return `${Math.round(d / 86400)} days`;
}
const when = (t) => h("time", { datetime: new Date(t).toISOString(), title: new Date(t).toLocaleString() }, ago(t));
const code = (t) => h("code", {}, t);
const hashEl = (x) => h("code", { class: "hash", title: x }, short(x, 16));

const state = { nodes: [], repo: "", known: new Map(), snapshot: null, obs: new Map(), source: "" };
const nodeName = (key) => state.nodes.find((n) => n.key === key || n.old?.includes(key))?.name ?? short(key, 16);
// the node that signed: by its key, or by its old key for what it signed
// before its switch (nodes.json: old, since); as src/client.ts signerNode
const nodeKeyOf = (signer, time) => state.nodes.find((n) => n.key === signer || (n.old?.includes(signer) && n.since !== undefined && time < n.since))?.key ?? signer;

// Reaching nodes
// --------------
// The browser port: a CA certificate for the node's IP. (The main port's
// certificate is on the node's Ed25519 key, which browsers do not accept.)
// Integrity never rests on the CA: answers are signed with the node's key
// and checked here.
const via = new Map();
class Unreachable extends Error {}

async function call(node, path, init = {}) {
  const bases = [node.web].filter(Boolean);
  let last;
  for (const base of bases) {
    let r;
    try {
      r = await fetch(base + path, { ...init, signal: AbortSignal.timeout(init.timeout ?? 15_000) });
    } catch (err) {
      last = err;
      continue;
    }
    via.set(node.key, base);
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
    return j;
  }
  via.delete(node.key);
  throw new Unreachable(`unreachable from this browser (${last?.message ?? "no address"})`);
}

// The observatory
// ---------------

// one node's state, checked: from the snapshot or live
async function checkNode(node, raw, source) {
  const o = { node, source, ok: false, error: "", sth: null, info: null, alarms: [], recent: [], bad: 0 };
  if (!raw || !raw.ok) {
    o.error = raw?.error ?? "no data";
    return o;
  }
  try {
    if (!(await V.sthOk(raw.sth, node.key))) throw new Error("tree head signature does not verify");
    o.sth = raw.sth;
    o.info = raw.info;
    if (raw.alarms) o.alarms = (await V.checkAlarmsAnswer(raw.alarms, node.key)).alarms;
    for (const e of raw.recent ?? []) {
      if (await V.sigOk(e)) o.recent.push(e);
      else o.bad++;
    }
    o.ok = true;
  } catch (err) {
    o.error = err.message;
  }
  return o;
}

async function loadSnapshot() {
  try {
    const r = await fetch("data/snapshot.json", { cache: "no-cache" });
    if (!r.ok) return null;
    return await r.json();
  } catch {
    return null;
  }
}

async function fromSnapshot(snap) {
  state.source = `snapshot taken ${ago(snap.made)} by GitHub Actions`;
  state.snapshotMade = snap.made;
  await Promise.all(state.nodes.map(async (n) => state.obs.set(n.key, await checkNode(n, snap.nodes.find((x) => x.key === n.key), "snapshot"))));
}

async function live() {
  $("#live").disabled = true;
  $("#source").textContent = "asking the nodes…";
  // a node without a browser port keeps what the snapshot said
  await Promise.all(state.nodes.filter((n) => n.web).map(async (n) => {
    let raw;
    try {
      const [info, sth, alarms] = await Promise.all([call(n, "/v1/info"), call(n, "/v1/sth"), call(n, "/v1/info/alarms?all=1")]);
      // recent entries only come with the snapshot; keep the ones we have
      raw = { ok: true, info, sth, alarms, recent: [] };
    } catch (err) {
      raw = { ok: false, error: err.message };
    }
    const o = await checkNode(n, raw, "live");
    const old = state.obs.get(n.key);
    if (o.ok && old?.ok) o.recent = old.recent;
    if (o.ok || !old?.ok) state.obs.set(n.key, o);
    else old.liveError = raw.error ?? o.error;
  }));
  state.source = `live from the nodes, ${new Date().toLocaleTimeString()}`;
  $("#live").disabled = false;
  renderObservatory();
}

function renderMap() {
  const pts = state.nodes.filter((n) => Number.isFinite(n.lat) && Number.isFinite(n.lon)).map((n) => ({ n, x: n.lon + 180, y: 90 - n.lat, o: state.obs.get(n.key) }));
  const links = [];
  for (let i = 0; i < pts.length; i++) for (let j = i + 1; j < pts.length; j++) {
    const a = pts[i], b = pts[j];
    const mx = (a.x + b.x) / 2, my = Math.min(a.y, b.y) - Math.abs(a.x - b.x) / 6;
    links.push(s("path", { d: `M${a.x} ${a.y}Q${mx} ${my} ${b.x} ${b.y}`, class: "link" }));
  }
  return s("svg", { viewBox: "0 4 360 146", class: "map", role: "img", "aria-label": "Witness nodes on a world map" },
    s("path", { d: LAND, class: "land" }),
    links,
    pts.map(({ n, x, y, o }) => s("g", { class: `pin ${o?.ok ? "up" : "down"}` },
      s("circle", { cx: x, cy: y, r: 5, class: "halo" }),
      s("circle", { cx: x, cy: y, r: 2.2, class: "dot" }),
      s("text", { x: x + 4, y: y - 3.5 }, n.place?.split(",")[0] ?? n.name),
      s("title", {}, `${n.name}: ${o?.ok ? "up" : "not reachable"}`))));
}

function nodeCard(n) {
  const o = state.obs.get(n.key);
  const up = o?.ok;
  const headAge = up ? Date.now() - o.sth.time : 0;
  return h("article", { class: `node ${up ? "up" : "down"}` },
    h("header", {}, h("span", { class: "led" }), h("strong", {}, n.name)),
    h("p", { class: "muted" }, n.provider),
    up
      ? h("dl", {},
        h("dt", {}, "log"), h("dd", {}, `${o.sth.size.toLocaleString()} entries`),
        h("dt", {}, "signed head"), h("dd", {}, when(o.sth.time), headAge > 5 * 60_000 && o.source === "live" ? h("span", { class: "warn" }, " (old: is the node stuck?)") : ""),
        h("dt", {}, "peers"), h("dd", {}, String(o.info?.peers?.length ?? "?")),
        h("dt", {}, "protocol"), h("dd", {}, `witness v${o.info?.witnessProtocol ?? "?"}`),
        h("dt", {}, "key"), h("dd", {}, hashEl(n.key)))
      : h("p", { class: "warn" }, o?.error || "no data yet"),
    o?.liveError ? h("p", { class: "muted small" }, `live: ${o.liveError}`) : "",
    h("p", { class: "small" }, code(n.url)));
}

// alarms from every node, one row per alarm however many nodes report it
function mergedAlarms(showAll) {
  const out = new Map();
  for (const o of state.obs.values()) {
    if (!o.ok) continue;
    for (const a of o.alarms) {
      if (!showAll && !HIGH.has(a.kind)) continue;
      const id = [a.kind, a.key ?? "", (a.hashes ?? []).join(","), a.what].join("|");
      const x = out.get(id) ?? { ...a, reporters: new Set() };
      x.reporters.add(o.node.key);
      out.set(id, x);
    }
  }
  return [...out.values()].sort((a, b) => b.time - a.time);
}

function urlLabel(key, fallback) {
  const known = key && state.known.get(key);
  return known ? h("a", { href: `#check=${encodeURIComponent(known)}` }, known) : h("span", { class: "muted", title: "the log holds only the URL's SHA-256; check the URL above to put a name on it" }, fallback ?? short(key, 16));
}

function alarmRow(a) {
  return h("li", { class: `alarm ${HIGH.has(a.kind) ? "high" : "low"}` },
    h("span", { class: "kind" }, a.kind),
    h("div", {},
      h("div", {}, a.key ? urlLabel(a.key, a.url) : a.host ?? ""),
      h("div", { class: "muted small" }, a.what || KIND_TEXT[a.kind]),
      h("div", { class: "muted small" }, when(a.time), ` · reported by ${[...a.reporters].map(nodeName).join(", ")}`, a.ips?.length ? ` · from ${a.ips.join(", ")}` : "")));
}

function renderAlarms() {
  const showAll = $("#all-alarms").checked;
  const xs = mergedAlarms(showAll);
  const box = $("#alarms");
  box.replaceChildren();
  if (![...state.obs.values()].some((o) => o.ok)) return box.append(h("p", { class: "muted" }, "No node answered yet."));
  if (!xs.length) return box.append(h("p", { class: "ok" }, showAll ? "Nothing witnessed changed lately." : "No alarms. No swaps, splits, malicious bytes, takedowns or lying logs seen by the network."));
  box.append(h("ul", { class: "alarms" }, xs.slice(0, 200).map(alarmRow)));
}

function renderRecent() {
  const rows = new Map();
  const seen = new Set(); // the same witness sits in several logs
  for (const o of state.obs.values()) {
    if (!o.ok) continue;
    for (const e of o.recent) {
      const b = e.body;
      if (seen.has(e.sig)) continue;
      seen.add(e.sig);
      if (b.kind !== "witness") continue;
      const key = b.url_hash ?? "";
      const r = rows.get(key) ?? { key, origin: b.origin ?? (b.url ? new URL(b.url).origin : "?"), url: b.url, versions: new Set(), nodes: new Set(), last: 0, current: "", n: 0 };
      r.versions.add(b.content);
      r.nodes.add(nodeKeyOf(b.signer, b.time));
      r.n++;
      if (b.time > r.last) {
        r.last = b.time;
        r.current = b.content;
      }
      rows.set(key, r);
    }
  }
  const box = $("#recent");
  box.replaceChildren();
  const xs = [...rows.values()].sort((a, b) => b.last - a.last).slice(0, 40);
  if (!xs.length) return box.append(h("p", { class: "muted" }, state.snapshotMade ? "No witnesses in the latest entries." : "Shown from the snapshot, once GitHub Actions has taken one."));
  box.append(h("table", {},
    h("thead", {}, h("tr", {}, h("th", {}, "URL"), h("th", {}, "now serves"), h("th", {}, "versions"), h("th", {}, "witnesses"), h("th", {}, "last seen"))),
    h("tbody", {}, xs.map((r) => h("tr", {},
      h("td", {}, state.known.get(r.key) ? urlLabel(r.key) : h("span", {}, r.origin, h("span", { class: "muted" }, `/… (${short(r.key, 8)})`))),
      h("td", {}, hashEl(r.current)),
      h("td", {}, String(r.versions.size)),
      h("td", {}, `${r.n} by ${r.nodes.size} node${r.nodes.size === 1 ? "" : "s"}`),
      h("td", {}, when(r.last)))))));
}

function renderObservatory() {
  $("#source").textContent = state.source;
  $("#map").replaceChildren(renderMap());
  $("#nodes").replaceChildren(...state.nodes.map(nodeCard));
  const up = [...state.obs.values()].filter((o) => o.ok).length;
  $("#node-count").textContent = `${up} of ${state.nodes.length} nodes answering`;
  renderAlarms();
  renderRecent();
}

// Checking a URL
// --------------

function reachHelp() {
  return h("div", { class: "box warn-box" },
    h("p", {}, h("strong", {}, "Your browser could not reach the witness nodes."), " Nodes serve web pages on port 8443, with a Let's Encrypt certificate for their IP address. Your network may block that port, or a node may not have its certificate yet. (Their main port uses a certificate on the node's own Ed25519 key, which witcurl pins and browsers do not accept.)"),
    h("p", {}, "The observatory above still works from the snapshot. To check a URL now, ask the same nodes from your terminal: ", code("witcurl history <url>"), "."));
}

function blank(n) {
  return { node: n, ok: false, error: "", unreachable: false, witnesses: [], verdicts: [], alarms: [], watched: false, sth: null, denied: [], via: null };
}

// a node's two signed answers about the URL, checked against its own key
async function takeAnswers(r, u, a, hash) {
  const n = r.node;
  const c = await V.checkUrlAnswer(u, n.key, hash);
  r.witnesses = c.witnesses;
  r.verdicts = c.verdicts;
  r.watched = c.answer.watched;
  r.denied = c.answer.denied ?? [];
  r.sth = u.sth;
  r.alarms = (await V.checkAlarmsAnswer(a, n.key)).alarms;
  r.ok = true;
}

async function askNode(n, hash) {
  const r = blank(n);
  try {
    const since = Date.now() - HISTORY_MS;
    const [u, a] = await Promise.all([call(n, `/v1/info/url?hash=${hash}&since=${since}`), call(n, `/v1/info/alarms?hash=${hash}&all=1`)]);
    await takeAnswers(r, u, a, hash);
  } catch (err) {
    r.error = err.message;
    r.unreachable = err instanceof Unreachable;
  }
  return r;
}

// The nodes this browser cannot reach answer through one it can: the
// gateway relays each one's own signed answers (/v1/info/peers), checked
// here against that node's key, as if it had been asked directly. Peers
// only look up what they already witnessed; nothing makes them fetch.
async function askThrough(gate, others, hash) {
  const out = others.map(blank);
  try {
    const since = Date.now() - HISTORY_MS;
    const j = await call(gate, `/v1/info/peers?hash=${hash}&since=${since}`);
    await Promise.all(out.map(async (r) => {
      const got = (j.answers ?? []).find((x) => x.node === r.node.key);
      try {
        if (!got) throw new Error(`not a peer of ${gate.name}`);
        if (got.error) throw new Error(got.error);
        await takeAnswers(r, got.url, got.alarms, hash);
        r.via = gate;
      } catch (err) {
        r.error = `through ${gate.name}: ${err.message}`;
      }
    }));
  } catch (err) {
    for (const r of out) r.error = `through ${gate.name}: ${err.message}`;
  }
  return out;
}

// what all the nodes' checked witnesses say about the URL
function summarize(results) {
  const seen = new Map(); // by signature: the same witness may sit in several logs
  for (const r of results) for (const w of r.witnesses) seen.set(w.sig, w.body);
  const ws = [...seen.values()].sort((a, b) => a.time - b.time);
  const versions = new Map();
  for (const w of ws) {
    const v = versions.get(w.content) ?? { content: w.content, first: w.time, last: w.time, n: 0, nodes: new Set(), ips: new Set(), size: w.size };
    v.last = w.time;
    v.n++;
    v.nodes.add(nodeKeyOf(w.signer, w.time));
    if (w.ip) v.ips.add(w.ip);
    versions.set(w.content, v);
  }
  const latest = new Map(); // node -> its latest witness
  for (const w of ws) latest.set(nodeKeyOf(w.signer, w.time), w);
  const newest = ws.at(-1);
  const current = newest?.content;
  const cur = current ? versions.get(current) : null;
  // the current version's run: since the last time anything else was seen
  const lastOther = ws.filter((w) => w.content !== current).at(-1);
  const runStart = ws.find((w) => w.content === current && (!lastOther || w.time > lastOther.time))?.time;
  const answered = results.filter((r) => r.ok);
  const lagging = answered.filter((r) => latest.get(r.node.key)?.content !== current);
  const alarms = new Map();
  for (const r of answered) for (const a of r.alarms) {
    const id = [a.kind, (a.hashes ?? []).join(","), a.what].join("|");
    const x = alarms.get(id) ?? { ...a, reporters: new Set() };
    x.reporters.add(r.node.key);
    alarms.set(id, x);
  }
  const denied = new Set(answered.flatMap((r) => r.denied));
  return { ws, versions: [...versions.values()].sort((a, b) => b.last - a.last), latest, newest, current, cur, runStart, answered, lagging, alarms: [...alarms.values()].sort((a, b) => b.time - a.time), denied };
}

function verdict(S, now = Date.now()) {
  const high = S.alarms.filter((a) => HIGH.has(a.kind));
  if (!S.answered.length) return null;
  if (!S.ws.length) return { level: "none", title: "No node has seen this URL in the last 7 days.", lines: ["Ask the nodes to fetch it now: each one downloads it, signs what it got and logs it. Your browser pays a little proof of work, so nobody can make the nodes fetch for free."] };
  const lines = [];
  let level = "good";
  const flag = (l) => (level = l === "bad" || level === "bad" ? "bad" : "warn");
  if (high.length) {
    flag("bad");
    lines.push(`${high.length} alarm${high.length > 1 ? "s" : ""} at this URL: ${[...new Set(high.map((a) => a.kind))].join(", ")}. See below.`);
  }
  if (S.denied.has(S.current)) {
    flag("bad");
    lines.push("A node's operator refuses to vouch for the current bytes (its denylist).");
  }
  const nodesWith = S.answered.filter((r) => S.latest.has(r.node.key));
  if (S.lagging.length) {
    const disagree = S.lagging.filter((r) => S.latest.has(r.node.key));
    if (disagree.length) {
      flag("warn");
      lines.push(`${disagree.map((r) => r.node.name).join(", ")} last saw different bytes than the newest witness. Normal for a minute after an update; otherwise, a split.`);
    }
    const silent = S.lagging.filter((r) => !S.latest.has(r.node.key));
    if (silent.length) {
      flag("warn");
      lines.push(`${silent.map((r) => r.node.name).join(", ")} ${silent.length > 1 ? "have" : "has"} not witnessed this URL lately: fewer independent eyes.`);
    }
  }
  const stable = now - S.runStart;
  if (stable < SETTLE_MS) {
    flag("warn");
    lines.push(`The current bytes first appeared ${span(stable)} ago. witcurl waits until a new version has stayed for ${span(SETTLE_MS)}, so a quick swap never runs.`);
  }
  const age = now - S.newest.time;
  if (age > FRESH_MS) {
    flag("warn");
    lines.push(`The newest witness is ${span(age)} old. Fetch now to see what the URL serves at this moment.`);
  }
  const title = level === "good"
    ? `All ${nodesWith.length} nodes got the same bytes, unchanged for ${span(stable)}${stable >= HISTORY_MS - 3600_000 ? "+" : ""}.`
    : level === "bad" ? "Something is wrong at this URL." : "Witnessed, with caveats.";
  return { level, title, lines };
}

let checking = 0;

async function check(raw, { scroll = true } = {}) {
  const box = $("#result");
  let url = raw.trim();
  if (!url) return;
  if (!/^[a-z]+:\/\//i.test(url)) url = "https://" + url;
  const no = V.unwitnessable(url);
  if (no) return box.replaceChildren(h("div", { class: "box warn-box" }, no));
  const href = V.normUrl(url);
  const hash = await V.urlHash(href);
  state.known.set(hash, href);
  rememberUrl(href);
  $("#url").value = href;
  history.replaceState(null, "", `#check=${encodeURIComponent(href)}`);
  const id = ++checking;
  const live = state.nodes.filter((n) => n.web);
  const others = state.nodes.filter((n) => !n.web);
  box.replaceChildren(h("div", { class: "box" }, h("p", { class: "muted" }, `Asking ${state.nodes.length} nodes about `, code(href), " and checking their signatures and log proofs…")));
  if (scroll) box.scrollIntoView({ behavior: "smooth", block: "nearest" });
  const direct = await Promise.all(live.map((n) => askNode(n, hash)));
  // the rest answer through the first node that did
  const gate = direct.find((r) => r.ok)?.node;
  const relayed = !others.length ? [] : gate ? await askThrough(gate, others, hash) : others.map((n) => ({ ...blank(n), error: "no node to answer through" }));
  const results = [...direct, ...relayed];
  if (id !== checking) return;
  renderResult(href, hash, results);
  renderAlarms();
  renderRecent();
}

function renderResult(href, hash, results) {
  const box = $("#result");
  const S = summarize(results);
  const v = verdict(S);
  const failed = results.filter((r) => !r.ok);
  const parts = [];
  if (!v) {
    parts.push(results.every((r) => r.unreachable) ? reachHelp() : h("div", { class: "box warn-box" }, results.map((r) => h("p", {}, `${r.node.name}: ${r.error}`))));
    return box.replaceChildren(...parts);
  }
  parts.push(h("div", { class: `verdict v-${v.level}` },
    h("div", { class: "verdict-head" }, h("span", { class: "badge" }, { good: "SAME FOR EVERYONE", warn: "CAUTION", bad: "ALARM", none: "NOT WITNESSED YET" }[v.level]), h("strong", {}, v.title)),
    S.current ? h("p", {}, "Current bytes: ", h("code", { class: "hash" }, S.current), S.cur?.size ? ` (${S.cur.size.toLocaleString()} bytes)` : "", ", newest witness ", when(S.newest.time), ".") : "",
    v.lines.map((l) => h("p", {}, l)),
    h("div", { class: "actions" },
      h("button", { class: "primary", onclick: (e) => fetchNow(href, hash, results, e.target) }, S.ws.length ? "Fetch now" : "Ask the nodes to fetch it"),
      h("span", { class: "muted small", id: "pow-status" }, results.some((r) => r.ok && !r.watched) ? "First fetch of a URL costs about a second of proof of work per node, in your browser." : ""))));

  if (failed.length) parts.push(h("div", { class: "box warn-box small" }, failed.map((r) => h("p", {}, `${r.node.name}: ${r.error}`)), failed.some((r) => r.unreachable) ? reachHelp() : ""));
  // nodes with no browser port answered through another: say so
  const via = results.filter((r) => r.via);
  if (via.length) parts.push(h("p", { class: "muted small" }, `${via.map((r) => r.node.name).join(", ")} answered through ${via[0].via.name}, which relays ${via.length > 1 ? "their" : "its"} own signed answers; your browser checked them against ${via.length > 1 ? "their" : "its"} keys. Nodes fetch only when asked directly, so “Fetch now” asks ${state.nodes.filter((n) => n.web).map((n) => n.name).join(", ")}.`));

  // your own copy
  const yours = h("div", { class: "yours-result" });
  const compare = async (sum, from) => {
    const x = sum.trim().toLowerCase().match(/[0-9a-f]{64}/)?.[0];
    if (!x) return yours.replaceChildren(h("p", { class: "warn" }, "That is not a SHA-256 (64 hex characters)."));
    const v2 = S.versions.find((q) => q.content === x);
    yours.replaceChildren(
      x === S.current ? h("p", { class: "ok" }, `✓ ${from} matches what every node witnessed most recently.`)
        : v2 ? h("p", { class: "warn" }, `${from} matches an older version, last witnessed ${ago(v2.last)}. The URL serves different bytes now.`)
          : h("p", { class: "bad" }, `✗ ${from} (${short(x, 16)}) is not among the bytes any node witnessed here in the last 7 days. Do not run it: you may have been served bytes made for you alone. Keep the file as evidence.`));
  };
  parts.push(h("section", { class: "box" },
    h("h3", {}, "Compare with your own copy"),
    h("p", { class: "muted" }, "The nodes can't see what your curl gets, and neither can this page. Hash your copy and compare:"),
    h("pre", {}, `curl -fsSL ${href} | sha256sum`),
    h("div", { class: "row" },
      h("input", { type: "text", placeholder: "paste the sha256sum output", "aria-label": "your sha256", oninput: (e) => e.target.value.trim() && compare(e.target.value, "Your hash") }),
      h("label", { class: "file" }, "or pick the file", h("input", { type: "file", onchange: async (e) => { const f = e.target.files[0]; if (f) compare(await V.sha256hex(await f.arrayBuffer()), `Your file ${f.name}`); } }))),
    yours));

  if (S.alarms.length) parts.push(h("section", { class: "box" }, h("h3", {}, "Alarms and changes at this URL"), h("ul", { class: "alarms" }, S.alarms.map(alarmRow))));

  if (S.versions.length) parts.push(h("section", { class: "box" },
    h("h3", {}, "Every version witnessed in the last 7 days"),
    h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "sha256"), h("th", {}, "first seen"), h("th", {}, "last seen"), h("th", {}, "witnesses"), h("th", {}, "served from"))),
      h("tbody", {}, S.versions.map((q) => h("tr", { class: q.content === S.current ? "current" : "" },
        h("td", {}, hashEl(q.content)), h("td", {}, when(q.first)), h("td", {}, when(q.last)),
        h("td", {}, `${q.n} by ${[...q.nodes].map(nodeName).join(", ")}`),
        h("td", { class: "small" }, [...q.ips].join(", ") || "?")))))));

  parts.push(h("section", { class: "box" },
    h("h3", {}, "Each node"),
    h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "node"), h("th", {}, "answer"), h("th", {}, "watches it"), h("th", {}, "last saw"), h("th", {}, "when"))),
      h("tbody", {}, results.map((r) => {
        const w = S.latest.get(r.node.key);
        return h("tr", {},
          h("td", {}, r.node.name),
          h("td", {}, r.ok ? h("span", { class: "ok", title: `signed head of ${r.sth.size} entries; every witness checked by signature and Merkle proof` }, r.via ? `✓ verified, via ${r.via.name}` : "✓ verified") : h("span", { class: "warn" }, r.error)),
          h("td", {}, r.ok ? (r.watched ? "yes, re-checks every ~10 min" : "no") : ""),
          h("td", {}, w ? hashEl(w.content) : "—"),
          h("td", {}, w ? when(w.time) : ""));
      }))),
    h("p", { class: "muted small" }, "Every witness above is signed by its node's Ed25519 key and comes with a Merkle proof that it is in that node's public, append-only log. Your browser checked both, against the keys this page ships with.")));

  parts.push(h("section", { class: "box cli" },
    h("h3", {}, "The reliable way: let witcurl check it on your machine"),
    h("pre", {}, `witcurl run ${href}              # network only through the witnesses (the default)\nwitcurl run --net-none ${href}   # no network at all\nwitcurl run --net-raw ${href}    # the host's network: nothing past the script is checked\nwitcurl history ${href}`),
    h("p", { class: "muted small" }, "witcurl downloads the script itself, asks every node to fetch it at the same time, and runs it only when the bytes you got are the bytes they all got, settled for an hour, with no alarms. ", h("a", { href: "#install" }, "Install it."))));
  box.replaceChildren(...parts);
}

// a witness request, paid with proof of work (src/pow.ts), bound to the
// node, the tier, the url's hash and the minute
function solve(prefix, bits) {
  return new Promise((ok, fail) => {
    const w = new Worker(new URL("./pow-worker.js", import.meta.url), { type: "module" });
    w.onmessage = (e) => {
      w.terminate();
      ok(e.data.nonce);
    };
    w.onerror = (e) => {
      w.terminate();
      fail(new Error(e.message || "proof of work failed"));
    };
    w.postMessage({ prefix, bits });
  });
}

async function fetchNow(href, hash, results, button) {
  button.disabled = true;
  const status = $("#pow-status");
  // only nodes this browser reaches fetch: a relay never makes a peer fetch
  const out = await Promise.all(results.filter((r) => r.ok && !r.via).map(async (r) => {
    const n = r.node;
    try {
      const info = await call(n, "/v1/info");
      if (info.witnessProtocol !== 4) throw new Error(`speaks witness protocol ${info.witnessProtocol ?? 1}, this page 4`);
      const tier = r.watched ? "refresh" : "watch";
      const bits = Math.min(info.witnessPow?.[tier] ?? (tier === "watch" ? 20 : 16), 26);
      // the node's clock decides the minute; its signed head is at most ~30 s old
      const skew = r.sth && Math.abs(r.sth.time - Date.now()) > 45_000 ? r.sth.time - Date.now() : 0;
      const minute = Math.floor((Date.now() + skew) / 60_000);
      status.textContent = `proof of work for ${n.name} (${bits} bits)…`;
      const nonce = bits > 0 ? await solve(`sigcurl-witness-pow-v4\n${await V.keyId(n.key)}\n${tier}\n${hash}\n${minute}\n`, bits) : undefined;
      status.textContent = `${n.name} is fetching the URL…`;
      const j = await call(n, "/v1/witness", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: href, tier, pow: nonce === undefined ? undefined : { minute, nonce } }), timeout: 90_000 });
      await V.checkWitness(j.witness, n.key, hash);
      return null;
    } catch (err) {
      return `${n.name}: ${err.message}`;
    }
  }));
  const errs = out.filter(Boolean);
  await check(href, { scroll: false });
  if (errs.length) $("#result").prepend(h("div", { class: "box warn-box small" }, errs.map((e) => h("p", {}, e))));
}

// URLs this browser checked, so the observatory can name their hashes (kept
// in this browser only)
function rememberUrl(href) {
  try {
    const xs = JSON.parse(localStorage.getItem("witcurl.urls") ?? "[]").filter((x) => x !== href);
    localStorage.setItem("witcurl.urls", JSON.stringify([href, ...xs].slice(0, 50)));
  } catch {
    // private mode: nothing kept
  }
}
function rememberedUrls() {
  try {
    return JSON.parse(localStorage.getItem("witcurl.urls") ?? "[]");
  } catch {
    return [];
  }
}

// Start
// -----

// the install section: one system's steps at a time (without JavaScript, the first)
function osPicker() {
  const tabs = [...document.querySelectorAll("[data-os]")];
  const show = (os) => {
    for (const t of tabs) {
      t.classList.toggle("on", t.dataset.os === os);
      t.setAttribute("aria-selected", String(t.dataset.os === os));
    }
    for (const p of document.querySelectorAll("[data-os-panel]")) p.hidden = p.dataset.osPanel !== os;
  };
  for (const t of tabs) t.addEventListener("click", () => show(t.dataset.os));
  // a guess from the browser: Fedora and friends name themselves; else Debian/Ubuntu
  const ua = navigator.userAgent;
  show(/Fedora|Red Hat|SUSE/i.test(ua) ? "rpm" : /Mac OS X/.test(ua) ? "brew" : "deb");
}

async function main() {
  osPicker();
  const conf = await (await fetch("nodes.json")).json();
  state.nodes = conf.nodes;
  state.repo = conf.repo ?? "";
  if (!(await V.ed25519Supported())) {
    $("#result").replaceChildren(h("div", { class: "box warn-box" }, "This browser cannot check Ed25519 signatures (needs Chrome 137+, Firefox 129+ or Safari 17+), so this page cannot verify what the nodes say. witcurl on the command line can."));
  }
  const known = await (await fetch("known.json")).json().catch(() => ({ urls: [] }));
  const all = [...new Set([...known.urls, ...rememberedUrls()])];
  await Promise.all(all.map(async (u) => {
    try {
      state.known.set(await V.urlHash(u), V.normUrl(u));
    } catch {
      // not a URL
    }
  }));
  $("#chips").replaceChildren(...known.urls.slice(0, 8).map((u) => h("button", { type: "button", class: "chip", onclick: () => check(u) }, u.replace(/^https:\/\//, ""))));
  $("#check-form").addEventListener("submit", (e) => {
    e.preventDefault();
    check($("#url").value);
  });
  $("#live").addEventListener("click", live);
  $("#all-alarms").addEventListener("change", renderAlarms);
  // the keys are 3.6 KB each: saved to a file first, then added from it
  for (const el of document.querySelectorAll("[data-node-keys]")) {
    el.textContent = state.nodes.map((n, i) => `echo '${n.key}' > node${i + 1}.pub\nsigcurl log add ${n.url} node${i + 1}.pub${n.old ? ` --old ${n.old.join(" --old ")} --since ${n.since}` : ""}`).join("\n");
  }

  const snap = await loadSnapshot();
  if (snap) await fromSnapshot(snap);
  else state.source = "no snapshot yet";
  renderObservatory();
  // an old or missing snapshot: ask the nodes themselves
  if (!snap || Date.now() - snap.made > SNAPSHOT_STALE_MS) await live();

  const m = location.hash.match(/^#check=(.+)$/);
  if (m) check(decodeURIComponent(m[1]));
  addEventListener("hashchange", () => {
    const m2 = location.hash.match(/^#check=(.+)$/);
    if (m2) check(decodeURIComponent(m2[1]));
  });
}

main().catch((err) => {
  console.error(err);
  $("#source").textContent = `error: ${err.message}`;
});
