// Alarms, from witness histories: what counts as an alarm and what does not,
// and the filters by domain, address and URL.

import { test } from "node:test";
import assert from "node:assert/strict";

import { urlHash } from "../src/events.ts";
import { findAlarms, filterAlarms, runsOf, type Seen } from "../src/alarms.ts";

const H = 3600_000;
const M = 60_000;
const NOW = 100 * H;
const [A, B, C] = ["a".repeat(64), "b".repeat(64), "c".repeat(64)];
const seen = (url: string, rows: [string, number, string, string?][]): Seen[] => rows.map(([content, ago, node, ip]) => ({ key: urlHash(url), origin: new URL(url).origin, url, content, time: NOW - ago, node, ip }));
const kinds = (xs: { kind: string }[]) => xs.map((x) => x.kind).sort();

test("an update is not an alarm; a rollout is not either", () => {
  const xs = findAlarms(seen("https://get.example.com/i.sh", [[A, 10 * H, "n1"], [A, 9 * H, "n2"], [B, 5 * H, "n1"], [A, 5 * H - 10 * M, "n2"], [B, 4 * H, "n2"]]), [], [], [], H, NOW);
  assert.deepEqual(kinds(xs), ["ROLLOUT"]);
  assert.deepEqual(filterAlarms(xs, {}), []);
  assert.equal(filterAlarms(xs, { all: true }).length, 1);
  const plain = findAlarms(seen("https://get.example.com/j.sh", [[A, 10 * H, "n1"], [B, 5 * H, "n1"]]), [], [], [], H, NOW);
  assert.deepEqual(kinds(plain), ["CHANGE"]);
});

test("a version shown for a while, then the old one back: FLASH", () => {
  const xs = findAlarms(seen("https://get.example.com/i.sh", [[A, 10 * H, "n1"], [B, 3 * H, "n1", "203.0.113.7"], [B, 3 * H - 2 * M, "n2"], [A, 2 * H, "n2", "203.0.113.8"]]), [], [], [], H, NOW);
  assert.deepEqual(kinds(xs), ["FLASH"]);
  assert.deepEqual(xs[0].ips.sort(), ["203.0.113.7", "203.0.113.8"]);
  assert.match(xs[0].what, /came back/);
  // shown to one node only, a few minutes ago, while the rest kept getting A
  const one = findAlarms(seen("https://get.example.com/k.sh", [[A, 5 * H, "n1"], [C, 30 * M, "n1"], [A, 30 * M, "n2"], [A, 20 * M, "n2"], [A, 10 * M, "n1"]]), [], [], [], H, NOW);
  assert.deepEqual(kinds(one), ["FLASH"]);
});

test("two versions served side by side for hours: SPLIT", () => {
  const rows: [string, number, string][] = [];
  for (let h = 10; h > 0; h--) rows.push([A, h * H, "n1"], [B, h * H, "n2"]);
  assert.deepEqual(kinds(findAlarms(seen("https://get.example.com/i.sh", rows), [], [], [], H, NOW)), ["SPLIT"]);
});

test("verdicts, takedowns and equivocations are alarms, placed by the witnesses of those bytes", () => {
  const s = seen("https://dl.example.co.uk/i.sh", [[C, 2 * H, "n1", "198.51.100.1"]]);
  const xs = findAlarms(s, [{ content: C, time: NOW - H, signer: "m".repeat(64), note: "steals keys", trusted: true }], [{ content: C, time: NOW - 30 * M, signer: "n".repeat(64), reason: "malware" }], ["log x equivocates"], H, NOW);
  assert.deepEqual(kinds(xs), ["EQUIVOCATION", "MALICIOUS", "TAKEDOWN"]);
  const mal = xs.find((x) => x.kind === "MALICIOUS")!;
  assert.equal(mal.domain, "example.co.uk");
  assert.deepEqual(mal.ips, ["198.51.100.1"]);
  assert.match(mal.what, /moderator you trust .*steals keys/);
});

test("filters: domain (host, subdomain, registrable), address, url", () => {
  const xs = findAlarms([
    ...seen("https://get.example.com/i.sh", [[A, 10 * H, "n1"], [B, 3 * H, "n1", "203.0.113.7"], [A, 2 * H, "n1"]]),
    ...seen("https://other.net/x.sh", [[A, 10 * H, "n1"], [C, 3 * H, "n1", "192.0.2.1"], [A, 2 * H, "n1"]]),
  ], [], [], ["log x equivocates"], H, NOW);
  const urls = (f: Parameters<typeof filterAlarms>[1]) => filterAlarms(xs, f).map((x) => x.url ?? "-").sort();
  assert.deepEqual(urls({}), ["-", "https://get.example.com/i.sh", "https://other.net/x.sh"]);
  assert.deepEqual(urls({ domain: "example.com" }), ["-", "https://get.example.com/i.sh"]);
  assert.deepEqual(urls({ domain: "get.example.com" }), ["-", "https://get.example.com/i.sh"]);
  assert.deepEqual(urls({ domain: "nowhere.org" }), ["-"]);
  assert.deepEqual(urls({ ip: "192.0.2.1" }), ["-", "https://other.net/x.sh"]);
  assert.deepEqual(urls({ url: "https://other.net/x.sh" }), ["-", "https://other.net/x.sh"]);
  assert.deepEqual(urls({ since: NOW - 60 * M }), ["-"]);
});

test("history: runs of the same bytes, so a swap that came and went is three runs", () => {
  const flags = new Map([[B, ["marked malicious"]]]);
  const runs = runsOf(seen("https://get.example.com/i.sh", [[A, 10 * H, "n1", "203.0.113.7"], [A, 9 * H, "n2"], [B, 3 * H, "n1"], [A, 2 * H, "n2", "203.0.113.8"], [A, H, "n1"]]), flags);
  assert.deepEqual(runs.map((r) => [r.content[0], r.witnesses]), [["a", 2], ["b", 1], ["a", 2]]);
  assert.deepEqual(runs[0].nodes, ["n1", "n2"]);
  assert.deepEqual(runs[0].ips, ["203.0.113.7"]);
  assert.deepEqual(runs[1].flags, ["marked malicious"]);
  assert.equal(runs[2].first, NOW - 2 * H);
  assert.equal(runs[2].last, NOW - H);
});
