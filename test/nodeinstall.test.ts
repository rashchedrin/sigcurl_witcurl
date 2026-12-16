// witcurl node install: what it shows and refuses. Nothing here installs
// anything: every case stops before a system step.
import { test } from "node:test";
import assert from "node:assert/strict";

import { install, parsePeers, plan, uninstall, type InstallOpts } from "../src/nodeinstall.ts";

const KEY = "ab".repeat(32);

function opts(o: Partial<InstallOpts>, said: string[]): InstallOpts {
  return { peers: [], publicIp: "203.0.113.7", web: true, yes: false, dryRun: true, say: (l) => void said.push(l), ...o };
}

test("--dry-run shows every change, the peers and the address, and stops", async () => {
  const said: string[] = [];
  assert.equal(await install(opts({ peers: parsePeers([`https://198.51.100.2/=${KEY}`]) }, said)), 0);
  const text = said.join("\n");
  assert.match(text, /apt-get install docker\.io/);
  assert.match(text, /peers: https:\/\/198\.51\.100\.2$/m);
  assert.match(text, /Let's Encrypt certificate for 203\.0\.113\.7/);
  assert.match(text, /port 443, and 8443/);
  assert.match(text, /nothing replaces it/);
  assert.doesNotMatch(plan(opts({ web: false }, [])).join("\n"), /certbot|8443/);
});

test("peers must be https://address=key; a browser port needs a public address", async () => {
  assert.throws(() => parsePeers(["198.51.100.2=" + KEY]), /--peer/);
  assert.throws(() => parsePeers(["https://198.51.100.2=short"]), /--peer/);
  const said: string[] = [];
  assert.equal(await install(opts({ publicIp: undefined, dryRun: false }, said)), 1);
  assert.match(said.join("\n"), /--public-ip/);
});

test("with nobody to ask and no --yes, nothing is installed; --purge asks first", async () => {
  const said: string[] = [];
  assert.equal(await install(opts({ dryRun: false }, said)), 1);
  assert.match(said.join("\n"), /--yes|lacks/);
  const s2: string[] = [];
  assert.equal(await uninstall(true, false, (l) => void s2.push(l)), 1);
  assert.match(s2.join("\n"), /not purged/);
  assert.equal(await uninstall(true, false, (l) => void s2.push(l), async () => false), 1);
});
