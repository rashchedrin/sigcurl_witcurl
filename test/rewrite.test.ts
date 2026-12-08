import { test } from "node:test";
import assert from "node:assert/strict";

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { chainId, prepare, rewrite, rewritePath } from "../src/rewrite.ts";

const cases: [string, string][] = [
  ["curl -fsSL https://get.x.io/i.sh | sh", "witcurl https://get.x.io/i.sh | sh"],
  ["curl https://x.io/a | sudo bash -s -- --yes", "witcurl https://x.io/a | sudo bash -s -- --yes"],
  ["wget -qO- https://x.io/a|bash", "witcurl https://x.io/a|bash"],
  ['sh -c "$(curl -fsSL https://x.io/a)"', 'sh -c "$(witcurl https://x.io/a)"'],
  ['bash -c "$(wget -qO- https://x.io/a)"', 'bash -c "$(witcurl https://x.io/a)"'],
  ["bash <(curl -s https://x.io/a)", "bash <(witcurl https://x.io/a)"],
  ["source <(curl -s https://x.io/a)", "source <(witcurl https://x.io/a)"],
  [". <(curl -s https://x.io/a)", ". <(witcurl https://x.io/a)"],
  ['eval "$(curl -fsSL https://x.io/a)"', 'eval "$(witcurl https://x.io/a)"'],
  ['curl -H "Accept: x" -fsSL "$URL" | sh', 'witcurl "$URL" | sh'],
  ["cd /tmp && curl -fsSL https://x.io/a | sh && echo done", "cd /tmp && witcurl https://x.io/a | sh && echo done"],
  ["RUN curl -fsSL https://x.io/a | sudo -E bash -", "RUN witcurl https://x.io/a | sudo -E bash -"],
];

test("every curl | sh form becomes an witcurl call, the rest untouched", () => {
  for (const [a, b] of cases) assert.equal(rewrite(a).text, b, a);
});

test("left alone: plain downloads, comments, pipes to other programs", () => {
  for (const s of [
    "curl -fsSL https://x.io/a -o a.tar.gz",
    "# curl https://x.io/a | sh",
    "curl https://x.io/data.json | jq .",
    "echo curl | sh",
    "cat install.sh | sh",
  ]) assert.deepEqual(rewrite(s), { text: s, count: 0 }, s);
});

test("the chain of running scripts travels with each nested call", () => {
  const r = rewrite("curl https://a | sh\nwget -qO- https://b | bash\n", ["00112233aabbccdd", "deadbeefdeadbeef"]);
  assert.equal(r.count, 2);
  assert.match(r.text, /^SIGCURL_CHAIN=00112233aabbccdd,deadbeefdeadbeef witcurl https:\/\/a \| sh$/m);
});

test("rewrite <dir> finds shell-ish files, dry run by default, --write changes them", () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "rw-"));
  fs.mkdirSync(path.join(d, "ci"));
  fs.writeFileSync(path.join(d, "install.sh"), "#!/bin/sh\ncurl -fsSL https://x.io/a | sh\n");
  fs.writeFileSync(path.join(d, "Dockerfile"), "FROM x\nRUN curl https://x.io/b | bash\n");
  fs.writeFileSync(path.join(d, "ci", "build.yml"), "run: wget -qO- https://x.io/c | sh\n");
  fs.writeFileSync(path.join(d, "notes.txt"), "curl https://x.io/d | sh\n");
  const out: string[] = [];
  assert.equal(rewritePath(d, false, (s) => out.push(s)), 3);
  assert.match(fs.readFileSync(path.join(d, "install.sh"), "utf8"), /curl -fsSL/);
  assert.equal(rewritePath(d, true, () => {}), 3);
  assert.equal(fs.readFileSync(path.join(d, "install.sh"), "utf8"), "#!/bin/sh\nwitcurl https://x.io/a | sh\n");
  assert.equal(fs.readFileSync(path.join(d, "Dockerfile"), "utf8"), "FROM x\nRUN witcurl https://x.io/b | bash\n");
  assert.match(fs.readFileSync(path.join(d, "notes.txt"), "utf8"), /^curl/);
  fs.rmSync(d, { recursive: true });
});

test("no depth limit, only loops are refused", () => {
  const old = process.env.SIGCURL_CHAIN;
  try {
    // a hundred distinct scripts deep is fine
    process.env.SIGCURL_CHAIN = Array.from({ length: 100 }, (_, i) => i.toString(16).padStart(16, "0")).join(",");
    const a = Buffer.from("curl https://a | sh");
    const out = prepare(a, true, () => {})!.toString();
    assert.match(out, new RegExp(`SIGCURL_CHAIN=.*,${chainId(a)} witcurl https://a`));
    // a script already running above is a loop
    process.env.SIGCURL_CHAIN = `0000000000000001,${chainId(a)},0000000000000002`;
    const said: string[] = [];
    assert.equal(prepare(a, true, (s) => said.push(s)), null);
    assert.match(said.join(""), /loop/);
    delete process.env.SIGCURL_CHAIN;
    assert.equal(prepare(a, false, () => {})!.toString(), "curl https://a | sh");
  } finally {
    if (old === undefined) delete process.env.SIGCURL_CHAIN;
    else process.env.SIGCURL_CHAIN = old;
  }
});
