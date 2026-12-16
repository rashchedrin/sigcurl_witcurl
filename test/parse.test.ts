// witcurl --parse: real install lines map to the witcurl run that does the
// same; anything not fully understood is refused, never run
import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";

import { parseCommand, runArgs, shellQuote } from "../src/parse.ts";
import { main } from "../src/witcurl_cli.ts";

const fixture = JSON.parse(fs.readFileSync(new URL("./fixtures/curl-sh.json", import.meta.url), "utf8")) as {
  lines: { source: string; command: string; expect: string; sudo?: boolean }[];
};

test(`${fixture.lines.length} install lines from real install pages map to their witcurl run`, () => {
  assert.equal(fixture.lines.length, 28);
  for (const l of fixture.lines) {
    const p = parseCommand(l.command);
    assert.equal(`witcurl ${shellQuote(runArgs(p))}`, l.expect, l.source);
    assert.equal(p.sudo, l.sudo ?? false, l.source);
    if (p.sudo) assert.ok(p.notes.some((n) => /never as root/.test(n)), l.source);
  }
});

test("what it does not fully understand is refused, with the reason", () => {
  for (const [cmd, why] of [
    ["curl -H 'Authorization: token x' https://a.example/i.sh | sh", /header/],
    ["curl -fsSL https://a.example/i.sh?v=1 | sh", /query string/],
    ["curl -fsSL $URL | sh", /variable/],
    ["source <(curl -fsSL https://a.example/i.sh)", /not a shell/],
    ["curl -fsSL https://a.example/i.sh | sh | tee log", /2 pipes/],
    ["curl -fsSL https://a.example/i.sh > i.sh", /redirection/],
    ["curl -fsSL https://a.example/i.sh | perl", /not a shell/],
    ["curl -fsSL https://a.example/a.sh | sh\ncurl -fsSL https://a.example/b.sh | sh", /2 lines fetch/],
    ["curl -fsSL https://a.example/i.sh -o i.sh && sh other.sh", /saved as i\.sh/],
    ["curl --proto '=http' http://a.example/i.sh | sh", /not https/],
    ["echo hello", /no curl or wget/],
  ] as const) assert.throws(() => parseCommand(cmd), why, cmd);
});

test("witcurl --parse --dry-run prints the run line; a refused command runs nothing", async () => {
  const out: string[] = [];
  const log = console.log;
  const err = console.error;
  console.log = (...x: unknown[]) => void out.push(x.join(" "));
  console.error = () => undefined;
  try {
    assert.equal(await main(["--parse", "curl -fsSL https://bun.sh/install | FOO=1 bash -s -- bun-v1.2.21", "--dry-run", "--net-none"]), 0);
    await assert.rejects(main(["--parse", "curl -fsSL https://a.example/i.sh | perl", "--dry-run"]), /could not parse the command, so nothing runs/);
  } finally {
    console.log = log;
    console.error = err;
  }
  assert.deepEqual(out, ["witcurl run https://bun.sh/install --shell bash --env FOO=1 --net-none -- bun-v1.2.21"]);
});
