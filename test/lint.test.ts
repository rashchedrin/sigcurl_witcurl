// The ShellCheck gate. A stand-in ShellCheck tests the gate's logic; the
// real one, when installed, tests the wiring.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { lint, lintGate, lintMode } from "../src/lint.ts";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "lint-test-"));
const fake = path.join(tmp, "shellcheck");
// warns on `rm -rf $DIR/`, otherwise clean, like ShellCheck's SC2115
fs.writeFileSync(fake, `#!/usr/bin/env bash
in=$(cat)
if grep -q 'rm -rf \\$DIR/' <<<"$in"; then
  echo '{"comments":[{"file":"-","line":2,"endLine":2,"column":8,"endColumn":13,"level":"warning","code":2115,"message":"Use \\"\${var:?}\\" to ensure this never expands to /* ."}]}'
  exit 1
fi
echo '{"comments":[]}'
`, { mode: 0o755 });

const CLEAN = Buffer.from("#!/bin/sh\necho hi\n");
const RISKY = Buffer.from("#!/bin/sh\nrm -rf $DIR/\n");

function withShellcheck<T>(bin: string | undefined, f: () => T): T {
  const old = process.env.SIGCURL_SHELLCHECK;
  if (bin === undefined) delete process.env.SIGCURL_SHELLCHECK;
  else process.env.SIGCURL_SHELLCHECK = bin;
  try {
    return f();
  } finally {
    if (old === undefined) delete process.env.SIGCURL_SHELLCHECK;
    else process.env.SIGCURL_SHELLCHECK = old;
  }
}

test("warn prints findings and lets the script go on; strict refuses", () => {
  withShellcheck(fake, () => {
    const out: string[] = [];
    assert.equal(lintGate(RISKY, "warn", (s) => out.push(s)), true);
    assert.match(out.join("\n"), /SC2115/);
    assert.equal(lintGate(RISKY, "strict", () => {}), false);
    assert.equal(lintGate(CLEAN, "strict", () => {}), true);
    assert.equal(lintGate(RISKY, "off", () => {}), true);
  });
});

test("strict fails closed without ShellCheck; warn just says so", () => {
  withShellcheck(path.join(tmp, "missing"), () => {
    const out: string[] = [];
    assert.equal(lintGate(RISKY, "warn", (s) => out.push(s)), true);
    assert.match(out.join("\n"), /not installed/);
    assert.equal(lintGate(RISKY, "strict", () => {}), false);
  });
});

test("modes parse", () => {
  assert.equal(lintMode(undefined), "warn");
  assert.equal(lintMode("strict"), "strict");
  assert.throws(() => lintMode("loud"));
});

const real = spawnSync("sh", ["-c", "command -v shellcheck"]).status === 0;

test("the real ShellCheck, in the sandbox", { skip: real ? false : "shellcheck not installed" }, () => {
  withShellcheck(undefined, () => {
    const r = lint(RISKY);
    assert.ok(r.available);
    assert.ok(r.available && r.findings.some((f) => f.code === 2115), JSON.stringify(r));
    const c = lint(CLEAN);
    assert.ok(c.available && c.findings.length === 0);
  });
});
