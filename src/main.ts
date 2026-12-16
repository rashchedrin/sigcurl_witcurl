// Whether a module is the program node was started with. import.meta.main
// does this from Node 24 on; distributions ship older Node.

import * as fs from "node:fs";
import * as readline from "node:readline/promises";
import * as url from "node:url";

export function isMain(moduleUrl: string): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fs.realpathSync(entry) === fs.realpathSync(url.fileURLToPath(moduleUrl));
  } catch {
    return false;
  }
}

// a yes/no at the terminal itself, not stdin: the script may be reading that
export async function ttyAsk(question: string): Promise<boolean> {
  const input = fs.createReadStream("/dev/tty");
  const rl = readline.createInterface({ input, output: process.stderr });
  try {
    return /^y(es)?$/i.test((await rl.question(`${question} [y/N] `)).trim());
  } catch {
    return false;
  } finally {
    rl.close();
    input.destroy();
  }
}

// someone to ask: a terminal on both sides
export const atTty = (): boolean => Boolean(process.stdin.isTTY && process.stderr.isTTY);
