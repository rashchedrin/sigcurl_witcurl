// Rewrites `curl ... | sh` and its cousins in shell text so the download
// goes through lcurl instead. lcurl applies this to every script it hands
// out, so a script that itself pipes a download into a shell gets that
// download witnessed too, and so on at every level. Each rewritten call
// carries DCURL_DEPTH one higher, and lcurl refuses past MAX_DEPTH, so a
// script that fetches itself cannot recurse forever.
//
// Handled, with curl or wget as the fetcher:
//   curl -fsSL URL | sh            wget -qO- URL | sudo bash -s -- args
//   sh -c "$(curl -fsSL URL)"      bash -c "$(wget -qO- URL)"
//   bash <(curl -s URL)            source <(curl URL)      . <(curl URL)
//   eval "$(curl -fsSL URL)"
// The text is otherwise left byte for byte. Comments are not touched.
// Downloads saved to a file and run later (curl -o x.sh && sh x.sh) are
// not recognised; lcurl's report says how many rewrites it made.

import * as fs from "node:fs";
import * as path from "node:path";

export const MAX_DEPTH = 8;

const SHELLS = "sh|bash|zsh|dash|ksh";
const FETCH = /^\s*(curl|wget)\b/;

// the URL argument of a curl/wget command: the first word with "://", or
// failing that the last word that is not an option
function urlOf(cmd: string): string | null {
  const words = cmd.trim().match(/"[^"]*"|'[^']*'|[^\s]+/g) ?? [];
  const withScheme = words.find((w) => /^["']?https?:\/\//.test(w) || /^["']?\$\{?\w+\}?/.test(w) && w.includes("$"));
  if (withScheme) return withScheme;
  const plain = words.slice(1).filter((w) => !w.startsWith("-"));
  return plain.at(-1) ?? null;
}

export type Rewrite = { text: string; count: number };

// depth null: a file the user rewrites, run at top level, so no prefix
export function rewrite(text: string, depth: number | null = 0): Rewrite {
  const call = (url: string) => (depth === null ? `lcurl ${url}` : `DCURL_DEPTH=${depth + 1} lcurl ${url}`);
  let count = 0;
  const swap = (segment: string): string | null => {
    // words before the fetcher that leave it the command: a Dockerfile
    // RUN, a CI `run:` or `script:` key, sudo with its flags, VAR=value
    const pre = segment.match(/^\s*(?:-\s+)?(?:(?:RUN|run:|script:|sudo(?:\s+-\S+)*|\w+=\S*)\s+)*/)![0];
    const fetchCmd = segment.slice(pre.length);
    if (!FETCH.test(fetchCmd)) return null;
    const url = urlOf(fetchCmd);
    if (!url) return null;
    count++;
    const trail = fetchCmd.match(/\s*$/)![0];
    return pre + call(url) + trail;
  };
  const lines = text.split("\n").map((line) => {
    if (/^\s*#/.test(line)) return line;
    let out = line;
    // $( fetch ) handed to sh -c / bash -c / eval, and <( fetch ) to a shell
    out = out.replace(/((?:\b(?:sh|bash|zsh|dash|ksh)\s+-c\s+|\beval\s+)["']?\$\()([^()]*)(\))/g, (m, a, inner, z) => {
      const r = swap(inner);
      return r === null ? m : a + r + z;
    });
    out = out.replace(new RegExp(`((?:\\b(?:${SHELLS}|source)|(?:^|[\\s;&|])\\.)\\s+<\\()([^()]*)(\\))`, "g"), (m, a, inner, z) => {
      const r = swap(inner);
      return r === null ? m : a + r + z;
    });
    // fetch | [sudo [-flags]] [env X=Y] shell
    const pipeToShell = new RegExp(`\\|\\s*(?:sudo(?:\\s+-\\S+)*\\s+)?(?:env\\s+(?:\\S+=\\S*\\s+)*)?(?:${SHELLS})\\b`, "g");
    let m: RegExpExecArray | null;
    const cuts: { from: number; to: number; with: string }[] = [];
    while ((m = pipeToShell.exec(out))) {
      // the command left of this pipe, back to the previous separator
      const left = out.slice(0, m.index);
      const amp = left.lastIndexOf("&&");
      const sep = Math.max(left.lastIndexOf("|"), left.lastIndexOf(";"), amp < 0 ? -1 : amp + 1, left.lastIndexOf("("), left.lastIndexOf("`"));
      const from = sep + 1;
      const r = swap(left.slice(from));
      if (r !== null) cuts.push({ from, to: m.index, with: r });
    }
    for (const c of cuts.reverse()) out = out.slice(0, c.from) + c.with + out.slice(c.to);
    return out;
  });
  return { text: lines.join("\n"), count };
}

export function currentDepth(): number {
  const d = Number(process.env.DCURL_DEPTH ?? 0);
  return Number.isSafeInteger(d) && d >= 0 ? d : MAX_DEPTH + 1;
}

// what dcurl and lcurl do to a script before handing it out: refuse past
// MAX_DEPTH, else rewrite its nested downloads (unless asked not to)
export function prepare(blob: Buffer, enabled: boolean, say: (s: string) => void = (s) => console.error(s)): Buffer | null {
  const depth = currentDepth();
  if (depth > MAX_DEPTH) {
    say(`REFUSED: nested downloads ${depth} levels deep (a script fetching itself?)`);
    return null;
  }
  if (!enabled) return blob;
  const r = rewrite(blob.toString("utf8"), depth);
  if (r.count > 0) say(`  rewrite: ${r.count} nested curl | sh call(s) now go through lcurl (--no-rewrite to keep them)`);
  return r.count > 0 ? Buffer.from(r.text) : blob;
}

// rewrite <path>: a file, or every shell-ish file under a directory
export function rewritePath(root: string, write: boolean, say: (s: string) => void = (s) => console.log(s)): number {
  const files: string[] = [];
  const walk = (p: string) => {
    const st = fs.lstatSync(p);
    if (st.isSymbolicLink()) return;
    if (st.isDirectory()) {
      if ([".git", "node_modules", ".venv"].includes(path.basename(p))) return;
      for (const f of fs.readdirSync(p)) walk(path.join(p, f));
    } else if (st.isFile() && st.size < 4 << 20) files.push(p);
  };
  walk(root);
  const shellish = (f: string, head: string) =>
    /\.(sh|bash|zsh|ksh|ya?ml|mk)$/.test(f) || /(^|\/)(Dockerfile[^/]*|Makefile|Containerfile)$/.test(f) || /^#!.*\b(sh|bash|zsh|dash|ksh)\b/.test(head);
  let total = 0;
  for (const f of files) {
    const text = fs.readFileSync(f, "utf8");
    if (!shellish(f, text.slice(0, 200)) && files.length > 1) continue;
    const r = rewrite(text, null);
    if (r.count === 0) continue;
    total += r.count;
    const before = text.split("\n");
    const after = r.text.split("\n");
    for (let i = 0; i < before.length; i++) if (before[i] !== after[i]) say(`${f}:${i + 1}\n  - ${before[i].trim()}\n  + ${after[i].trim()}`);
    if (write) fs.writeFileSync(f, r.text);
  }
  say(`${total} rewrite(s)${write ? " written" : "; dry run, add --write to change the files"}`);
  return total;
}
