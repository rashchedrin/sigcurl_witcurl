// witcurl --parse: an install page's command line, as pasted, turned into
// the witcurl run that does the same in the sandbox. It understands only
// the shapes below and refuses anything else, so nothing it did not fully
// understand ever runs:
//
//   curl|wget … URL | [sudo …] [env] [K=V …] SHELL [-s] [-] [--] [args]
//   [K=V] SHELL -c "$(curl|wget … URL)" [$0 args…]
//   SHELL <(curl|wget … URL) [args]
//   curl|wget … URL -o FILE && [sudo …] [K=V] SHELL FILE [args]
//   (or the same two on two lines)
//
// with a "$ " prompt, backslash line continuations and lines around it
// (only one may fetch). SHELL is sh, bash, zsh, dash, ksh or python3.

import { unwitnessable } from "./events.ts";

export type Parsed = {
  url: string;
  shell?: string;
  env: Record<string, string>;
  args: string[];
  sudo: boolean;
  notes: string[];
};

type Tok = { op?: string; w?: string; sub?: string; proc?: string };

const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "python3", "python"]);
const ENV = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s;

// shell words, with "$( … )" and <( … ) kept whole, and | && ; as operators
export function tokens(s: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  // the text of a balanced ( … ), quotes respected; i is just past "("
  const group = (): string => {
    let depth = 1;
    const start = i;
    let q: string | null = null;
    for (; i < s.length; i++) {
      const c = s[i];
      if (q) {
        if (c === "\\" && q === '"') i++;
        else if (c === q) q = null;
        continue;
      }
      if (c === "'" || c === '"') q = c;
      else if (c === "(") depth++;
      else if (c === ")" && --depth === 0) return s.slice(start, i++);
    }
    throw new Error("an unclosed ( … )");
  };
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    if (s.startsWith("&&", i) || s.startsWith("||", i)) {
      out.push({ op: s.slice(i, i + 2) });
      i += 2;
      continue;
    }
    if (c === "|" || c === ";") {
      out.push({ op: c });
      i++;
      continue;
    }
    if (s.startsWith("<(", i)) {
      i += 2;
      out.push({ proc: group().trim() });
      continue;
    }
    if (c === "<" || c === ">" || c === "&" || c === "`") throw new Error(`"${c}" (a redirection or background job) is not a shape witcurl knows`);
    // a word: quoted parts and "$( … )" join up until a space or an operator
    let w = "";
    let sub: string | undefined;
    while (i < s.length && !/[\s|;&<>]/.test(s[i])) {
      const d = s[i];
      if (d === "'") {
        const j = s.indexOf("'", i + 1);
        if (j < 0) throw new Error("an unclosed '");
        w += s.slice(i + 1, j);
        i = j + 1;
      } else if (d === '"') {
        i++;
        while (i < s.length && s[i] !== '"') {
          if (s.startsWith("$(", i)) {
            i += 2;
            sub = group().trim();
          } else if (s[i] === "\\" && i + 1 < s.length) {
            w += s[i + 1];
            i += 2;
          } else if (s[i] === "$" || s[i] === "`") {
            throw new Error("a variable or command inside quotes: witcurl does not guess what it holds");
          } else w += s[i++];
        }
        if (s[i] !== '"') throw new Error('an unclosed "');
        i++;
      } else if (s.startsWith("$(", i)) {
        i += 2;
        sub = group().trim();
      } else if (d === "$" || d === "`") {
        throw new Error(`"${s.slice(i).split(/\s/)[0]}": a variable; witcurl does not guess what it holds`);
      } else if (d === "\\" && i + 1 < s.length) {
        w += s[i + 1];
        i += 2;
      } else w += s[i++];
    }
    if (sub !== undefined) {
      if (w !== "") throw new Error("text around a $( … ) that witcurl does not understand");
      out.push({ sub });
    } else out.push({ w });
  }
  return out;
}

// curl and wget options that take a value
const CURL_VALUE = new Set(["-o", "--output", "--proto", "--proto-redir", "--retry", "--retry-delay", "--retry-max-time", "-m", "--max-time", "--connect-timeout", "-A", "--user-agent", "-e", "--referer", "-w", "--write-out", "--max-redirs", "--limit-rate", "-C", "--continue-at"]);
const CURL_REFUSED = new Set(["-H", "--header", "-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "-F", "--form", "-X", "--request", "-u", "--user", "-b", "--cookie", "-K", "--config", "-x", "--proxy", "-T", "--upload-file"]);
const WGET_VALUE = new Set(["-O", "--output-document", "-t", "--tries", "-T", "--timeout", "-U", "--user-agent"]);
const WGET_REFUSED = new Set(["--header", "--post-data", "--post-file", "--method", "--body-data", "--user", "--password", "--load-cookies", "-e", "--execute"]);

type Fetch = { url: string; file?: string; notes: string[] };

// one curl or wget call: its URL, and where it writes (a file with -o, or stdout)
export function fetchOf(words: string[]): Fetch {
  const tool = (words[0] ?? "").split("/").pop();
  if (tool !== "curl" && tool !== "wget") throw new Error(`"${words[0]}" is not curl or wget`);
  const curl = tool === "curl";
  const value = curl ? CURL_VALUE : WGET_VALUE;
  const refused = curl ? CURL_REFUSED : WGET_REFUSED;
  const notes: string[] = [];
  const urls: string[] = [];
  let file: string | undefined;
  for (let i = 1; i < words.length; i++) {
    const x = words[i];
    if (x.startsWith("--")) {
      const [k, v] = x.includes("=") ? [x.slice(0, x.indexOf("=")), x.slice(x.indexOf("=") + 1)] : [x, undefined];
      if (refused.has(k)) throw new Error(`${tool} ${k}: a request witnesses cannot make the same way (a header, a body, a login or a proxy)`);
      const val = value.has(k) ? (v ?? words[++i]) : undefined;
      if (k === "--output" || k === "--output-document") file = val;
      if (k === "--proto" && val && !val.includes("https")) throw new Error(`--proto ${val}: not https`);
      continue;
    }
    if (x.startsWith("-") && x.length > 1) {
      // short options, maybe bundled (-fsSL, -qO-, -LsSfo file)
      for (let j = 1; j < x.length; j++) {
        const o = `-${x[j]}`;
        if (refused.has(o)) throw new Error(`${tool} ${o}: a request witnesses cannot make the same way (a header, a body, a login or a proxy)`);
        if (value.has(o)) {
          const val = j + 1 < x.length ? x.slice(j + 1) : words[++i];
          if (o === "-o" || o === "-O") file = val;
          break;
        }
      }
      continue;
    }
    urls.push(x);
  }
  if (urls.length !== 1) throw new Error(urls.length ? `${urls.length} URLs in one ${tool} call` : `no URL in the ${tool} call`);
  let url = urls[0];
  if (!/^[a-z]+:\/\//i.test(url)) {
    if (!/^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(url)) throw new Error(`"${url}" does not look like a URL`);
    notes.push(`${url} has no scheme; witcurl asks https://${url}`);
    url = `https://${url}`;
  }
  if (file === "-") file = undefined; // -o- / -O-: stdout
  // wget writes to a file unless -O- or -O -
  if (!curl && file === undefined && !words.some((w) => /^-\w*O-?$/.test(w) || w === "--output-document=-")) file = url.split("/").pop() || "index.html";
  return { url, file, notes };
}

type Run = { shell: string; env: Record<string, string>; args: string[]; sudo: boolean; reads?: string; notes: string[] };

// [sudo [-flags]] [env] [K=V …] SHELL [shell options] [script] [args]
function shellOf(words: string[], stdin: boolean): Run {
  const r: Run = { shell: "", env: {}, args: [], sudo: false, notes: [] };
  let i = 0;
  const envs = () => {
    if (words[i] === "env") i++;
    for (let m; i < words.length && (m = words[i].match(ENV)); i++) r.env[m[1]] = m[2];
  };
  envs();
  if (words[i] === "sudo") {
    r.sudo = true;
    for (i++; i < words.length && words[i].startsWith("-"); i++) {
      if (!/^-[EHn]+$/.test(words[i]) && words[i] !== "--preserve-env") throw new Error(`sudo ${words[i]}: not understood`);
    }
    envs();
  }
  const name = (words[i] ?? "").split("/").pop()!;
  if (!SHELLS.has(name)) throw new Error(`"${words[i] ?? ""}" is not a shell witcurl runs (sh, bash, zsh, dash, ksh, python3)`);
  r.shell = name === "python" ? "python3" : name;
  i++;
  // options: -s (script from stdin, then its args), - (the same), -e, -x
  for (; i < words.length && words[i].startsWith("-"); i++) {
    const o = words[i];
    if (o === "--") {
      i++;
      break;
    }
    if (o === "-s" || o === "-") {
      if (!stdin) throw new Error(`${name} ${o} reads the script from stdin, but nothing is piped in`);
      i++;
      if (words[i] === "--") i++;
      break;
    }
    if (/^-[ex]+$/.test(o)) {
      r.notes.push(`${name} ${o} is not passed on: the script's own #! line and set options apply`);
      continue;
    }
    throw new Error(`${name} ${o}: not understood`);
  }
  if (!stdin) {
    r.reads = words[i];
    i++;
  }
  r.args = words.slice(i);
  return r;
}

const words = (ts: Tok[]): string[] =>
  ts.map((t) => {
    if (t.w === undefined) throw new Error("a $( … ) or <( … ) where witcurl does not expect one");
    return t.w;
  });

function split(ts: Tok[], op: string): Tok[][] {
  const out: Tok[][] = [[]];
  for (const t of ts) {
    if (t.op === op) out.push([]);
    else out.at(-1)!.push(t);
  }
  return out;
}

// the one line that fetches, from what was pasted
export function commandLine(text: string): string {
  const lines = text
    .replace(/\\\r?\n/g, " ")
    .split(/\r?\n/)
    .map((l) => l.trim().replace(/^\$\s+/, ""))
    .filter((l) => l && !l.startsWith("#"));
  const fetching = lines.filter((l) => /\b(curl|wget)\b/.test(l));
  if (fetching.length === 0) throw new Error("no curl or wget in it");
  if (fetching.length > 1) throw new Error(`${fetching.length} lines fetch something; give witcurl the one that runs the installer`);
  // a download saved on one line and run on the next: one command
  const at = lines.indexOf(fetching[0]);
  if (!/[|(]/.test(fetching[0]) && at + 1 < lines.length && !/&&|;/.test(fetching[0])) return `${fetching[0]} && ${lines[at + 1]}`;
  return fetching[0];
}

export function parseCommand(text: string): Parsed {
  const line = commandLine(text);
  const ts = tokens(line);
  if (ts.some((t) => t.op === "||")) throw new Error("|| is not a shape witcurl knows");
  let p: Parsed;
  const chain = split(ts.map((t) => (t.op === ";" ? { op: "&&" } : t)), "&&");
  if (chain.length === 2) {
    // curl … -o FILE && [sudo] SHELL FILE [args]
    const f = fetchOf(words(chain[0]));
    if (!f.file) throw new Error("the download is not saved to a file, so the next command cannot run it");
    const r = shellOf(words(chain[1]), false);
    const run = (r.reads ?? "").replace(/^\.\//, "");
    if (run !== f.file.replace(/^\.\//, "")) throw new Error(`the download is saved as ${f.file}, but the shell runs ${r.reads}`);
    p = { url: f.url, shell: r.shell, env: r.env, args: r.args, sudo: r.sudo, notes: [...f.notes, ...r.notes] };
  } else if (chain.length === 1) {
    const pipe = split(ts, "|");
    if (pipe.length === 2) {
      const f = fetchOf(words(pipe[0]));
      if (f.file) throw new Error(`the download is saved to ${f.file}, not piped to the shell`);
      const r = shellOf(words(pipe[1]), true);
      p = { url: f.url, shell: r.shell, env: r.env, args: r.args, sudo: r.sudo, notes: [...f.notes, ...r.notes] };
    } else if (pipe.length === 1) {
      p = substituted(ts);
    } else throw new Error(`${pipe.length - 1} pipes: witcurl knows fetch | shell`);
  } else throw new Error("more than two commands joined with && or ;");
  const no = unwitnessable(p.url);
  if (no) throw new Error(`${p.url}: ${no}`);
  if (p.sudo) p.notes.push("the page runs it with sudo; witcurl runs it in the sandbox as you, never as root, so steps that need root will fail");
  if (p.shell === "sh") delete p.shell; // the script's #! line decides, else sh
  return p;
}

// [K=V] SHELL -c "$(fetch)" [$0 args] and SHELL <(fetch) [args]
function substituted(ts: Tok[]): Parsed {
  const env: Record<string, string> = {};
  let i = 0;
  for (let m; i < ts.length && ts[i].w !== undefined && (m = ts[i].w!.match(ENV)); i++) env[m[1]] = m[2];
  let sudo = false;
  if (ts[i]?.w === "sudo") {
    sudo = true;
    for (i++; ts[i]?.w?.startsWith("-"); i++);
  }
  const name = (ts[i]?.w ?? "").split("/").pop()!;
  if (!SHELLS.has(name)) throw new Error(`"${ts[i]?.w ?? ts[i]?.sub ?? ""}" is not a shell witcurl runs`);
  i++;
  const notes: string[] = [];
  let inner: string;
  let args: string[];
  if (ts[i]?.w === "-c" && ts[i + 1]?.sub !== undefined) {
    inner = ts[i + 1].sub!;
    // after the command string come $0, then the script's arguments
    args = words(ts.slice(i + 3));
  } else if (ts[i]?.proc !== undefined) {
    inner = ts[i].proc!;
    args = words(ts.slice(i + 1));
  } else throw new Error(`${name} without a pipe, -c "$( … )" or <( … ): nothing is fetched into it`);
  const f = fetchOf(words(tokens(inner)));
  if (f.file) throw new Error(`the download is saved to ${f.file}, so the shell gets nothing`);
  return { url: f.url, shell: name === "python" ? "python3" : name, env, args, sudo, notes: [...f.notes, ...notes] };
}

// the witcurl run arguments for it
export function runArgs(p: Parsed): string[] {
  return [
    "run",
    p.url,
    ...(p.shell ? ["--shell", p.shell] : []),
    ...Object.entries(p.env).flatMap(([k, v]) => ["--env", `${k}=${v}`]),
    ...(p.args.length ? ["--", ...p.args] : []),
  ];
}

// as one line to paste into a shell
export function shellQuote(args: string[]): string {
  return args.map((a) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(a) ? a : `'${a.replace(/'/g, `'\\''`)}'`)).join(" ");
}
