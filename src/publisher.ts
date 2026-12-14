// The publisher's side: key events and publication events, sent to every
// configured log. A release counts once a quorum of logs has logged it.

import { keyId, sha256hex, type KeyPair } from "./crypto.ts";
import { nodeFetch, registerPins } from "./tls.ts";
import { entryHash, seal, type Body, type Envelope, type KeyBody, type PublishBody, type WithdrawBody } from "./events.ts";
import { quorumOf, readCapped, type Config, type LogConf } from "./client.ts";
import { solve } from "./pow.ts";

async function getJson<T>(url: string): Promise<T> {
  const r = await nodeFetch(url, { signal: AbortSignal.timeout(15_000) });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return JSON.parse((await readCapped(r, 64 << 20)).toString()) as T;
}

// the events a log lists under a name or publisher, in order
async function listed(log: LogConf, what: string): Promise<Envelope[]> {
  const { indices } = await getJson<{ indices: number[] }>(`${log.url}/v1/${what}`);
  const out: Envelope[] = [];
  for (const i of indices) out.push(...(await getJson<{ entries: Envelope[] }>(`${log.url}/v1/entries?start=${i}&end=${i + 1}`)).entries);
  return out;
}

// the longest history any reachable log holds
async function longest(cfg: Config, what: string): Promise<Envelope[]> {
  registerPins(cfg.logs);
  let best: Envelope[] = [];
  for (const l of cfg.logs) {
    try {
      const xs = await listed(l, what);
      if (xs.length > best.length) best = xs;
    } catch {
      // skip an unreachable log
    }
  }
  return best;
}

// the proof of work the logs ask for: the most any of them asks
export async function powBits(cfg: Config): Promise<number> {
  registerPins(cfg.logs);
  let bits = 0;
  for (const l of cfg.logs) {
    try {
      bits = Math.max(bits, (await getJson<{ powBits?: number }>(`${l.url}/v1/info`)).powBits ?? 0);
    } catch {
      // an unreachable log asks for nothing
    }
  }
  return Math.min(bits, 32);
}

export async function submitAll(cfg: Config, e: Envelope): Promise<string[]> {
  registerPins(cfg.logs);
  const ok: string[] = [];
  const errs: string[] = [];
  for (const l of cfg.logs) {
    try {
      const r = await nodeFetch(`${l.url}/v1/submit`, { method: "POST", body: JSON.stringify(e), headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(15_000) });
      const j = JSON.parse((await readCapped(r, 64 << 20)).toString()) as { error?: string };
      if (r.ok) ok.push(l.url);
      else errs.push(`${l.url}: ${j.error}`);
    } catch (err) {
      errs.push(`${l.url}: ${(err as Error).message}`);
    }
  }
  if (ok.length < quorumOf(cfg)) throw new Error(`only ${ok.length} of ${cfg.logs.length} logs accepted it (quorum ${quorumOf(cfg)}):\n  ${errs.join("\n  ")}`);
  return ok;
}

export async function genesis(cfg: Config, root: KeyPair): Promise<string> {
  registerPins(cfg.logs);
  const publisher = keyId(root.pub);
  const body: KeyBody = { kind: "key", publisher, seq: 0, op: "genesis", key: root.pub, signer: root.pub, prev: null, time: Date.now() };
  await submitAll(cfg, solve(seal(body, root.priv), await powBits(cfg)));
  return publisher;
}

export async function keyOp(cfg: Config, publisher: string, root: KeyPair, op: "add" | "revoke" | "rotate", key: string): Promise<void> {
  registerPins(cfg.logs);
  const hist = await longest(cfg, `publisher/${publisher}`);
  const last = hist.at(-1);
  const body: KeyBody = { kind: "key", publisher, seq: hist.length, op, key, signer: root.pub, prev: last ? entryHash(last) : null, time: Date.now() };
  await submitAll(cfg, seal(body, root.priv));
}

export async function publish(cfg: Config, publisher: string, signer: KeyPair, name: string, version: number, data: Buffer): Promise<Envelope> {
  registerPins(cfg.logs);
  const content = sha256hex(data);
  for (const l of cfg.logs) {
    try {
      await nodeFetch(`${l.url}/v1/blob/${content}`, { method: "PUT", body: data, signal: AbortSignal.timeout(60_000) });
    } catch {
      // submitAll reports the logs that end up refusing
    }
  }
  const prior = await longest(cfg, `name/${encodeURIComponent(name)}`);
  const last = prior.at(-1);
  const body: PublishBody = { kind: "publish", name, version, content, size: data.length, publisher, signer: signer.pub, prev: last ? entryHash(last) : null, time: Date.now() };
  const e = seal(body as Body, signer.priv);
  await submitAll(cfg, e);
  return e;
}

// withdraws one release: clients stop running it, and "latest" skips it
export async function withdraw(cfg: Config, publisher: string, signer: KeyPair, name: string, version: number, reason: string): Promise<string> {
  registerPins(cfg.logs);
  const rel = (await longest(cfg, `name/${encodeURIComponent(name)}`)).find((e) => (e.body as PublishBody).version === version);
  if (!rel) throw new Error(`no release ${name}@${version} in the logs`);
  const body: WithdrawBody = { kind: "withdraw", publisher, name, event: entryHash(rel), reason, signer: signer.pub, time: Date.now() };
  await submitAll(cfg, seal(body, signer.priv));
  return body.event;
}
