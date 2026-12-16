// witcurl node install (and sigcurl node install: one node serves both): a
// log and witness node on this machine, in one command. It runs
// deploy/install-vm.sh, as deploy/remote.sh does on a VM: Docker from
// Ubuntu's archive, the node on port 443 with its own key (made on first
// start, never replaced), and unless --no-web a browser port, 8443, with a
// Let's Encrypt certificate for the public IP. It shows what it will change
// and asks first; --dry-run shows it and stops.

import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as https from "node:https";
import * as os from "node:os";
import * as path from "node:path";

import { isPub } from "./crypto.ts";
import type { Peer } from "./node.ts";
import { isPrivate } from "./witness.ts";

const DEPLOY = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "deploy");

export type InstallOpts = {
  peers: Peer[];
  publicIp?: string;
  web: boolean;
  yes: boolean;
  dryRun: boolean;
  ask?: (question: string) => Promise<boolean>;
  say: (line: string) => void;
};

export function parsePeers(list: string[] = []): Peer[] {
  return list.map((p) => {
    const i = p.lastIndexOf("=");
    const url = p.slice(0, i).replace(/\/$/, "");
    const key = p.slice(i + 1);
    if (i < 1 || !/^https?:\/\//.test(url) || !isPub(key)) throw new Error(`--peer ${p}: give https://<address>=<its key>`);
    return { url, key };
  });
}

// a public IPv4 of this machine, if it has one (a cloud VM behind NAT has
// none: give --public-ip)
export function publicIp(): string | undefined {
  for (const list of Object.values(os.networkInterfaces())) {
    for (const a of list ?? []) if (a.family === "IPv4" && !a.internal && !isPrivate(a.address)) return a.address;
  }
  return undefined;
}

const has = (cmd: string) => spawnSync("sh", ["-c", `command -v ${cmd}`], { stdio: "ignore" }).status === 0;

export function missing(): string[] {
  const out: string[] = [];
  if (process.platform !== "linux") out.push(`Linux (this is ${process.platform}); on another system, run a node in a Linux VM`);
  if (!fs.existsSync(path.join(DEPLOY, "install-vm.sh"))) out.push(`deploy/install-vm.sh: install from a checkout of the repository (git clone https://github.com/rashchedrin/sigcurl_witcurl)`);
  if (!has("apt-get")) out.push("apt-get: the installer takes Docker from Ubuntu's or Debian's archive");
  if (process.getuid?.() !== 0 && !has("sudo")) out.push("sudo: the system steps need root");
  if (!has("systemctl")) out.push("systemd: Docker runs as a service");
  return out;
}

export function plan(o: InstallOpts): string[] {
  const root = process.getuid?.() === 0 ? "" : "sudo ";
  return [
    "witcurl node install will, on this machine:",
    `  1. ${root}apt-get install docker.io docker-compose-v2, and start Docker`,
    `  2. write /etc/sigcurl-node.env with the node's peers: ${o.peers.length ? o.peers.map((p) => p.url).join(", ") : "none"}`,
    o.web
      ? `  3. ${root}snap install certbot; get a Let's Encrypt certificate for ${o.publicIp} (port 80 must be open), renewed by certbot's timer, copied to /etc/sigcurl-web`
      : "  3. no browser port (--no-web)",
    `  4. build the node's image from ${path.dirname(DEPLOY)} and start it with Docker Compose: port 443${o.web ? ", and 8443 for web pages" : ""}; restarts on boot`,
    "  5. on Ubuntu images that reject everything but SSH (Oracle's), open those ports in iptables",
    "  The node's key and log live in the Docker volume deploy_data. A key that is there is kept: nothing replaces it.",
    `  ${root ? "Steps 1-5 run with sudo (you may be asked for your password); nothing else does." : "Running as root."}`,
  ];
}

function info(): Promise<{ key: string; witnessProtocol: number } | null> {
  return new Promise((ok) => {
    const req = https.get("https://127.0.0.1/v1/info", { rejectUnauthorized: false, timeout: 5000 }, (res) => {
      let s = "";
      res.on("data", (c) => (s += c));
      res.on("end", () => {
        try {
          ok(JSON.parse(s));
        } catch {
          ok(null);
        }
      });
    });
    req.on("error", () => ok(null));
    req.on("timeout", () => req.destroy());
  });
}

export async function install(o: InstallOpts): Promise<number> {
  if (o.web && !o.publicIp) {
    o.say("witcurl node install: this machine has no public address of its own (behind NAT, as cloud VMs are): give --public-ip <address>, or --no-web for no browser port");
    return 1;
  }
  for (const l of plan(o)) o.say(l);
  const lack = missing();
  if (lack.length) {
    o.say("witcurl node install: this machine lacks:");
    for (const x of lack) o.say(`  ${x}`);
  }
  if (o.dryRun) return 0;
  if (lack.length) return 1;
  if (!o.yes) {
    if (!o.ask) {
      o.say("witcurl node install: nobody to ask; --yes to go ahead");
      return 1;
    }
    if (!(await o.ask("Go ahead?"))) return 1;
  }
  const env = [`NODE_PEERS=${o.peers.map((p) => `${p.url}=${p.key}`).join(" ")}`, `WEB_IP=${o.web ? o.publicIp : ""}`];
  const cmd = process.getuid?.() === 0 ? ["env", ...env, path.join(DEPLOY, "install-vm.sh")] : ["sudo", "env", ...env, path.join(DEPLOY, "install-vm.sh")];
  const r = spawnSync(cmd[0], cmd.slice(1), { stdio: "inherit" });
  if (r.status !== 0) {
    o.say(`witcurl node install: install-vm.sh failed (exit ${r.status})`);
    return 1;
  }
  let got = null;
  for (let i = 0; i < 30 && !(got = await info()); i++) await new Promise((ok) => setTimeout(ok, 2000));
  if (!got) {
    o.say("witcurl node install: the node does not answer on https://127.0.0.1 yet: witcurl node status");
    return 1;
  }
  const url = `https://${o.publicIp ?? "<this machine's public address>"}`;
  for (const l of [
    `witcurl node install: the node runs, key ${got.key}, witness protocol ${got.witnessProtocol}`,
    "Give these to others:",
    `  users:     sigcurl log add ${url} ${got.key}`,
    `  operators: --peer ${url}=${got.key}`,
    `Open TCP 443${o.web ? ", 80 and 8443" : ""} to this machine in your provider's firewall:`,
    `  Google Cloud: gcloud compute firewall-rules create sigcurl-node --allow tcp:443${o.web ? ",tcp:80,tcp:8443" : ""}`,
    "  Oracle Cloud: your VCN > Security Lists > Add ingress rules, source 0.0.0.0/0, TCP, those ports",
    `  ufw: sudo ufw allow 443/tcp${o.web ? " && sudo ufw allow 80/tcp && sudo ufw allow 8443/tcp" : ""}`,
  ]) o.say(l);
  return 0;
}

const compose = (args: string[]) => {
  const c = ["docker", "compose", "--env-file", "/etc/sigcurl-node.env", "-f", path.join(DEPLOY, "compose.yaml"), ...args];
  return process.getuid?.() === 0 ? c : ["sudo", ...c];
};

export async function status(say: (l: string) => void): Promise<number> {
  const c = compose(["ps"]);
  spawnSync(c[0], c.slice(1), { stdio: "inherit" });
  const got = await info();
  say(got ? `witcurl node: answers on https://127.0.0.1, key ${got.key}, witness protocol ${got.witnessProtocol}` : "witcurl node: no answer on https://127.0.0.1");
  return got ? 0 : 1;
}

// stops the node; its key and log stay in the volume unless purge
export async function uninstall(purge: boolean, yes: boolean, say: (l: string) => void, ask?: (q: string) => Promise<boolean>): Promise<number> {
  if (purge && !yes && !(ask && (await ask("Delete the node's key and log for good? Its key can never be used again.")))) {
    say("witcurl node: not purged (--yes to delete the key and log without asking)");
    return 1;
  }
  const c = compose(["down", ...(purge ? ["--volumes"] : [])]);
  const r = spawnSync(c[0], c.slice(1), { stdio: "inherit" });
  say(r.status === 0 ? (purge ? "witcurl node: stopped; its key and log are deleted" : "witcurl node: stopped; its key and log stay in the Docker volume deploy_data (--purge deletes them)") : "witcurl node: docker compose down failed");
  return r.status === 0 ? 0 : 1;
}

export const NODE_HELP = `  node install [--peer <url>=<key>]... [--public-ip <addr>] [--no-web] [--dry-run] [--yes]
                                       run a log and witness node on this machine
                                       (Docker, port 443; 8443 with a Let's Encrypt
                                       certificate for web pages unless --no-web).
                                       Shows what it will change and asks first;
                                       --dry-run only shows it. Peers: the logs in
                                       your config, unless you give --peer
  node status                          is it running, and its key
  node uninstall [--purge]             stop it; its key and log stay (--purge
                                       deletes them, after asking)`;

// the node subcommands, for both CLIs; flag/flags read the parsed options
export async function nodeCli(sub: string, flag: (k: string) => string | undefined, flags: (k: string) => string[] | undefined, configPeers: Peer[], ask?: (q: string) => Promise<boolean>): Promise<number> {
  const say = (l: string) => console.error(l);
  if (sub === "status") return status(say);
  if (sub === "uninstall") return uninstall(flag("purge") === "1", flag("yes") === "1", say, ask);
  if (sub !== "install") throw new Error("node install|status|uninstall");
  const given = parsePeers(flags("peer"));
  return install({
    peers: given.length ? given : configPeers,
    publicIp: flag("public-ip") ?? publicIp(),
    web: flag("no-web") !== "1",
    yes: flag("yes") === "1",
    dryRun: flag("dry-run") === "1",
    ask,
    say,
  });
}
