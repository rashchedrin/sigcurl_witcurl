# sigcurl & witcurl

**`curl … | sh` runs whatever a server hands you, right now, with your permissions. These two tools make it run only what anyone can check.**

```bash
sigcurl run acme/installer                   # runs only what the author signed and several public record servers confirm
witcurl run https://example.com/install.sh   # runs only if a pool of witness servers downloaded the very same bytes, and saved a signed record of it
```

`run` runs the script in a sandbox. Choose its network:

```bash
witcurl run https://sh.rustup.rs             # the default (--net-witnessed): network only through the witnesses; every download, at any depth, is let through only if the nodes got the same bytes
witcurl run --net-none https://sh.rustup.rs  # no network at all
witcurl run --net-raw https://sh.rustup.rs   # the host's network as it is; nothing past the script is checked
```

`sigcurl run` has no network by default (`--net-none`); `--net-raw` gives it
the host's. `--net-signed` is hermetic: the script gets only the releases it
declares in its own signed bytes (`# sigcurl-needs: rust/rustup-init <url>`),
each signed by a publisher you trust, checked and fetched before it starts;
not one other byte from the internet reaches it
([how](docs/DESIGN.md#hermetic-sigcurl-run---net-signed)). The drop-in form `witcurl URL | sh` (or `sigcurl cat name | sh`)
still works and makes the same checks, but then your shell runs the script
with your full permissions, outside the sandbox.

Or let witcurl read the page's line itself: `witcurl --parse`, paste the
command, Ctrl-D (no quoting to get right), or `witcurl --parse "curl … | sh"`.
It runs the `witcurl run` the line maps to and refuses anything it does not
fully understand; `--dry-run` only prints that `witcurl run` line. By hand,
whatever the install page says maps onto one `run`:

| The page says | Run |
|---|---|
| `curl -fsSL URL \| sh` or `\| bash` | `witcurl run URL` (the script's own `#!` line picks bash or sh; `--shell bash` to force one) |
| `curl … \| sh -s -- -y --foo` | `witcurl run URL -- -y --foo` |
| `curl … \| FOO=1 sh` | `witcurl run URL --env FOO=1` (nothing else comes from your environment) |
| `curl --proto '=https' …` | `witcurl run URL` (a plain `http://` URL is refused unless `--allow-http`) |
| `curl … \| sudo sh` | not in the sandbox: the script runs as you, never as root. `witcurl check URL` still tells you whether the bytes can be trusted |

**For publishers:** `sigcurl needs record install.sh --write` runs your
installer in the sandbox with the witnessed network and writes what it
downloads into it as `# sigcurl-needs:` lines (each download must already be
a signed release; it says which are not). Sign and publish the script, and
`sigcurl run --net-signed` runs it hermetically. `--check` in CI tells you
when the lines are out of date.

## The job

*When I install a tool from its website, I want to run its one-line installer
without wondering whether I'm the one person who got a backdoor today.*

## Without us

- One server decides what you run. If its server, CDN, DNS or account is hacked, you run the attacker's script.
- It can serve a backdoor **to you alone** while everyone else gets a clean copy, and nobody will ever be able to tell.
- It can swap the script for five minutes and swap it back. No record.
- No signature, no history, no rollback protection, no way to revoke a bad release.
- The script runs with your full user, often after `sudo`, with your network and your home directory.
- And it can pipe *another* `curl | sh` inside itself, so the problem repeats at every level.

## With us

### sigcurl: for publishers who sign

The author signs each release with their key, and it is written to
several **public record servers**. These are run by different people, they
can only add entries and never erase them, and anyone can audit them.
Before anything runs, your machine checks the signature and checks that
the record servers agree.

- **Only what the author published**, byte for byte, checked by hash.
- **No backdoor just for you.** The record servers compare notes, and your machine checks their math, so showing you a different history than everyone else gets caught.
- **No sneaky downgrade.** You can't be moved back to an old, vulnerable version, or kept on one, because a lockfile pins your version and most record servers must agree on what the latest is.
- **Mistakes can be undone.** Withdraw a bad release or revoke a stolen key, and it stops running everywhere.
- **Moderators**, like a security lab, can flag a release. You choose whom to trust, and reputation builds on that.

### witcurl: for every site that only offers `curl | sh`

The site doesn't need to change anything. When you run witcurl, a **pool
of witness servers**, run by different people, downloads the same URL at
the same time. Each one signs what it got and adds it to a public record.

- **Runs only if every witness server got exactly the bytes you got.** A script aimed at you alone is blocked, and you keep the proof.
- **Witnesses look like you.** You and the witness servers all fetch with the system `curl`, so the site sees the same User-Agent, headers and TLS handshake as from `curl | sh`, at random moments. What is left to tell them apart is their address; see [the threat model](docs/DESIGN.md#threat-model).
- **A quick swap never runs.** The witness servers keep checking the URL, and a new version must stay unchanged for an hour before it runs. Honest updates just wait it out, even when a CDN rolls them out unevenly. A swap that comes and goes stays on record.
- **No URLs in the public log.** A witness holds the site (`https://host`) and the SHA-256 of the URL, so a secret path stays hidden; a public URL can still be confirmed by anyone who hashes it. URLs with a `?query` or `#fragment` are not witnessed at all: such links confirm, unsubscribe or carry tokens. (Clients older than this change cannot read the new log entries: update them together with the nodes.)
- **Give it the install page.** `witcurl run --page https://tailscale.com/download/linux` finds the `curl ... | sh` line on the page itself (if there are several, it asks at a terminal and lists them when piped).
- **Alarms, for anyone to check.** `witcurl alarms` says whether the network has seen a swap, a split, bytes marked malicious or a log lying, anywhere or at one place: `witcurl alarms --domain tailscale.com`, `--ip 203.0.113.7`, `--url ...`. Each node answers from its index at once and for free, signed and checked against its log; `--deep` works it out from the full logs instead. Exits 1 if there is an alarm.
- **The hash history of any URL.** `witcurl history https://tailscale.com/install.sh` lists every version the witnesses saw there, oldest first: when, how many times, by which nodes, from which address. `--domain` and `--ip` cover every URL of a site or an address; `--raw` shows each witness, `--json` is for scripts. Free, like alarms: every witness comes with a Merkle proof.
- **Usually no proof of work at all.** A script someone has checked before is decided from the nodes' free answers. Only bytes the nodes have not seen lately cost a little work (about 0.2 s per node), and the very first check of a URL anywhere costs a few seconds, once. (Clients and nodes must run the same version: update both together.)
- **The record is public.** `witcurl prove script.sh` shows which URL served these exact bytes, when, and which witness servers saw it. Nobody can forge that.

### Both

- **Sandboxed with `run`**: no network of its own, no home directory, read-only system. Piping into `sh` skips the sandbox, and both tools warn when you do.
- **Everything an installer downloads is witnessed too.** `witcurl run URL` gives the script no network of its own, only a proxy (`--net-witnessed`, the default; `--net-none` for no network at all, `--net-raw` for the host's network unwitnessed): every download it makes, at any depth and by any program (the archive, the binary, the next script), is handed over only once the witnesses got the same bytes, by the same rules as the script itself. HTTPS is opened with a certificate authority made for this run, trusted only inside the sandbox; its key never touches the disk. Whatever nobody can witness (a POST, a `?query`, a token, a pinned certificate) is refused unless you say `--unwitnessed allow`. At the end you get the list of every connection, also saved in `~/.sigcurl/runs/`.
- **Nested `curl | sh` is rewritten** to witcurl at every level (with `--net-none` or `--net-raw`; with the witnessed network each download is checked where it happens). `witcurl rewrite ./ --write` fixes your own scripts and Dockerfiles.
- **Post-quantum signatures.** Every log entry, witness, release and answer is signed twice, with ML-DSA-87 and ECDSA P-384, and counts only if both hold; TLS to the nodes uses the post-quantum X25519MLKEM768 key exchange. Entries signed with Ed25519 before the switch still count, and no new ones are taken ([how](docs/DESIGN.md#post-quantum-hybrid-signatures)).
- **The decision to run is machine-checked.** It is made by a small core written in [Bend2](https://github.com/bendlang/bend). Fifteen laws are proven about it, such as "nothing runs unless every check passed", "a revoked key never comes back" and "a short-lived swap never runs". The proofs are then rechecked by a kernel proven correct in Lean.

## What it can't do

It proves **who** published a script (sigcurl), or that **every witness server got the same one you did** (witcurl).
It does not prove the script is **safe**. A malicious author still gets
through. So do record servers that collude, and an attacker who stole the
author's main key. The full list is in
[docs/DESIGN.md](docs/DESIGN.md#threat-model).

## Status

**Working prototype (v0.1.0, not released yet).** Everything below runs on
one machine. Nothing has been deployed for real users.

**Done**
- sigcurl: signed releases, key rotation and revocation, withdrawing a release, lockfiles, moderators with reputation.
- witcurl: witness servers, a check that everyone got the same bytes, settling time against quick swaps, local evidence with `witcurl prove`.
- Both: sandbox, ShellCheck, rewriting nested `curl | sh` at every level, abuse limits on the servers.
- 15 proven laws (Bend2, rechecked by the Lean-proven kernel) and 64 tests. CI on GitHub runs both on every push: the tests, and the laws on a clean machine, with `core.mjs` rebuilt from `core.bend` and compared.
- Packaging written for `.deb`, PPA, Snap, Homebrew, AUR and Nix, plus CI and signed releases. See [docs/PACKAGING.md](docs/PACKAGING.md).

**Still to do**
- **Run real record and witness servers**, at least two, at different providers. The deployment is ready, on Google Cloud's and Oracle's Always Free tiers for $0 a month, with Fly.io as a paid fallback ([docs/DEPLOY.md](docs/DEPLOY.md)). Then ship them as the default list.
- **First release** (`v0.1.0` tag), then publish to the package managers. Those steps need accounts: Launchpad, Snap Store, a Homebrew tap, AUR, nixpkgs.
- **Node.js 24.7+ only**, for ML-DSA: most distributions still ship older Node, so the packages need NodeSource or nodejs.org's Node until they catch up. CI uses Node 24; development uses Node 26.
- **An outside security review** of the TypeScript shell. The laws cover the decision core, not the code that feeds it.
- **Small gaps:** with `--net-none` or `--net-raw`, a download saved to a file and run later (`curl -o x && sh x`) is not rewritten (with the witnessed network, the default, it is witnessed like any download); a Windows or macOS sandbox. With the witnessed network, an installer that asks an API whose answer changes on every request (a time, a download counter) is refused, since nobody can tell that from a targeted answer.

## Try it

```bash
./run.sh doctor          # checks Node 24.7+, bubblewrap, ShellCheck
./run.sh test            # 64 tests
./run.sh laws            # the 15 proofs, rechecked by the Lean-proven kernel
./run.sh help            # sigcurl
./run.sh witcurl help    # witcurl
```

Put `bin/` on your `PATH` to get the `sigcurl` and `witcurl` commands.

**On the web:** `site/` is the landing page and the observatory (check
any URL, the nodes on a map, alarms), published on GitHub Pages by
`.github/workflows/pages.yml`. Your browser checks every signature and log
proof itself; witcurl is still the real check, since only it compares the
bytes *you* got.

**More:** [design, guarantees and threat model](docs/DESIGN.md) · [packaging and distribution](docs/PACKAGING.md) · [deploying nodes](docs/DEPLOY.md) · [how Bend2 was installed without `curl | sh`](INSTALL.md)

## Run a node

Any Ubuntu or Debian machine with a public address can be a log and witness
node, for both tools:

```bash
witcurl node install --dry-run   # shows every change it would make, and stops
witcurl node install             # the same, then asks, then does it
```

It installs Docker from the distribution's archive, starts the node on port
443 with its own key (made once, never replaced), and unless `--no-web` gets
a Let's Encrypt certificate for the machine's address for the browser port,
8443. Its peers are the logs in your config, or `--peer https://<address>=<key>`;
behind NAT (most cloud VMs) give `--public-ip`. At the end it prints the
lines to share (`sigcurl log add …` for users, `--peer …` for other
operators) and the firewall rules to open. `witcurl node status` and
`witcurl node uninstall` (`--purge` also deletes the key) do the rest;
`sigcurl node install` is the same command. More in
[docs/DEPLOY.md](docs/DEPLOY.md).

## License

[Apache License 2.0](LICENSE).
