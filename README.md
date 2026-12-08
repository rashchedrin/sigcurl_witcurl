# sigcurl & witcurl

**`curl … | sh` runs whatever a server hands you, right now, with your permissions. These two tools make it run only what everyone can check.**

```bash
sigcurl acme/installer | sh                      # the author signed it; independent logs agree
witcurl https://example.com/install.sh | sh      # everyone got the same bytes, and it's on record
```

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

The author signs each release. Several independent, append-only logs, like
Certificate Transparency, record it. Your machine checks it all before
anything runs.

- **Only what the author published**, byte for byte, checked by hash.
- **No backdoor just for you.** Logs that show different people different histories are caught by gossip and cryptographic proofs.
- **No silent rollback, no freeze.** Lockfiles pin versions, and a quorum of logs must agree on what the latest version is.
- **Mistakes can be undone.** Withdraw a bad release or revoke a stolen key, and it stops running everywhere.
- **Moderators**, like a security lab, can flag a release. You choose whom to trust, and reputation builds on that.

### witcurl: for every site that only offers `curl | sh`

No cooperation from the site is needed. When you run it, several independent nodes fetch the same URL.
They sign what they saw and log it.

- **Runs only if every witness got exactly your bytes.** A script targeted at you alone is blocked, and you keep the proof.
- **A quick swap never runs.** A new version must stay unchanged for an hour first. Honest updates wait it out, uneven CDN rollouts included. A swap that comes and goes is left on record.
- **The record is public.** `witcurl prove script.sh` shows which URL served these exact bytes, when, and to whom. Nobody can forge that.

### Both

- **Sandboxed by default**: no network, no home directory, read-only system.
- **Nested `curl | sh` is rewritten** to witcurl at every level. `witcurl rewrite ./ --write` fixes your own scripts and Dockerfiles.
- **The decision to run is machine-checked.** It is made by a small core written in [Bend2](https://github.com/bendlang/bend). Fifteen laws are proven about it, such as "nothing runs unless every check passed", "a revoked key never comes back" and "a short-lived swap never runs". The proofs are then rechecked by a kernel proven correct in Lean.

## What it can't do

It proves **who** published a script and that **everyone got the same one**.
It does not prove the script is **safe**. A malicious author still gets
through, and so do colluding logs or a stolen root key. The full list is in
[docs/DESIGN.md](docs/DESIGN.md#threat-model).

## Try it

```bash
./run.sh doctor          # checks Node 24+, bubblewrap, ShellCheck
./run.sh test            # 63 tests
./run.sh laws            # the 15 proofs, rechecked by the Lean-proven kernel
./run.sh help            # sigcurl
./run.sh witcurl help    # witcurl
```

Put `bin/` on your `PATH` to get the `sigcurl` and `witcurl` commands.

**More:** [design, guarantees and threat model](docs/DESIGN.md) · [how Bend2 was installed without `curl | sh`](INSTALL.md)
