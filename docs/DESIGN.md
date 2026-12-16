# sigcurl and witcurl: design, guarantees and threat model

`curl https://x.sh | sh` runs whatever bytes one server sends, at that moment,
to whoever asks. sigcurl runs a script only after **several independent logs
agree** that a **publisher you trust** published **exactly these bytes**, as
the **newest release you haven't already moved past**, signed with a **key the
publisher hasn't revoked**. Then it runs the script **in a sandbox**.

There is no blockchain. Like Certificate Transparency, sigcurl uses a few
independently run, append-only Merkle logs. Anyone can check them, and nobody
has to agree on consensus. The core object is the **publication event**: a
signed statement that `name@version` is the blob with this sha256.

## Requirements

| Tool | For | Install |
|---|---|---|
| Node.js 24+ | sigcurl and witcurl themselves (no npm packages) | `sudo apt install nodejs` |
| curl | every fetch of a witcurl script, by you and by the witness nodes | `sudo apt install curl` |
| bubblewrap | the sandbox, and sandboxing ShellCheck | `sudo apt install bubblewrap` |
| ShellCheck | `--lint` (optional; `--lint strict` requires it) | `sudo apt install shellcheck` |
| Bun 1.4.5 + Bend2 | checking laws, rebuilding `core.mjs` (developers only) | see INSTALL.md |
| Lean 4.34.0 | `--verdict` (developers only) | see INSTALL.md |

`./run.sh doctor` checks them all. Everything comes from Ubuntu's signed
archive or from pinned, hash-checked releases, with no `curl | sh` anywhere.

## Run

```bash
./run.sh help                 # the CLI (needs Node 24+, bubblewrap)
./run.sh witcurl help           # witcurl, the witnessed curl | sh (or put bin/ on PATH)
./run.sh test                 # the test suite
./run.sh laws                 # check the laws in Bend2, then with its Lean-proven kernel
./run.sh build-core           # compile laws/core.bend to laws/core.mjs
```

A quick tour, on one machine:

```bash
./run.sh node --dir /tmp/l0 --port 7000 &      # prints its key
./run.sh node --dir /tmp/l1 --port 7001 &
./run.sh log add https://127.0.0.1:7000 <key0>
./run.sh log add https://127.0.0.1:7001 <key1>
./run.sh keygen root.json && ./run.sh genesis --root root.json   # prints the publisher id
./run.sh keygen sign.json && ./run.sh key add <sign-pubkey> --root root.json
./run.sh publish install.sh --name hello --version 1 --key sign.json --publisher <id>
./run.sh trust <id> "hello's author"
./run.sh run hello -- --flag      # verify, then run sandboxed
./run.sh lock hello               # pin it in ./sigcurl.lock
```

## How it works

- **Transport without CAs.** A node serves https itself, with a self-signed
  certificate on its own Ed25519 log key. Clients and peers already hold that
  key (`sigcurl log add`, `--peer url=key`) and accept the connection only if
  the certificate carries it (pinning, as SSH does); a node behind a platform
  that terminates TLS with a CA certificate (Fly.io) falls back to ordinary CA
  checks. So a node needs no domain, DNS service, Let's Encrypt or TLS proxy:
  `https://<ip>` is enough. TLS only keeps traffic private: every reply that
  matters is signed by the node's key and checked anyway. Reusing that key
  for TLS is safe because TLS 1.3 signs 64 spaces, a context string and a
  transcript hash, and sigcurl signs `<domain>\n<json>`: no message is ever
  valid as both.
- **Content addressing.** An event names the artifact by its sha256. Any mirror
  can serve the bytes, and sigcurl rejects any bytes that don't hash to that value.
- **Publisher signatures and keys.** A publisher is identified by its genesis
  root key. The root key adds, revokes and rotates the signing keys, through
  logged key events that form a hash chain. **A revocation is permanent.** It
  also cancels the revoked key's earlier signatures, so a stolen key's
  releases stop verifying once the publisher revokes it.
- **Transparency logs.** Each log is an RFC 9162 Merkle tree with signed tree
  heads (STHs), re-signed every 30 seconds.
  - The client mirrors each log in full. Every time, it recomputes the root
    from every entry and checks a consistency proof against the last STH it
    saw. It also checks an inclusion proof for the event it is about to use.
  - Indexes and the log's own policy checks are never trusted. Each event's
    name chain (the `prev` hash and a strictly rising version) and the key
    history are replayed locally.
- **Quorum.** At least `quorum` logs must name the same event as
  the newest release. If a newer release lacks a quorum, sigcurl refuses rather
  than fall back to an older one, so a log that withholds updates (a "freeze")
  cannot pin you to an old version.
  The default quorum is automatic (`sigcurl quorum auto`): every configured
  log when there are up to three, two thirds of them beyond that. A log that
  is down or blocked then makes sigcurl refuse, instead of quietly counting
  on fewer logs, which a network attacker could arrange.
- **Freshness.** sigcurl refuses STHs older than `max_age_s` (default 10 min), STHs
  from the future, and logs that shrink.
- **Gossip.** Every node keeps the STHs it has seen of every log. Nodes pull
  STHs from their peers and run consistency checks on them. Clients push their
  STHs to every node and pull back what the nodes saw. Two signed STHs from one
  log that contradict each other prove that the log showed different histories
  to different parties (equivocation). That log is then excluded, and the
  release is refused.
- **Relayed answers.** A node relays its peers' own signed answers about a
  URL (`GET /v1/info/peers?hash=`: each peer's `/v1/info/url` and alarms,
  unchanged). The website uses this to hear from nodes it cannot reach
  directly through one it can; it checks each answer against that peer's
  key, so the relay can withhold an answer but not change one. These are
  read-only questions: a peer looks up what it already witnessed and fetches
  nothing. A node keeps each relayed answer a minute and relays at most 120
  questions a minute for all askers together.
- **Lockfile.** `sigcurl.lock` pins the publisher, version, content hash and
  event hash of each package. sigcurl refuses:
  - a different publisher;
  - the same version with other bytes;
  - any version older than the pinned one (no rollback).
- **Withdrawing a release.** `sigcurl withdraw name@v` logs a signed
  withdrawal, which must come from a key that is still active. A withdrawn
  release never runs again: `latest` skips it, and asking for it by version
  is refused. One honest log carrying the withdrawal is enough. Revoking a
  key is the bigger hammer: it cancels every release that key signed.
- **Refuse by default.** A publisher must be in your trust store or your
  lockfile before anything runs.
- **Sandbox.** With `run`, the script runs under bubblewrap. (`sigcurl cat … | sh` and
  `witcurl URL | sh` make the same checks, but your shell then runs the script
  outside the sandbox; both print a warning when their output goes to a pipe.)
  By default it gets:
  - fresh namespaces;
  - no network of its own (`witcurl run`: only the witnessed network, see
    below; `sigcurl run`: none);
  - a read-only `/usr`;
  - no home directory;
  - an empty `/tmp`;
  - a clean environment;
  - one writable `/work`.

  Use `--net-raw` (the host's network as it is), `--rw <dir>` and
  `--ro <dir>` to grant more; `witcurl run --net-none` takes the witnessed
  network away too.

## What is proven, what is tested

The decision to run is made by Bend2 code: `laws/core.bend`, compiled to
`laws/core.mjs`. `src/core.ts` calls that compiled code, not a TypeScript
copy of it. `laws/LAWS.bend` states the laws and `laws/PROOF.bend` proves them.

| Law | Kind | Status |
|---|---|---|
| `verify_before_exec`: the core says Run exactly when all eleven checks passed | about running code | proven |
| `no_rollback`: a version passes only if it is ≥ the pinned one | about running code | proven |
| `pin_monotone`: the pin never decreases, for any sequence of offers | about running code | proven |
| `revoked_forever`: after `Revoke k`, no later history makes `k` active | about running code | proven |
| `withdrawn_forever`: a withdrawn release is never live, whatever else is withdrawn | about running code | proven |
| `append_only`: appending keeps the old log as a prefix | model (lists) | proven |
| `prefix_trans`: verified log views chain, so keeping only the latest is enough | model | proven |
| `inclusion_sound`: if an audit path climbs from `h` to the root, `h` is in the tree | model (symbolic hashes) | proven |
| `leaf_not_node`: leaf and node hashes never collide | model | proven |
| `witcurl_exec_witnessed`: witcurl runs exactly when every witness saw your bytes, there are at least `quorum` of them, they are provably logged, and no trusted moderator flagged the bytes | about running code | proven |
| `agree_means_same`: "agree" means every witness hash equals yours, not just most of them | about running code | proven |
| `flag_blocks`: a trusted flag always blocks | about running code | proven |
| `trusted_flag_blocks`: no number of other moderators' marks, before or after it, outweighs a trusted moderator's current malicious verdict | about running code | proven |
| `window_bound`: a rate-limit window never admits more than its budget | about running code | proven |
| `settled_quiet`: a settled witcurl version is the only thing any witness saw at the URL for the settling time, so a short-lived swap never runs | about running code | proven |

`./run.sh laws` prints **ALL PROOFS CHECK** twice for all 15 laws: once from
Bend2's checker, and once from `--verdict`, which rechecks the proofs with
BendTT, Bend's small kernel that comes with a Lean proof of soundness. The
kernel was built locally with Lean 4.34.0 (see INSTALL.md). In between, it
recompiles `core.bend` and fails if the result differs from the committed
`core.mjs`, so the code that runs is the code that was proven.

**Only tested, not proven** (`test/`):

- the RFC 9162 index arithmetic in `src/merkle.ts`, which is checked against
  brute force for every tree size up to 40, along with tampering cases;
- SHA-256 and Ed25519 (node:crypto / OpenSSL);
- canonical JSON;
- HTTP, mirroring, gossip and the quorum tally;
- the bridge that turns evidence into the eleven booleans the core reads;
- the sandbox.

The laws guarantee that **if** the booleans are right, the verdict is right.
They do not guarantee that the TypeScript computed the booleans correctly.
The Merkle and log laws hold in the symbolic model, where hash collisions are
assumed impossible, and their link to the byte-level code is a design argument
backed by tests.

Bend2's own caveats also apply. Its compiler is young and largely
AI-written, and only `--verdict`'s kernel has a Lean proof. The
`.bend`→kernel translation and the JS backend are not proven.

## witcurl: for sites that only offer curl | sh

`witcurl https://example.com/install | sh` stands in for `curl ... | sh` when the
site gives you nothing better. The name means *logging curl*. It is kept
separate from sigcurl on purpose, because its guarantees are weaker.

1. witcurl downloads the script.
2. It asks every log node to download it too. Each node fetches a given URL
   at most once per minute, however many clients ask.
3. Each node signs a *witness* record ("at time T, this URL served bytes with
   sha256 H") and appends the record to its
   log. Every witness is then cross-logged on every node: witcurl submits
   each one it gathers to every log, and a node also passes its own new
   witnesses (asked for, or its own re-checks) to its peers' logs. A peer
   only appends what it is given; nothing it is given makes it fetch.
4. witcurl mirrors the logs. It checks that each witness is in them, using
   consistency and inclusion proofs, and gossips the tree heads (STHs).
5. It looks up moderator marks on those bytes.
6. The Bend core decides. witcurl prints or runs the script only if:
   - **every** witness saw exactly your bytes;
   - at least `quorum` nodes witnessed it;
   - those witnesses are provably logged;
   - no moderator you trust marked the bytes malicious.

**Updates versus swaps.** Sites update their install scripts, and CDNs
roll the new version out unevenly. witcurl therefore runs a version only
once it has *settled*: some observation of it at least an hour old
(`settle_s` in the config) has been followed only by observations of it,
from every node. Nodes re-check a witnessed URL every 10 minutes on
average, at random moments, for 24 hours, so the timeline is continuous.
- **No node can backdate a version.** A node refuses any witness whose time
  is more than 2 minutes off its own clock, its own and its peers'. And a
  version counts as seen only from the moment a quorum of distinct nodes had
  seen it, so one node's old-looking witness cannot make it settle.
- An honest update just waits out the settling time. A mix of old and new
  during the rollout only delays it.
- A version that flashes for a few minutes and disappears never settles.
  The version that comes back after it must settle again. The flash stays
  in the logs as signed witnesses.
- `--accept-fresh` runs a version before it settles, still only when every
  witness agrees.

The law `settled_quiet` proves that a settled version is the only thing
any witness saw at that URL from the cutoff on.

**Witnesses look like users.** Every fetch, yours and the witnesses', is
made by the system `curl` binary, not by Node: the site sees the User-Agent,
headers, TLS handshake (JA3/JA4) and HTTP/2 settings of `curl -fsSL URL | sh`.
A node waits a random 0 to 3 seconds before it fetches. The node checks the
target's addresses itself and pins curl to them with `--resolve`, so the
private-address guard still holds. A node can fetch from another local
address (`--fetch-interface`) or through Tor (`--fetch-proxy
socks5h://127.0.0.1:9050`), and witcurl honours your own `https_proxy` /
`all_proxy` as curl does.

What still tells a witness from a user is its **network address**: the nodes
sit at known addresses. A site that recognises them can serve the same
backdoor to the witnesses and to witcurl users, and a clean script to
everyone else; witcurl then sees matching hashes. The signed witnesses of the
backdoor stay in the logs, but only a comparison with what ordinary visitors
get reveals it. Planned: witnesses that fetch over several paths (direct and
Tor) and compare, opt-in canaries on home connections that fetch popular URLs
as plain curl and raise an alarm on any difference, and nodes on many
different networks.

**What this buys you.** A site, CDN or MITM can no longer quietly serve a
backdoor to just you: one differing witness blocks the run, and your copy is
kept in `$SIGCURL_HOME/evidence/` (witcurl keeps a copy of every script; `witcurl prove <file>` shows its signed witnesses). If it serves the backdoor to *everyone*,
even briefly, the network holds signed, timestamped records from many
independent witnesses of exactly which bytes (by hash): a public record of the
attack.

**What it does not buy you.**
- witcurl cannot tell who wrote the script. A malicious author, or a
  compromised site that serves the same bad script to everybody, passes;
  only moderators can catch that.
- Sites that change the script on every request (timestamps, per-user
  tokens) always mismatch, so witcurl refuses them.
- A node that lies about what it saw can block runs (a DoS), but its lie is
  signed and logged.
- Prefer sigcurl when the publisher offers it.

**Moderators** (sigcurl uses the same ones, as its 11th check, `clean`).
Anyone can be a moderator: a key that logs `verdict` marks
(`witcurl mark <sha256> malicious|clean`). Marks are permanent log entries, so a
moderator's whole track record is public.
- You choose whose marks count with `witcurl mod trust <key>`.
- Reputation comes from `rating` events (`witcurl rate <key> -1|0|1`). A
  moderator's reputation is the sum of the latest ratings given to it by
  moderators you already trust, and self-ratings don't count. With
  `--min-reputation N`, moderators at or above N count too.
- Only each moderator's latest verdict counts. A moderator corrects a
  mistake by logging a new verdict, and the old one stays in the log.
- A trusted moderator's current malicious verdict always blocks, by law,
  whatever other moderators say. If you disagree with a moderator, stop
  trusting it.

**No URLs in the public log.** A witness holds the URL's origin
(`https://host:port`) and the SHA-256 of the whole URL, not the URL. Lookups
by site or address (`witcurl history --domain`, `alarms --ip`) still work,
and a client that knows a URL hashes it to find its witnesses. The trade:
anyone who can guess a public URL can hash it and confirm it was witnessed,
but a secret path stays hidden. Witnesses logged before this held the URL
itself, and stay as they are (a log is append-only); clients read both
forms. Clients older than this change cannot read logs that hold the new
form, so update them with the nodes.

**Not a DDoS cannon.**
- A node fetches any plain http(s) URL, but never one with a query string,
  a fragment or a user and password: it does not follow links that
  confirm, unsubscribe or carry a token. It never hands the bytes back to
  anyone, only their hash. (`--page` is the client's alone: it reads the
  install page for its `curl ... | sh` lines and asks which one if there
  are several and it is at a terminal; piped, it never asks. Nodes no longer
  ask the site whether it recommends the script: what bounds the load on a
  site is the budgets below.)
- Each URL is fetched once per minute per node. Every request a node makes
  (the script and each redirect) is charged three budgets: 30 an hour
  for the host, 60 for its registrable domain, and 30 for the address the
  node connects to. Many names pointed at one victim (wildcard DNS, sslip.io)
  still share that address, so a victim's IP gets at most 30 requests an
  hour from each node, through any number of names.
- Scripts are capped at 5 MB, with 15 s timeouts.
- Questions are free; a request that makes a node fetch costs proof of
  work, bound to that node (see "What a request costs" below), so making N
  nodes fetch costs N times the work: the network does not multiply what
  one client can do for free.
- Nodes never fetch private, loopback or link-local addresses. The check
  runs on every DNS answer at connect time and on every redirect, so DNS
  rebinding can't get around it. (`--allow-private-targets 1` turns this off,
  for tests only.)
- A site gets at most one fetch per node per minute for a URL however many
  people use witcurl on it, plus each node's own re-checks of the URLs it
  watches, which all together stay within half of the node's budget.

### What a request costs

A node answers three kinds of request.

| Tier | What it does | Proof of work | Other limits |
|---|---|---|---|
| info | answers from the node's index: a URL's history, alarms, the URLs of a domain or an address | none | 300 a minute per client address |
| refresh | fetches a URL the node already watches, now, and logs the witness | 16 bits | only watched URLs; asked again within a minute, answered from cache, for free |
| watch | adds a URL to the node's watch list, then as refresh | 20 bits | see the watch list below |

`witcurl <url>` asks for info first, from every node. If enough nodes'
latest witness of the URL is exactly the bytes it got, it decides from that
and costs no work at all, which is the usual case for a script anyone has
checked before. Only a node whose latest witness differs (a new version, or
bytes aimed at you) is asked to refresh, and only a node that does not watch
the URL yet is asked to watch it. `witcurl alarms` and `witcurl history` are
info only.

The work is SHA-256 over the node's key, the tier, the URL's hash and the
minute, with a nonce; the node takes this minute's or the last. Measured on
the development machine (one core of an AMD Ryzen AI 9, about 380 000 hashes
a second in Node):

| Bits | Hashes (expected) | Time per node |
|---:|---:|---:|
| 16 | 65 536 | 0.17 s |
| 18 | 262 144 | 0.6 s |
| 20 | 1 048 576 | 3-4 s (spread is wide: it is a lottery) |
| 22 | 4 194 304 | 11-15 s |

The client solves for several nodes at once in worker threads, so a watch
request to four nodes takes as long as to one (3.7 s measured).

Why these numbers, and not more:
- **Refresh: 16 bits.** A refresh makes the node do one fetch of at most
  5 MB, a few tens of milliseconds of its CPU. 0.17 s of the client's CPU is
  several times that, so no client gets work out of a node cheaper than the
  node does it. More would not protect anyone: what a fetch costs the site is
  bounded by the per-URL minute, the per-host, per-domain and per-address
  budgets and the size cap, whatever the work. And a refresh is rare (only
  when your bytes differ from the latest witness), so 0.17 s per node is
  never in the way.
- **Watch: 20 bits.** A place on the watch list is the scarce thing: it costs
  the node a share of its re-checks for up to 30 days. The re-checks of all
  watched URLs together are held to 300 an hour (half the node's fetch
  budget) by spacing them out as the list grows, so a new URL never adds
  load, it thins everyone's re-checks; so the work has to price a place, not
  a fetch. 20 bits is 16 times a refresh, about 3 s, paid once per URL by the
  first person anywhere who checks it; 22 bits would make that first check
  take 11-15 s and buy little more, since:
- **Proof of work does not stop a determined attacker** (a GPU does 10^9
  SHA-256 hashes a second or more), so the watch list is guarded by limits
  that do not depend on it: at most 2000 URLs (`--max-watched`), 50 per
  registrable domain, 20 new ones a day per client address, a place given up
  only when it has not been paid for (by a refresh or a watch request) for
  longer than every other, and never within a day of being paid for, and
  dropped when not paid for in 30 days. Filling a node's list takes 40
  registrable domains and 100 address-days; it does not let anyone aim the
  node at a victim beyond the fetch budgets, and the cost of it is the
  attacker's.
- **Info is free** because it costs the node a lookup: answers are worked
  out from an index kept as entries arrive, and kept until the log grows.

### Info answers, and what they prove

A node keeps an index as entries arrive: witnesses by URL hash, host,
registrable domain and address; the alarms each URL's history gives
(worked out again only when it changes, or every 5 minutes for those that
depend on time); marks on bytes. A question is answered from the index, the
answer is kept until the next tree head, and served with an etag.

Each answer is signed by the node and names the signed tree head it was read
from. A URL's history comes with its witness and verdict entries and an
inclusion proof for each, so the client checks every one against the head
without downloading the log, and checks the head against the last one it
saw (consistency proof). What a proof cannot show is that nothing was left
out, so the client asks every node it trusts: witnesses are cross-logged, so
a node that hides one is contradicted by another node's proof, and its signed
answer is the evidence. Alarm answers are the node's signed word; for the
alarms a URL's witnesses give, the client works them out again from the
witnesses the node proves, and says when they do not match, and when only
some nodes report an alarm. `--deep` takes no node's word for anything: it
downloads every log in full and works it all out locally, as before.

### Alarms: has the network seen anything wrong?

`witcurl alarms` answers it for everything the configured logs hold, or for
one domain (`--domain`: the host, its subdomains or its registrable domain),
one address (`--ip`) or one URL (`--url`), from every node's signed info
answer (above; `--deep` works it out from full log mirrors instead). It
exits 1 when there is an alarm, so scripts can use it.

| Alarm | Meaning |
|---|---|
| FLASH | A version appeared and the previous one came back: a swap shown for a while, to everyone or to some nodes only |
| SPLIT | Two versions served side by side for longer than the settling time: different people get different bytes |
| MALICIOUS | A moderator marked witnessed bytes malicious (says whether you trust that moderator) |
| TAKEDOWN | A node took down witnessed bytes |
| EQUIVOCATION | A log showed two different histories (always shown: it concerns the whole network) |
| CHANGE, ROLLOUT | An update, and old and new mixed while a CDN rolls it out; information only, with `--all` |

Witnesses record the address the bytes came from (`ip`, the last hop; not
through a proxy). Witnesses made before that field existed have none, so
`--ip` only finds newer ones. A client that got bytes different from the
witnesses' is refused and keeps the evidence, but does not yet report it to
the network, so that is not an alarm here.

### History: which bytes a URL served, and when

`witcurl history <url>` asks every node for the URL's proven witnesses (the
last week by default, `--since` for more; `--deep` reads full mirrors) and
lists the hashes witnessed at that URL as runs, oldest first: a version swapped in and
back again shows as three runs. Each run has its first and last sighting,
the number of witnesses, the nodes, the addresses (on newer witnesses), the
size, and any malicious mark or takedown. The current version is marked, and
so is a version you have a copy of in `$SIGCURL_HOME/evidence/`. `--domain`
and `--ip` list every URL at a site or an address, `--since` narrows it,
`--raw` prints every witness, `--json` is for scripts.

## Everything an installer downloads, witnessed (`run`, by default)

An installer is rarely the whole install. It works out the OS and
architecture, downloads an archive or a binary from a release host or CDN,
sometimes another script, and that may download more. Each of those is one
server's word again, and the most important code arrives there, not in the
script. Rewriting `curl | sh` catches only one shape of it (and not
`curl -o x && sh x`, nor a binary that fetches its own plugins).

`witcurl run URL` therefore gives the script **no network of its own**, only
the witnessed network (`--net-witnessed`, the default; `--net-none` for none,
`--net-raw` for the host's network as it is).
The sandbox keeps its empty network namespace; its only way out is a relay on
loopback (`127.0.0.1:3128`, run by Node inside the sandbox) to a unix socket
of a proxy in witcurl, and `http_proxy`/`https_proxy` point there. A program
that ignores those variables simply has no network.

For each request the proxy decides:

| Request | Default (`--unwitnessed refuse`) | `--unwitnessed allow` |
|---|---|---|
| a download (GET/HEAD of a plain URL) that the network witnessed: every witness got the installer's bytes, a quorum, provably logged, not flagged, settled | handed over | handed over |
| a download the witnesses saw differently, too few of them, flagged by a trusted moderator, or not settled | **refused** (403) | **refused** |
| what nobody can witness: a POST, a URL with `?query` or `#fragment`, a request with a cookie, token or `Upgrade` | refused | let through, recorded with the hash of the answer |
| HTTPS from a program that will not take the run's certificate (pins its own, or brings its own CA list) | no connection, recorded | no connection the first time; later ones to that host tunnelled as they are, recorded |
| a tunnel that is not HTTP at all | closed, recorded | tunnelled, recorded |
| a site error (404, timeout) | the error, no bytes | the same |

Every download goes through the very function that checks the script, with
the same quorum and settling rules; `--accept-fresh` applies to all of them.
Redirects are followed by witcurl and by each witness, so the short-lived
signed URLs of release hosts (GitHub's `objects.githubusercontent.com?...`)
never reach the installer: it gets the bytes for the URL it asked for. The
same URL asked twice in one run gets one answer.

**HTTPS without touching your system.** For each run witcurl makes a new
certificate authority (ECDSA P-256, valid a day). Its key exists only in the
witcurl process and dies with it; it is never written to disk. Its
certificate is bind-mounted inside the sandbox over every usual CA list path
(`/etc/ssl/certs/ca-certificates.crt`, `/etc/ssl/cert.pem`,
`/etc/pki/tls/certs/ca-bundle.crt`) and named by `SSL_CERT_FILE`,
`CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`,
`GIT_SSL_CAINFO`, `PIP_CERT`, `AWS_CA_BUNDLE` and `CARGO_HTTP_CAINFO`. It is
the *only* authority the sandbox trusts, since the script never talks to a
real server anyway. Nothing outside the sandbox sees it. The proxy itself
fetches with the system curl, like every witcurl fetch, so the site sees
`curl` exactly as before.

**The record.** Every connection, in order, with its verdict, the hash and
size of what came back and how many witnesses agreed, is printed when the
script ends and saved as JSON in `$SIGCURL_HOME/runs/`. The proxy sees
requests, not processes: the list is the whole run's, in time order, not a
tree by which program asked.

**Large downloads.** Release archives are far past the 5 MB script limit.
Nodes now hash a download as it streams in and keep none of it (only the
first 256 KB, for the operator's optional archive), up to 512 MB
(`--max-fetch-mb`), allowing up to 10 minutes while it moves faster than
64 KB/s. That makes a node a bigger lever against a site, so bytes have
budgets too: 4 GB an hour from one address, 32 GB an hour in all
(`--fetch-gb-per-hour`), of which re-checks of watched URLs may use half.
witcurl hands an installer at most 512 MB per download, and keeps an
evidence copy of a download only when a witness disagreed (scripts, as
before, always). Nodes older than this refuse anything past 5 MB, so a
larger download is refused until they are redeployed.

**What answers stay the same?** Static files do: release archives, binaries,
scripts, checksums files, signature files. What changes on every request
cannot be told from an answer aimed at you, so it is refused: API answers
that carry a time, a counter or a rate limit (GitHub's
`/repos/.../releases/latest` carries download counts), pages with a session
or a CSRF token, anything signed per request. Installers that only ask an
API for the latest version number break under the default; `--unwitnessed
allow` does not help there, since those answers were witnessed and
differed. Mirrors that pick a server by your location can split too; the
witnesses then disagree and the download is refused.

**Costs.** Each new URL costs the watch proof of work on each node (seconds),
and counts against each node's limits on new URLs: 20 a day per client
address, 50 per site. An installer with many downloads can hit them.

## Post-quantum: hybrid signatures

**What.** Everything sigcurl and witcurl sign (log entries, tree heads,
witnesses, releases, key events, moderators' marks, the nodes' answers)
carries a hybrid signature: ML-DSA-87 (FIPS 204) **and** ECDSA P-384 with
SHA-384, over the same `<domain>\n<canonical JSON>`, with the domain also
as ML-DSA's context string. It verifies only when both halves do. Keys and
signatures name their parameter set (`pq1:` + base64url); the set lives in
one table in `src/crypto.ts` (`pq2` is ML-DSA-65 + P-384). A key's id is
the SHA-256 of `"pq1\n"` and its bytes.

**Why both.** ML-DSA is what holds against a large quantum computer; ECDSA
is what holds if a flaw turns up in the young ML-DSA or in an
implementation of it. Breaking a signature means breaking both. Ed25519
alone falls to a quantum computer, and a forged signature on a log entry or
a release is exactly what this tool exists to stop.

**Sizes** (ML-DSA-87): public key 2,592 + 97 bytes (3.6 KB as text),
signature 4,627 + 96 bytes (6.3 KB as text). A witness entry is 10.2 KB
(480 bytes with Ed25519), a tree head 6.5 KB. With ML-DSA-65 they are 7.6
and 4.7 KB. Entries may be up to 32 KB.

**Where it runs.** Node 24.7+ (OpenSSL 3.5) signs and verifies ML-DSA
natively; sigcurl adds no dependency. Browsers have no ML-DSA yet: the
website verifies it with a vendored, pinned copy of the audited
noble-post-quantum (`site/vendor/noble/VENDORED.md`), and ECDSA with
WebCrypto.

**TLS.** A node's certificate carries the ECDSA P-384 half of its key, so
pinning still checks the key from your config. The key exchange is
X25519MLKEM768, post-quantum, wherever both ends have OpenSSL 3.5. TLS only
keeps traffic private: everything that matters is signed as above.

**The switch.** Logs are append-only, so the Ed25519 past stays:
- A node whose key is Ed25519 makes a hybrid one when it starts, keeps the
  old one aside (`log-key.ed25519.json`) and logs one `transition` entry:
  the new key, signed by it and by the old key. That is for the record:
  clients take the new key from their config (`sigcurl log add`, the
  website's `nodes.json`), never from an Ed25519 signature. The config may
  name the node's old key and when it switched (`sigcurl log add <url>
  <new key> --old <old key> --since <time>`, `old` and `since` in
  `nodes.json`): what the old key signed before then still counts as that
  node's, so a version settled before the switch stays settled and the
  history of a URL goes on.
- From then on the node takes hybrid signatures only. Entries before the
  log's first hybrid entry keep counting: they were under the log's signed
  heads before anyone could forge one. An Ed25519 signature after it counts
  for nothing, in every client.
- One exception, until 1 July 2027 (`LEGACY_ROTATE_UNTIL`): a publisher
  whose root key is Ed25519 may hand the root to a hybrid key with one
  Ed25519-signed `rotate` (`sigcurl key rotate <new root> --root old.json`),
  then add a hybrid signing key and publish on. Until the cutoff a quantum
  attacker could forge such a rotate, so publishers should rotate early.
- The witness protocol is 4 (the work in proof of work is bound to the
  node's key id): clients and nodes must be updated together.

**What is left.** Releases signed before the switch rest on Ed25519 and on
the logs' history; a publisher who cares re-publishes them with a hybrid
key. The OpenPGP key that signs the packages (docs/PACKAGING.md) is a
separate matter.

## Hermetic: `sigcurl run --net-signed`

**The guarantee.** Every byte the script can read from outside was signed by
a publisher you trust and passed the checks the script itself passed. Not
one other bit gets in while it runs: no DNS answer, no UDP, no refusal that
depends on a site, no timing.

**How.** A release declares its downloads in its own signed bytes, one line
each, so the logs, the nodes and older clients need no change:

```
# sigcurl-needs: <name>[@<version>] [sha256:<hex>] [<url> ...]
```

Before the script starts, sigcurl resolves every needed release (and what
each of those declares, one version per name), with the full checks:
signed by an active key, a quorum of logs with fresh, gossiped heads, not
withdrawn, not flagged, publisher trusted. No version means the latest the
logs agree on; a `sha256:` pins exact bytes. A publisher you do not trust
yet is asked about at the terminal (yes trusts it for good, as `sigcurl
trust` does); without a terminal, or on no, the script does not run and you
get the `sigcurl trust` command. Every blob is fetched from the logs'
mirrors and checked by its hash. Any failure, and nothing runs.

Then the script runs in the sandbox with no network but loopback, and the
proxy (the same relay and per-run CA as witcurl's) answers from that cache
alone: a declared URL, or a release by name at
`https://sc.invalid/<name>[@<version>]` (`.invalid` is reserved), gets its
bytes; anything else gets the same refusal at once. The proxy opens no
connection, so nothing leaves the machine either. Every request is listed
and saved in `$SIGCURL_HOME/runs/`.

**Writing the lines.** `sigcurl needs record <file> [-- args]` runs the
installer in the sandbox with witcurl's witnessed network, looks up each
download's hash in the logs and prints the matching lines, pinned by
`sha256:` (`--latest`: by name only). `--write` puts them right after the
`#!` line and leaves the rest of the file byte for byte; `--check` exits 1
when they are out of date. A download no release carries yet is listed,
and nothing is written until every one is a release.

**What it costs.** Installers must list what they download, with the URLs
they use. One that decides what to fetch from a server's answer (a version
API, a mirror list) cannot run this way: its author has to publish those
files as releases and name them.

**What is left.**
- "Latest" is the latest the network knows. Gossip and fresh heads keep a
  log from hiding a release from you, but an author may simply not publish
  one, and a release younger than `max_age_s` may not have reached you yet.
- Trust given at the prompt is permanent until `sigcurl untrust`.
- Until authors publish their own files, a publisher you trust can sign
  someone else's hashes as a mirror; you then trust that mirror for them.

## ShellCheck (a linter, not a malware scanner)

Before `cat`, `run` or `verify` hands over the bytes, sigcurl and witcurl run
ShellCheck on them, inside the same bubblewrap sandbox as the scripts.
ShellCheck parses untrusted input too.

- `--lint warn` (the default) prints the findings and goes on.
- `--lint strict` refuses a script that has any ShellCheck error or warning.
  It also refuses when ShellCheck isn't installed, so it fails closed.
- `--lint off` skips it.

ShellCheck finds **bugs**: unquoted variables, `rm -rf $DIR/` with an empty
`DIR`, broken conditions. It does not find **malice**: a deliberately evil
script passes it clean. That's why it sits outside the proven core. It can
only add a refusal after the core says Run, never turn a refusal into a run,
so none of the laws change. It is tested, not proven.
Install it from Ubuntu's signed archive with `sudo apt install shellcheck`.

## Abuse and failure

What sigcurl and witcurl do so that the network is neither a weapon nor a
free-for-all. The limits are defaults; `sigcurl node` takes flags for them.

| Abuse | Mitigation |
|---|---|
| Using the nodes as free file hosting (illegal content, warez) | A blob is served only after a logged *publish* names it (a publisher identity with proof of work and a quota), and only as a download (`attachment`, `nosniff`, CSP `sandbox`), never as a web page. Uploads nobody publishes are deleted after 1 hour. |
| A site that offers `curl … \| sh` for illegal content (witcurl) | Nodes store only the hash and the signed witness, never the bytes, and serve nothing. Users get the script from the site itself, as with plain curl. Hashes on the operator's `--denylist` file, or taken down, are not witnessed at all, so witcurl gets no quorum and refuses them. |
| Anonymous moderators making nodes store something | A verdict never makes a node store bytes. An operator may run an archive of their own (`--keep-evidence 1`). It holds only small text shell scripts (256 KB, UTF-8, no binary), is never served, and keeps a script past 90 days only for a malicious verdict by a moderator that operator named (`--archive-moderator`). |
| Evidence without anyone storing it centrally | witcurl keeps a copy of every script you were served in `$SIGCURL_HOME/evidence/` (`--no-keep` to skip). `witcurl prove <file>` shows the signed witnesses of those exact bytes from verified logs: which URL served them, when, and to which nodes. Anyone can check them; nobody can fake them. |
| Hiding data in log entries | Entries are capped at 8 KB, free-text fields at 500 to 1000 characters, and envelopes reject unknown fields. |
| Illegal content that did get published | `sigcurl takedown <sha256>`: the operator deletes the bytes from its mirror and logs a signed takedown entry. The node then refuses to store, serve or re-publish those bytes, including after a restart. The hash and the history stay, so removal is public, not silent. Each operator decides for its own mirror. |
| Filling a node's disk | 16 MB per blob, 512 MB per publisher, 10 GB per node. |
| Spam identities, verdicts and ratings (Sybil) | Proof of work: 20 bits, about a second of CPU, for every new publisher, verdict and rating. Reputation counts only ratings from moderators you already trust, so a crowd of fake raters adds nothing. |
| Flooding a node | Per client address, per minute: 1200 reads, 60 writes, 20 witness requests, 512 MB of blobs. Header and request timeouts, a connection cap, and size checks before a body is read. Merkle proofs use cached subtrees, so a request costs O(log² n) hashes, not a rehash of the log. |
| Replaying tree heads to make a node hammer its peers | Each pair of heads is compared once. |
| Using our nodes to DDoS someone else (witcurl) | A node fetches plain URLs only (no query string, fragment or credentials), and hands back only a hash. Limits: once a minute per URL; per hour, 30 per host, 60 per registrable domain, 30 per address connected to (so many names for one victim share a budget), 600 per node; 8 at a time. Questions are free; a fetch costs proof of work bound to that node (16 bits to refresh a watched URL, 20 to watch a new one), so asking N nodes costs N times the work, and the watch list is capped (2000 URLs, 50 per domain, 20 new a day per address). A script may redirect to another host, such as GitHub Releases, but each host it lands on is charged from its own budget. Private, loopback and link-local addresses are refused at every DNS answer and redirect. |
| A hostile log or mirror sending endless data | The client reads at most 64 MB of JSON, and at most the event's declared size for a blob. |
| A script that fetches itself forever | Nested calls carry `SIGCURL_CHAIN`, the hashes of the scripts running above them. A script already in its own chain is a loop and is refused. There is no depth limit. |
| A moderator's mistake | Moderators can change a verdict. Only their latest one counts; earlier ones stay in the log as history. On a tie, malicious wins. |

The rate-limit decision is the Bend core's `admit`, and the law
`window_bound` proves that no window admits more than its budget. Every
other item in this table is tested (`test/abuse.test.ts`), not proven.

**Not mitigated:**
- An attacker with many IP addresses gets many per-address budgets.
  Behind a reverse proxy, every client looks like one address; put
  per-client limits in the proxy.
- Proof of work slows spam; it does not stop a well-funded spammer.
- A takedown is per operator. Bytes one operator removes may still be
  served by another.

## Nested curl | sh, rewritten

A script that itself runs `curl ... | sh` would undo all of this. So every
script sigcurl and witcurl hand out is rewritten first, and every download it
pipes into a shell goes through witcurl. This covers:
- `curl | sh` and `wget -qO- | bash`, with or without `sudo`;
- `sh -c "$(curl ...)"`;
- `bash <(curl ...)`, `source <(...)` and `. <(...)`;
- `eval "$(curl ...)"`.

Each nested witcurl rewrites what it hands out too, so this applies at every
level, with no depth limit. Only loops are refused: a script whose hash
is already running above it. `--no-rewrite` turns it off.

With `run --net-raw`, the sandbox gets the host's network, a read-only
sigcurl and a throwaway copy of your trust settings for the nested calls.
With `run --net-none` the nested calls simply fail, so nothing runs
unverified. With the witnessed network (the default) the scripts are not
rewritten: every download
is witnessed by the proxy where it happens, which covers more than the
rewrite can (see "Everything an installer downloads, witnessed").

`witcurl rewrite <file-or-dir>` shows the same rewrite for your own files:
- shell scripts;
- Dockerfiles and Makefiles;
- CI YAML.

Add `--write` to apply it. Downloads saved to a file and run later
(`curl -o x.sh && sh x.sh`) are not recognised.

## Threat model

**sigcurl defends against:**

- a compromised download server or mirror, and MITM (content hash);
- a forged release (signature + publisher trust);
- a single malicious or broken log:
  - equivocating: caught by gossip and consistency proofs;
  - rewriting history: caught by consistency proofs and full root recompute;
  - withholding or freezing: caught by quorum and freshness;
- rollback to an old vulnerable version (lockfile + version check);
- a stolen signing key, once the publisher revokes it (revocation is
  permanent, and the root key can rotate);
- silent targeted attacks: every release is public in several logs, so
  serving a backdoor to just one victim leaves evidence.

**sigcurl cannot fix:**

- **A malicious or coerced publisher.** sigcurl proves *who* published *what*,
  not that it is safe. The sandbox limits the damage, and the logs make the
  release public and attributable, but it still ran.
- **Trust-on-first-use mistakes.** If you `sigcurl trust` the wrong publisher id,
  everything verifies. Get ids out of band.
- **Colluding logs.** If `quorum` or more logs collude and you never gossip
  with an honest node, they can show you a consistent fake view. Pick
  independent operators and raise the quorum.
- **Sybil and eclipse attacks.** If an attacker controls your whole network
  view, including your config of logs and gossip peers, gossip finds nothing.
  sigcurl has no global membership. You choose the logs.
- **Stolen root keys.** If an attacker gets the root key and rotates it before
  the publisher does, the publisher loses the identity. Keep root keys offline.
- **Revocation lag.** Releases signed by a stolen key verify until the
  publisher revokes that key and the revocation reaches a log you read.
- **Sandbox escapes.** bubblewrap shares the kernel. Granting `--net-raw`,
  `--rw` or `--ro` widens what the script can reach; witcurl's witnessed network gives
  only witnessed downloads, but a script can still send data out in the
  requests it makes (a URL path is a message), and with `--unwitnessed allow`
  in anything it posts. Installers that need root don't fit this model.
- **Unmonitored logs.** Nobody is alerted to a release they didn't make unless
  someone watches the logs. Publishers should watch their own names.
- **Clock attacks** on the freshness window, and **DoS**: an unavailable
  quorum means sigcurl refuses, which is safe but annoying.

## Layout

```
laws/core.bend    the decision core (runs)        laws/LAWS.bend   the laws
laws/SPEC.bend    definitions the laws use        laws/PROOF.bend  the proofs
laws/core.mjs     core.bend compiled (generated)
src/merkle.ts     RFC 9162 trees and proofs       src/events.ts    events, keys, STHs
src/node.ts       log node + gossip               src/client.ts    verifying client
src/publisher.ts  publisher side                  src/sandbox.ts   bubblewrap
src/cli.ts        the sigcurl CLI                   INSTALL.md       how Bend2 was installed
src/witcurl.ts      witcurl client, moderators        src/witness.ts   guarded fetching for witnesses
src/witcurl_cli.ts  the witcurl CLI                   bin/sigcurl, bin/witcurl  wrappers to put on PATH
src/lint.ts       ShellCheck gate                 src/rewrite.ts   nested curl | sh to witcurl
src/moderation.ts moderators, reputation          src/limits.ts    rate limits (Bend admit)
src/pow.ts        proof of work                   src/mitm.ts      run: the witnessing proxy, the run's CA
src/signednet.ts  run --net-signed: needs, cache   src/needs.ts     sigcurl needs record
```
