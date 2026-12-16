# Running the first two nodes, cheaply

A node is both a **record server** (sigcurl's log) and a **witness server**
(witcurl's). Two are the minimum for a quorum of 2. They are only
independent if they run at **different providers, under different
operators**: two VMs at one company can be compromised, coerced or switched
off together.

## What a node needs

- **Small:** Node.js and about 100 MB of RAM. Nothing runs scripts, so there is no bubblewrap, Bend2 or Bun.
- **Always on:** tree heads are re-signed every 30 seconds, nodes gossip, and witnessed URLs are re-checked every 10 minutes.
- **A persistent disk** for the log, its signing key and published releases. 1 GB is plenty at first.
- **A public IP and port 443.** The node serves https itself, with a
  self-signed certificate on its own key; clients pin that key, so no domain,
  CA or TLS proxy is needed.

**Serverless doesn't fit.** A node keeps an append-only log and a long-lived
signing key on disk, and runs timers. Functions-as-a-service give none of
these without a rewrite onto a platform database. Cloudflare Workers with
Durable Objects could host it later, but that is a port, not a deployment.

## Options (prices as of December 2026; check before you buy)

| Provider | Plan | Price | Fits | Caveats |
|---|---|---|---|---|
| Google Cloud | Always Free **e2-micro**, 30 GB disk, US regions only ([docs](https://docs.cloud.google.com/free)) | **$0** | yes, 1 GB RAM is plenty | needs a card; only us-west1, us-central1, us-east1; egress over the free allowance is billed |
| Oracle Cloud | Always Free **Ampere A1**, now 2 OCPU / 12 GB in total ([docs](https://docs.oracle.com/iaas/Content/FreeTier/resourceref.htm)) | **$0** | yes | Oracle halved it in 2026 and A1 capacity is often unavailable ([InfoQ](https://infoq.com/news/2026/07/oracle-cloud-free-tier-limits/)); idle free instances can be reclaimed |
| Fly.io | shared-cpu-1x 256 MB + 1 GB volume ([pricing](https://fly.io/pricing-update/)) | **≈ $2.35/month** | yes, TLS included | no free allowance any more; RAM went up in October 2026 |
| Hetzner | CX23 (2 vCPU / 4 GB), EU | **€5.49/month** ([Northflank](https://northflank.com/blog/hetzner-cloud-server-price-increases)) | more than enough | prices rose in June 2026; the cheap line is often out of stock ([findstack](https://findstack.com/resources/hetzner-price-increase-2026)) |

## Default: two Always Free nodes, $0 a month

**Node 1 is Google Cloud's e2-micro in the US. Node 2 is Oracle Cloud's
Ampere A1 in Europe.** That gives two providers on two continents, both on
the providers' "Always Free" tiers.

**"Always Free" is not a contract.** It is each provider's standing offer,
and they change it:
- Google has kept a free micro VM since 2017.
- Oracle cut its A1 allowance in half in 2026.
- Both need a card on file.

Some limits to know:
- **Google:** only 1 GB of internet egress a month is free; beyond it,
  cents per GB.
- **Oracle:** A1 capacity is often unavailable in popular regions. Oracle
  may also reclaim Always Free instances that sit nearly idle for 7 days,
  and a node mostly does. Upgrading the account to Pay As You Go keeps the
  same free allowance and stops reclaiming; it is still $0 if you stay
  within the limits.
- **Fallback:** if either provider drops out, use Fly.io (≈ $2.35/month,
  below) for that node.

No domain, DNS service or certificate authority is needed. A node is
`https://<ip>`: it serves TLS with a certificate on its own signing key, and
clients accept it only if it carries the key they added with `sigcurl log
add` (pinning, as SSH does). Every reply is signed by that key anyway, so
TLS only keeps the traffic private; it was never what clients trusted.

### Node 1: Google Cloud e2-micro (script does everything)

1. Create an account at https://cloud.google.com/free (card required) and a
   project, then enable the Compute Engine API for it.
2. Install the CLI and log in:
   ```bash
   sudo snap install google-cloud-cli --classic
   gcloud auth login
   gcloud config set project <project-id>
   ```
3. Run:
   ```bash
   deploy/gcp.sh
   ```
   The script creates the VM with the free settings: e2-micro, us-central1,
   30 GB standard disk. It opens port 443, copies the repository over SSH,
   and starts the node. At the end it prints the node's URL and public key.

### Node 2: Oracle Cloud Ampere A1 (create in the console, script deploys)

1. Create an account at https://www.oracle.com/cloud/free/ (card
   required). Pick a home region where A1 is often available; it cannot be
   changed later. A smaller European region (Amsterdam, Zurich, Stockholm,
   Madrid) is usually easier to get than Frankfurt.
2. In the console, go to Compute → Instances → Create instance:
   - **Image:** Canonical Ubuntu 24.04 (aarch64).
   - **Shape:** Ampere → VM.Standard.A1.Flex, 1 OCPU, 6 GB. This is a
     quarter of the free allowance.
   - **Networking:** let it create a new VCN and subnet, and assign a
     public IPv4 address.
   - **SSH key:** paste the public key from `~/.ssh/sigcurl_nodes.pub`.
3. In the instance's subnet → Security List, add an Ingress Rule from
   source 0.0.0.0/0: TCP port 443.
4. Run:
   ```bash
   deploy/remote.sh ubuntu@<public-ip>
   ```
   The script also opens 443 in Ubuntu's own iptables, which Oracle's
   images close.

## Paid alternative: Fly.io

Use this if a free tier is unavailable or gets withdrawn, for about $2.35
a month. Run these from the repository root, with `flyctl` installed and logged in:

```bash
fly launch --no-deploy --copy-config -c deploy/fly.toml --name sigcurl-node2
fly volumes create sigcurl_data --size 1 --region ams -c deploy/fly.toml
fly deploy -c deploy/fly.toml
fly logs -c deploy/fly.toml | grep key        # the node's public key
```

The node is then at `https://sigcurl-node2.fly.dev`. Fly terminates TLS at
its edge with a CA certificate, so this is the one setup where clients check
a CA instead of the node's key; replies are still signed by the node.

## On the machine itself, in one command

Logged in to the machine (a VM, or a box at home with a public address), from
a checkout of this repository:

```bash
witcurl node install --dry-run                                  # what it would change
witcurl node install --public-ip <ip> --peer https://<other>=<key>
```

It runs `deploy/install-vm.sh` (below) with sudo, after showing what it will
change and asking; `--yes` skips the question. The key lives in the Docker
volume `deploy_data` and is never replaced. When the node answers, it prints
the `sigcurl log add` line for users, the `--peer` value for other operators,
and the firewall rules for Google Cloud, Oracle and ufw. `witcurl node status`
shows whether it runs; `witcurl node uninstall` stops it and keeps the key
and log (`--purge` deletes them, after asking).

## Manual VM setup (any provider, or a machine at home)

1. Create an Ubuntu 24.04 VM and allow TCP 443 to it.
2. From your machine: `deploy/remote.sh ubuntu@<ip>`. It copies the
   repository over SSH, installs Docker from Ubuntu's archive and starts the
   node on port 443. At the end it prints the node's **public key**.
   Without Docker: install the `.deb` and use `deploy/sigcurl-node.service`.

## The browser port, for the website

The website (`site/`, published by `.github/workflows/pages.yml`) checks
URLs from the visitor's browser. A browser cannot pin a node's key, so each
node also serves the few paths a page needs (`/v1/sth`, `/v1/info`,
`/v1/info/url|alarms|urls`, `/v1/witness`) on **port 8443**, with a
**Let's Encrypt certificate for its bare IP address** (six-day certificates,
renewed by certbot's timer). The CLI keeps using port 443 and the pinned key.

The CA cannot fool the page: the page checks every tree head, answer and
witness against the node keys in `site/nodes.json`, as the CLI does. A CA
that misissued could see which URL hashes a visitor asks about, or block
the page. Every path on every port also sends `Access-Control-Allow-Origin: *`
for those same paths only; nodes have no cookies, so a page learns nothing
curl could not.

`deploy/remote.sh` sets this up unless `--no-web`. Before running it, open
**TCP 80** (Let's Encrypt's check) and **TCP 8443** to the VM:

- **Google Cloud:** `deploy/gcp.sh` adds the rule. For a node made before:
  ```bash
  gcloud compute firewall-rules create sigcurl-node-browser --allow tcp:80,tcp:8443 --target-tags sigcurl-node
  ```
- **Oracle:** Networking > Virtual cloud networks > your VCN > Security
  Lists > Default > Add ingress rules: source `0.0.0.0/0`, TCP, destination
  ports `80` and `8443`. The script opens them in Ubuntu's iptables.

Check from your machine: `curl -s https://<ip>:8443/v1/info` should answer
without `-k`. Until the certificate is there the node runs without the
port; the website then shows the observatory from its snapshot and sends
visitors to the CLI. (Browsers do not accept the Ed25519 certificate on
port 443, even after a warning.)

## Moving the nodes to post-quantum keys

Since the switch to hybrid signatures (see DESIGN.md, "Post-quantum"), a
node started with an Ed25519 key makes a hybrid one, keeps the old one aside
and logs a `transition` entry. Its key, so its log id, changes, and the
witness protocol goes from 3 to 4, so nodes and users move together:

1. Deploy the new code to every node with **no peers** (`deploy/remote.sh
   user@ip --peers ""`): each one switches its key and prints it
   (`witcurl node status`, or `/v1/info`). The log and its history stay.
2. Deploy again with the new keys as peers (`--peers "https://<other>=<new key>"`).
   The keys are 3.6 KB of text each; `--peer` takes them as they are.
3. Put the new keys in `site/nodes.json` (with `old`: the Ed25519 key, and
   `since`: the time of the node's `transition` entry) and in the default
   config, release, and tell users, after updating sigcurl itself, for each
   node: `sigcurl log add https://<ip> <new key or file> --old <old key>
   --since <time>`. Without `--old`, history from before the switch does
   not count, and every URL settles anew for an hour.

Between steps 1 and 3 old clients refuse the nodes (unknown key, protocol
3), and gossip waits for step 2: minutes, if done in one go.

## Connect them, then use them

1. **Make them peers, so they gossip.** Each node needs the other's URL and
   key.
   - Re-run each deploy with the other node as its peer:
     ```bash
     deploy/gcp.sh --peers "https://<node2-ip>=<key2>"
     deploy/remote.sh ubuntu@<node2-ip> --peers "https://<node1-ip>=<key1>"
     ```
   - On Fly instead:
     ```bash
     fly secrets set NODE_PEERS="https://<node1>=<key1>" -c deploy/fly.toml
     ```
2. **Point a client at both:**
   ```bash
   sigcurl log add https://<node1-ip> <key1>
   sigcurl log add https://<node2-ip> <key2>
   ```
3. **Ship the pair as the default** in the packages' `config.json`, so new
   users start with them.

## Running costs to watch

- **Egress:** every witcurl run makes each node fetch a script once a
  minute at most. The rate limits cap this at 600 fetches an hour per node.
- **Disk:** the log grows with use. The defaults cap blobs at 10 GB per node
  (`--disk-quota-gb`).
- **Moving existing nodes off Caddy.** Nodes deployed before this change sit
  behind Caddy at `https://<ip-dashed>.sslip.io`. Re-run `deploy/remote.sh`
  (or `gcp.sh`): the node keeps its key and log, and is then at
  `https://<ip>`. Clients replace the old URL with `sigcurl log add
  https://<ip> <same key>` and remove the old entry from `config.json`.
- **The signing key is the node.** It is `log-key.json` in the data volume.
  Back it up somewhere offline. If it leaks, the node must be replaced and
  its key removed from every client's config.
