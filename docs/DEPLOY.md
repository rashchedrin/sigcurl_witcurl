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
- **HTTPS** on a public name.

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

No domain is needed. Without one, a node is called `<ip>.sslip.io`, a free
name that resolves to its own IP, and Caddy gets a real certificate for it.
A domain of your own is nicer and can be added later.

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
   30 GB standard disk. It opens ports 80 and 443, copies the repository
   over SSH, and starts the node behind Caddy. At the end it prints the
   node's URL and public key.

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
3. In the instance's subnet → Security List, add two Ingress Rules from
   source 0.0.0.0/0: TCP port 80 and TCP port 443.
4. Run:
   ```bash
   deploy/remote.sh ubuntu@<public-ip>
   ```
   The script also opens 80 and 443 in Ubuntu's own iptables, which
   Oracle's images close.

## Paid alternative: Fly.io

Use this if a free tier is unavailable or gets withdrawn, for about $2.35
a month. Run these from the repository root, with `flyctl` installed and logged in:

```bash
fly launch --no-deploy --copy-config -c deploy/fly.toml --name sigcurl-node2
fly volumes create sigcurl_data --size 1 --region ams -c deploy/fly.toml
fly deploy -c deploy/fly.toml
fly logs -c deploy/fly.toml | grep key        # the node's public key
```

The node is then at `https://sigcurl-node2.fly.dev`.

## Manual VM setup (any provider, with your own domain)

1. Create an Ubuntu 24.04 VM and allow HTTP and HTTPS traffic to it.
2. Point a DNS name at its external IP, for example `node1.example.org`.
3. On the VM:
   ```bash
   git clone https://github.com/rashchedrin/sigcurl_witcurl && cd sigcurl_witcurl
   sudo NODE_DOMAIN=node1.example.org deploy/install-vm.sh
   ```
   The repository is private for now, so clone it with a deploy key, or
   use `deploy/remote.sh ubuntu@<ip> --domain node1.example.org` from your
   machine instead. The script installs Docker from Ubuntu's archive and
   starts the node behind Caddy, which takes care of the certificate. At the
   end it prints the node's **public key**.

## Connect them, then use them

1. **Make them peers, so they gossip.** Each node needs the other's URL and
   key.
   - Re-run each deploy with the other node as its peer:
     ```bash
     deploy/gcp.sh --peers "https://<node2-ip-dashed>.sslip.io=<key2>"
     deploy/remote.sh ubuntu@<node2-ip> --peers "https://<node1-ip-dashed>.sslip.io=<key1>"
     ```
   - On Fly instead:
     ```bash
     fly secrets set NODE_PEERS="https://<node1>=<key1>" -c deploy/fly.toml
     ```
2. **Point a client at both:**
   ```bash
   sigcurl log add https://node1.example.org <key1>
   sigcurl log add https://sigcurl-node2.fly.dev <key2>
   sigcurl quorum 2
   ```
3. **Ship the pair as the default** in the packages' `config.json`, so new
   users start with them.

## Running costs to watch

- **Egress:** every witcurl run makes each node fetch a script once a
  minute at most. The rate limits cap this at 600 fetches an hour per node.
- **Disk:** the log grows with use. The defaults cap blobs at 10 GB per node
  (`--disk-quota-gb`).
- **The signing key is the node.** It is `log-key.json` in the data volume.
  Back it up somewhere offline. If it leaks, the node must be replaced and
  its key removed from every client's config.
