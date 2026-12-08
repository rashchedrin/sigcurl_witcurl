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

## Recommendation: about $2.35 a month, two providers, two continents

1. **Node 1: Google Cloud e2-micro (free).** Run it in us-central1 with
   Ubuntu 24.04 and the Docker + Caddy setup below.
2. **Node 2: Fly.io in Amsterdam (≈ $2.35/month).** It is reliably
   available, includes TLS, and is a different company on a different
   continent.

**Fallback for node 2: Oracle Always Free**, if A1 capacity is available in
your region. That makes it $0, at the risk of the instance being reclaimed.
For real independence, a second person should run the second node later,
under their own account.

## Node 1: Google Cloud e2-micro

1. Create the VM:
   - type e2-micro, region us-central1;
   - Ubuntu 24.04 LTS;
   - standard persistent disk, 30 GB;
   - allow HTTP and HTTPS traffic.
2. Point a DNS name at its external IP, for example `node1.example.org`.
3. On the VM:
   ```bash
   git clone https://github.com/rashchedrin/sigcurl_witcurl && cd sigcurl_witcurl
   sudo NODE_DOMAIN=node1.example.org deploy/install-vm.sh
   ```
   The repository is private for now, so clone it with a deploy key or copy
   it over with `scp`. The script installs Docker from Ubuntu's archive and
   starts the node behind Caddy, which takes care of the certificate. At the
   end it prints the node's **public key**.

## Node 2: Fly.io

Run these from the repository root, with `flyctl` installed and logged in:

```bash
fly launch --no-deploy --copy-config -c deploy/fly.toml --name sigcurl-node2
fly volumes create sigcurl_data --size 1 --region ams -c deploy/fly.toml
fly deploy -c deploy/fly.toml
fly logs -c deploy/fly.toml | grep key        # the node's public key
```

The node is then at `https://sigcurl-node2.fly.dev`.

## Connect them, then use them

1. **Make them peers, so they gossip.** Each node needs the other's URL and
   key.
   - On node 1, re-run the script with the peer set:
     ```bash
     sudo NODE_DOMAIN=node1.example.org NODE_PEERS="https://sigcurl-node2.fly.dev=<key2>" deploy/install-vm.sh
     ```
   - On Fly:
     ```bash
     fly secrets set NODE_PEERS="https://node1.example.org=<key1>" -c deploy/fly.toml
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
