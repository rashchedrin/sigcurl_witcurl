#!/usr/bin/env bash
# Sets up a node on a fresh Ubuntu 24.04 VM (Google Cloud e2-micro, Oracle
# Always Free, Hetzner, ...), from a checkout of this repository on the VM.
# Everything comes from Ubuntu's signed archive and Docker Hub's official
# images; nothing is piped into a shell.
#
#   sudo NODE_DOMAIN=node1.example.org NODE_PEERS="https://node2.example.org=<pubkey>" deploy/install-vm.sh
#
# Point NODE_DOMAIN's DNS A record at this VM first, and open ports 80 and
# 443 in the provider's firewall: Caddy needs them for the certificate.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "install-vm: run with sudo" >&2; exit 1; }
: "${NODE_DOMAIN:?set NODE_DOMAIN to the DNS name of this node}"

apt-get update -q
apt-get install -y -q docker.io docker-compose-v2
systemctl enable --now docker

# Oracle's Ubuntu images reject everything but SSH in iptables, on top of
# the cloud firewall: let 80 and 443 in, and keep that across reboots
if iptables -S INPUT 2>/dev/null | grep -q -- "-j REJECT"; then
  for port in 80 443; do
    iptables -C INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport "$port" -j ACCEPT
  done
  command -v netfilter-persistent >/dev/null && netfilter-persistent save
fi

# the settings survive reboots and re-runs
cat > /etc/sigcurl-node.env <<ENV
NODE_DOMAIN=$NODE_DOMAIN
NODE_PEERS=${NODE_PEERS:-}
ENV
chmod 600 /etc/sigcurl-node.env

docker compose --env-file /etc/sigcurl-node.env -f compose.yaml up -d --build
sleep 5
docker compose --env-file /etc/sigcurl-node.env -f compose.yaml logs node | grep -E "log|key" | head -3
echo "install-vm: give the key above to the other nodes' operators and to users:"
echo "  sigcurl log add https://$NODE_DOMAIN <key>"
