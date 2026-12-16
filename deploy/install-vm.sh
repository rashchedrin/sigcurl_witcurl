#!/usr/bin/env bash
# Sets up a node on a fresh Ubuntu 24.04 VM (Google Cloud e2-micro, Oracle
# Always Free, Hetzner, ...), from a checkout of this repository on the VM.
# Everything comes from Ubuntu's signed archive and Docker Hub's official
# images; nothing is piped into a shell.
#
#   sudo NODE_PEERS="https://203.0.113.8=<pubkey>" WEB_IP=203.0.113.7 deploy/install-vm.sh
#
# Open port 443 in the provider's firewall. No domain is needed: the node
# serves https on its own key, and clients pin that key.
#
# WEB_IP (the VM's public address): web pages (the observatory) reach the
# node too, on port 8443, with a Let's Encrypt certificate for that IP
# address, since a browser cannot pin a key. The page checks every answer's
# signature against the node keys it ships with, so the CA can block it but
# not fool it. Open ports 80 (certificate checks) and 8443 too. Without
# WEB_IP there is no browser port.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "install-vm: run with sudo" >&2; exit 1; }

apt-get update -q
apt-get install -y -q docker.io docker-compose-v2
systemctl enable --now docker

# Oracle's Ubuntu images reject everything but SSH in iptables, on top of
# the cloud firewall: let 443 in, and keep that across reboots
if iptables -S INPUT 2>/dev/null | grep -q -- "-j REJECT"; then
  for port in 443 ${WEB_IP:+80 8443}; do
    iptables -C INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport "$port" -j ACCEPT
  done
  command -v netfilter-persistent >/dev/null && netfilter-persistent save
fi

# the settings survive reboots and re-runs
cat > /etc/sigcurl-node.env <<ENV
NODE_PEERS=${NODE_PEERS:-}
ENV
chmod 600 /etc/sigcurl-node.env

# the browser port's certificate: Let's Encrypt for the bare IP address
# (six days, renewed by certbot's timer; certbot 5.3+ from its snap, as
# Ubuntu's certbot is too old for IP addresses). The node reads the copy in
# /etc/sigcurl-web, owned by the container's node user, every hour.
mkdir -p /etc/sigcurl-web
if [ -n "${WEB_IP:-}" ]; then
  snap install --classic certbot
  hook=/etc/sigcurl-web/deploy-hook.sh
  cat > "$hook" <<HOOK
#!/bin/sh
install -o 1000 -g 1000 -m 644 "/etc/letsencrypt/live/$WEB_IP/fullchain.pem" /etc/sigcurl-web/fullchain.pem
install -o 1000 -g 1000 -m 600 "/etc/letsencrypt/live/$WEB_IP/privkey.pem" /etc/sigcurl-web/privkey.pem
HOOK
  chmod 755 "$hook"
  /snap/bin/certbot certonly --standalone --non-interactive --agree-tos --register-unsafely-without-email \
    --preferred-profile shortlived --ip-address "$WEB_IP" --deploy-hook "$hook" ||
    echo "install-vm: no certificate for $WEB_IP (is port 80 open?): the node runs without the browser port" >&2
  [ -f "/etc/letsencrypt/live/$WEB_IP/fullchain.pem" ] && "$hook"
fi

docker compose --env-file /etc/sigcurl-node.env -f compose.yaml up -d --build --remove-orphans
sleep 5
docker compose --env-file /etc/sigcurl-node.env -f compose.yaml logs node | grep -E "log|key" | head -3 || true
echo "install-vm: give the key above to the other nodes' operators and to users:"
echo "  sigcurl log add https://<this VM's public IP> <key>"
