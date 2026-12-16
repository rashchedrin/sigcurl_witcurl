#!/usr/bin/env bash
# Deploys a node onto a fresh Ubuntu 24.04 VM you can SSH into: copies the
# committed repository over SSH (no clone, no token on the VM) and runs
# install-vm.sh there. The node is reached at https://<ip>: it serves TLS on
# its own key, which clients pin, so it needs no domain and no CA.
#
#   deploy/remote.sh ubuntu@203.0.113.7 [--key ~/.ssh/sigcurl_nodes] [--peers "https://x=<key> ..."] [--no-web]
#
# Unless --no-web, the node also gets a browser port, 8443, with a Let's
# Encrypt certificate for its IP: open ports 80 and 8443 in the provider's
# firewall first (gcp.sh does it on Google Cloud).
set -euo pipefail
cd "$(dirname "$0")/.."
target="${1:?usage: deploy/remote.sh user@ip [--key file] [--peers list]}"
shift
key="$HOME/.ssh/sigcurl_nodes"
peers=""
noweb=0
while [ $# -gt 0 ]; do
  case "$1" in
    --key) key="$2"; shift 2 ;;
    --peers) peers="$2"; shift 2 ;;
    --no-web) noweb=1; shift ;;
    *) echo "remote: unknown option $1" >&2; exit 1 ;;
  esac
done
ip="${target#*@}"
ssh_() { ssh -i "$key" -o StrictHostKeyChecking=accept-new "$target" "$@"; }

git archive --format=tar HEAD | ssh_ 'rm -rf ~/sigcurl && mkdir ~/sigcurl && tar -x -C ~/sigcurl'
# the browser port (Let's Encrypt for the IP) unless --no-web, or no bare IPv4
case "$ip" in *[!0-9.]*) web="" ;; *) web="$ip" ;; esac
[ "$noweb" = 1 ] && web=""
ssh_ "cd ~/sigcurl && sudo NODE_PEERS='$peers' WEB_IP='$web' deploy/install-vm.sh"
echo "remote: node at https://$ip"
