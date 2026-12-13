#!/bin/sh
# Starts the node as the unprivileged "node" user, with its state in /data.
# Settings come from the environment:
#   NODE_PEERS   space-separated "url=pubkey" of the other nodes
#   TRUST_PROXY  loopback (Caddy on the same host) or fly (Fly.io)
#   NODE_HOST    address to listen on (127.0.0.1 behind Caddy; 0.0.0.0 on Fly)
#   NODE_ARGS    anything else for `sigcurl node` (e.g. --denylist /data/deny.txt)
set -eu
# volumes arrive root-owned; the key and log must belong to the node user
chown -R node:node /data
export HOME=/home/node
set -- --dir /data --port 8080 --host "${NODE_HOST:-0.0.0.0}"
for p in ${NODE_PEERS:-}; do set -- "$@" --peer "$p"; done
[ -n "${TRUST_PROXY:-}" ] && set -- "$@" --trust-proxy "$TRUST_PROXY"
# shellcheck disable=SC2086
exec setpriv --reuid=node --regid=node --init-groups node /opt/sigcurl/src/cli.js node "$@" ${NODE_ARGS:-}
