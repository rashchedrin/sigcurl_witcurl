#!/bin/sh
# Starts the node as the unprivileged "node" user, with its state in /data.
# Settings come from the environment:
#   NODE_PEERS   space-separated "url=pubkey" of the other nodes
#   NODE_TLS     1 (default): https on the node's own key, which clients pin;
#                0: plain http, behind a platform that terminates TLS (Fly.io)
#   NODE_PORT    port to listen on (default 8443)
#   TRUST_PROXY  fly (Fly.io), to take the client's address from its header
#   NODE_HOST    address to listen on (default 0.0.0.0)
#   NODE_WEB     1 (default): also serve web pages on port 9443 with the CA
#                certificate in /web (fullchain.pem, privkey.pem), once it is
#                there (deploy/install-vm.sh gets it from Let's Encrypt); 0: no
#   NODE_ARGS    anything else for `sigcurl node` (e.g. --denylist /data/deny.txt)
set -eu
# volumes arrive root-owned; the key and log must belong to the node user
chown -R node:node /data
export HOME=/home/node
set -- --dir /data --port "${NODE_PORT:-8443}" --host "${NODE_HOST:-0.0.0.0}" --tls "${NODE_TLS:-1}"
for p in ${NODE_PEERS:-}; do set -- "$@" --peer "$p"; done
[ "${NODE_WEB:-1}" = 1 ] && set -- "$@" --web-port 9443 --web-cert /web/fullchain.pem --web-key /web/privkey.pem
[ -n "${TRUST_PROXY:-}" ] && set -- "$@" --trust-proxy "$TRUST_PROXY"
# shellcheck disable=SC2086
exec setpriv --reuid=node --regid=node --init-groups node /opt/sigcurl/src/cli.js node "$@" ${NODE_ARGS:-}
