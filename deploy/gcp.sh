#!/usr/bin/env bash
# Creates the Always Free Google Cloud VM (e2-micro, 30 GB standard disk,
# a US free-tier region) and deploys a node onto it. Needs gcloud, logged
# in, with a project that has Compute Engine enabled:
#   gcloud auth login && gcloud config set project <project-id>
#
#   deploy/gcp.sh [--zone us-central1-a] [--name sigcurl-node1] [--peers "https://x=<key>"]
set -euo pipefail
cd "$(dirname "$0")/.."
zone="us-central1-a"
name="sigcurl-node1"
peers=""
while [ $# -gt 0 ]; do
  case "$1" in
    --zone) zone="$2"; shift 2 ;;
    --name) name="$2"; shift 2 ;;
    --peers) peers="$2"; shift 2 ;;
    *) echo "gcp: unknown option $1" >&2; exit 1 ;;
  esac
done
case "$zone" in
  us-west1-*|us-central1-*|us-east1-*) ;;
  *) echo "gcp: $zone is outside the free tier (us-west1, us-central1, us-east1)" >&2; exit 1 ;;
esac
key="$HOME/.ssh/sigcurl_nodes"
[ -f "$key" ] || ssh-keygen -t ed25519 -N "" -C sigcurl-nodes -f "$key" -q

if ! gcloud compute instances describe "$name" --zone "$zone" >/dev/null 2>&1; then
  gcloud compute instances create "$name" --zone "$zone" \
    --machine-type e2-micro --boot-disk-size 30GB --boot-disk-type pd-standard \
    --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
    --tags sigcurl-node \
    --metadata "ssh-keys=ubuntu:$(cat "$key.pub")"
fi
gcloud compute firewall-rules describe sigcurl-node-web >/dev/null 2>&1 ||
  gcloud compute firewall-rules create sigcurl-node-web --allow tcp:443 --target-tags sigcurl-node
# web pages: 8443, and 80 for Let's Encrypt's checks of the IP certificate
gcloud compute firewall-rules describe sigcurl-node-browser >/dev/null 2>&1 ||
  gcloud compute firewall-rules create sigcurl-node-browser --allow tcp:80,tcp:8443 --target-tags sigcurl-node
ip="$(gcloud compute instances describe "$name" --zone "$zone" --format='get(networkInterfaces[0].accessConfigs[0].natIP)')"
# a fresh VM takes a moment before SSH answers
for _ in $(seq 1 30); do ssh -i "$key" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 "ubuntu@$ip" true 2>/dev/null && break; sleep 5; done
exec deploy/remote.sh "ubuntu@$ip" --key "$key" --peers "$peers"
