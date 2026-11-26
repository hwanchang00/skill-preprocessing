#!/usr/bin/env bash
# Optional (root): stop S2 containers from reaching private networks while they are online for package installs.
# Usage: sudo docker/egress_guard.sh [network-name]      (default spx-net; run after `python tools/pod.py setup`)
# The smoke checks themselves always run with the network detached; this only narrows the install phase.
set -euo pipefail
NET=${1:-spx-net}
SUBNET=$(docker network inspect "$NET" -f '{{(index .IPAM.Config 0).Subnet}}')
for dst in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10; do
  iptables -C DOCKER-USER -s "$SUBNET" -d "$dst" -j DROP 2>/dev/null || iptables -I DOCKER-USER -s "$SUBNET" -d "$dst" -j DROP
done
# DNS of the embedded resolver and the public internet stay reachable. If package indexes are reached through
# an internal mirror or proxy, add an ACCEPT rule for that address above these (iptables -I DOCKER-USER 1 ...).
echo "blocked private ranges for $NET ($SUBNET)"; iptables -S DOCKER-USER | grep -- "$SUBNET" || true
