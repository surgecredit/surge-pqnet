#!/bin/bash
# Run as root, once: moves Caddy from Ubuntu's package (2.6.2, 2022) to Caddy's own apt
# repository (cloudsmith), the source caddyserver.com/docs/install names. Same package name,
# so /etc/caddy/Caddyfile, the systemd unit and the certificates in /var/lib/caddy stay.
set -euo pipefail
FPR=65760C51EDEA2017CEA2CA15155B6D79CA56EA34   # Caddy's release signing key
K=/usr/share/keyrings/caddy-stable-archive-keyring.gpg
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
curl -fsSL https://dl.cloudsmith.io/public/caddy/stable/gpg.key -o "$tmp"
got=$(gpg --show-keys --with-colons "$tmp" | awk -F: '/^fpr/ {print $10; exit}')
[ "$got" = "$FPR" ] || { echo "caddy key fingerprint $got, expected $FPR"; exit 1; }
gpg --dearmor < "$tmp" > "$K.new" && mv "$K.new" "$K" && chmod 644 "$K"
echo "deb [signed-by=$K] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main" > /etc/apt/sources.list.d/caddy-stable.list
apt-get update -qq -o Dir::Etc::sourcelist=sources.list.d/caddy-stable.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o Dpkg::Options::=--force-confold caddy
caddy version
