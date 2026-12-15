#!/bin/bash
# Run as root, once: moves Caddy from Ubuntu's package (2.6.2, 2022) to Caddy's own apt
# repository (cloudsmith), the source caddyserver.com/docs/install names. Same package name,
# so /etc/caddy/Caddyfile, the systemd unit and the certificates in /var/lib/caddy stay.
set -euo pipefail
FPR=65760C51EDEA2017CEA2CA15155B6D79CA56EA34   # Caddy's release signing key
K=/usr/share/keyrings/caddy-stable-archive-keyring.gpg
G=$(mktemp -d); trap 'rm -rf "$G"' EXIT   # throwaway GNUPGHOME, never root's keyring
curl -fsSL https://dl.cloudsmith.io/public/caddy/stable/gpg.key -o "$G/key.asc"
n=$(gpg --show-keys --with-colons "$G/key.asc" | grep -c '^pub')
[ "$n" = 1 ] || { echo "caddy key file holds $n primary keys, expected 1"; exit 1; }
# Import, then export only the pinned fingerprint: nothing else in the file can reach the keyring.
GNUPGHOME=$G gpg -q --import "$G/key.asc"
GNUPGHOME=$G gpg -q --export "$FPR" > "$K.new"
[ -s "$K.new" ] || { echo "pinned key $FPR not in the downloaded file"; rm -f "$K.new"; exit 1; }
mv "$K.new" "$K" && chmod 644 "$K"
echo "deb [signed-by=$K] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main" > /etc/apt/sources.list.d/caddy-stable.list
apt-get update -qq -o Dir::Etc::sourcelist=sources.list.d/caddy-stable.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o Dpkg::Options::=--force-confold caddy
caddy version
