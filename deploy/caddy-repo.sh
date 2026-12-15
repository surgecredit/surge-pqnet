#!/bin/bash
# Run as root: moves (or keeps) Caddy from Ubuntu's package (2.6.2, 2022) to Caddy's own apt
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
GNUPGHOME=$G gpg -q --export --export-options export-minimal "$FPR" > "$K.new"
# The fingerprint must be the exported key's primary, not a subkey hung under some other key.
prim=$(gpg --show-keys --with-colons "$K.new" 2>/dev/null | awk -F: '$1=="pub"{p=1;next} p&&$1=="fpr"{print $10; exit}')
npub=$(gpg --show-keys --with-colons "$K.new" 2>/dev/null | grep -c '^pub' || true)
[ "$npub" = 1 ] && [ "$prim" = "$FPR" ] || { echo "exported key primary $prim ($npub keys), expected $FPR"; rm -f "$K.new"; exit 1; }
mv "$K.new" "$K" && chmod 644 "$K"
echo "deb [signed-by=$K] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main" > /etc/apt/sources.list.d/caddy-stable.list
apt-get update -qq -o Dir::Etc::sourcelist=sources.list.d/caddy-stable.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
# Check the live Caddyfile against the new binary before the package swaps it in (the
# package restarts Caddy, and a config the new version rejects would take the sites down).
X=$G/deb; mkdir -p "$X"; (cd "$X" && apt-get download -qq caddy && dpkg-deb -x caddy_*.deb root)
"$X/root/usr/bin/caddy" version
"$X/root/usr/bin/caddy" validate --config /etc/caddy/Caddyfile --adapter caddyfile
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o Dpkg::Options::=--force-confold caddy
caddy version; systemctl is-active caddy
