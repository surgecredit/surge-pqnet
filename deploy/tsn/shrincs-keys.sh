#!/bin/bash
# Run as root on the box, once, after the image is built: gives each party its own SHRINCS
# key inside its own data volume (pqnet-shrincs refuses to overwrite one) and writes the
# four public keys, in party order, to /opt/pqnet-tsn/shrincs-pubkeys.txt.
set -euo pipefail
: "${SIGNER_TAG:?set SIGNER_TAG}"
cd /opt/pqnet-tsn
out=$(mktemp)
for i in 0 1 2 3; do
  run() { docker compose -p pqnet-tsn run --rm --no-deps --entrypoint /usr/local/bin/pqnet-shrincs "party$i" "$@"; }
  if ! run pubkey /app/data/shrincs.key >/dev/null 2>&1; then run keygen /app/data/shrincs.key >/dev/null; fi
  pk=$(run pubkey /app/data/shrincs.key | tr -d '\r\n')
  [[ $pk =~ ^[0-9a-f]{96}$ ]] || { echo "party $i: bad public key '$pk'"; exit 1; }
  echo "$pk" >> "$out"; echo "party $i: $pk"
done
install -m 644 "$out" shrincs-pubkeys.txt; rm -f "$out"
