#!/bin/bash
# Run as root on the box after deploy/install.sh: certs, Caddy TLS site, configs.
#   setup.sh                      key generation mode (create_loan disabled)
#   setup.sh --loan-pubkey HEX [--tsn-keys bk511=HEX,p521=HEX]    after key generation
# Arguments go to make-configs.py. Run shrincs-keys.sh before the --tsn-keys step.
set -eu
T=/opt/pqnet-tsn; S=/opt/pqnet-deploy/deploy/tsn
install -d -m 750 $T
install -m 644 $S/docker-compose.yml $S/esplora-tls.caddy $T/
install -m 755 $S/gen-certs.sh $S/make-configs.py $S/shrincs-keys.sh $S/playground-config.py $T/
install -m 644 $S/../base-sepolia/addresses.json $T/
cd $T && bash gen-certs.sh && python3 make-configs.py "$@"
install -d -o root -g caddy -m 750 /etc/caddy/pqnet-tls
install -o root -g caddy -m 640 esplora/esplora.crt esplora/esplora.key /etc/caddy/pqnet-tls/
install -m 644 esplora-tls.caddy /etc/caddy/tsn-esplora.caddy
systemctl restart caddy
curl -fsS --cacert trust/pqnet-ca.crt --resolve esplora.pqnet.internal:3443:127.0.0.1 https://esplora.pqnet.internal:3443/blocks/tip/height >/dev/null && echo "esplora tls ok"
