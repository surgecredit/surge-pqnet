# Demo TSN on the pqnet box

Four cb-mpc signer parties (3-of-4) in Docker, built from surge-signer `feat/pqnet-v2` plus
`Dockerfile.pqnet` (adds `pqnet-shrincs`). Own key generation; nothing is shared with the
testnet or mainnet clusters. For a pqnet vault spend the cluster signs twice: the threshold
key on the vault's curve (bk511 or P-521) through signgen, and each party's own SHRINCS key
through `POST /api/v1/pqnet/shrincs-sign` on that party (ports 18080 to 18083, box only).
Both run the same checks against the pqnet chain first. It also signs Base Sepolia admin
calls with its ECDSA key (`set-auction-house.py`).

## Why the internal TLS

The signer refuses a plain-HTTP Esplora URL at config load. The parties reach the pqnet Esplora
at `https://esplora.pqnet.internal:3443`: Caddy on the host, read-only, with a cert from the demo
CA. The name maps to the host gateway in each container and the demo CA is trusted through
`SSL_CERT_DIR` on top of the system roots. Port 3443 is not open in the security group.
With a public domain later, point both Esplora URLs at `https://<domain>/api` instead.

## Steps (root on the box)

1. `bash deploy/install.sh <sha>` for the surge-pqnet commit.
2. Image: `cd /opt/pqnet-signer && git fetch origin feat/pqnet-v2 && git checkout --detach <sha> && git submodule update --init`,
   then `docker build -t pqnet-signer:base-<short> -f signer/cmd/ecdsa-mpc-api/deploy/Dockerfile .` and
   `docker build -t pqnet-signer:<short> --build-arg BASE=pqnet-signer:base-<short> -f /opt/pqnet-deploy/deploy/tsn/Dockerfile.pqnet .`
3. `bash /opt/pqnet-deploy/deploy/tsn/setup.sh --loan-pubkey <existing loan key>` (first time: no argument,
   key generation mode). It prints `esplora tls ok`.
4. `SIGNER_TAG=<short> bash /opt/pqnet-tsn/shrincs-keys.sh`: one SHRINCS key per party, in its own data volume
   (refuses to overwrite), public keys to `/opt/pqnet-tsn/shrincs-pubkeys.txt`.
5. `cd /opt/pqnet-tsn && SIGNER_TAG=<short> docker compose -p pqnet-tsn up -d --force-recreate`
6. Key generation through the leader on `127.0.0.1:18080`, once per curve:
   `POST /api/v1/keygen {"keyid":"pqnet-bk511","sessionid":"kg-bk511","schnorr_curve":"bk511"}`, then poll
   `GET /api/v1/keygen/status?keyid=pqnet-bk511&sessionid=kg-bk511` and keep `public_key_eddsa` (64 bytes).
   Same with `pqnet-p521` and `p521` (66 bytes).
7. `bash /opt/pqnet-deploy/deploy/tsn/setup.sh --loan-pubkey <loan key> --tsn-keys bk511=<hex>,p521=<hex>`, then step 5 again.
8. `python3 /opt/pqnet-tsn/playground-config.py bk511=pqnet-bk511:<hex> p521=pqnet-p521:<hex>` writes
   `/etc/pqnet/tsn.json`; `systemctl restart pqnet-playground`. New vaults now use the cluster.
9. Check: `bash /opt/pqnet-deploy/deploy/tsn/e2e.sh` opens a vault per curve and leaf, tries every cheat (all must be
   refused) and closes the vaults through liq and repay with cluster signatures. It ends with `e2e ok`.

Configs need `cluster.membership.leader_api_url` (the parties pull the roster from the leader;
without it health stays degraded and keygen is refused) and `SIGNER_ALLOW_LOCAL_KMS=1` (the share
wrapping key sits in each party's data volume: demo only). The periodic membership re-register
logs a 403 every few seconds; signing is not affected.

The leader API has no auth here (no Supabase JWT configured) and listens on 127.0.0.1 only.
That is acceptable only because nothing outside the box can reach it.
