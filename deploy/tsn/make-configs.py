#!/usr/bin/env python3
"""Writes config/partyN.json for the pqnet TSN cluster.

  make-configs.py                      first boot, for key generation: create_loan disabled
  make-configs.py --loan-pubkey HEX    after key generation: the cluster's Schnorr key is the loan key
  ... --tsn-keys bk511=HEX,p521=HEX    the threshold keys pqnet vaults are built on (keygen with schnorr_curve)

The four parties' SHRINCS public keys come from shrincs-pubkeys.txt (one per line, party
order), written by shrincs-keys.sh. Each party's secret key stays in its own data volume.

Paths are absolute: the signer resolves relative TLS paths against the certs folder.
No secrets in these files: share encryption uses a local key file the signer
creates inside each party's data volume.
"""
import json, os, sys

N, NUMS = 4, "6a1bac977b8af761b330d1473dba1e5cfc75b3256a1ae900b78a369e175423f2"  # sha256("SURGE-NUMS")
ESPLORA = "https://esplora.pqnet.internal:3443"   # surge-pqnet Esplora, read-only, TLS from the demo CA (esplora-tls.caddy)
arg = lambda k: sys.argv[sys.argv.index(k) + 1] if k in sys.argv else None
loan = arg("--loan-pubkey")
tsn_keys = dict(kv.split("=", 1) for kv in arg("--tsn-keys").split(",")) if arg("--tsn-keys") else {}
party_keys = [l.strip() for l in open("shrincs-pubkeys.txt") if l.strip()] if os.path.exists("shrincs-pubkeys.txt") else []
assert len(party_keys) in (0, N), "shrincs-pubkeys.txt needs one key per party"
os.makedirs("config", exist_ok=True)
for i in range(N):
    c = {
        "self_cert": f"/app/certs/party{i}.crt", "self_key": f"/app/certs/party{i}.key",
        "parties": [{"index": j, "address": f"172.20.0.1{j}:9000", "expected_cn": f"party-{j}.mpc.cluster.local",
                     "api_url": f"https://172.20.0.1{j}:8443"} for j in range(N)],
        "cluster": {"leader_party_index": 0, "enable_coordinator": True, "version": 1, "version_comment": "surge-pqnet demo TSN",
                    # Every party pulls the roster from the leader; without it the health check stays degraded and keygen is refused.
                    "membership": {"leader_api_url": "https://172.20.0.10:8443"},
                    "require_config_consensus": True, "config_consensus_mode": "enforce"},
        "tls": {"enabled": True, "https_addr": ":8443", "cert_path": f"/app/certs/party{i}.crt", "key_path": f"/app/certs/party{i}.key",
                "client_ca_path": "/app/certs/ca.crt"},
        "key_share_encryption": {"enabled": True, "provider": "local", "local": {"key_file_path": "/app/data/kms.key"}},
        "bitcoin": {"esplora_url": ESPLORA, "is_testnet": True, "min_confirmations": 1, "validation_timeout_seconds": 20},
        "tx_validation": ({"create_loan": {"loan_pubkey": loan, "nums_point": NUMS}} if loan else {"create_loan_disabled": True}),
        "pqnet": {"enabled": True, "esplora_url": ESPLORA, "tsn_keys": tsn_keys, "party_shrincs_keys": party_keys,
                  "shrincs_key_file": "/app/data/shrincs.key" if party_keys else "", "shrincs_tool": "/usr/local/bin/pqnet-shrincs"},
    }
    with open(f"config/party{i}.json", "w") as f: json.dump(c, f, indent=1)

# chain-config.json: only the Base Sepolia demo contracts (deploy/base-sepolia/addresses.json).
# Without the file the signer falls back to built-in networks; with no addresses it enables none,
# and every EVM request is refused.
nets = []
if os.path.exists("addresses.json"):
    a = json.load(open("addresses.json"))
    row = lambda name, typ, addr, **kw: {"name": name, "address": addr, "network": "testnet", "type": typ, "enabled": True, **kw}
    nets = [{"chain_id": a["chain_id"], "name": "base-sepolia", "display_name": "Base Sepolia", "rpc_urls": ["https://sepolia.base.org"],
             "explorer": "https://sepolia.basescan.org", "native": "ETH", "enabled": True,
             "contracts": [row("VaultManager", "vault", a["vault_manager"]), row("LiquidityPool", "liquidity_pool", a["liquidity_pool"]),
                           row("PositionNFT", "nft", a["position_nft"], deployed_block=a["deployed_block"]),
                           row("Oracle", "oracle", a["oracle"]), row("AuctionHouse", "auction_house", a["auction_house"])]}]
with open("config/chain-config.json", "w") as f: json.dump({"networks": nets}, f, indent=1)
print("chain-config:", "Base Sepolia demo contracts" if nets else "no networks")
print("wrote", N, "configs,", "loan key set" if loan else "create_loan disabled (key generation)",
      "| pqnet curves:", ",".join(sorted(tsn_keys)) or "none", "| party SHRINCS keys:", len(party_keys))
