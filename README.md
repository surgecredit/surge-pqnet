# Surge Quantum Vault

Live at https://quantum.surge.dev. A post-quantum version of the Surge credit-line vault: one P2MR output (BIP 360 draft)
per credit line, where every way out needs a SHRINCS post-quantum signature
(bip-checkshrincs draft), running on a public custom signet with a live signer cluster.

Experiment only. P2MR, OP_CHECKSHRINCS, the bk curves (bip-bk-tapscript) and Tripwire are
drafts, not active on Bitcoin mainnet or the shared test networks, only on test chains like this one. P-521 in tapscript is our own encoding.
The node is a fork of rbitcoin (`surgecredit/rbitcoin`, branch `surge/pqnet-v2`, on top of
rbitcoin's open Tripwire and bk-curve work).

## Try it

- How it works, in plain words: https://quantum.surge.dev/quantum.html
- Vault playground: https://quantum.surge.dev/vault.html (open a vault, try to cheat, close it)
- Explorer with the vault inspector and spend proofs: https://quantum.surge.dev/
- Mempool-style explorer: https://quantum.surge.dev/mempool/signet/ ([rbitcoin.space](https://github.com/smolcars/rbitcoin-space)
  with P2MR labels and tags, `surgecredit/rbitcoin-space` branch `surge/pqnet-p2mr`)
- Test coins: https://quantum.surge.dev/#/faucet

What runs live: the node and a block-signing miner, and a 4-party cb-mpc signer cluster
running Surge's signer code (surgecredit/surge-signer `feat/pqnet-v2`) with fresh demo keys.
Each party re-checks a vault spend against the chain before it signs, both for the shared
threshold signature and for its own SHRINCS signature. Surge's credit contracts on Base
Sepolia are administered by that cluster (`deploy/base-sepolia`).

## The rule

Every way out of a vault needs a post-quantum signature. A classical signature may be
required alongside it and never replaces it. A threshold key is still one public key, it
is revealed by its first spend, and it covers many vaults, so a path that a classical key
can open alone is only as strong as that one key.

## The vault

| Leaf | Script | Signed by |
|---|---|---|
| repay | user SHRINCS `CHECKSHRINCSVERIFY`, TSN curve key `CHECKSIGVERIFY`, 3-of-4 party SHRINCS | user + TSN (both halves) |
| liq | TSN curve key `CHECKSIGVERIFY`, 3-of-4 party SHRINCS | TSN (both halves) |
| exit | CSV timelock, user SHRINCS | user |

Tree `((repay, liq), exit)`. P2MR has no key path, so there is no internal key and no
NUMS point. The TSN curve key is one threshold key, generated and used by cb-mpc, on the
curve the vault picks:

| Curve | Key | Signature | In OP_CHECKSIG | Source |
|---|---|---|---|---|
| bk511 (default) | 64 B | 128 B | key_version 2, by key length | bip-bk-curves, bip-bk-schnorr, bip-bk-tapscript drafts |
| P-521 | 66 B | 132 B | key_version 4, by key length | ours: BIP340 carried to P-521 with SHA-512 |

The four party SHRINCS keys are one per signer party; each party holds its own and signs
stateless (5,777 B), because a key on a server that can be restored from a backup has no
safe counter. cb-mpc signs both curves as Lin24 threshold Schnorr (surgecredit/cb-mpc
`surge/schnorr-bk511`); its bk511 signatures pass the BIP's test vectors and the node's
verifier. The user's SHRINCS key signs stateful (548 B and up) by default.

Measured on regtest with this code (stateful user signature, stateless TSN):

| Spend | bk511 | P-521 |
|---|---|---|
| repay | 4,697 vB | 4,699 vB |
| liq | 4,547 vB | 4,548 vB |
| exit | 259 vB | 259 vB |

For comparison, today's secp256k1-only liquidation leaf is about 145 vB.

`pq/vault.py` builds the leaves (the signer rebuilds the same bytes, tested against
fixed vectors). `pq/demo.py` spends every leaf on both curves and checks that the node
refuses: the TSN's classical signature alone, the SHRINCS signatures without the
classical one, 2 of 4 party signatures, a repay without the user, and an exit before the
timelock.

```bash
RB_CLI=.../rbitcoin-cli RB_DATADIR=<regtest datadir> RB_NETWORK=regtest python3 -I pq/demo.py /tmp/pq
```

The node runs regtest with `--test-activation-height p2mr@1 --test-activation-height bkcurves@1
--test-activation-height tripwire@1`. Vendored references are pinned in `vendor/*/PINNED`.

## The chain

Custom signet, 1 minute blocks, every block signed by one ECDSA key (`pq/miner.py`).
P2MR, SHRINCS, the bk curves and P-521 keys, and Tripwire are active from height 1. Started
fresh on 2026-12-15 for this vault; the earlier chain used an older SHRINCS key format.

Challenge (BIP325, 1-of-1 bare multisig):

```
512103170d73fe2651fb28ca52cb8251c979da3e72cd7afce3993c36474159a8e8ac1451ae
```

Run your own node and check every block and spend yourself:

```bash
git clone -b surge/pqnet-v2 https://github.com/surgecredit/rbitcoin && cd rbitcoin
cargo build --release -p rbitcoin-node -p rbitcoin-cli
./target/release/rbitcoin-node --datadir ./pqnet --network signet \
  --signet-challenge 512103170d73fe2651fb28ca52cb8251c979da3e72cd7afce3993c36474159a8e8ac1451ae \
  --signet-block-time 60 --no-seeds --connect 3.7.91.89:38333 --rpc \
  --test-activation-height p2mr@1 --test-activation-height bkcurves@1 --test-activation-height tripwire@1
```

`web/index.html` is the explorer: a static page over the node's Esplora API.

## Wallet

`pq/wallet.py` is a command-line wallet for this chain. Python 3 only, no packages.

```bash
git clone https://github.com/surgecredit/surge-pqnet && cd surge-pqnet
python3 -I pq/wallet.py init          # keys in ~/.pqnet-wallet.json
python3 -I pq/wallet.py faucet        # 0.01 tBTC, confirms in about a minute
python3 -I pq/wallet.py balance
python3 -I pq/wallet.py send <tb1 address> 0.1               # SHRINCS leaf
python3 -I pq/wallet.py send <tb1 address> 0.1 --schnorr     # Schnorr leaf
python3 -I pq/wallet.py lock 0.5 --blocks 10                 # 2-of-3 SHRINCS vault
python3 -I pq/wallet.py locks
python3 -I pq/wallet.py unlock <txid>:0                      # 2-of-3 path, any time
python3 -I pq/wallet.py unlock <txid>:0 --recovery           # one key, after 10 blocks
```

Each key signs 32 small stateful signatures, then falls back to 5,777-byte
stateless ones. The counter lives in the wallet file: never restore an old copy
of it and keep signing, or a one-time key gets used twice.
