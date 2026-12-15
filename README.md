# surge-pqnet

A Surge-shaped Bitcoin vault as a P2MR output (BIP 360 draft) with SHRINCS
post-quantum signatures (bip-checkshrincs draft), spent through every leaf on
a public custom signet.

Experiment only. P2MR and OP_CHECKSHRINCS are drafts and exist on no public
network. The node is a fork of rbitcoin (`punithbm/rbitcoin`, branch
`surge/pqnet-signet`) that runs the drafts on a custom signet.

## Try it

- Vault playground: http://3.7.91.89/vault.html (open a vault, try to cheat, close it)
- Explorer with the vault inspector and spend proofs: http://3.7.91.89/
- Mempool-style explorer: http://3.7.91.89/mempool/signet/ ([rbitcoin.space](https://github.com/smolcars/rbitcoin-space)
  with P2MR labels and tags, `punithbm/rbitcoin-space` branch `surge/pqnet-p2mr`)
- Test coins: http://3.7.91.89/#/faucet

What runs live: the node and a block-signing miner; a 4-party cb-mpc signer cluster (the
production signer code, a fresh demo key) that re-checks each vault on chain before it
co-signs the Schnorr leaves; Surge's loan contracts on Base Sepolia, administered by that
cluster (`deploy/base-sepolia`). The SHRINCS keys of the post-quantum leaves are held by the
playground, not by the signer parties.

Not related to SHRINCSnet. That network runs the Bitcoin Core proposal's encoding (leaf
version 0xc2, SHRINCS keys through OP_CHECKSIG); this one runs rbitcoin's draft opcodes
(leaf version 0xc0, OP_CHECKSHRINCS at 0xd2 to 0xd4). Same idea, different bytes.

## The vault

The demo vault has a user side (one key, or 2-of-3 in the reference run) and
separate TSN keys for repay and liquidation. P2MR has no key path, so there is
no internal key and no NUMS point.

| Leaf | Script | Signed by |
|---|---|---|
| repay_mpc | 2-of-3 user SHRINCS, then TSN repay Schnorr key | two users + TSN quorum |
| repay_pq | 2-of-3 user SHRINCS, then 3-of-4 repay-party SHRINCS | two users + three parties |
| liq_mpc | TSN liquidation Schnorr key | TSN quorum |
| liq_pq | 3-of-4 liquidation-party SHRINCS | three parties |
| exit | CSV timelock, then 2-of-3 user SHRINCS | two users |

The Schnorr keys stand in for the cb-mpc Lin24 quorum keys: both sign the
same BIP342 message, so the on-chain result is identical.

The playground (`pq/playground.py`) makes vaults with one user SHRINCS key, as
Surge vaults are today: `<key> CHECKSHRINCSVERIFY` in the repay leaves and
`<key> CHECKSHRINCS` after the timelock in exit. Its Schnorr leaves use the demo
TSN's cb-mpc key and are signed by that cluster (`deploy/tsn`). Playground vaults
made before 11 Dec 2026 and the reference run below keep 2-of-3.

`pq/demo.py` funds one vault per leaf, spends it, and checks that a
2-of-4 liquidation, a 1-of-3 user repay and an early exit are refused. Vendored references are
pinned in `vendor/*/PINNED`.

## P-521 Schnorr leaves (regtest so far)

The Schnorr leaves above are BIP-340 on secp256k1 today. This demo is moving
them to Schnorr on the larger P-521 curve, paired with SHRINCS, as the Core
P2MR proposal does. P-521 is still elliptic-curve cryptography: more margin
than secp256k1, not post-quantum on its own; SHRINCS is the post-quantum half.

rbitcoin branch `surge/pqnet-signet` adds `OP_CHECKSIGP521`,
`OP_CHECKSIGP521VERIFY` and `OP_CHECKSIGP521ADD` (`0xd5` to `0xd7`): from height 1
on regtest and from height 10,000 on this signet, so blocks already on the chain
keep validating as they did. The proposal has not fixed an encoding, so this one is ours:
BIP-340 carried over to P-521 with SHA-512, 66-byte x-only keys, 132-byte
signatures, `key_version` 4 in the BIP342 message.

| Leaf | Script |
|---|---|
| repay_p521 | user SHRINCS, then TSN P-521 key |
| liq_p521 | TSN P-521 key |
| ecc_hybrid | TSN P-521 key, then TSN secp256k1 key |

`pq/p521.py` signs and verifies; `pq/demo_p521.py` spends each leaf on a local
regtest node and checks that a wrong-version message, a flipped bit, a short
signature, another key, a secp256k1 signature and a missing half are refused.
cb-mpc signs the same encoding from a 3-of-4 threshold key (variant
`P521Schnorr`, surgecredit/cb-mpc `surge/schnorr-p521`); the node checks those
signatures as fixed test vectors. The live signet and its signer cluster do not
run any of this yet.

```bash
RB_CLI=.../rbitcoin-cli RB_DATADIR=<regtest datadir> python3 -I pq/demo_p521.py /tmp/p521
```

## The chain

Custom signet, 1 minute blocks, every block signed by one ECDSA key (`pq/miner.py`).
P2MR and OP_CHECKSHRINCS are active from height 1.

Challenge (BIP325, 1-of-1 bare multisig):

```
512103170d73fe2651fb28ca52cb8251c979da3e72cd7afce3993c36474159a8e8ac1451ae
```

Run your own node and check every block and spend yourself:

```bash
git clone -b surge/pqnet-signet https://github.com/punithbm/rbitcoin && cd rbitcoin
cargo build --release -p rbitcoin-node -p rbitcoin-cli
./target/release/rbitcoin-node --datadir ./pqnet --network signet \
  --signet-challenge 512103170d73fe2651fb28ca52cb8251c979da3e72cd7afce3993c36474159a8e8ac1451ae \
  --signet-block-time 60 --no-seeds --connect 3.7.91.89:38333 --rpc
```

`web/index.html` is the explorer: a static page over the node's Esplora API.

## Wallet

`pq/wallet.py` is a command-line wallet for this chain. Python 3 only, no packages.

```bash
git clone https://github.com/punithbm/surge-pqnet && cd surge-pqnet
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
