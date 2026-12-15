"""surge-pqnet demo: the post-quantum Surge vault (pq/vault.py), spent through every leaf
on both curves, plus every spend the rules forbid, checked by the node.

Usage (next to a node mined by pq/miner.py):  python3 -I pq/demo.py WORKDIR [bk511|p521 ...]
       python3 -I pq/demo.py WORKDIR faucet-spk     # print the payout script for the miner
Env: RB_CLI (rbitcoin-cli path), RB_DATADIR, RB_NETWORK (signet).

Local stand-in keys sign here: a bk511 or P-521 key for the TSN's threshold key and four
SHRINCS keys for its parties, all stateless like the cluster's. The demo TSN cluster
signs the same messages with cb-mpc (playground and deploy/tsn/e2e.sh), and the node checks
the same scripts either way.
"""
import json, os, secrets, sys, time
sys.path.insert(0, os.path.dirname(__file__))
from btc import *
import vault as V

WORK = sys.argv[1]; os.makedirs(WORK, exist_ok=True)
cli = Cli(os.environ.get("RB_CLI", "rbitcoin-cli"), os.environ["RB_DATADIR"], os.environ.get("RB_NETWORK", "signet"))
CSV_BLOCKS, FEERATE = 10, 2
KEYS = os.path.join(WORK, "keys.json")

def load_keys():
    if os.path.exists(KEYS): return json.load(open(KEYS))
    k = {"faucet": secrets.randbelow(N - 1) + 1}
    json.dump(k, open(KEYS, "w"), indent=1); os.chmod(KEYS, 0o600)
    return k
K = load_keys()
FAUCET_LEAF = push(xonly(K["faucet"])) + bytes([OP_CHECKSIG])
FAUCET_ROOT, FAUCET_PATHS = build_tree([FAUCET_LEAF])
FAUCET_SPK = p2mr_spk(FAUCET_ROOT)

class Vault:
    """One vault with fresh stand-in keys on `curve`."""
    def __init__(self, curve):
        self.curve = curve
        self.user_sk, self.user_pk = V.shrincs_keygen(4); self.ctr = 0
        self.tsn_sk = V.curve_keygen(curve); self.tsn_pk = V.curve_pub(curve, self.tsn_sk)
        self.parties = [V.shrincs_keygen(1) for _ in range(V.PARTIES)]
        self.L = V.leaves(bytes.fromhex(self.user_pk), self.tsn_pk, [bytes.fromhex(p) for _, p in self.parties], CSV_BLOCKS)
        self.root, self.paths, self.spk = V.tree(self.L)

    def witness(self, leaf, hs, hc, user, tsn, parties, fake):
        sl = V.shr.SHRINCS_SL_SIGNATURE_SIZE
        if fake:
            return V.witness(leaf, b"\x00" * 548 if user else b"", b"\x00" * V.CURVES[self.curve]["sig_len"] if tsn else b"",
                             [b"\x00" * sl if i in parties else b"" for i in range(V.PARTIES)])
        us = b""
        if user:
            us = V.shrincs_sign(hs, self.user_sk, self.ctr); self.ctr += 1
        ts = V.curve_sign(self.curve, hc, self.tsn_sk) if tsn else b""
        ps = [V.shrincs_sign(hs, self.parties[i][0]) if i in parties else b"" for i in range(V.PARTIES)]
        return V.witness(leaf, us, ts, ps)

    def spend(self, funding, leaf, user, tsn, parties, label):
        txid, vout, value = funding
        tx = Tx(vin=[TxIn(bytes.fromhex(txid)[::-1], vout, CSV_BLOCKS if leaf == "exit" else 0xfffffffd)],
                vout=[TxOut(value - 1000, FAUCET_SPK)])
        lh = leaf_hash(self.L[leaf]); spent = [(value, self.spk)]
        def sign(fake):
            hs = sighash_tapscript(tx, 0, spent, lh, V.KV_SHRINCS)
            hc = sighash_tapscript(tx, 0, spent, lh, V.CURVES[self.curve]["key_version"])
            tx.vin[0].witness = self.witness(leaf, hs, hc, user, tsn, parties, fake) + [self.L[leaf], control_block(self.paths[leaf])]
        sign(True); tx.vout[0].value = value - (tx.vsize() * FEERATE + 10)
        t = time.time(); sign(False); took = time.time() - t
        return tx, {"label": label, "curve": self.curve, "leaf": leaf, "vsize": tx.vsize(),
                    "weight": len(tx.ser(False)) * 3 + len(tx.ser()), "witness_bytes": sum(len(x) for x in tx.vin[0].witness),
                    "signatures": [len(x) for x in tx.vin[0].witness[:-2] if x], "leaf_script_bytes": len(self.L[leaf]),
                    "sign_seconds": round(took, 1)}

def faucet_spend(txid, vout, value, out_spk):
    tx = Tx(vin=[TxIn(bytes.fromhex(txid)[::-1], vout)], vout=[TxOut(value - 300, out_spk)])
    h0 = sighash_tapscript(tx, 0, [(value, FAUCET_SPK)], leaf_hash(FAUCET_LEAF), 0x00)
    tx.vin[0].witness = [schnorr_sign(h0, K["faucet"]), FAUCET_LEAF, control_block(FAUCET_PATHS[0])]
    return tx

REGTEST = os.environ.get("RB_NETWORK") == "regtest"
def mine(n=1):
    """Signet: the chain is mined by pq/miner.py, wait for n more blocks. Regtest: make them."""
    if REGTEST: cli("generatetoaddress", str(n), p2mr_address(FAUCET_ROOT, "bcrt")); return
    want = cli("getblockcount") + n
    while cli("getblockcount") < want: time.sleep(1)

def coinbase_utxos():
    tip = cli("getblockcount"); out = []
    for h in range(1, tip - 99):
        cb = cli("getblock", cli("getblockhash", str(h)), "2")["tx"][0]
        for o in cb["vout"]:
            if o["scriptPubKey"]["hex"] == FAUCET_SPK.hex(): out.append((cb["txid"], o["n"], round(o["value"] * 1e8)))
    return out

def accept(tx):
    r = cli("testmempoolaccept", [tx.ser().hex()])[0]
    return r.get("allowed", False), r.get("reject-reason", "")

# (label, leaf, user, tsn, parties): spends the rules must refuse
CHEATS = [
    ("liquidation, TSN classical signature only", "liq", False, True, []),
    ("liquidation, 3 SHRINCS signatures but no classical one", "liq", False, False, [0, 1, 2]),
    ("liquidation, classical + 2 of 4 SHRINCS", "liq", False, True, [0, 1]),
    ("repay without the user", "repay", False, True, [0, 1, 2]),
]

def main():
    if sys.argv[2:] == ["faucet-spk"]:
        print(FAUCET_SPK.hex()); return
    curves = sys.argv[2:] or ["bk511", "p521"]
    if cli("getblockcount") < 101 + 4 * len(curves): mine(101 + 4 * len(curves) - cli("getblockcount"))
    used_path = os.path.join(WORK, "used.json")
    used = set(json.load(open(used_path))) if os.path.exists(used_path) else set()
    pool = [u for u in coinbase_utxos() if f"{u[0]}:{u[1]}" not in used]
    out = {"spends": [], "refused": [], "allowed_cheats": [], "vaults": {}, "csv_blocks": CSV_BLOCKS}

    def fund(v):
        txid, vout, value = pool.pop(0); used.add(f"{txid}:{vout}"); json.dump(sorted(used), open(used_path, "w"))
        tx = faucet_spend(txid, vout, value, v.spk)
        t = cli("sendrawtransaction", tx.ser().hex()); mine(1)
        return t, 0, tx.vout[0].value

    for curve in curves:
        for leaf in V.ORDER:
            v = Vault(curve); f = fund(v)
            if leaf == "exit":
                tx, info = v.spend(f, "exit", True, False, [], "exit before the timelock")
                ok, why = accept(tx); (out["allowed_cheats"] if ok else out["refused"]).append({"case": info["label"], "curve": curve, "reason": why})
                mine(CSV_BLOCKS)
            if leaf in ("liq", "repay"):
                for label, l, u, t, ps in CHEATS:
                    if l != leaf: continue
                    tx, info = v.spend(f, l, u, t, ps, label)
                    ok, why = accept(tx); (out["allowed_cheats"] if ok else out["refused"]).append({"case": label, "curve": curve, "reason": why})
                    print(("ALLOWED " if ok else "refused ") + f"{curve} {label}: {why}", flush=True)
            honest = {"repay": (True, True, [0, 1, 2]), "liq": (False, True, [0, 1, 3]), "exit": (True, False, [])}[leaf]
            tx, info = v.spend(f, leaf, *honest, label=f"{leaf} ({curve})")
            info["txid"] = cli("sendrawtransaction", tx.ser().hex()); mine(1)
            info["vault_address"] = p2mr_address(v.root)
            out["spends"].append(info); print(json.dumps(info), flush=True)
            if leaf == "liq":   # the explorer draws this vault and checks its root against this spend
                out["vaults"][curve] = {"address": info["vault_address"], "spk": v.spk.hex(), "spend_txid": info["txid"],
                                        "leaves": {n: v.L[n].hex() for n in V.ORDER}}

    json.dump(out, open(os.path.join(WORK, "results.json"), "w"), indent=1)
    print("spends:", len(out["spends"]), "refused cheats:", len(out["refused"]), "allowed cheats:", len(out["allowed_cheats"]))
    if out["allowed_cheats"]: sys.exit("a forbidden spend was accepted")

if __name__ == "__main__":
    main()
