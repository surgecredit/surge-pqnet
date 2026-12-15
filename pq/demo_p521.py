"""P-521 Schnorr leaves on a local regtest rbitcoin (branch surge/pqnet-p521).

Usage:  RB_CLI=... RB_DATADIR=... python3 -I pq/demo_p521.py WORKDIR

The TSN key is a P-521 x-only key (pq/p521.py). Today one local key stands in for
the quorum; a cb-mpc P-521 signature drops in the same way, it signs the same
BIP342 message with key_version 4.

Leaves:
  repay_p521   <user SHRINCS> CHECKSHRINCSVERIFY <tsn P-521> CHECKSIGP521
  liq_p521     <tsn P-521> CHECKSIGP521
  ecc_hybrid   <tsn P-521> CHECKSIGP521VERIFY <tsn secp256k1> CHECKSIG
"""
import importlib.util, json, os, secrets, sys, time
sys.path.insert(0, os.path.dirname(__file__))
from btc import *
import p521

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("shrincs", os.path.join(HERE, "..", "vendor", "shrincs", "shrincs.py"))
shr = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(shr)

OP_CHECKSIGP521, OP_CHECKSIGP521VERIFY, OP_CHECKSIGP521ADD = 0xd5, 0xd6, 0xd7
P521_KEY_VERSION = 0x04
CTX = b"bitcoin/tapscript"
FEERATE = 2
WORK = sys.argv[1]; os.makedirs(WORK, exist_ok=True)
cli = Cli(os.environ["RB_CLI"], os.environ["RB_DATADIR"], network="regtest")

KEYS = os.path.join(WORK, "keys.json")
def load_keys():
    if os.path.exists(KEYS): return json.load(open(KEYS))
    sk, pk = shr.shrincs_keygen(secrets.token_bytes(48), bytes([shr.FXMSS_SHAPE_UNBALANCED, 16]))
    k = {"faucet": secrets.randbelow(N - 1) + 1, "tsn_secp": secrets.randbelow(N - 1) + 1,
         "tsn_p521": p521.keygen(), "user": {"sk": sk.hex(), "pk": pk.hex(), "ctr": 0}}
    json.dump(k, open(KEYS, "w"), indent=1); os.chmod(KEYS, 0o600)
    return k
K = load_keys()
TSN_P521 = p521.xonly(K["tsn_p521"])

def user_sig(msg):
    e = K["user"]; ctr = e["ctr"]; e["ctr"] = ctr + 1
    json.dump(K, open(KEYS, "w"), indent=1)                     # counter saved before signing
    sig = shr.shrincs_sign(msg, CTX, bytes.fromhex(e["sk"]), ctr, None)
    assert shr.shrincs_verify(msg, sig, CTX, bytes.fromhex(e["pk"]))
    return sig

LEAVES = [
    ("repay_p521", push(shrincs_key(bytes.fromhex(K["user"]["pk"]))) + bytes([OP_CHECKSHRINCSVERIFY])
                   + push(TSN_P521) + bytes([OP_CHECKSIGP521])),
    ("liq_p521",   push(TSN_P521) + bytes([OP_CHECKSIGP521])),
    ("ecc_hybrid", push(TSN_P521) + bytes([OP_CHECKSIGP521VERIFY]) + push(xonly(K["tsn_secp"])) + bytes([OP_CHECKSIG])),
]
VAULT_ROOT, VAULT_PATHS = build_tree([s for _, s in LEAVES])
VAULT_SPK = p2mr_spk(VAULT_ROOT)
FAUCET_LEAF = push(xonly(K["faucet"])) + bytes([OP_CHECKSIG])
FAUCET_ROOT, FAUCET_PATHS = build_tree([FAUCET_LEAF])
FAUCET_SPK = p2mr_spk(FAUCET_ROOT)

# witness builders get the three sighashes {key_version: hash}; the stack is consumed top-down
def w_repay(h): return [p521.sign(h[4], K["tsn_p521"]), user_sig(h[3])]
def w_liq(h): return [p521.sign(h[4], K["tsn_p521"])]
def w_hybrid(h): return [schnorr_sign(h[0], K["tsn_secp"]), p521.sign(h[4], K["tsn_p521"])]
def w_faucet(h): return [schnorr_sign(h[0], K["faucet"])]
WITNESS = {"repay_p521": w_repay, "liq_p521": w_liq, "ecc_hybrid": w_hybrid}

def build(prev_txid, prev_vout, prev_value, prev_spk, script, path, witness_fn, out_spk, fee=3000):
    tx = Tx(vin=[TxIn(bytes.fromhex(prev_txid)[::-1], prev_vout, 0xfffffffd)], vout=[TxOut(prev_value - fee, out_spk)])
    lh = leaf_hash(script); spent = [(prev_value, prev_spk)]
    h = {v: sighash_tapscript(tx, 0, spent, lh, v) for v in (0, 3, P521_KEY_VERSION)}
    tx.vin[0].witness = witness_fn(h) + [script, control_block(path)]
    return tx

def accept(tx):
    r = cli("testmempoolaccept", [tx.ser().hex()])[0]
    return r.get("allowed", False), r.get("reject-reason", "")

def main():
    faucet_addr = p2mr_address(FAUCET_ROOT, hrp="bcrt")
    if cli("getblockcount") < 110:
        cli("generatetoaddress", str(110 - cli("getblockcount")), faucet_addr)
    tip = cli("getblockcount"); pool = []
    for hgt in range(1, tip - 99):
        cb = cli("getblock", cli("getblockhash", str(hgt)), "2")["tx"][0]
        for o in cb["vout"]:
            if o["scriptPubKey"]["hex"] == FAUCET_SPK.hex(): pool.append((cb["txid"], o["n"], round(o["value"] * 1e8)))
    spent_utxos = set(cli("getrawmempool"))
    results = {"vault_spk": VAULT_SPK.hex(), "tsn_p521_xonly": TSN_P521.hex(), "spends": [], "negative": []}

    for i, (name, script) in enumerate(LEAVES):
        txid, vout, value = pool.pop(0)
        fund = build(txid, vout, value, FAUCET_SPK, FAUCET_LEAF, FAUCET_PATHS[0], w_faucet, VAULT_SPK)
        ftxid = cli("sendrawtransaction", fund.ser().hex()); cli("generatetoaddress", "1", faucet_addr)
        fv = fund.vout[0].value

        def neg(case, fn):
            ok, why = accept(build(ftxid, 0, fv, VAULT_SPK, script, VAULT_PATHS[i], fn, FAUCET_SPK))
            results["negative"].append({"leaf": name, "case": case, "allowed": ok, "reason": why})
        if name == "liq_p521":
            neg("P-521 signature over the BIP340 message (key_version 0)", lambda h: [p521.sign(h[0], K["tsn_p521"])])
            neg("one bit flipped in s", lambda h: [(lambda s: s[:-1] + bytes([s[-1] ^ 1]))(p521.sign(h[4], K["tsn_p521"]))])
            neg("131-byte signature", lambda h: [p521.sign(h[4], K["tsn_p521"])[:-1]])
            neg("signed by another P-521 key", lambda h: [p521.sign(h[4], p521.keygen())])
            neg("secp256k1 BIP340 signature in the P-521 slot", lambda h: [schnorr_sign(h[4], K["tsn_secp"])])
        if name == "repay_p521":
            neg("TSN P-521 only, no user signature", lambda h: [p521.sign(h[4], K["tsn_p521"]), b""])
        if name == "ecc_hybrid":
            neg("secp256k1 half only", lambda h: [schnorr_sign(h[0], K["tsn_secp"]), b""])

        t = time.time()
        tx = build(ftxid, 0, fv, VAULT_SPK, script, VAULT_PATHS[i], WITNESS[name], FAUCET_SPK)
        took = time.time() - t
        stxid = cli("sendrawtransaction", tx.ser().hex()); cli("generatetoaddress", "1", faucet_addr)
        conf = cli("getrawtransaction", stxid, "true").get("confirmations", 0)
        info = {"leaf": name, "txid": stxid, "vsize": tx.vsize(), "witness_bytes": sum(len(x) for x in tx.vin[0].witness),
                "witness_items": [len(x) for x in tx.vin[0].witness], "confirmations": conf, "sign_seconds": round(took, 2)}
        results["spends"].append(info); print(json.dumps(info), flush=True)

    json.dump(results, open(os.path.join(WORK, "results-p521.json"), "w"), indent=1)
    print(json.dumps(results["negative"], indent=1))

if __name__ == "__main__":
    main()
