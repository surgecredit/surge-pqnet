"""The post-quantum Surge vault: three P2MR leaves, a SHRINCS signature on every one.

    repay  <user SHRINCS> CHECKSHRINCSVERIFY
           <TSN curve key> CHECKSIGVERIFY <s1> CHECKSHRINCS <s2> <s3> <s4> CHECKSHRINCSADD x3 3 NUMEQUAL
    liq    <TSN curve key> CHECKSIGVERIFY <s1> CHECKSHRINCS ... 3 NUMEQUAL
    exit   <n> CSV DROP <user SHRINCS> CHECKSHRINCS

The rule: every path needs a post-quantum signature. The TSN's classical key (bk511 or
P-521, chosen per vault) is required alongside its parties' SHRINCS keys, never instead.
s1..s4 are the four TSN parties' own SHRINCS keys, 3 of 4 must sign.

Tree: ((repay, liq), exit), the shape signer/cmd/ecdsa-mpc-api/pqnet_p2mr.go rebuilds.
Key types in OP_CHECKSIG go by key length (bip-bk-tapscript): 64 bytes bk511 (key_version 2),
66 bytes P-521 (key_version 4, surge-pqnet). SHRINCS keys are bare 48-byte pushes (key_version 3).
"""
import importlib.util, os, secrets, sys
sys.path.insert(0, os.path.dirname(__file__))
from btc import push, push_int, build_tree, p2mr_spk, OP_CHECKSIGVERIFY, OP_CSV, OP_DROP, OP_NUMEQUAL, \
    OP_CHECKSHRINCS, OP_CHECKSHRINCSVERIFY, OP_CHECKSHRINCSADD
import p521

HERE = os.path.dirname(os.path.abspath(__file__))
def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, "..", *path))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
shr = _load("shrincs", ["vendor", "shrincs", "shrincs.py"])
bk = _load("bk_reference", ["vendor", "bk", "reference.py"])

CTX = b"bitcoin/tapscript"
KV_SHRINCS = 0x03
CURVES = {"bk511": {"key_version": 0x02, "key_len": 64, "sig_len": 128, "label": "bk511"},
          "p521": {"key_version": 0x04, "key_len": 66, "sig_len": 132, "label": "P-521"}}
ORDER = ["repay", "liq", "exit"]
PARTIES, THRESHOLD = 4, 3

# ---------- classical keys (local stand-ins; the TSN's come from cb-mpc) ----------
def curve_keygen(curve):
    if curve == "bk511":
        while True:
            sk = secrets.token_bytes(64)
            if 1 <= int.from_bytes(sk, "big") < bk.BK511.n: return sk.hex()
    return format(p521.keygen(), "x")
def curve_pub(curve, sk_hex):
    if curve == "bk511": return bk.pubkey_gen(bk.BK511, bytes.fromhex(sk_hex))
    return p521.xonly(int(sk_hex, 16))
def curve_sign(curve, msg, sk_hex):
    if curve == "bk511": return bk.sign(bk.BK511, msg, bytes.fromhex(sk_hex), secrets.token_bytes(32))
    return p521.sign(msg, int(sk_hex, 16))
def curve_verify(curve, msg, pk, sig):
    if curve == "bk511": return bk.verify(bk.BK511, msg, pk, sig)
    return p521.verify(pk, msg, sig)

# ---------- SHRINCS ----------
def shrincs_keygen(depth):
    sk, pk = shr.shrincs_keygen(secrets.token_bytes(48), bytes([shr.FXMSS_SHAPE_UNBALANCED, depth]))
    return sk.hex(), pk.hex()
def shrincs_sign(msg, sk_hex, ctr=None):
    """ctr None signs stateless (5,777 bytes); a counter signs on that stateful leaf."""
    return shr.shrincs_sign(msg, CTX, bytes.fromhex(sk_hex), ctr, None)
def shrincs_verify(msg, pk, sig): return shr.shrincs_verify(msg, sig, CTX, pk) is True

# ---------- scripts and tree ----------
def tsn_part(tsn_key, party_keys):
    assert len(party_keys) == PARTIES
    s = push(tsn_key) + bytes([OP_CHECKSIGVERIFY])
    for i, k in enumerate(party_keys):
        s += push(k) + bytes([OP_CHECKSHRINCS if i == 0 else OP_CHECKSHRINCSADD])
    return s + push_int(THRESHOLD) + bytes([OP_NUMEQUAL])

def leaves(user_key, tsn_key, party_keys, csv_blocks, user_ecc=None):
    """All keys as bytes. user_ecc, if given, adds a user curve-key check in front of the
    user's SHRINCS check (repay and exit)."""
    assert len(user_key) == 48 and all(len(k) == 48 for k in party_keys)
    u = (push(user_ecc) + bytes([OP_CHECKSIGVERIFY]) if user_ecc else b"") + push(user_key)
    t = tsn_part(tsn_key, party_keys)
    return {"repay": u + bytes([OP_CHECKSHRINCSVERIFY]) + t,
            "liq": t,
            "exit": push_int(csv_blocks) + bytes([OP_CSV, OP_DROP]) + u + bytes([OP_CHECKSHRINCS])}

def tree(L):
    root, paths = build_tree([L[n] for n in ORDER])
    return root, {n: paths[i] for i, n in enumerate(ORDER)}, p2mr_spk(root)

def witness(leaf, user_sig=b"", tsn_sig=b"", party_sigs=None, user_ecc_sig=None):
    """Stack items bottom to top. party_sigs: four entries in key order, b"" for a party
    that does not sign. The script consumes the top item first."""
    parties = list(reversed(party_sigs or [b""] * PARTIES))
    u = [user_sig] + ([user_ecc_sig] if user_ecc_sig is not None else [])
    if leaf == "liq": return parties + [tsn_sig]
    if leaf == "repay": return parties + [tsn_sig] + u
    return u
