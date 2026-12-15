"""surge-pqnet vault playground: open a post-quantum Surge vault and end it like a credit line.

  POST /pg/vault {curve}              open a vault: curve bk511 (default) or p521; 0.01 tBTC from the faucet -> job
  GET  /pg/vault/<id>                 vault state
  POST /pg/vault/<id>/spend {leaf, stateless}   leaf: repay liq exit -> job
  POST /pg/vault/<id>/cheat {case}    a spend the rules forbid, checked with testmempoolaccept (never broadcast) -> job
  GET  /pg/job/<id>
  GET  /pg/info                       which signer is behind new vaults

Every leaf needs a SHRINCS signature (pq/vault.py). The TSN signs a vault spend with two
kinds of key: its threshold key on the vault's curve (cb-mpc, 3 of 4 parties together) and
each party's own SHRINCS key (3 of 4 parties, each on its own). With TSN_CONFIG pointing at
the demo cluster's file, both come from the cluster and every party re-checks the spend
against the pqnet chain before it signs. Without it, local stand-in keys sign; the chain
checks the same scripts either way, and the page says which one is in use.

Env: PG_DIR, ESPLORA, FAUCET (http://127.0.0.1:8090), RB_CLI, RB_DATADIR, PORT (8091),
TSN_CONFIG: JSON {"url": leader, "curves": {"bk511": {"keyid", "pub"}, "p521": {...}},
"parties": [{"url", "shrincs"}] x4}.
"""
import json, os, queue, re, secrets, subprocess, sys, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(__file__))
from btc import *
import vault as V

DIR = os.environ.get("PG_DIR", "/home/pqnet/playground"); os.makedirs(DIR, exist_ok=True)
es = Esplora(os.environ.get("ESPLORA", "http://127.0.0.1:3000"))
FAUCET = os.environ.get("FAUCET", "http://127.0.0.1:8090")
CLI = [os.environ.get("RB_CLI", "rbitcoin-cli"), "--datadir", os.environ.get("RB_DATADIR", ""), "--network", "signet"]
DEPTH, CSV_BLOCKS, FEERATE = 8, 10, 2
SIGNERS = [0, 1, 2]                      # the three parties asked first; the fourth stands by

def load_tsn():
    path = os.environ.get("TSN_CONFIG", "")
    if not path or not os.path.exists(path): return None
    c = json.load(open(path))
    assert len(c["parties"]) == V.PARTIES and all(len(bytes.fromhex(p["shrincs"])) == 48 for p in c["parties"])
    for name, k in c["curves"].items(): assert len(bytes.fromhex(k["pub"])) == V.CURVES[name]["key_len"]
    return c
TSN = load_tsn()
LIMITS = {"ip": (10, 3600), "all": (60, 3600)}
seen = {}; jobs = {}; work = queue.Queue(); vlock = threading.Lock()
MAX_QUEUE = 20; busy = set(); jlock = threading.Lock(); rlock = threading.Lock()   # one queued or running job per vault

# ---------- vault files ----------
def vpath(vid): return os.path.join(DIR, vid + ".json")
def vsave(v):
    tmp = vpath(v["id"]) + ".tmp"
    with open(tmp, "w") as f: json.dump(v, f); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, vpath(v["id"]))
def vload(vid):
    if not re.fullmatch(r"[0-9a-f]{16}", vid) or not os.path.exists(vpath(vid)): raise KeyError("no such vault")
    v = json.load(open(vpath(vid)))
    if v.get("v") != 2: raise KeyError("no such vault")
    return v

# ---------- scripts ----------
def keys(v):
    return (bytes.fromhex(v["user"]["pk"]), bytes.fromhex(v["tsn"]["pub"]), [bytes.fromhex(p) for p in v["tsn"]["parties"]])
def vtree(v):
    u, t, ps = keys(v); L = V.leaves(u, t, ps, CSV_BLOCKS)
    root, paths, spk = V.tree(L)
    return L, root, paths, spk
def who(v):
    c = V.CURVES[v["curve"]]["label"]
    t = f"TSN {c} key + 3 of 4 TSN SHRINCS keys"
    return {"repay": f"your SHRINCS key + {t}", "liq": t, "exit": f"your SHRINCS key alone, after {CSV_BLOCKS} blocks"}

# ---------- signing ----------
def user_sig_len(v, stateless):
    c = v["user"]["ctr"]
    return shr_sl() if stateless or c >= DEPTH else 548 + 16 * c + 4
def shr_sl(): return V.shr.SHRINCS_SL_SIGNATURE_SIZE
def user_sign(v, msg, stateless):
    if stateless:
        step("Your SHRINCS signature, stateless (5,777 bytes)"); return V.shrincs_sign(msg, v["user"]["sk"])
    c = v["user"]["ctr"]
    if c >= DEPTH:
        step("Your SHRINCS signature, stateless: the stateful leaves are used up"); return V.shrincs_sign(msg, v["user"]["sk"])
    step(f"Your SHRINCS signature, stateful (leaf {c + 1} of {DEPTH})")
    v["user"]["ctr"] = c + 1; vsave(v)                         # counter saved before signing
    return V.shrincs_sign(msg, v["user"]["sk"], c)

def tx_object(v, leaf):
    f = v["funding"]; spk = vtree(v)[3]
    return {"leaf": leaf, "curve": v["curve"], "user_key": v["user"]["pk"], "exit_blocks": CSV_BLOCKS,
            "input_index": 0, "prevouts": [{"value": f["value"], "script_pubkey": spk.hex()}]}

def post(url, body, timeout):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
    try: return urllib.request.urlopen(req, timeout=timeout).read()
    except urllib.error.HTTPError as e: raise RuntimeError(e.read().decode()[:300].strip())

def tsn_curve_sign(v, leaf, tx, msg):
    label = V.CURVES[v["curve"]]["label"]
    if not v["tsn"].get("cluster"):
        step(f"TSN {label} signature from the local stand-in key"); return V.curve_sign(v["curve"], msg, v["tsn"]["sk"])
    step(f"TSN {label} signature: the cb-mpc parties check the spend on chain, then sign together (3 of 4)")
    sid = "pqnet-" + v["id"] + "-" + secrets.token_hex(6)
    try:
        post(TSN["url"] + "/api/v1/signgen", {"keyid": v["tsn"]["keyid"], "sessionid": sid, "message": msg.hex(),
             "validation_type": "pqnet_p2mr_spend", "bitcoin_tx_hex": tx.ser(False).hex(), "tx_object": tx_object(v, leaf)}, 30)
    except RuntimeError as e: raise RuntimeError("TSN refused: " + str(e))
    for _ in range(90):
        time.sleep(1)
        st = json.load(urllib.request.urlopen(f"{TSN['url']}/api/v1/signgen/status?sessionid={sid}", timeout=15))
        if st.get("status") == "signing_completed":
            sig = bytes.fromhex(st.get("signature") or "")
            if not V.curve_verify(v["curve"], msg, bytes.fromhex(v["tsn"]["pub"]), sig):
                raise RuntimeError("the TSN returned a signature that does not verify")
            return sig
        if st.get("status") == "signing_failed": raise RuntimeError("TSN refused: " + str(st.get("error"))[:300])
    raise RuntimeError("TSN did not answer in 90 s")

def party_sign(v, i, leaf, tx, msg):
    pk = bytes.fromhex(v["tsn"]["parties"][i])
    if not v["tsn"].get("cluster"):
        step(f"TSN party {i + 1} SHRINCS signature, stateless, from a local stand-in key (5,777 bytes)")
        return V.shrincs_sign(msg, v["tsn"]["party_sks"][i])
    step(f"TSN party {i + 1} checks the spend on chain and signs with its own SHRINCS key (stateless, 5,777 bytes)")
    r = json.loads(post(TSN["parties"][i]["url"] + "/api/v1/pqnet/shrincs-sign",
                        {"tx_object": tx_object(v, leaf), "bitcoin_tx_hex": tx.ser(False).hex()}, 90))
    sig = bytes.fromhex(r["signature"])
    if not V.shrincs_verify(msg, pk, sig): raise RuntimeError(f"party {i + 1} returned a SHRINCS signature that does not verify")
    return sig

def build(v, leaf, dest_spk, stateless, plan=None):
    """plan says which signatures to make: user, tsn (curve) and parties (indices).
    None is the honest spend. A cheat leaves some out; what it leaves out is empty."""
    L, root, paths, vspk = vtree(v)
    f = v["funding"]
    tx = Tx(vin=[TxIn(bytes.fromhex(f["txid"])[::-1], f["vout"], CSV_BLOCKS if leaf == "exit" else 0xfffffffd)],
            vout=[TxOut(f["value"] - 1000, dest_spk)])
    lh = leaf_hash(L[leaf]); spent = [(f["value"], vspk)]
    plan = plan or {"user": leaf != "liq", "tsn": leaf != "exit", "parties": SIGNERS if leaf != "exit" else []}
    def assemble(fake):
        hs = sighash_tapscript(tx, 0, spent, lh, V.KV_SHRINCS)
        hc = sighash_tapscript(tx, 0, spent, lh, V.CURVES[v["curve"]]["key_version"])
        if fake:
            us = b"\x00" * user_sig_len(v, stateless) if plan["user"] else b""
            ts = b"\x00" * V.CURVES[v["curve"]]["sig_len"] if plan["tsn"] else b""
            ps = [b"\x00" * shr_sl() if i in plan["parties"] else b"" for i in range(V.PARTIES)]
        else:
            us = user_sign(v, hs, stateless) if plan["user"] else b""
            ts = tsn_curve_sign(v, leaf, tx, hc) if plan["tsn"] else b""
            ps = [party_sign(v, i, leaf, tx, hs) if i in plan["parties"] else b"" for i in range(V.PARTIES)]
        tx.vin[0].witness = V.witness(leaf, us, ts, ps) + [L[leaf], control_block(paths[leaf])]
    assemble(True); fee = tx.vsize() * FEERATE + 2; tx.vout[0].value = f["value"] - fee
    t = time.time(); assemble(False); took = time.time() - t
    items = tx.vin[0].witness[:-2]
    return tx, {"vsize": tx.vsize(), "weight": len(tx.ser(False)) * 3 + len(tx.ser()), "fee_sat": fee,
                "witness_bytes": sum(len(x) for x in tx.vin[0].witness), "sign_seconds": round(took, 1),
                "signatures": [len(x) for x in items if x], "leaf_script_bytes": len(L[leaf])}

def faucet_address():
    return json.load(urllib.request.urlopen(FAUCET, timeout=10))["faucet_address"]

# ---------- jobs ----------
def job_open(ip, curve):
    v = {"v": 2, "id": secrets.token_hex(8), "created": int(time.time()), "curve": curve, "spend": None, "cheats": []}
    label = V.CURVES[curve]["label"]
    t = time.time()
    step(f"Making your SHRINCS key ({DEPTH} stateful signatures, then stateless)")
    sk, pk = V.shrincs_keygen(DEPTH); v["user"] = {"sk": sk, "pk": pk, "ctr": 0}
    if TSN and curve in TSN["curves"]:
        step(f"Taking the TSN's {label} key (one key, held as shares by 4 cb-mpc parties) and its 4 parties' SHRINCS keys")
        v["tsn"] = {"cluster": True, "keyid": TSN["curves"][curve]["keyid"], "pub": TSN["curves"][curve]["pub"],
                    "parties": [p["shrincs"] for p in TSN["parties"]]}
    else:
        step(f"Making local stand-in TSN keys: one {label} key and 4 party SHRINCS keys")
        tsk = V.curve_keygen(curve); parties = [V.shrincs_keygen(1) for _ in range(V.PARTIES)]
        v["tsn"] = {"cluster": False, "sk": tsk, "pub": V.curve_pub(curve, tsk).hex(),
                    "parties": [p for _, p in parties], "party_sks": [s for s, _ in parties]}
    v["keygen_seconds"] = round(time.time() - t, 1)
    step("Hashing the 3 leaf scripts into a Merkle root: that root is the P2MR address")
    L, root, paths, vspk = vtree(v); v["address"] = p2mr_address(root)
    step("Sending 0.01 tBTC from the faucet to the vault address")
    req = urllib.request.Request(FAUCET, json.dumps({"address": v["address"]}).encode(),
                                 {"Content-Type": "application/json", "X-Forwarded-For": ip})
    try:
        r = json.load(urllib.request.urlopen(req, timeout=60))
    except urllib.error.HTTPError as e:
        raise RuntimeError("faucet: " + json.loads(e.read().decode()).get("error", "error"))
    v["funding"] = {"txid": r["txid"], "vout": 0, "value": round(r["amount_tbtc"] * 1e8)}
    vsave(v); return public(v)

def job_spend(vid, leaf, stateless):
    with vlock:
        v = vload(vid)
        if v["spend"]: raise RuntimeError("this vault is already closed")
        if leaf == "exit":
            age = confirmations(v["funding"]["txid"])
            if age < CSV_BLOCKS: raise RuntimeError(f"exit opens after {CSV_BLOCKS} blocks; {CSV_BLOCKS - age} to go (about {CSV_BLOCKS - age} min)")
        step(f"Building the spend through the {leaf} leaf: reveal its script and the Merkle path to the root")
        tx, info = build(v, leaf, addr_to_spk(faucet_address()), stateless)
        step("Broadcasting to the pqnet node, which checks every signature")
        info["txid"] = es.broadcast(tx.ser().hex()); info["leaf"] = leaf; info["stateless"] = stateless
        v = vload(vid); v["spend"] = info; vsave(v)
        return info

# Each cheat is a real spend attempt with some signatures left out. The signatures it does
# carry are real (the TSN signs a liquidation of a valid vault), so the refusal comes from
# the missing ones, not from a dummy.
CHEATS = {
    "classical_only": ("liq", {"user": False, "tsn": True, "parties": []},
                       "liquidation with only the TSN's classical signature: what someone who broke that key with a quantum computer could make"),
    "no_classical": ("liq", {"user": False, "tsn": False, "parties": [0, 1, 2]},
                     "liquidation with the 3 SHRINCS signatures but no classical one: the classical half is required too"),
    "two_parties": ("liq", {"user": False, "tsn": True, "parties": [0, 1]},
                    "liquidation with 2 of the 4 party SHRINCS signatures (3 needed)"),
    "repay_no_user": ("repay", {"user": False, "tsn": True, "parties": [0, 1, 2]},
                      "repay without your signature: the TSN alone cannot take the repay path"),
    "exit_early": ("exit", None, f"exit before the {CSV_BLOCKS}-block timelock"),
}
def job_cheat(vid, case):
    with vlock:
        v = vload(vid)
        if v["spend"]: raise RuntimeError("this vault is already closed")
        leaf, plan, label = CHEATS[case]
        step(f"Signing the attempt for real: {label}")
        tx, info = build(v, leaf, addr_to_spk(faucet_address()), False, plan)
        step("Asking the node whether it would accept it (testmempoolaccept, nothing broadcast)")
        r = subprocess.run(CLI + ["testmempoolaccept", json.dumps([tx.ser().hex()])], capture_output=True, text=True, timeout=60)
        res = json.loads(r.stdout)[0] if r.returncode == 0 else {"allowed": False, "reject-reason": r.stderr.strip()[:200]}
        if case == "exit_early" and confirmations(v["funding"]["txid"]) >= CSV_BLOCKS:
            label += " (the timelock has already passed for this vault, so this one is allowed)"
        out = {"case": case, "what": label, "allowed": res.get("allowed", False), "reason": res.get("reject-reason", ""), "vsize": info["vsize"]}
        v = vload(vid); v["cheats"].append(out); vsave(v)
        return out

def confirmations(txid):
    st = es.get(f"/tx/{txid}")["status"]
    if not st.get("confirmed"): return 0
    return int(es.get("/blocks/tip/height", raw=True)) - st["block_height"] + 1

def public(v):
    L, root, paths, vspk = vtree(v)
    return {"id": v["id"], "address": v["address"], "funding": v["funding"], "keygen_seconds": v.get("keygen_seconds"),
            "curve": v["curve"], "curve_label": V.CURVES[v["curve"]]["label"], "cheat_cases": list(CHEATS),
            "leaves": [{"name": n, "who": who(v)[n], "script_bytes": len(L[n]), "script": L[n].hex()} for n in V.ORDER],
            "confirmations": confirmations(v["funding"]["txid"]), "csv_blocks": CSV_BLOCKS,
            "spend": v["spend"], "cheats": v["cheats"],
            "signer": "cb-mpc" if v["tsn"].get("cluster") else "local stand-in keys"}

def info():
    return {"signer": "cb-mpc" if TSN else "local stand-in keys", "curves": list(V.CURVES),
            "cluster_curves": sorted(TSN["curves"]) if TSN else [], "csv_blocks": CSV_BLOCKS}

CUR = {"job": None}   # one worker thread, so one running job at a time
def step(msg):
    """Shown on the page as the next line of the job's checklist."""
    j = jobs.get(CUR["job"])
    if j is not None: j["steps"].append(msg)
def worker():
    while True:
        jid, fn, args, vid = work.get()
        jobs[jid]["state"] = "running"; CUR["job"] = jid
        try: jobs[jid].update(state="done", result=fn(*args))
        except Exception as e: jobs[jid].update(state="error", error=str(e)[:300])
        jobs[jid]["finished"] = time.time()
        with jlock: busy.discard(vid)
threading.Thread(target=worker, daemon=True).start()
def submit(fn, *args, vid=None):
    """Returns the job, or None when the queue is full or this vault already has a job."""
    with jlock:
        now = time.time()
        for k in [k for k, j in jobs.items() if now - j.get("finished", now) > 3600]: del jobs[k]
        if work.qsize() >= MAX_QUEUE or (vid and vid in busy): return None
        if vid: busy.add(vid)
        jid = secrets.token_hex(8); jobs[jid] = {"id": jid, "state": "queued", "queued_ahead": work.qsize(), "steps": []}
        work.put((jid, fn, args, vid)); return jobs[jid]
def accepted(handler, job):
    if job is None: return handler.reply(429, {"error": "busy: this vault already has a step running, or the queue is full"})
    return handler.reply(202, job)

# ---------- HTTP ----------
class H(BaseHTTPRequestHandler):
    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)
    def body(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n > 512: raise ValueError("too large")
        return json.loads(self.rfile.read(n) or b"{}")
    def do_GET(self):
        p = self.path.split("?")[0].rstrip("/").split("/")
        try:
            if p == ["", "pg", "info"]: return self.reply(200, info())
            if len(p) == 4 and p[2] == "job": return self.reply(200, jobs[p[3]])
            if len(p) == 4 and p[2] == "vault": return self.reply(200, public(vload(p[3])))
        except KeyError: return self.reply(404, {"error": "not found"})
        except Exception as e: return self.reply(502, {"error": str(e)[:200]})
        self.reply(404, {"error": "not found"})
    def do_POST(self):
        p = self.path.split("?")[0].rstrip("/").split("/")
        try: b = self.body()
        except Exception: return self.reply(400, {"error": "bad request"})
        ip = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[-1].strip()
        if p == ["", "pg", "vault"]:
            curve = b.get("curve") or "bk511"
            if curve not in V.CURVES: return self.reply(400, {"error": "curve must be bk511 or p521"})
            with rlock:                                   # check and reserve together
                now = time.time()
                for kind, key in (("ip", ip), ("all", "")):
                    n, win = LIMITS[kind]; hits = [t for t in seen.get((kind, key), []) if now - t < win]; seen[(kind, key)] = hits
                    if len(hits) >= n: return self.reply(429, {"error": "too many vaults opened, try again later"})
                for kind, key in (("ip", ip), ("all", "")): seen[(kind, key)].append(now)
                job = submit(job_open, ip, curve)
                if not job:
                    for kind, key in (("ip", ip), ("all", "")): seen[(kind, key)].remove(now)
            return accepted(self, job)
        if len(p) == 5 and p[2] == "vault" and p[4] in ("spend", "cheat"):
            try: v = vload(p[3])
            except KeyError: return self.reply(404, {"error": "no such vault"})
            if v["spend"]: return self.reply(409, {"error": "this vault is already closed"})
            if p[4] == "spend":
                if b.get("leaf") not in V.ORDER: return self.reply(400, {"error": "leaf must be one of " + ", ".join(V.ORDER)})
                return accepted(self, submit(job_spend, p[3], b["leaf"], bool(b.get("stateless")), vid=p[3]))
            if b.get("case") not in CHEATS: return self.reply(400, {"error": "case must be one of " + ", ".join(CHEATS)})
            if any(c["case"] == b["case"] for c in v["cheats"]): return self.reply(409, {"error": "already tried on this vault"})
            return accepted(self, submit(job_cheat, p[3], b["case"], vid=p[3]))
        self.reply(404, {"error": "not found"})
    def log_message(self, *a): pass

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("PORT", "8091"))), H).serve_forever()
