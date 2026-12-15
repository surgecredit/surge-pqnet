#!/usr/bin/env python3
"""Writes /etc/pqnet/tsn.json, which points the playground at the demo TSN.

  playground-config.py bk511=<keyid>:<pubkey> p521=<keyid>:<pubkey>

Party SHRINCS keys come from /opt/pqnet-tsn/shrincs-pubkeys.txt. Party 0 is the leader,
so its SHRINCS endpoint is the leader port. All ports listen on 127.0.0.1 only.
"""
import grp, json, os, sys
LEN = {"bk511": 64, "p521": 66}
curves = {}
for a in sys.argv[1:]:
    c, rest = a.split("=", 1); keyid, pub = rest.split(":", 1)
    assert c in LEN and len(bytes.fromhex(pub)) == LEN[c], a
    curves[c] = {"keyid": keyid, "pub": pub}
keys = [l.strip() for l in open("/opt/pqnet-tsn/shrincs-pubkeys.txt") if l.strip()]
assert len(keys) == 4 and all(len(bytes.fromhex(k)) == 48 for k in keys)
cfg = {"url": "http://127.0.0.1:18080", "curves": curves,
       "parties": [{"url": f"http://127.0.0.1:{18080 + i}", "shrincs": k} for i, k in enumerate(keys)]}
tmp = "/etc/pqnet/tsn.json.tmp"
with open(tmp, "w") as f: json.dump(cfg, f, indent=1)
os.chown(tmp, 0, grp.getgrnam("pqnet").gr_gid); os.chmod(tmp, 0o640); os.replace(tmp, "/etc/pqnet/tsn.json")
print("wrote /etc/pqnet/tsn.json:", ", ".join(sorted(curves)), "+ 4 party SHRINCS keys")
