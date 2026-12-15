#!/bin/bash
# End-to-end check of the demo TSN through the playground on the box (run as root or pqnet).
# For each curve: opens a vault, tries the cheats the rules forbid (each must be refused),
# then closes one vault through liq and one through repay. Every TSN signature comes from
# the cluster: the threshold key through signgen, each party's SHRINCS key through its own
# endpoint. Exits non-zero on any failure or on any cheat the node accepted.
set -u
PG=${PG:-http://127.0.0.1:8091}; FAIL=0
wait_job() { for _ in $(seq 1 200); do J=$(curl -s "$PG/pg/job/$1"); case $(echo "$J" | python3 -c 'import json,sys;print(json.load(sys.stdin)["state"])') in done|error) echo "$J"; return;; esac; sleep 3; done; echo '{"state":"timeout"}'; }
field() { python3 -c "import json,sys;d=json.load(sys.stdin);print(eval(sys.argv[1]))" "$1"; }
open_vault() {
  local J R; J=$(curl -s -X POST -H 'X-Forwarded-For: 127.0.0.1' "$PG/pg/vault" -d "{\"curve\":\"$1\"}" | field 'd["id"]')
  R=$(wait_job "$J"); echo "$R" | field 'd["result"]["id"] if d["state"]=="done" else "ERR "+str(d.get("error"))'
}
curl -s "$PG/pg/info"; echo
for C in bk511 p521; do
  for LEAF in liq repay; do
    VID=$(open_vault $C); echo "$C vault $VID"; case $VID in ERR*) FAIL=1; continue;; esac
    curl -s "$PG/pg/vault/$VID" | field '"  signer: "+d["signer"]+", curve "+d["curve_label"]'
    if [ "$LEAF" = liq ]; then CASES="classical_only no_classical two_parties"; else CASES="repay_no_user exit_early"; fi
    for CASE in $CASES; do
      J=$(curl -s -X POST "$PG/pg/vault/$VID/cheat" -d "{\"case\":\"$CASE\"}" | field 'd["id"]')
      R=$(wait_job "$J" | field '"allowed" if d["state"]=="done" and d["result"]["allowed"] else ("refused: "+d["result"]["reason"] if d["state"]=="done" else "error: "+str(d.get("error")))')
      echo "  cheat $CASE: $R"; case $R in refused*) ;; *) FAIL=1;; esac
    done
    J=$(curl -s -X POST "$PG/pg/vault/$VID/spend" -d "{\"leaf\":\"$LEAF\"}" | field 'd["id"]')
    R=$(wait_job "$J" | field 'd["state"]+" "+(("txid "+d["result"]["txid"]+", "+str(d["result"]["vsize"])+" vB, sigs "+str(d["result"]["signatures"])) if d["state"]=="done" else str(d.get("error")))')
    echo "  $LEAF: $R"; case $R in done*) ;; *) FAIL=1;; esac
  done
done
[ $FAIL = 0 ] && echo "e2e ok" || { echo "e2e FAILED"; exit 1; }
