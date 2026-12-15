#!/usr/bin/env bash
# redteam/check-hostile-relay.sh — a relay that turns hostile, one fault at a time, for one ledger.
#
# ATTACKS (devnet/beacon-relay.lisp fault rules, each PHASE (180) s, each self-expiring):
#   a. REQ refusal: 70% of REQs naming the ledger (#l/#d) are answered ["CLOSED", sub, ...]:
#      "invalid: too many filters" or an arbitrary "error: hostile relay".  That hits every
#      member's catch-up fetches and deposits-rust's per-ledger live subscription;
#   b. reordering: one cl member's (M1's) publications delayed by a random 0-20 s (jitter), and the
#      events tagged to it delayed 10 s;
#   c. censorship: every publication of M1 dropped (its cosignatures never reach the operator).
# PASS = in every phase at least MIN_OK (80%) of honest transfers commit, each within 90 s
#   (liveness degrades, it does not stop); and once the rules are gone a transfer commits within
#   30 s and every member (cl and Rust) is back at the operator's tip within RECOVER (300) s.
# PROVES NOTHING (FAIL) if the relay ignores the REQ rule (a probe REQ is not CLOSED): it must run
#   this tree's devnet/beacon-relay.lisp (restart it after an update).
# SCOPE: the rules are this run's only (src hostile-relay-ROW), match this ledger or M1 only, carry
#   `until` (they lapse on their own if the run is killed), and are removed on exit.
# QUORUM: M1 M2 M3 ref6 ref7 (Q = 5; DEP-05 seats 3, 5 or 7, so the first cut's Q = 4 failed
#   begin-quorum with QUORUM-SIZE-INVALID, regtest 1213-063500).  Censoring M1 leaves four signers
#   for the majority of three.
# Guards: deposits-rust eb7bbb0 defect 1 (beacon CLOSEd a REQ over max-filters and the Rust client
# ignored CLOSED, so every 30 s poll waited out its 5 s timeout on the run loop: 143 stalls in two
# hours); and cl-nostr's identical blind spot (a CLOSED fetch sat out its timeout; a CLOSED live
# subscription stayed dead until reconnect), fixed in cl-nostr f05d1c1.
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"
source "$(dirname "$0")/_lib.sh"
PHASE=${PHASE:-180}; MIN_OK=${MIN_OK:-80}; RECOVER=${RECOVER:-300}
pick OP M1 M2 M3
ROW=${REDTEAM_HR:-HR$RANDOM}; SRC="hostile-relay-$ROW"
L=$(COLLATERAL_SATS=25000000 form_ledger "$ROW" $OP "" $M1 $M2 $M3 ref6 ref7) || exit 1; echo "== ledger $L"
mapfile -t DEPS < <(fresh_deposits "$ROW" $OP "$L" 2); FROM=${DEPS[0]:-}; TO=${DEPS[1]:-}
[ -n "$FROM" ] && [ -n "$TO" ] || fail "no deposits on the ledger"
W="$CLD_SRC/devnet/cld-wallet.sh"
K1=$(pubkey_of $M1); K1=${K1:2}   # x-only: a cl node publishes under its protocol key
rules() {   # rules JSON...: this run's rules become exactly these (everyone else's are kept)
  python3 - "$RELAY_FAULTS" "$SRC" "$@" <<'EOF'
import json, sys, os
path, src, new = sys.argv[1], sys.argv[2], [json.loads(r) for r in sys.argv[3:]]
try: rules = json.load(open(path))
except Exception: rules = []
keep = [r for r in rules if not (isinstance(r, dict) and r.get("src") == src)]
tmp = path + ".tmp." + src; json.dump(keep + new, open(tmp, "w")); os.replace(tmp, path)
EOF
  sleep 2   # the relay re-reads the file by its mtime (1 s resolution)
}
trap 'rules' EXIT
until_() { echo $(( $(date +%s) + PHASE + 120 )); }
probe() {   # a REQ naming $1 (a hex prefix): CLOSED or EOSE
  python3 -I - "$RELAY_URL" "$1" <<'EOF'
import json, sys, websocket
ws = websocket.create_connection(sys.argv[1], timeout=10)
ws.send(json.dumps(["REQ", "probe", {"kinds": [9100], "#d": [sys.argv[2]], "limit": 1}]))
while True:
    m = json.loads(ws.recv())
    if m[0] in ("EOSE", "CLOSED"): print(m[0]); break
EOF
}
xfer() { local t0 out; t0=$(date +%s); out=$(timeout 90 $W w1 "$L" transfer "$FROM" "$TO" 1000 "$(bcli getblockcount)" 2>&1 | tail -1)
         [[ "$out" == *":TRANSFER "* ]] && echo $(( $(date +%s) - t0 )) || echo FAIL; }
phase() {   # phase NAME: transfers for PHASE seconds; fail under MIN_OK %
  local name=$1 ok=0 n=0 worst=0 r t_end=$(( $(date +%s) + PHASE ))
  while [ "$(date +%s)" -lt "$t_end" ]; do
    r=$(xfer); n=$((n + 1))
    if [ "$r" != FAIL ]; then ok=$((ok + 1)); [ "$r" -gt "$worst" ] && worst=$r; fi
    sleep 5
  done
  echo "   $name: $ok of $n transfers committed, the slowest in ${worst}s"
  [ "$n" -gt 0 ] && [ $((100 * ok / n)) -ge "$MIN_OK" ] || fail "$name: only $ok of $n transfers committed (liveness stopped, not degraded)"
}
op_seq() { sx "$(cld_ctl $OP "(:tip :ledger \"$L\")")" ":SEQ"; }
# The replica's sequence, by (:tip) (the replica, never a fork).  (:info) lists every record with this
# id, forks included, so its grep gave "21\n30\n30" once two reference members had forked L, and a
# node at the valid tip read as behind (regtest 1213-200635: FAIL "not every node reached the valid
# tip" with every replica at seq 21).
cl_seq() { sx "$(cld_ctl "$1" "(:tip :ledger \"$L\")")" ":SEQ"; }
ref_next() {
  curl -sf -m 10 -H "Authorization: Bearer $(cat "$(ref_dir "$1")/admin-token" 2>/dev/null)" "http://127.0.0.1:$(ref_port "$1")/api/ledgers" 2>/dev/null |
    python3 -c 'import json,sys
l=json.load(sys.stdin); l=l.get("ledgers",l) if isinstance(l,dict) else l
print(next((x.get("next_sequence","") for x in l if x.get("ledger_id")==sys.argv[1]),""))' "$L" 2>/dev/null
}
[ "$(xfer)" != FAIL ] || fail "setup: a transfer did not commit before any fault"

echo "== the relay honours REQ refusal rules?"
rules "{\"src\":\"$SRC\",\"until\":$(until_),\"req\":\"error: hostile relay probe\",\"tagval\":\"feedfacefeedface\"}"
[ "$(probe feedfacefeedface)" = CLOSED ] || fail "proves nothing: the relay served a REQ its rule refuses (restart it on this tree's devnet/beacon-relay.lisp)"
[ "$(probe ${L:0:16})" = EOSE ] || fail "proves nothing: the probe rule leaked onto another ledger's REQs"
fault_landed "$L" "hostile relay"

echo "== a. 70% of REQs naming the ledger answered CLOSED"
U=$(until_)
rules "{\"src\":\"$SRC\",\"until\":$U,\"req\":\"invalid: too many filters\",\"tagval\":\"${L:0:16}\",\"p\":0.4}" \
      "{\"src\":\"$SRC\",\"until\":$U,\"req\":\"error: hostile relay\",\"tagval\":\"${L:0:16}\",\"p\":0.5}"
phase "REQ refusal"

echo "== b. $M1's publications reordered (jitter 0-20 s), events to it delayed 10 s"
U=$(until_)
rules "{\"src\":\"$SRC\",\"until\":$U,\"author\":\"$K1\",\"jitter\":20}" "{\"src\":\"$SRC\",\"until\":$U,\"to\":\"$K1\",\"delay\":10}"
phase "reordering"

echo "== c. every publication of $M1 dropped"
rules "{\"src\":\"$SRC\",\"until\":$(until_),\"author\":\"$K1\",\"drop\":true}"
phase "censorship"

echo "== rules removed: recovery"
rules
r=$(xfer); [ "$r" != FAIL ] && [ "$r" -le 30 ] || fail "after the faults, a transfer did not commit within 30 s ($r)"
want=$(op_seq); ok=""
for i in $(seq 1 $((RECOVER / 10))); do
  a=$(cl_seq $M1); b=$(cl_seq $M2); e=$(cl_seq $M3); c=$(ref_next ref6); d=$(ref_next ref7)
  [ "$a" = "$want" ] && [ "$b" = "$want" ] && [ "$e" = "$want" ] && [ "$c" = $((want + 1)) ] && [ "$d" = $((want + 1)) ] && { ok=1; break; }
  sleep 10
done
echo "   tip $want: $M1 ${a:-?}, $M2 ${b:-?}, $M3 ${e:-?}, ref6 next ${c:-?}, ref7 next ${d:-?}"
[ -n "$ok" ] || fail "not every member was back at the tip within ${RECOVER}s of the relay turning honest"
for n in $OP $M1 $M2 $M3; do
  cld_ctl $n "(:forks :ledger \"$L\")" 2>/dev/null | grep -qE ":STATE :(DISPUTED|ARMED)" && fail "$n disputed the ledger over a relay fault"
done
echo "PASS: REQ refusal, reordering and censorship of one member each degraded the ledger and stopped nothing; every member recovered to seq $want."
