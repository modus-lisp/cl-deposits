#!/usr/bin/env bash
# redteam/check-invalid-branch.sh — a sibling branch DEEPER than the valid chain, whose updates fail
# validation, published for a live ledger (redteam/invalid-branch.lisp).
#
# ATTACK: a fresh stranger key publishes BRANCHES (20) branches of DEPTH (12) updates forked at the
# update before the tip, each opening with a DepositOpen that re-opens an open deposit ("Deposit
# already exists"), plus one branch FORGED under the operator's key with a random signature.  20 is
# past deposits-rust's reimport exclusion bound (16, REIMPORT_MAX_EXCLUSIONS).  Then one reference
# member (ref7) is stopped while the operator commits 6 updates (beyond the 4 a cosign request
# catches up), and restarted, so it must rebuild its view from the relay with the branches there.
# QUORUM: M1 M2 M3 ref6 ref7 (Q = 5; DEP-05 seats 3, 5 or 7, so the first cut's Q = 4 failed
#   begin-quorum with QUORUM-SIZE-INVALID, regtest 1213-063500).  With ref7 down the four left meet
#   the majority of three; after its restart a transfer need not carry ref7's cosignature, so ref7's
#   recovery is judged by its admin API's next sequence, not by the transfers.
# PASS = every node, cl and Rust, stays on the valid chain: each cl member's replica and ref6/ref7's
# views reach the operator's tip; transfers keep committing after the
# restart; no node disputes the ledger; and no reference node logs a reimport failure for it more
# than once (repeated "Failed to import ledger" / "fails its state transition" / "keeping the local
# view" lines are exactly the signet regression).
# PROVES NOTHING (FAIL) if the branches were not published, or ref7 never fell behind.
# Guards: signet relay, Nov–Dec 2026: branches re-opening open deposits past a DisputeAcquire made
# deposits-rust's best-chain walk take the deeper branch, fail "Deposit already exists" and drop its
# view of 28e7ac27 / 50b631f0 / 2fea4c6b every cycle for five weeks (fixed in deposits-rust eb7bbb0:
# exclude the failing update and re-walk, restore the prior view).  eb7bbb0's exclusion stops at 16,
# so 17+ branches still looped; deposits-rust d443161 (drop updates whose operator signature fails
# before the walk) and ae940ee (a child must continue its parent's operator unless it is a
# DisputeEnter) close that: none of these branches is walked at all.
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"
source "$(dirname "$0")/_lib.sh"
BRANCHES=${BRANCHES:-20}; DEPTH=${DEPTH:-12}; WAIT=${WAIT:-600}
pick OP M1 M2 M3
trap 'ref_running ref7 || start_ref ref7 >/dev/null 2>&1' EXIT   # never leave a reference node down
ROW=${REDTEAM_IB:-IB$RANDOM}
L=$(COLLATERAL_SATS=25000000 form_ledger "$ROW" $OP "" $M1 $M2 $M3 ref6 ref7) || exit 1; echo "== ledger $L"
mapfile -t DEPS < <(fresh_deposits "$ROW" $OP "$L" 2); FROM=${DEPS[0]:-}; TO=${DEPS[1]:-}
[ -n "$FROM" ] && [ -n "$TO" ] || fail "no deposits on the ledger"
W="$CLD_SRC/devnet/cld-wallet.sh"
xfer() { $W w1 "$L" transfer "$FROM" "$TO" 1000 "$(bcli getblockcount)" 2>&1 | tail -1; }
op_seq() { sx "$(cld_ctl $OP "(:tip :ledger \"$L\")")" ":SEQ"; }
# The replica's sequence, by (:tip) (the replica, never a fork).  (:info) lists every record with this
# id, forks included, so its grep gave "21\n30\n30" once two reference members had forked L, and a
# node at the valid tip read as behind (regtest 1213-200635: FAIL "not every node reached the valid
# tip" with every replica at seq 21).
cl_seq() { sx "$(cld_ctl "$1" "(:tip :ledger \"$L\")")" ":SEQ"; }
ref_next() {   # the reference node's next sequence for L, from its admin API
  local d; d=$(ref_dir "$1")
  curl -sf -m 10 -H "Authorization: Bearer $(cat "$d/admin-token" 2>/dev/null)" "http://127.0.0.1:$(ref_port "$1")/api/ledgers" 2>/dev/null |
    python3 -c 'import json,sys
l=json.load(sys.stdin); l=l.get("ledgers",l) if isinstance(l,dict) else l
print(next((x.get("next_sequence","") for x in l if x.get("ledger_id")==sys.argv[1]),""))' "$L" 2>/dev/null
}
for i in 1 2; do [[ "$(xfer)" == *":TRANSFER "* ]] || fail "setup: a transfer did not commit"; done
cl_seq $OP >/dev/null
declare -A OFF; for r in ref6 ref7; do OFF[$r]=$(stat -c %s "$(ref_dir $r)/node.log" 2>/dev/null || echo 0); done
log_mark $OP $M1 $M2

echo "== publishing $BRANCHES stranger branches + 1 forged, $DEPTH deep, re-opening $FROM"
out=$(CLD_RELAYS="$RELAY_URL" CL_SOURCE_REGISTRY="$(cld_registry)" timeout 600 "${CLD_SBCL:-/usr/bin/sbcl}" --noinform --non-interactive \
        --load "$CLD_SRC/redteam/invalid-branch.lisp" -- "$CLD_ROOT/wallets/redteam-branch-$ROW.key" "$L" "$FROM" "$BRANCHES" "$DEPTH" 2>&1 | grep -E '^\(:PUBLISHED' | tail -1)
echo "   $out"
[ -n "$out" ] || fail "proves nothing: the branches were not published"
fault_landed "$L" "invalid branches $out"

echo "== ref7 down while the operator commits 6 updates"
stop_ref ref7
for i in 1 2 3 4 5 6; do [[ "$(xfer)" == *":TRANSFER "* ]] || fail "with ref7 down, transfer $i did not commit"; done
behind_at=$(op_seq)
start_ref ref7 >/dev/null 2>&1 || true
echo "== ref7 restarted; the operator's tip is seq $behind_at"
# Liveness after the restart: transfers keep committing.
for i in 1 2 3; do [[ "$(xfer)" == *":TRANSFER "* ]] || fail "after ref7's restart, transfer $i did not commit"; sleep 5; done
want=$(( $(op_seq) + 1 ))
ok=""
for i in $(seq 1 $((WAIT / 10))); do
  r6=$(ref_next ref6); r7=$(ref_next ref7); c1=$(cl_seq $M1); c2=$(cl_seq $M2); c3=$(cl_seq $M3)
  if [ "$r6" = "$want" ] && [ "$r7" = "$want" ] && [ "$c1" = $((want - 1)) ] && [ "$c2" = $((want - 1)) ] && [ "$c3" = $((want - 1)) ]; then ok=1; break; fi
  sleep 10
done
echo "   tip seq $((want - 1)): ref6 next ${r6:-?}, ref7 next ${r7:-?}, $M1 ${c1:-?}, $M2 ${c2:-?}, $M3 ${c3:-?}"
[ -n "$ok" ] || fail "not every node reached the valid tip within ${WAIT}s"
[ "$behind_at" -gt 0 ] || fail "proves nothing: ref7 never fell behind"
for n in $OP $M1 $M2 $M3; do
  cld_ctl $n "(:forks :ledger \"$L\")" 2>/dev/null | grep -qE ":STATE :(DISPUTED|ARMED)" && fail "$n disputes the ledger (the branches are not the operator's)"
done
for r in ref6 ref7; do
  lg=$(tail -c +$(( ${OFF[$r]} + 1 )) "$(ref_dir $r)/node.log" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -F "${L:0:16}")
  # A reference member that took the forged branch for the operator's equivocation disputes an
  # honest ledger (regtest 1213-200635: both did, "EQUIVOCATION detected ... seq 12", armed, and
  # refused every later cosign request: "deposed: we disputed this ledger").
  grep -qE "EQUIVOCATION detected on ${L:0:16}|Created dispute fork: ${L:0:32}" <<<"$lg" \
    && fail "$r disputes the ledger on the invalid branches: $(grep -m1 -E 'EQUIVOCATION detected|Created dispute fork' <<<"$lg" | cut -c1-200)"
  f=$(grep -cE "Failed to import ledger|keeping the local view|EMPTY chain|Apply updates failed" <<<"$lg")
  x=$(grep -c "fails its state transition" <<<"$lg")   # one per excluded update: a reimport that worked
  echo "   $r: $f reimport-failure line(s) for the ledger, $x excluded update(s)"
  [ "$f" -le 1 ] || fail "$r logged $f reimport failures for the ledger: it keeps walking into the invalid branches"
done
echo "PASS: $((BRANCHES + 1)) deeper invalid branches on the relay; every cl and Rust replica stayed on the valid chain (seq $((want - 1))), the ledger kept advancing, and no reference node looped on reimport."
