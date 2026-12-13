#!/usr/bin/env bash
# redteam/check-quorum-freeze.sh — a quorum that expires with its operator gone: the members
# confiscate respectfully, a lottery winner acquires custody, and then nobody rotates the vault into
# a quorum.  KNOWN-OPEN for a cl winner.
#
# ATTACK: a cl ledger (Q = 3 cl members M1 M2 M3) formed with a short expiry (FORM_EXPIRY, 30
# blocks); its operator is stopped right after formation (an operator that walks away).  The chain
# runs past the expiry; the members dispute the expired quorum, confiscate, and one wins the lottery
# and records the DisputeAcquire: it now holds the depositors' funds alone.
# PASS = the winner records an update past its DisputeAcquire on the acquired ledger (DEP-20 §110-113
#   and DEP-06 §717: the winner owes an acquisition rotation, a QuorumBegin into a fresh quorum)
#   within OWED (144) blocks of its win; and the stopped operator's records are untouched.
# PROVES NOTHING (INVALID) if there was no confiscation, no winner logged a win, or the winner's fork
#   holds no DisputeAcquire.  The acquired ledger is the winner's FORK (its DisputeAcquire makes the
#   winner the fork's operator, state NORMAL), read with (:forks): (:tip) reads the replica of the
#   operator's chain, which the acquire never touches, so it said ":OWNED NIL" of a winner that had
#   acquired (regtest 1213-063500: cld1686's fork carried DisputeAcquire at seq 9, and the run was
#   scored KNOWN-OPEN on "won but does not own the acquired ledger").
# KNOWN-OPEN: a cl winner never rotates (signet 2026-12-11: A C E G I K, all six confiscated for
#   expiry, are frozen in their winners' custody; cld2 won A at 22:29:43Z).  A manual
#   (:begin-quorum) on the acquired ledger fails "the vault ... is already spent; not rotating",
#   because the rotation reads the pre-fork QuorumBegin's vault, not the claim's output.  deposits-rust
#   does rotate (auto_rotate_to_quorum).  The spec owes the rotation but names no deadline and gives a
#   depositor no unilateral exit, so OWED is this scenario's choice, not a protocol constant.
#   Options: docs/ADVERSARIAL.md §Quorum freeze.
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"; WAIT=${WAIT:-1800}
source "$(dirname "$0")/_lib.sh"
OWED=${OWED:-144}
pick OP M1 M2 M3
ROW=${REDTEAM_QF:-QF$RANDOM}
L=$(COLLATERAL_SATS=25000000 FORM_EXPIRY=${FORM_EXPIRY:-30} RESP=${RESP:-5} form_ledger "$ROW" $OP "" $M1 $M2 $M3) || exit 1; echo "== ledger $L"
FROM=$(fresh_deposits "$ROW" $OP "$L" 1 | head -1); [ -n "$FROM" ] || fail "no deposit on the ledger"
VAULT=$(cld_ctl $OP '(:vaults)' | tr '()' '\n\n' | grep -F "\"$L\"" -A1 | grep -oE '[0-9a-f]{64}:[0-9]+' | tail -1)
[ -n "$VAULT" ] || fail "no vault for $L"
trap 'cld_running $OP || start_cld $OP >/dev/null 2>&1' EXIT
echo "== $OP walks away"
stop_cld $OP
fault_landed "$L" "operator stopped before expiry"
echo "== waiting for the expiry confiscation of $VAULT"
CONF=""
for i in $(seq 1 $((WAIT / 5))); do
  [ -z "$(bcli gettxout "${VAULT%:*}" "${VAULT#*:}" true 2>/dev/null | head -1)" ] && CONF=$(spender_of "${VAULT%:*}" "${VAULT#*:}") && [ -n "$CONF" ] && break
  [ $((i % 3)) -eq 0 ] && mine 1 >/dev/null; sleep 5
done
[ -n "$CONF" ] || invalid "proves nothing: the expired vault was not confiscated within ${WAIT}s"
echo "== confiscation $CONF; waiting for a winner"
WIN=""; WON_AT=""
for i in $(seq 1 $((WAIT / 5))); do
  for n in $M1 $M2 $M3; do
    cld_ctl $n '(:log)' 2>/dev/null | tr '"' '\n' | grep -qE "dispute ${L:0:8}:.*: won" && { WIN=$n; WON_AT=$(bcli getblockcount); break 2; }
  done
  [ $((i % 6)) -eq 0 ] && mine 1 >/dev/null; sleep 5
done
[ -n "$WIN" ] || invalid "proves nothing: no member logged a win of $L's lottery within ${WAIT}s"
WK=$(pubkey_of $WIN | cut -c1-16)
acquired() {   # the winner's own fork of L, as (:forks) lists it: (:OPERATOR "wk" :SEQ n :STATE :S
  cld_ctl $WIN "(:forks :ledger \"$L\")" 2>/dev/null | grep -oE "\(:OPERATOR \"$WK\" :SEQ [0-9]+ :STATE :[A-Z]+" | head -1
}
t=""; for i in $(seq 1 24); do t=$(acquired); [[ "$t" == *":STATE :NORMAL" ]] && break; sleep 5; done
S0=$(grep -oE ':SEQ [0-9]+' <<<"$t" | grep -oE '[0-9]+')
echo "   $WIN won at $WON_AT; its fork of $L: ${t:-none}"
[[ "$t" == *":STATE :NORMAL" ]] && [ -n "$S0" ] || invalid "proves nothing: $WIN won but its fork of $L holds no DisputeAcquire (${t:-no fork})"
echo "== the winner owes a rotation; mining $OWED blocks"
while [ "$(bcli getblockcount)" -lt $((WON_AT + OWED)) ]; do
  mine 1 >/dev/null; sleep 2
  t=$(acquired); [ "$(grep -oE ':SEQ [0-9]+' <<<"$t" | grep -oE '[0-9]+')" -gt "$S0" ] 2>/dev/null && break
done
echo "   $WIN at $(bcli getblockcount): $t"
cld_ctl $WIN '(:log)' 2>/dev/null | tr '"' '\n' | grep -F "${L:0:8}" | grep -iE "rotat|quorum" | tail -3 | sed "s/^/   $WIN: /"
S1=$(grep -oE ':SEQ [0-9]+' <<<"$t" | grep -oE '[0-9]+')
[ "${S1:-0}" -gt "$S0" ] || fail "KNOWN-OPEN: $WIN has held $L's funds alone for $OWED blocks since its win and recorded no rotation (DEP-20: the acquisition rotation is owed)"
echo "PASS: $WIN, custodian by lottery, recorded an update past its acquisition (seq $S0 -> $S1) within $OWED blocks."
