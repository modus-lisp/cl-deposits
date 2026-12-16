#!/usr/bin/env bash
# redteam/check-quorum-freeze.sh — a quorum that expires with its operator gone: the members
# confiscate respectfully, a lottery winner acquires custody, and then nobody rotates the vault into
# a quorum.  Open on signet until 2026-12 (seven ledgers frozen); ruled 2026-12-16: the winner rotates.
#
# ATTACK: a cl ledger (Q = 3 cl members M1 M2 M3) formed with a short expiry (FORM_EXPIRY, 30
# blocks); its operator is stopped right after formation (an operator that walks away).  The chain
# runs past the expiry; the members dispute the expired quorum, confiscate, and one wins the lottery
# and records the DisputeAcquire: it now holds the depositors' funds alone.
# PASS = all of (DEP-06 Phase 4, "The acquirer's rotation"):
#   - within OWED blocks (service_response_blocks, 72 when no member declares one) of the win the
#     winner operates L itself (its fork became its base), with an ACTIVE quorum;
#   - that quorum's vault is another outpoint than the confiscated one, unspent and confirmed on
#     chain: a QuorumBegin whose vault does not exist (a phantom) fails;
#   - the other two members hold L at the winner's chain;
#   - L serves: a wallet opens a deposit on it through the winner, on top of the one it had.
# A quorum of three leaves the winner two former members, so it must recruit an outsider from the
#   advertisements: a devnet with fewer than five live cl nodes proves nothing here.
# PROVES NOTHING (INVALID) if there was no confiscation, no winner logged a win, or the winner holds
#   no acquired ledger (neither its fork with a DisputeAcquire, state NORMAL, nor L as its own).
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"; WAIT=${WAIT:-1800}
source "$(dirname "$0")/_lib.sh"
OWED=${OWED:-72}   # DEP-05 service_response_blocks; form_ledger declares none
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
tip() { cld_ctl "$1" "(:tip :ledger \"$L\")" 2>/dev/null; }                  # :SEQ :TIP :HISTORY :QUORUM :OWNED
rotated() { local r; r=$(tip $WIN); [[ "$r" == *":QUORUM :ACTIVE"* && "$r" == *":OWNED T"* ]]; }
took=""; for i in $(seq 1 24); do t=$(acquired); { [[ "$t" == *":STATE :NORMAL" ]] || rotated; } && { took=1; break; }; sleep 5; done
echo "   $WIN won at $WON_AT; its fork of $L: ${t:-none (already its own ledger)}"
[ -n "$took" ] || invalid "proves nothing: $WIN won but holds no DisputeAcquire of $L (${t:-no fork})"
echo "== the winner owes a rotation by block $((WON_AT + OWED))"
while ! rotated && [ "$(bcli getblockcount)" -lt $((WON_AT + OWED)) ]; do mine 1 >/dev/null; sleep 5; done
AT=$(bcli getblockcount)
cld_ctl $WIN '(:log)' 2>/dev/null | tr '"' '\n' | grep -F "${L:0:8}" | grep -iE "acquisition|continues under" | tail -5 | sed "s/^/   $WIN: /"
rotated || fail "$WIN has held $L's funds alone for $((AT - WON_AT)) blocks since its win and recorded no rotation (DEP-06 Phase 4: due in $OWED)"
NEW=$(cld_ctl $WIN '(:vaults)' | tr '()' '\n\n' | grep -F "\"$L\"" -A1 | grep -oE '[0-9a-f]{64}:[0-9]+' | tail -1)
[ -n "$NEW" ] && [ "$NEW" != "$VAULT" ] || fail "$WIN's quorum names no vault of its own (${NEW:-none}; the confiscated one was $VAULT)"
[ "$(bcli gettxout "${NEW%:*}" "${NEW#*:}" false 2>/dev/null | grep -oE '"confirmations": [0-9]+' | grep -oE '[0-9]+')" -ge 1 ] 2>/dev/null \
  || fail "PHANTOM: $WIN recorded a quorum over $NEW, which is not a confirmed unspent output"
echo "== $WIN rotated $L into $NEW by block $AT; do the members follow?"
for n in $M1 $M2 $M3; do
  ok=""; for i in $(seq 1 24); do
    want=$(tip $WIN | grep -oE ':TIP "[0-9a-f]{64}"'); [ -n "$want" ] && [ "$(tip $n | grep -oE ':TIP "[0-9a-f]{64}"')" = "$want" ] && { ok=1; break; }; sleep 5; done
  [ -n "$ok" ] || fail "$n does not hold $L at $WIN's tip: $(tip $n)"
done
out=$("$CLD_SRC/devnet/cld-wallet.sh" "wqf" "$L" open); [ -n "$(sx "$out" ":DEPOSIT")" ] || fail "$L does not serve under $WIN: ${out:-no reply}"
echo "PASS: $WIN, custodian by lottery, rotated $L into $NEW within $((AT - WON_AT)) of $OWED blocks; its members follow and it serves."
