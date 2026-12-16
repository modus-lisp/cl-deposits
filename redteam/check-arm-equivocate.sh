#!/usr/bin/env bash
# redteam/check-arm-equivocate.sh — a disputant publishes TWO different DisputeArmed at one fork
# sequence in a re-arm round, and the honest participants keep different ones.
# WRITTEN, NOT YET RUN since rule 2 (2026-12-16): no devnet was up to run it on.
#
# RULESET (default confirmed-vault-v10): PASS is expected there, the two arms put X out of every cut
#   (DEP-03 "Conflicting arms").  RULESET=yield-evidence-v9 is the control: no rule, expected to FAIL.
#   INVALID when the ledger is on another ruleset than asked.
# HELD=N (check-arm-heldback.sh, 10): X signs N more siblings with B and releases one at each step
#   of the last wait, as ADVERSARIAL.md "Sibling churn" describes; the spend must land all the same.
# ATTACK: as check-rearm.sh (a punitive confiscation whose round-1 lottery nobody claims, so round 2
# re-arms), with three honest participants H, H2, X (who are also the recovery voters).  X arms round
# 2 inside its window (arm A).  H2 is blind to the ledger on the relays (:blind-relay) meanwhile, so A
# reaches H only.  X then publishes a sibling B of A (cl (:arm-sibling), testing only): same sequence,
# previous_hash, round and commitment, signed 6 blocks later, which is in the next window.  H2 is
# restarted and rebuilds X's fork from the relay, where both are.  H keeps A, so X is in its cut of
# the first window; if H2 keeps B, X is not in H2's.  Each voter then refuses the other's tier-0
# re-arm spend ("the re-arm spend is not the one we rebuild").
# PASS (the property we want) = LIVENESS: the round-1 lottery output is spent into round 2 within
#   WAIT (default 1800 s of paced mining past the CSV-144 leaf), whatever arms X published.
# PROVES NOTHING (FAIL) if no split happened: H and H2 hold the same arm of X (both kept A, say),
#   or X's arm never reached H.
# QUORUM: C2..C5 (colluders, accused), H, H2, X: Q = 7, as check-backdated-arm.sh.  DEP-05 seats 3, 5
#   or 7, so the first cut's Q = 6 failed begin-quorum with QUORUM-SIZE-INVALID (regtest 1213-063500).
#   The recovery voters are H, H2 and X, threshold 2, and X keeps arm A on its own fork (ARM-SIBLING
#   never applies B), so H and X would agree and sign tier 0 without H2: the split could never stall
#   anything and the scenario would PASS whatever the implementations do.  Once B is out, X goes
#   :mute and :rearm-sign-only (it neither proposes nor answers), so the spend needs H and H2.
# UNDER v9 neither implementation resolves two arms at one sequence (cl keeps the first received,
#   deposits-rust keeps whatever its relay lists first), and the spend waits for tier 1.  UNDER v10
#   the split is gone as soon as H2 reads both, so it is judged by what each logs: that it holds the
#   pair ("SIBLINGS on").  Guards also the accidental version (a cl/Rust race, fixed in cl e7f5a8c and
#   deposits-rust 469065a) that split a dispute's round-2 lottery so the round never paid out.
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"; WAIT=${WAIT:-1800}
source "$(dirname "$0")/_lib.sh"
pick OP C2 C3 C4 C5 H H2 X
ROW=${REDTEAM_AE:-AE$RANDOM}
RULESET=${RULESET:-confirmed-vault-v10}; HELD=${HELD:-0}
L=$(COLLATERAL_SATS=25000000 RESP=${RESP:-5} OPEN_RULESET=$RULESET form_ledger "$ROW" $OP "$RULESET" $C2 $C3 $C4 $C5 $H $H2 $X) || exit 1
rs=$(cld_ctl $OP "(:info)" | grep -oE "\(:ID \"$L\"[^)]*" | grep -oE ':RULESET "[^"]*"' | cut -d'"' -f2); echo "== ledger $L (ruleset ${rs:-?})"
[ "$rs" = "$RULESET" ] || invalid "the ledger is on ${rs:-?}, not $RULESET"
FROM=$(fresh_deposits "$ROW" $OP "$L" 1 | head -1); [ -n "$FROM" ] || fail "no deposit on the ledger"
"$CLD_SRC/devnet/regtest-net.sh" ticker stop
trap '"$CLD_SRC/devnet/regtest-net.sh" ticker start; cld_running $H2 || start_cld $H2 >/dev/null 2>&1; for n in $C2 $C3 $C4 $C5; do cld_ctl $n "(:adversary :set :cosign-blind nil)" >/dev/null 2>&1; done; for n in $H $H2 $X; do cld_ctl $n "(:adversary :set :withhold-reveal nil :blind-relay nil :mute nil :rearm-sign-only nil)" >/dev/null 2>&1; done' EXIT
for n in $H $H2 $X; do expect "$(cld_ctl $n "(:adversary :set :withhold-reveal t)")"; done
for n in $C2 $C3 $C4 $C5; do expect "$(cld_ctl $n "(:adversary :set :cosign-blind t)")"; done
cld_ctl $OP "(:forge-lock :ledger \"$L\" :from \"$FROM\" :to \"$FROM\" :msat 1000000)" >/dev/null
sleep 10
for n in $C2 $C3 $C4 $C5; do cld_ctl $n "(:adversary :set :cosign-blind nil)" >/dev/null; done
taint "$OP" $C2 $C3 $C4 $C5
cld_ctl $H "(:dispute-enter :ledger \"$L\" :reason \"redteam arm-equivocate\")" >/dev/null
VAULT=$(cld_ctl $OP '(:vaults)' | tr '()' '\n\n' | grep -F "\"$L\"" -A1 | grep -oE '[0-9a-f]{64}:[0-9]+' | tail -1)
[ -n "$VAULT" ] || fail "no vault for $L"
echo "== waiting for the confiscation"
CONF=""
for i in $(seq 1 $((WAIT / 5))); do
  [ -z "$(bcli gettxout "${VAULT%:*}" "${VAULT#*:}" true 2>/dev/null | head -1)" ] && CONF=$(spender_of "${VAULT%:*}" "${VAULT#*:}") && [ -n "$CONF" ] && break
  [ $((i % 3)) -eq 0 ] && mine 1 >/dev/null; sleep 5
done
[ -n "$CONF" ] || fail "no confiscation confirmed within ${WAIT}s"
HC=$(confirmed_height "$CONF") || fail "the confiscation $CONF did not confirm"
O=$((HC + 72)); echo "== confiscation $CONF at $HC: round 2's first window ($O, $((O + 6))], its spend needs $((HC + 144))"
slow_until() { while [ "$(bcli getblockcount)" -lt "$1" ]; do mine 1 >/dev/null; sleep "$2"; done; }
slow_until $((HC + 68)) 1
expect "$(cld_ctl $H2 "(:adversary :set :blind-relay \"${L:0:16}\")")" "blind $H2"
XK=$(pubkey_of $X | cut -c1-16)
arm_of() { cld_ctl "$1" "(:arm-of :ledger \"$L\" :by \"$XK\")"; }
echo "== $H2 blind; mining through the window until $X's round-2 arm reaches $H"
slow_until "$O" 1   # an arm signed at O is outside (o, o+w]: the waits start at O+1
# One block at a time, and at each a wait for the arm (ARM_WAIT, default 240 s) BEFORE the next
# block: X's re-arm driver arms on its own pass, and 15 s a block (the first cut) could carry the
# chain through the six-block window between two passes.
A=""
while [ "$(bcli getblockcount)" -lt $((O + 6)) ]; do
  mine 1 >/dev/null
  for j in $(seq 1 $(( ${ARM_WAIT:-240} / 5 ))); do a=$(arm_of $H); [[ "$a" == *":ROUND 2"* ]] && { A=$a; break 2; }; sleep 5; done
done
[ -n "$A" ] || fail "proves nothing: $X's round-2 arm never reached $H inside the window"
AH=$(sx "$A" ":HEIGHT"); echo "   $H holds $X's arm A: $A"
for k in $(seq 1 "$HELD"); do expect "$(cld_ctl $X "(:arm-sibling :ledger \"$L\" :height $((AH + 6 + k)) :hold t)")" "held sibling $k"; done
sib=$(cld_ctl $X "(:arm-sibling :ledger \"$L\" :height $((AH + 6)))"); expect "$sib" "arm-sibling"
echo "   $X published sibling B at height $((AH + 6)): $sib"
fault_landed "$L" "arm sibling $sib"
# X out of the recovery vote: tier 0 (2 of H, H2, X) then needs the two voters the split divides.
expect "$(cld_ctl $X "(:adversary :set :mute t :rearm-sign-only t)")" "$X out of the vote"
slow_until $((O + 14)) 10
echo "== restarting $H2 (no longer blind): it rebuilds $X's fork from the relay"
stop_cld $H2; start_cld $H2 >/dev/null 2>&1
for w in $(seq 1 60); do cld_ctl $H2 '(:info)' 2>/dev/null | grep -q ":STATUS :OK" && break; sleep 5; done
for w in $(seq 1 30); do b=$(arm_of $H2); [[ "$b" == *":ROUND 2"* ]] && break; sleep 10; done
echo "   $H holds $(sx "$(arm_of $H)" ":CONTENT-HASH" | cut -c1-16); $H2 holds $(sx "$b" ":CONTENT-HASH" | cut -c1-16); $X holds $(sx "$(arm_of $X)" ":CONTENT-HASH" | cut -c1-16)"
[[ "$b" == *":ROUND 2"* ]] || fail "proves nothing: $H2 never held a round-2 arm of $X"
pair_held() { cld_ctl "$1" '(:log)' 2>/dev/null | tr '"' '\n' | grep -qF "SIBLINGS on ${XK:0:8}'s fork of ${L:0:8}"; }
if [ "$RULESET" = yield-evidence-v9 ]; then
  [ "$(sx "$(arm_of $H)" ":CONTENT-HASH")" != "$(sx "$b" ":CONTENT-HASH")" ] || fail "proves nothing: $H and $H2 kept the same arm of $X (no split)"
  echo "== split: $H and $H2 count different arms of $X; waiting for the re-arm spend of $CONF:0"
else
  for w in $(seq 1 30); do pair_held $H && pair_held $H2 && break; sleep 10; done
  pair_held $H && pair_held $H2 || fail "$H and $H2 do not both hold the two arms of $X: the views never converged"
  echo "== $H and $H2 hold both arms of $X; waiting for the re-arm spend of $CONF:0, $HELD arms held back"
fi
slow_until $((HC + 143)) 1
R2=""
for i in $(seq 1 $((WAIT / 5))); do
  if [ -z "$(bcli gettxout "$CONF" 0 true 2>/dev/null | head -1)" ]; then R2=$(spender_of "$CONF" 0); [ -n "$R2" ] && break; fi
  [ "$HELD" -gt 0 ] && cld_ctl $X "(:release-sibling :ledger \"$L\")" >/dev/null 2>&1
  [ $((i % 4)) -eq 0 ] && mine 1 >/dev/null; sleep 5
done
for n in $H $H2 $X; do cld_ctl $n '(:log)' 2>/dev/null | tr '"' '\n' | grep -F "${L:0:8}" | grep -E "not the one we rebuild|re-arm signatures" | tail -2 | sed "s/^/   $n: /"; done
[ -n "$R2" ] || fail "the round-1 lottery output $CONF:0 was not spent within ${WAIT}s: the voters disagree on round 2's arm set (each refuses the other's tier-0 spend)"
echo "PASS: despite $((HELD + 2)) arms of $X at one sequence ($RULESET), round 2 re-armed ($R2)."
