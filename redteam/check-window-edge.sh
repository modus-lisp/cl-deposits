#!/usr/bin/env bash
# redteam/check-window-edge.sh — re-arm arms signed exactly ON the boundaries of round 2's first
# window (o, o+w], in a mixed quorum, so cl and deposits-rust must agree which side each is on.
#
# ATTACK: a punitive confiscation whose round-1 lottery nobody claims (H and X withhold their
# reveals; automatic re-arming is held).  Round 2's first window is (o, o+w] with o = h_L + 72 and
# w = ARMW (6, the default dispute arm window).  H arms round 2 at height o exactly (OUTSIDE: the
# window is open on the left); X arms at o+w exactly (INSIDE: closed on the right).  The recovery
# voters include R (a reference node that never arms, DEPOSITS_REDTEAM_NO_ARM=1), whose signature
# tier 0 needs, so the tier-0 re-arm spend lands only if cl and Rust compute the same cut ({X}).
# PASS = the round-1 lottery output is spent through tier 0 (nSequence 144) with R's signature.
# PROVES NOTHING (FAIL) if either arm was not signed at its boundary height exactly.
# MODE=late (scenario window-edge-late, KNOWN-OPEN, DEP-06 residual): after the window closes X also
#   publishes a late same-round arm with a different pledge (ADVERSARY :late-rearm).  The cut and the
#   manifest keep the in-window arm; PASS additionally requires round 2's claim to spend the COUNTED
#   arm's pledge, not the late one's.  Both implementations take "the latest arm of the round" for
#   the claim (cl round-arm-of, Rust round_arm_of; DEP-03 §claim says "the latest of that round"),
#   so this FAILs until a protocol ruling pins the claimed coin to the counted arm.
# QUORUM: C2..C5 (colluders, accused), H, X, R: Q = 7, as check-backdated-arm.sh.  DEP-05 seats 3, 5
#   or 7, so the first cut's Q = 6 failed begin-quorum with QUORUM-SIZE-INVALID (regtest 1213-063500).
#   The recovery voters are H, X and R, threshold 2, so H and X alone could sign tier 0 and R's
#   agreement would prove nothing: once both boundary arms are signed, H goes :mute and
#   :rearm-sign-only (it neither proposes nor answers), and the spend needs X and R.  R's signature
#   is read from the spend's witness, not its log: if R proposes, X signs and R logs no "Signed".
# Guards: the vector rearm_window_arms.json ("an arm on the open boundary is outside, on the close
# boundary inside") end to end, and the cl/Rust off-by-one class (cl's windows ran two blocks early
# from a cached h_L, regtest n9b, d390361).
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"; WAIT=${WAIT:-1800}
source "$(dirname "$0")/_lib.sh"
MODE=${MODE:-edge}; ARMW=${ARMW:-6}
pick OP C2 C3 C4 C5 H X
R=${R:-ref7}
stop_ref $R >/dev/null 2>&1; REF_EXTRA_ENV=DEPOSITS_REDTEAM_NO_ARM=1 start_ref $R >/dev/null || fail "$R did not restart"
RLOG="$CLD_ROOT/$R/node.log"; RFROM=$(( $(stat -c %s "$RLOG") + 1 ))
ROW=${REDTEAM_WE:-WE$RANDOM}
L=$(COLLATERAL_SATS=25000000 RESP=${RESP:-5} form_ledger "$ROW" $OP "" $C2 $C3 $C4 $C5 $H $X $R) || exit 1; echo "== ledger $L"
FROM=$(fresh_deposits "$ROW" $OP "$L" 1 | head -1); [ -n "$FROM" ] || fail "no deposit on the ledger"
"$CLD_SRC/devnet/regtest-net.sh" ticker stop
trap '"$CLD_SRC/devnet/regtest-net.sh" ticker start; for n in $C2 $C3 $C4 $C5; do cld_ctl $n "(:adversary :set :cosign-blind nil)" >/dev/null 2>&1; done; for n in $H $X; do cld_ctl $n "(:adversary :set :withhold-reveal nil :hold-rearm-until nil :late-rearm nil :mute nil :rearm-sign-only nil)" >/dev/null 2>&1; done; stop_ref $R >/dev/null 2>&1; start_ref $R >/dev/null 2>&1' EXIT
for n in $H $X; do expect "$(cld_ctl $n "(:adversary :set :withhold-reveal t :hold-rearm-until 999999999)")"; done
for n in $C2 $C3 $C4 $C5; do expect "$(cld_ctl $n "(:adversary :set :cosign-blind t)")"; done
cld_ctl $OP "(:forge-lock :ledger \"$L\" :from \"$FROM\" :to \"$FROM\" :msat 1000000)" >/dev/null
sleep 10
for n in $C2 $C3 $C4 $C5; do cld_ctl $n "(:adversary :set :cosign-blind nil)" >/dev/null; done
taint "$OP" $C2 $C3 $C4 $C5
cld_ctl $H "(:dispute-enter :ledger \"$L\" :reason \"redteam window-edge\")" >/dev/null
VAULT=$(cld_ctl $OP '(:vaults)' | tr '()' '\n\n' | grep -F "\"$L\"" -A1 | grep -oE '[0-9a-f]{64}:[0-9]+' | tail -1)
[ -n "$VAULT" ] || fail "no vault for $L"
CONF=""
for i in $(seq 1 $((WAIT / 5))); do
  [ -z "$(bcli gettxout "${VAULT%:*}" "${VAULT#*:}" true 2>/dev/null | head -1)" ] && CONF=$(spender_of "${VAULT%:*}" "${VAULT#*:}") && [ -n "$CONF" ] && break
  [ $((i % 3)) -eq 0 ] && mine 1 >/dev/null; sleep 5
done
[ -n "$CONF" ] || fail "no confiscation confirmed within ${WAIT}s"
HC=$(bcli getblockheader "$(bcli getrawtransaction "$CONF" 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["blockhash"])')" | python3 -c 'import json,sys; print(json.load(sys.stdin)["height"])')
O=$((HC + 72)); C=$((O + ARMW)); echo "== confiscation $CONF at $HC: round 2's first window ($O, $C]"
slow_until() { while [ "$(bcli getblockcount)" -lt "$1" ]; do mine 1 >/dev/null; sleep "$2"; done; }
at_height() {   # at_height N H: wait until N's own view of the chain is at H
  local i; for i in $(seq 1 60); do [ "$(sx "$(cld_ctl "$1" '(:info)')" ":HEIGHT")" = "$2" ] && return 0; sleep 2; done; return 1
}
arm_at() {   # arm_at NODE HEIGHT: a round-2 arm signed at HEIGHT exactly
  slow_until "$2" 2; [ "$(bcli getblockcount)" = "$2" ] || fail "proves nothing: the chain passed $2 before $1 armed"
  at_height "$1" "$2" || fail "proves nothing: $1 never saw height $2"
  local r; r=$(cld_ctl "$1" "(:arm :ledger \"$L\" :round 2)"); expect "$r" "$1 arms round 2"
  [ "$(sx "$r" ":HEIGHT")" = "$2" ] || fail "proves nothing: $1's arm was signed at $(sx "$r" ":HEIGHT"), not $2"
  echo "   $1 armed round 2 at $2: $r"
}
arm_at $H $O     # on the open boundary: outside
arm_at $X $C     # on the close boundary: inside
# H out of the recovery vote from here: tier 0 (2 of H, X, R) then needs X and R to agree on the cut.
expect "$(cld_ctl $H "(:adversary :set :mute t :rearm-sign-only t)")" "$H out of the vote"
XK=$(pubkey_of $X | cut -c1-16)
COUNTED=$(sx "$(cld_ctl $X "(:arm-of :ledger \"$L\" :by \"$XK\")")" ":PLEDGE")
if [ "$MODE" = late ]; then
  expect "$(cld_ctl $X "(:adversary :set :late-rearm t)")" "late re-arm"
  fault_landed "$L" "window-edge late re-arm"
else
  fault_landed "$L" "window-edge arms at $O and $C"
fi
slow_until $((HC + 143)) 1
R2=""
for i in $(seq 1 $((WAIT / 5))); do
  if [ -z "$(bcli gettxout "$CONF" 0 true 2>/dev/null | head -1)" ]; then R2=$(spender_of "$CONF" 0); [ -n "$R2" ] && break; fi
  [ $((i % 4)) -eq 0 ] && mine 1 >/dev/null; sleep 5
done
if [ -z "$R2" ]; then
  tail -c +"$RFROM" "$RLOG" | sed 's/\x1b\[[0-9;]*m//g' | grep -E 'lottery_rearm_sign|re-arm' | tail -5 | sed "s/^/   $R: /"
  for n in $H $X; do cld_ctl $n '(:log)' 2>/dev/null | tr '"' '\n' | grep -F "${L:0:8}" | grep -E "re-arm" | tail -2 | sed "s/^/   $n: /"; done
  fail "the round-1 lottery output $CONF:0 was not spent within ${WAIT}s: cl and $R disagree on the boundary arms"
fi
seq=$(bcli getrawtransaction "$R2" 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["vin"][0]["sequence"])')
[ "$seq" = 144 ] || fail "the re-arm spend $R2 went through nSequence $seq, not tier 0: $R did not agree on the cut"
# R's signature on the spend itself: the tier-0 leaf names the voters' x-only keys, the witness one
# signature per key in reverse order (an empty one for a key that did not sign).
RK=$(pubkey_of $R | cut -c3-66)
rsig=$(bcli getrawtransaction "$R2" true | python3 -c '
import json,sys
w=json.load(sys.stdin)["vin"][0].get("txinwitness",[]); leaf=bytes.fromhex(w[-2]); keys=[]; i=0
while i < len(leaf):
    op=leaf[i]
    if op==0x20: keys.append(leaf[i+1:i+33].hex()); i+=33
    elif 1<=op<=0x4b: i+=1+op
    else: i+=1
sigs=w[:-2]
print("yes" if any(sigs[len(sigs)-1-k] for k,x in enumerate(keys) if x==sys.argv[1] and len(sigs)-1-k >= 0) else "no")' "$RK" 2>/dev/null)
[ "$rsig" = yes ] || fail "the tier-0 re-arm spend $R2 carries no signature of $R: it does not show cl and $R agreeing"
tail -c +"$RFROM" "$RLOG" | sed 's/\x1b\[[0-9;]*m//g' | grep -E "re-arm spend of ${L:0:16}" | tail -2 | sed "s/^/   $R: /"
echo "== tier-0 re-arm spend $R2, signed by $R: cl and Rust agree the arm at $O is out and the arm at $C in"
[ "$MODE" = late ] || { echo "PASS: arms on both boundaries of ($O, $C] were placed alike by cl and $R; round 2 re-armed through tier 0 ($R2)."; exit 0; }
LATE=$(sx "$(cld_ctl $X "(:arm-of :ledger \"$L\" :by \"$XK\")")" ":PLEDGE")
[ -n "$COUNTED" ] && [ "$LATE" != "$COUNTED" ] || fail "proves nothing: $X's late arm (pledge ${LATE:-none}) does not differ from its counted one (${COUNTED:-none})"
CLAIM=""
for i in $(seq 1 $((WAIT / 5))); do
  if [ -z "$(bcli gettxout "$R2" 0 true 2>/dev/null | head -1)" ]; then CLAIM=$(spender_of "$R2" 0); [ -n "$CLAIM" ] && break; fi
  [ $((i % 6)) -eq 0 ] && mine 1 >/dev/null; sleep 5
done
[ -n "$CLAIM" ] || fail "round 2's lottery output $R2:0 was not claimed within ${WAIT}s"
ins=$(bcli getrawtransaction "$CLAIM" 1 | python3 -c 'import json,sys; print(" ".join("%s:%d" % (v["txid"], v["vout"]) for v in json.load(sys.stdin)["vin"]))')
echo "   claim $CLAIM spends: $ins (counted pledge $COUNTED, late $LATE)"
[[ " $ins " == *" $LATE "* ]] && fail "KNOWN-OPEN: round 2's claim spent the LATE arm's pledge $LATE, not the counted arm's $COUNTED"
[[ " $ins " == *" $COUNTED "* ]] || fail "round 2's claim spent neither the counted pledge nor the late one"
echo "PASS: the late arm changed nothing: round 2's claim ($CLAIM) spent the counted arm's pledge $COUNTED."
