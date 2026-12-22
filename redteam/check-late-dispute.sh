#!/usr/bin/env bash
# redteam/check-late-dispute.sh — how long members wait past a quorum's expiry before they dispute it
# (DEP-05 "The wait before an expiry dispute"), by daemons of both implementations at their defaults.
#
# A fresh cl ledger, Q=3 (C1, a reference member R1, C2), with a short expiry.  The regtest network runs
# with a wait of 3 (devnet/_common.sh dispute_grace); the three members are restarted with the default 144
# and go back to the network's setting at the end.  The block ticker is paused throughout.
#   early   : PASS = at expiry + 144 no member has entered, though C1 is told to publish the QuorumExpired
#             proof by hand a block before (it enters; the others must not follow); at + 145 all have.
#   late    : LATE=150 (default) or 700.  The members enter at + 145, and the operator re-establishes at
#             + LATE with the same three.  PASS = all cosign, every dispute yields once the rotation
#             confirms, and nothing was confiscated.  LATE=700 needs a majority that is short: C2 holds its
#             arm (:hold-arm), so it signs no confiscation.
#   lapse   : the operator never comes back.  PASS = the vault is confiscated after + 145 and before
#             + 720, the height from which one signature (the operator's too) would open it.
# Not in scenarios.lisp.  Usage: DEVNET=regtest redteam/check-late-dispute.sh [early|late|lapse]
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"; source "$(dirname "$0")/_lib.sh"
ARM=${1:-late}; LATE=${LATE:-150}; R1=${R1:-ref6}; W=${DISPUTE_WAIT:-144}
[ "${CLD_CHAIN:-}" = regtest ] || invalid "regtest only: it mines hundreds of blocks"
case $ARM in early|late|lapse) ;; *) invalid "arm: early | late | lapse";; esac
pick OP C1 C2
M=($C1 $R1 $C2)
restart() {   # restart WAIT — the three members with that wait before an expiry dispute
  local n
  for n in "${M[@]}"; do
    case $n in cld*) stop_cld $n >/dev/null 2>&1; DISPUTE_GRACE=$1 start_cld $n >/dev/null || return 1;;
               *) stop_ref $n >/dev/null 2>&1; DISPUTE_GRACE=$1 start_ref $n >/dev/null || return 1;; esac
  done
}
ticker() { setsid -f bash -c "cd '$CLD_SRC' && DEVNET=regtest devnet/regtest-net.sh ticker $1" >/dev/null 2>&1; sleep 2; }
PAUSED=""
cleanup() { disarm :hold-arm $C2; restart "$(unset DISPUTE_GRACE; dispute_grace)"; [ -z "$PAUSED" ] || ticker start; }
trap cleanup EXIT
restart "$W" || invalid "a member did not come back with a wait of $W"
X=$(FORM_EXPIRY=${FORM_EXPIRY:-40} form_ledger "${REDTEAM_LD:-LD$RANDOM}" $OP "" $C1 $R1 $C2) || exit 1
info() { cld_ctl "$1" "(:info)" | grep -oE "\(:ID \"$X\" :OWNED [^)]*" | head -1; }
EXP=$(info $OP | grep -oE ':EXPIRY [0-9]+' | cut -d' ' -f2); [ -n "$EXP" ] || fail "no expiry for $X"
VAULT=$(cld_ctl $OP '(:vaults)' | tr '()' '\n\n' | grep -F "\"$X\"" -A1 | grep -oE '[0-9a-f]{64}:[0-9]+' | tail -1)
[ -n "$VAULT" ] || fail "no vault for $X"; VTX=${VAULT%:*}; VVOUT=${VAULT#*:}
echo "== ledger $X ($C1 $R1 $C2, wait $W), expiry $EXP, vault $VAULT ($ARM${LATE:+, late $LATE})"
ticker stop; PAUSED=1
to() { local n=$(( $1 - $(bcli getblockcount) )); [ $n -le 0 ] || mine $n >/dev/null; }
fork_state() { cld_ctl $OP "(:forks :ledger \"$X\")" | grep -oE "\(:OPERATOR \"$(pubkey_of $1 | cut -c1-16)\" [^)]*" | grep -oE ':STATE :[A-Z]+' | head -1 | cut -d: -f3; }
entered() { [ -n "$(fork_state $1)" ]; }
spent() { [ -z "$(bcli gettxout "$VTX" "$VVOUT" true | head -1)" ]; }
all_in() { local n; for n in "${M[@]}"; do entered $n || return 1; done; }

[ "$ARM" = late ] && [ "$LATE" -ge 160 ] && arm :hold-arm $C2
to $((EXP + W - 1))
if [ "$ARM" = early ]; then
  expect "$(cld_ctl $C1 '(:check-expired)')" "check-expired"
  poll 120 entered $C1 || fail "$C1 did not enter on the command"
fi
to $((EXP + W)); sleep 150   # two passes of each member's watch
for n in "${M[@]}"; do
  [ "$ARM" = early ] && [ $n = $C1 ] && continue
  entered $n && fail "$n entered at expiry + $W, inside the operator's time"
done
to $((EXP + W + 1))
poll 400 all_in || fail "not every member entered at expiry + $((W + 1)): $(for n in "${M[@]}"; do echo -n "$n $(fork_state $n) "; done)"
echo "== all three in the dispute at expiry + $(( $(bcli getblockcount) - EXP ))"

case $ARM in
  early) echo "PASS: nobody entered before expiry + $((W + 1)) on another member's early entry and proof; then everybody did.";;
  lapse)
    while ! spent; do
      h=$(bcli getblockcount); [ "$h" -lt $((EXP + 719)) ] || fail "the vault is not confiscated at expiry + $((h - EXP))"
      mine 1 >/dev/null; sleep 20
    done
    echo "PASS: confiscated at expiry + $(( $(bcli getblockcount) - EXP )) by $(spender_of "$VTX" "$VVOUT"), before one signature was enough.";;
  late)
    to $((EXP + LATE)); spent && fail "the vault was spent before the operator came back"
    for m in "${M[@]}"; do
      expect "$(CLD_CTL_TIMEOUT=240 cld_ctl $OP "(:add-member :ledger \"$X\" :member \"$(pubkey_of $m)\" :member-ledger \"$(own_ledger "$m")\")")" "$m's consent"
    done
    expect "$(cld_ctl $OP "(:rotate-vault :ledger \"$X\" :expiry-blocks 4320)")" "rotate-vault"
    for i in 1 2 3; do r=$(CLD_CTL_TIMEOUT=180 cld_ctl $OP "(:begin-quorum :ledger \"$X\")"); case "$r" in *":STATUS :OK"*) break;; esac; sleep 15; done
    expect "$r" "begin-quorum at expiry + $LATE"
    RT=$(spender_of "$VTX" "$VVOUT") || fail "the rotation is not in the mempool"
    mine 3 >/dev/null
    for n in "${M[@]}"; do
      withdrawn() { [ "$(fork_state $n)" = TOMBSTONED ]; }
      poll 900 withdrawn || fail "$n's dispute stands after the rotation $RT confirmed ($(fork_state $n))"
    done
    disarm :hold-arm $C2; mine 12 >/dev/null; sleep 150
    NEW=$(info $OP | grep -oE ':EXPIRY [0-9]+' | cut -d' ' -f2)
    [ "${NEW:-0}" -gt "$(bcli getblockcount)" ] || fail "the new expiry ${NEW:-none} has passed"
    [ -n "$(bcli gettxout "$RT" 0 true | head -1)" ] || fail "the new vault $RT:0 was spent"
    echo "PASS: its members in the dispute since expiry + $((W + 1)), the operator re-established at + $LATE and keeps its ledger; every dispute yielded and nothing was confiscated.";;
esac
