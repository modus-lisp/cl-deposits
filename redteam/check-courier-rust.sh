#!/usr/bin/env bash
# redteam/check-courier-rust.sh — a cl courier (DEP-13) between a cl ledger and a Rust operator's.
#
# Ledger A: a cl operator.  Ledger B: a reference operator.  Both quorums mixed.  The courier
# (redteam/courier.lisp) holds a deposit on each; B's operator answers its locks and claims, so this
# is what no in-process gate can show: cl's leg 2 and its claims judged by deposits-rust.
#   1  A -> B, cl sender and receiver.  The courier is killed (kill -9) once leg 2 is on B; leg 2 is
#      opened while it is down; started again it claims leg 1 on A.
#   2  B -> A, the same, with a pointlock: leg 1 is on B, so B judges the courier's blinded claim.
#      The courier is killed after it took the route and before leg 1 is locked.
#   3  B -> A with the Rust wallet as sender (`deposits-wallet route`): it finds the courier by its
#      advertisement, and reads the cl courier's answer and its leg 2 on its own.
# PASS = every receiver holds exactly what was forwarded, every leg 1 is completed on its chain, the
#        courier made one leg 2 a route, and its balances moved by the amounts of the legs less the
#        fees its operators took.
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env" 2>/dev/null; source "$(dirname "$0")/_lib.sh"
pick OP C1 C2 C3
R1=${R1:-ref6}; R2=${R2:-ref7}
for n in $R1 $R2; do ref_ensure_current "$n"; done
TAG=${REDTEAM_COURIER:-COU$RANDOM}; D="$S/courier-$TAG"; mkdir -p "$D"
A=$(form_ledger "$TAG" $OP "" $C1 $C2 $C3 $R1 $R2) || exit 1
await_active "$A" $OP $C1 $C2 $C3

B=$(ref_cli $R1 ledger open --collateral-ratio 0.5 | sed -nE 's/.*Ledger ID: ([0-9a-f]{64}).*/\1/p'); [ -n "$B" ] || fail "$R1 ledger open"
rmembers() { ref_cli $R1 quorum list | awk -v l="${B:0:16}" '/^  [0-9a-f]{16}/ { inblk = index($1, l) == 1; next } inblk && /^    [0-9a-f]/ { print }'; }
radd() { local i; for i in 1 2 3 4 5 6; do ref_cli $R1 quorum add "$B" "$1" "$2" >/dev/null 2>&1 || true; rmembers | grep -q "$(echo "$1" | cut -c1-16)" && return 0; sleep 10; done; return 1; }
for m in $C2 $C3 $R2; do radd "$(pubkey_of $m)" "$(own_ledger $m)" || fail "add $m to $B"; done
out=$(ref_begin_quorum $R1 "$B" 0.5); case "$out" in *rror*) fail "quorum begin on $B: $out";; esac; sleep 15
await_active "$B" $C2 $C3
echo "== A $A ($OP), B $B ($R1)"

# ── the courier ──
run() { ( cd "$CLD_SRC" && exec env CLD_RELAYS="$RELAY_URL" CLD_NETWORK="$CLD_CHAIN" CLD_BITCOIN_CLI="$BCLI" CL_SOURCE_REGISTRY="$(cld_registry)" \
          "${CLD_SBCL:-/usr/bin/sbcl}" --noinform --non-interactive --load redteam/courier.lisp -- "$@" 2>&1 ); }
ask() { run "$@" | grep -aE '^\(:' | tail -1; }
courier_up() {
  local from=$(( $(wc -l <"$D/log" 2>/dev/null || echo 0) + 1 ))
  ( cd "$CLD_SRC" && exec setsid env CLD_RELAYS="$RELAY_URL" CLD_NETWORK="$CLD_CHAIN" CLD_BITCOIN_CLI="$BCLI" CL_SOURCE_REGISTRY="$(cld_registry)" \
      "${CLD_SBCL:-/usr/bin/sbcl}" --noinform --non-interactive --load redteam/courier.lisp -- serve "$D" "$A" "$B" >>"$D/log" 2>&1 </dev/null ) &
  CPID=$!
  up() { tail -n +"$from" "$D/log" | grep -qa '^(:COURIER '; }
  poll 300 up || { tail -5 "$D/log" >&2; fail "the courier did not start"; }
}
courier_kill() { kill -9 "$CPID" 2>/dev/null; wait "$CPID" 2>/dev/null; }
trap 'courier_kill; kill $CHECK_WATCHDOG_PID 2>/dev/null' EXIT
courier_up
K=$(grep -a '^(:COURIER ' "$D/log" | tail -1); COURIER=$(sx "$K" ":COURIER")
held_on() { grep -oE "\"$1\" \"[0-9a-f]{32}\"" <<<"$K" | cut -d'"' -f4; }
KA=$(held_on "$A"); KB=$(held_on "$B"); [ -n "$KA" ] && [ -n "$KB" ] || fail "the courier's deposits: $K"
echo "== courier ${COURIER:0:16}, $KA on A, $KB on B"

read -r TXID VOUT <"$S/redteam-$TAG.outpoint"
credit_a() { expect "$(cld_ctl $OP "(:credit :ledger \"$A\" :deposit \"$1\" :msat $2 :txid \"$TXID\" :vout $VOUT)")" "credit $1 on A"; }
credit_b() { ref_cli $R1 deposit credit "$B" "$1" "$2" "courier-$RANDOM" | grep -q "New balance" || fail "credit $1 on B"; }
w() { local n=$1; shift; "$CLD_SRC/devnet/cld-wallet.sh" "$n" "$@"; }
keyof() { echo "$CLD_ROOT/wallets/$1.key"; }
bal() { local i b; for i in 1 2 3 4 5 6; do b=$(w w1 "$1" balance "$2"); case "$b" in *":BALANCE "*) sx "$b" ":BALANCE"; return;; esac; sleep 10; done; fail "no balance of $2: $b"; }
opened() { local r; r=$(sx "$(w "$1" "$2" open)" ":DEPOSIT"); [ -n "$r" ] || fail "$1 open on $2"; echo "$r"; }
SA=$(opened "s$TAG" "$A"); SB=$(opened "s$TAG" "$B"); RA=$(opened "r$TAG" "$A"); RB=$(opened "r$TAG" "$B")
credit_a "$KA" 20000000; credit_b "$KB" 20000000; credit_a "$SA" 10000000; credit_b "$SB" 10000000
cld_ctl $OP "(:advertise :ledger \"$A\")" >/dev/null 2>&1

state_is() { [ "$(sx "$(ask transfer "$(keyof "r$TAG")" "$1" "$2")" ":STATE")" = ":$3" ]; }
settled() {   # settled NAME SOURCE LEG1 DEST LEG2 RECEIVER FORWARD — both legs done, one leg 2, the receiver paid
  poll 300 state_is "$2" "$3" COMPLETED || fail "$1: leg 1 is $(ask transfer "$(keyof "r$TAG")" "$2" "$3"); $(tail -3 "$D/log")"
  local t; t=$(ask transfer "$(keyof "r$TAG")" "$4" "$5")
  [ "$(sx "$t" ":STATE")" = ":COMPLETED" ] && [ "$(sx "$t" ":LOCKS")" = 1 ] || fail "$1: leg 2: $t"
  [ "$(bal "$4" "$6")" = "$7" ] || fail "$1: the receiver holds $(bal "$4" "$6"), not $7"
  echo "   $1: both legs completed, one leg 2, the receiver holds $7"
}
leg_2_of() {  # leg_2_of NAME LEDGER DEPOSIT SECRET FORWARD TIMEOUT1 [ptlc] — sets LEG2
  local r; r=$(ask leg2 "$(keyof "r$TAG")" "$2" "$3" "$4" 300 ${7:-}); LEG2=$(sx "$r" ":LEG2"); [ -n "$LEG2" ] || fail "$1: $r; $(tail -3 "$D/log")"
  [ "$(sx "$r" ":AMOUNT")" = "$5" ] || fail "$1: leg 2 carries $(sx "$r" ":AMOUNT"), not $5"
  [ "$(sx "$r" ":TIMEOUT")" -lt "$6" ] || fail "$1: leg 2 ends at $(sx "$r" ":TIMEOUT"), leg 1 at $6"
}
A0=$(bal "$A" "$KA"); B0=$(bal "$B" "$KB")

echo "== 1  A -> B, the courier killed with leg 2 out"
H=$(bcli getblockcount)
r=$(ask send "$(keyof "s$TAG")" "$COURIER" "$A" "$B" "$SA" "$RB" 2000000 "$H"); L1=$(sx "$r" ":LEG1"); SEC=$(sx "$r" ":SECRET"); F1=$(sx "$r" ":FORWARD"); [ -n "$L1" ] || fail "1: $r"
leg_2_of 1 "$B" "$RB" "$SEC" "$F1" $((H + 288)); courier_kill
expect "$(w "r$TAG" "$B" complete "$LEG2" "$SEC")" "1: complete leg 2 on B"
state_is "$A" "$L1" PENDING || fail "1: leg 1 is not pending with the courier down"
courier_up; settled 1 "$A" "$L1" "$B" "$LEG2" "$RB" "$F1"

echo "== 2  B -> A behind points, the courier restarted before leg 1"
r=$(ask send "$(keyof "s$TAG")" "$COURIER" "$B" "$A" "$SB" "$RA" 2000000 "$H" ptlc); L1=$(sx "$r" ":LEG1"); SEC=$(sx "$r" ":SECRET"); F2=$(sx "$r" ":FORWARD"); [ -n "$L1" ] || fail "2: $r"
courier_kill; courier_up
leg_2_of 2 "$A" "$RA" "$SEC" "$F2" $((H + 288)) ptlc
expect "$(w "r$TAG" "$A" complete "$LEG2" "$SEC")" "2: complete leg 2 on A"
settled 2 "$B" "$L1" "$A" "$LEG2" "$RA" "$F2"

echo "== 3  B -> A, the Rust wallet sends"
export WALLET_DATA_DIR="$D/refwallet"; unset WALLET_SEED
refwallet() { timeout 300 "$REF_WALLET_BIN" "$@" --relay "$RELAY_URL" --network "$CLD_CHAIN" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -vE '^\S*(INFO|WARN|ERROR)|^\[' ; }
refdep() { python3 -I -c "import json,sys; print([d['deposit_id'] for d in json.load(open(sys.argv[1])) if d['alias']==sys.argv[2]][0])" "$WALLET_DATA_DIR/deposits.json" "$1"; }
refwallet open "$B" --alias cb | grep -q created || fail "3: reference wallet open on B"
refwallet open "$A" --alias ca | grep -q created || fail "3: reference wallet open on A"
credit_b "$(refdep cb)" 5000000
routes() { grep -a '^(:ROUTE ' "$D/log" | sort -u | grep -c ':DONE'; }
was=$(routes); out=$(refwallet route cb ca 2000); grep -q "Routed transfer complete" <<<"$out" || fail "3: $(tail -4 <<<"$out")"
more() { [ "$(routes)" -gt "$was" ]; }
poll 300 more || fail "3: the courier did not finish the route: $(tail -3 "$D/log")"
F3=$(( 2000000 - $(sed -nE 's/.*Route fee: ([0-9]+) msats.*/\1/p' <<<"$out") ))
[ "$(bal "$A" "$(refdep ca)")" = "$F3" ] || fail "3: the Rust wallet holds $(bal "$A" "$(refdep ca)") on A, not $F3"
echo "   3: the Rust wallet sent 2000000 and received $F3"

# What the courier gained and paid, leg by leg.  Its operators' fees are what is left over.
A1=$(bal "$A" "$KA"); B1=$(bal "$B" "$KB")
FA=$(( A0 + 2000000 - F2 - F3 - A1 )); FB=$(( B0 - F1 + 4000000 - B1 ))
echo "   the courier: A $A0 -> $A1 (operator fees $FA), B $B0 -> $B1 (operator fees $FB)"
[ "$FA" -ge 0 ] && [ "$FB" -ge 0 ] || fail "the courier holds more than its legs paid"
[ $(( A1 + B1 )) -ge $(( A0 + B0 )) ] || fail "the courier lost $(( A0 + B0 - A1 - B1 )) msat on three routes: its fee does not cover its operators'"
grep -a "LOST" "$D/log" && fail "the courier reports a loss"
echo "PASS: a cl courier carried three routes between a cl and a Rust operator, over two restarts, with a cl and a Rust wallet."
