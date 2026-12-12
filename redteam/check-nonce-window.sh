#!/usr/bin/env bash
# redteam/check-nonce-window.sh — operation replay around the nonce / expiry window (DEP-17 §nonce and
# expiry, DEP-05 §Operation expiry window, QuorumBegin TLV 375 max_op_expiry_blocks, default 1008).
#
# ATTACKS, on a fresh ledger (cl operator OP, members cl M1, ref6, ref7: a majority needs a reference
# cosignature, so both implementations judge every operation):
#   1. window edge: a transfer whose expiry is EXACTLY update height + 1008 (members MUST cosign it),
#      then one whose expiry is one block beyond (an operator MAY refuse; cl's does, ExpiryBeyondWindow);
#   2. GC'd-nonce replay: an ExitRequest expiring 4 blocks ahead is accepted; the chain passes its
#      expiry; the deposit signs another operation (the signed-header rulesets drop expired nonce
#      entries then, so the first one's nonce is garbage-collected); the IDENTICAL signed exit is
#      sent again.  Forgetting the nonce must not make it new: it is refused as EXPIRED;
#   3. flood: FLOOD (40) transfers with unique nonces inside the window; per-operation latency must
#      stay flat (the nonce set is a keyed set pruned by expiry; cl 043e631, Rust 8cac91f).
# PASS = the edge transfer commits and the next is refused for the window; the replay is refused as
#   expired (not merely "replayed", and never applied); the last tenth of the flood is no slower than
#   twice the first tenth plus 5 s; nobody disputes the ledger.  Bounded nonce-set GROWTH is pinned
#   deterministically by the shared vector nonce_window.json ("a stream of unique nonces keeps only
#   the entries still live", "a nonce replayed after its entry was dropped meets its own expiry").
# PROVES NOTHING (FAIL) if the ledger records no window of 1008, or the first exit was not accepted.
# Guards: the nonce-window rework (spec e217265, cl 043e631, Rust 8cac91f), which dropped expired
# nonces for the first time; before it nothing was ever dropped, so a GC'd-nonce replay could not
# happen and was never tested.
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"
source "$(dirname "$0")/_lib.sh"
FLOOD=${FLOOD:-40}; REFS=${REFS-"ref6 ref7"}
pick OP M1
ROW=${REDTEAM_NW:-NW$RANDOM}
L=$(COLLATERAL_SATS=25000000 form_ledger "$ROW" $OP "" $M1 $REFS) || exit 1; echo "== ledger $L"
mapfile -t DEPS < <(fresh_deposits "$ROW" $OP "$L" 2); FROM=${DEPS[0]:-}; TO=${DEPS[1]:-}
[ -n "$FROM" ] && [ -n "$TO" ] || fail "no deposits on the ledger"
W="$CLD_SRC/devnet/cld-wallet.sh"
# The ticker would move the tip between our reading it and the operator dating the update.
"$CLD_SRC/devnet/regtest-net.sh" ticker stop
trap '"$CLD_SRC/devnet/regtest-net.sh" ticker start' EXIT
op_height() { sx "$(cld_ctl $OP '(:info)')" ":HEIGHT"; }
settle() { local t; t=$(bcli getblockcount); for i in $(seq 1 30); do [ "$(op_height)" = "$t" ] && return 0; sleep 2; done; fail "$OP's height stuck at $(op_height), tip $t"; }
log_mark $OP $M1

echo "== 1. window edge"
settle; tip=$(bcli getblockcount)
# The wallet signs expiry = HEIGHT + 144: HEIGHT = tip + 864 gives expiry tip + 1008.
out=$($W w1 "$L" transfer "$FROM" "$TO" 100000 $((tip + 864)) 2>&1 | tail -2)
case "$out" in *":TRANSFER "*) echo "   expiry tip+1008 ($((tip + 1008))): committed";;
  *) fail "a transfer expiring exactly at the window (tip $tip + 1008) was not committed: $out";; esac
settle; tip=$(bcli getblockcount)
out=$($W w1 "$L" transfer "$FROM" "$TO" 100000 $((tip + 865)) 2>&1 | tail -2)
case "$out" in *":TRANSFER "*) fail "a transfer expiring one block past the window (tip $tip + 1009) was committed";;
  *ExpiryBeyondWindow*) echo "   expiry tip+1009: refused for the window ($out)";;
  *) fail "the transfer one block past the window was refused, but not for the window: $out";; esac
# The refusal names the window and the height it judged at: the edge above was the edge only if
# they are 1008 and this tip (else the first transfer proved nothing).
w=$(grep -oE 'max_op_expiry_blocks [0-9]+' <<<"$out" | grep -oE '[0-9]+$'); jh=$(grep -oE 'past height [0-9]+' <<<"$out" | grep -oE '[0-9]+$')
[ "$w" = 1008 ] || fail "proves nothing: the ledger's window is ${w:-unknown}, not 1008"
[ "$jh" = "$tip" ] || fail "proves nothing: the operator judged at height ${jh:-unknown}, not the tip $tip"

echo "== 2. a garbage-collected nonce, replayed"
HK="$CLD_ROOT/wallets/redteam-nonce-$ROW.key"; HADDR=$(wcli getnewaddress "" bech32m)
hw() { HOSTILE_ADDRESS=$HADDR CLD_RELAYS="$RELAY_URL" CL_SOURCE_REGISTRY="$(cld_registry)" timeout 300 "${CLD_SBCL:-/usr/bin/sbcl}" --noinform --non-interactive \
         --load "$CLD_SRC/devnet/hostile-wallet.lisp" -- "$HK" "$L" "$1" 2>&1 | grep -E '^\(:ACTION' | tail -1; }
HD=$(hw open | grep -oE ':DETAIL "[0-9a-f]+"' | grep -oE '[0-9a-f]{32,}')
[ -n "$HD" ] || fail "no hostile deposit"
read -r ftx fvout <"$S/redteam-$ROW.outpoint"
expect "$(cld_ctl $OP "(:credit :ledger \"$L\" :deposit \"$HD\" :msat 20000000 :txid \"$ftx\" :vout $fvout)")" "credit"
settle; tip=$(bcli getblockcount); N=$(( $(date +%s) * 10 ))
first=$(HOSTILE_DEPOSIT=$HD HOSTILE_NONCE=$N HOSTILE_HEIGHT=$((tip - 140)) hw exit)   # expiry tip + 4
echo "   first exit (nonce $N, expiry $((tip + 4))): $first"
[[ "$first" == *":REFUSED NIL"* ]] || fail "proves nothing: the first exit was not accepted: $first"
mine 6 >/dev/null; settle
second=$(HOSTILE_DEPOSIT=$HD HOSTILE_NONCE=$((N + 1)) HOSTILE_HEIGHT=$(bcli getblockcount) hw exit)
echo "   another exit (nonce $((N + 1))), which drops the expired entry: $second"
[[ "$second" == *":REFUSED NIL"* ]] || fail "the deposit's second exit was refused, so its nonce set was never pruned: $second"
replay=$(HOSTILE_DEPOSIT=$HD HOSTILE_NONCE=$N HOSTILE_HEIGHT=$((tip - 140)) hw exit)
echo "   the first exit again, byte for byte: $replay"
[[ "$replay" == *":REFUSED T"* ]] || fail "a replayed exit whose nonce was garbage-collected was accepted: $replay"
grep -qiE "expir" <<<"$replay" || fail "the replay was refused, but not as expired: $replay"

echo "== 3. a flood of $FLOOD unique nonces"
lat=()
for i in $(seq 1 "$FLOOD"); do
  t0=$(date +%s%N)
  out=$($W w1 "$L" transfer "$FROM" "$TO" 1000 "$(bcli getblockcount)" 2>&1 | tail -1)
  [[ "$out" == *":TRANSFER "* ]] || fail "flood transfer $i was not committed: $out"
  lat+=($(( ($(date +%s%N) - t0) / 1000000 )))
  [ $((i % 10)) -eq 0 ] && { mine 1 >/dev/null; settle; }
done
k=$(( FLOOD / 10 > 0 ? FLOOD / 10 : 1 ))
med() { printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }
early=$(med "${lat[@]:0:k}"); late=$(med "${lat[@]: -k}")
echo "   median latency: first $k $early ms, last $k $late ms"
[ "$late" -le $(( 2 * early + 5000 )) ] || fail "per-operation cost grew with the nonce set: $early ms -> $late ms"

for n in $OP $M1; do
  cld_ctl $n "(:forks :ledger \"$L\")" 2>/dev/null | grep -qE ":STATE :(DISPUTED|ARMED)" && fail "$n disputes the ledger"
done
echo "PASS: the window edge holds (tip+1008 cosigned, tip+1009 refused); a GC'd nonce replayed is refused as expired; $FLOOD unique nonces cost $early -> $late ms each."
