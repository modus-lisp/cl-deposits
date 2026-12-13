#!/usr/bin/env bash
# redteam/check-catchup-amplify.sh — cosign requests one to four updates ahead of a ledger's members,
# from a stranger key (redteam/catchup-spam.lisp), RATE (20) a second for SECONDS (120).
#
# ATTACK: deposits-rust eb7bbb0 made a member 1–4 updates behind a cosign request fetch the missing
# updates from the relay (#d + #n) before answering, as cl's member already did (catch-up-to, with
# no bound on the gap).  A cosign request is unauthenticated until its update is checked, so every
# request ahead of a member was a relay fetch on its one cosign lane, whoever sent it.
# PASS = while the spam runs: (1) the relay's REQ rate rises by no more than BOUND per second
#   (default: 2 per member, the DEP-05 bound of one catch-up per ledger every 2 s, each up to four
#   REQs on deposits-rust, plus slack) over the same-length baseline measured just before it;
#   (2) honest transfers keep committing, each within cosign_response_seconds (30 s); (3) every
#   member's process stays under CPU_CORES (1.5) cores on average.
# Before the bound (cl and Rust at next-deploy9) the REQ rate is roughly RATE x members.
# Guards: deposits-rust eb7bbb0 defect 2 (catch-up from the relay on a cosign request) and cl's
# unbounded catch-up-to in HANDLE-COSIGN; fixed by the shared gate (vector catchup_gate.json).
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"
source "$(dirname "$0")/_lib.sh"
RATE=${RATE:-20}; SECONDS_=${SPAM_SECONDS:-120}; CPU_CORES=${CPU_CORES:-1.5}
pick OP M1 M2 M3
# Q = 5: DEP-05 seats 3, 5 or 7 (Q = 4 failed begin-quorum, QUORUM-SIZE-INVALID, regtest 1213-063500).
MEMBERS="$M1 $M2 $M3 ref6 ref7"; NMEM=5; BOUND=${BOUND:-$(( 2 * NMEM + 4 ))}
ROW=${REDTEAM_CU:-CU$RANDOM}
L=$(COLLATERAL_SATS=25000000 form_ledger "$ROW" $OP "" $MEMBERS) || exit 1; echo "== ledger $L"
mapfile -t DEPS < <(fresh_deposits "$ROW" $OP "$L" 2); FROM=${DEPS[0]:-}; TO=${DEPS[1]:-}
[ -n "$FROM" ] && [ -n "$TO" ] || fail "no deposits on the ledger"
W="$CLD_SRC/devnet/cld-wallet.sh"
reqs() { curl -s -m 10 "http://127.0.0.1:$RELAY_PORT/stats" | grep -oE '"reqs":[0-9]+' | cut -d: -f2; }
pid_of() { case $1 in cld*) cld_pid "$1";; ref*) ref_pid "$1";; esac; }
cpu_ticks() { awk '{print $14 + $15}' "/proc/$1/stat" 2>/dev/null || echo 0; }
[ -n "$(reqs)" ] || fail "proves nothing: the relay's /stats has no REQ counter"

echo "== baseline: ${SECONDS_}s with no spam"
r0=$(reqs); sleep "$SECONDS_"; r1=$(reqs); base=$(( (r1 - r0) ))
echo "   $base REQs ($(( base / SECONDS_ ))/s)"

TIP=$(sx "$(cld_ctl $OP "(:tip :ledger \"$L\")")" ":SEQ"); H=$(bcli getblockcount)
declare -A T0; for n in $MEMBERS; do p=$(pid_of $n); T0[$n]="$p $(cpu_ticks "$p")"; done
echo "== spam: $RATE cosign requests/s for ${SECONDS_}s at seqs $((TIP + 2))..$((TIP + 5)) (tip $TIP)"
r2=$(reqs)
CLD_RELAYS="$RELAY_URL" CL_SOURCE_REGISTRY="$(cld_registry)" timeout $((SECONDS_ + 300)) "${CLD_SBCL:-/usr/bin/sbcl}" --noinform --non-interactive \
  --load "$CLD_SRC/redteam/catchup-spam.lisp" -- "$CLD_ROOT/wallets/redteam-spam-$ROW.key" "$L" "$TIP" "$H" "$RATE" "$SECONDS_" \
  >"$S/redteam-$ROW.spam" 2>&1 &
SPAM=$!
sleep 10
fault_landed "$L" "catch-up spam $RATE/s"
worst=0; n_ok=0; t_end=$(( $(date +%s) + SECONDS_ - 20 ))
while [ "$(date +%s)" -lt "$t_end" ]; do
  t0=$(date +%s%N); out=$($W w1 "$L" transfer "$FROM" "$TO" 1000 "$(bcli getblockcount)" 2>&1 | tail -1); dt=$(( ($(date +%s%N) - t0) / 1000000 ))
  [[ "$out" == *":TRANSFER "* ]] || fail "an honest transfer did not commit during the spam: $out"
  n_ok=$((n_ok + 1)); [ "$dt" -gt "$worst" ] && worst=$dt
  sleep 5
done
wait $SPAM; r3=$(reqs)
sent=$(grep -oE ':SENT [0-9]+' "$S/redteam-$ROW.spam" | grep -oE '[0-9]+')
[ "${sent:-0}" -ge $(( RATE * SECONDS_ / 2 )) ] || fail "proves nothing: the spammer sent ${sent:-0} requests"
spam=$(( r3 - r2 )); extra=$(( (spam - base) / SECONDS_ ))
echo "   $sent requests sent; relay REQs $spam (baseline $base): +$extra/s over baseline, bound $BOUND/s"
echo "   $n_ok honest transfers committed, the slowest in $worst ms"
cpu_bad=""
for n in $MEMBERS; do
  read -r p t <<<"${T0[$n]}"; t1=$(cpu_ticks "$p")
  c=$(awk -v a="$t" -v b="$t1" -v s="$SECONDS_" -v hz="$(getconf CLK_TCK)" 'BEGIN {printf "%.2f", (b - a) / hz / s}')
  echo "   $n: $c cores"
  awk -v c="$c" -v m="$CPU_CORES" 'BEGIN {exit !(c > m)}' && cpu_bad="$cpu_bad $n($c)"
done
[ "$worst" -le 30000 ] || fail "an honest transfer took $worst ms under the spam (cosign_response_seconds 30 s)"
[ "$extra" -le "$BOUND" ] || fail "the spam drove +$extra relay REQs/s over baseline (bound $BOUND/s): catch-up is not bounded"
[ -z "$cpu_bad" ] || fail "members over $CPU_CORES cores under the spam:$cpu_bad"
echo "PASS: $sent cosign requests ahead of the members cost +$extra relay REQs/s (bound $BOUND); $n_ok honest transfers committed (slowest $worst ms); CPU bounded."
