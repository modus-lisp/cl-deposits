#!/usr/bin/env bash
# redteam/check-quorum-freeze.sh [cl|rust|outsider|residue|cl-rust|rust-cl] — a quorum that expires with its operator gone: the
# members confiscate respectfully, a lottery winner acquires custody, and then nobody rotates the vault
# into a quorum.  Open on signet until 2026-12 (seven ledgers frozen); ruled 2026-12-16: the winner rotates.
#
# ATTACK: a cl ledger formed with a short expiry (FORM_EXPIRY, 30 blocks); its operator is stopped right
# after formation (an operator that walks away).  The chain runs past the expiry; the members dispute the
# expired quorum, confiscate, and one wins the lottery and records the DisputeAcquire: it now holds the
# depositors' funds alone.
#   cl        five cl members.  The winner leaves four, so its new quorum is three of them.
#   rust      four cl members and the reference node R.  The cl members withhold their reveals, so R is
#             the only one that can claim: a Rust winner, its rotation cosigned by cl members.
#   cl-rust   four cl members and the reference node R (a quorum is 3, 5 or 7), restarted with a
#             wait of 720 blocks past the expiry, and so enters no first-round dispute.  Once a cl member has won, one other
#             cl member is stopped: the winner is left two cl members and R, and needs all three.  It must seat R (asked at R's own ledger, where a reference member answers).
#   rust-cl   four cl members and R; as `rust`, and once R has won one cl member is stopped: no member
#             to spare, a Rust winner that needs every one of the three cl former members left.
#   outsider  three cl members.  The winner leaves two, so it needs one operator from outside, with
#             collateral on chain (DEP-06 §Phase 4 "Whom it seats"): OUT, whose own ledger is formed first.
#   residue   five cl members, and an operator that cheats before it walks away: it never credits a wallet's
#             offer payment of 400 sats, too small for the confiscation to pay out.  The members dispute it
#             on that payment, not on the expiry.  The winner is killed as soon as it has won.  Until
#             2026-12 a winner credited such a payment before its QuorumBegin, which no member then cosigned:
#             the operator could freeze the ledger in the winner's hands for 400 sats; and one killed there
#             never credited it at all, which is proof 11 against it.
# PASS = all of (DEP-06 §Phase 4, "The acquirer's rotation"), read by redteam/quorum-freeze-verdict.lisp
# from a member's replica and bitcoind, never from what a node says of itself:
#   - a QuorumBegin after the DisputeAcquire, no later than OWED blocks (service_response_blocks, 72 when
#     no member declares one) after it by the signed block heights;
#   - cosigned by a majority of the members it declares, with nothing but the quorum's own operations
#     between the two;
#   - its outpoint exists, confirmed and unspent, at the recorded value, and pays the script rebuilt from
#     the custodian and the declared members: not merely some address;
#   - reserves at least the ledger's obligations, and the depositor's balance what it was;
#   - the claim output is spent, and into that vault, whole but for fees;
#   - residue: the payment, on record before the acquire, is credited once, whole, after the QuorumBegin,
#     cosigned by that quorum, by the block DEP-06 §Residue makes it due at;
# and then: every member holds L at the winner's chain, the old depositor reads its balance from the
# winner, and a new wallet opens a deposit.
# PROVES NOTHING (INVALID): the residue payment on no record; no confiscation, no win (or another winner than the mode is about), or too few
# live nodes to seat a quorum.
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"; WAIT=${WAIT:-1800}
source "$(dirname "$0")/_lib.sh"
MODE=${1:-cl}; R=${R:-ref7}
OWED=${OWED:-72}   # DEP-05 service_response_blocks; form_ledger declares none
MSAT=20000000
live() { case $1 in ref*) ref_running "$1";; *) [ -n "$(cld_ctl "$1" '(:info)' 2>/dev/null)" ];; esac; }
case $MODE in
  cl|residue) pick OP M1 M2 M3 M4 M5; CL=($M1 $M2 $M3 $M4 $M5); ALL=("${CL[@]}");;
  rust)     pick OP M1 M2 M3 M4;    CL=($M1 $M2 $M3 $M4);     ALL=("${CL[@]}" "$R");;
  outsider) pick OP M1 M2 M3 OUT;   CL=($M1 $M2 $M3);         ALL=("${CL[@]}");;
  cl-rust|rust-cl) pick OP M1 M2 M3 M4; CL=($M1 $M2 $M3 $M4); ALL=("${CL[@]}" "$R");;
  *) echo "usage: $0 [cl|rust|outsider|residue|cl-rust|rust-cl]" >&2; exit 2;;
esac
RWIN=""; case $MODE in rust|rust-cl) RWIN=1;; esac   # the modes about a Rust winner
SEATED=""                                            # a key the new quorum must seat
RLOG="$CLD_ROOT/$R/node.log"
SPARE=""                                             # the cl member stopped after the win (cl-rust, rust-cl)
cleanup() {
  [ -z "$SPARE" ] || cld_running $SPARE || start_cld $SPARE >/dev/null 2>&1
  cld_running $OP || start_cld $OP >/dev/null 2>&1
  if [ $MODE = residue ]; then cld_ctl $OP "(:adversary :set :withhold-credit nil)" >/dev/null 2>&1; fi
  if [ $MODE = cl-rust ]; then stop_ref $R >/dev/null 2>&1; start_ref $R >/dev/null 2>&1; fi
  [ -n "$RWIN" ] || return 0
  "$CLD_SRC/devnet/regtest-net.sh" ticker start
  for n in "${CL[@]}"; do cld_ctl $n "(:adversary :set :withhold-reveal nil)" >/dev/null 2>&1; done
  stop_ref $R >/dev/null 2>&1; start_ref $R >/dev/null 2>&1
}
trap cleanup EXIT
if [ -n "$RWIN" ]; then
  # It must be in the first round, whatever wait it was started with (DEP-05: 144 blocks by default).
  stop_ref $R >/dev/null 2>&1; REF_EXTRA_ENV="DEPOSITS_AUTO_DISPUTE_GRACE_BLOCKS=3" start_ref $R >/dev/null || invalid "$R did not restart"
  RPUB=$(ref_pubkey $R); [ -n "$RPUB" ] || invalid "no pubkey for $R"
  RADDR=$(bcli deriveaddresses "$(bcli getdescriptorinfo "wpkh($RPUB)" | python3 -c 'import json,sys; print(json.load(sys.stdin)["descriptor"])')" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0])')
  wcli sendtoaddress "$RADDR" 0.5 >/dev/null && mine 2 >/dev/null || invalid "could not fund $R's pledge at $RADDR"
fi
if [ $MODE = cl-rust ]; then
  stop_ref $R >/dev/null 2>&1; REF_EXTRA_ENV="DEPOSITS_AUTO_DISPUTE_GRACE_BLOCKS=720" start_ref $R >/dev/null || invalid "$R did not restart"
  RPUB=$(ref_pubkey $R); [ -n "$RPUB" ] || invalid "no pubkey for $R"; SEATED=$RPUB
fi
for n in "${ALL[@]}" ${OUT:-}; do live $n || invalid "$n is not answering: too few live nodes to seat a quorum"; done
ROW=${REDTEAM_QF:-QF$RANDOM}; [ $MODE = cl ] || ROW+="-$MODE"   # a row names one ledger
if [ $MODE = outsider ]; then
  OL=$(COLLATERAL_SATS=25000000 form_ledger "${ROW}o" $OUT "" $M1 $M2 $M3) || invalid "the outsider's own ledger did not form"
  echo "== $OUT operates $OL, with collateral on chain"
fi
[ $MODE = residue ] && FORM_EXPIRY=${FORM_EXPIRY:-4320}   # the proof needs an update 72 blocks after the payment
L=$(COLLATERAL_SATS=25000000 FORM_EXPIRY=${FORM_EXPIRY:-30} RESP=${RESP:-5} form_ledger "$ROW" $OP "" "${ALL[@]}") || exit 1; echo "== ledger $L"
FROM=$(fresh_deposits "$ROW" $OP "$L" 1 $MSAT | head -1); [ -n "$FROM" ] || fail "no deposit on the ledger"
VAULT=$(cld_ctl $OP '(:vaults)' | tr '()' '\n\n' | grep -F "\"$L\"" -A1 | grep -oE '[0-9a-f]{64}:[0-9]+' | tail -1)
[ -n "$VAULT" ] || fail "no vault for $L"
[ -n "$RWIN" ] && for n in "${CL[@]}"; do expect "$(cld_ctl $n "(:adversary :set :withhold-reveal t)")"; done
RESIDUE=""
if [ $MODE = residue ]; then
  taint $OP; expect "$(cld_ctl $OP "(:adversary :set :withhold-credit t)")" "withhold switch on $OP"
  r=$("$CLD_SRC/devnet/cld-wallet.sh" wqr "$L" offer 1000); expect "$r" "wqr offer"
  RADDR=$(sx "$r" ":FUNDING-ADDRESS"); RDESC=$(sx "$r" ":DESCRIPTOR")
  ROFFER=$(printf '%s' "$r" | python3 -c 'import sys,json; s=sys.stdin.read(); print(json.JSONDecoder().raw_decode(s.split(":OFFER ",1)[1])[0])')
  RTX=$(wcli sendtoaddress "$RADDR" 0.000004); [ -n "$RTX" ] || invalid "could not pay the offer"
  mine 8 >/dev/null; sleep 10; RV=$(outpoint_vout "$RTX" "$RADDR"); [ -n "$RV" ] || invalid "$RTX does not pay $RADDR"
  RESIDUE="$RTX:$RV:400000"
  # What convicts it: an update it signs 72 blocks (DEP-05 service_response_blocks) after the payment.
  mine 72 >/dev/null; sleep 10
  [ -n "$(sx "$("$CLD_SRC/devnet/cld-wallet.sh" wql "$L" open)" ":DEPOSIT")" ] || invalid "$OP signed no late update"
  sleep 10
  expect "$(cld_ctl $M1 "(:uncredited-offer-proof :ledger \"$L\" :offer $(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$ROFFER") :descriptor \"$RDESC\" :txid \"$RTX\" :vout $RV)")" "uncredited-offer-proof"
  echo "== $OP left $RTX:$RV (400 sats) uncredited, and a member proved it"
fi
echo "== $OP walks away"
stop_cld $OP
fault_landed "$L" "operator stopped$([ $MODE = residue ] && echo ", a payment uncredited" || echo " before expiry")"
echo "== waiting for the confiscation of $VAULT"
CONF=""
for i in $(seq 1 $((WAIT / 5))); do
  [ -z "$(bcli gettxout "${VAULT%:*}" "${VAULT#*:}" true 2>/dev/null | head -1)" ] && CONF=$(spender_of "${VAULT%:*}" "${VAULT#*:}") && [ -n "$CONF" ] && break
  [ $((i % 3)) -eq 0 ] && mine 1 >/dev/null; sleep 5
done
[ -n "$CONF" ] || invalid "proves nothing: the vault was not confiscated within ${WAIT}s"
echo "== confiscation $CONF; waiting for a winner"
# The lone revealer claims once the others' reveals are overdue (72 blocks), with a subset claim the
# recovery voters attest over several of its passes: minutes.  The ticker stands still meanwhile: with
# it the chain reached round 2's arm window about 150 blocks on in ten minutes, the cl members revealed
# there (the switch withholds round 1's), and one of them won (1216-smoke2: cld1887, INVALID).
if [ -n "$RWIN" ]; then
  "$CLD_SRC/devnet/regtest-net.sh" ticker stop
  for i in $(seq 1 8); do mine 10 >/dev/null; sleep 5; done
fi
# acquired NODE KEY16 — the state of KEY16's fork of L, as NODE holds it: (:OPERATOR "key" :SEQ n :STATE :S
acquired() { cld_ctl $1 "(:forks :ledger \"$L\")" 2>/dev/null | grep -oE "\(:OPERATOR \"$2\" :SEQ [0-9]+ :STATE :[A-Z]+" | head -1; }
# verdict — quorum-freeze-verdict.lisp on M1's replica; "WAIT ..." while the rotation is not recorded there.
verdict() {
  local out
  out=$(cd "$CLD_SRC" && QFV_LEDGER="$(cld_dir $M1)/ledger_${L:0:16}.json" QFV_BCLI="$BCLI" QFV_OWED=$OWED QFV_NETWORK=$CLD_CHAIN \
        QFV_DEPOSIT="$FROM" QFV_MSAT=$MSAT QFV_RESIDUE="$RESIDUE" QFV_SEATED="$SEATED" CL_SOURCE_REGISTRY="$(cld_registry)" \
        "${CLD_SBCL:-/usr/bin/sbcl}" --noinform --non-interactive --load redteam/quorum-freeze-verdict.lisp 2>/dev/null | grep -E '^(OK|FAIL|ERROR) ')
  case "$out" in
    *"NO RECORD of the residue"*) echo "ERROR proves nothing: $out";;
    *"FAIL no OnchainCredit of the residue yet"*) echo "WAIT $out";;
    *"FAIL no DisputeAcquire"*|*"FAIL no QuorumBegin"*) echo "WAIT $out";;
    "") echo "ERROR the verdict printed nothing";;
    *) echo "$out";;
  esac
}
WIN=""; WON_AT=""
for i in $(seq 1 $((WAIT / 5))); do
  for n in "${ALL[@]}"; do
    case $n in
      ref*) [[ "$(acquired $M1 "${RPUB:0:16}")" == *":STATE :NORMAL" ]] && { WIN=$n; break; };;
      *) cld_ctl $n '(:log)' 2>/dev/null | tr '"' '\n' | grep -qE "dispute ${L:0:8}:.*: won" && { WIN=$n; break; };;
    esac
  done
  [ -n "$WIN" ] && { WON_AT=$(bcli getblockcount); break; }
  [ $((i % 6)) -eq 0 ] && mine 1 >/dev/null; sleep 5
done
[ -n "$WIN" ] || invalid "proves nothing: no member won $L's lottery within ${WAIT}s"
[ -n "$RWIN" ] && "$CLD_SRC/devnet/regtest-net.sh" ticker start
[ -n "$RWIN" ] && [ "$WIN" != "$R" ] && invalid "$WIN won the lottery, not $R: this mode is about a Rust winner"
[ $MODE = cl-rust ] && [ "$WIN" = "$R" ] && invalid "$R won the lottery: this mode is about a cl winner that needs it"
WK=$(pubkey_of $WIN)
case $MODE in cl-rust|rust-cl)   # now, before the winner's claim confirms and it asks anyone
  for n in "${CL[@]}"; do [ "$n" = "$WIN" ] || SPARE=$n; done; stop_cld $SPARE; echo "== $SPARE stopped: $WIN is left exactly three former members"
  left=(); for n in "${CL[@]}"; do [ "$n" = "$SPARE" ] || left+=("$n"); done; CL=("${left[@]}"); ALL=("${left[@]}" "$R");;
esac
[ $MODE = residue ] && { echo "== killing $WIN, which has just won"; stop_cld $WIN; start_cld $WIN >/dev/null || invalid "$WIN did not restart"; }
# the residue is due half of OWED after a QuorumBegin as late as it may be (DEP-06 §Residue)
LAST=$((WON_AT + OWED + 6)); [ $MODE = residue ] && LAST=$((LAST + (OWED + 1) / 2))
echo "== $WIN won by block $WON_AT; it owes a rotation $OWED blocks after its DisputeAcquire"
V="WAIT"
while [ "$(bcli getblockcount)" -le $LAST ]; do
  V=$(verdict); case "$V" in WAIT*|ERROR*) ;; *) break;; esac
  mine 1 >/dev/null; sleep ${PACE:-8}
done
AT=$(bcli getblockcount)
case $WIN in
  ref*) sed 's/\x1b\[[0-9;]*m//g' "$RLOG" | grep -aF "${L:0:16}" | grep -iE "acquisition|rotat" | tail -5;;
  *) cld_ctl $WIN '(:log)' 2>/dev/null | tr '"' '\n' | grep -F "${L:0:8}" | grep -iE "acquisition|continues under" | tail -5;;
esac | cut -c1-300 | sed "s/^/   $WIN: /"
case "$V" in
  OK*) echo "== $V";;
  ERROR*) invalid "$V";;
  WAIT*)
    up=0; for n in "${ALL[@]}"; do [ "$n" = "$WIN" ] || { live $n && up=$((up + 1)); }; done
    need=3; [ $MODE = outsider ] && { need=2; live $OUT || invalid "the outsider $OUT is down: too few live nodes to seat a quorum"; }
    live $WIN || invalid "$WIN is down"
    [ $up -ge $need ] || invalid "only $up of the old quorum still answer ($need needed): too few live nodes to seat a quorum"
    case "$V" in *"no OnchainCredit of the residue"*) fail "$WIN rotated $L and has not credited its residue by block $AT: ${V#WAIT }";; esac
    fail "$WIN has held $L's funds alone for $((AT - WON_AT)) blocks since its win and recorded no rotation (DEP-06 §Phase 4: due in $OWED)";;
  *) fail "$(echo "$V" | sed 's/^FAIL //' | paste -sd';')";;
esac
if [ $MODE = outsider ]; then case "$V" in *"members=3"*) ;; *) fail "the new quorum is not two former members and one outsider: $V";; esac; fi
case $MODE in cl-rust|rust-cl) case "$V" in *"members=3"*) ;; *) fail "the new quorum is not the three former members: $V";; esac;; esac
echo "== rotated by block $AT; do the members follow?"
tip() { cld_ctl "$1" "(:tip :ledger \"$L\")" 2>/dev/null | grep -oE ':TIP "[0-9a-f]{64}"'; }
for n in "${CL[@]}"; do
  ok=""; for i in $(seq 1 24); do want=$(tip $M1); [ -n "$want" ] && [ "$(tip $n)" = "$want" ] && { ok=1; break; }; sleep 5; done
  [ -n "$ok" ] || { live $n || invalid "$n went down during the run"; fail "$n does not hold $L at $M1's tip: $(tip $n)"; }
done
out=$("$CLD_SRC/devnet/cld-wallet.sh" w1 "$L" balance "$FROM")
[ "$(sx "$out" ":BALANCE")" = "$MSAT" ] || fail "the old depositor reads ${out:-no reply} from $WIN, not $MSAT msats"
out=$("$CLD_SRC/devnet/cld-wallet.sh" "wqf" "$L" open); [ -n "$(sx "$out" ":DEPOSIT")" ] || fail "$L does not serve under $WIN: ${out:-no reply}"
V=$(verdict); case "$V" in OK*) ;; *) fail "after serving: $V";; esac
echo "PASS: $WIN ($MODE, ${WK:0:16}), custodian by lottery, rotated $L: ${V#OK }; its members follow, the depositor's balance stands, and it serves."
