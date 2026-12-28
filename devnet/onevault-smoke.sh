#!/usr/bin/env bash
# devnet/onevault-smoke.sh — a one-vault (DEP-23) ledger through its life on the devnet
# (devnet/onevault.sh up: regtest, or with OV_NET=signet a private signet), by the nodes' control
# sockets and real blocks.  With a ticker (OV_BLOCK_EVERY) nothing is mined here: `mine N` waits
# for N blocks, and what follows a broadcast is read in the mempool or in a block.  With
# RESTARTS=1 the drawn key is killed during the key notice, its splice-in named, and started again.
#   a  op stages m1 m2 m3 + s1 s2, funds the vault, records the first QuorumBegin
#   b  a wallet deposit credited from an on-chain payment; a transfer; an exit requested
#   c  a rotation: rungs signed by the vault's keys, rung 0 mined (it pays the exit)
#   d  op equivocates; the keys prove it and step back, one records the removal, its move is mined
#      and splits the stake among the five keys
#   e  succession: the drawn key takes the seat, stages a quorum with n1, waits the key notice,
#      splices in collateral, records its first rotation; the ledger takes a credit again
# Every stage is read back from bitcoind and from every node.  Ends "N checks, M failures".
# Each run opens a new ledger; op is removed from it in d and can operate another.
source "$(dirname "$0")/onevault-env.sh"
W="$CLD_SRC/devnet/cld-wallet.sh"; RUN=$(date +%s)
NODES=("$OV_OPERATOR" "${OV_KEYS[@]}"); CHECKS=0; FAILS=0
step()  { printf '\n== %s\n' "$*"; }
check() { CHECKS=$((CHECKS+1)); local d=$1; shift; if "$@" >/dev/null 2>&1; then echo "ok    $d"; else FAILS=$((FAILS+1)); echo "FAIL  $d"; fi; }
eq()    { [ "$1" = "$2" ]; }
finish() { echo; echo "$CHECKS checks, $FAILS failures"; [ "$FAILS" -eq 0 ]; exit; }
need()  { [ -n "$1" ] || { echo "FAIL  $2: cannot go on"; FAILS=$((FAILS+1)); CHECKS=$((CHECKS+1)); finish; }; }
okp()   { case "$1" in *":STATUS :OK"*) return 0;; *) echo "      $1" >&2; return 1;; esac; }
wait_for() { local secs=$1 t0=$SECONDS; shift; until "$@" >/dev/null 2>&1; do [ $((SECONDS-t0)) -ge "$secs" ] && return 1; sleep 1; done; }
lf()    { cld_ctl "$1" "(:info)" | grep -o "(:ID \"$L\"[^)]*)" | grep -oE "$2 (\"[^\"]*\"|[^ )]+)" | head -1 | sed -E "s/^$2 //; s/\"//g"; }   # lf NODE :KEY — of ledger L
tip()   { sx "$(cld_ctl "$1" "(:tip :ledger \"$L\")")" ":TIP"; }
agree() { local t n; t=$(tip "${NODES[0]}"); [ -n "$t" ] || return 1; for n in "${NODES[@]}"; do [ "$(tip "$n")" = "$t" ] || return 1; done; }
all()   { local k=$1 v=$2 n; for n in "${NODES[@]}"; do [ "$(lf "$n" "$k")" = "$v" ] || return 1; done; }   # all :KEY VALUE — on every node
own_ledger() { local l; l=$(cld_ctl "$1" "(:info)" | grep -oE '\(:ID "[0-9a-f]{64}" :OWNED T' | head -1 | grep -oE '[0-9a-f]{64}')
               [ -n "$l" ] || l=$(sx "$(cld_ctl "$1" "(:open-ledger :reserves-id \"genesis:$1\")")" ":LEDGER"); echo "$l"; }
stage() { local by=$1 n=$2 role=$3   # BY stages node N in ROLE (0 member, 1 standby)
          okp "$(cld_ctl "$by" "(:add-member :ledger \"$L\" :member \"${PK[$n]}\" :member-ledger \"${OWN[$n]}\" :role $role :succession-max-msat 100000000000)")"; }
txj()   { bcli getrawtransaction "$1" true; }
jq_()   { python3 -c "import json,sys; t=json.load(sys.stdin); $1"; }
vout_of() { txj "$1" | jq_ "print([o['n'] for o in t['vout'] if o['scriptPubKey'].get('address')=='$2'][0])"; }
spender() { local t h; for t in $(bcli getrawmempool | jq_ "print(' '.join(t))"); do   # the tx spending TXID:VOUT, in the mempool
              txj "$t" | jq_ "sys.exit(0 if any(i.get('txid')=='$1' and i['vout']==$2 for i in t['vin']) else 1)" && { echo "$t"; return 0; }; done
            h=$(bcli getblockcount) || return 1   # or in one of the last blocks: a ticker's block may have taken it
            for h in $(seq "$h" -1 $((h - 12))); do
              t=$(bcli getblock "$(bcli getblockhash "$h")" 2 | jq_ "print(next((x['txid'] for x in t['tx'] for i in x['vin'] if i.get('txid')=='$1' and i.get('vout')==$2), ''))")
              [ -n "$t" ] && { echo "$t"; return 0; }; done; return 1; }
DEPTH=3; [ "$CLD_CHAIN" = regtest ] && DEPTH=1   # final_depth, and the depth of a credit
in_block() { [ "$(txj "$1" | jq_ "print(t.get('confirmations', 0) >= 1)")" = True ]; }
confirm() { if [ "$OV_BLOCK_EVERY" -gt 0 ]; then wait_for $(( OV_BLOCK_EVERY * 6 + 60 )) in_block "$1"; else mine 1; fi; }   # its block is mined, or waited for
spent() { [ -z "$(bcli gettxout "$1" "$2")" ]; }
balance() { sx "$("$W" "$1" "$L" balance "$2")" ":BALANCE"; }
pay_in() {   # pay_in WALLET DEPOSIT SATS — a funding offer, an on-chain payment, DEPTH blocks, the credit
  local o a id tx v
  o=$("$W" "$1" "$L" offer $(( $3 * 2 ))); a=$(sx "$o" ":FUNDING-ADDRESS"); id=$(printf '%s' "$o" | grep -oE 'offer_id\\":\\"[0-9a-f]{64}' | grep -oE '[0-9a-f]{64}')
  [ -n "$a" ] && [ -n "$id" ] || { echo "      no offer: $o" >&2; return 1; }
  tx=$(wcli sendtoaddress "$a" "$(python3 -c "print('%.8f' % ($3/1e8))")") && mine "$DEPTH" && v=$(vout_of "$tx" "$a") || return 1
  # the operator credits at the depth its offer signed (credit_confirmations) and reads its chain's height
  # every few seconds: just after the block it may still answer "not yet", and a wallet asks again
  local r i; for i in $(seq 1 30); do
    r=$("$W" "$1" "$L" complete-offer "$id" "$tx" "$v"); case "$r" in *"not yet: the payment has"*) sleep 2;; *) break;; esac
  done
  okp "$r"
}

step "0  the devnet"
for n in "${NODES[@]}" "$OV_FRESH"; do cld_running "$n" || { echo "$n is not running: devnet/onevault.sh up"; exit 1; }; done
declare -A PK OWN ADDR
for n in "${NODES[@]}" "$OV_FRESH"; do PK[$n]=$(cld_pubkey "$n"); ADDR[$n]=$(sx "$(cld_ctl "$n" "(:address)")" ":ADDRESS"); echo "   $n ${PK[$n]}"; done
echo "   height $(bcli getblockcount), relay $RELAY_URL"

step "a  a quorum of 3 + 2 is seated on a funded vault"
for n in "${OV_KEYS[@]}"; do OWN[$n]=$(own_ledger "$n"); check "$n declares a ledger of its own" [ -n "${OWN[$n]}" ]; done
L=$(sx "$(cld_ctl op "(:open-ledger :reserves-id \"genesis:onevault:$RUN\" :reserves-msat 20000000000 :collateral-msat 30000000000)")" ":LEDGER")
need "$L" "op opens the ledger"; echo "   ledger $L"
for n in "${OV_MEMBERS[@]}"; do check "op stages $n as a member" stage op "$n" 0; done
for n in "${OV_STANDBYS[@]}"; do check "op stages $n as a standby" stage op "$n" 1; done
PREP=$(cld_ctl op "(:prepare-quorum :ledger \"$L\")"); VAULT=$(sx "$PREP" ":ADDRESS"); need "$VAULT" "the vault's address: $PREP"
FTX=$(wcli sendtoaddress "$VAULT" 0.5); mine 3; FV=$(vout_of "$FTX" "$VAULT"); need "$FV" "the funding output"
echo "   vault $VAULT funded by $FTX:$FV"
QB=$(cld_ctl op "(:begin-quorum :ledger \"$L\" :txid \"$FTX\" :vout $FV :sats 20000000 :collateral-sats 30000000)")
check "op records the first QuorumBegin" okp "$QB"
check "signed by at least three of the keys it seats" [ "$(sx "$QB" ":COSIGS")" -ge 3 ]
check "the vault is unspent on chain and holds 0.5 BTC" eq "$(bcli gettxout "$FTX" "$FV" | jq_ "print(t['value'], t['scriptPubKey']['address'])")" "0.5 $VAULT"
check "all six nodes agree on the tip" wait_for 30 agree
check "on every node the quorum is active" all :QUORUM :ACTIVE
check "with three members" all :MEMBERS 3
check "two standbys" all :STANDBYS 2
check "the vault's address" all :RESERVES-ID "$VAULT"
check "and op as operator" all :OPERATOR "${PK[op]}"

step "b  a deposit is credited from an on-chain payment, moved, and an exit requested"
D1=$(sx "$("$W" "w1-$RUN" "$L" open)" ":DEPOSIT"); D2=$(sx "$("$W" "w2-$RUN" "$L" open)" ":DEPOSIT")
check "two wallets open deposits" [ -n "$D1" -a -n "$D2" ]
check "w1 pays 500000 sats to a funding offer's address and is credited" pay_in "w1-$RUN" "$D1" 500000
check "w1's balance is 500000000 msat" eq "$(balance "w1-$RUN" "$D1")" 500000000
T=$("$W" "w1-$RUN" "$L" transfer "$D1" "$D2" 200000000 "$(bcli getblockcount)")
check "w1 locks a transfer of 200000000 msat to w2" [ -n "$(sx "$T" ":TRANSFER")" ]
check "and completes it with the preimage" okp "$("$W" "w1-$RUN" "$L" complete "$(sx "$T" ":TRANSFER")" "$(sx "$T" ":PREIMAGE")")"
# DEP-07: the lock declares the fee its deposit's schedule asks (2 msat and 20 bps: 400002), and the operator collects it
check "balances 299599998 / 200000000: the transfer and its fee of 400002 left w1" eq "$(balance "w1-$RUN" "$D1") $(balance "w2-$RUN" "$D2")" "299599998 200000000"
EXIT_ADDR=$(wcli getnewaddress)
check "w2 asks to exit 50000 sats on chain" [ -n "$(sx "$("$W" "w2-$RUN" "$L" exit "$D2" 50000000 "$EXIT_ADDR" "$(bcli getblockcount)")" ":EXIT-REQUEST")" ]
check "the exit is locked in its deposit" eq "$(sx "$("$W" "w2-$RUN" "$L" balance "$D2")" ":LOCKED")" 50000000
check "all six nodes agree on the tip" wait_for 30 agree

step "c  a rotation: the vault's keys sign the rungs, rung 0 is mined"
for n in "${OV_MEMBERS[@]}"; do stage op "$n" 0; done; for n in "${OV_STANDBYS[@]}"; do stage op "$n" 1; done
check "op stages the same five again" eq "$(lf op :STAGED)" 5
check "op plans the rotation" okp "$(cld_ctl op "(:rotate-vault :ledger \"$L\")")"
QB=$(cld_ctl op "(:begin-quorum :ledger \"$L\")"); R0=$(sx "$QB" ":TXID")
check "op records its QuorumBegin and the rungs are signed" [ -n "$R0" -a "$R0" != NIL ]
check "the record names four rungs" eq "$(sx "$QB" ":RUNGS" | wc -w)" 4
need "$([ "$R0" != NIL ] && echo "$R0")" "rung 0: $QB"
check "rung 0 is broadcast, spending the funded vault" eq "$(spender "$FTX" "$FV")" "$R0"
confirm "$R0"
check "rung 0 confirms, spending the funded vault" eq "$(txj "$R0" | jq_ "print(t.get('confirmations', 0) >= 1, t['vin'][0]['txid'], t['vin'][0]['vout'])")" "True $FTX $FV"
check "with three signatures by the vault's keys and no more" eq "$(txj "$R0" | jq_ "print(sum(1 for w in t['vin'][0]['txinwitness'][:-2] if len(w) in (128, 130)))")" 3
VAULT2=$(txj "$R0" | jq_ "print(t['vout'][0]['scriptPubKey']['address'])")
check "the old vault is spent" spent "$FTX" "$FV"
check "all six nodes agree on the tip" wait_for 30 agree
check "every node names rung 0's first output as the vault" all :RESERVES-ID "$VAULT2"
check "rung 0 pays w2's exit" [ "$(txj "$R0" | jq_ "print(sum(round(o['value']*1e8) for o in t['vout'] if o['scriptPubKey'].get('address')=='$EXIT_ADDR'))")" -gt 49000 ]
check "and the exit left w2's deposit: 150000000 msat, nothing locked" eq "$("$W" "w2-$RUN" "$L" balance "$D2")" "(:BALANCE 150000000 :LOCKED 0)"

step "d  the operator equivocates: proof, step back, removal, the stake split on chain"
check "w1 is credited 100000 sats more (the update op will sign a twin of)" pay_in "w1-$RUN" "$D1" 100000
wait_for 30 agree; SEQ0=$(lf m1 :SEQ); TIP0=$(tip m1); OWED=$(lf m1 :OBLIGATIONS)
check "every node holds that credit at the tip" agree
VSATS=$(bcli gettxout "$R0" 0 | jq_ "print(round(t['value']*1e8))")
check "op publishes a conflicting update at its tip sequence" okp "$(cld_ctl op "(:equivocate :ledger \"$L\")")"
recorded() { local n; for n in "${OV_KEYS[@]}"; do [ "$(lf "$n" :VACANT)" = T ] || return 1; done; }
check "the keys' nodes record a removal: the ledger is vacant on all five" wait_for 120 recorded
for n in "${OV_KEYS[@]}"; do check "$n verified the equivocation proof" bash -c "grep -aq 'fraud proof EQUIVOCATION on ${L:0:8} verified' '$(cld_dir "$n")/node.log'"; done
REC=""; for n in "${OV_KEYS[@]}"; do grep -aq "removal recorded on ${L:0:8} at seq" "$(cld_dir "$n")/node.log" && REC="$REC $n"; done
check "one key recorded it, the one whose turn it was:$REC" [ "$(echo $REC | wc -w)" -eq 1 ]
check "all six nodes agree on the tip, the removed operator's too" wait_for 30 agree
check "the removal took the place of the update op signed twice: sequence $SEQ0 again, another tip" [ "$(lf m1 :SEQ)" = "$SEQ0" -a "$(tip m1)" != "$TIP0" ]
bal_all() { local n; for n in "${NODES[@]}"; do [ "$(sx "$(cld_ctl "$n" "(:balance :ledger \"$L\" :deposit \"$D1\")")" ":BALANCE")" = "$1" ] || return 1; done; }
check "the twinned credit is off every replica: w1 stands at 299599998 msat" bal_all 299599998
check "no node has an operator for the ledger" all :OPERATOR NIL
# a vault holds whole sats: what is owed, to the sat above (a transfer's fee left it short of one)
sat_above() { echo $(( ($1 + 999) / 1000 * 1000 )); }
check "the books hold what is owed, to the sat above, and no collateral" eq "$(lf m1 :RESERVES) $(lf m1 :COLLATERAL)" "$(sat_above "$(lf m1 :OBLIGATIONS)") 0"
MOVE=$(wait_for 60 spender "$R0" 0 && spender "$R0" 0); need "$MOVE" "the removal's move in the mempool"
echo "   move $MOVE"; confirm "$MOVE"
check "the move confirms, spending the vault" eq "$(txj "$MOVE" | jq_ "print(t.get('confirmations', 0) >= 1, t['vin'][0]['txid'], t['vin'][0]['vout'])")" "True $R0 0"
check "signed by three of the vault's keys" eq "$(txj "$MOVE" | jq_ "print(sum(1 for w in t['vin'][0]['txinwitness'][:-2] if len(w) in (128, 130)))")" 3
VAULT3=$(txj "$MOVE" | jq_ "print(t['vout'][0]['scriptPubKey']['address'])")
check "its first output is the next vault, as every node names it" all :RESERVES-ID "$VAULT3"
check "holding what the ledger owes its depositors, to the sat above" eq "$(txj "$MOVE" | jq_ "print(round(t['vout'][0]['value']*1e8)*1000)")" "$(sat_above "$(lf m1 :OBLIGATIONS)")"
SHARES=$(txj "$MOVE" | jq_ "
a={$(for n in "${OV_KEYS[@]}"; do printf "'%s':'%s'," "${ADDR[$n]}" "$n"; done)}
s=sorted((a.get(o['scriptPubKey'].get('address'),'?'), round(o['value']*1e8)) for o in t['vout'][1:-1])
print(' '.join('%s=%d' % x for x in s))")
echo "   shares: $SHARES"
check "five more outputs, one at each key's own address" eq "$(echo "$SHARES" | sed -E 's/=[0-9]+//g')" "$(printf '%s\n' "${OV_KEYS[@]}" | sort | xargs)"
check "the shares are equal (to 3 sats) and none is the operator's" eq "$(txj "$MOVE" | jq_ "
v=[round(o['value']*1e8) for o in t['vout'][1:-1]]
print(max(v)-min(v) <= 3 and min(v) > 0 and all(o['scriptPubKey'].get('address') != '${ADDR[op]}' for o in t['vout']))")" True
check "the vault's $VSATS sats went to the next vault, the shares and the fee" eq "$(txj "$MOVE" | jq_ "
s=sum(round(o['value']*1e8) for o in t['vout']); print(0 < $VSATS - s < 100000 and s - round(t['vout'][0]['value']*1e8) > 49000000)")" True
check "the last output is the anchor" eq "$(txj "$MOVE" | jq_ "print(t['vout'][-1]['scriptPubKey']['type'])")" nulldata

step "e  succession: the drawn key takes the seat, seats a new quorum and rotates"
drawn() { WINNER=$(sx "$(cld_ctl m1 "(:succession :ledger \"$L\")")" ":WINNER"); [ -n "$WINNER" ] && [ "$WINNER" != NIL ]; }
for i in $(seq 1 $((2 * DEPTH + 6))); do drawn && break; mine 1; sleep 4; done
check "final_depth blocks past the move a key is drawn" drawn
need "$(drawn && echo y)" "a winner: $(cld_ctl m1 "(:succession :ledger \"$L\")")"
WN=""; for n in "${OV_KEYS[@]}"; do [ "${PK[$n]}" = "$WINNER" ] && WN=$n; done; echo "   drawn: $WN"
samedraw() { local n; for n in "${OV_KEYS[@]}"; do [ "$(sx "$(cld_ctl "$n" "(:succession :ledger \"$L\")")" ":WINNER")" = "$WINNER" ] || return 1; done; }
check "every key's node draws the same key from its own chain" wait_for 20 samedraw
check "a key of the vault" [ -n "$WN" ]; need "$WN" "the winner's node"
seated() { all :OPERATOR "$WINNER"; }
wait_for 45 seated || cld_ctl "$WN" "(:take-seat :ledger \"$L\")" >/dev/null
check "$WN records its OperatorSeat: every node has it as the operator" wait_for 60 seated
check "$WN operates the ledger, and nobody else" eq "$(for n in "${NODES[@]}"; do [ "$(lf "$n" :OWNED)" = T ] && printf '%s ' "$n"; done)" "$WN "
no_credit() { ! pay_in "w1-$RUN" "$D1" 1000 2>/dev/null; }
check "until its first rotation the ledger takes no credit" no_credit
OWN[$OV_FRESH]=$(own_ledger "$OV_FRESH")
check "$OV_FRESH, a key outside the vault, declares a ledger of its own" [ -n "${OWN[$OV_FRESH]}" ]
for n in "${OV_MEMBERS[@]}"; do [ "$n" = "$WN" ] && n=$OV_FRESH; check "$WN stages $n as a member" stage "$WN" "$n" 0; done
for n in "${OV_STANDBYS[@]}"; do [ "$n" = "$WN" ] && n=$OV_FRESH; check "$WN stages $n as a standby" stage "$WN" "$n" 1; done
STX=$(wcli sendtoaddress "${ADDR[$WN]}" 0.31); mine "$DEPTH"; SV=$(vout_of "$STX" "${ADDR[$WN]}"); need "$SV" "the splice-in output"
FR=$(cld_ctl "$WN" "(:first-rotation :ledger \"$L\" :splice \"$STX:$SV\" :collateral-sats 30000000)")
check "$WN names its splice-in ($STX:$SV, 0.31 BTC at its own key)" okp "$FR"
check "the rotation is not due before the new key's notice" eq "$(sx "$FR" ":DUE")" NIL
sleep $(( CLD_WATCH_SECONDS + 5 ))
check "and the watch records none" [ -z "$(spender "$MOVE" 0)" ]
if [ "${RESTARTS:-0}" = 1 ]; then
  # the winner dies during the notice (SIGKILL) and comes back: nobody names its splice-in again
  p=$(cld_pid "$WN") && kill -9 "$p" && _wait_gone "$p" 40; rm -f "$(cld_dir "$WN")/cld.pid"
  check "$WN, killed during the key notice, restarts" start_cld "$WN"
  check "it still holds the ledger's seat" eq "$(lf "$WN" :OWNED)" T
fi
echo "   mining the 144-block key notice"; mine 145
FRT=$(wait_for 120 spender "$MOVE" 0 && spender "$MOVE" 0)
check "once the notice has run the watch records the first rotation and broadcasts rung 0" [ -n "$FRT" ]
need "$FRT" "the first rotation: $(cld_ctl "$WN" "(:log :tail 3)")"
confirm "$FRT"
check "rung 0 confirms, spending the vacant ledger's vault and the splice-in" eq "$(txj "$FRT" | jq_ "print(t.get('confirmations', 0) >= 1, sorted('%s:%d' % (i['txid'], i['vout']) for i in t['vin']) == sorted(['$MOVE:0', '$STX:$SV']))")" "True True"
VAULT4=$(txj "$FRT" | jq_ "print(t['vout'][0]['scriptPubKey']['address'])")
NODES+=("$OV_FRESH")
check "all seven nodes agree on the tip, $OV_FRESH's too" wait_for 30 agree
check "every node names rung 0's first output as the vault" all :RESERVES-ID "$VAULT4"
check "the quorum is active" all :QUORUM :ACTIVE
check "under $WN" all :OPERATOR "$WINNER"
check "the ledger is no longer vacant" all :VACANT NIL
check "the vault holds the reserves and the collateral the books say" eq "$(bcli gettxout "$FRT" 0 | jq_ "print(round(t['value']*1e8)*1000)")" "$(( $(lf m1 :RESERVES) + $(lf m1 :COLLATERAL) ))"
check "the collateral is the 0.3 BTC spliced in, less fees" [ "$(lf m1 :COLLATERAL)" -gt 29900000000 ]
B=$(balance "w1-$RUN" "$D1")
check "the ledger takes a credit again: w1 pays in 100000 sats" pay_in "w1-$RUN" "$D1" 100000
check "and its balance rises by 100000000 msat" eq "$(balance "w1-$RUN" "$D1")" "$(( B + 100000000 ))"
check "all seven nodes agree on the tip" wait_for 30 agree
finish
