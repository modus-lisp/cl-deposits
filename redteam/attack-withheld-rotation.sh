#!/usr/bin/env bash
# redteam/attack-withheld-rotation.sh — DEP-05 §When a rotation takes effect (confirmed-vault-v10, rule
# 3 of docs/ADVERSARIAL.md's set).  WRITTEN, NOT YET RUN (2026-12-16): no devnet was up to run it on.
#
# ATTACK: the operator records a rotation and withholds it.  It rotates the vault (:rotate-vault,
#   :begin-quorum) with :withhold-rotation set, so the QuorumBegin is cosigned and recorded but its
#   rungs are neither broadcast nor published: no rung can confirm, and the vault the funds are in
#   stays the first QuorumBegin's.  It then commits fraud (a forged lock, cosigned blind by the two
#   colluders C1 C2), so the honest members H1 H2 dispute.  Before confirmed-vault-v10 the recorded
#   rotation governed at once: the disputants rebuilt their confiscation over a vault that never
#   existed, and DEP-06 held it ("the rotation recorded to create it never executed"), so the fraud
#   went unpunished until somebody noticed the real vault.
# PASS = under confirmed-vault-v10 the rotation stays pending (no RotationConfirm on the ledger), the
#   disputants' confiscation targets the effective vault (the first QuorumBegin's funding outpoint)
#   and spends it within WAIT seconds of paced mining, and no member logs the never-confirmed hold.
# FAIL otherwise.  INVALID (exit 75) when the ledger is not on confirmed-vault-v10 (a member that does
#   not declare it keeps the ledger on an earlier ruleset: nothing here is under test).
# QUORUM: C1 C2 (colluders) H1 H2 H3 (honest), Q = 5, threshold 3: C1 + C2 + the operator's own
#   signature is not enough, so the forged lock needs :cosign-blind on C1 C2 and one honest member
#   (H3) muted meanwhile cannot stop it either; the recovery voters are the first quorum's.
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"; source "$(dirname "$0")/_lib.sh"
WAIT=${WAIT:-1800}
pick OP C1 C2 H1 H2 H3
ROW=${REDTEAM_WR:-WR$RANDOM}
L=$(COLLATERAL_SATS=25000000 OPEN_RULESET=confirmed-vault-v10 form_ledger "$ROW" $OP confirmed-vault-v10 $C1 $C2 $H1 $H2 $H3) || exit 1
read -r VTXID VVOUT < "$S/redteam-$ROW.outpoint"
rs=$(cld_ctl $OP "(:info)" | grep -oE "\(:ID \"$L\"[^)]*" | grep -oE ':RULESET "[^"]*"' | cut -d'"' -f2)
echo "== ledger $L (ruleset ${rs:-?}); effective vault $VTXID:$VVOUT"
[ "$rs" = confirmed-vault-v10 ] || invalid "the ledger is on ${rs:-?}, not confirmed-vault-v10"
mapfile -t DEPS < <(fresh_deposits "$ROW" $OP "$L" 2); FROM=${DEPS[0]:-}; TO=${DEPS[1]:-}
[ -n "$FROM" ] && [ -n "$TO" ] || fail "no deposits on the ledger"
trap 'disarm :withhold-rotation $OP; disarm :cosign-blind $C1 $C2' EXIT

echo "== the operator records a rotation and withholds its rungs"
arm :withhold-rotation $OP
consent "$L" $OP $C1 $C2 $H1 $H2 $H3
r=$(cld_ctl $OP "(:rotate-vault :ledger \"$L\" :expiry-blocks 4320)"); expect "$r" "rotate-vault"
for i in 1 2 3; do r=$(cld_ctl $OP "(:begin-quorum :ledger \"$L\")"); case "$r" in *":STATUS :OK"*) break;; esac; echo "   begin-quorum retry $i: ${r:0:160}"; mine 1 >/dev/null; sleep 15; done
expect "$r" "begin-quorum"
QB=$(sx "$r" ":SEQ"); RUNGS=$(sx "$r" ":RUNGS"); echo "   recorded QuorumBegin seq ${QB:-?}; rungs (withheld): ${RUNGS:0:70}"
for t in $RUNGS; do bcli getrawtransaction "$t" >/dev/null 2>&1 && fail "rung $t reached the chain though the operator withheld it"; done
mine 3 >/dev/null; sleep 15
[ -n "$(spender_of "$VTXID" "$VVOUT" 5)" ] && fail "the effective vault was spent before the fraud: $(spender_of "$VTXID" "$VVOUT" 5)"

echo "== the operator commits fraud: a forged lock, cosigned blind by $C1 $C2"
T=$(date -u +%FT%TZ)
arm :cosign-blind $C1 $C2
F=$(cld_ctl $OP "(:forge-lock :ledger \"$L\" :from \"$FROM\" :to \"$TO\" :msat 5000000)")
disarm :cosign-blind $C1 $C2
SEQ=$(sx "$F" ":SEQ"); [ -n "$SEQ" ] || invalid "the forged lock did not commit (nothing to punish): ${F:0:160}"
echo "   forged lock committed at seq $SEQ"

echo "== waiting up to $WAIT s (paced mining) for the confiscation of the effective vault"
t0=$SECONDS; SP=""
while [ $((SECONDS - t0)) -lt "$WAIT" ]; do
  SP=$(spender_of "$VTXID" "$VVOUT" 10) && [ -n "$SP" ] && break
  mine 1 >/dev/null; sleep 20
done
for n in $H1 $H2 $H3; do
  post=$(awk -v t="$T" '$1 >= t' "$CLD_ROOT/$n/node.log")
  if grep -qE "never executed|never-confirmed|NEVER-CONFIRMED" <<<"$post"; then
    fail "$n held the confiscation as over a never-confirmed vault: $(grep -E "never executed|never-confirmed" <<<"$post" | head -1)"
  fi
done
[ -n "$SP" ] || fail "the effective vault $VTXID:$VVOUT is unspent after $WAIT s: the withheld rotation shielded the fraud"
for t in $RUNGS; do [ "$SP" = "$t" ] && fail "the vault was spent by a rung of the withheld rotation ($t), not a confiscation"; done
echo "   the effective vault was spent by $SP"
echo "PASS: the withheld rotation stayed pending, and the fraud was confiscated from the vault in effect."
