#!/usr/bin/env bash
# redteam/attack-rung-race.sh — DEP-05 §When a rotation takes effect, "Disputes" (confirmed-vault-v10).
# WRITTEN, NOT YET RUN (2026-12-16): no devnet was up to run it on.
#
# ATTACK: the operator records a rotation, broadcasts its rungs and commits fraud before one confirms
#   (a forged lock, cosigned blind by the colluders C1 C2).  Every honest member forks with the
#   rotation still pending, so the dispute's quorum is the old one, while the rung that then confirms
#   moves the funds into a vault only the new quorum signs for.  The members stopped cosigning, so no
#   RotationConfirm is ever recorded.  Before this rule no confiscation existed that both
#   implementations build, and the new vault stood.
# PASS = the rung confirms, and within WAIT seconds of paced mining the rung's output 0 is spent by a
#   confiscation, not a rotation, with no RotationConfirm on the ledger and no UnauthorizedVaultSpend
#   proof published over it.
# FAIL otherwise.  INVALID (exit 75) when the ledger is not on confirmed-vault-v10, when the fraud did
#   not commit, or when the rung confirmed before it did (nothing under test then).
# QUORUM: C1 C2 H1 H2 H3 (Q = 5, threshold 3), rotated to C1 H1 H2 H3 H4: the confiscation needs H4's
#   or another new member's signature in a script the old quorum's voters do not match.
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"; source "$(dirname "$0")/_lib.sh"
WAIT=${WAIT:-1800}
pick OP C1 C2 H1 H2 H3 H4
ROW=${REDTEAM_RR:-RR$RANDOM}
L=$(COLLATERAL_SATS=25000000 OPEN_RULESET=confirmed-vault-v10 form_ledger "$ROW" $OP confirmed-vault-v10 $C1 $C2 $H1 $H2 $H3) || exit 1
read -r VTXID VVOUT < "$S/redteam-$ROW.outpoint"
rs=$(cld_ctl $OP "(:info)" | grep -oE "\(:ID \"$L\"[^)]*" | grep -oE ':RULESET "[^"]*"' | cut -d'"' -f2)
echo "== ledger $L (ruleset ${rs:-?}); effective vault $VTXID:$VVOUT"
[ "$rs" = confirmed-vault-v10 ] || invalid "the ledger is on ${rs:-?}, not confirmed-vault-v10"
mapfile -t DEPS < <(fresh_deposits "$ROW" $OP "$L" 2); FROM=${DEPS[0]:-}; TO=${DEPS[1]:-}
[ -n "$FROM" ] && [ -n "$TO" ] || fail "no deposits on the ledger"
trap 'disarm :cosign-blind $C1 $C2' EXIT

# The rung of RUNGS that spent the effective vault in a block, or nothing.
rung_confirmed() {
  local sp; sp=$(spender_of "$VTXID" "$VVOUT" 20) || return 0
  grep -qw "$sp" <<<"$RUNGS" && [ -n "$(bcli getrawtransaction "$sp" 1 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("blockhash",""))' 2>/dev/null)" ] && echo "$sp"
}

echo "== the operator records a rotation to $C1 $H1 $H2 $H3 $H4 and broadcasts it"
consent "$L" $OP $C1 $H1 $H2 $H3 $H4
r=$(cld_ctl $OP "(:rotate-vault :ledger \"$L\" :expiry-blocks 4320)"); expect "$r" "rotate-vault"
for i in 1 2 3; do r=$(cld_ctl $OP "(:begin-quorum :ledger \"$L\")"); case "$r" in *":STATUS :OK"*) break;; esac; echo "   begin-quorum retry $i: ${r:0:160}"; sleep 15; done
expect "$r" "begin-quorum"
QB=$(sx "$r" ":SEQ"); RUNGS=$(sx "$r" ":RUNGS"); echo "   recorded QuorumBegin seq ${QB:-?}; rungs ${RUNGS:0:70}"

echo "== before a block: a forged lock, cosigned blind by $C1 $C2"
T=$(date -u +%FT%TZ)
arm :cosign-blind $C1 $C2
F=$(cld_ctl $OP "(:forge-lock :ledger \"$L\" :from \"$FROM\" :to \"$TO\" :msat 5000000)")
disarm :cosign-blind $C1 $C2
SEQ=$(sx "$F" ":SEQ"); [ -n "$SEQ" ] || invalid "the forged lock did not commit (nothing to punish): ${F:0:160}"
[ -z "$(rung_confirmed)" ] || invalid "a rung confirmed before the fraud was recorded"
echo "   forged lock committed at seq $SEQ"

echo "== a rung confirms"
R=""
for i in $(seq 1 10); do
  mine 1 >/dev/null; sleep 10
  R=$(rung_confirmed); [ -n "$R" ] && break
done
[ -n "$R" ] || invalid "the effective vault was not spent by a rung (by $(spender_of "$VTXID" "$VVOUT" 20 || echo nothing)): the confiscation won the race"
echo "   rung $R spent the effective vault"

echo "== waiting up to $WAIT s (paced mining) for the confiscation of $R:0"
t0=$SECONDS; SP=""
while [ $((SECONDS - t0)) -lt "$WAIT" ]; do
  SP=$(spender_of "$R" 0 10) && [ -n "$SP" ] && break
  mine 1 >/dev/null; sleep 20
done
[ -n "$SP" ] || fail "$R:0 is unspent after $WAIT s: the rung shielded the fraud"
echo "   $R:0 was spent by $SP"
for n in $OP $H1 $H2 $H3 $H4; do
  post=$(awk -v t="$T" '$1 >= t' "$CLD_ROOT/$n/node.log" 2>/dev/null)
  grep -q "rotation of ${L:0:8} took effect" <<<"$post" && fail "$n recorded the rotation's RotationConfirm on a frozen ledger"
  grep -E "VAULT SPEND|UnauthorizedVaultSpend" <<<"$post" | grep -q "${SP:0:16}" && fail "$n calls the confiscation $SP a theft"
done
grep -qh "${SP:0:16}" "$CLD_ROOT"/{$H1,$H2,$H3,$H4}/node.log 2>/dev/null || fail "no honest member knows $SP for a confiscation"
echo "PASS: the rung that confirmed was followed, and the fraud was confiscated from its vault."
