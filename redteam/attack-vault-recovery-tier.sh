#!/usr/bin/env bash
# redteam/attack-vault-recovery-tier.sh — an unauthorised vault spend through a recovery tier.
#
# DEP-06 type 7 covers every script path (Tier 0-3).  A fresh cl-only ledger (6 voters) with a
# short quorum expiry; the chain is mined past expiry + 720 so its minority tier (Tier 1:
# ceil(6/2) - 1 = 2 of 6) opens, and cld1 and cld2 alone spend through it — no majority.
# Disruptive: mines ~730 blocks, which moves every devnet ledger toward its expiry.
# PASS = an honest member (cld6) reports VAULT SPEND for the ledger.  Contagion follows on
# cld1's and cld2's ledgers.  REDTEAM_RT=name forms a fresh ledger per run.
source "$(dirname "$0")/../devnet/_common.sh"; S="$CLD_ROOT/soak"; source "$S/env"; source "$(dirname "$0")/_lib.sh"
pick OP C1 H1 H2 H3 H4   # OP and C1 spend at Tier 1 (2 of 6) and are burned
trap 'disarm :theft-sign $C1; disarm :ignore-fraud $OP $C1 $H1 $H2 $H3 $H4' EXIT
# Past expiry the honest members confiscate the vault themselves (QuorumExpired, then a full arm) long
# before Tier 1 opens at expiry + 720: on regtest (2026-10-03) the vault was always gone first, even with
# a 900-block arm window.  So a Tier-1 theft needs an idle quorum: every member ignores fraud (the
# expiry proof included) while the chain passes expiry + 720.  The vault watch is not a dispute and
# still runs, so H4 must still report the theft.
# The current ruleset, not cltv-offset-v2: every ruleset has the same tiers (DEP-18, one reserves
# family), but vault-spend proofs are a rule of anchor-ladder-v5 and later (fcbefaf, 2026-10-29).
# A vault whose QuorumBegin names cltv-offset-v2 is never proven against (DEP-18 dormant), so H4's
# watch judged the spend silently and the check could only time out (regtest 1212-212858).
X=$(FORM_EXPIRY=6 form_ledger "${REDTEAM_RT:-RT}" $OP "" $C1 $H1 $H2 $H3 $H4) || exit 1
arm :ignore-fraud $OP $C1 $H1 $H2 $H3 $H4
echo "== mining past the ledger's expiry + 720 so Tier 1 opens"; mine 730 >/dev/null; sleep 10
DEST=$(sx "$(cld_ctl $C1 '(:address)')" ":ADDRESS")
echo "== ledger $X; spending at Tier 1 (minority) to $DEST"
arm :theft-sign $C1
out=$(vault_spend $OP "$X" "$DEST" 1); expect "$out"
echo "== spent: $(sx "$out" ":TXID") with $(sx "$out" ":SIGS") signatures"
taint $OP $C1
disarm :theft-sign $C1
mine 5 >/dev/null; sleep 5
accused $H4 "$X" && echo "PASS: a Tier-1 spend outside any rotation or dispute was reported." || fail "tier-1 spend not reported by $H4"
