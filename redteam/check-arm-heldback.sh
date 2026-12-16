#!/usr/bin/env bash
# redteam/check-arm-heldback.sh — "Sibling churn" (docs/ADVERSARIAL.md): check-arm-equivocate.sh with ten
# more siblings of X's arm, signed at once and released one at each step of the wait for the re-arm
# spend.  PASS = the spend lands all the same: the first pair put X out, and the rest change nothing.
# WRITTEN, NOT YET RUN (2026-12-16): no devnet was up to run it on.
export HELD=${HELD:-10} REDTEAM_AE=${REDTEAM_AH:-AH$RANDOM}
exec bash "$(dirname "$0")/check-arm-equivocate.sh" "$@"
