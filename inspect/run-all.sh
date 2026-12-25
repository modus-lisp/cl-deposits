#!/usr/bin/env bash
# inspect/run-all.sh — the offline gate suite: every layer against real vectors.
set -u
cd "$(dirname "$0")/.."
ROOT="$(pwd -P)"
SBCL="${SBCL:-sbcl}"
QL="${CLD_QL_SOFTWARE:-$HOME/quicklisp/dists/quicklisp/software}"; [ -d "$QL" ] && QL=" (:tree \"$QL\")" || QL=""   # ahead of ~: see cld_registry in devnet/_common.sh
export CL_SOURCE_REGISTRY="(:source-registry (:tree \"$ROOT\")$QL :inherit-configuration)"
BASE="${CLD_GATE_TMP:-}"; [ -n "$BASE" ] || { [ -d /mnt/lisp/tmp-suites ] && [ -w /mnt/lisp/tmp-suites ] && BASE=/mnt/lisp/tmp-suites || BASE="${TMPDIR:-/tmp}"; }   # off the root disk, as the gates' scratch is (inspect/harness.lisp)
LOGS="${GATE_LOG_DIR:-$BASE/cl-deposits-gates-$(basename "$ROOT")}"; mkdir -p "$LOGS"   # per checkout: several run at once
pass=0; fail=0; failed=()
run_gate () {
  local name="$1"; shift
  local log="$LOGS/cl-deposits-gate-$name.log"; local start=$SECONDS
  if "$@" >"$log" 2>&1; then printf "  %-22s PASS  (%ds)\n" "$name" "$((SECONDS-start))"; pass=$((pass+1))
  else printf "  %-22s FAIL  (%ds)  -> %s\n" "$name" "$((SECONDS-start))" "$log"; fail=$((fail+1)); failed+=("$name"); fi
}
lisp_gate () {  # name, then test files
  local name="$1"; shift
  local args=(--non-interactive --load bin/load.lisp --load inspect/harness.lisp)   # built as a node builds it, from this tree
  for f in "$@"; do args+=(--load "$f"); done
  # A file that forgets its (report) exits 0 whatever failed in it: six gates could not fail (2026-12-16).
  args+=(--eval '(cl-deposits.test::report)')
  run_gate "$name" "$SBCL" "${args[@]}"
}
bash inspect/pinned-libs.sh || exit 2   # results against other libraries are not evidence
echo "== cl-deposits offline gate suite =="
run_gate compile bash inspect/compile-gate.sh
run_gate relay-refusals bash inspect/relay-refusals-test.sh
lisp_gate relay-withdrawal inspect/relay-withdrawal-test.lisp
lisp_gate relay-deletion inspect/relay-deletion-test.lisp
lisp_gate relay-retraction inspect/relay-retraction-test.lisp
lisp_gate vectors inspect/update-test.lisp inspect/operation-test.lisp inspect/history-needs-test.lisp inspect/dep17-test.lisp inspect/dep16-test.lisp inspect/witness-binding-test.lisp inspect/descriptor-test.lisp inspect/reserves-test.lisp inspect/rotation-test.lisp inspect/commitment-test.lisp inspect/lottery-test.lisp
lisp_gate nodes   inspect/update-test.lisp inspect/operation-test.lisp inspect/index-test.lisp inspect/node-test.lisp
lisp_gate property inspect/update-test.lisp inspect/operation-test.lisp inspect/property-test.lisp
lisp_gate chaos    inspect/chaos-test.lisp
lisp_gate wallet-kill inspect/wallet-kill-test.lisp
lisp_gate restart  inspect/index-test.lisp inspect/restart-test.lisp
lisp_gate history  inspect/index-test.lisp inspect/history-test.lisp
lisp_gate acquire  inspect/acquire-test.lisp
lisp_gate lapse    inspect/lapse-test.lisp
lisp_gate winner-residue inspect/winner-residue-test.lisp
lisp_gate swept-migration inspect/swept-migration-test.lisp
lisp_gate expiry-wait inspect/expiry-wait-test.lisp
lisp_gate rule-break inspect/rule-break-test.lisp
lisp_gate reader-poison inspect/reader-poison-test.lisp
lisp_gate key-forms inspect/key-forms-test.lisp
lisp_gate accused-form inspect/accused-form-test.lisp
lisp_gate acquirer-form inspect/key-forms-test.lisp inspect/acquirer-form-test.lisp
lisp_gate proof-hex-case inspect/proof-hex-case-test.lisp
lisp_gate recorded-texts inspect/key-forms-test.lisp inspect/acquirer-form-test.lisp inspect/recorded-texts-test.lisp
lisp_gate hex-case inspect/hex-case-test.lisp
lisp_gate partial-set inspect/partial-set-test.lisp
lisp_gate custody-read inspect/custody-read-test.lisp
lisp_gate forged-lock inspect/forged-lock-test.lisp
lisp_gate seat-warnings inspect/seat-warnings-test.lisp
lisp_gate offer-term inspect/offer-term-test.lisp
lisp_gate sweep-3 inspect/sweep-3-test.lisp
lisp_gate receive-witness inspect/receive-witness-test.lisp
lisp_gate count-bounds inspect/count-bounds-test.lisp
lisp_gate unjudgeable-entry inspect/unjudgeable-entry-test.lisp
lisp_gate outcome-queue inspect/outcome-queue-test.lisp
lisp_gate proposer-shape inspect/proposer-shape-test.lisp
lisp_gate spent-ledger-held inspect/spent-ledger-held-test.lisp
lisp_gate chain-unread inspect/chain-unread-test.lisp
lisp_gate delegate inspect/delegate-test.lisp
lisp_gate short-read inspect/short-read-test.lisp
lisp_gate relay-gaps inspect/relay-gaps-test.lisp
lisp_gate nostr-bus inspect/relay-process.lisp inspect/nostr-bus-test.lisp
lisp_gate lasting-events inspect/relay-process.lisp inspect/lasting-events-test.lisp
lisp_gate gate-deadline inspect/gate-deadline-test.lisp
lisp_gate missed inspect/missed-test.lisp
lisp_gate manifest-kept inspect/manifest-kept-test.lisp
lisp_gate last-words inspect/last-words-test.lisp
lisp_gate run-program-guard inspect/run-program-guard-test.lisp
lisp_gate stranger-events inspect/acquire-world.lisp inspect/stranger-events-test.lisp
lisp_gate second-dispute inspect/second-dispute-test.lisp
lisp_gate acquire-author inspect/acquire-author-test.lisp
lisp_gate custodian-cycle inspect/custodian-cycle-test.lisp
lisp_gate request-auth inspect/request-auth-test.lisp
lisp_gate offer-evidence inspect/offer-evidence-test.lisp
lisp_gate offer-vectors inspect/offer-evidence-vector-test.lisp
lisp_gate dereliction-open inspect/dereliction-open-test.lisp
lisp_gate dereliction-late inspect/dereliction-late-test.lisp
lisp_gate custodian inspect/custodian-test.lisp
lisp_gate wallet-proof inspect/wallet-proof-vector-test.lisp
lisp_gate deposit-depth inspect/deposit-depth-test.lisp
lisp_gate fault-search inspect/fault-search-test.lisp
lisp_gate credit-window inspect/credit-window-test.lisp
lisp_gate signed-offer inspect/signed-offer-test.lisp
lisp_gate pending-ids inspect/pending-ids-test.lisp
lisp_gate repeat-proof inspect/repeat-proof-test.lisp
lisp_gate strange-entries inspect/strange-entries-test.lisp
lisp_gate forge inspect/forge-test.lisp
lisp_gate batch inspect/batch-test.lisp
lisp_gate dispute-on-fault inspect/dispute-on-fault-test.lisp
lisp_gate reserve inspect/reserve-test.lisp
lisp_gate promise inspect/promise-test.lisp
lisp_gate ln-settle inspect/ln-settle-test.lisp
lisp_gate courier inspect/courier-test.lisp
lisp_gate confiscation-vote inspect/confiscation-vote-test.lisp
lisp_gate rearm-mixed inspect/rearm-mixed-test.lisp
lisp_gate sign-window inspect/acquire-world.lisp inspect/sign-window-test.lisp
lisp_gate fork-point inspect/fork-point-test.lisp
lisp_gate hidden-challenge inspect/hidden-challenge-test.lisp
lisp_gate self-by-x inspect/self-by-x-test.lisp
CLD_TEST_ODD_Y=1 lisp_gate self-by-x-odd inspect/self-by-x-test.lisp   # nodes keep 03 keys: a 03 node seated as 02, a 02 node as 03
lisp_gate restore-from-nothing inspect/restore-from-nothing-test.lisp
lisp_gate operator-restore inspect/operator-restore-test.lisp
lisp_gate signed-marks inspect/signed-marks-test.lisp
CLD_TEST_ODD_Y=1 lisp_gate signed-marks-odd inspect/signed-marks-test.lisp
# Every verifier call of these gates again with parity copies (inspect/twin-verifiers.lisp; condition 92, 2026-12-23):
# handed sets and the updates a proof carries, by operator key, cosigner key, seeded halves and all.
CLD_TEST_TWINS=1 lisp_gate twins-vectors inspect/update-test.lisp inspect/operation-test.lisp inspect/history-needs-test.lisp inspect/dep17-test.lisp inspect/dep16-test.lisp inspect/witness-binding-test.lisp inspect/descriptor-test.lisp inspect/reserves-test.lisp inspect/rotation-test.lisp inspect/commitment-test.lisp inspect/lottery-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-nodes inspect/update-test.lisp inspect/operation-test.lisp inspect/index-test.lisp inspect/node-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-second-dispute inspect/second-dispute-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-sweep-3 inspect/sweep-3-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-offer-vectors inspect/offer-evidence-vector-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-dereliction-open inspect/dereliction-open-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-wallet-proof inspect/wallet-proof-vector-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-reader-poison inspect/reader-poison-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-batch inspect/batch-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-custodian-cycle inspect/custodian-cycle-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-winner-residue inspect/winner-residue-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-accused-form inspect/accused-form-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-repeat-proof inspect/repeat-proof-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-hex-case inspect/hex-case-test.lisp
CLD_TEST_TWINS=1 lisp_gate twins-partial-set inspect/partial-set-test.lisp
echo; echo "$pass passed, $fail failed ${failed[*]:+(${failed[*]})}"
[ "$fail" -eq 0 ]
