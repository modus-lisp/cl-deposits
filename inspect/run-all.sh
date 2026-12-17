#!/usr/bin/env bash
# inspect/run-all.sh — the offline gate suite: every layer against real vectors.
set -u
cd "$(dirname "$0")/.."
ROOT="$(pwd -P)"
SBCL="${SBCL:-sbcl}"
QL="${CLD_QL_SOFTWARE:-$HOME/quicklisp/dists/quicklisp/software}"; [ -d "$QL" ] && QL=" (:tree \"$QL\")" || QL=""   # ahead of ~: see cld_registry in devnet/_common.sh
export CL_SOURCE_REGISTRY="(:source-registry (:tree \"$ROOT\")$QL :inherit-configuration)"
LOGS="${GATE_LOG_DIR:-/tmp/cl-deposits-gates-$(basename "$ROOT")}"; mkdir -p "$LOGS"   # per checkout: several run at once
pass=0; fail=0; failed=()
run_gate () {
  local name="$1"; shift
  local log="$LOGS/cl-deposits-gate-$name.log"; local start=$SECONDS
  if "$@" >"$log" 2>&1; then printf "  %-22s PASS  (%ds)\n" "$name" "$((SECONDS-start))"; pass=$((pass+1))
  else printf "  %-22s FAIL  (%ds)  -> %s\n" "$name" "$((SECONDS-start))" "$log"; fail=$((fail+1)); failed+=("$name"); fi
}
lisp_gate () {  # name, then test files
  local name="$1"; shift
  local args=(--non-interactive --eval '(require :asdf)' --eval '(handler-bind ((warning #'"'"'muffle-warning)) (asdf:load-system "cl-deposits"))'
              --eval "(let ((d (namestring (truename (asdf:system-source-directory \"cl-deposits\"))))) (unless (string= d \"$ROOT/\") (format t \"~&gate loaded cl-deposits from ~a, not $ROOT/~%\" d) (uiop:quit 3)))"
              --load inspect/harness.lisp)
  for f in "$@"; do args+=(--load "$f"); done
  # A file that forgets its (report) exits 0 whatever failed in it: six gates could not fail (2026-12-16).
  args+=(--eval '(cl-deposits.test::report)')
  run_gate "$name" "$SBCL" "${args[@]}"
}
# A fresh compile of our own systems must not warn of an undefined variable: one is a stray form
# (Nov 5: a docstring that quoted a phrase with bare double quotes became code, and the soak's
# build raised "variable A is unbound" in the vault-spend verifier while this suite, compiled
# differently, passed).
compile_gate () {
  local out; out=$("$SBCL" --non-interactive --eval '(require :asdf)' --eval '(asdf:load-system "cl-deposits" :force (list "cl-deposits"))' 2>&1)
  if grep -E 'undefined variable: (CL-DEPOSITS|COMMON-LISP:)' <<<"$out"; then return 1; fi
  grep -q 'compilation unit' <<<"$out" || grep -q . <<<"$out"
}
bash inspect/pinned-libs.sh || exit 2   # results against other libraries are not evidence
echo "== cl-deposits offline gate suite =="
run_gate compile compile_gate
lisp_gate vectors inspect/update-test.lisp inspect/operation-test.lisp inspect/history-needs-test.lisp inspect/dep17-test.lisp inspect/dep16-test.lisp inspect/descriptor-test.lisp inspect/reserves-test.lisp inspect/rotation-test.lisp inspect/commitment-test.lisp inspect/lottery-test.lisp
lisp_gate nodes   inspect/update-test.lisp inspect/operation-test.lisp inspect/index-test.lisp inspect/node-test.lisp
lisp_gate property inspect/update-test.lisp inspect/operation-test.lisp inspect/property-test.lisp
lisp_gate chaos    inspect/chaos-test.lisp
lisp_gate restart  inspect/index-test.lisp inspect/restart-test.lisp
lisp_gate history  inspect/index-test.lisp inspect/history-test.lisp
lisp_gate acquire  inspect/acquire-test.lisp
lisp_gate winner-residue inspect/winner-residue-test.lisp
lisp_gate swept-migration inspect/swept-migration-test.lisp
lisp_gate rule-break inspect/rule-break-test.lisp
lisp_gate reader-poison inspect/reader-poison-test.lisp
lisp_gate sweep-3 inspect/sweep-3-test.lisp
lisp_gate unjudgeable-entry inspect/unjudgeable-entry-test.lisp
lisp_gate proposer-shape inspect/proposer-shape-test.lisp
lisp_gate spent-ledger-held inspect/spent-ledger-held-test.lisp
lisp_gate chain-unread inspect/chain-unread-test.lisp
lisp_gate delegate inspect/delegate-test.lisp
lisp_gate short-read inspect/short-read-test.lisp
lisp_gate short-read-node inspect/acquire-world.lisp inspect/short-read-node-test.lisp
lisp_gate missed inspect/missed-test.lisp
lisp_gate manifest-kept inspect/manifest-kept-test.lisp
lisp_gate stranger-events inspect/acquire-world.lisp inspect/stranger-events-test.lisp
lisp_gate decoder-fuzz inspect/acquire-world.lisp inspect/decoder-fuzz-test.lisp
# disputes, acquisitions and proofs over a relay where every cosigned update has altered copies about it
lisp_gate altered-copies inspect/altered-copies.lisp inspect/custodian-cycle-test.lisp inspect/rule-break-test.lisp inspect/winner-residue-test.lisp inspect/altered-copies-test.lisp
lisp_gate second-dispute inspect/second-dispute-test.lisp
lisp_gate acquire-author inspect/acquire-author-test.lisp
lisp_gate custodian-cycle inspect/custodian-cycle-test.lisp
lisp_gate request-auth inspect/request-auth-test.lisp
lisp_gate offer-evidence inspect/offer-evidence-test.lisp
lisp_gate offer-vectors inspect/offer-evidence-vector-test.lisp
lisp_gate deposit-depth inspect/deposit-depth-test.lisp
lisp_gate fault-search inspect/fault-search-test.lisp
lisp_gate credit-window inspect/credit-window-test.lisp
lisp_gate signed-offer inspect/signed-offer-test.lisp
lisp_gate repeat-proof inspect/repeat-proof-test.lisp
lisp_gate forge inspect/forge-test.lisp
lisp_gate batch inspect/batch-test.lisp
lisp_gate reserve inspect/reserve-test.lisp
lisp_gate promise inspect/promise-test.lisp
lisp_gate ln-settle inspect/ln-settle-test.lisp
lisp_gate confiscation-vote inspect/confiscation-vote-test.lisp
lisp_gate fork-point inspect/fork-point-test.lisp
echo; echo "$pass passed, $fail failed ${failed[*]:+(${failed[*]})}"
[ "$fail" -eq 0 ]
