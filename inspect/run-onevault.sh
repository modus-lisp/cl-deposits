#!/usr/bin/env bash
# inspect/run-onevault.sh — the DEP-23 gates.  DEPS names a checkout whose deps/ are populated
# when this one's are not (a worktree).
set -u
cd "$(dirname "$0")/.."
ROOT="$(pwd -P)"
SBCL="${SBCL:-sbcl}"
DEPS="${DEPS:-$ROOT/deps}"
QL="${CLD_QL_SOFTWARE:-$HOME/quicklisp/dists/quicklisp/software}"; [ -d "$QL" ] && QL=" (:tree \"$QL\")" || QL=""
export CL_SOURCE_REGISTRY="(:source-registry (:tree \"$ROOT/src\") (:directory \"$ROOT\") (:tree \"$DEPS\")$QL :inherit-configuration)"
args=(--non-interactive --eval '(require :asdf)'
      --eval '(handler-bind ((warning (function muffle-warning))) (asdf:load-system "cl-deposits"))'
      --eval "(let ((d (namestring (truename (asdf:system-source-directory \"cl-deposits\"))))) (unless (string= d \"$ROOT/\") (format t \"~&loaded cl-deposits from ~a, not $ROOT/~%\" d) (uiop:quit 3)))"
      --load inspect/harness.lisp)
for f in "${@:-inspect/onevault-test.lisp}"; do args+=(--load "$f"); done
exec "$SBCL" "${args[@]}"
