#!/usr/bin/env bash
# inspect/compare-witness.sh RUST-TREE [SEED] — cl judges 5,500 random descriptors with random witnesses and states, then
# deposits-rust judges the same ones, and every answer must be equal.  The same seed gives the same cases
# (SBCL's generator), so a difference can be run again.  As a check on itself it flips one answer first,
# which deposits-rust has to notice.  Fails (exit 1) on a difference.
set -euo pipefail
R=$(realpath "$1"); SEED=${2:-20261217}
cd "$(dirname "$0")/.."; ROOT=$(pwd -P)
QL="${CLD_QL_SOFTWARE:-$HOME/quicklisp/dists/quicklisp/software}"; [ -d "$QL" ] && QL=" (:tree \"$QL\")" || QL=""
export CL_SOURCE_REGISTRY="(:source-registry (:tree \"$ROOT\")$QL :inherit-configuration)"
bash inspect/pinned-libs.sh || exit 2
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
echo "cl $(git rev-parse --short HEAD), Rust $(git -C "$R" rev-parse --short HEAD), seed $SEED"
SEED=$SEED OUT=$T/cases.json "${SBCL:-sbcl}" --non-interactive --load bin/load.lisp --load inspect/harness.lisp \
  --load inspect/witness-cases.lisp --load inspect/gen-witness-random.lisp >"$T/cl.log" 2>&1 || { tail -20 "$T/cl.log"; exit 2; }
grep "random cases" "$T/cl.log"; ! grep "LISP ERROR" "$T/cl.log" || exit 1
judge() { ( cd "$R" && WITNESS_CASES=$1 cargo test --locked -p deposits-core --test witness_binding_vector ) >"$T/rust.log" 2>&1; }
sed '0,/"authorized":true/s//"authorized":false/' "$T/cases.json" >"$T/flipped.json"
if judge "$T/flipped.json" || ! grep -q "^1 of " "$T/rust.log"; then echo "a flipped answer was not noticed:"; tail -20 "$T/rust.log"; exit 2; fi
if judge "$T/cases.json"; then echo "the same answer to every one"; else grep "differ\|want \|^error" "$T/rust.log" | cut -c1-600 | head -20; exit 1; fi
