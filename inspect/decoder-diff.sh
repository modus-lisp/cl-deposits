#!/bin/bash
# inspect/decoder-diff.sh DEPOSITS-RUST-CHECKOUT [WORKDIR] — gives the encodings of inspect/decoder-corpus.lisp to both
# decoders and names every one that one reads and the other does not.  Exit 0: none.  What both read and encode again
# differently is counted: an unknown odd type, which deposits-rust drops, and a false it leaves out.  It matters only
# where an id is taken of the encoding (an ExitRequest, a DormancyNotice): there it is a difference too.  DIFF_SEED picks the random bytes (1 by default).  Honours CARGO_TARGET_DIR.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); rust=$(cd "$1" && pwd); work=${2:-$(mktemp -d)}
export DIFF_IN=$work/corpus.txt
cd "$here"
DIFF_OUT=$work/cl.txt sbcl --dynamic-space-size 8000 --non-interactive --eval '(require :asdf)' \
  --eval "(push (truename \"$here/\") asdf:*central-registry*)" \
  --eval "(handler-bind ((warning #'muffle-warning)) (asdf:load-system \"cl-deposits\"))" \
  --load inspect/harness.lisp --load inspect/decoder-corpus.lisp --load inspect/decoder-diff.lisp > "$work/cl.log" 2>&1
(cd "$rust" && DIFF_OUT=$work/rust.txt cargo test --locked -q -p deposits-protocol --test decoder_diff -- --ignored --exact decoder_diff) > "$work/rust.log" 2>&1
n=$(wc -l < "$DIFF_IN")
[ "$n" -gt 5000 ] && [ "$(wc -l < "$work/cl.txt")" = "$n" ] && [ "$(wc -l < "$work/rust.txt")" = "$n" ] || { echo "a decoder did not finish: see $work"; exit 2; }
paste -d'\t' "$DIFF_IN.names" "$work/cl.txt" "$work/rust.txt" | awk -F'\t' '
  { c = substr($2,1,2); r = substr($3,1,2); if (c == "ok") read++ }
  c != r { d++; print $1 " | cl " substr($2,1,90) " | rust " substr($3,1,90); next }
  c == "ok" && $2 != $3 { if ($1 ~ /^(op (exit-request|dormancy-notice)|update|text)/) { d++; print $1 " | read by both, encoded again differently" } else { e++; print "(" $1 " | encoded again differently)" } }
  END { printf "%d encodings, %d read by cl, %d differences, %d encoded again differently\n", NR, read, d, e; exit (d > 0) }'
