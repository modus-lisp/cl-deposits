#!/usr/bin/env bash
# inspect/compile-gate.sh — cl-deposits, its libraries at their pins, compiled from nothing: any warning in our
# own files fails.  Under the gates' SBCL and under the one the nodes run (devnet/_common.sh, CLD_SBCL), if
# that is another.  Then the loader itself: a broken build is not started, the second time either.
set -u
cd "$(dirname "$0")/.."
ROOT="$(pwd -P)"; SBCL="${SBCL:-sbcl}"; NODES="${CLD_SBCL:-/usr/bin/sbcl}"
QL="${CLD_QL_SOFTWARE:-$HOME/quicklisp/dists/quicklisp/software}"; [ -d "$QL" ] && QL=" (:tree \"$QL\")" || QL=""
T="$(mktemp -d "${TMPDIR:-/tmp}/cld-compile-XXXXXX")"; trap 'rm -rf "$T"' EXIT
load () { XDG_CACHE_HOME="$T/$2" CL_SOURCE_REGISTRY="(:source-registry (:tree \"$3\")$QL :inherit-configuration)" \
            "$1" --noinform --dynamic-space-size "${HEAP:-${CLD_BUILD_HEAP_MB:-8192}}" --non-interactive --load "$3/bin/load.lisp" 2>&1; }
bad=0; pids=(); sbcls=("$SBCL")
[ -x "$(command -v "$NODES")" ] && [ "$("$NODES" --version)" != "$("$SBCL" --version)" ] && sbcls+=("$NODES")
for i in "${!sbcls[@]}"; do CLD_STRICT=1 load "${sbcls[$i]}" "c$i" "$ROOT" >"$T/out$i" & pids+=($!); done
for i in "${!sbcls[@]}"; do wait "${pids[$i]}" && echo "$("${sbcls[$i]}" --version): clean" || { bad=1; echo "$("${sbcls[$i]}" --version):"; grep -m 3 -B 3 -A 12 -i "error\|exhausted\|debugger" "$T/out$i"; echo "  ..."; tail -40 "$T/out$i"; }; done
[ $bad = 0 ] || exit 1
# The wallet builds itself on its first run, in the heap bin/cl-deposits-wallet gives it, under each SBCL.
W=$(sed -n 's/.*CLD_WALLET_HEAP_MB:-\([0-9]*\).*/\1/p' bin/cl-deposits-wallet)
for i in "${!sbcls[@]}"; do HEAP=$W load "${sbcls[$i]}" "w$i" "$ROOT" >"$T/wout$i" & pids[$i]=$!; done
for i in "${!sbcls[@]}"; do wait "${pids[$i]}" && echo "$("${sbcls[$i]}" --version), the wallet's $W MB: clean" || { bad=1; echo "$("${sbcls[$i]}" --version), the wallet's $W MB:"; grep -m 3 -B 3 -A 12 -i "error\|exhausted\|debugger" "$T/wout$i"; tail -20 "$T/wout$i"; }; done
[ $bad = 0 ] || exit 1
# The same tree with a call to what no library has, on the cache of the good build.
mkdir "$T/tree" && cp -r bin src cl-deposits.asd "$T/tree/" && ln -s "$ROOT/deps" "$T/tree/deps"
echo '(defun broken () (cl-nostr.pool::not-there))' >>"$T/tree/src/nostr-bus.lisp"
for n in first second; do
  if out=$(load "$SBCL" c0 "$T/tree"); then echo "a broken build was started, the $n time"; exit 1; fi
  grep -q 'NOT-THERE' <<<"$out" && grep -q 'not started' <<<"$out" || { echo "refused for another reason, the $n time:"; tail -20 <<<"$out"; exit 1; }
done
# One that was built with its warnings silenced, as every start did: its files are not used.
XDG_CACHE_HOME="$T/c0" CL_SOURCE_REGISTRY="(:source-registry (:tree \"$T/tree\")$QL :inherit-configuration)" "$SBCL" --noinform --non-interactive \
  --eval '(require :asdf)' --eval '(handler-bind ((warning (function muffle-warning))) (asdf:load-system "cl-deposits"))' >"$T/silenced" 2>&1 \
  || { echo "the silenced build did not load, and proves nothing:"; tail "$T/silenced"; exit 1; }
if load "$SBCL" c0 "$T/tree" >/dev/null; then echo "a build that was silenced was started"; exit 1; fi
echo "a broken build is refused, each time"
