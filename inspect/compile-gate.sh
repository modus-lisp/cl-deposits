#!/usr/bin/env bash
# inspect/compile-gate.sh — cl-deposits, its libraries at their pins, compiled from nothing: any warning in our
# own files fails.  Under the gates' SBCL and under the one the nodes run (devnet/_common.sh, CLD_SBCL), if
# that is another.  Then the loader itself: a broken build is not started, the second time either.
set -u
cd "$(dirname "$0")/.."
ROOT="$(pwd -P)"; SBCL="${SBCL:-sbcl}"; NODES="${CLD_SBCL:-/usr/bin/sbcl}"
QL="${CLD_QL_SOFTWARE:-$HOME/quicklisp/dists/quicklisp/software}"; [ -d "$QL" ] && QL=" (:tree \"$QL\")" || QL=""
# Built off the root disk, which every run on the machine shares: CLD_GATE_TMP, else /mnt/lisp/tmp-suites where
# there is one, else TMPDIR.
BASE="${CLD_GATE_TMP:-}"; [ -n "$BASE" ] || { [ -d /mnt/lisp/tmp-suites ] && [ -w /mnt/lisp/tmp-suites ] && BASE=/mnt/lisp/tmp-suites || BASE="${TMPDIR:-/tmp}"; }
T="$(mktemp -d "$BASE/cld-compile-XXXXXX")"; trap 'rm -rf "$T"' EXIT
# A build that fails says why: its output is kept whole, and what is printed is the condition and what the
# compiler said, not the stack under it.
failed () { local keep="$BASE/cld-compile-failed-$(date +%Y%m%dT%H%M%S)-$$-$2.out"; cp "$1" "$keep" 2>/dev/null && echo "  (whole output kept: $keep)"
            echo "  (free where it built: $(df -h --output=avail "$T" 2>/dev/null | tail -1 | tr -d ' '); load $(cut -d' ' -f1 /proc/loadavg 2>/dev/null))"
            grep -av '^ *[0-9]\+: \|fp=0x' "$1" | tail -40; }
load () { XDG_CACHE_HOME="$T/$2" CL_SOURCE_REGISTRY="(:source-registry (:tree \"$3\")$QL :inherit-configuration)" \
            "$1" --noinform --dynamic-space-size "${HEAP:-${CLD_BUILD_HEAP_MB:-8192}}" --non-interactive --load "$3/bin/load.lisp" 2>&1; }
bad=0; pids=(); sbcls=("$SBCL")
[ -x "$(command -v "$NODES")" ] && [ "$("$NODES" --version)" != "$("$SBCL" --version)" ] && sbcls+=("$NODES")
for i in "${!sbcls[@]}"; do CLD_STRICT=1 load "${sbcls[$i]}" "c$i" "$ROOT" >"$T/out$i" & pids+=($!); done
for i in "${!sbcls[@]}"; do wait "${pids[$i]}" && echo "$("${sbcls[$i]}" --version): clean" || { bad=1; echo "$("${sbcls[$i]}" --version):"; failed "$T/out$i" "$i"; }; done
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
# No name is defined in two of our files (inspect/no-redefinition.lisp): the one loaded later replaced the other
# for every caller, without a warning (2026-12-23, +CUSTODY-OPS+).  On the tree, then on one that defines a
# name a second time, which must be refused, naming both places.
scan () { XDG_CACHE_HOME="$T/c0" CL_SOURCE_REGISTRY="(:source-registry (:tree \"$1\")$QL :inherit-configuration)" \
            "$SBCL" --noinform --non-interactive --load "$1/bin/load.lisp" --load "$ROOT/inspect/no-redefinition.lisp" 2>&1; }
out=$(scan "$ROOT") || { echo "a name is defined twice:"; grep -v '^;' <<<"$out" | tail -40; exit 1; }
grep -v '^;' <<<"$out" | tail -1
rm -rf "$T/tree2" && mkdir "$T/tree2" && cp -r bin src cl-deposits.asd "$T/tree2/" && ln -s "$ROOT/deps" "$T/tree2/deps"
printf '\n(in-package #:cl-deposits.bus)\n(defparameter *fetch-timeout* nil)\n' >>"$T/tree2/src/daemon.lisp"
if out=$(scan "$T/tree2"); then echo "a name defined in two files was not refused"; exit 1; fi
grep -q 'FETCH-TIMEOUT.*src/daemon.lisp' <<<"$out" || { echo "refused for another reason:"; grep -v '^;' <<<"$out" | tail -20; exit 1; }
echo "a name defined in two files is refused"
