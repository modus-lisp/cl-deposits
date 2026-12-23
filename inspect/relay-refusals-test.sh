#!/usr/bin/env bash
# inspect/relay-refusals-test.sh — the devnet relay logs every event it refuses, with its id and why (a relay that
# refused and kept only a counter lost two of signet's ledger D updates, 2026-12-12, and nobody could tell which side
# lost them).  Starts devnet/beacon-relay.lisp on a loopback port with a rule that drops kind 9100, publishes one
# 9100 and one kind 1, and reads the relay's log.  Fails without the logging in devnet/beacon-relay.lisp.
# And a stranger cannot grow the log without bound: 20 more refused, and one with a 3,000-character id, against a
# cap of 5 lines a minute: no more lines than the cap allows, the rest counted, no line longer than a line.
set -u
cd "$(dirname "$0")/.."
ROOT="$(pwd -P)"; SBCL="${SBCL:-sbcl}"
T="$(mktemp -d "${TMPDIR:-/tmp}/relay-refusals-XXXXXX")"; trap 'kill $R 2>/dev/null; [ -n "${KEEP:-}" ] && cp "$T/relay.log" "$KEEP"; rm -rf "$T"' EXIT
# A port the OS gives as free now, not a random one (a run-all's relay "did not start" once, 2026-12-23, with only
# the tail of its backtrace kept: a port already taken was the guess, and nothing showed it).
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
echo '[{"src":"test","kind":9100,"drop":true}]' > "$T/faults.json"
QL="${CLD_QL_SOFTWARE:-$HOME/quicklisp/dists/quicklisp/software}"
# as devnet/_common.sh starts it; not with run-all's source registry, whose natrium (deps/) is older than beacon needs
env -u CL_SOURCE_REGISTRY RELAY_REFUSALS_PER_MINUTE=5 RELAY_STATS_EVERY=3 RELAY_PORT=$PORT BEACON_DIR="$T/data/" RELAY_FAULTS="$T/faults.json" "${CLD_SBCL:-/usr/bin/sbcl}" --noinform --non-interactive \
  --load devnet/beacon-relay.lisp --end-toplevel-options >"$T/relay.log" 2>&1 & R=$!
export CL_SOURCE_REGISTRY="(:source-registry (:tree \"$ROOT\") (:tree \"$QL\") :inherit-configuration)" XDG_CACHE_HOME="$T/cache"
for i in $(seq 120); do grep -q "listening" "$T/relay.log" && break; kill -0 $R 2>/dev/null || break; sleep 1; done
grep -q "listening" "$T/relay.log" || {
  # everything that can say why: whether the relay still runs or how it ended, who has the port, its whole output
  if kill -0 $R 2>/dev/null; then state="still running after ${i} s"; else wait $R; state="exited with status $?"; fi
  echo "FAIL: the relay did not start (port $PORT; the relay's process $state)"
  echo "who listens on $PORT: $(ss -ltnp 2>/dev/null | grep ":$PORT " || echo nobody)"
  echo "---- the relay's whole output ($(wc -l < "$T/relay.log") lines) ----"; cat "$T/relay.log"; echo "---- end ----"
  exit 1; }
"$SBCL" --noinform --non-interactive --eval '(require :asdf)' \
  --eval '(handler-bind ((warning (function muffle-warning))) (asdf:load-system "cl-nostr"))' \
  --eval "(let* ((k (cl-nostr.keys:make-keypair)) (r (cl-nostr.relay:connect-relay \"ws://127.0.0.1:$PORT\")) (said '()))
            (dolist (kind '(9100 1))
              (let ((e (cl-nostr.event:sign-event (cl-nostr.event:make-event :kind kind :created-at (- (get-universal-time) 2208988800)
                                                                         :tags '((\"d\" \"0123456789abcdef\")) :content \"x\") k)))
                (cl-nostr.relay:publish r e :on-ok (lambda (ok m) (push (list kind ok m) said)))
                (format t \"~&SENT ~a ~a~%\" kind (cl-nostr.event:event-id e))))
            (loop repeat 100 until (= (length said) 2) do (sleep 0.1))
            (format t \"~&OKS ~s~%\" said)
            (cl-nostr.relay::%send r (format nil \"[\\\"EVENT\\\",{\\\"id\\\":\\\"~a\\\",\\\"kind\\\":1}]\" (make-string 3000 :initial-element #\\a)))
            (dotimes (i 20)
              (cl-nostr.relay:publish r (cl-nostr.event:sign-event (cl-nostr.event:make-event :kind 9100 :created-at (+ i (- (get-universal-time) 2208988800))
                                                                                         :tags '((\"d\" \"0123456789abcdef\")) :content (format nil \"~a\" i)) k)
                                      :on-ok (lambda (ok m) (push (list 9100 ok m) said))))
            (loop repeat 100 until (>= (length said) 22) do (sleep 0.1))
            (format t \"~&MORE ~a~%\" (length said)))" >"$T/client.log" 2>&1
sleep 1
cat "$T/client.log" | grep -E "^(SENT|OKS)"
refused=$(awk '/^SENT 9100/ {print $3}' "$T/client.log"); taken=$(awk '/^SENT 1 / {print $3}' "$T/client.log")
bad=0
[ -n "$refused" ] && grep -q "relay: refused $refused: blocked: policy" "$T/relay.log" && echo "ok    the refused event is logged, with its id and why" || { echo "FAIL  no log line for the refused event $refused"; bad=1; }
[ -n "$taken" ] && ! grep -q "refused $taken" "$T/relay.log" && echo "ok    the event it took is not" || { echo "FAIL  the taken event $taken is logged as refused, or was not sent"; bad=1; }
sleep 7   # the relay says what it left out every RELAY_STATS_EVERY s
lines=$(grep -c " relay: refused " "$T/relay.log"); unlogged=$(awk '/more refused, not logged/ {n += $3} END {print n+0}' "$T/relay.log")
longest=$(awk '/ relay: refused / { if (length($0) > m) m = length($0) } END {print m+0}' "$T/relay.log")
echo "refused lines $lines, counted and not logged $unlogged, longest line $longest"
# 22 refused (1 + 20 + the long id); at most 5 a minute, 10 if the minute turned
[ "$lines" -le 10 ] && [ $(( lines + unlogged )) -eq 22 ] && echo "ok    no more than the cap, the rest counted" || { echo "FAIL  the log is not bounded, or loses count"; bad=1; }
[ "$longest" -le 400 ] && echo "ok    no line longer than a line" || { echo "FAIL  a line of $longest characters"; bad=1; }
exit $bad
