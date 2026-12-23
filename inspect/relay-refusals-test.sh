#!/usr/bin/env bash
# inspect/relay-refusals-test.sh — the devnet relay logs every event it refuses, with its id and why (a relay that
# refused and kept only a counter lost two of signet's ledger D updates, 2026-12-12, and nobody could tell which side
# lost them).  Starts devnet/beacon-relay.lisp on a loopback port with a rule that drops kind 9100, publishes one
# 9100 and one kind 1, and reads the relay's log.  Fails without the logging in devnet/beacon-relay.lisp.
set -u
cd "$(dirname "$0")/.."
ROOT="$(pwd -P)"; SBCL="${SBCL:-sbcl}"
T="$(mktemp -d "${TMPDIR:-/tmp}/relay-refusals-XXXXXX")"; trap 'kill $R 2>/dev/null; rm -rf "$T"' EXIT
PORT=$(( 20000 + RANDOM % 20000 ))
echo '[{"src":"test","kind":9100,"drop":true}]' > "$T/faults.json"
QL="${CLD_QL_SOFTWARE:-$HOME/quicklisp/dists/quicklisp/software}"
# as devnet/_common.sh starts it
RELAY_PORT=$PORT BEACON_DIR="$T/data/" RELAY_FAULTS="$T/faults.json" "${CLD_SBCL:-/usr/bin/sbcl}" --noinform --non-interactive \
  --load devnet/beacon-relay.lisp --end-toplevel-options >"$T/relay.log" 2>&1 & R=$!
export CL_SOURCE_REGISTRY="(:source-registry (:tree \"$ROOT\") (:tree \"$QL\") :inherit-configuration)" XDG_CACHE_HOME="$T/cache"
for i in $(seq 120); do grep -q "listening" "$T/relay.log" && break; sleep 1; done
grep -q "listening" "$T/relay.log" || { echo "FAIL: the relay did not start"; tail -5 "$T/relay.log"; exit 1; }
"$SBCL" --noinform --non-interactive --eval '(require :asdf)' \
  --eval '(handler-bind ((warning (function muffle-warning))) (asdf:load-system "cl-nostr"))' \
  --eval "(let* ((k (cl-nostr.keys:make-keypair)) (r (cl-nostr.relay:connect-relay \"ws://127.0.0.1:$PORT\")) (said '()))
            (dolist (kind '(9100 1))
              (let ((e (cl-nostr.event:sign-event (cl-nostr.event:make-event :kind kind :created-at (- (get-universal-time) 2208988800)
                                                                         :tags '((\"d\" \"0123456789abcdef\")) :content \"x\") k)))
                (cl-nostr.relay:publish r e :on-ok (lambda (ok m) (push (list kind ok m) said)))
                (format t \"~&SENT ~a ~a~%\" kind (cl-nostr.event:event-id e))))
            (loop repeat 100 until (= (length said) 2) do (sleep 0.1))
            (format t \"~&OKS ~s~%\" said))" >"$T/client.log" 2>&1
sleep 1
cat "$T/client.log" | grep -E "^(SENT|OKS)"
refused=$(awk '/^SENT 9100/ {print $3}' "$T/client.log"); taken=$(awk '/^SENT 1 / {print $3}' "$T/client.log")
bad=0
[ -n "$refused" ] && grep -q "relay: refused $refused: blocked: policy" "$T/relay.log" && echo "ok    the refused event is logged, with its id and why" || { echo "FAIL  no log line for the refused event $refused"; bad=1; }
[ -n "$taken" ] && ! grep -q "refused $taken" "$T/relay.log" && echo "ok    the event it took is not" || { echo "FAIL  the taken event $taken is logged as refused, or was not sent"; bad=1; }
exit $bad
