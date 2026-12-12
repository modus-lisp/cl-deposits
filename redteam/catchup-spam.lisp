;;;; redteam/catchup-spam.lisp — cosign requests one to four updates ahead of a ledger's members.
;;;;   sbcl --non-interactive --load redteam/catchup-spam.lisp -- KEYFILE LEDGER-HEX TIP-SEQ HEIGHT RATE SECONDS
;;;;   env: CLD_RELAYS
;;;; From KEYFILE's key (a stranger: not the ledger's operator), RATE cosign_update requests a second
;;;; for SECONDS, each for a sequence TIP-SEQ+2 .. TIP-SEQ+5 (so a member at TIP-SEQ is one to four
;;;; updates behind it), dated HEIGHT (the chain tip: no member waits for a block), over a made-up
;;;; update.  Every request is a distinct event.  A member that fetched the relays for each one
;;;; turned the requests into relay load and held its cosign lane (redteam/check-catchup-amplify.sh).
;;;; Prints (:sent N :seconds S).
(require :asdf)
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-deposits"))
(let* ((args (cdr (member "--" sb-ext:*posix-argv* :test #'string=)))
       (keyfile (first args)) (id-hex (second args)) (tip (parse-integer (third args)))
       (height (parse-integer (fourth args))) (rate (parse-integer (fifth args))) (seconds (parse-integer (sixth args)))
       (_ (progn (ensure-directories-exist keyfile)
                 (unless (probe-file keyfile) (cl-deposits.wire:write-new-key-file keyfile))))
       (kp (cl-deposits.wire:nostr-keypair (cl-deposits.wire:read-key-file keyfile)))
       (bus (cl-deposits.nostr-bus:make-nostr-bus (uiop:split-string (or (uiop:getenv "CLD_RELAYS") "ws://127.0.0.1:7777") :separator ",")))
       (id (cl-deposits.util:hex->bytes id-hex))
       (*print-pretty* nil) (sent 0))
  (declare (ignore _))
  (cl-deposits.nostr-bus:wait-for-bus bus)
  (labels ((rnd (n) (let ((b (make-array n :element-type '(unsigned-byte 8)))) (dotimes (i n b) (setf (aref b i) (random 256)))))
           (le (v n) (let ((b (make-array n :element-type '(unsigned-byte 8)))) (dotimes (i n b) (setf (aref b i) (ldb (byte 8 (* 8 i)) v))))))
    (let ((end (+ (get-internal-real-time) (* seconds internal-time-units-per-second)))
          (gap (/ 1.0 (max 1 rate))))
      (loop for k from 0
            while (< (get-internal-real-time) end)
            do (let* ((seq (+ tip 2 (mod k 4)))
                      (msg (rnd 8))
                      (data (concatenate '(vector (unsigned-byte 8)) (le seq 8) id (le height 4) (rnd 32) (rnd 32) (le (length msg) 4) msg)))
                 (cl-deposits.bus:bus-publish
                  bus (cl-deposits.wire:request-event kp id-hex "cosign_update"
                                                      (cl-deposits.wire:json-object "sequence_number" seq
                                                                                    "cosign_data_hex" (cl-deposits.util:bytes->hex data)
                                                                                    "content_hash_hex" (cl-deposits.util:bytes->hex (rnd 32))
                                                                                    "message_type" 32769)))
                 (incf sent)
                 (sleep gap))))
    (format t "~s~%" (list :sent sent :seconds seconds)))
  (sleep 2) (cl-deposits.nostr-bus:close-nostr-bus bus))
