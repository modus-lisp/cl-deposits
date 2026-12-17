;;;; bin/cl-deposits-wallet.lisp — a one-shot wallet.
;;;;   sbcl --script bin/cl-deposits-wallet.lisp KEYFILE LEDGER ACTION ARGS...
;;;;   actions: pubkey | open | balance DEPOSIT | transfer FROM TO MSAT [HEIGHT] [FEE] | complete TRANSFER PREIMAGE
;;;;            invoice DEPOSIT MSAT [DESCRIPTION] | pay DEPOSIT BOLT11 MSAT [FEE] [HEIGHT]
;;;;            invoice-proof INVOICE-FILE PROOF-FILE [PREIMAGE | -]   an invoice was paid and never credited: make the
;;;;              proof (the preimage is read from stdin unless given; it is in PROOF-FILE, and is printed nowhere)
;;;;            publish-proof PROOF-FILE TXID BLOCK-HASH               publish it, once its anchor is old enough
;;;;   env: CLD_RELAYS, CLD_BITCOIN_CLI (publish-proof: e.g. "bitcoin-cli -signet"; no -txindex needed)
(require :asdf)
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-deposits"))
(defun write-private (path text)
  "TEXT in PATH, readable by its owner only."
  (let ((fd (sb-posix:open path (logior sb-posix:o-creat sb-posix:o-wronly sb-posix:o-trunc) #o600)))
    (sb-posix:fchmod fd #o600)
    (with-open-stream (s (sb-sys:make-fd-stream fd :output t :external-format :utf-8 :buffering :full)) (write-string text s))))
(defun env (name &optional default) (or (uiop:getenv name) default))
(let* ((args (cdr (member "--" sb-ext:*posix-argv* :test #'string=)))
       (keyfile (or (first args) (error "usage: KEYFILE LEDGER ACTION ...")))
       (ledger (second args)) (action (third args)) (rest (cdddr args)))
  (unless (probe-file keyfile) (cl-deposits.wire:write-new-key-file keyfile))
  (let* ((priv (cl-deposits.wire:read-key-file keyfile))
         (bus (and (not (string= action "pubkey"))
                   (cl-deposits.nostr-bus:make-nostr-bus (uiop:split-string (env "CLD_RELAYS" "ws://127.0.0.1:7777") :separator ","))))
         (wal (cl-deposits.node:make-wallet :priv priv :bus (or bus (cl-deposits.bus:make-mock-bus))))
         ;; One process per command: operation nonces must still climb across
         ;; invocations (an operator refuses a nonce it accepted within the expiry window).
         (_ (progn (gossamer:free priv)       ; the wallet holds its own even-Y copy
                   (setf (cl-deposits.node::wallet-nonce wal) (get-universal-time))))
         (hx #'cl-deposits.util:hex->bytes) (hex #'cl-deposits.util:bytes->hex)
         (*print-pretty* nil))
    (handler-case
        (cond
          ((string= action "pubkey") (format t "~s~%" (list :pubkey (funcall hex (cl-deposits.node:wallet-pubkey wal))
                                                            :descriptor (cl-deposits.node::wallet-descriptor wal))))
          ((string= action "open") (format t "~s~%" (list :deposit (funcall hex (cl-deposits.node:wallet-open-deposit wal ledger)))))
          ((string= action "balance")
           (multiple-value-bind (b l) (cl-deposits.node:wallet-balance wal ledger (funcall hx (first rest)))
             ;; :unverified t: the ledger's chain could not be built from the relays, so this is
             ;; whoever answered, not known to be its operator
             (format t "~s~%" (append (list :balance b :locked l)
                                      (unless (cl-deposits.node:wallet-ledger wal ledger) (list :unverified t))))))
          ((string= action "transfer")
           (multiple-value-bind (tid pre)
               (cl-deposits.node:wallet-transfer wal ledger (funcall hx (first rest)) (funcall hx (second rest))
                                                 (parse-integer (third rest)) :height (parse-integer (or (fourth rest) "0"))
                                                 :fee (parse-integer (or (fifth rest) "0")))
             (format t "~s~%" (list :transfer (funcall hex tid) :preimage (funcall hex pre)))))
          ((string= action "invoice")
           (multiple-value-bind (bolt11 hash res)
               (cl-deposits.node:wallet-make-invoice wal ledger (funcall hx (first rest)) (parse-integer (second rest))
                                                     :description (third rest))
             (format t "~s~%" (list :bolt11 bolt11 :payment-hash (funcall hex hash)
                                    :cosigned (and (cl-deposits.wire:jget res "cosign_signature") t)
                                    ;; keep it: the evidence, if the payment is never credited (INVOICE-FILE)
                                    :answer (cl-deposits.wire:json res)))))
          ((string= action "invoice-proof")
           (let* ((invoice (cl-deposits.wire:parse-json (uiop:read-file-string (first rest))))
                  (given (if (member (third rest) '(nil "-") :test #'equal) (read-line) (third rest)))
                  ;; the error does not say what was given
                  (preimage (or (ignore-errors (let ((b (funcall hx (string-trim " " given)))) (and (= (length b) 32) b)))
                                (error "a preimage is 64 hex digits"))))
             (multiple-value-bind (proof script) (cl-deposits.node:wallet-invoice-proof wal ledger invoice preimage)
               (write-private (second rest) (cl-deposits.wire:json (cl-deposits.fraud:proof->json proof)))
               (format t "~s~%" (list :status :ok :proof-file (second rest)
                                      ;; an OP_RETURN of these 36 bytes, sent from any Bitcoin wallet: bitcoin-cli's {"data": ...}
                                      :anchor-data (funcall hex (subseq script 2)) :anchor-script (funcall hex script))))))
          ((string= action "publish-proof")
           (let* ((cli (or (env "CLD_BITCOIN_CLI") (error "no CLD_BITCOIN_CLI: this wallet cannot see whether the anchor is confirmed, and publishes nothing it has not seen")))
                  (proof (or (ignore-errors (cl-deposits.fraud:json->proof (cl-deposits.wire:parse-json-strict (uiop:read-file-string (first rest)))))
                             (error "~a is no proof" (first rest))))
                  (now (cl-deposits.node:wallet-anchored-proof wal proof (cl-deposits.util:txid-bytes (second rest)) (cl-deposits.util:txid-bytes (third rest))
                                                               (cl-deposits.daemon:bitcoin-cli-output-fn cli))))
             (format t "~s~%" (list :status :ok :event (cl-deposits.node:wallet-publish-proof wal now)))))
          ((string= action "pay")
           (multiple-value-bind (ok pre err)
               (cl-deposits.node:wallet-pay-invoice wal ledger (funcall hx (first rest)) (second rest) (parse-integer (third rest))
                                                    :fee (parse-integer (or (fourth rest) "0")) :height (parse-integer (or (fifth rest) "0")))
             (format t "~s~%" (if ok (list :status :ok :preimage (funcall hex pre)) (list :status :error :message err)))))
          ((string= action "exit")      ; exit DEPOSIT MSAT ADDRESS [HEIGHT] [EXPIRES-AT]
           (format t "~s~%" (list :exit-request
                                  (cl-deposits.node:wallet-exit wal ledger (funcall hx (first rest)) (parse-integer (second rest))
                                                                (third rest) :height (parse-integer (or (fourth rest) "0"))
                                                                :expires-at (and (fifth rest) (parse-integer (fifth rest)))))))
          ((string= action "migrate")   ; migrate DEPOSIT MSAT TO-LEDGER HEIGHT [BLOCKS-VALID]
           (multiple-value-bind (id offer)
               (cl-deposits.node:wallet-migrate wal ledger (funcall hx (first rest)) (parse-integer (second rest)) (third rest)
                                                :height (parse-integer (fourth rest))
                                                :blocks-valid (parse-integer (or (fifth rest) "288")))
             (format t "~s~%" (list :exit-request id :offer-id (cl-deposits.wire:jget offer "offer_id")
                                    :funding-address (cl-deposits.wire:jget offer "funding_address")
                                    :deadline (cl-deposits.wire:jget offer "deadline_block")))))
          ((string= action "offer")   ; offer MAX-SATS [BLOCKS-VALID] — a cosigned DEP-10 funding offer for our deposit
           (let ((offer (cl-deposits.node:wallet-make-offer wal ledger (parse-integer (first rest))
                                                            :blocks-valid (parse-integer (or (second rest) "144")))))
             (format t "~s~%" (list :status :ok :funding-address (cl-deposits.wire:jget offer "funding_address")
                                    :descriptor (cl-deposits.node::wallet-descriptor wal)
                                    :offer (cl-deposits.wire:json offer)))))
          ((string= action "complete-offer")   ; complete-offer OFFER-ID TXID VOUT  (LEDGER = the offer's ledger)
           (format t "~s~%" (list :status :ok :result (format nil "~a" (cl-deposits.node:wallet-complete-offer
                                                                    wal ledger (first rest) (second rest) (parse-integer (third rest)))))))
          ((string= action "exit-cancel")   ; exit-cancel DEPOSIT REQUEST-ID [HEIGHT]
           (cl-deposits.node:wallet-exit-cancel wal ledger (funcall hx (first rest)) (funcall hx (second rest))
                                                :height (parse-integer (or (third rest) "0")))
           (format t "~s~%" (list :status :ok)))
          ((string= action "complete")
           (cl-deposits.node:wallet-complete-transfer wal ledger (funcall hx (first rest)) (funcall hx (second rest)))
           (format t "~s~%" (list :status :ok)))
          ((string= action "escalate")   ; DEP-12: anchor an unanswered transfer through a member
           ;; escalate FROM TO MSAT MEMBER-LEDGER OPERATOR-HEX — computes the request
           ;; hash of a transfer_lock request (the same fields wallet-transfer sends)
           ;; and asks the member to embed it.  The red-team script passes the member
           ;; ledger and the operator's pubkey explicitly.
           (let* ((from (funcall hx (first rest))) (to (funcall hx (second rest)))
                  (amount (parse-integer (third rest)))
                  (member-ledger (or (fourth rest) (error "escalate: MEMBER-LEDGER required")))
                  (operator (or (fifth rest) (error "escalate: OPERATOR-HEX required")))
                  (params (cl-deposits.wire:json-object "operation" "" "transfer_nonce" ""
                                                         "source_deposit_id" (funcall hex from)
                                                         "destination_deposit_id" (funcall hex to)
                                                         "amount" amount "fee" 0
                                                         "completion_script" "" "timeout_height" 0 "transfer_id" ""
                                                         "op_nonce" 0 "op_expiry" 0 "signature" ""))
                  (h (funcall hex (cl-deposits.node:wallet-request-hash wal ledger "transfer_lock" params)))
                  (res (cl-deposits.node:wallet-escalate wal member-ledger (funcall hx h) ledger operator)))
             (format t "~s~%" (list :status :ok :request-hash h :reply res))))
          (t (error "unknown action ~a" action)))
      (error (e) (format t "~s~%" (list :status :error :message (princ-to-string e)))))
    (when bus (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus bus)))
    (finish-output)))
