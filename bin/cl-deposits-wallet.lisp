;;;; bin/cl-deposits-wallet.lisp — a one-shot wallet.
;;;;   sbcl --script bin/cl-deposits-wallet.lisp KEYFILE LEDGER ACTION ARGS...
;;;;   actions: pubkey | open | balance DEPOSIT | transfer FROM TO MSAT [HEIGHT] [FEE] | complete TRANSFER PREIMAGE
;;;;            invoice DEPOSIT MSAT [DESCRIPTION] | pay DEPOSIT BOLT11 MSAT [FEE] [HEIGHT]
;;;;   env: CLD_RELAYS
;;;;        CLD_WHOLE_CHAIN=1  check every update of a ledger from its start, not only those that decide whose it is
;;;;                           (a long one takes many minutes and, the first time, --dynamic-space-size 32GB);
;;;;                           what it comes to is kept beside KEYFILE, and only what is new is read after
(require :asdf)
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-deposits"))
(defun env (name &optional default) (or (uiop:getenv name) default))
(let* ((args (cdr (member "--" sb-ext:*posix-argv* :test #'string=)))
       (keyfile (or (first args) (error "usage: KEYFILE LEDGER ACTION ...")))
       (ledger (second args)) (action (third args)) (rest (cdddr args)))
  (unless (probe-file keyfile) (cl-deposits.wire:write-new-key-file keyfile))
  (let* ((priv (cl-deposits.wire:read-key-file keyfile))
         (bus (and (not (string= action "pubkey"))
                   (cl-deposits.nostr-bus:make-nostr-bus (uiop:split-string (env "CLD_RELAYS" "ws://127.0.0.1:7777") :separator ","))))
         (wal (cl-deposits.node:make-wallet :priv priv :store (uiop:pathname-directory-pathname (truename keyfile)) :bus (or bus (cl-deposits.bus:make-mock-bus))))
         ;; One process per command: operation nonces must still climb across
         ;; invocations (an operator refuses a nonce it accepted within the expiry window).
         (_ (progn (gossamer:free priv)       ; the wallet holds its own even-Y copy
                   (setf (cl-deposits.node::wallet-nonce wal) (get-universal-time)
                         (cl-deposits.node::wallet-whole-chain wal) (string= (env "CLD_WHOLE_CHAIN" "") "1"))))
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
                                    :cosigned (and (cl-deposits.wire:jget res "cosign_signature") t)))))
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
      ;; a full heap among them, which is no ERROR
      (serious-condition (e) (format t "~s~%" (list :status :error :message (remove #\Newline (princ-to-string e))))))
    (when bus (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus bus)))
    (finish-output)))
