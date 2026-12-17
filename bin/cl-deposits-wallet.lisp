;;;; bin/cl-deposits-wallet.lisp — a one-shot wallet.
;;;;   sbcl --script bin/cl-deposits-wallet.lisp KEYFILE LEDGER ACTION ARGS...
;;;;   actions: pubkey | open | balance DEPOSIT | transfer FROM TO MSAT [HEIGHT] [FEE] | complete TRANSFER PREIMAGE
;;;;            invoice DEPOSIT MSAT [DESCRIPTION] | pay DEPOSIT BOLT11 MSAT [FEE] [HEIGHT]
;;;;            offer MAX-SATS [BLOCKS] [DEPOSIT] | complete-offer OFFER TXID VOUT | exit DEPOSIT MSAT ADDRESS [HEIGHT] [EXPIRES-AT] [--again]
;;;;            exit-cancel DEPOSIT REQUEST [HEIGHT] | migrate DEPOSIT MSAT TO-LEDGER [HEIGHT] [BLOCKS]
;;;;   --again: one more exit of the same amount to the same address, while the first is open.
;;;;   HEIGHT 0 or not given: the verified chain's newest block, or the operator's word if that is past it.
;;;;   env: CLD_RELAYS, CLD_NETWORK (signet unless set)
;;;;
;;;;   Each payment is signed once, and kept in KEYFILE.sent before it is sent: the same command again sends the same
;;;;   request.  Keep that file with the key file.
;;;;
;;;;   One key file for each network.  Until ruleset v10 what a deposit signs does not say which ledger it is for, and
;;;;   ledgers are public: a payment signed on one is valid wherever the same key has a deposit, and anybody can take
;;;;   it there.  So this wallet has a key of its own for each ledger and network, made from the key file; but a deposit
;;;;   opened before it did has the file's bare key, and works on with a warning, and the Nostr identity is one for all.
(require :asdf)
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-deposits"))
(defun env (name &optional default) (or (uiop:getenv name) default))
(let* ((args (cdr (member "--" sb-ext:*posix-argv* :test #'string=)))
       (keyfile (or (first args) (error "usage: KEYFILE LEDGER ACTION ...")))
       (ledger (second args)) (action (third args))
       (again (member "--again" args :test #'string=)) (rest (remove "--again" (cdddr args) :test #'string=)))
  (unless (probe-file keyfile) (cl-deposits.wire:write-new-key-file keyfile))
  (let* ((priv (cl-deposits.wire:read-key-file keyfile))
         (bus (and (not (string= action "pubkey"))
                   (cl-deposits.nostr-bus:make-nostr-bus (uiop:split-string (env "CLD_RELAYS" "ws://127.0.0.1:7777") :separator ","))))
         (wal (cl-deposits.node:make-wallet :priv priv :bus (or bus (cl-deposits.bus:make-mock-bus))
                                              ;; beside the key: an invoice is signed for once, whichever command does it
                                              :network (env "CLD_NETWORK" "signet")
                                              :sent-file (format nil "~a.sent" keyfile)))
         ;; One process per command: operation nonces must still climb across
         ;; invocations (an operator refuses a nonce it accepted within the expiry window), two in the same
         ;; second included: nanoseconds, as the reference's.
         (_ (progn (gossamer:free priv)       ; the wallet holds its own even-Y copy
                   (setf (cl-deposits.node::wallet-nonce wal) (multiple-value-bind (sec usec) (sb-ext:get-time-of-day) (+ (* 1000 (+ (* 1000000 sec) usec)) (random 1000 (make-random-state t)))))))
         (hx #'cl-deposits.util:hex->bytes) (hex #'cl-deposits.util:bytes->hex)
         (*print-pretty* nil))
    (handler-case
       (progn
        ;; A deposit of the bare key signs for every ledger where that key has one.
        (when (member action '("transfer" "pay" "exit" "exit-cancel" "migrate") :test #'string=)
          (let ((why (cl-deposits.node:wallet-shared-key-warning wal ledger (funcall hx (first rest)))))
            (when why (format t "~s~%" (list :warning why)))))
        (cond
          ((string= action "pubkey") (format t "~s~%" (append (list :pubkey (funcall hex (cl-deposits.node:wallet-pubkey wal)))
                                                                   (when (= (length ledger) 64)
                                                                     (list :descriptor (cl-deposits.node::wallet-descriptor wal ledger))))))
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
                                                                :expires-at (and (fifth rest) (parse-integer (fifth rest))) :again again))))
          ((string= action "migrate")   ; migrate DEPOSIT MSAT TO-LEDGER HEIGHT [BLOCKS-VALID]
           (multiple-value-bind (id offer)
               (cl-deposits.node:wallet-migrate wal ledger (funcall hx (first rest)) (parse-integer (second rest)) (third rest)
                                                :height (parse-integer (or (fourth rest) "0"))
                                                :blocks-valid (parse-integer (or (fifth rest) "288")))
             (format t "~s~%" (list :exit-request id :offer-id (cl-deposits.wire:jget offer "offer_id")
                                    :funding-address (cl-deposits.wire:jget offer "funding_address")
                                    :deadline (cl-deposits.wire:jget offer "deadline_block")))))
          ((string= action "offer")   ; offer MAX-SATS [BLOCKS-VALID] — a cosigned DEP-10 funding offer for our deposit
           (let ((offer (cl-deposits.node:wallet-make-offer wal ledger (parse-integer (first rest))
                                                            :blocks-valid (parse-integer (or (second rest) "144"))
                                                            :deposit-id (and (third rest) (funcall hx (third rest))))))
             (format t "~s~%" (list :status :ok :funding-address (cl-deposits.wire:jget offer "funding_address")
                                    :descriptor (if (third rest)
                                                    (nth-value 1 (cl-deposits.node::wallet-signer wal ledger (funcall hx (third rest))))
                                                    (cl-deposits.node::wallet-descriptor wal ledger))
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
          (t (error "unknown action ~a" action))))
      (error (e) (format t "~s~%" (list :status :error :message (princ-to-string e)))))
    (when bus (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus bus)))
    (finish-output)))
