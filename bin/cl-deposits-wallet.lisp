;;;; bin/cl-deposits-wallet.lisp — a one-shot wallet.
;;;;   bin/cl-deposits-wallet KEYFILE LEDGER ACTION ARGS...   (sbcl --script this file, with the heap it needs)
;;;;   actions: pubkey | open | balance DEPOSIT | transfer FROM TO MSAT [HEIGHT] [FEE] [--again] | complete TRANSFER PREIMAGE
;;;;            invoice DEPOSIT MSAT [DESCRIPTION] | pay DEPOSIT BOLT11 MSAT [FEE] [HEIGHT]
;;;;            offer MAX-SATS [BLOCKS] [DEPOSIT] | complete-offer OFFER TXID VOUT | exit DEPOSIT MSAT ADDRESS [HEIGHT] [EXPIRES-AT] [--again]
;;;;            prove-payment TXID[:VOUT] (EXPLORER-URL | BLOCK HEIGHT SATS)
;;;;            exit-cancel DEPOSIT REQUEST [HEIGHT] | migrate DEPOSIT MSAT TO-LEDGER [HEIGHT] [BLOCKS]
;;;;   --again: one more exit of the same amount to the same address, while the first is open.  For a transfer,
;;;;   --again [N]: the Nth payment of the same amount to the same deposit after the first (1 if not said).  The same
;;;;   transfer, with the same N, is the same payment however often it is run: its secret comes from the payment, and
;;;;   the request signed the first time is sent again.
;;;;   HEIGHT 0 or not given: the verified chain's newest block, or the operator's word if that is past it.
;;;;   env: CLD_RELAYS, CLD_NETWORK (signet unless set)
;;;;        CLD_WHOLE_CHAIN=0  read only the updates that decide whose a ledger is, not every one from its start (on
;;;;                           a long one every command can take many minutes and --dynamic-space-size 32GB).  NOT
;;;;                           SAFE TO PAY WITH: an operator can show a payment that is not there, and an old
;;;;                           payment of ours may not be found and be signed again.
;;;;
;;;;   Each payment is signed once, and kept in KEYFILE.sent before it is sent: the same command again sends the same
;;;;   request.  Keep that file with the key file, and KEYFILE.offers, which proves payments that were never credited.
;;;;
;;;;   One key file for each network.  Until ruleset v10 what a deposit signs does not say which ledger it is for, and
;;;;   ledgers are public: a payment signed on one is valid wherever the same key has a deposit, and anybody can take
;;;;   it there.  So this wallet has a key of its own for each ledger and network, made from the key file; but a deposit
;;;;   opened before it did has the file's bare key, and works on with a warning, and the Nostr identity is one for all.
(load (merge-pathnames "load.lisp" *load-truename*))   ; refuses a broken build
;;; Every offer this wallet was given, one to a line of KEYFILE.offers: what a payment to it that is never
;;; credited is proven with (DEP-06).
(defun offers-file (keyfile) (concatenate 'string (namestring keyfile) ".offers"))
(defun keep-offer (keyfile ledger descriptor offer)
  (with-open-file (out (offers-file keyfile) :direction :output :if-exists :append :if-does-not-exist :create)
    (write-line (cl-deposits.wire:json (cl-deposits.wire:json-object "ledger_id" ledger "descriptor" descriptor "offer" offer)) out)))
(defun kept-offers (keyfile ledger bare)
  ;; BARE: the descriptor of one kept before the line said it, when there was one key for all ledgers
  (when (probe-file (offers-file keyfile))
    (with-open-file (in (offers-file keyfile))
      (loop for line = (read-line in nil) while line
            for kept = (ignore-errors (cl-deposits.wire:parse-json line))
            when (and kept (equal (cl-deposits.wire:jget kept "ledger_id") ledger))
              collect (let ((offer (cl-deposits.wire:jget kept "offer")))
                        (setf (gethash "descriptor" offer) (or (cl-deposits.wire:jget kept "descriptor") bare))
                        offer)))))
(defun ask-explorer (url txid)
  "An Esplora API's (https://mempool.space/api) account of TXID.  It learns which payment you ask about."
  (cl-deposits.wire:parse-json
   (cl-deposits.util:run-program-guarded (list "curl" "-fsS" "--max-time" "20" (format nil "~a/tx/~a" (string-right-trim "/" url) txid)) :output :string :error-output :output :deadline 40)))
(defun env (name &optional default) (or (uiop:getenv name) default))
;; sbcl --script THIS KEYFILE ..., with or without a "--" before KEYFILE
(let* ((args (cdr (or (member "--" sb-ext:*posix-argv* :test #'string=) sb-ext:*posix-argv*)))
       (keyfile (or (first args) (error "usage: KEYFILE LEDGER ACTION ...")))
       ;; a ledger id typed in upper case is that ledger: what is kept and asked by is its one spelling
       (ledger (let ((l (second args)))
                 (if (and (stringp l) (= (length l) 64) (every (lambda (c) (digit-char-p c 16)) l)) (string-downcase l) l)))
       (action (third args))
       (again (member "--again" args :test #'string=))
       ;; --again N, for a transfer: which payment of the same it is
       (nth-again (let ((n (and again (cadr again) (ignore-errors (parse-integer (cadr again)))))) (cond (n (max n 1)) (again 1) (t 0))))
       (rest (let ((r (cdddr args)))
               (when (and again (string= action "transfer") (cadr again) (ignore-errors (parse-integer (cadr again))))
                 (setf r (remove (cadr again) r :test #'string= :count 1 :start (position "--again" r :test #'string=))))
               (remove "--again" r :test #'string=))))
  (unless (probe-file keyfile) (cl-deposits.wire:write-new-key-file keyfile))
  (let* ((priv (cl-deposits.wire:read-key-file keyfile))
         (bus (and (not (string= action "pubkey"))
                   (cl-deposits.nostr-bus:make-nostr-bus (uiop:split-string (env "CLD_RELAYS" "ws://127.0.0.1:7777") :separator ","))))
         (wal (cl-deposits.node:make-wallet :priv priv :store (uiop:pathname-directory-pathname (truename keyfile)) :bus (or bus (cl-deposits.bus:make-mock-bus))
                                              ;; beside the key: an invoice is signed for once, whichever command does it
                                              :network (env "CLD_NETWORK" "signet")
                                              :sent-file (format nil "~a.sent" keyfile)))
         ;; One process per command: operation nonces must still climb across
         ;; invocations (an operator refuses a nonce it accepted within the expiry window), two in the same
         ;; second included: nanoseconds, as the reference's.
         (_ (progn (gossamer:free priv)       ; the wallet holds its own even-Y copy
                   (setf (cl-deposits.node::wallet-nonce wal) (multiple-value-bind (sec usec) (sb-ext:get-time-of-day) (+ (* 1000 (+ (* 1000000 sec) usec)) (random 1000 (make-random-state t))))
                         (cl-deposits.node::wallet-whole-chain wal) (string/= (env "CLD_WHOLE_CHAIN" "1") "0"))))
         (hx #'cl-deposits.util:hex->bytes) (hex #'cl-deposits.util:bytes->hex)
         (*print-pretty* nil))
    (handler-case
       (progn
        ;; A deposit of the bare key signs for every ledger where that key has one.
        (let ((deposit (cl-deposits.node:wallet-action-deposit wal ledger action rest)))
          (let ((why (and deposit (cl-deposits.node:wallet-shared-key-warning wal ledger deposit))))
            (when why (format t "~s~%" (list :warning why)))))
        ;; what the quorums its chain seats give cause to think about (DEP-04): said, nothing refused
        (dolist (why (cl-deposits.node::wallet-action-seat-warnings wal ledger action))
          (format t "~s~%" (list :warning why)))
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
               (let ((from (funcall hx (first rest))) (to (funcall hx (second rest))) (amount (parse-integer (third rest))))
                 (cl-deposits.node:wallet-transfer wal ledger from to amount
                                                   :height (parse-integer (or (fourth rest) "0"))
                                                   ;; FEE, the most the transfer may cost us: unless given, what the
                                                   ;; schedule of a deposit that names none asks (DEP-07)
                                                   :fee (if (fifth rest) (parse-integer (fifth rest)) (cl-deposits.ledger:transfer-fee-due nil amount))
                                                   ;; the same command again is this payment; --again, another
                                                   :preimage (cl-deposits.node:wallet-transfer-secret wal ledger from to amount nth-again)))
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
           (let* ((id (and (third rest) (funcall hx (third rest))))
                  (offer (cl-deposits.node:wallet-make-offer wal ledger (parse-integer (first rest))
                                                             :blocks-valid (parse-integer (or (second rest) "144")) :deposit-id id))
                  (descriptor (if id (nth-value 1 (cl-deposits.node::wallet-signer wal ledger id)) (cl-deposits.node::wallet-descriptor wal ledger))))
             (keep-offer keyfile ledger descriptor offer)
             (format t "~s~%" (list :status :ok :funding-address (cl-deposits.wire:jget offer "funding_address")
                                    :descriptor descriptor :offer (cl-deposits.wire:json offer)))))
          ((string= action "prove-payment")   ; the depositor's proof that a payment to one of our offers was never credited
           (let* ((name (uiop:split-string (or (first rest) (error "prove-payment: TXID[:VOUT] required")) :separator ":"))
                  (txid (string-downcase (first name))) (vout (and (second name) (parse-integer (second name))))
                  (bare (format nil "pk(~a)" (funcall hex (cl-deposits.node:wallet-pubkey wal))))
                  (offers (or (kept-offers keyfile ledger bare) (error "this wallet holds no offer on that ledger: it has nothing to prove a payment with")))
                  (addresses (mapcar (lambda (o) (cl-deposits.wire:jget o "funding_address")) offers))
                  (paid (cond ((cdr (rest rest))      ; BLOCK HEIGHT SATS: which offer it paid is not said
                               (unless vout (error "prove-payment: name the output, TXID:VOUT"))
                               (loop for a in (remove-duplicates addresses :test #'equal)
                                     collect (list :vout vout :sats (parse-integer (fourth rest)) :address a
                                                   :block (reverse (funcall hx (second rest))) :height (parse-integer (third rest)))))
                              ((second rest) (remove-if-not (lambda (p) (or (null vout) (= vout (getf p :vout))))
                                                            (cl-deposits.node:payments-in (ask-explorer (second rest) txid) addresses)))
                              (t (error "prove-payment: give an explorer's URL, or BLOCK HEIGHT SATS"))))
                  (proofs (cl-deposits.node:wallet-prove-payment wal ledger offers bare (reverse (funcall hx txid)) paid)))
             (format t "~s~%" (list :status :ok :proofs (mapcar (lambda (p) (funcall hex (cl-deposits.fraud:proof-hash p))) proofs)
                                    :note "published; every member checks it on its own chain before it disputes"))))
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
      ;; a full heap among them, which is no ERROR
      (serious-condition (e) (format t "~s~%" (list :status :error :message (remove #\Newline (princ-to-string e))))))
    (when bus (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus bus)))
    (finish-output)))
