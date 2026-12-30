;;;; src/cli.lisp — the two commands: `cl-deposits' (the daemon) and `cl-deposits-wallet'
;;;; (a one-shot wallet).
;;;;
;;;; MAIN and WALLET-MAIN take the argument list and RETURN an exit code; they never quit.
;;;; bin/cl-deposits and bin/cl-deposits-wallet quit with what they return, and the tests call
;;;; them in the image -- which is also how a Lisp machine with no shell runs them:
;;;; (cl-deposits.cli:main '("--help")).

(defpackage #:cl-deposits.cli
  (:use #:cl)
  (:export #:main #:usage #:wallet-main #:wallet-usage))

(in-package #:cl-deposits.cli)

(defun env (name &optional default) (or (uiop:getenv name) default))

(defun help-p (args) (intersection args '("-h" "--help") :test #'string=))

;;; ------------------------------------------------------------------ the daemon

(defun usage (stream)
  (format stream "usage: cl-deposits

Run a Bitcoin Deposits node: operator, quorum member and wallet side, talking to its
peers over Nostr relays, until killed.  It takes no arguments; the environment
configures it.

options:
  -h, --help          this text

environment:
  CLD_DIR             data dir (required): node.key (hex privkey, created if absent),
                      ledger_*.json, cld.pid, death.log
  CLD_RELAYS          comma-separated relay URLs (default: ws://127.0.0.1:7777)
  CLD_CONTROL_PORT    localhost control socket port (default: none)
  CLD_NETWORK         signet | testnet | regtest | mainnet (default: signet)
  CLD_BITCOIN_CLI     e.g. \"bitcoin-cli -signet -datadir=/x\" (chain height, outpoint checks)
  CLD_MIN_CONFS       confirmations a cosigner requires on a QuorumBegin outpoint (default: 1)
  CLD_SIGNED_MARKS    the file of the highest sequence signed as each ledger's operator (default:
                      node.key.signed beside the key).  Put it on storage that does not fail with
                      the data dir.
  CLD_WATCH_SECONDS   seconds between two passes of the watch (default: 60)
  CLD_LN_CONTROL      host:port of a cl-payments daemon's control socket (the Lightning rail)
  LISP                the Lisp bin/cl-deposits runs on (default: sbcl)
"))

(defun main (args)
  (cond ((help-p args) (usage *standard-output*) 0)
        (args
         (format *error-output* "cl-deposits: takes no arguments, got ~{~s~^ ~}~%~%" args)
         (usage *error-output*) 2)
        ((not (env "CLD_DIR"))
         (format *error-output* "cl-deposits: set CLD_DIR to the node's data directory~%") 1)
        (t (run-daemon (uiop:ensure-directory-pathname (env "CLD_DIR"))) 0)))

;;; LAST WORDS: a condition nobody handles, in any thread, ends the daemon and says so.
;;;
;;; A STORAGE-CONDITION (a full stack or heap) is not an ERROR, so the lanes' HANDLER-CASE does not see
;;; one.  Without --non-interactive SBCL left the thread waiting for a terminal nobody sits at: the node
;;; went on without its lane, judging and cosigning nothing, and said nothing.  So the debugger is
;;; switched off here, whatever the command line says.  stderr is cld.log, which the next start used to
;;; truncate (regtest 1119-185830: cld364 died with three drive slots unwound and nothing left to say
;;; why); the time, thread, condition and a backtrace go to death.log, beside node.log.
(defun last-words (file)
  (sb-ext:disable-debugger)
  (let ((previous sb-ext:*invoke-debugger-hook*))
    (setf sb-ext:*invoke-debugger-hook*
          (lambda (condition hook)
            (ignore-errors
             (with-open-file (s file :direction :output :if-exists :append :if-does-not-exist :create)
               (let ((*print-length* 20) (*print-level* 6))
                 (format s "~&=== ~a pid ~a thread ~s~%~s: ~a~%"
                         (multiple-value-bind (sec min hr d mo y) (decode-universal-time (get-universal-time) 0)
                           (format nil "~d-~2,'0d-~2,'0dT~2,'0d:~2,'0d:~2,'0dZ" y mo d hr min sec))
                         (sb-posix:getpid) (sb-thread:thread-name sb-thread:*current-thread*)
                         (type-of condition) (ignore-errors (princ-to-string condition)))
                 (ignore-errors (sb-debug:print-backtrace :stream s :count 60))
                 (finish-output s))))
            (when previous (funcall previous condition hook))))))

(defun run-daemon (dir)
  "Start the node on data dir DIR and pump its owner loop forever."
  (let ((keyfile (merge-pathnames "node.key" dir)))
    (ensure-directories-exist dir)
    ;; one process per data dir, before anything there is read: a second would act on what this one writes
    ;; (receive nonces, invoices, routes, records) and write over it
    (cl-deposits.node::lock-data-dir dir)
    (last-words (merge-pathnames "death.log" dir))
    (unless (probe-file keyfile) (cl-deposits.wire:write-new-key-file keyfile))
    (let* ((priv (cl-deposits.wire:read-key-file keyfile))   ; fixed; MAKE-NODE takes an even-Y copy
           (relays (uiop:split-string (env "CLD_RELAYS" "ws://127.0.0.1:7777") :separator ","))
           (bus (cl-deposits.nostr-bus:make-nostr-bus relays))
           (cli (env "CLD_BITCOIN_CLI"))
           (node (cl-deposits.node:make-node
                  :priv priv :bus bus :network (env "CLD_NETWORK" "signet") :data-dir dir :relays relays
                  :height-fn (and cli (cl-deposits.daemon:bitcoin-cli-height-fn cli))
                  :chain-fn (and cli (cl-deposits.daemon:bitcoin-cli-chain-fn cli))
                  :spender-fn (and cli (cl-deposits.daemon:bitcoin-cli-spender-fn cli))
                  :feerate-fn (and cli (cl-deposits.daemon:bitcoin-cli-feerate-fn cli))
                  :chain-state-fn (and cli (cl-deposits.daemon:bitcoin-cli-chain-state-fn cli))
                  :tx-confs-fn (and cli (cl-deposits.daemon:bitcoin-cli-tx-confs-fn cli))
                  :mempool-spend-fn (and cli (cl-deposits.daemon:bitcoin-cli-mempool-spend-fn cli))
                  :tx-fn (and cli (cl-deposits.daemon:bitcoin-cli-tx-fn cli))
                  :tx-height-fn (and cli (cl-deposits.daemon:bitcoin-cli-tx-height-fn cli))
                  :utxos-fn (and cli (cl-deposits.daemon:bitcoin-cli-utxos-fn cli))
                  :broadcast-fn (and cli (cl-deposits.daemon:bitcoin-cli-broadcast-fn cli))
                  :height-of-block (and cli (cl-deposits.daemon:bitcoin-cli-height-of-block-fn cli))
                  :output-in-block (and cli (cl-deposits.daemon:bitcoin-cli-output-fn cli))
                  :block-outputs-fn (and cli (cl-deposits.daemon:bitcoin-cli-block-outputs-fn cli))
                  :block-hash-fn (and cli (cl-deposits.daemon:bitcoin-cli-block-hash-fn cli))
                  :min-confs (parse-integer (env "CLD_MIN_CONFS" "1"))
                  :ln (let ((hp (env "CLD_LN_CONTROL")))
                        (and hp (let ((i (position #\: hp)))
                                  (cl-deposits.lightning:make-clp-backend (subseq hp 0 i) (parse-integer hp :start (1+ i)))))))))
      (gossamer:free priv)                      ; the node holds its own even-Y copy
      (when (cl-deposits.node:node-ln node)
        (cl-deposits.node:start-invoice-poller node)
        (format t "~&lightning rail: ~a~%" (env "CLD_LN_CONTROL")))
      (with-open-file (s (merge-pathnames "cld.pid" dir) :direction :output :if-exists :supersede)
        (format s "~d~%" (sb-posix:getpid)))
      (cl-deposits.node:load-data-dir node :log-fn (lambda (fmt &rest args) (format t "~&~?~%" fmt args)))
      ;; the highest sequence this key signed as each ledger's operator: beside the key, or where CLD_SIGNED_MARKS says
      (dolist (line (cl-deposits.node::use-signed-marks node (or (env "CLD_SIGNED_MARKS") (format nil "~a.signed" (namestring keyfile)))))
        (format t "~&*** ~a~%" line))
      ;; catch-up needs the relay: the pool connects asynchronously, and a catch-up that
      ;; ran first silently did nothing (cld2 sat at seq 11605 of 84k).
      (unless (cl-deposits.nostr-bus:wait-for-bus bus :seconds 20) (format t "~&relay not connected after 20 s; catching up later on demand~%"))
      (cl-deposits.node:catch-up-all node)   ; replicas may have missed updates while we were down
      (cl-deposits.node:read-missed node)   ; and who entered, armed, proved or challenged anything on them
      (cl-deposits.node:start-transfer-timeout-poller node)   ; DEP-11: TransferFail past timeout_height
      (cl-deposits.node:start-expiry-watch node :interval (parse-integer (env "CLD_WATCH_SECONDS" "60")))   ; removals, seats, first rotations
      (dolist (line (reverse (cl-deposits.node:node-log node))) (when (search "caught up" line) (format t "~&~a~%" line)))
      (format t "~&cl-deposits ~a on ~{~a~^,~}~%" (cl-deposits.node:node-pubkey-hex node) relays)
      (let ((cp (env "CLD_CONTROL_PORT")))
        (when cp (cl-deposits.daemon:start-control-server node (parse-integer cp))
          (format t "~&control socket on 127.0.0.1:~a~%" cp)))
      (finish-output)
      ;; The owner thread's life from here: pump.  Every lane, timer and control command runs in
      ;; these pumps (cl-deposits.owner).
      (loop (cl-deposits.owner:pause-for 3600)))))

;;; ------------------------------------------------------------------ the wallet

;;; One key file for each network.  Until ruleset v10 what a deposit signs does not say which ledger it is for, and
;;; ledgers are public: a payment signed on one is valid wherever the same key has a deposit, and anybody can take
;;; it there.  So this wallet has a key of its own for each ledger and network, made from the key file; but a deposit
;;; opened before it did has the file's bare key, and works on with a warning, and the Nostr identity is one for all.

(defparameter *wallet-actions*
  '("pubkey" "open" "balance" "transfer" "invoice" "pay" "exit" "migrate" "offer"
    "prove-payment" "complete-offer" "exit-cancel" "complete" "escalate"))

(defun wallet-usage (stream)
  (format stream "usage: cl-deposits-wallet KEYFILE LEDGER ACTION ARGS...

A one-shot wallet: run one ACTION against LEDGER (hex id) with the key in KEYFILE
(created if absent), print the result as one s-expression, and exit.  Exits 1 when
the action fails, after printing (:status :error :message ...).

actions:
  pubkey
  open
  balance DEPOSIT
  transfer FROM TO MSAT [HEIGHT] [FEE] [--again [N]]
  complete TRANSFER PREIMAGE
  invoice DEPOSIT MSAT [DESCRIPTION]
  pay DEPOSIT BOLT11 MSAT [FEE] [HEIGHT]
  exit DEPOSIT MSAT ADDRESS [HEIGHT] [EXPIRES-AT] [--again]
  exit-cancel DEPOSIT REQUEST-ID [HEIGHT]
  migrate DEPOSIT MSAT TO-LEDGER [HEIGHT] [BLOCKS-VALID]
  offer MAX-SATS [BLOCKS-VALID] [DEPOSIT]
  complete-offer OFFER-ID TXID VOUT
  prove-payment TXID[:VOUT] (EXPLORER-URL | BLOCK HEIGHT SATS)
  escalate FROM TO MSAT MEMBER-LEDGER OPERATOR-HEX

  HEIGHT 0 or not given: the verified chain's newest block, or the operator's word if that is past it.
  --again: one more exit of the same amount to the same address, while the first is open.  For a
  transfer, --again [N]: the Nth payment of the same amount to the same deposit after the first (1 if
  not said).  The same transfer, with the same N, is the same payment however often it is run: its
  secret comes from the payment, and the request signed the first time is sent again.

  Each payment is signed once, and kept in KEYFILE.sent before it is sent.  Keep that file with the key
  file, and KEYFILE.offers, which proves payments that were never credited.
  One key file for each network.

options:
  -h, --help          this text

environment:
  CLD_RELAYS          comma-separated relay URLs (default: ws://127.0.0.1:7777)
  CLD_NETWORK         signet | testnet | regtest | mainnet (default: signet)
  CLD_WHOLE_CHAIN=0   read only the updates that decide whose a ledger is, not every one from its
                      start (on a long one every command can take many minutes and a 32 GB heap).
                      NOT SAFE TO PAY WITH: an operator can show a payment that is not there, and an
                      old payment of ours may not be found and be signed again.
  CLD_SBCL, CLD_WALLET_HEAP_MB   the SBCL bin/cl-deposits-wallet runs on, and its heap (2048)
"))

(defun wallet-main (args)
  (cond ((help-p args) (wallet-usage *standard-output*) 0)
        ((< (length args) 3)
         (format *error-output* "cl-deposits-wallet: expected KEYFILE LEDGER ACTION, got ~{~s~^ ~}~%~%" args)
         (wallet-usage *error-output*) 2)
        ((not (member (third args) *wallet-actions* :test #'string=))
         (format *error-output* "cl-deposits-wallet: unknown action ~s~%~%" (third args))
         (wallet-usage *error-output*) 2)
        (t (if (run-wallet args) 0 1))))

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
(defun run-wallet (args)
  "Run ACTION; print its result.  True when it succeeded."
  (let* ((keyfile (first args)) (ok t)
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
      (declare (ignorable _))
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
        (serious-condition (e) (setf ok nil) (format t "~s~%" (list :status :error :message (remove #\Newline (princ-to-string e))))))
      (when bus (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus bus)))
      (finish-output)
      ok)))
