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

(defun run-daemon (dir)
  "Start the node on data dir DIR and pump its owner loop forever."
  (let ((keyfile (merge-pathnames "node.key" dir)))
    (ensure-directories-exist dir)
    ;; Last words.  Under --non-interactive an unhandled condition in ANY thread (a STORAGE-CONDITION
    ;; is not an ERROR, so the drive slots' HANDLER-CASE does not see one) prints to stderr and exits
    ;; the process; stderr is cld.log, which the next start used to truncate (regtest 1119-185830:
    ;; cld364 died at 19:02:29 with three drive slots unwound and nothing left to say why).  This
    ;; appends the time, thread, condition and a backtrace to death.log beside node.log, then hands
    ;; over to the hook it replaced, so the process still exits exactly as before.
    (let ((previous sb-ext:*invoke-debugger-hook*) (file (merge-pathnames "death.log" dir)))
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
            (when previous (funcall previous condition hook)))))
    (unless (probe-file keyfile) (cl-deposits.wire:write-new-key-file keyfile))
    (let* ((priv (cl-deposits.wire:read-key-file keyfile))   ; fixed; MAKE-NODE takes an even-Y copy
           (relays (uiop:split-string (env "CLD_RELAYS" "ws://127.0.0.1:7777") :separator ","))
           (bus (cl-deposits.nostr-bus:make-nostr-bus relays))
           (cli (env "CLD_BITCOIN_CLI"))
           (node (cl-deposits.node:make-node
                  :priv priv :bus bus :network (env "CLD_NETWORK" "signet") :data-dir dir :relays relays
                  :height-fn (and cli (cl-deposits.daemon:bitcoin-cli-height-fn cli))
                  :chain-fn (and cli (cl-deposits.daemon:bitcoin-cli-chain-fn cli))
                  :pledge-fn (and cli (cl-deposits.daemon:bitcoin-cli-pledge-fn cli))
                  :spender-fn (and cli (cl-deposits.daemon:bitcoin-cli-spender-fn cli))
                  :feerate-fn (and cli (cl-deposits.daemon:bitcoin-cli-feerate-fn cli))
                  :tx-confs-fn (and cli (cl-deposits.daemon:bitcoin-cli-tx-confs-fn cli))
                  :tx-fn (and cli (cl-deposits.daemon:bitcoin-cli-tx-fn cli))
                  :utxos-fn (and cli (cl-deposits.daemon:bitcoin-cli-utxos-fn cli))
                  :broadcast-fn (and cli (cl-deposits.daemon:bitcoin-cli-broadcast-fn cli))
                  :height-of-block (and cli (cl-deposits.daemon:bitcoin-cli-height-of-block-fn cli))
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
      ;; catch-up needs the relay: the pool connects asynchronously, and a catch-up that
      ;; ran first silently did nothing (cld2 sat at seq 11605 of 84k).
      (unless (cl-deposits.nostr-bus:wait-for-bus bus :seconds 20) (format t "~&relay not connected after 20 s; catching up later on demand~%"))
      (cl-deposits.node:catch-up-all node)   ; replicas may have missed updates while we were down
      (cl-deposits.node:start-transfer-timeout-poller node)   ; DEP-11: TransferFail past timeout_height
      (setf cl-deposits.node:*drive-dispute-async* t)   ; a dispute entered drives on its own thread, not the worker
      (cl-deposits.node:start-expiry-watch node)   ; DEP-19: dispute a quorum its operator let lapse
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

(defparameter *wallet-actions*
  '("pubkey" "open" "balance" "transfer" "invoice" "pay" "exit" "migrate" "offer"
    "complete-offer" "exit-cancel" "complete" "escalate"))

(defun wallet-usage (stream)
  (format stream "usage: cl-deposits-wallet KEYFILE LEDGER ACTION ARGS...

A one-shot wallet: run one ACTION against LEDGER (hex id) with the key in KEYFILE
(created if absent), print the result as one s-expression, and exit.  Exits 1 when
the action fails, after printing (:status :error :message ...).

actions:
  pubkey
  open
  balance DEPOSIT
  transfer FROM TO MSAT [HEIGHT] [FEE]
  complete TRANSFER PREIMAGE
  invoice DEPOSIT MSAT [DESCRIPTION]
  pay DEPOSIT BOLT11 MSAT [FEE] [HEIGHT]
  exit DEPOSIT MSAT ADDRESS [HEIGHT] [EXPIRES-AT]
  exit-cancel DEPOSIT REQUEST-ID [HEIGHT]
  migrate DEPOSIT MSAT TO-LEDGER HEIGHT [BLOCKS-VALID]
  offer MAX-SATS [BLOCKS-VALID]
  complete-offer OFFER-ID TXID VOUT
  escalate FROM TO MSAT MEMBER-LEDGER OPERATOR-HEX

options:
  -h, --help          this text

environment:
  CLD_RELAYS          comma-separated relay URLs (default: ws://127.0.0.1:7777)
  LISP                the Lisp bin/cl-deposits-wallet runs on (default: sbcl)
"))

(defun wallet-main (args)
  (cond ((help-p args) (wallet-usage *standard-output*) 0)
        ((< (length args) 3)
         (format *error-output* "cl-deposits-wallet: expected KEYFILE LEDGER ACTION, got ~{~s~^ ~}~%~%" args)
         (wallet-usage *error-output*) 2)
        ((not (member (third args) *wallet-actions* :test #'string=))
         (format *error-output* "cl-deposits-wallet: unknown action ~s~%~%" (third args))
         (wallet-usage *error-output*) 2)
        (t (if (run-wallet (first args) (second args) (third args) (cdddr args)) 0 1))))

(defun run-wallet (keyfile ledger action rest)
  "Run ACTION; print its result.  True when it succeeded."
  (let ((ok t))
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
               (format t "~s~%" (list :balance b :locked l))))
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
        (error (e) (setf ok nil) (format t "~s~%" (list :status :error :message (princ-to-string e)))))
      (when bus (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus bus)))
      (finish-output))
    ok))
