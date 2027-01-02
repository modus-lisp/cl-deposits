;;;; src/node.lisp — a Deposits node: operator of its own ledgers, cosigning
;;;; member of others', and the counterparty wallets talk to.
;;;;
;;;; One NODE holds one protocol key.  For each ledger it knows it keeps a
;;;; RECORD: the folded state, the full update history (what the fixture
;;;; format is: a list of signed updates), and whether it is ours.  Everything
;;;; arrives and leaves through a BUS (in-process for the gate, Nostr relays
;;;; for the devnet), as DEP-04 events built in wire.lisp.
;;;;
;;;; Message flows implemented here, all matching the reference node's request
;;;; and response fields:
;;;;   operator  -> members : cosign_update {sequence_number, cosign_data_hex,
;;;;                          content_hash_hex} ; reply {cosign_signature_hex,
;;;;                          cosigner_pubkey, sequence_number, member_ledger_hash_hex}
;;;;   operator  -> member  : consent_request {operator_pubkey, operator_ledger_id,
;;;;                          ledger_history[], chosen_ruleset, terms...} ; reply
;;;;                          {status CONSENT_GRANTED, consent_signature,
;;;;                          membership_expires, member_response, member_signature}
;;;;   wallet    -> operator: deposit_open, balance_query, transfer_lock,
;;;;                          transfer_complete, onchain_credit (devnet helper)

(defpackage #:cl-deposits.node
  (:use #:cl #:cl-deposits.util)
  (:local-nicknames (#:cf #:cl-deposits.conformance) (#:up #:cl-deposits.update) (#:op #:cl-deposits.operation)
                    (#:lg #:cl-deposits.ledger) (#:d17 #:cl-deposits.dep17)
                    (#:rs #:cl-deposits.reserves) (#:w #:cl-deposits.wire)
                    (#:bus #:cl-deposits.bus) (#:ev #:cl-nostr.event) (#:flt #:cl-nostr.filter)
                    (#:k #:cl-nostr.keys) (#:tlv #:cl-deposits.tlv) (#:ln #:cl-deposits.lightning)
                    (#:fr #:cl-deposits.fraud) (#:rot #:cl-deposits.rotation) (#:chain #:cl-deposits.chain)
                    (#:d16 #:cl-deposits.dep16)
                    (#:btx #:cl-consensus.tx) (#:bw #:cl-consensus.wire)
                    (#:schnorr #:secp256k1-fast.schnorr) (#:own #:cl-deposits.owner))
  (:export
           #:awaited #:chain-fault #:payments-in #:read-missed #:request #:verified-ledger #:wallet-ledger #:wallet-prove-payment #:wallet-verified-lock #:node #:make-node #:node-pubkey #:node-pubkey-hex #:node-ledgers #:node-log #:node-chain
           #:record #:record-ledger #:record-history #:record-owned-p #:record-id-hex #:record-reserves
           #:find-record #:own-ledger
           #:open-ledger #:append-operation #:add-member #:trim-staged #:prepare-quorum #:begin-quorum #:credit-onchain
           #:node-chain-fn #:node-min-confs #:node-data-dir #:record-pinned #:height #:tip
           #:node-error #:wallet #:make-wallet #:wallet-pubkey #:wallet-shared-key-warning #:wallet-signer #:wallet-request
           #:wallet-open-deposit #:wallet-balance #:wallet-transfer #:wallet-action-deposit #:wallet-transfer-secret #:payment-secret #:wallet-complete-transfer #:wallet-exit #:wallet-exit-cancel #:wallet-migrate #:wallet-make-offer #:wallet-complete-offer #:address->spk
           #:wallet-make-invoice #:wallet-pay-invoice #:credit-paid-invoices #:settle-pending-payments #:start-invoice-poller #:node-ln #:node-invoices
           #:enter-dispute #:disputed-reserves
           #:rotate-vault #:record-removal #:sign-removal-move #:take-seat #:succession-round #:pending-rotation #:node-broadcast-fn
           #:node-broadcasts #:broadcast-fraud #:record-fork-p
           #:node-height-of-block #:equivocate #:node-spender-fn #:drive-vault-watch #:node-reported-vault-spend
           #:check-expired-quorums #:follow-ledger #:wallet-escalate #:node-ignore-actions #:wallet-request-hash #:wallet-lock-to #:seat-warnings #:wallet-seat-warnings
           #:node-hooks #:add-hook #:wallet-pending-lock #:completion-satisfied-p #:node-busy
           #:save-record #:load-record #:load-data-dir #:stop-node #:*cosign-timeout* #:*cosign-response-seconds* #:inbox-depths #:catch-up #:catch-up-all #:fail-expired-transfers #:start-transfer-timeout-poller #:node-adversary
           #:dispute-expired-quorums #:start-expiry-watch #:*expiry-grace-blocks*
           #:outpoint-key
           #:vault-spend #:build-vault-theft))
(in-package #:cl-deposits.node)

(define-condition node-error (error)
  ((detail :initarg :detail :reader detail))
  (:report (lambda (c s) (format s "node: ~a" (detail c)))))
(defun fail (fmt &rest args) (error 'node-error :detail (apply #'format nil fmt args)))
(define-condition chain-unread (node-error) ()
  (:documentation "The chain did not answer: nothing is known of the output asked for.  Never that it is
   absent or spent, and whoever judges by it has no verdict."))
(defun chain-unread (fmt &rest args) (error 'chain-unread :detail (apply #'format nil (concatenate 'string "not yet: " fmt) args)))
(define-condition consent-refused (node-error) ()
  (:documentation "A member answered a consent request, and the answer was no.  Not signalled for a
   member that said nothing, or that it does not operate the ledger it was asked at: those are asked
   at another of their ledgers (ASK-CONSENTS)."))

(defparameter *cosign-timeout* 10 "Seconds to wait for a cosignature quorum.")
(defparameter *cosign-response-seconds* 30
  "DEP-05 cosign_response_seconds (advisory): how long a member has to answer a cosign request,
   and so the least an operator waits before calling a round short.")
(defparameter *cosign-round-keep* (* 30 60)
  "Seconds a round that fell short is kept for late answers and retries (DEP-05 §Cosign Rounds).")

(defstruct (record (:constructor %make-record))
  id-hex ledger (hot '()) owned-p reserves     ; HOT: the history held in memory, newest first (RECORD-HISTORY: all of it)
  pinned                                       ; (reserves . expiry) prepared for the next QuorumBegin
  fork-p fork-of fork-operator                 ; a dispute fork: of which ledger, signed by whom
  last-event-id                                ; Nostr id of the last update we published
  (persisted 0)                                ; how many history entries the file on disk holds (append-only save)
  (append-lock nil)                            ; unused: one append at a time is OWN:WITH-OWNER-LOCK (WITH-APPENDS)
  (drive-lock (bt:make-recursive-lock "dispute-drive"))   ; a fork of ours: one drive of it at a time (DRIVE-LOCK)
  ;; One writer at a time on a replica: the replica lane, a cosign or consent request and a
  ;; rotation check each caught up the same record from their own tasks, applied the same
  ;; update twice, and the doubled balance read as a cl operator's BalanceCommitmentMismatch
  ;; (signet soak, 2026-10-30).  Recursive: catch-up applies through ACCEPT-UPDATE.
  (apply-lock nil)                             ; unused: one writer is OWN:WITH-OWNER-LOCK (WITH-REPLICA-WRITER)
  rotation                                     ; broadcast rotation awaiting its QuorumBegin (plist; persisted)
  (offers (make-hash-table :test #'equalp))    ; DEP-10 funding offers we made: offer id -> plist
  ;; Kept current by RECORD-PUSH, so steady-state questions cost what changed, not the chain's
  ;; length (a soaked ledger is ~200k updates).  A fork's history is its own updates consed onto
  ;; its base's history at the fork point (shared, never copied); its indexes hold its own
  ;; updates and read the rest through FORK-BASE up to FORK-SEQ.
  (count 0)                                    ; (length history), without walking it
  (index (make-hash-table :test #'eq))         ; operation type -> this record's own updates of it, newest first
  (by-hash (make-hash-table :test #'equalp))   ; chain hash -> this record's own update's sequence
  (by-seq (make-hash-table :synchronized t))   ; sequence -> this record's own update (read by the checkpoint worker)
  fork-base fork-seq                           ; a fork or view: the record it inherits from, through which sequence
  (checkpoints '())                            ; ((seq . ledger snapshot) ...) newest first, for LEDGER-AT; each made by replay
  (paid (make-hash-table :test #'equalp :synchronized t))   ; payment hash -> sequence of the InvoiceFulfill, through PAID-TO
  (paid-to -1)                                 ; (INVOICE-PAYER)
  (file-base 0)                                ; history entries not in this record's file (a fork's inherited prefix)
  (ckpt-mismatches 0)                          ; checkpoints whose replay disagreed with the live state (a bug of ours)
  (ckpt-events '())                            ; messages for the node's log, drained by SAVE-RECORD
  (ckpt-persisted -1)                          ; the sequence of the checkpoint last written to disk
  ;; The checkpoint LADDER (see LEDGER-AT): verified states on disk at every *LADDER-EVERY*-th
  ;; sequence and at every fork point, so any sequence has a nearby starting state after a restart.
  ladder-dir                                   ; directory holding this base record's rungs, or NIL
  (ladder '())                                 ; sequences with a rung on disk, descending (unverified until read)
  (ladder-lock (sb-thread:make-mutex :name "ladder"))   ; deep replays, rung reads and writes: one at a time per record
  (rung-cache '())                             ; ((seq . ledger) ...) rungs read or replayed lately, most recent first
  ckpt-path                                    ; where the newest checkpoint goes (ckpt_<id16>.sexp), or NIL
  (ckpt-repair nil)                            ; (seq . replayed ledger): a background checkpoint found the live state wrong
  ;; Bounded history (see COMPACT-RECORD): a base record holds its newest *HISTORY-RETAIN*
  ;; updates in memory and reads older ones from its file on demand.
  (line-offsets nil)                           ; byte offset of each entry's line in the file, by position; NIL: unknown
  (cold nil))                                  ; a COLD store: the entries 0..top that live only on disk, or NIL

(defun make-record (&rest args &key (history '() history-p) &allow-other-keys)
  "A record; :HISTORY (newest first) is the whole history, all of it held in memory."
  (let ((args (loop for (k v) on args by #'cddr unless (eq k :history) append (list k v))))
    (if history-p (apply #'%make-record :hot history args) (apply #'%make-record args))))

(defstruct cold
  "The part of a base record's history that lives only in its file: entries 0..TOP, read on demand."
  (top -1)
  path                                         ; the ledger file they are read from
  (by-type (make-hash-table :test #'eq))       ; operation type -> its cold sequences, newest first
  (type-cache (make-hash-table :test #'eq :synchronized t)) ; type -> its cold updates, when few
  (by-hash (make-hash-table :synchronized t))  ; chain hash's first 7 bytes -> sequence, or a list of them
  (unhashed-top -1)                            ; entries 0..this were loaded without their hashes (filled on first need)
  (lock (sb-thread:make-mutex :name "cold"))
  (cache (make-hash-table :synchronized t)))   ; sequence -> an update read lately (bounded)

(defun append-key (rec) "The owner lock of the appends to REC, a ledger of ours." (list :append rec))
(defmacro with-appends ((rec) &body body)
  "One append at a time on a ledger of ours, its cosign round included.  Another task's append is suspended
   in its cosign wait, below us on the stack, and cannot end while we wait: whoever wanted this one is run
   again later (OWN:OWNER-BUSY).  It is refused where it first asks, before anything of it is signed.
   From inside this task's own append to it: an error.  Nothing else goes on a ledger in the middle of one."
  (let ((key (gensym "KEY")) (inside (gensym "INSIDE")))
    `(let* ((,key (append-key ,rec)) (,inside (own:owner-lock-held-p ,key)))
       (own:with-owner-lock (,key)
         (when ,inside (fail "an append to this ledger is under way"))
         ,@body))))

(defmacro with-replica-writer ((rec) &body body)
  "One writer at a time on a replica (see the record's apply-lock note): re-entrant for the task
   writing it (catch-up applies through ACCEPT-UPDATE); another task's write, suspended in a wait,
   makes this one run again later (OWN:OWNER-BUSY)."
  `(own:with-owner-lock ((list :apply ,rec)) ,@body))

(defstruct (node (:constructor %make-node))
  priv pubkey pubkey-hex keypair bus network
  ;; USE-SIGNED-MARKS: the file of the highest sequence we signed as each ledger's operator, and its content
  ;; (ledger id hex -> (seq . operator digest)), or (:unreadable . why)
  (marks-drafts (make-hash-table :test #'equal :synchronized t))   ; ledger id hex -> the update signed at its mark, encoded (kept with the mark)
  (marks-file nil) (marks nil) (marks-begun '())   ; MARKS-BEGUN: ids whose mark was taken from the data dir, not made by a signature
  (ledgers (make-hash-table :test #'equal :synchronized t))    ; ledger id hex -> record (both lanes add records)
  (pending (make-hash-table :test #'equal :synchronized t))    ; request event id -> waiter
  ;; DEP-05 §Cosign Rounds: cosign_data -> cosign-round, kept past the deadline, and the
  ;; request ids whose (late) answers feed each one.
  (cosign-rounds (make-hash-table :test #'equalp :synchronized t))
  (late-cosign-requests (make-hash-table :test #'equal :synchronized t))
  (lock (bt:make-lock "node"))
  (height-fn (lambda () 0))
  (log '())
  data-dir
  (inbox '()) (inbox-lock (bt:make-lock "inbox")) (inbox-cv (bt:make-condition-variable)) (worker nil) (busy nil)
  ;; The replica lane: other operators' updates and their cosign requests, in
  ;; arrival order.  Neither ever waits on anyone, but an operator request does
  ;; (up to 3 rounds of *cosign-timeout*), and every node here is both an
  ;; operator and a cosigner.  On one queue the four cl nodes convoy: each sits
  ;; in wait-for while the others' cosign requests age behind it, and under load
  ;; no operator ever completes a round (the soak's 50% failure rate).  Cosigns
  ;; alone on the lane are not enough: a cosigner whose replica is behind
  ;; refuses ("expected seq N"), so the updates it chains onto must arrive on the
  ;; same lane ahead of it.  Owned ledgers are never replicas, so the two lanes
  ;; mutate disjoint records.
  (fast-inbox '()) (fast-lock (bt:make-lock "cosign-inbox")) (fast-cv (bt:make-condition-variable)) (fast-worker nil) (fast-busy nil)
  (subscription nil)                           ; our bus handler, so STOP-NODE can remove it
  (seen (make-hash-table :test #'equal :synchronized t)) (seen-order '())   ; event ids already handled (relays redeliver)
  (not-ours (make-hash-table :test #'equal :synchronized t))   ; ledger id -> retry-after, for refollow-if-member
  (loading nil)                                ; T until LOAD-DATA-DIR has run: the worker lanes wait
  (ln nil)                                     ; a cl-deposits.lightning backend, or NIL
  (broadcast-fn nil)                           ; (lambda (tx-bytes)) -> txid or NIL; NIL = collect only
  (broadcasts '())                             ; what we would have broadcast (newest first)
  (output-in-block nil)                        ; FR:NO-CHAIN-VIEW's contract: what our chain holds at (txid vout block-hash)
  (block-outputs-fn nil)                       ; height -> (values hash prev-hash ((txid vout sats spk) ...)), NIL above the tip (DRIVE-OFFER-WATCH)
  (offer-watch nil)                            ; (scanned-height . ((height . hash) ...)) newest first, once loaded
  (offer-watch-lock nil)  ; one pass of the offer watch at a time: it owns the scan state and its file
  (height-of-block nil)                        ; (lambda (hash32)) -> height or NIL (fraud-proof anchors)
  (rung-requests (make-hash-table :test 'equal :synchronized t))   ; rotation rungs asked for, and the answers
  (rung-answers (make-hash-table :test 'equal :synchronized t))    ; that came after their round (KEEP-RUNG-ANSWER)
  (next-reads (make-hash-table :test 'equal :synchronized t)) (lapse-tips (make-hash-table :test 'equal :synchronized t))
  (missed-mark nil) (missed-whole-p nil)       ; READ-MISSED: read through then; whether its last pass finished
  (block-hash-fn nil)                          ; (lambda (height)) -> hash32 or NIL (TransferFail anchors)
  (relays '())                                 ; relay URLs, for advertisements
  (ignore-actions '())                         ; testing: wallet actions the operator silently drops
  (adversary '())                              ; red team (docs/REDTEAM.md): plist of misbehaviours this node performs on purpose
  (hooks '())                                  ; (lambda (rec update op)) called after every accepted/committed update
  (invoices (make-hash-table :test #'equalp :synchronized t))  ; payment hash -> plist (:rec :deposit-id :amount :bolt11)
  (receive-nonces nil)                         ; no data dir: (ledger-hex deposit-hex nonce) -> expiry (SPEND-RECEIVE-NONCE)
  ;; Payment ids a pay_invoice handler is polling right now; SETTLE-PENDING-PAYMENTS
  ;; leaves those to the handler so a lock is never settled twice.
  (ln-polling (make-hash-table :test #'equalp :synchronized t))
  (chain nil)                                  ; the chain our ledgers' vaults live on (chain.lisp)
  (chain-fn nil)                               ; (lambda (txid vout)) -> plist :value-sats :confirmations, or NIL
  (utxos-fn nil)                               ; (lambda (address)) -> list of plists :txid :vout :sats :confirmations
  (dispute-notes (make-hash-table :test #'equal :synchronized t))   ; ledger id -> the last dispute-driver state we logged
  (refused (make-hash-table :test #'equal :synchronized t))   ; ledger id -> seq whose update the rules rejected
  ;; DEP-05 §Cosign Rounds, catching up to answer: replica key -> (inflight-p . start-ms) of the
  ;; last relay catch-up a cosign request started (CATCHUP-ADMIT-P; vector catchup_gate.json).
  (cosign-catchups (make-hash-table :test #'equal :synchronized t))
  ;; replica key -> plist (:seq :since :next :tries): the highest sequence we cosigned that our
  ;; replica does not hold yet (NOTE-COSIGNED, CHASE-COSIGNED-GAPS).
  (cosigned-ahead (make-hash-table :test #'equal :synchronized t))
  (early (make-hash-table :test #'equal :synchronized t))   ; see HOLD-EARLY
  ;; ledger_history budget key -> the time (ms) of the last answer under it (HANDLE-LEDGER-HISTORY)
  (history-answers (make-hash-table :test #'equal :synchronized t))
  (spender-fn nil)                             ; (lambda (from to outpoints)) -> spend plists (:txid :vout :tx :prevouts :block-hash :height)
  (tx-confs-fn nil)                            ; (lambda (txid)) -> confirmations (0 in the mempool), or NIL when unknown
  (tx-height-fn nil)                           ; (lambda (txid)) -> the height of the block it confirmed in, or NIL (OUTPUT-BLOCK-HEIGHT)
  (mempool-spend-fn nil)                       ; (lambda (txid vout)) -> the unconfirmed transaction that spends it, or NIL
  (tx-fn nil)                                  ; (lambda (txid)) -> (values parsed-tx confirmations), or NIL when unknown
  (own-conduct-said (make-hash-table :test (quote equal) :synchronized t))   ; spend tx hex -> T: a proof over a spend we signed, said once
  (chain-state-fn nil)                         ; (lambda ()) -> plist :blocks :headers :ibd :tip-time :chain (CHAIN-FAULT)
  (chain-state (list :at 0))   ; what CHAIN-FAULT last found
  (awaited (make-hash-table :test (quote equal) :synchronized t))   ; what -> (since why logged-at), AWAIT-VERDICT
  (feerate-fn nil)                             ; (lambda (height)) -> block feerate (DEP-03 Reference feerate)
  (vault-scanned nil)                          ; the last block height scanned for vault spends
  (vault-scan-marks nil)                       ; (:at (h . hash-hex) :settled (("txid:vout" h . hash-hex) ...)), RECHECK-VAULT-MARKS
  (reported-vault-spend (make-hash-table :test (quote equal) :synchronized t))
  (migrations-watched (make-hash-table :test (quote equal) :synchronized t)) ; "ledger:seq" -> (:height h :hash b) | :done
  ;; ledger id hex -> proofs we could not judge yet: our replica was behind the sequence they
  ;; rest on (JUDGE-LATER-P).  Each a plist (:key :hash :proof :content :needs :at).
  (parked-proofs (make-hash-table :test (quote equal) :synchronized t))
  (accusations nil)                            ; proof hash hex -> plist (ACCUSATIONS)
  (answer-by nil)                              ; what is to be answered -> height (ANSWER-BY)
  ;; DEP-23: ledger id hex -> the grounds we hold for a QuorumRemoval not yet recorded
  ;; (NOTE-REMOVAL-GROUNDS): a plist (:since height :proofs (json ...) :expired bool).
  (pending-removals (make-hash-table :test (quote equal) :synchronized t))
  (rung-gathering (make-hash-table :test (quote equal) :synchronized t))   ; ledger ids whose rotation's rung signatures a thread is gathering now (GATHERING-RUNGS)
  ;; DEP-23 §5 "Where a proof is entered", DEP-06 DisputeDereliction (onevault-node.lisp)
  (disclosure-lock (bt:make-lock "disclosures"))
  (disclosure-record-lock nil)
  (pending-disclosures '())                    ; proof texts we hold verified grounds on, not yet a DisputeEnter of our own ledger
  (heard-disclosures (make-hash-table :test (quote equalp) :synchronized t))   ; content hash of a co-key's DisputeEnter a cosignature showed us
  (disclosure-queue '())                       ; those not judged yet: (proof . text)
  (reported-derelict (make-hash-table :test (quote equal) :synchronized t))    ; "accused:proof-hash" -> t
  (sought (make-hash-table :test (quote equal) :synchronized t))    ; ledger id -> the tip we last looked below for a removal (SEEK-STANDING-REMOVAL)
  (beside (make-hash-table :test (quote equal) :synchronized t))    ; ledger id -> updates an accused operator signed past its last conforming one (newest first; not the ledger's)
  ;; DEP-23 §4 duty to sign: content hash hex of a record whose move we asked the vault's keys to
  ;; sign and that lacks its number -> (:id ledger :seq n :signed (x-only ...) :reported (key33 ...))
  (rung-asks (make-hash-table :test (quote equal) :synchronized t))
  (proof-catch-ups (make-hash-table :test (quote equal) :synchronized t)) ; ledger id hex -> catch-up thread (KICK-PROOF-CATCH-UP)
  (inflight-rotations (make-hash-table :test (quote equalp) :synchronized t)) ; rung-0 txid -> (:rungs signed bytes :qb-height h), rebroadcast and bumped until one confirms
  (spend-answers (make-hash-table :test (quote equal) :synchronized t))   ; ledger id hex -> updates answering spend challenges (Kind 9112)
  (relays-gone nil) (relays-gone-lock (bt:make-lock "relays-gone")) (outbox-weeded 0)   ; relays-gone.lisp
  ;; (accused spent-ledger spend-tx governing-seq) -> (universal-time ok why): one theft gives a proof
  ;; per signer, key parity and operated ledger, and verifying fetches the spent ledger's history
  (vault-spend-verdicts (make-hash-table :test (quote equal) :synchronized t))
  (answered-challenges (make-hash-table :test (quote equal) :synchronized t))   ; what we answered, and when: ANSWER-CHALLENGE
  ;; drive-migration-watch: watch key -> the tips (EQ) of the histories a
  ;; pass judged and found nothing to prove on.  The verdict is a function of those histories
  ;; alone, so a pass whose tips have not moved is skipped instead of reversing two whole chains.
  (watch-memo (make-hash-table :test (quote equal) :synchronized t))
  (min-confs 1)
  (member-ledger-hex nil))                     ; our own ledger used for QuorumJoin / member_ledger_hash

;;; A record is the key of its appends' owner lock (APPEND-KEY), and a refusal for that lock says its key.  Printed as
;;; any structure, that was the ledger's whole history: five megabytes, half a second of the owner for each refusal,
;;; which the caller answers by asking again 0.05 s later.  Two callers kept the owner at it for good, and the append
;;; they waited for, suspended below, never ended.  A node printed whole would also show its private key.
(defmethod print-object ((rec record) stream)
  (print-unreadable-object (rec stream) (format stream "RECORD ~a" (record-id-hex rec))))
(defmethod print-object ((node node) stream)
  (print-unreadable-object (node stream) (format stream "NODE ~a" (node-pubkey-hex node))))

(defvar *log-file-lock* (bt:make-lock "node.log"))
(defun log! (node fmt &rest args)
  ;; One line per entry: the control socket is line-oriented.  With a data dir it is also
  ;; appended to node.log there, timestamped, so it outlives a restart.
  ;; Control characters become spaces too: a backtrace that prints a zero-filled buffer put NULs in
  ;; node.log and in every (:log) answer after it (cld364, 2026-12-10T05:38:57Z), and grep then
  ;; reports "binary file matches" instead of the line.
  ;; One pass over the fresh string FORMAT returned, replaced in place (it is ours): no copy, and an
  ;; ordinary line has nothing to replace.
  (let ((line (nsubstitute-if #\Space (lambda (c) (let ((k (char-code c))) (and (< k 32) (/= k 9))))
                              (apply #'format nil fmt args))))
    (push line (node-log node))
    (when (node-data-dir node)
      (ignore-errors
       (bt:with-lock-held (*log-file-lock*)
         (with-open-file (s (merge-pathnames "node.log" (node-data-dir node))
                            :direction :output :if-exists :append :if-does-not-exist :create)
           (multiple-value-bind (sec min hr d mo y) (decode-universal-time (get-universal-time) 0)
             (format s "~d-~2,'0d-~2,'0dT~2,'0d:~2,'0d:~2,'0dZ ~a~%" y mo d hr min sec line))))))))

(defun add-hook (node fn) (push fn (node-hooks node)))
(defun extra-actions (node)
  "Actions registered by roles layered on the node (couriers), addressed to us by p tag."
  (or (get (intern (node-pubkey-hex node) :keyword) 'actions)
      (setf (get (intern (node-pubkey-hex node) :keyword) 'actions) (make-hash-table :test #'equal :synchronized t))))
(defun run-hooks (node rec update)
  (let ((o (op:decode-operation (up:update-message update))))
    (dolist (h (node-hooks node)) (handler-case (funcall h rec update o)
                                    (error (e) (log! node "hook: ~a" e))
                                    ;; UPDATE is applied and published: whoever appended it is not run again
                                    (own:owner-busy (c) (log! node "hook: not run, ~a" c))))))

(defun make-node (&key chain-state-fn mempool-spend-fn priv bus (network "signet") chain height-fn data-dir chain-fn spender-fn utxos-fn (min-confs 1) ln relays broadcast-fn height-of-block output-in-block block-hash-fn feerate-fn tx-confs-fn tx-fn tx-height-fn block-outputs-fn)
  (let* ((priv (w:even-y-privkey priv))     ; a pooled copy this node owns
         (pub (up:compressed-pubkey priv))
         (node (gossamer:own (%make-node :priv priv :pubkey pub :pubkey-hex (bytes->hex pub)
                           :keypair (w:nostr-keypair priv) :bus bus :network network
                           :chain (or chain (make-instance 'chain:bitcoin :network (intern (string-upcase network) :keyword)))
                           :height-fn (or height-fn (lambda () 0)) :data-dir data-dir
                           :chain-fn chain-fn :spender-fn spender-fn :utxos-fn utxos-fn :min-confs min-confs :ln ln :relays relays
                           :feerate-fn feerate-fn :tx-confs-fn tx-confs-fn :tx-fn tx-fn :tx-height-fn tx-height-fn
                           :chain-state-fn chain-state-fn :broadcast-fn broadcast-fn :height-of-block height-of-block :output-in-block output-in-block :block-hash-fn block-hash-fn
                           :block-outputs-fn block-outputs-fn :mempool-spend-fn mempool-spend-fn
                           ;; We subscribe below, before the caller loads the data dir.  A
                           ;; cosign request handled then found no record, took the ledger
                           ;; for a replica we had lost, and rebuilt it from the relay: 80k
                           ;; updates, racing the load, through every fork's updates too.
                           :loading (and data-dir t)) priv)))
    ;; On a real relay, events arrive from the relay.  Responses are consumed inline (they only
    ;; wake a waiter); requests and updates go to the node's two lanes (cl-deposits.owner), because
    ;; handling a request may itself wait for responses.  A lane runs on the owner thread, one
    ;; event at a time, and while one waits the other runs (the waits pump).
    (when (bus:bus-async-p bus)
      (let ((ready (lambda () (not (node-loading node)))))   ; see above: the lanes wait for the load
        (setf (node-worker node)
              (own:make-lane :name "cld-worker" :ready ready :run (lambda (item) (declare (ignore item)) (worker-step node)))
              (node-fast-worker node)
              (own:make-lane :name "cld-cosigner" :ready ready :run (lambda (item) (declare (ignore item)) (fast-worker-step node)))))
      (when (typep bus 'bus:chaos-bus)
        ;; Both lanes: the replica lane applies the updates.  Counting the main one alone let a
        ;; test look at a replica whose update was still queued (chaos gate, 2026-12-16).
        (bus:bus-add-idle-hook bus (lambda () (and (null (node-fast-inbox node)) (not (node-fast-busy node))
                                                   (null (node-inbox node)) (not (node-busy node)))))))
    (setf (node-subscription node)
          ;; SINCE a minute ago: the relay would otherwise replay its whole store
          ;; (tens of thousands of events) into this subscription at every start;
          ;; anything we missed while down, catch-up fetches per ledger on demand.
          (bus:bus-subscribe bus (flt:make-filter :kinds (list w:+kind-update+ w:+kind-request+ w:+kind-response+
                                                              w:+kind-fraud-proof+ w:+kind-rotation-tx+
                                                              w:+kind-spend-challenge+ w:+kind-challenge-answer+)
                                                  :since (if (bus:bus-async-p bus) (- (get-universal-time) 2208988800 60) nil))
                             (lambda (event)
                               (cond ((or (null (node-worker node)) (= (ev:event-kind event) w:+kind-response+))
                                      (handle-event node event))
                                     ((replica-lane-event-p event) (enqueue-fast node event))
                                     (t (enqueue node event))))))
    node))

(defun stop-node (node)
  "Leave the bus and stop the worker: what a process exit does, for tests that
   then rebuild the node from its data dir."
  (bus:bus-unsubscribe (node-bus node) (node-subscription node))
  (when (node-worker node) (own:lane-close (node-worker node)) (setf (node-worker node) nil))
  (when (node-fast-worker node) (own:lane-close (node-fast-worker node)) (setf (node-fast-worker node) nil))
  (setf (node-inbox node) '() (node-fast-inbox node) '())
  (stop-node-work node)
  node)

(defun enqueue (node event)
  (setf (node-inbox node) (append (node-inbox node) (list event)))
  (when (node-worker node) (own:lane-push (node-worker node) :next)))

(defvar *committed* nil "While a lane handles an event: a cons whose car is T once an update of ours is signed and recorded.")

(defun requeue-on-busy (node event place)
  "A handler refused an owner lock another (suspended) task holds: forget we saw EVENT and put it
   back first in PLACE (:inbox or :fast), so the lane runs it again (OWN:OWNER-BUSY reaches the
   lane runner, which waits a little).  Never after a commit of its own: run again it would act twice.  It
   is refused where it first asks for a ledger (WITH-APPENDS), so that one is said, not expected."
  (when (car *committed*)
    (log! node "NOT RUN AGAIN: an event was refused a ledger after it had committed to another: ~a" (if (functionp event) "queued work" (ev:event-id event)))
    (return-from requeue-on-busy nil))
  (unless (functionp event)
    (bt:with-lock-held ((node-lock node)) (remhash (ev:event-id event) (node-seen node))))
  (if (eq place :inbox) (push event (node-inbox node)) (push event (node-fast-inbox node))))

(defun worker-step (node)
  "The main lane's next event (one lane item per queued event)."
  (let ((event (pop (node-inbox node))))
    (when event
      (setf (node-busy node) t *committed* (list nil))
      ;; A function is work queued for this lane (KICK-PROOF-CATCH-UP's re-judge).
      (unwind-protect
           (handler-bind ((own:owner-busy (lambda (c) (declare (ignore c)) (requeue-on-busy node event :inbox))))
             (if (functionp event) (ignore-errors (funcall event)) (handle-event node event)))
        (setf (node-busy node) nil)))))

(defun cosign-request-event-p (event)
  (and (= (ev:event-kind event) w:+kind-request+) (equal (w:event-action event) "cosign_update")))

(defun replica-lane-event-p (event)
  "Events the replica lane (the cosigner thread) handles: updates, which it applies to the
   replicas, and the member requests that read a replica and must see it between updates,
   never during one.  rotation_sign rebuilds the ladder from the replica: on the main worker it
   raced the replica lane applying the QuorumBegin it names, read the new vault as the one being
   spent and refused an honest rotation (signet soak, 2026-10-22)."
  (or (= (ev:event-kind event) w:+kind-update+)
      (and (= (ev:event-kind event) w:+kind-request+)
           (member (w:event-action event) '("cosign_update" "rotation_sign" "acquisition_sign") :test #'equal))))

(defun fast-event-ledger (event)
  "The ledger an event on the replica lane concerns, by its 16-hex prefix: an update's d
   tag, a request's l tag."
  (let ((id (if (= (ev:event-kind event) w:+kind-update+) (w:event-d-tag event) (w:event-ledger-id event))))
    (and id (>= (length id) 16) (subseq id 0 16))))

(defun enqueue-fast (node event)
  ;; DEP-05 §Cosign Rounds: a member SHOULD answer cosign requests ahead of other relay
  ;; traffic.  A cosign request goes ahead of everything queued except earlier cosign
  ;; requests and its own ledger's events (the updates it chains onto, see the lane note
  ;; on NODE).  Behind a burst of other ledgers' updates it missed the operator's window.
  (progn
    (setf (node-fast-inbox node)
          (if (cosign-request-event-p event)
              (let* ((inbox (node-fast-inbox node)) (ledger (fast-event-ledger event))
                     (after (position-if (lambda (e) (or (cosign-request-event-p e) (equal (fast-event-ledger e) ledger)))
                                         inbox :from-end t)))
                (if after
                    (append (subseq inbox 0 (1+ after)) (list event) (nthcdr (1+ after) inbox))
                    (cons event inbox)))
              (append (node-fast-inbox node) (list event))))
    (when (node-fast-worker node) (own:lane-push (node-fast-worker node) :next))))

(defun fast-worker-step (node)
  ;; Replicas are applied and read here only; the main lane mutates owned records.
  (let ((event (pop (node-fast-inbox node))))
    (when event
      (setf (node-fast-busy node) t *committed* (list nil))
      (unwind-protect
           (handler-bind ((own:owner-busy (lambda (c) (declare (ignore c)) (requeue-on-busy node event :fast))))
             (handle-event node event))
        (setf (node-fast-busy node) nil)))))
(defun inbox-depths (node)
  "(:inbox N :cosign-inbox N) — how far behind the two lanes are."
  (list :inbox (length (node-inbox node)) :cosign-inbox (length (node-fast-inbox node))))

;; A height fn answers NIL while the chain height is UNKNOWN (bitcoind has not answered a
;; getblockcount since the node started).  HEIGHT keeps answering 0 then, as it always did, for
;; the many comparisons that merely wait on the chain; anything that STAMPS a height into what we
;; sign or publish uses KNOWN-HEIGHT, which refuses instead (signet soak, 2026-11-20: a pool node
;; woken while bitcoind rejected RPCs ran add-member at "height 0" and staged membership_until
;; 4320 at height ~11050, so the quorum was born expired).
(defun height-known-p (node) (and (funcall (node-height-fn node)) t))
(defvar *fresh-height* nil "Bound to T where a chain height a few seconds old is too old (the daemon's HEIGHT-FN caches it).")
(defun height (node) (or (funcall (node-height-fn node)) 0))
(defun known-height (node)
  (or (funcall (node-height-fn node))
      (fail "chain height unknown: bitcoind has not answered getblockcount since we started; retry")))

(defparameter *chain-silent-seconds* 120 "How long bitcoind may leave every question of its state unanswered.")
(defparameter *chain-old-seconds* (* 3 3600)
  "How old the newest block may be.  Blocks come every ten minutes: one in e^18 waits is this long.")

(defun chain-fault-of (state now silent-for regtest-p)
  "Why a chain view in STATE (CHAIN-STATE-FN) at NOW (unix), which last answered SILENT-FOR seconds ago, is
   not to be judged by, or NIL; second value true when not to cosign by either.  On regtest blocks come
   when someone mines them, so neither their age nor bitcoind's own idea of syncing says anything."
  (destructuring-bind (&key blocks headers ibd tip-time &allow-other-keys) state
    (cond ((> silent-for *chain-silent-seconds*) (values (format nil "bitcoind has not answered for ~a s" silent-for) t))
          ((null blocks) nil)
          ((and headers (> headers (1+ blocks))) (values (format nil "bitcoind is syncing: block ~a of ~a" blocks headers) t))
          (regtest-p nil)
          ;; It says so after a restart too, while its newest block is a day old; and a height far from a
          ;; draft's refuses the draft by itself (DEP-02).  So it does not stop cosigning.
          (ibd (format nil "bitcoind says it is in its first sync, at block ~a" blocks))
          ((and tip-time (> (- now tip-time) *chain-old-seconds*))
           (format nil "bitcoind's newest block, ~a, is ~,1f hours old by this host's clock (no block was found since, bitcoind is stuck, or the clock is wrong)"
                   blocks (/ (- now tip-time) 3600.0)))
          ((and tip-time (> (- tip-time now) 7200))   ; bitcoind takes no block more than two hours ahead of its clock
           (format nil "bitcoind's newest block, ~a, is ~,1f hours in the future by this host's clock, which is wrong: whether the chain is old cannot be told"
                   blocks (/ (- tip-time now) 3600.0))))))

(defun chain-fault (node &key (ask t))
  "CHAIN-FAULT-OF our bitcoind, asked at most every 20 s.  A height far behind came without any error, and
   nothing noticed (found 2026-12-16).  Said at once, every ten minutes while it lasts, and when it is over.
   Without ASK, as it was last asked: for a cosigner, who does not wait for the chain."
  (when (node-chain-state-fn node)
    (let* ((now (get-universal-time)) (st (node-chain-state node)))
      (when (and ask (>= (- now (getf st :at)) 20))
        (let ((state (ignore-errors (funcall (node-chain-state-fn node)))))
          (setf st (list* :at now :silent-since (if state nil (or (getf st :silent-since) now)) :state (or state (getf st :state))
                          (alexandria:remove-from-plist st :at :silent-since :state))
                (node-chain-state node) st)))
      (multiple-value-bind (why cosign-too)
          (chain-fault-of (getf st :state) (- now 2208988800) (- (getf st :at) (or (getf st :silent-since) (getf st :at))) (equal (or (getf (getf st :state) :chain) (node-network node)) "regtest"))
        (cond (why (when (> (- now (or (getf st :said) 0)) 600)
                     (setf (getf (node-chain-state node) :said) now)
                     (log! node "OUR CHAIN VIEW IS NOT TO BE TRUSTED: ~a.  Not judging, entering, arming or confiscating~:[~;, nor cosigning~] until it is" why cosign-too)))
              ((getf st :said)
               (setf (getf (node-chain-state node) :said) nil)
               (log! node "our chain view is in order again")))
        (values why cosign-too)))))

(defun await-verdict (node what why)
  "WHAT (a string) has no verdict yet, because of WHY: kept for AWAITED, logged when it is new or its reason
   changes and every hour after, so that nothing waits unnoticed.  VERDICT-REACHED ends it."
  (let* ((now (get-universal-time)) (why (princ-to-string why)) (e (gethash what (node-awaited node))))
    (when (or (null e) (string/= (second e) why) (> (- now (third e)) 3600))
      (log! node "no verdict yet on ~a: ~a~@[ (for ~a minutes now)~]" what why (and e (floor (- now (first e)) 60)))
      (setf (gethash what (node-awaited node)) (list (if e (first e) now) why now)))))
(defun verdict-reached (node what) (remhash what (node-awaited node)))
(defun awaited (node)
  "((what seconds-waited why) ...), the longest waiting first."
  (let ((now (get-universal-time)))
    (sort (loop for k being the hash-keys of (node-awaited node) using (hash-value (since why))
                collect (list k (- now since) why))
          #'> :key #'second)))

(defun held-records (node)
  "The records of every ledger we hold, as a list.  What walks them may sign, ask or wait, and another lane
   or a message run meanwhile adds a ledger: a table that grows under its iterator hands out what is no
   record (`The value 0 is not of type RECORD') for each one it had still to give."
  (let ((table (node-ledgers node)))
    (sb-ext:with-locked-hash-table (table) (alexandria:hash-table-values table))))

(defun find-record (node id-hex) (gethash id-hex (node-ledgers node)))

;;; A node is its key's x-coordinate (DEP-02 "Keys are compared by x").  Whoever writes a QuorumAddMember, a
;;; QuorumBegin or a new_custodian chooses the parity byte it names us with, and the vault's scripts hold x-only
;;; keys: named in the form we do not use we are seated all the same.  So we RECOGNISE ourselves by x
;;; (SELF-P, SEATED-P, and SAME-PARTY-P wherever our key is looked for), and we WRITE our key as the ledger
;;; names it (SEAT-KEY, SELF-KEY, WRITING-KEY): what counts cosignatures and members by 33 bytes, here, in
;;; deposits-rust and in any older node, then counts ours.  Vector self_key_form.json.
(defun self-p (node key)
  "Whether KEY, 33 bytes, is this node's own, in either parity."
  (same-party-p key (node-pubkey node)))

(defun own-form (own &rest lists)
  "The form of the 33-byte key OWN that the lists of keys LISTS name, searched in order: the first key there
   with OWN's x-coordinate; NIL when none has it.  (deposits-rust: self_key_form.)"
  (dolist (l lists) (let ((k (find own l :test #'same-party-p))) (when k (return k)))))

(defun seat-key (node ledger)
  "Our key as LEDGER seats it, 33 bytes: in its quorum or among its standbys (DEP-23 §2: a standby holds a key
   of the vault and signs its records), else among those staged for the next; NIL when none."
  (and ledger (own-form (node-pubkey node) (mapcar #'lg:member-pubkey (lg:ledger-quorum-members ledger))
                        (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys ledger))
                        (mapcar #'lg:member-pubkey (lg:ledger-next-quorum-members ledger)))))

(defun seated-p (node ledger)
  "Whether LEDGER's quorum seats us, in either parity of our key."
  (and ledger (member (node-pubkey node) (lg:ledger-quorum-members ledger) :key #'lg:member-pubkey :test #'same-party-p) t))

(defun self-key-form (own operator quorum next)
  "The form of the 33-byte key OWN a ledger names: the first key with OWN's x-coordinate among its OPERATOR,
   then its QUORUM's members in their order, then those staged for the NEXT; OWN when none has it.  The seed
   order of KEY-FORMS (HELD-SEATS).  Vector self_key_form.json, shared with deposits-rust."
  (or (own-form own (and operator (list operator)) quorum next) own))

(defun self-key (node id-hex)
  "Our key in the form our replica of ID-HEX names us (SELF-KEY-FORM); the key we were started with when it
   names us nowhere or we hold none."
  (let* ((r (find-record node id-hex)) (l (and r (record-ledger r))))
    (if l
        ;; the quorum's members, then its standbys (DEP-23 §2)
        (self-key-form (node-pubkey node) (lg:ledger-operator-key l)
                       (append (mapcar #'lg:member-pubkey (lg:ledger-quorum-members l)) (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys l)))
                       (mapcar #'lg:member-pubkey (lg:ledger-next-quorum-members l)))
        (node-pubkey node))))

(defun writing-key (node rec)
  "The operator_id of an update we sign on REC: a fork's is the key the fork is held under, a ledger's the key
   it names as its operator, when those are ours; else the key we were started with."
  (let ((k (if (record-fork-p rec) (record-fork-operator rec) (and (record-ledger rec) (lg:ledger-operator-key (record-ledger rec))))))
    (if (and k (self-p node k)) k (node-pubkey node))))

(defvar *removal-anchor* nil
  "While we hear a removal another key asks us to sign (HANDLE-COSIGN): (sequence . chain hash) of the update it extends.")

(defvar *cut-read* nil "Set when a relay read was cut short or not made or failed: what was read is not all there is (WITH-WHOLE-READS).")
(defun chain-secret (node) "What signs a move with our key." (node-priv node))
(defun our-chain-key (node ledger) (chain:chain-key (node-chain node) ledger (node-pubkey node)))
(defun vault-of (node ledger &rest quorum)
  "The vault of QUORUM (CHAIN:MAKE-VAULT's keys) on our chain, its keys seated by LEDGER."
  (apply #'chain:make-vault (node-chain node) :ledger ledger quorum))
(defun own-ledger (node)
  "Our own ledger, what we vouch with: the one named at start, else (its custody moved, and we follow
   its new operator now) another we operate."
  (let ((r (and (node-member-ledger-hex node) (find-record node (node-member-ledger-hex node)))))
    (if (or (null r) (record-owned-p r))
        r
        (or (loop for x in (held-records node)
                  when (and (record-owned-p x) (not (record-fork-p x))) return x)
            r))))
(defun tip (rec)
  "REC's newest update.  A fork with none of its own yet whose fork point is in its base's cold store
   holds nothing in memory: without reading it there, its first update was built at sequence 0."
  (or (car (record-hot rec))
      (and (record-fork-base rec) (record-update-at rec (record-fork-seq rec)))))

;;; ---------------------------------------------------------------------------
;;; Record indexes.  Every update a record gains goes through RECORD-PUSH, which keeps the
;;; counts, the per-type index, the by-sequence table and the ledger checkpoints.  A full walk
;;; of a history is for startup and recovery only, and LEDGER-AT logs one when it has to.

(defparameter *checkpoint-every* 1024 "Snapshot the ledger state every this many updates.")
(defparameter *checkpoint-recent* 8192 "Keep every snapshot this close to the tip ...")
(defparameter *checkpoint-sparse* 32768 "... and, further back, one per this many updates.")

(defparameter *ladder-every*
  (let ((v (ignore-errors (parse-integer (or (uiop:getenv "CLD_LADDER_EVERY") "")))))
    (if (and v (plusp v)) v 16384))
  "A rung on disk every this many updates (CLD_LADDER_EVERY).  A multiple of *CHECKPOINT-EVERY*.")
(defvar *ladder-enabled* (not (equal (uiop:getenv "CLD_LADDER") "0"))
  "NIL: no rungs read or written (CLD_LADDER=0), the behaviour before the ladder.")
(defvar *fill-ladder-after-load* t
  "After a load, write every base ledger's missing rungs in the background (FILL-LADDER).")

(defparameter *deep-replay* 2048
  "A replay at least this long reads rungs from disk and holds the record's ladder lock.")
(defparameter *rung-cache-size* 3 "Rungs (or deep replays) a record keeps decoded in memory.")


;;; A checkpoint is made by replay, never copied from the live state.  The live state is kept
;;; up to date update by update, through code that has had bugs a replay does not share: on
;;; 2026-10-30 a replica caught up from three threads, applied a transfer twice, and published a
;;; false proof from the doubled balance.  So every *CHECKPOINT-EVERY* updates the segment since
;;; the previous checkpoint is replayed from that checkpoint and compared with the live state.  A
;;; difference is our own fault: the live state is replaced by the replay, the event is logged and
;;; counted, and no one is accused.  Verifying a proof before publishing it starts from these
;;; checkpoints (VERIFIED-LEDGER-AT), never from the live state.  Cost: one replay of
;;; *CHECKPOINT-EVERY* updates and two encodings per checkpoint.

(defvar *replaying* nil
  "True while a record is being rebuilt from its file in order (LOAD-RECORD): the live state is
   itself a replay then, so a checkpoint is taken from it without replaying the segment again.")

(defun replay-to-checkpoint (rec seq)
  "REC's ledger after SEQ, replayed from its newest verified state below SEQ (an in-memory
   checkpoint or a ladder rung; from genesis when it has none).  NIL when an update in between is
   missing."
  (handler-case (%replay-at rec seq :below t)
    (missing-update () nil)))

(defvar *async-checkpoints* t
  "Take a live base record's checkpoints off the thread that appends (the replay of
   *CHECKPOINT-EVERY* updates and three encodings of the state, ~2 s on a soaked ledger, used to
   sit in front of the operator's cosign round and the replica's next update): a copy of the live
   state is queued, and one background worker replays, compares and persists.  NIL: in line.")
(defvar *ckpt-lane* nil "The lane the checkpoints are finished on, one at a time.")

(defun ckpt-event (rec fmt &rest args)
  (sb-ext:atomic-push (apply #'format nil fmt args) (record-ckpt-events rec)))

(defun take-checkpoint (rec seq)
  "Replay REC to SEQ from its previous checkpoint, compare with the live state, keep the replay."
  (let ((live (record-ledger rec)))
    (cond ((or *replaying* (record-fork-p rec) (record-fork-base rec))
           ;; A load is a replay already.  A fork's state starts from its fork point with the quorum
           ;; cleared, which a replay of its history does not reproduce: its checkpoints stay copies.
           (let ((c (lg:copy-ledger live)))
             (sb-thread:with-recursive-lock ((record-ladder-lock rec)) (push (cons seq c) (record-checkpoints rec)))
             ;; a load replays the file from a verified state: its states are replays
             (when (and *replaying* (zerop (mod seq *ladder-every*))) (write-rung rec seq c))))
          (*async-checkpoints* (enqueue-checkpoint rec seq (lg:copy-ledger live)))
          (t (finish-checkpoint rec seq live :in-line t))))
  (prune-checkpoints rec seq))

(defun finish-checkpoint (rec seq snapshot &key in-line)
  "The checkpoint at SEQ: replay to SEQ from the previous one and compare with SNAPSHOT (the live
   state at SEQ).  A difference is our own fault: the live state is replaced by the replay -- at
   once IN-LINE, else by the next RECORD-PUSH (the thread that owns the live state) -- logged and
   counted, and no one is accused.  The replay is kept (and persisted: a ladder rung, the newest
   checkpoint)."
  (let ((r (handler-case (replay-to-checkpoint rec seq)
             (error (e) (ckpt-event rec "checkpoint ~a at ~a: the replay failed (~a); none taken"
                                    (subseq (record-id-hex rec) 0 8) seq e)
               nil))))
    (when r
      (let ((er (lg:encode-state r)))
        (unless (string= er (lg:encode-state snapshot))
          (incf (record-ckpt-mismatches rec))
          (ckpt-event rec "CHECKPOINT MISMATCH on ~a at seq ~a: the live state differs from a replay; replacing it with the replay (our fault, no one accused)"
                      (subseq (record-id-hex rec) 0 8) seq)
          (if in-line
              (setf (record-ledger rec) (lg:copy-ledger r))
              (setf (record-ckpt-repair rec) (cons seq r))))
        (sb-thread:with-recursive-lock ((record-ladder-lock rec))
          (setf (record-checkpoints rec) (merge 'list (list (cons seq r)) (remove seq (record-checkpoints rec) :key #'car) #'> :key #'car)))
        (prune-checkpoints rec (max seq (lg:ledger-sequence (record-ledger rec))))
        (when (zerop (mod seq *ladder-every*)) (write-rung rec seq r er))
        (unless in-line (persist-checkpoint-state rec seq er))))))

(defun persist-checkpoint-state (rec seq state)
  "Write STATE (REC's replayed state after SEQ) as its newest checkpoint on disk, if newer."
  (let ((u (record-update-at rec seq)) (path (record-ckpt-path rec)))
    (when (and u path (ladder-base-p rec))
      (sb-thread:with-recursive-lock ((record-ladder-lock rec))
        (when (> seq (record-ckpt-persisted rec))
          (handler-case (progn (write-checkpoint-file path seq (bytes->hex (up:chain-hash u)) (if (stringp state) state (funcall state)))
                               (setf (record-ckpt-persisted rec) seq))
            (error (e) (ckpt-event rec "checkpoint ~a at ~a: not written (~a)" (subseq (record-id-hex rec) 0 8) seq e))))))))

(defun enqueue-checkpoint (rec seq snapshot)
  (unless (own:lane-live-p *ckpt-lane*) (setf *ckpt-lane* (own:make-lane :name "cld-checkpoints")))
  (own:lane-push *ckpt-lane* (lambda () (ignore-errors (finish-checkpoint rec seq snapshot)))))
(defun checkpoint-quiesce (&optional (timeout 600))
  "Wait until every queued checkpoint is finished (tests, shutdown).  T if it is."
  (own:wait-until (lambda () (or (null *ckpt-lane*) (own:lane-idle-p *ckpt-lane*))) :timeout timeout :step 0.01))
(defun carry-checkpoint-repair (rec)
  "A background checkpoint found the live state wrong at its sequence: the replay, carried forward
   over what REC has applied since, becomes the live state (on the thread that owns it)."
  (let ((rep (record-ckpt-repair rec)))
    (when rep
      (setf (record-ckpt-repair rec) nil)
      (let ((l (lg:copy-ledger (cdr rep))) (to (lg:ledger-sequence (record-ledger rec))))
        (handler-case
            (progn (loop for s from (1+ (car rep)) to to
                         do (lg:apply-update l (or (record-update-at rec s) (error 'missing-update :seq s))))
                   (setf (record-ledger rec) l))
          (error (e) (ckpt-event rec "checkpoint ~a: the replay from ~a could not be carried to ~a (~a); the live state stands"
                                 (subseq (record-id-hex rec) 0 8) (car rep) to e)))))))

(defun verified-ledger-at (rec seq)
  "A fresh copy of REC's ledger after SEQ, replayed from its newest verified state at or below SEQ
   (an in-memory checkpoint or a ladder rung): never the live state.  For judging a proof before
   we publish it."
  (cond ((and (record-fork-base rec) (<= seq (record-fork-seq rec))) (verified-ledger-at (record-fork-base rec) seq))
        (t (handler-case (%replay-at rec seq :verify-log t)
             (missing-update (e) (fail "ledger ~a has no update ~a" (subseq (record-id-hex rec) 0 8) (missing-update-seq e)))))))

(defun prefix-ledger-fn (rec)
  "For FR:VERIFY-PROOF: the ledger after PREFIX (oldest first), from REC's checkpoints when
   PREFIX ends in the very update REC holds at that sequence; otherwise (another branch, or no
   record) a replay of PREFIX from genesis."
  (lambda (prefix)
    (let* ((last-u (car (last prefix)))
           (ours (and last-u rec (not (record-fork-p rec)) (record-update-at rec (up:update-seq last-u)))))
      (cond ((null prefix) (lg:make-ledger))
            ((and ours (equalp (up:chain-hash ours) (up:chain-hash last-u)))
             (verified-ledger-at rec (up:update-seq last-u)))
            (t (lg:replay prefix))))))

(defun prune-checkpoints (rec tip-seq)
  (sb-thread:with-recursive-lock ((record-ladder-lock rec))
    (setf (record-checkpoints rec)
          (remove-if-not (lambda (c) (or (<= (- tip-seq (car c)) *checkpoint-recent*)
                                         (zerop (mod (car c) *checkpoint-sparse*))))
                         (record-checkpoints rec)))))

(defvar *verify-indexes* nil
  "Gates: after every Nth push, check the record's indexes against a from-scratch scan of its
   history (and LEDGER-AT against a replay).  Mismatches are collected in *INDEX-MISMATCHES*.")
(defvar *verify-every* 7)
(defvar *index-verifications* 0)
(defvar *index-mismatches* '())

(defun same-update-p (a b)
  "A and B are the same update: the same object, or (one of them read back from a file) the same bytes."
  (or (eq a b) (and a b (equalp (up:encode-update a) (up:encode-update b)))))

(defun verify-record-indexes (rec)
  (incf *index-verifications*)
  (flet ((bad (fmt &rest args) (push (apply #'format nil fmt args) *index-mismatches*)))
    (let* ((hist (record-history rec))
           (types (let ((h (make-hash-table))) (dolist (u hist) (setf (gethash (op:update-type u) h) t))
                    (loop for k being the hash-keys of h collect k))))
      (unless (= (record-count rec) (length hist))
        (bad "~a: count ~a, history ~a" (subseq (record-id-hex rec) 0 8) (record-count rec) (length hist)))
      (dolist (ty (union types '(:quorum-begin :quorum-removal :operator-seat :dispute-enter)))
        (let ((want (remove-if-not (lambda (u) (eq (op:update-type u) ty)) hist))
              (got (record-updates-of rec ty)))
          (unless (and (= (length want) (length got)) (every #'same-update-p want got))
            (bad "~a: index of ~a holds ~a, the history ~a" (subseq (record-id-hex rec) 0 8) ty (length got) (length want)))))
      (dolist (u hist)
        (unless (same-update-p (record-update-at rec (up:update-seq u)) (find (up:update-seq u) hist :key #'up:update-seq))
          (bad "~a: update-at ~a" (subseq (record-id-hex rec) 0 8) (up:update-seq u))))
      ;; chain hash -> sequence, for a record whose ledger follows its history (not a scratch fork)
      (when (and hist (= (lg:ledger-sequence (record-ledger rec)) (up:update-seq (first hist))))
        (dolist (u (if (record-fork-base rec)
                       (loop for u in hist while (> (up:update-seq u) (record-fork-seq rec)) collect u)
                       hist))
          (unless (eql (record-seq-of-hash rec (up:chain-hash u)) (up:update-seq u))
            (bad "~a: seq-of-hash ~a" (subseq (record-id-hex rec) 0 8) (up:update-seq u)))))
      ;; LEDGER-AT against a replay of the prefix, for a base record (a fork's own state starts from
      ;; its fork point with the quorum cleared, which a replay from genesis does not do)
      (when (and hist (not (record-fork-base rec)) (not (record-fork-p rec)) (zerop (up:update-seq (car (last hist)))))
        (let* ((seq (up:update-seq (nth (random (length hist)) hist)))
               (a (handler-case (ledger-at rec seq) (error (e) (princ-to-string e))))
               (b (ignore-errors (lg:replay (reverse (remove-if (lambda (u) (> (up:update-seq u) seq)) hist)))))
               (what (and b (if (stringp a) a (ledgers-differ a b)))))
          (when what (bad "~a: ledger-at ~a of ~a differs from a replay: ~a" (subseq (record-id-hex rec) 0 8) seq (up:update-seq (first hist)) what)))))))

(defun ledgers-differ (a b)
  "The first of what VERIFY-RECORD-INDEXES compares in which the ledgers A and B differ, or NIL."
  (flet ((differ (name key &optional (test #'equalp))
           (let ((x (funcall key a)) (y (funcall key b))) (unless (funcall test x y) (return-from ledgers-differ (format nil "~a ~a, ~a" name x y))))))
    (differ "sequence" #'lg:ledger-sequence)
    (differ "chain tip" #'lg:ledger-chain-tip)
    (differ "quorum" #'lg:ledger-quorum-members)
    (differ "reserves" #'lg:ledger-reserves-amount)
    (differ "deposits" (lambda (l) (hash-table-count (lg:ledger-deposits l))))
    (loop for k being the hash-keys of (lg:ledger-deposits b)
          do (dolist (of (list #'lg:deposit-balance #'lg:deposit-locked-balance))
               (differ "a deposit's balance" (lambda (l) (let ((d (gethash k (lg:ledger-deposits l)))) (and d (funcall of d)))))))))

(defun record-push (rec u)
  "Append U (already applied to REC's ledger) to REC's history and indexes."
  (ensure-indexed rec)
  (push u (record-hot rec))
  (incf (record-count rec))
  (push u (gethash (op:update-type u) (record-index rec)))
  (setf (gethash (up:update-seq u) (record-by-seq rec)) u)
  (let ((seq (up:update-seq u)) (l (record-ledger rec)))
    ;; the chain hash is the ledger's tip once U is applied (a scratch fork with no state: none)
    (when (= seq (lg:ledger-sequence l)) (setf (gethash (lg:ledger-chain-tip l) (record-by-hash rec)) seq))
    (when (record-ckpt-repair rec) (carry-checkpoint-repair rec))
    (when (and (zerop (mod seq *checkpoint-every*)) (= seq (lg:ledger-sequence (record-ledger rec))))
      (take-checkpoint rec seq)))
  (when (and *verify-indexes* (zerop (mod (record-count rec) *verify-every*))) (verify-record-indexes rec))
  u)

(defvar *known-chain-hashes* nil "An EQ table update -> chain hash a caller has already computed (LOAD-RECORD).")

(defun index-record (rec)
  "Rebuild REC's indexes from its history (a record built from a list, not pushed).  O(length).
   The cold store's indexes are its own (COMPACT-RECORD)."
  (let ((own (if (record-fork-base rec)
                 (loop for u in (record-hot rec) while (> (up:update-seq u) (record-fork-seq rec)) collect u)
                 (record-hot rec))))
    (clrhash (record-index rec)) (clrhash (record-by-seq rec)) (clrhash (record-by-hash rec))
    (dolist (u (reverse own))
      (push u (gethash (op:update-type u) (record-index rec)))
      (setf (gethash (up:update-seq u) (record-by-seq rec)) u)
      (setf (gethash (or (and *known-chain-hashes* (gethash u *known-chain-hashes*)) (up:chain-hash u)) (record-by-hash rec))
            (up:update-seq u)))
    (setf (record-count rec) (+ (length (record-hot rec))
                                (let ((c (record-cold rec))) (if (and c (not (record-fork-base rec))) (1+ (cold-top c)) 0)))))
  rec)

(defun ensure-indexed (rec)
  "A record built from a list rather than pushed (tests, scratch views) is indexed on first use."
  (when (and (zerop (record-count rec)) (record-hot rec)) (index-record rec))
  rec)

(defun record-update-at (rec seq)
  "REC's update at sequence SEQ, or NIL."
  (ensure-indexed rec)
  (or (gethash seq (record-by-seq rec))
      (and (record-fork-base rec) (<= seq (record-fork-seq rec))
           (record-update-at (record-fork-base rec) seq))
      (let ((c (record-cold rec))) (and c (<= 0 seq (cold-top c)) (cold-read rec seq)))))

;;; ---------------------------------------------------------------------------
;;; Bounded history.  A soaked ledger is ~840k updates (~1.2 GB of update structures each, ~10 GB
;;; RSS for one signet node), and nearly every question a node asks of a history is about its
;;; newest few: the tip, a fork's own segment, a nonce's recent operations.  So a base record
;;; keeps its newest *HISTORY-RETAIN* updates in memory (RECORD-HOT, newest first) and the rest
;;; -- entries 0..TOP of its file, which the file keeps whole -- as a COLD store: the byte offset of
;;; each entry's line, its operation type and a prefix of its chain hash.  Everything that read
;;; the history still reads all of it:
;;;   RECORD-UPDATE-AT     a cold sequence is read from the file (a small cache; a replay streams)
;;;   RECORD-HISTORY       the whole history, the cold part read from the file (proofs, rescans)
;;;   DO-HISTORY           newest first, lazily: a walk that stops early reads only what it walks
;;;   RECORD-UPDATES-OF    the type index's cold part read on demand (and kept, when it is small)
;;;   RECORD-SEQ-OF-HASH   the hash prefix, checked against the update read back
;;; A fork's history is its own updates consed onto its base's history at the fork point, shared:
;;; COMPACT-RECORD cuts the base's list at its boundary, which cuts every fork's view of it at the
;;; same place, and a fork's walk continues into its base's cold store from there.  Forks
;;; themselves are not compacted (their own segments are short).  Mirrors deposits-rust's
;;; HISTORY_RETAIN / compact_ledger ("RAM N->N entries, disk keeps full chain").

(defparameter *history-retain*
  (let ((v (uiop:getenv "CLD_HISTORY_RETAIN")))
    (cond ((null v) 50000) ((member v '("0" "" "none" "off") :test #'string-equal) nil)
          (t (or (ignore-errors (let ((n (parse-integer v))) (and (plusp n) n))) 50000))))
  "Updates a base record keeps in memory (CLD_HISTORY_RETAIN; 0 = all of them).")
(defparameter *compact-threshold* 1000 "Compact a record once this many updates past *HISTORY-RETAIN*.")
(defparameter *cold-cache-size* 8192 "Cold updates a record keeps decoded after reading them one at a time.")
(defparameter *cold-type-cache-max* 4096 "A cold type index entry with at most this many updates is kept decoded.")

(defun history-root (rec)
  "The base record whose file holds REC's history below its fork point (REC itself for a base)."
  (loop while (record-fork-base rec) do (setf rec (record-fork-base rec)))
  rec)

(declaim (inline %hash-key))
;; The wallet's custody reading (custody-read.lisp, loaded after this file) defines these; called here as functions.
(declaim (notinline sent-u cr-ledger cr-rows cr-newest cv-now))
(defun %hash-key (hash)
  "A chain hash's first 7 bytes, as a fixnum."
  (let ((k 0)) (dotimes (i 7 k) (setf k (logior (ash k 8) (aref hash i))))))

(defun %line-update (line)
  "The update a ledger file's LINE holds (between its first pair of double quotes), or NIL."
  (let* ((s (position #\" line)) (e (and s (position #\" line :start (1+ s)))))
    (and e (up:decode-update (base64-decode (subseq line (1+ s) e))))))

(defvar *cold-cursor* nil
  "Within WITH-COLD-CURSOR: ((root stream . next-seq) ...), open files a run of cold reads streams from.")

(defmacro with-cold-cursor (() &body body)
  "Cold reads inside BODY share open files, read in sequence without seeking (a replay)."
  `(if *cold-cursor*
       (progn ,@body)
       (let ((*cold-cursor* (list :cursor)))
         (unwind-protect (progn ,@body)
           (dolist (c (cdr *cold-cursor*)) (ignore-errors (close (second c))))))))

(defun %cold-line (root seq)
  "The line of ROOT's file holding entry SEQ."
  (let ((off (aref (record-line-offsets root) seq))
        (path (cold-path (record-cold root))))
    (if *cold-cursor*
        (let ((c (or (assoc root (cdr *cold-cursor*))
                     (let ((c (list root (open path :external-format :latin-1) -1)))
                       (push c (cdr *cold-cursor*)) c))))
          (unless (eql (cddr c) seq) (file-position (second c) off))
          (setf (cddr c) (1+ seq))
          (read-line (second c)))
        (with-open-file (in path :external-format :latin-1)
          (file-position in off)
          (read-line in)))))

(defun cold-read (root seq &key (cache t))
  "ROOT's update at SEQ, from its file (SEQ in its cold range).  Signals if the file does not hold
   it where the offsets say: a cold store never answers with another update."
  (let* ((cold (record-cold root)) (tbl (cold-cache cold)))
    (or (gethash seq tbl)
        (let ((u (ignore-errors (%line-update (%cold-line root seq)))))
          (unless (and u (= (up:update-seq u) seq))
            (error "ledger ~a: its file holds no update ~a at the offset its index gives"
                   (subseq (record-id-hex root) 0 8) seq))
          (when (and cache (not *cold-cursor*))
            (when (>= (hash-table-count tbl) *cold-cache-size*) (clrhash tbl))
            (setf (gethash seq tbl) u))
          u))))

(defun cold-range (root from)
  "ROOT's cold updates FROM down to 0, newest first: one pass over the file."
  (let ((out '()))
    (with-open-file (in (cold-path (record-cold root)) :external-format :latin-1)
      (file-position in (aref (record-line-offsets root) 0))
      (loop for s from 0 to from
            for u = (%line-update (read-line in))
            do (unless (and u (= (up:update-seq u) s))
                 (error "ledger ~a: its file holds no update ~a where its index says" (subseq (record-id-hex root) 0 8) s))
               (push u out)))
    out))

(defun %cold-start (rec)
  "(values root start): REC's history continues in ROOT's cold store from START down, or NIL."
  (let* ((root (history-root rec)) (cold (record-cold root)))
    (when (and cold (>= (cold-top cold) 0))
      (let* ((hot (record-hot rec))
             (start (if hot (1- (up:update-seq (car (last hot)))) (if (record-fork-base rec) (record-fork-seq rec) -1))))
        (when (>= start 0) (values root (min start (cold-top cold))))))))

(defun record-history (rec)
  "REC's whole history, newest first: what it holds in memory, then (a compacted record, or a fork
   or view of one) what its file holds below that.  Shared structure: do not modify."
  (multiple-value-bind (root start) (%cold-start rec)
    (if root (append (record-hot rec) (cold-range root start)) (record-hot rec))))

(defun (setf record-history) (history rec)
  "Make HISTORY (newest first, all of it) REC's history, held in memory."
  (setf (record-cold rec) nil (record-hot rec) history))

(defun map-history (rec fn)
  "Call FN on each update of REC's whole history, newest first, reading cold ones as it reaches
   them (a walk that stops early reads only what it walked)."
  (dolist (u (record-hot rec)) (funcall fn u))
  (multiple-value-bind (root start) (%cold-start rec)
    (when root
      (loop for hi = start then (1- lo)
            for lo = (max 0 (- hi 1023))
            while (>= hi 0)
            do (let ((block '()))
                 (with-open-file (in (cold-path (record-cold root)) :external-format :latin-1)
                   (file-position in (aref (record-line-offsets root) lo))
                   (loop for s from lo to hi
                         for u = (%line-update (read-line in))
                         do (unless (and u (= (up:update-seq u) s))
                              (error "ledger ~a: its file holds no update ~a where its index says" (subseq (record-id-hex root) 0 8) s))
                            (push u block)))
                 (dolist (u block) (funcall fn u)))
               (when (zerop lo) (return))))))

(defmacro do-history ((u rec) &body body)
  "BODY for each update U of REC's whole history, newest first; (RETURN x) ends the walk."
  `(block nil (map-history ,rec (lambda (,u) ,@body)) nil))

(defun oldest-updates (rec n)
  "REC's oldest N updates, oldest first (what (REVERSE (LAST history N)) was)."
  (if (%cold-start rec)
      (loop for s from 0 below n for u = (record-update-at rec s) while u collect u)
      (reverse (last (record-hot rec) n))))

(defun record-chain (rec)
  "REC's whole history, oldest first (a fork: its base's through the fork point, then its own).
   A fresh list."
  (reverse (record-history rec)))

(defun record-seq-of-hash (rec hash)
  "The sequence of REC's update whose chain hash is HASH, or NIL."
  (or (gethash hash (record-by-hash rec))
      (and (record-fork-base rec)
           (let ((s (record-seq-of-hash (record-fork-base rec) hash))) (and s (<= s (record-fork-seq rec)) s)))
      (let ((c (record-cold rec)))
        (when c
          (when (>= (cold-unhashed-top c) 0) (hash-cold-entries rec))
          (let ((v (gethash (%hash-key hash) (cold-by-hash c))))
            (find-if (lambda (s) (and s (<= s (cold-top c)) (equalp (up:chain-hash (cold-read rec s)) hash)))
                     (if (listp v) v (list v))))))))

(defun hash-cold-entries (rec)
  "Enter the chain hashes of the cold entries a load left unhashed (one pass over the file)."
  (let ((c (record-cold rec)))
    (sb-thread:with-mutex ((cold-lock c))
      (let ((top (cold-unhashed-top c)))
        (when (>= top 0)
          (with-open-file (in (cold-path c) :external-format :latin-1)
            (file-position in (aref (record-line-offsets rec) 0))
            (loop for s from 0 to top
                  for u = (%line-update (read-line in))
                  do (unless (and u (= (up:update-seq u) s))
                       (error "ledger ~a: its file holds no update ~a where its index says" (subseq (record-id-hex rec) 0 8) s))
                     (cold-note c nil s (up:chain-hash u))))
          (setf (cold-unhashed-top c) -1))))))

(defun cold-updates-of (rec type)
  "REC's cold updates of TYPE, newest first (kept decoded when there are few)."
  (let ((c (record-cold rec)))
    (when c
      (or (gethash type (cold-type-cache c))
          (let* ((seqs (gethash type (cold-by-type c)))
                 (ups (with-cold-cursor () (mapcar (lambda (s) (cold-read rec s :cache nil)) seqs))))
            (when (<= (length ups) *cold-type-cache-max*) (setf (gethash type (cold-type-cache c)) ups))
            ups)))))

(defun record-updates-of (rec type)
  "REC's updates of operation TYPE, newest first: its own, then (a fork or view) its base's
   through the fork point.  Shared structure: do not modify."
  (ensure-indexed rec)
  (let ((own (gethash type (record-index rec))) (base (record-fork-base rec)))
    (cond (base
           (let ((inherited (member-if (lambda (u) (<= (up:update-seq u) (record-fork-seq rec)))
                                       (record-updates-of base type))))
             (if own (append own inherited) inherited)))
          ((and (record-cold rec) (gethash type (cold-by-type (record-cold rec))))
           (append own (cold-updates-of rec type)))
          (t own))))

(defun cold-note (cold u seq hash)
  "Enter SEQ's chain HASH into COLD's hash index (U, its update, unused)."
  (declare (ignore u))
  (let ((k (%hash-key hash)) (bh (cold-by-hash cold)))
    (let ((old (gethash k bh)))
      (setf (gethash k bh) (cond ((null old) seq) ((listp old) (cons seq old)) (t (list seq old)))))))

(defun compact-record (rec path &key force)
  "Move REC's history past its newest *HISTORY-RETAIN* updates out of memory into its cold store
   (PATH, its file, holds them: only entries already persisted move).  FORCE: whenever over the
   retain, not only *COMPACT-THRESHOLD* past it.  A base record only."
  (let ((retain *history-retain*) (offs (record-line-offsets rec)))
    (when (and retain offs (ladder-base-p rec) (zerop (record-file-base rec)))
      (let* ((hot (record-hot rec)) (n (length hot)))
        (when (> n (if force retain (+ retain *compact-threshold*)))
          (let* ((boundary (nthcdr (1- retain) hot))
                 (evicted (cdr boundary))
                 (top (up:update-seq (first evicted)))
                 (cold (or (record-cold rec) (make-cold :path path)))
                 (bottom (up:update-seq (car (last evicted)))))
            ;; only what the file holds, and only as a continuation of the cold range
            (when (and (< top (record-persisted rec)) (< top (length offs))
                       (= bottom (1+ (cold-top cold))) (= (length evicted) (1+ (- top bottom))))
              (let ((by-type (make-hash-table :test #'eq)) (hashes '()))
                (dolist (u evicted)                              ; newest first
                  (let ((h (up:chain-hash u)))
                    (push h hashes)
                    (cold-note cold u (up:update-seq u) h)
                    (push (up:update-seq u) (gethash (op:update-type u) by-type))))
                (maphash (lambda (ty seqs)
                           (let ((seqs (nreverse seqs)))           ; newest first again
                             (setf (gethash ty (cold-by-type cold)) (append seqs (gethash ty (cold-by-type cold))))
                             (let ((cached (gethash ty (cold-type-cache cold))))
                               (when cached
                                 (if (<= (+ (length cached) (length seqs)) *cold-type-cache-max*)
                                     (setf (gethash ty (cold-type-cache cold))
                                           (append (remove-if-not (lambda (u) (eq (op:update-type u) ty)) evicted) cached))
                                     (remhash ty (cold-type-cache cold)))))))
                         by-type)
                ;; publish the cold range first, then cut: a reader sees each update once or twice
                ;; removed, never missing
                (setf (cold-path cold) path (cold-top cold) top (record-cold rec) cold)
                (setf (cdr boundary) nil)
                (dolist (u evicted) (remhash (up:update-seq u) (record-by-seq rec)))
                (dolist (h hashes) (remhash h (record-by-hash rec)))
                (loop for ty being the hash-keys of (record-index rec) using (hash-value l)
                      do (setf (gethash ty (record-index rec)) (loop for u in l while (> (up:update-seq u) top) collect u)))
                (length evicted)))))))))

(defun record-latest (rec type &key (below most-positive-fixnum) test)
  "REC's newest update of TYPE with sequence below BELOW (and satisfying TEST), or NIL."
  (find-if (lambda (u) (and (< (up:update-seq u) below) (or (null test) (funcall test u))))
           (record-updates-of rec type)))

(defvar *rescan-log* nil "(lambda (fmt &rest args)) told about every full rescan LEDGER-AT makes.")

;;; The checkpoint ladder.  In memory a record keeps checkpoints near its tip (and a sparse few
;;; further back), but only for what this process replayed: after a restart a base record holds
;;; one, near the tip, and every LEDGER-AT below it -- above all every dispute fork's fork point,
;;; built at load -- replayed from genesis, up to ~840k updates per fork on signet (a 472-680 s
;;; restart).  So verified states also go to disk, as rungs:
;;;   - every *LADDER-EVERY*-th sequence (a multiple of *CHECKPOINT-EVERY*, so the checkpoints a
;;;     live ledger takes as it grows are its rungs), and
;;;   - every dispute fork point (MAKE-FORK; it never changes once a dispute starts).
;;; A rung is only ever a REPLAY (a checkpoint, already compared with the live state, or a state a
;;; replay from genesis or from another rung passed through), never a copy of a live state.  A rung
;;; is read in the same format and under the same checks as ckpt_<id>.sexp: its digest, and the
;;; update the record holds at its sequence must have its chain hash.  A rung that fails either is
;;; dropped and deleted, and the replay starts from an earlier state (an earlier rung, or genesis).
;;; Rungs are built as replays pass them: an old data dir needs no migration step; the first load
;;; after an upgrade writes the rungs its forks' replays pass, and FILL-LADDER the rest.
;;; A long replay holds the record's ladder lock, so forks of one base loading in parallel take
;;; turns: the first one's replay leaves rungs (and its result, cached) for the next.

(define-condition missing-update (error) ((seq :initarg :seq :reader missing-update-seq))
  (:report (lambda (c s) (format s "no update ~a" (missing-update-seq c)))))

(defun ladder-base-p (rec) (and (not (record-fork-p rec)) (not (record-fork-base rec))))

(defun ladder-dir-for (data-dir id-hex)
  (merge-pathnames (format nil "ladder/~a/" (subseq id-hex 0 16)) data-dir))

(defun rung-path (rec seq) (merge-pathnames (format nil "~12,'0d.sexp" seq) (record-ladder-dir rec)))

(defun ladder-event (rec fmt &rest args)
  (let ((m (apply #'format nil fmt args)))
    (sb-ext:atomic-push m (record-ckpt-events rec))
    (when *rescan-log* (funcall *rescan-log* "~a" m))))

(defun discover-ladder (rec data-dir)
  "Point REC (a base record) at its rungs under DATA-DIR; they are read (and checked) when used."
  (when (and data-dir (ladder-base-p rec))
    (let ((dir (ladder-dir-for data-dir (record-id-hex rec))))
      (setf (record-ladder-dir rec) dir
            (record-ckpt-path rec) (merge-pathnames (format nil "ckpt_~a.sexp" (subseq (record-id-hex rec) 0 16)) data-dir)
            (record-ladder rec)
            (sort (loop for f in (ignore-errors (directory (merge-pathnames "*.sexp" dir)))
                        for n = (ignore-errors (parse-integer (pathname-name f)))
                        when n collect n)
                  #'>)))))

(defun write-checkpoint-file (path seq chain-hash-hex state)
  "A verified state on disk: (:seq :chain-hash :digest :state), written beside PATH and renamed."
  (let ((tmp (make-pathname :type "tmp" :defaults path)))
    (with-open-file (out tmp :direction :output :if-exists :supersede :external-format :utf-8)
      (with-standard-io-syntax
        (prin1 (list :seq seq :chain-hash chain-hash-hex
                     :digest (bytes->hex (sha256 (sb-ext:string-to-octets state :external-format :utf-8)))
                     :state state)
               out)))
    (uiop:rename-file-overwriting-target tmp path)))

(defun rung-wanted-p (rec seq)
  (and *ladder-enabled* (record-ladder-dir rec) (ladder-base-p rec) (plusp seq)
       (not (member seq (record-ladder rec)))))

(defun write-rung (rec seq ledger &optional state)
  "Persist LEDGER (a REPLAYED state of REC after SEQ) as a rung, unless one is there.  T if written."
  (when (rung-wanted-p rec seq)
    (let ((u (record-update-at rec seq)))
      (when (and u (= (lg:ledger-sequence ledger) seq) (equalp (lg:ledger-chain-tip ledger) (up:chain-hash u)))
        (handler-case
            (progn (ensure-directories-exist (record-ladder-dir rec))
                   (write-checkpoint-file (rung-path rec seq) seq (bytes->hex (up:chain-hash u)) (or state (lg:encode-state ledger)))
                   (sb-thread:with-recursive-lock ((record-ladder-lock rec))
                     (setf (record-ladder rec) (sort (adjoin seq (copy-list (record-ladder rec))) #'>)))
                   t)
          (error (e) (ladder-event rec "ladder: could not write ~a's rung at ~a: ~a" (subseq (record-id-hex rec) 0 8) seq e) nil))))))

(defun read-rung (rec seq)
  "REC's rung at SEQ, checked (digest; on this record's chain at SEQ), or NIL -- a rung that fails
   is dropped and its file deleted, so the caller starts from an earlier state."
  (let ((u (record-update-at rec seq)))
    (multiple-value-bind (cseq chash l) (read-checkpoint (rung-path rec seq))
      (if (and cseq u l (eql cseq seq) (eql (lg:ledger-sequence l) seq)
               (string= chash (bytes->hex (up:chain-hash u))) (equalp (lg:ledger-chain-tip l) (up:chain-hash u)))
          l
          (progn (ladder-event rec "ladder: ~a's rung at seq ~a is damaged or not on this chain; dropped, starting from an earlier state"
                               (subseq (record-id-hex rec) 0 8) seq)
                 (setf (record-ladder rec) (remove seq (record-ladder rec)))
                 (ignore-errors (delete-file (rung-path rec seq)))
                 nil)))))

(defun cache-rung (rec seq ledger)
  "Keep LEDGER (not to be modified again) as REC's state after SEQ."
  (setf (record-rung-cache rec)
        (let ((c (cons (cons seq ledger) (remove seq (record-rung-cache rec) :key #'car))))
          (subseq c 0 (min (length c) *rung-cache-size*)))))

(defun %best-at-or-below (alist seq below)
  (let ((best nil))
    (dolist (c alist best)
      (when (and (if below (< (car c) seq) (<= (car c) seq)) (or (null best) (> (car c) (car best))))
        (setf best c)))))

(defun %memory-start (rec seq below)
  "The nearest state at or below SEQ (strictly below with BELOW) REC holds in memory: (seq . ledger)."
  (let ((a (%best-at-or-below (record-checkpoints rec) seq below))
        (b (%best-at-or-below (record-rung-cache rec) seq below)))
    (if (and a b) (if (>= (car b) (car a)) b a) (or a b))))

(defun %replay-at (rec seq &key below pin verify-log)
  "A fresh copy of REC's ledger after SEQ, replayed from the nearest verified state at or below it
   (strictly below with BELOW): an in-memory checkpoint, a cached or on-disk rung, or genesis.
   Never the live state.  PIN: also keep the result as a rung (a fork point).  Signals
   MISSING-UPDATE when REC lacks an update in between."
  (flet ((replay (start l writes)
           (let ((from (if start (1+ start) 0)))
             (when (and *rescan-log* (> (- seq from) *checkpoint-sparse*))
               (funcall *rescan-log* "rescan: ~a replayed from ~a to ~a (no checkpoint)" (subseq (record-id-hex rec) 0 8) from seq))
             (when (and verify-log (null start))
               (ckpt-event rec "verify: ~a replayed from genesis to ~a (no checkpoint)" (subseq (record-id-hex rec) 0 8) seq))
             (loop for s from from to seq
                   do (lg:apply-update l (or (record-update-at rec s) (error 'missing-update :seq s)))
                      (when (and writes (< s seq) (zerop (mod s *ladder-every*)) (rung-wanted-p rec s))
                        ;; a rung this replay passes: written, and kept for the next caller
                        (write-rung rec s l)
                        (cache-rung rec s (lg:copy-ledger l))))
             l)))
    (with-cold-cursor ()
    (let ((m (%memory-start rec seq below)))
      (if (or (not *ladder-enabled*) (not (ladder-base-p rec))
              (and m (<= (- seq (car m)) *deep-replay*) (not pin)))
          (replay (car m) (if m (lg:copy-ledger (cdr m)) (lg:make-ledger)) nil)
          (sb-thread:with-recursive-lock ((record-ladder-lock rec))
            ;; again, under the lock: another thread may have just replayed this way
            (let* ((m (%memory-start rec seq below))
                   (start (car m)) (l nil))
              (when (and (record-ladder rec) (or (null m) (> (- seq (car m)) *deep-replay*)))
                (loop for r in (copy-list (record-ladder rec))   ; descending
                      when (and (if below (< r seq) (<= r seq)) (or (null start) (> r start)))
                        do (let ((rl (read-rung rec r)))
                             (when rl (cache-rung rec r rl) (setf start r l (lg:copy-ledger rl)) (return)))))
              (let ((result (replay start (or l (if m (lg:copy-ledger (cdr m)) (lg:make-ledger))) t)))
                (when (or pin (> (- seq (if start start -1)) *deep-replay*))
                  (when pin (write-rung rec seq result))
                  (cache-rung rec seq (lg:copy-ledger result)))
                result))))))))

(defun ledger-at (rec seq &key pin)
  "A fresh copy of REC's ledger as it stood after sequence SEQ: from the nearest verified state at
   or below SEQ, replaying only what follows it.  PIN: keep that state as a rung on disk too (a
   dispute's fork point).  Callers may modify the result."
  (let ((tip (lg:ledger-sequence (record-ledger rec))))
    (cond ((> seq tip) (fail "ledger ~a is at ~a, not ~a" (subseq (record-id-hex rec) 0 8) tip seq))
          ((and (record-fork-base rec) (<= seq (record-fork-seq rec))) (ledger-at (record-fork-base rec) seq :pin pin))
          ((= seq tip)
           ;; a fork at the tip: its rung is a replay (from the checkpoint at most
           ;; *CHECKPOINT-EVERY* back), never the live state, which is what the caller gets
           (when (and pin (rung-wanted-p rec seq)) (ignore-errors (%replay-at rec seq :pin t)))
           (lg:copy-ledger (record-ledger rec)))
          (t (handler-case (%replay-at rec seq :pin pin)
               (missing-update (e) (fail "ledger ~a has no update ~a" (subseq (record-id-hex rec) 0 8) (missing-update-seq e))))))))

(defun fill-ladder (rec)
  "Write REC's missing rungs below its tip, lowest first, each replayed from the one before (the
   first load after an upgrade: a data dir with none).  Returns the number written."
  (let ((n 0))
    (when (and *ladder-enabled* (record-ladder-dir rec) (ladder-base-p rec))
      (handler-case
          (loop for s from *ladder-every* below (lg:ledger-sequence (record-ledger rec)) by *ladder-every*
                when (rung-wanted-p rec s)
                  do (sb-thread:with-recursive-lock ((record-ladder-lock rec))
                       (%replay-at rec s :pin t))
                     (incf n))
        (error (e) (ladder-event rec "ladder: filling ~a stopped: ~a" (subseq (record-id-hex rec) 0 8) e))))
    n))


(defun spent-vault (node rec governing-seq)
  "FR:SPENT-VAULT of REC's own history, the vault as our chain makes it."
  (fr:spent-vault (spent-vault-updates rec) governing-seq
                  :make-vault (lambda (&rest quorum) (apply #'vault-of node (record-ledger rec) quorum))))

(defun spent-vault-updates (rec)
  "What FR:SPENT-VAULT reads of REC, not the whole chain: its LedgerOpen and every record that made
   a vault or seated an operator (a QuorumRemoval's vault takes its terms from the QuorumBegin
   before it)."
  (remove nil (cons (record-update-at rec 0)
                    (append (record-updates-of rec :quorum-begin) (record-updates-of rec :quorum-removal)
                            (record-updates-of rec :operator-seat)))))

(defun make-view (rec seq &key fork-p fork-operator owned-p ledger)
  "A record that inherits REC's history through SEQ (shared, not copied), with LEDGER (default:
   REC's ledger as it stood after SEQ) and empty own indexes."
  (let* ((skipped 0)
         (history (loop for tail on (record-hot rec)
                        while (> (up:update-seq (car tail)) seq) do (incf skipped)
                        finally (return tail)))
         (v (make-record :id-hex (record-id-hex rec) :owned-p owned-p
                         :ledger (or ledger (ledger-at rec seq))
                         :history history
                         :fork-p fork-p :fork-of (and fork-p (record-id-hex rec)) :fork-operator fork-operator
                         :fork-base rec :fork-seq seq)))
    (setf (record-count v) (if (and (null history) (record-cold (history-root rec)))
                               (1+ seq)              ; the fork point is in the cold store: 0..SEQ
                               (- (record-count rec) skipped))
          (record-file-base v) (record-count v)
          (record-checkpoints v) (list (cons seq (lg:copy-ledger (record-ledger v)))))
    v))
(defun x-hex (pubkey33) (bytes->hex (up:x-only pubkey33)))

;;; ---------------------------------------------------------------------------
;;; Waiting for responses

(defstruct waiter (lock (bt:make-lock)) (cv (bt:make-condition-variable)) (responses '()) (done nil) want (successes-only nil) (ids '()) (counts nil)
  (settled nil)                                ; (lambda (responses)): nothing more is coming
  (from nil)                                   ; a wallet's: the x-only keys whose response counts (a list), or anyone's
  (about nil)                                  ; a wallet's: the ledger asked about, when its operator is asked
  (held '()))                                  ; and what others answered: (pubkey . response), newest first                               ; (lambda (responses)): nothing more is coming

(defun waiter-count (wt)
  (cond ((waiter-counts wt) (count-if (waiter-counts wt) (waiter-responses wt)))
        ((waiter-successes-only wt) (count-if (lambda (r) (w:jget r "success")) (waiter-responses wt)))
        (t (length (waiter-responses wt)))))

(defun wait-for (node request-id want &key (timeout *cosign-timeout*))
  "Block until WANT responses (or DONE) for REQUEST-ID, or TIMEOUT.  Returns the responses."
  ;; Responses arrive on the owner while it pumps (OWN:WAIT-UNTIL), so this wait lets the
  ;; node's other lanes, the drives and the timers run.
  (let ((wt (gethash request-id (node-pending node))))
    (own:wait-until (lambda () (or (waiter-done wt) (>= (waiter-count wt) want)
                                   (and (waiter-settled wt) (funcall (waiter-settled wt) (waiter-responses wt)))))
                    :timeout timeout :step 0.2)
    (remhash request-id (node-pending node))
    (reverse (waiter-responses wt))))

(defun send-request (node ledger-id-hex action params &key (want 1) (timeout *cosign-timeout*) extra-tags successes-only counts
                                                           settled on-publish)
  "Publish a Kind 20101 request and collect WANT Kind 20102 responses (successful
   ones when SUCCESSES-ONLY; those satisfying COUNTS when given), or stop early once
   SETTLED says no more are coming.  ON-PUBLISH gets the request's event id first."
  (let ((event (w:request-event (node-keypair node) ledger-id-hex action params :extra-tags extra-tags)))
    (setf (gethash (ev:event-id event) (node-pending node))
          (make-waiter :want want :successes-only successes-only :counts counts :settled settled))
    (when on-publish (funcall on-publish (ev:event-id event)))
    (bus:bus-publish (node-bus node) event)
    (wait-for node (ev:event-id event) want :timeout timeout)))

(defun respond (node request success &key result error)
  (bus:bus-publish (node-bus node)
                   (w:response-event (node-keypair node) (ev:event-id request) (w:event-ledger-id request) success
                                     :result result :error error)))

;;; ---------------------------------------------------------------------------
;;; Building and publishing our own updates

(defun new-update (node rec op &key (height (known-height node)))
  "DEP-02 §Block height and hash: dated at our tip but never below the chain's last height (a
   reorganisation that lowered our tip leaves us at that height), and naming a block."
  (let* ((t0 (tip rec))
         (height (max height (if t0 (up:update-block-height t0) 0))))
    (up:make-signed-update :operator-id (writing-key node rec) :ledger-id (hex->bytes (record-id-hex rec))
                           :seq (if t0 (1+ (up:update-seq t0)) 0)
                           :prev-hash (if t0 (up:chain-hash t0) (make-array 32 :element-type '(unsigned-byte 8)))
                           :message (op:encode-operation op) :block-height height
                           :block-hash (block-hash-at node height t0))))

(defun block-hash-at (node height &optional predecessor)
  "The block hash to sign at HEIGHT: PREDECESSOR's when it is at the same height (one block, one
   hash, even after a reorganisation), else our chain's, else (no chain view) a stand-in.  Never
   zero; never judged against anyone's chain (DEP-02)."
  (or (and predecessor (= height (up:update-block-height predecessor))
           (let ((h (up:update-block-hash predecessor))) (and h (not (zero-bytes-p h)) h)))
      (and (node-block-hash-fn node) (ignore-errors (funcall (node-block-hash-fn node) height)))
      (sha256 (ascii->bytes (format nil "deposits: no chain view at height ~a" height)))))

;;; WRITE-AHEAD.  Every update we sign is durable on our disk before any relay sees it, so a node
;;; killed at any point comes back knowing every update of ours that may be out there, and never
;;; signs a second one at that sequence.  Publishing before saving (the order until 2026-11-20)
;;; left a window, kill between the publish and the save, in which the update was on the relays and
;;; not on our disk; the rerun then signed another at the same sequence under a later header.  The
;;; PENDING file closes the other side: an update saved and not yet published is republished, as
;;; the saved bytes, by the next boot (PUBLISH-PENDING).  COMMIT-UPDATE is the only place an update
;;; of ours is signed (EQUIVOCATE, testing only, aside), so the rule lives here.

(defparameter *fsync-operator-updates*
  (let ((v (uiop:getenv "CLD_FSYNC_OPERATOR_UPDATES"))) (and v (member v '("1" "true" "on") :test #'string-equal) t))
  "fsync the write-ahead of an ordinary operator update (CLD_FSYNC_OPERATOR_UPDATES=1 turns it
   on).  OFF by default, measured (inspect/fsync-bench.lisp, 2026-11-20, 300 updates appended to
   a 4000-update ledger, interleaved runs): 0.36 ms per write-ahead without fsync, 984 ms with it
   on the nodes' zfs pool, far past a 20% bar.  A power loss there can lose a published operator
   update; a kill cannot.  Dispute and rotation updates are always fsync'd: a power-loss re-sign
   there is an equivocation, and they are rare.")

(defvar *durable* nil "Bound T around a write that must survive power loss: fsync it.")
(defvar *deferred-saves*)   ; special here, before WRITE-AHEAD binds it (its value: below, at SAVE-RECORD's batch)

(defun fsync-stream (out)
  (finish-output out)
  (sb-posix:fsync (sb-sys:fd-stream-fd out)))

(defun fsync-dir (dir)
  (let ((fd (sb-posix:open (namestring dir) sb-posix:o-rdonly)))
    (unwind-protect (sb-posix:fsync fd) (sb-posix:close fd))))

(defun durable-update-p (rec update)
  "A record that makes a vault, seats an operator or enters a dispute, or any update when
   *FSYNC-OPERATOR-UPDATES*."
  (or *fsync-operator-updates*
      (record-fork-p rec)
      (member (getf (ignore-errors (op:update-op update)) :type)
              '(:quorum-begin :quorum-removal :operator-seat :dispute-enter))))

(defvar *before-publish-hook* nil
  "Testing: called with NODE REC UPDATE after the write-ahead save and before the publish; a
   non-local exit from it is a node killed in that window.")

(defun pending-path (node rec)
  (merge-pathnames (format nil "pending_~a.b64" (pathname-name (record-file-name rec))) (node-data-dir node)))

(defun write-ahead (node rec update)
  "Make UPDATE (already applied and recorded on REC) durable before it is published: the pending
   file naming it, then the record itself, written now even inside a deferred-save block.
   Returns the pending path, or NIL with no data dir."
  (when (node-data-dir node)
    (ensure-directories-exist (node-data-dir node))
    (let ((pending (pending-path node rec)))
      (with-open-file (out pending :direction :output :if-exists :supersede :external-format :latin-1)
        (write-string (base64-encode (up:encode-update update)) out)
        (when *durable* (fsync-stream out)))
      (when *durable* (fsync-dir (node-data-dir node)))
      (let ((*deferred-saves* nil)) (save-record node rec))
      pending)))

(defun publish-pending (node)
  "Boot: publish, as the saved bytes, every update of ours that was saved and never published (a
   node killed between WRITE-AHEAD and the publish).  A pending update the record does not hold
   was never saved, so never published: it is dropped, and nothing of ours left this node."
  (when (node-data-dir node)
    (dolist (f (directory (merge-pathnames "pending_*.b64" (node-data-dir node))))
      (handler-case
          (let* ((u (up:decode-update (base64-decode (string-trim '(#\Newline #\Return #\Space) (uiop:read-file-string f :external-format :latin-1)))))
                 (id (bytes->hex (up:update-ledger-id u)))
                 (held (some (lambda (rec) (and rec (equalp (ignore-errors (up:encode-update (record-update-at rec (up:update-seq u))))
                                                            (up:encode-update u))))
                             (list (find-record node id)))))
            (cond (held (bus:bus-publish (node-bus node) (w:update-event (node-keypair node) u))
                        (log! node "published saved update ~a seq ~a (killed before its publish)" (subseq id 0 8) (up:update-seq u)))
                  (t (log! node "dropped pending ~a seq ~a: never saved, so never published" (subseq id 0 8) (up:update-seq u))))
            (delete-file f))
        (error (e) (log! node "pending ~a: ~a" (file-namestring f) e))))))

;; Red team: true around one append that the control socket forges, so the operator's own check lets
;; that operation through and no other (:SIGN-INVALID lets everything through while it is set).
(defvar *forging* nil)

;;; The highest sequence our key signed as a ledger's operator, in a file that is not with the ledgers
;;; (beside the key by default; CLD_SIGNED_MARKS puts it on other storage).  The data dir is our memory of
;;; what we signed, and a restored one is older than the ledger: where no quorum cosigns and the relays lost
;;; our last update too, nothing we can read shows its sequence used, and a second signature there is an
;;; Equivocation anyone proves (inspect/operator-restore-test.lisp, its last gate).  This file refuses it:
;;; never a sequence below the mark, and at the mark only the statement recorded there (a retry after a
;;; crash).  As deposits-signer's anti_equivocation.json.  It is written and synced before the update leaves
;;; the process.  A file we cannot read is never "no marks": we then sign nothing as an operator.
(defun signed-marks-text (table &optional begun drafts)
  "BEGUN: the ids whose mark was begun from the data dir (a fourth word on their line; a file without reads as
   before).  DRAFTS: id -> the update signed at the mark, encoded: the fourth word of a mark made by a signature,
   in hex, so that a process that died between this write and the keeping of the update can complete it."
  (let ((body (with-output-to-string (o)
                (dolist (id (sort (loop for k being the hash-keys of table collect k) #'string<))
                  (let ((m (gethash id table)) (draft (and drafts (gethash id drafts))))
                    (format o "~a ~d ~a~:[~; begun~]~@[ ~a~]~%" id (car m) (bytes->hex (cdr m)) (member id begun :test #'string=)
                            (and draft (not (member id begun :test #'string=)) (bytes->hex draft))))))))
    (format nil "~aend ~d ~a~%" body (hash-table-count table) (bytes->hex (sha256 (ascii->bytes body))))))

(defun parse-signed-marks (text)
  "TEXT of a marks file as its table, and the ids whose mark was only begun from a data dir; an error when it
   is not whole (its last line counts and hashes the rest)."
  (let* ((end (or (search (format nil "~%end ") text :from-end t) (and (eql 0 (search "end " text)) -1)
                  (error "no end line: the file is torn or is not a marks file")))
         (body (subseq text 0 (1+ end)))
         (tail (uiop:split-string (string-trim '(#\Newline #\Return #\Space) (subseq text (1+ end))) :separator " "))
         (table (make-hash-table :test #'equal :synchronized t)) (begun '())
         (drafts (make-hash-table :test #'equal :synchronized t)))
    (unless (and (= (length tail) 3) (string= (first tail) "end")
                 (string= (third tail) (bytes->hex (sha256 (ascii->bytes body)))))
      (error "its end line does not match its content: the file is torn"))
    (dolist (line (remove "" (uiop:split-string body :separator '(#\Newline)) :test #'string=))
      (destructuring-bind (id seq digest &optional word) (uiop:split-string line :separator " ")
        (unless (and (= (length id) 64) (= (length digest) 64)
                     (or (null word) (string= word "begun")
                         (and (evenp (length word)) (every (lambda (c) (digit-char-p c 16)) word))))
          (error "a line that is no mark"))
        (cond ((null word)) ((string= word "begun") (push id begun)) (t (setf (gethash id drafts) (hex->bytes word))))
        (setf (gethash id table) (cons (parse-integer seq) (hex->bytes digest)))))
    (unless (= (hash-table-count table) (parse-integer (second tail))) (error "its end line counts another number of marks"))
    (values table begun drafts)))

(defun write-signed-marks (node)
  "The whole table to the marks file: a new file, synced, moved over the old, the directory synced."
  (let* ((path (node-marks-file node)) (tmp (format nil "~a.new" path)))
    (ensure-directories-exist path)
    (with-open-file (out tmp :direction :output :if-exists :supersede)
      (write-string (signed-marks-text (node-marks node) (node-marks-begun node) (node-marks-drafts node)) out)
      (fsync-stream out))
    ;; not RENAME-FILE: it gives a name without a type the source's, and /x/marks was never written (review 2026-12-24)
    (sb-posix:rename (uiop:native-namestring (merge-pathnames tmp)) (uiop:native-namestring (merge-pathnames path)))
    (fsync-dir (uiop:pathname-directory-pathname path))))

(defun marked-record-p (rec)
  "Whether what we sign on REC we sign as its ledger's operator: a ledger we operate (DEP-23: there is no
   dispute fork, and a vault key's record is signed as that key, not as the operator)."
  (and (record-owned-p rec) (not (record-fork-p rec))))

(defun signed-mark (node id-hex)
  "(sequence . operator digest) of the highest update we signed as ID-HEX's operator, by the marks file; NIL
   when it has none (or there is no marks file)."
  (let ((m (node-marks node))) (and (hash-table-p m) (gethash id-hex m))))

(defun check-signed-mark (node rec update)
  "Fail unless UPDATE may be signed on REC by the marks file: above the mark, or the very statement at it."
  (when (and (node-marks-file node) (marked-record-p rec))
    (let ((marks (node-marks node)))
      (when (and (consp marks) (eq (car marks) :unreadable))
        (fail "the signed-marks file ~a cannot be read (~a): not signing as an operator until it is repaired, or removed by hand by whoever knows what this key has signed"
              (node-marks-file node) (cdr marks)))
      (let ((m (signed-mark node (record-id-hex rec))) (seq (up:update-seq update)))
        (when (and m (or (< seq (car m)) (and (= seq (car m)) (not (equalp (cdr m) (up:operator-digest update))))))
          (fail "this key has already signed seq ~a of ~a as its operator (signed-marks file ~a): not signing another update at seq ~a; this data dir is behind the ledger"
                (car m) (subseq (record-id-hex rec) 0 8) (node-marks-file node) seq))))))

(defvar *marks-lock* (bt:make-lock "signed marks")
  "One write of the marks file at a time: each ledger's operations are signed in a task of its own, and all go into
   the one file by the one new file beside it.")

(defun note-signed-mark (node rec update)
  "UPDATE, which we signed as operator on REC, into the marks file, before it leaves the process."
  (when (and (node-marks-file node) (marked-record-p rec) (node-marks node))
   (bt:with-lock-held (*marks-lock*)
    ;; a write that failed in another thread while we waited: ours would leave without its mark
    (when (consp (node-marks node)) (check-signed-mark node rec update))
    (setf (gethash (record-id-hex rec) (node-marks node)) (cons (up:update-seq update) (up:operator-digest update))
          ;; the update as signed, in the same write: should we die before it is kept, the next process completes it
          (gethash (record-id-hex rec) (node-marks-drafts node)) (up:encode-update update)
          (node-marks-begun node) (remove (record-id-hex rec) (node-marks-begun node) :test #'string=))   ; a mark made by a signature
    (handler-case (write-signed-marks node)
      (error (e)
        ;; An update without its mark must not leave this process, and this one is applied in memory already:
        ;; nothing of it is kept or sent (the caller stops here), and no operator signature is given again
        ;; until the process is started anew from its disk, where the update is not.
        (setf (node-marks node) (cons :unreadable (format nil "it could not be written at seq ~a of ~a: ~a; start the node again once the file can be written"
                                                          (up:update-seq update) (subseq (record-id-hex rec) 0 8) e)))
        (log! node "SIGNED-MARKS FILE ~a could not be written (~a): seq ~a of ~a is not kept and not published, and this process signs nothing more as an operator; start it again once the file can be written"
              (node-marks-file node) e (up:update-seq update) (subseq (record-id-hex rec) 0 8))
        (fail "the signed-marks file ~a could not be written (~a): seq ~a of ~a is neither kept nor published, and this process signs nothing more as an operator until it is started again"
              (node-marks-file node) e (up:update-seq update) (subseq (record-id-hex rec) 0 8)))))))

(defun use-signed-marks (node path)
  "Keep NODE's marks in the file PATH from now on.  Called once its data dir is loaded: what the file and the
   data dir say of each other is logged, loudly where an operator must look.  Returns those lines."
  (let ((lines '()))
    (flet ((say (fmt &rest args) (let ((l (apply #'format nil fmt args))) (push l lines) (log! node "~a" l))))
      (setf (node-marks-file node) (namestring path))
      (let* ((operated (loop for rec in (held-records node)
                             when (and (marked-record-p rec) (tip rec)) collect rec))
             (present (probe-file path)))
        (setf (node-marks node)
              (if present
                  (handler-case (multiple-value-bind (table begun drafts) (parse-signed-marks (uiop:read-file-string path))
                                  (setf (node-marks-begun node) begun (node-marks-drafts node) drafts)
                                  table)
                    (error (e)
                      (say "SIGNED-MARKS FILE ~a cannot be read (~a): this node signs nothing as an operator until it is repaired, or removed by hand" path e)
                      (cons :unreadable (princ-to-string e))))
                  (make-hash-table :test #'equal :synchronized t)))
        ;; inside the data dir the marks share its backups: one restored as old as the ledgers vouches for
        ;; the sequence used since (RUN, gate signed-marks)
        (let* ((real (lambda (d) (namestring (or (ignore-errors (truename d)) d))))
               (dir (and (node-data-dir node) (funcall real (uiop:ensure-directory-pathname (node-data-dir node)))))
               (at (funcall real (uiop:pathname-directory-pathname path))))
          (when (and dir (>= (length at) (length dir)) (string= dir at :end2 (length dir)))
            (say "the signed marks are inside the data dir (~a): a backup of this data dir must never bring this file back older than it is, or an update signed since can be signed again.  Keep them on other storage with CLD_SIGNED_MARKS=/path"
                 path)))
        (when (hash-table-p (node-marks node))
          (when (and (not present) operated)
            (say "NO SIGNED-MARKS FILE at ~a, and the data dir holds ~a ledger~:p we operate: a first start with marks, or the file is lost.  Begun from the data dir; if that is a backup, it does not know what this key signed after it was taken"
                 path (length operated)))
          ;; what the file knows and the data dir does not
          (loop for id being the hash-keys of (node-marks node) using (hash-value m)
                do (let* ((rec (or (find-if (lambda (r) (string= (record-id-hex r) id)) operated)))
                          (held (and rec (up:update-seq (tip rec)))))
                     (cond ((null rec)
                            (say "signed-marks: this key signed ~a up to seq ~a and the data dir holds no ledger of it that we operate: restoring.  It is read back from the relays and signed only above seq ~a"
                                 (subseq id 0 8) (car m) (car m)))
                           ((< held (car m))
                            (say "signed-marks: the data dir is behind what this key has signed on ~a (it holds seq ~a, signed seq ~a): it is read back from the relays and nothing is signed at or below seq ~a"
                                 (subseq id 0 8) held (car m) (car m))))))
          ;; what the data dir holds and the file does not, or holds further: the file follows
          (let ((changed nil))
            (dolist (rec operated)
              (let ((m (gethash (record-id-hex rec) (node-marks node))) (u (tip rec)))
                (when (or (null m) (> (up:update-seq u) (car m)))
                  (when (and present (null m))
                    (say "signed-marks: ~a, which we operate, had no mark: begun at seq ~a from the data dir" (subseq (record-id-hex rec) 0 8) (up:update-seq u)))
                  ;; taken from the data dir, not made by a signature: at the tip by construction, so it must
                  ;; never count as proof that the data dir is whole (READ-OWN-LEDGER-BACK)
                  (pushnew (record-id-hex rec) (node-marks-begun node) :test #'string=)
                  (remhash (record-id-hex rec) (node-marks-drafts node))
                  (setf (gethash (record-id-hex rec) (node-marks node)) (cons (up:update-seq u) (up:operator-digest u)) changed t))))
            (when (or changed (not present))
              (handler-case (write-signed-marks node)
                (error (e) (error "the signed marks cannot be written at ~a (~a): name a file on writable storage with CLD_SIGNED_MARKS" path e))))))))
    (nreverse lines)))

(defun commit-update (node rec update)
  "Operator-sign, apply, record, persist, publish (WRITE-AHEAD: saved before any relay sees it).
   The update's cosignatures must already be in place."
  (check-signed-mark node rec update)
  (up:sign-operator update (node-priv node))
  (handler-case (lg:apply-update-atomically (record-ledger rec) update)       ; signals ledger-error if invalid
    (lg:ledger-error (e)
      ;; ADVERSARY :sign-invalid — an operator that publishes, with its colluders'
      ;; cosignatures, an update its own validator rejects: the chain advances,
      ;; the operation's effect does not (red team #1: what an honest minority
      ;; must catch is exactly this update on the relay).
      (unless (getf (node-adversary node) :sign-invalid) (error e))
      (log! node "ADVERSARY: committing seq ~a on ~a that our validator rejects: ~a"
            (up:update-seq update) (subseq (record-id-hex rec) 0 8) e)
      (setf (lg:ledger-sequence (record-ledger rec)) (up:update-seq update)
            (lg:ledger-chain-tip (record-ledger rec)) (up:chain-hash update))))
  ;; before anything of it is kept or sent.  (Should this write fail, the update is applied in memory and
  ;; nowhere else: the error ends the operation, and the process is to be started again from its disk.)
  (note-signed-mark node rec update)
  (keep-and-publish node rec update))

(defun keep-and-publish (node rec update)
  "UPDATE, signed by us and applied to REC's ledger: recorded, made durable, published."
  (when *committed* (setf (car *committed*) t))
  (record-push rec update)
  (let ((pending (let ((*durable* (durable-update-p rec update))) (write-ahead node rec update))))
    (when *before-publish-hook* (funcall *before-publish-hook* node rec update))
    (setf (record-last-event-id rec) (ev:event-id (bus:bus-publish (node-bus node) (w:update-event (node-keypair node) update))))
    (when pending (ignore-errors (delete-file pending))))
  (run-hooks node rec update)
  update)


(defvar *cosign-post-expiry-establishment*
  (let ((v (uiop:getenv "CLD_REFUSE_POST_EXPIRY_ROTATION"))) (not (and v (plusp (length v)) (not (string= v "0")))))
  "Member policy, not protocol (DEP-05 §Cosignature Threshold, ruled 2026-11-14: \"we can allow it,
   but we can't require members to sign\").  T (the default): we cosign, and consent to, a rotation
   of a quorum past its expiry exactly as we would before it, which rescues an operator that missed
   its deadline.  NIL (CLD_REFUSE_POST_EXPIRY_ROTATION=1, or the control port's (:policy ...)): we
   refuse.  Expiry released us; refusing is never a fault.")

(defvar *cosign-beyond-expiry-window*
  (let ((v (uiop:getenv "CLD_COSIGN_BEYOND_EXPIRY_WINDOW"))) (and v (plusp (length v)) (not (string= v "0"))))
  "Member and operator policy, not protocol (DEP-05 §Operation expiry window).  NIL (the default): we
   refuse to cosign, and as operator to build, a depositor-signed operation whose expiry is past the
   quorum's max_op_expiry_blocks, which DEP-05 permits.  Within the window we MUST cosign either way.")

(defvar *max-op-expiry-blocks*
  (let ((v (ignore-errors (parse-integer (or (uiop:getenv "CLD_MAX_OP_EXPIRY_BLOCKS") "")))))
    (or v cf:+default-max-op-expiry-blocks+))
  "The max_op_expiry_blocks we record in the QuorumBegins we build (DEP-05 §Operation expiry window).")

(defparameter *cosign-tip-wait-seconds* 10
  "How long a cosigner waits for its tip to reach a proposed height above it (within the tolerance).")

(defparameter *cosign-height-tolerance* 6
  "A cosigner refuses an update whose (signed) block_height is further than this
   from its own chain tip: the height decides what the rules allow.")

(defvar *extra-cosign-params* nil
  "Extra (key value ...) for the cosign request of the update being appended (DEP-20 §8.3's manifest).")

;;; DEP-05 §Cosign Rounds.  A cosignature binds cosign_data, not the moment it arrived: one that
;;; reaches us after we stopped waiting still counts for that update.  A round is kept per
;;; cosign_data; late answers land in it (HANDLE-RESPONSE) and a retry of the same update
;;; starts from them.

(defstruct cosign-round (started (get-universal-time)) rec update signers (cosigs '()) (request-ids '()) (lock (bt:make-lock "round")))

(defun response-cosignature (response)
  "The cosignature a successful cosign_update response carries, or NIL."
  (let ((res (w:jget response "result")))
    (when (and (w:jget response "success") (hash-table-p res) (w:jget res "cosigner_pubkey"))
      (ignore-errors
       (up:make-cosignature :pubkey (hex->bytes (w:jget res "cosigner_pubkey"))
                            :signature (hex->bytes (w:jget res "cosign_signature_hex"))
                            :member-ledger-hash (hex->bytes (w:jget res "member_ledger_hash_hex")))))))

(defparameter *cited-tip-depth* 256 "How far behind its ledger's tip a member may cite it.")

(defun cited-update (rec hash)
  "REC's update whose content hash is HASH, if within *CITED-TIP-DEPTH* of its tip."
  (let ((n 0)) (do-history (u rec) (when (equalp hash (up:content-hash u)) (return u)) (when (> (incf n) *cited-tip-depth*) (return nil)))))

(defun cosignature-resolves-p (node rec c signers)
  "DEP-06 (DisputeDereliction): whether we hold what C cites.  Our signature on the update that
   takes C says we have seen it, so we take none that cites an update of its signer's declared
   ledger we cannot find; what that ledger records up to there we have then been shown
   (HEAR-DISCLOSURES).  A signer with no ledger cites zeros."
  (let* ((hash (up:cosig-member-ledger-hash c)) (m (find (up:cosig-pubkey c) signers :key #'lg:member-pubkey :test #'same-party-p))
         (id (and m (lg:member-ledger-id m))))
    (or (every #'zerop hash)
        (and (stringp id) (= (length id) 64)
             (let* ((r (find-record node id))
                    (u (or (and r (cited-update r hash))
                           (progn (ignore-errors (if r (catch-up node r) (setf r (follow-ledger node id))))
                                  (and r (cited-update r hash))))))
               (when u (hear-disclosures node r u) t)))
        (progn (log! node "not taking ~a's cosignature on ~a: it cites ~a, which we cannot find on its ledger ~a"
                     (subseq (bytes->hex (up:cosig-pubkey c)) 0 8) (if rec (subseq (record-id-hex rec) 0 8) "?") (subseq (bytes->hex hash) 0 8)
                     (if (and (stringp id) (>= (length id) 8)) (subseq id 0 8) "(none)"))
               nil))))

(defun round-add (node rec round c)
  "Keep C if it is a signer's valid cosignature over the round's cosign_data, one per signer, and
   we hold what it cites."
  (when (and c (member (up:cosig-pubkey c) (cosign-round-signers round) :key #'lg:member-pubkey :test #'equalp)
             (ignore-errors (up:verify-cosignature (cosign-round-update round) c))
             (cosignature-resolves-p node rec c (cosign-round-signers round)))
    (bt:with-lock-held ((cosign-round-lock round))
      (unless (member (up:cosig-pubkey c) (cosign-round-cosigs round) :key #'up:cosig-pubkey :test #'equalp)
        (push c (cosign-round-cosigs round))
        t))))

(defun keep-late-cosignature (node data response)
  ;; The line names the ledger and the signer: an answer that came after the round closed is in no
  ;; record (the update carries only the first REQUIRED cosignatures), so this line is the only
  ;; evidence that member cosigned (regtest 1213-045621 dormancy: both reference members cosigned
  ;; the receiver's QuorumBegin after three cl members, and the harness, reading the file, saw none).
  (let ((round (gethash data (node-cosign-rounds node))) (c (response-cosignature response)))
    (when (and round (round-add node (cosign-round-rec round) round c))
      (log! node "late cosignature for ~a seq ~a from ~a kept (~a held)"
            (subseq (bytes->hex (up:update-ledger-id (cosign-round-update round))) 0 8)
            (up:update-seq (cosign-round-update round)) (subseq (bytes->hex (up:cosig-pubkey c)) 0 16)
            (length (cosign-round-cosigs round))))))

(defun begin-cosign-round (node rec update signers)
  "The round for UPDATE's cosign_data: the one kept from an earlier attempt, or a fresh one."
  (let ((rounds (node-cosign-rounds node)) (now (get-universal-time)))
    (sb-ext:with-locked-hash-table (rounds)
      (loop for data being the hash-keys of rounds using (hash-value r)
            when (> (- now (cosign-round-started r)) *cosign-round-keep*)
              do (remhash data rounds)
                 (dolist (id (cosign-round-request-ids r)) (remhash id (node-late-cosign-requests node))))
      (let* ((data (up::cosign-data update))
             (round (or (gethash data rounds)
                        (setf (gethash data rounds) (make-cosign-round :rec rec :update (up::copy-signed-update update) :signers signers)))))
        (setf (cosign-round-signers round) signers)   ; the requirement may have moved
        round))))

(defun end-cosign-round (node update)
  (let ((round (gethash (up::cosign-data update) (node-cosign-rounds node))))
    (when round
      (dolist (id (cosign-round-request-ids round)) (remhash id (node-late-cosign-requests node)))
      (remhash (up::cosign-data update) (node-cosign-rounds node)))))

(defun republish-missed (node rec response)
  "A member that refuses with 'expected seq N' while we hold N has missed our updates N..: the
   relay refused or lost them (a publish is fire-and-forget, so a refused one is never retried).
   Republish them, at most 64, so the member can chain onto them; nothing else would ever send
   them again, and every later update would be refused the same way.  (Signet soak, 2026-11-04:
   a lossy relay rule refused one of ledger I's updates; I stood at that seq for two hours, its
   operator's inbox grew past 75,000 requests, and two other ledgers could not rotate for want of
   its consent.)"
  (let* ((err (and (hash-table-p response) (w:jget response "error")))
         (at (and (stringp err) (search "expected seq " err)))
         (n (and at (parse-integer err :start (+ at 13) :junk-allowed t)))
         (tip (lg:ledger-sequence (record-ledger rec))))
    (when (and n (<= n tip))
      (let ((sent 0))
        (loop for seq from n to (min tip (+ n 63))
              for u = (record-update-at rec seq)
              while u
              do (bus:bus-publish (node-bus node) (w:update-event (node-keypair node) u)) (incf sent))
        (log! node "republished ~a update(s) of ~a from seq ~a: a member expected seq ~a"
              sent (subseq (record-id-hex rec) 0 8) n n)))))

(defparameter *restamp-margin* 2
  "Blocks of headroom kept under a cosigner's freshness window (*COSIGN-HEIGHT-TOLERANCE*, DEP-02's
   6): a draft whose block_height has fallen more than (window - margin) behind our tip is
   re-stamped at the tip before it is asked for again, so it reaches a cosigner still inside.")

(defparameter *max-restamps* 3 "How many times one append re-stamps its draft before it gives up.")

(defvar *before-cosign-request-hook* nil
  "Testing: called with NODE REC UPDATE ATTEMPT before each cosign_update request is sent (a
   block that arrives while the draft waits for the box).")

(defun stale-refusal-p (response)
  "A cosigner's refusal of a block_height too far below its tip (cl: \"more than N below our tip\";
   the reference: \"is more than N blocks from our height\")."
  (let ((err (and (hash-table-p response) (not (w:jget response "success")) (w:jget response "error"))))
    (and (stringp err) (search "block_height" err)
         (or (search "below our tip" err) (search "blocks from our height" err)))))

(defun draft-stale-p (node update &optional refused-stale)
  "UPDATE (a draft we have not signed) should be re-dated before it is asked for again: its
   block_height is more than (window - margin) below our tip, or a cosigner refused it as too
   old and our tip has moved past it at all."
  (let ((lag (- (height node) (up:update-block-height update))))
    (or (> lag (- *cosign-height-tolerance* *restamp-margin*))
        (and refused-stale (plusp lag)))))

(defun check-restampable (rec draft)
  "Write-ahead, checked rather than assumed (DEP-02 §Operator, implementer note): DRAFT may be
   replaced only while it is unsigned and nothing of ours is recorded at its sequence -- every
   update we sign is recorded and written ahead before a relay sees it (COMMIT-UPDATE), so an
   empty slot means nothing of ours at that (ledger, sequence) exists anywhere."
  (when (or (up:update-operator-sig draft) (record-update-at rec (up:update-seq draft)))
    (fail "seq ~a of ~a is already signed by us; not re-stamping it" (up:update-seq draft) (subseq (record-id-hex rec) 0 8)))
  t)

(defun solicit-cosignatures (node rec update signers required &key stale-p)
  "Ask the quorum; return when REQUIRED valid cosignatures are in the update.  With STALE-P (a
   function of one argument, whether a cosigner refused the draft's height as too old), return
   :STALE instead of asking again once it says the draft must be re-dated (APPEND-OPERATION
   re-stamps it: the draft is not ours to keep, we have not signed it)."
  (let* ((data (up::cosign-data update))
         (round (begin-cosign-round node rec update signers))
         (params (apply #'w:json-object "sequence_number" (up:update-seq update)
                                "cosign_data_hex" (bytes->hex data)
                                "content_hash_hex" (bytes->hex (up:content-hash update))
                                "message_type" 32769
                                "fork_operator" (and (record-fork-p rec) (bytes->hex (record-fork-operator rec)))
                                ;; the updates it chains onto, for a member the relay failed (the
                                ;; reference's previous_updates; PIGGYBACKED-UPDATES)
                                "previous_updates" (previous-updates-param rec update)
                                ;; DEP-03 Rotation ordering: cosigners rebuild every rung, unsigned.
                                "rotation_rungs_tx" (let ((r (record-rotation rec)))
                                                      (and r (getf r :rungs) (not (getf r :qb-seq))
                                                           (eq (op:update-type update) :quorum-begin)
                                                           (coerce (getf r :rungs) 'vector)))
                                ;; DEP-20 §4: with them, our witness for input 1 of every rung
                                (append (let ((r (record-rotation rec)))
                                          (and r (getf r :splice-witnesses) (not (getf r :qb-seq))
                                               (eq (op:update-type update) :quorum-begin)
                                               (list "splice_witnesses"
                                                     (coerce (mapcar (lambda (w) (coerce w 'vector)) (getf r :splice-witnesses)) 'vector))))
                                        *extra-cosign-params*)))
         (signer-xs (mapcar (lambda (m) (x-hex (lg:member-pubkey m))) signers))
         (attempt 0))
    (labels ((take-round ()
               ;; Everything the round holds (earlier attempts, late answers) into the update.
               (dolist (c (bt:with-lock-held ((cosign-round-lock round)) (copy-list (cosign-round-cosigs round))))
                 (unless (member (up:cosig-pubkey c) (up:update-cosignatures update) :key #'up:cosig-pubkey :test #'equalp)
                   (push c (up:update-cosignatures update)))))
             (enough () (>= (length (up:update-cosignatures update)) required))
             (answered (r)
               ;; Who answered, as x-only hex: the cosigner's key on a cosignature, the
               ;; responder's on a refusal.
               (let ((c (response-cosignature r)))
                 (if c (x-hex (up:cosig-pubkey c)) (gethash "responder" r)))))
      (take-round)
      ;; A member may still be applying the update this one chains onto (relays
      ;; reorder); ask again after a pause before giving up.
      (loop with refused-stale = nil
            until (or (enough) (>= attempt 3))
            do (when *before-cosign-request-hook* (funcall *before-cosign-request-hook* node rec update attempt))
               ;; Every retry used to resend the identical draft: one dated at a height already
               ;; behind the cosigners' window is refused the same way each time (regtest
               ;; 1121-101522: ref6 refused seq 5 of fbe37fad three times, "block_height 35890 is
               ;; more than 6 blocks from our height 35897", and the post-expiry rotation never formed).
               (when (and stale-p (funcall stale-p refused-stale))
                 (return-from solicit-cosignatures :stale))
               (dolist (r (send-request node (record-id-hex rec) "cosign_update" params
                                        :want (- required (length (up:update-cosignatures update)))
                                        :counts (lambda (r) (let ((c (response-cosignature r)))
                                                              (and c (member (up:cosig-pubkey c) signers :key #'lg:member-pubkey :test #'equalp))))
                                        ;; Every signer has answered (signed or refused): nothing more is coming.
                                        :settled (lambda (rs) (let ((who (mapcar #'answered rs)))
                                                                (every (lambda (x) (member x who :test #'equal)) signer-xs)))
                                        :on-publish (lambda (id)
                                                      (bt:with-lock-held ((cosign-round-lock round))
                                                        (push id (cosign-round-request-ids round)))
                                                      (setf (gethash id (node-late-cosign-requests node)) data))
                                        :timeout (if (zerop attempt) *cosign-response-seconds* 3)))
                 (round-add node rec round (response-cosignature r))
                 ;; A refusal says why: log it, or a stale-height refusal is invisible to the operator.
                 (when (and (hash-table-p r) (not (response-cosignature r)) (w:jget r "error"))
                   (log! node "cosign of ~a seq ~a (block_height ~a) refused by ~a: ~a"
                         (subseq (record-id-hex rec) 0 8) (up:update-seq update) (up:update-block-height update)
                         (let ((who (gethash "responder" r))) (if (stringp who) (subseq who 0 (min 8 (length who))) "?"))
                         (w:jget r "error")))
                 (when (stale-refusal-p r) (setf refused-stale t))
                 (republish-missed node rec r))
               (take-round)
               (incf attempt)
               (unless (enough) (own:pause-for 0.3))))
    (when (< (length (up:update-cosignatures update)) required)
      (fail "only ~a of ~a cosignatures for seq ~a" (length (up:update-cosignatures update)) required (up:update-seq update)))
    (end-cosign-round node update)
    update))


(defvar *crediting-offers* nil "True while this task is crediting what our offers were paid.")

;;; An operator restored from an older backup, or from nothing, must not sign where it signed before: a second
;;; update of the ledger's operator at one sequence is an Equivocation anyone who holds both proves, and its
;;; collateral is lost for an ordinary disaster recovery (inspect/operator-restore-test.lisp: an Equivocation
;;; proof of the pair verified, from an older backup before any quorum and from an empty dir).  So before the
;;; first signature a process gives on a ledger it operates, it reads what the relays hold of that ledger
;;; under its key, takes what follows its tip, and refuses to sign while they show anything it does not hold.
;;; What no relay holds (an update only its members took) it cannot learn this way: under a quorum the members
;;; refuse to cosign beside it; where no cosignature is needed nothing stops it (see docs/ADVERSARIAL.md).
(defvar *own-ledgers-read* (make-hash-table :test 'eq :weakness :key :synchronized t)
  "node -> (ledger id -> T): the ledgers we operate that this process has read back from the relays.")

(defun signed-as-operator (ours)
  "Of OURS, one key's updates of one ledger, those it signed as the ledger's operator, by sequence: all of
   them.  merge9 set aside what the key signed on a dispute fork of its own (from a DisputeEnter up to its
   DisputeAcquire).  One vault has no fork: a DisputeEnter is an update of the ledger we operate, a statement
   of grounds (DEP-23 §5), and what we sign after it is that ledger's too.  Setting it aside would leave
   every update after our first DisputeEnter unread, and a restored operator free to sign them twice."
  (sort (copy-list ours) #'< :key #'up:update-seq))

(defun relay-shows-ours-past (node rec)
  "The highest sequence above REC's tip of an update the relays hold under its ledger's operator key, or NIL;
   the relays' own update at our tip's sequence as second value when it is not the one we hold; third, how many
   updates under that key they hold at all from five below our tip on."
  (let* ((ledger (record-ledger rec)) (tip (lg:ledger-sequence ledger)) (key (lg:ledger-operator-key ledger))
         (*cut-read* nil)
         (updates (ledger-updates-from-relays node (record-id-hex rec) :from (max 0 (- tip 5)) :to (+ tip 200)))
         (ours (remove-if-not (lambda (u) (same-party-p (up:update-operator-id u) key)) updates))
         (held (tip rec)))
    (when *cut-read* (fail "the relays could not be read: not signing on ~a before we know what they hold of it" (subseq (record-id-hex rec) 0 8)))
    (values (let ((past (remove-if-not (lambda (u) (> (up:update-seq u) tip)) (signed-as-operator ours)))) (and past (reduce #'max past :key #'up:update-seq)))
            (and held (find-if (lambda (u) (and (= (up:update-seq u) tip) (not (equalp (up:operator-digest u) (up:operator-digest held)))
                                                (up:verify-operator-signature u)))
                               (signed-as-operator ours)))
            (length ours))))

(defun complete-signed-draft (node rec)
  "REC, a ledger we operate, is exactly one update behind its signed mark: we signed that update and died before
   it was kept (or the data dir is a backup one short of it).  The update as signed is kept with the mark:
   apply, keep and publish those very bytes, before anything else is signed on REC.  Without it, or with
   another than the mark names, nothing can be signed at that sequence: say what to restore."
  (let* ((id (record-id-hex rec)) (m (signed-mark node id)) (held (tip rec)))
    (when (and m held (marked-record-p rec) (= (car m) (1+ (up:update-seq held)))
               (not (member id (node-marks-begun node) :test #'string=)))
      (let* ((bytes (gethash id (node-marks-drafts node)))
             (update (and bytes (ignore-errors (up:decode-update bytes)))))
        (unless (and update (= (up:update-seq update) (car m)) (equalp (up:operator-digest update) (cdr m))
                     (ignore-errors (up:verify-operator-signature update)))
          (fail "this key has signed seq ~a of ~a as its operator, this data dir holds it to seq ~a, and the update signed there is ~:[not in~;another than the one named by~] the signed-marks file ~a: nothing else may be signed at seq ~a; restore the data dir that holds seq ~a, or the signed-marks file as it was when that update was signed, or give the node relays that hold it"
                (car m) (subseq id 0 8) (up:update-seq held) bytes (node-marks-file node) (car m) (car m)))
        (handler-case (lg:apply-update-atomically (record-ledger rec) update)
          (lg:ledger-error (e)
            (fail "this key has signed seq ~a of ~a as its operator and the update kept with the mark does not follow this data dir (seq ~a): ~a; restore the data dir that holds seq ~a"
                  (car m) (subseq id 0 8) (up:update-seq held) e (car m))))
        (keep-and-publish node rec update)
        (log! node "our ledger ~a: seq ~a was signed and not kept (a crash before the write, or an older data dir); completed from the signed-marks file, the very update, and published"
              (subseq id 0 8) (car m))
        update))))

(defun read-own-ledger-back (node rec)
  "Once per process and ledger we operate, before we sign on it: catch REC up with what the relays hold under
   our key, and fail when they still show an update of ours we do not hold (the data dir is older than the
   ledger: restore it, never sign from it)."
  (let ((seen (or (gethash node *own-ledgers-read*) (setf (gethash node *own-ledgers-read*) (make-hash-table :test 'equal :synchronized t)))))
    (unless (or (gethash (record-id-hex rec) seen) (record-fork-p rec) (null (lg:ledger-operator-key (record-ledger rec))))
      (let ((before (lg:ledger-sequence (record-ledger rec))))
        (ignore-errors (catch-up node rec))
        ;; signed and never kept: that very update first, or nothing at its sequence.  Its publication is
        ;; then all the relays hold of the ledger if they held nothing before: they are still to be refilled.
        (multiple-value-bind (past rival there)
            (let* ((m (signed-mark node (record-id-hex rec))) (held (tip rec))
                   (due (and m held (= (car m) (1+ (up:update-seq held)))))
                   (empty (and due (zerop (nth-value 2 (relay-shows-ours-past node rec))))))
              (complete-signed-draft node rec)
              (multiple-value-bind (past rival there) (relay-shows-ours-past node rec)
                (values past rival (if empty 0 there))))
          ;; The relays hold nothing of our ledger near our tip (a wiped relay, another relay list): they
          ;; cannot say whether this data dir is whole.  The signed mark can: at the mark nothing newer was
          ;; ever signed.  With no mark, or the data dir behind it, nothing vouches for the data dir.
          (when (zerop there)
            (let ((m (signed-mark node (record-id-hex rec))) (held (tip rec)))
              (cond ((and m (member (record-id-hex rec) (node-marks-begun node) :test #'string=))
                     (fail "the relays hold nothing of our ledger ~a and its signed mark (seq ~a) was begun from the data dir, not made by a signature: nothing says this data dir is whole, not signing; give the node relays that hold the ledger"
                           (subseq (record-id-hex rec) 0 8) (car m)))
                    ((and m held (= (car m) (up:update-seq held)) (equalp (cdr m) (up:operator-digest held)))
                     (log! node "the relays hold nothing of our ledger ~a; the signed mark is our tip (seq ~a), so nothing newer was signed: signing, and sending the ledger to the relays again"
                           (subseq (record-id-hex rec) 0 8) (car m))
                     (ignore-errors (fill-relay-gaps node)))
                    ((and m held (> (car m) (up:update-seq held)))
                     (fail "the relays hold nothing of our ledger ~a and this data dir (seq ~a) is behind its signed mark (seq ~a): not signing; restore the data dir that holds seq ~a, or relays that hold the ledger"
                           (subseq (record-id-hex rec) 0 8) (up:update-seq held) (car m) (car m)))
                    (t
                     (fail "the relays hold nothing of our ledger ~a and there is no signed mark for it~:[ (no signed-marks file is in use)~;~]: nothing says this data dir is whole, not signing; give the node relays that hold the ledger"
                           (subseq (record-id-hex rec) 0 8) (node-marks-file node))))))
          (when rival
            (fail "the relays hold another update of ours at seq ~a of ~a than this data dir: not signing (an older or foreign backup)"
                  (up:update-seq rival) (subseq (record-id-hex rec) 0 8)))
          (when past
            (fail "the relays hold our own update at seq ~a of ~a and we are at seq ~a and cannot follow them: not signing from this data dir"
                  past (subseq (record-id-hex rec) 0 8) (lg:ledger-sequence (record-ledger rec)))))
        (when (> (lg:ledger-sequence (record-ledger rec)) before)
          (log! node "our own ledger ~a read back from the relays: seq ~a to ~a (this data dir was behind)"
                (subseq (record-id-hex rec) 0 8) before (lg:ledger-sequence (record-ledger rec)))
          (save-record node rec)))
      (setf (gethash (record-id-hex rec) seen) t))))

(defun append-operation (node rec op &key (height nil height-p) op-fn)
  "The operator's one entry point: chain OP onto REC's ledger with whatever
   cosignatures DEP-05 requires at HEIGHT.  With OP-FN, OP is (funcall OP-FN tip-chain-hash),
   built under the append lock on the tip it extends (a rotation's anchor, DEP-03).
   HEIGHT defaults to our tip read under the append lock; a defaulted draft whose height falls out
   of the cosigners' window before its cosignatures are in is re-stamped (DRAFT-STALE-P)."
  (unless (record-owned-p rec) (fail "not our ledger"))
  (read-own-ledger-back node rec)       ; a process's first signature on a ledger: never beside one the relays hold
  (credit-before-signing node rec op)   ; before the append lock: each credit takes it
  ;; Serialised per ledger, cosign round included: the control socket (a
  ;; rotation's QuorumAddMember) and the worker (a wallet's transfer) both
  ;; append here, and an update built from a tip that moved during its own
  ;; cosign round commits as "SEQUENCE (expected N+1, got N)".  Under steady
  ;; traffic a rotation never won that race and only succeeded post-expiry,
  ;; when value-moving operations were being refused and nothing competed.
  (multiple-value-prog1
  (with-appends (rec)
   ;; again, under the lock: the ledger may have been handed on while we waited, and an update
   ;; signed on a record no longer ours would be a second one at its sequence
   (unless (record-owned-p rec) (fail "not our ledger any more"))
   (when (lost-seat-p node rec) (fail "not our ledger any more: the seat we were drawn for has passed to the next round"))
   ;; RE-STAMPING.  An update that needs cosignatures is a DRAFT until COMMIT-UPDATE: we sign it
   ;; only after the cosignatures are in (DEP-02 §Operator, "the operator signs after collecting
   ;; the required majority"), and only a signed update is written ahead.  So a draft whose
   ;; block_height has fallen behind the cosigners' window (DEP-02: "a cosigner refuses a
   ;; block_height more than 6 blocks below its own tip") may be rebuilt at our tip and asked for
   ;; again: we have signed nothing at its (ledger, sequence), and DEP-02's write-ahead rule ("MUST
   ;; NOT sign a different update at a (ledger, sequence) it has already signed") is about what
   ;; we sign.  DEP-05 §Cosign Rounds names the case: cosignatures kept for the old cosign_data
   ;; are dead once we sign a different update at that sequence; they are never attached to it.
   ;; The whole draft is rebuilt, not just its height: the height decides the threshold
   ;; (DEP-05), the balance commitments and the validity checks.  HEIGHT is read HERE, under the
   ;; lock: read on entry it was as old as the wait for another append's cosign round.
   (let ((op0 op) (stale-drafts '()) (restamps 0))
    (loop
     (block attempt
     (let ((height (if height-p height (height node))) (op op0))
    (when op-fn (setf op (funcall op-fn (up:chain-hash (tip rec)))))
    (unless *forging* (check-vault-not-robbed node rec op))
    (check-offers-credited node rec op (max height (if (tip rec) (up:update-block-height (tip rec)) 0)))
    ;; DEP-02 §Balance Commitments: declare the post-update balances of what OP touches.
    ;; ADVERSARY :omit-commitments — an operator that declares none (red team: DEP-18's
    ;; MissingBalanceCommitment under balance-commit-v4 and balance-anchor-v6).
    (unless (getf (node-adversary node) :omit-commitments)
     (let ((height (max height (if (tip rec) (up:update-block-height (tip rec)) 0))))
      (setf op (lg:fill-balance-commitments (record-ledger rec) op height (1+ (lg:ledger-sequence (record-ledger rec)))))
      ;; ADVERSARY :falsify-commitments — an operator that declares a balance 1 msat off the real
      ;; one (red team: DEP-02 BalanceCommitmentMismatch, which members must refuse to cosign).
      (when (getf (node-adversary node) :falsify-commitments)
        (let ((target (first (lg::commitment-targets (record-ledger rec) op))))
          (when target
            (destructuring-bind (id bk lk) target
              (declare (ignore id lk))
              (when (op:field op bk)
                (setf op (lg::op-with op bk (1+ (op:field op bk)))))))))))
    ;; DEP-02 §Reading a record: judged as read from the bytes we would sign, as a member will.  A field of a
    ;; request that is empty or malformed is refused here, not after asking everyone to cosign it.
    (setf op (handler-case (op:decode-operation (op:encode-operation op)) (error (c) (fail "~a" c))))
    ;; Would it apply?  Check on a copy before asking anyone to cosign it.
    ;; ADVERSARY :sign-invalid — an operator that asks its quorum to cosign an
    ;; operation its own validator rejects (red team #1).
    ;; ADVERSARY :keep-seat — a passed-over winner asks for what the fold now refuses (§8.1).
    (unless (or *forging* (getf (node-adversary node) :sign-invalid) (getf (node-adversary node) :omit-commitments)
                (getf (node-adversary node) :falsify-commitments)
                (and (getf (node-adversary node) :keep-seat) (lg:seat-lapse (record-ledger rec) height)))
      ;; The request was judged before we had the append lock: another one may since have taken its
      ;; nonce.  An operation that no longer conforms is never signed.
      (let ((why (or (cf:descriptor-refusal (record-ledger rec) op) (strict-member-refusal op)
                     (cf:violation (record-ledger rec) op (max height (if (tip rec) (up:update-block-height (tip rec)) 0)))
                     (cf:expiry-window-refusal (record-ledger rec) op (max height (if (tip rec) (up:update-block-height (tip rec)) 0))
                                               *cosign-beyond-expiry-window*)
                     (cf:lock-timeout-refusal (record-ledger rec) op (max height (if (tip rec) (up:update-block-height (tip rec)) 0)))
                     (taken-refusal rec op))))
        (when why (fail "~a" why)))
      (lg:speculate (record-ledger rec) op (max height (if (tip rec) (up:update-block-height (tip rec)) 0))
                    (1+ (lg:ledger-sequence (record-ledger rec)))))
    (let* ((update (new-update node rec op :height height))
           (may-restamp (and (not height-p) (< restamps *max-restamps*))))
     (flet ((stale-p (refused-stale) (draft-stale-p node update refused-stale))
            (restamp (draft)
              (check-restampable rec draft)
              (log! node "re-stamping seq ~a of ~a: drafted at block_height ~a, our tip is ~a (unsigned draft; DEP-02 window ~a)"
                    (up:update-seq draft) (subseq (record-id-hex rec) 0 8) (up:update-block-height draft) (height node)
                    *cosign-height-tolerance*)
              (push draft stale-drafts) (incf restamps)
              (return-from attempt nil)))
      (multiple-value-bind (required signers allowed)
          (lg:cosign-requirement (record-ledger rec) op height)
        (unless allowed (fail "~a is not cosignable past quorum_expiry" (op:operation-type op)))
        (when (plusp required)
          ;; DEP-23 §4: the recorder's own signature counts when its key is a vault key (a drawn
          ;; operator's first rotation, §8.5, and the update that completes its staging, §8.4)
          (when (and (lg:vault-signed-p (record-ledger rec) op) (member (node-pubkey node) signers :key #'lg:member-pubkey :test #'same-party-p))
            (push (up:sign-cosignature update (node-priv node) (node-pubkey node) (member-ledger-hash node rec))
                  (up:update-cosignatures update))
            (setf signers (remove (node-pubkey node) signers :key #'lg:member-pubkey :test #'same-party-p)))
          (when (eq (solicit-cosignatures node rec update signers required :stale-p (and may-restamp #'stale-p)) :stale)
            (restamp update))))
      (commit-update node rec update)
      ;; DEP-05 §Cosign Rounds: a different update is signed at this sequence; the stale drafts' rounds are dead.
      (dolist (d stale-drafts) (end-cosign-round node d))
      (return update))))))))
   ;; what the cosignatures we just signed over have shown us (DEP-06, DisputeDereliction)
   (drain-disclosures node)))

(defun open-ledger (node &key reserves-id (genesis-block (height node)) (reserves 0) (collateral 0)
                         (ruleset lg:+current-ruleset+))
  "Genesis: LedgerOpen at sequence 0.  Returns the record."
  (let* ((id (op:compute-ledger-id (node-pubkey node) reserves-id genesis-block))
         (rec (make-record :id-hex (bytes->hex id) :ledger (lg:make-ledger) :owned-p t)))
    ;; The ledger these parameters name may exist already: we opened it, and lost the data dir.  A second
    ;; LedgerOpen says the same, but whatever we signed next would stand beside our sequence 1.  Take the
    ;; ledger the relays hold instead.
    (let ((held (ignore-errors
                 (let ((*cut-read* nil))
                   (find-if (lambda (u) (and (zerop (up:update-seq u)) (fr:update-opens-ledger-p u id)
                                             (same-party-p (up:update-operator-id u) (node-pubkey node))))
                            (ledger-updates-from-relays node (bytes->hex id) :from 0 :to 0))))))
      (when held
        (setf (gethash (record-id-hex rec) (node-ledgers node)) rec)
        (unless (node-member-ledger-hex node) (setf (node-member-ledger-hex node) (record-id-hex rec)))
        (accept-update node rec held)
        (read-own-ledger-back node rec)
        (log! node "ledger ~a exists on the relays under our key: taken back at seq ~a, not opened again"
              (subseq (record-id-hex rec) 0 8) (lg:ledger-sequence (record-ledger rec)))
        (save-record node rec)
        (return-from open-ledger rec)))
    (setf (gethash (record-id-hex rec) (node-ledgers node)) rec)
    (unless (node-member-ledger-hex node) (setf (node-member-ledger-hex node) (record-id-hex rec)))
    ;; opened here and now: there is nothing of it to read back
    (setf (gethash (record-id-hex rec) (or (gethash node *own-ledgers-read*)
                                            (setf (gethash node *own-ledgers-read*) (make-hash-table :test 'equal :synchronized t))))
          t)
    (commit-update node rec (new-update node rec (list :type :ledger-open :operator-id (node-pubkey node)
                                                       :reserves-id reserves-id :genesis-block genesis-block
                                                       :reserves-amount reserves :collateral-amount collateral
                                                       :protocol-version ruleset)))
    rec))

;;; ---------------------------------------------------------------------------
;;; Quorum formation (operator side)

(defun member-terms->plist (res)
  (list :min-fee-bps (w:jget res "min_fee_bps") :min-fee-fixed (w:jget res "min_fee_fixed")
        :max-fee-period (w:jget res "max_fee_period") :membership-until (w:jget res "membership_expires")))

(defparameter +consent-timeout+ 180
  "Seconds to wait for a member's consent.  A member catches its replica up to the operator's
   sequence from the relay before it answers; under soak load (relay p99 query 33 s) that outran
   60 s, every rotation of A failed on one member's silence for five hours, and the quorum expired
   (signet soak, 2026-11-07).")
(defparameter +consent-history-limit+ 40
  "How many updates of the history a consent request carries at most: the reference's nostr client
   drops any event over 70 KB, and it needs LedgerOpen; the rest is gap-filled from the relay.")
(defparameter +consent-history-chars+ 48000
  "How much base64 those updates may come to.  A count alone does not bound it: the updates of a vault
   of nine keys average 1.8 KB of base64, and 40 of them are past the 70 KB of the whole event.")

(defun consent-history (rec)
  "The prefix of REC's history a consent request carries, each update in base64, oldest first: at most
   +CONSENT-HISTORY-LIMIT+ of them and +CONSENT-HISTORY-CHARS+ characters, LedgerOpen always."
  (loop with sum = 0
        for u in (oldest-updates rec +consent-history-limit+)
        for b64 = (base64-encode (up:encode-update u))
        do (incf sum (length b64))
        while (or (null sent) (<= sum +consent-history-chars+))
        collect b64 into sent
        finally (return sent)))

(defun add-member (node rec member-pubkey &key member-ledger-id (membership-blocks 4320) ruleset (min-fee-bps 0) (min-fee-fixed 0) (max-fee-period 2016) dispute-response-blocks dormancy-blocks dormancy-notice-blocks within
                                            role succession-max)
  "Ask MEMBER-PUBKEY to join REC's quorum; on consent, stage them with QuorumAddMember.
   The request is addressed (tag l) to MEMBER-LEDGER-ID — the member's own ledger —
   as the reference does; its nodes only answer requests for ledgers they operate.
   WITHIN, when given, is called with the thunk that records the QuorumAddMember and decides whether
   it runs: a caller that stopped waiting for this consent drops it whole (ASK-CONSENTS)."
  (let* ((until (+ (known-height node) membership-blocks))
         (ruleset (or ruleset (let ((l (record-ledger rec)))   ; DEP-18 §operator policy, LG:PROPOSED-RULESET
                                (lg:proposed-ruleset (or (lg:ledger-active-ruleset l)
                                                         (and (null (lg:ledger-quorum-members l)) lg:+current-ruleset+))
                                                     (lg:member-declaration l member-pubkey)))))
         ;; Only a PREFIX of the history rides along.  At 46k updates the whole
         ;; of it is ~60 MB of base64 in one event — no relay carries that.  The
         ;; reference member insists on seeing LedgerOpen (it validates the
         ;; ledger id from it) and gap-fills the rest itself; ours catches up
         ;; from the relay to `ledger_sequence`.
         (params (w:json-object "operator_pubkey" (bytes->hex (writing-key node rec)) "operator_ledger_id" (record-id-hex rec)
                                "ledger_history" (coerce (consent-history rec) 'vector)
                                "ledger_sequence" (lg:ledger-sequence (record-ledger rec))
                                "chosen_ruleset" ruleset "min_fee_bps" min-fee-bps "min_fee_fixed" min-fee-fixed
                                "max_fee_period" max-fee-period "membership_until" until))
         (at (or member-ledger-id (record-id-hex rec)))
         (consent-ok (lambda (r)
                       ;; The reference signs Nostr events with a per-host delegate key, so
                       ;; the event pubkey says nothing; the consent signature does.
                       (let ((res (w:jget r "result")))
                         (and (w:jget r "success") res (w:jget res "consent_signature")
                              (ignore-errors
                               (schnorr:schnorr-verify (up:x-only member-pubkey)
                                                       (sha256 (cat (ascii->bytes "COLLATERAL_CONSENT") (writing-key node rec)   ; the key we asked as
                                                                    (ascii->bytes (record-id-hex rec))))
                                                       (hex->bytes (w:jget res "consent_signature"))))))))
         ;; What the member SAID, when that is no: an error signed by its key, or by one whose answer
         ;; carries its delegation (DEP-04 §Delegated responders).  Anyone can answer a request, whose
         ;; id is public; what nobody vouches for neither ends the wait nor speaks for the member.
         (said (lambda (r)
                 (let ((e (w:jget r "error")) (by (w:jget r "responder")))
                   (and (stringp e) (plusp (length e)) (stringp by)
                        (or (string-equal by (x-hex member-pubkey))
                            (delegation-names-p (w:jget r "delegation") (x-hex member-pubkey) at by))
                        e))))
         ;; A member validates (the reference imports and gap-fills) before it
         ;; answers: allow it well beyond a cosign round.
         (responses (send-request node at "consent_request" params :timeout +consent-timeout+
                                  :counts (lambda (r) (or (funcall consent-ok r) (funcall said r)))
                                  :extra-tags (list (list "p" (x-hex member-pubkey)))))
         (r (find-if consent-ok responses)))
    (unless r
      (let* ((said (some said responses))
             (who (subseq (bytes->hex member-pubkey) 0 8)))
        (cond ((null said) (fail "member ~a did not answer" who))
              ((search "do not operate" said) (fail "member ~a: ~a" who said))
              (t (error 'consent-refused :detail (format nil "member ~a refused: ~a" who said))))))
    (let* ((res (w:jget r "result"))
           (consent (hex->bytes (w:jget res "consent_signature"))))
      (flet ((record ()
               (append-operation node rec
                                 (%strip-nil-fields
                                  (list :type :quorum-add-member :quorum-member member-pubkey
                                        :role role :succession-max succession-max   ; DEP-23 §2
                                        :dormancy-blocks dormancy-blocks :dormancy-notice-blocks dormancy-notice-blocks
                                        :quorum-member-signature consent
                                        :member-ledger-id (or (w:jget res "member_ledger_id") member-ledger-id "")
                                        :min-fee-bps min-fee-bps :min-fee-fixed min-fee-fixed :max-fee-period max-fee-period
                                        :membership-until (w:jget res "membership_expires")
                                        :dispute-response-blocks dispute-response-blocks
                                        :member-response (let ((b (w:jget res "member_response"))) (and b (base64-decode b)))
                                        :member-signature (let ((h (w:jget res "member_signature"))) (and h (hex->bytes h))))))))
        (if within (funcall within #'record) (record))))))

(defun trim-staged (node rec)
  "DEP-11 §Rotating without a silent member: cut REC's staged (consenting) set to the quorum the
   operator seats (LG:SEAT-CONSENTING over the live consents), unstaging the rest, stale consents
   included, with QuorumRemoveMember.  Returns the number to be seated; fails with fewer than three."
  ;; Only a live consent counts: a member staged in an earlier, failed pass keeps its old
  ;; membership_until, and seating it bounds the new quorum's expiry by it, so the QuorumBegin is
  ;; born expired (signet soak, Nov 10: I and K resumed rotations to quorum_expiry 9441 at height
  ;; 10420, 105 times).  A consent counts when its commitment runs at least 72 blocks past the tip.
  (let* ((l (record-ledger rec)) (h (height node))
         (members (lg:ledger-next-quorum-members l))
         (staged (mapcar #'lg:member-pubkey members))
         (fresh (loop for m in members
                      for until = (lg:member-membership-until m)
                      when (or (null until) (> until (+ h 72))) collect (lg:member-pubkey m)))
         (seat (lg:seat-consenting (mapcar #'lg:member-pubkey (lg:ledger-quorum-members l)) fresh)))
    (unless seat (fail "only ~a members hold a live consent (a quorum needs 3)" (length fresh)))
    (dolist (m staged (length seat))
      (unless (member m seat :test #'equalp)
        (append-operation node rec (list :type :quorum-remove-member :quorum-member m
                                         :operator-signature (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0)))))))

(defun %strip-nil-fields (plist)
  (loop for (k v) on plist by #'cddr when v append (list k v)))

(defun staged-seats (staged)
  "DEP-23 §2: the staged keys by the role they were staged in, as (values members standbys)."
  (values (mapcar #'lg:member-pubkey (remove 1 staged :key #'lg:member-role))
          (mapcar #'lg:member-pubkey (remove 1 staged :key #'lg:member-role :test-not #'eql))))

(defun prepare-quorum (node rec &key ruleset (expiry-blocks 4320))
  "Build (and pin) the reserves output the next QuorumBegin will point at, so
   it can be funded on chain first.  Returns the reserves.  RULESET defaults to the reference
   operator policy (DEP-18 §operator policy, LG:PLANNED-RULESET)."
  (let* ((h (known-height node))
         (staged (lg:ledger-next-quorum-members (record-ledger rec)))
         (ruleset (or ruleset (lg:planned-ruleset (lg:ledger-active-ruleset (record-ledger rec)) (mapcar #'lg:member-supported-rulesets staged))))
         ;; DEP-05: quorum_expiry is the shortest member commitment.
         (expiry (lg:planned-quorum-expiry staged h expiry-blocks))
         (reserves (vault-of node (record-ledger rec) :operator (node-pubkey node) :members (staged-seats staged)
                             :standbys (nth-value 1 (staged-seats staged))
                             :ledger-hash (up:chain-hash (tip rec)) :quorum-expiry expiry :ruleset ruleset)))
    (when (null staged) (fail "no staged members"))
    ;; A member whose commitment has already lapsed would make the quorum born
    ;; expired (every value-moving op refused): say which, rather than pin it.
    (when (<= expiry h)
      (fail "quorum would be born expired: a member's commitment ends at ~a, height ~a" expiry h))
    (setf (record-pinned rec) (cons reserves expiry))
    reserves))

(defun rotation-file (node rec)
  (and (node-data-dir node)
       (merge-pathnames (format nil "rotation_~a.sexp" (subseq (record-id-hex rec) 0 16)) (node-data-dir node))))

(defun save-rotation (node rec plist)
  "Persist a broadcast rotation: the old vault is spent, and a restart before its
   QuorumBegin must still know where the reserves went."
  (setf (record-rotation rec) plist)
  (let ((f (rotation-file node rec)))
    (when f
      (ensure-directories-exist f)
      (with-open-file (out f :direction :output :if-exists :supersede)
        (with-standard-io-syntax (prin1 plist out))))))

(defun pending-rotation (node rec)
  (or (record-rotation rec)
      (let ((f (rotation-file node rec)))
        (when (and f (probe-file f))
          (setf (record-rotation rec) (with-open-file (in f) (with-standard-io-syntax (read in))))))))

(defun clear-rotation (node rec)
  (setf (record-rotation rec) nil)
  (let ((f (rotation-file node rec))) (when (and f (probe-file f)) (delete-file f))))

(defun has-quorum-begin-p (rec)
  "REC holds a vault its next QuorumBegin must rotate."
  (and (record-latest rec :quorum-begin) t))

(defun exit-settlement (ledger height cutoff)
  "DEP-20 §3: the due exits at HEIGHT under CUTOFF as (values extras entries exits-cost): EXTRAS the
   rotation's exit outputs ((spk . sats) ...), each less its own cost, ENTRIES the QuorumBegin's
   exit_outputs, EXITS-COST the sum of those costs (the part of the fee the exits pay)."
  (let ((due (lg:due-exits ledger height cutoff)) (f (lg:rotation-feerate ledger)))
    (values (loop for (nil . e) in due
                  collect (cons (getf e :exit-address)
                                (- (floor (getf e :amount) 1000) (lg:exit-cost (getf e :exit-address) f))))
            (loop for (nil . e) in due for i from 1 collect (list (getf e :deposit-id) (getf e :amount) i))
            (loop for (nil . e) in due sum (lg:exit-cost (getf e :exit-address) f)))))

(defun dormancy-settlement (ledger cutoff nexits)
  "DEP-20 §8.2: the spin-outs a rotating QuorumBegin at HEIGHT must pay, as (values extras entries
   cost): EXTRAS ((spk . sats) ...) after NEXITS exit outputs, ENTRIES the dormancy_outputs, COST
   the operator's (collateral's) share of the fee for them."
  (let ((spins (lg:dormancy-spin-outs ledger cutoff)))
    (values (loop for (nil bal spk) in spins collect (cons spk (floor bal 1000)))
            (loop for (id bal) in spins for j from 1 collect (list id bal (+ nexits j)))
            (* (length spins) (lg:dormancy-cost ledger)))))

(defun settlement (ledger height cutoff)
  "Every DEP-20 output a rotation at HEIGHT pays: (values extras exit-entries dormancy-entries
   exits-cost dormancy-cost migration premium), DORMANCY-COST including the migration output's
   own cost (a fee), MIGRATION (:entries :vout) or NIL, PREMIUM the sats the migration output
   carries beyond the deposits (not a fee); collateral pays the dormancy cost and the premium."
  (multiple-value-bind (ex ee ec) (exit-settlement ledger height cutoff)
    (multiple-value-bind (dx de dc) (dormancy-settlement ledger cutoff (length ee))
      (multiple-value-bind (mentries mspk msats) (lg:dormancy-migration ledger cutoff (length de) height)
        (if mentries
            (let ((premium-msat (or (getf (lg:ledger-dormancy-notice ledger) :premium) 0)))
              (values (append ex dx (list (cons mspk msats))) ee de ec
                      (+ dc (* (lg:rotation-feerate ledger) (+ 9 (length mspk))))
                      (list :entries mentries :vout (+ 1 (length ee) (length de)))
                      (floor premium-msat 1000)))
            (values (append ex dx) ee de ec dc nil 0))))))

(defun median-feerate (node height)
  "DEP-03 Reference feerate: m = floor((s3 + s4) / 2) over the block feerates of heights h-6..h-1,
   or NIL without a feerate source."
  (when (node-feerate-fn node)
    (let ((fs (loop for b from (- height 6) below height collect (funcall (node-feerate-fn node) b))))
      (unless (member nil fs)
        (let ((s (sort fs #'<))) (floor (+ (nth 2 s) (nth 3 s)) 2))))))

(defun feerate-bounds (m) (values (max 1 (floor m 2)) (max 2 (* 2 m))))

(defun splice-outpoint-bytes (txid vout) (cat txid (int->be vout 4)))

(defun p2tr-spk (xonly-internal root)
  "The Taproot output of XONLY-INTERNAL tweaked by ROOT (empty: key path only): (values spk parity)."
  (cl-consensus.taproot-script::taproot-output-spk-from-root xonly-internal root))

(defun splice-prevout (node txid vout &optional (owner (node-pubkey node)))
  "DEP-20 §4: a splice-in outpoint, confirmed to the policy depth and unspent: (values sats spk).
   A chain view that names no script is read as paying OWNER's key."
  (let ((info (and (node-chain-fn node) (funcall (node-chain-fn node) txid vout))))
    (unless info (fail "splice-in outpoint ~a:~a is spent or unknown" (bytes->hex txid) vout))
    (unless (>= (or (getf info :confirmations) 0) (deposit-depth node))
      (fail "not yet: the splice-in outpoint has ~a of ~a confirmations" (or (getf info :confirmations) 0) (deposit-depth node)))
    (values (getf info :value-sats)
            (or (getf info :spk) (p2tr-spk (up:x-only owner) (octets))))))

(defun rotation-collateral (ledger vault-sats fee-sats)
  "DEP-20 §3 Amounts: collateral bears all of FEE-SATS, the vault's part of the rotation fee (the fee
   less what the exits paid themselves), and whatever a higher rung of the last rotation took
   (DEP-03 §Fee ladder): it is what the vault holds past the reserves.  Reserves fall only by the
   exits paid out of them (DEP-05).  Negative when the vault no longer covers the reserves."
  (if (plusp (+ (lg:ledger-reserves-amount ledger) (lg:ledger-collateral-amount ledger)))
      (- (* 1000 (- vault-sats fee-sats)) (lg:ledger-reserves-amount ledger))
      0))

(defun rotation-collateral-bounds (ledger members c0 added-msats total-msats paid-msats)
  "The collateral a rotation into a vault of TOTAL-MSATS may declare: (values least most need).  C0 is
   ROTATION-COLLATERAL less what dormancy takes, ADDED-MSATS a splice-in (DEP-20 §4), PAID-MSATS the
   balances the rotation pays out.  NEED is the floor MEMBERS ask for (DEP-05); where the fee leaves
   collateral under it, reserves nobody is owed may make it up, so that an operator at its floor can
   still rotate."
  (let ((need (ceiling (* (lg::collateral-floor-bps members) total-msats) 10000))
        (spare (- total-msats (- (lg:total-obligations ledger) paid-msats))))
    (values c0 (max (+ c0 added-msats) (min need spare)) need)))

(defun settled-msats (ledger height cutoff)
  "The balances a rotation at CUTOFF pays out: its exits, its spin-outs and its migration."
  (multiple-value-bind (extras ee de ec dc mig) (settlement ledger height cutoff)
    (declare (ignore extras ec dc))
    (+ (reduce #'+ ee :key #'second) (reduce #'+ de :key #'second)
       (reduce #'+ (getf mig :entries) :key (lambda (e) (getf e :amount))))))

(defun rotate-vault (node rec &key ruleset (expiry-blocks 4320) (timeout 90) splice)
  "DEP-03 rotation, first step: plan the spend of the current vault into the reserves of the
   staged quorum with the chain's builder (CHAIN:ROTATION-RUNGS).  Nothing is signed yet: BEGIN-QUORUM
   records the QuorumBegin naming every rung, then gathers the members' signatures on the rungs
   (rotation_sign), assembles and broadcasts (DEP-03 Rotation ordering).  Returns (values txid
   new-vault-sats): rung 0 as it would be built on our current tip (BEGIN-QUORUM's answer is the
   one recorded)."
  (declare (ignore timeout))
  (unless (record-owned-p rec) (fail "not our ledger"))
  (unless (has-quorum-begin-p rec) (fail "no vault yet: the first QuorumBegin is funded, not rotated"))
  (let ((pending (pending-rotation node rec)))
    (when (and pending (getf pending :qb-seq)) (fail "a rotation is already recorded and awaits its signatures"))
    ;; Planned but never recorded (its begin-quorum fell short): nothing is signed yet, and its
    ;; exit cutoff ages out of the window a QuorumBegin may name, so plan again on this tip.
    (when pending (clear-rotation node rec)))
  (let* ((new (if (and (record-pinned rec)
                       (equalp (append (rs:reserves-members (car (record-pinned rec))) (rs:reserves-standbys (car (record-pinned rec))))
                               (multiple-value-call #'append (staged-seats (lg:ledger-next-quorum-members (record-ledger rec))))))
                  (car (record-pinned rec))       ; prepared already (prepare-quorum)
                  (prepare-quorum node rec :ruleset ruleset :expiry-blocks expiry-blocks)))
         (expiry (cdr (record-pinned rec))))
    (multiple-value-bind (cur txid vout sats) (named-reserves node rec)
      ;; A vault already spent (a removal's move, or another rotation) cannot be rotated: every
      ;; key refuses its rungs ("vault outpoint is spent") and the attempt repeats for good.
      ;; ADVERSARY :rotate-spent-vault — an operator that asks its quorum to record a rotation of
      ;; a vault already spent (red team).
      (when (and (vault-spent-p node txid vout) (not (getf (node-adversary node) :rotate-spent-vault)))
        (fail "the vault ~a:~a is already spent; not rotating" (bytes->hex txid) vout))
      (let* ((cutoff (height node))
             (exits-cost (nth-value 3 (settlement (record-ledger rec) (height node) cutoff)))
             (dorm-cost (nth-value 4 (settlement (record-ledger rec) (height node) cutoff)))
             (extras (settlement (record-ledger rec) (height node) cutoff))
             ;; DEP-20 §4: SPLICE is (txid vout) of a confirmed UTXO paying our key-path P2TR.
             (splice-in (when splice
                          (multiple-value-bind (ssats sspk) (splice-prevout node (first splice) (second splice))
                            (list (first splice) (second splice) ssats sspk))))
             ;; DEP-20 §8.3: a migration output at our own vault script is spent through the same leaf.
             (vault-splice (and splice-in (equalp (fourth splice-in) (rs:reserves-spk cur))))
             (plan (list :vault-txid (bytes->hex txid) :vault-vout vout :vault-sats sats
                         :voters (length (rs:reserves-voters cur)) :feerate (lg:rotation-feerate (record-ledger rec))
                         :new-vault-spk (bytes->hex (rs:reserves-spk new))
                         :extras (mapcar (lambda (e) (cons (bytes->hex (car e)) (cdr e))) extras)
                         :splice-in (and splice-in (list (bytes->hex (first splice-in)) (second splice-in) (third splice-in)
                                                         (bytes->hex (fourth splice-in))))
                         :splice-vault-p vault-splice
                         ;; DEP-03 §Fee ladder: a migration output's outpoint is named by txid, so one rung
                         :max-rungs (if (nth-value 5 (settlement (record-ledger rec) (height node) cutoff)) 1 (chain:max-rungs (node-chain node)))
                         :governing-seq (governing-quorum-begin-seq rec (lg:ledger-sequence (record-ledger rec)))))
             (tx (or (first (plan-ladder node plan (up:chain-hash (tip rec)) 0))
                     (fail "the rotation leaves the new vault below dust")))
             (new-sats (chain:vault-value (node-chain node) tx new)))
        (save-rotation node rec (list :plan plan :sats new-sats :vault-sats sats :cutoff cutoff
                                      :tx (unsigned-tx-hex node tx)    ; rung 0 as planned on this tip (inspection only)
                                      :fee (- (+ sats (if splice-in (third splice-in) 0)) (reduce #'+ extras :key #'cdr) new-sats exits-cost dorm-cost)
                                      :dormancy-cost dorm-cost
                                      :premium (nth-value 6 (settlement (record-ledger rec) (height node) cutoff))
                                      :splice (and splice-in (list (bytes->hex (first splice-in)) (second splice-in) (third splice-in)))
                                      :ledger-hash (bytes->hex (rs:reserves-ledger-hash new)) :expiry expiry
                                      :ruleset (rs:reserves-ruleset new)
                                      :members (mapcar #'bytes->hex (rs:reserves-members new))
                                      :standbys (mapcar #'bytes->hex (rs:reserves-standbys new))))
        (log! node "rotation of ~a planned: ~a sats into the next vault, spending ~a:~a; recording its QuorumBegin next"
              (subseq (record-id-hex rec) 0 8) new-sats (subseq (bytes->hex txid) 0 16) vout)
        (values (chain:tx-id (node-chain node) tx) new-sats)))))

(defun plan-ladder (node plan anchor collateral-msats)
  "DEP-03 §Fee ladder: the unsigned rungs ROTATE-VAULT's PLAN gives under ANCHOR (the chain hash
   the QuorumBegin extends) and COLLATERAL-MSATS (its collateral_amount)."
  (chain:rotation-rungs (node-chain node)
                        :vault-txid (hex->bytes (getf plan :vault-txid)) :vault-vout (getf plan :vault-vout)
                        :vault-sats (getf plan :vault-sats) :voters (getf plan :voters) :feerate (getf plan :feerate)
                        :new-vault-spk (hex->bytes (getf plan :new-vault-spk))
                        :extras (mapcar (lambda (e) (cons (hex->bytes (car e)) (cdr e))) (getf plan :extras))
                        :splice (let ((sp (getf plan :splice-in))) (and sp (list (hex->bytes (first sp)) (second sp) (third sp))))
                        :splice-vault-p (getf plan :splice-vault-p) :anchor anchor :collateral-msats collateral-msats
                        :max-rungs (or (getf plan :max-rungs) (chain:max-rungs (node-chain node)))))

(defun plan-prevouts (node plan cur)
  (let ((sp (getf plan :splice-in)))
    (chain:spent-outputs (node-chain node) cur (hex->bytes (getf plan :vault-txid)) (getf plan :vault-sats)
                         (and sp (list (hex->bytes (first sp)) (second sp) (third sp) (hex->bytes (fourth sp)))))))

;;; A round waits 30 s, and members answered 60-90 s after one (signet: deposits-rust's operators, for
;;; days).  Each round used to begin again from our own signature alone, so a member slower than the
;;; round was never counted.
(defun keep-rung-answer (node rung0 resp)
  "RESP answers a rotation_sign of ours, in its round or after it: the next count has it."
  (when (and (w:jget resp "success") (w:jget resp "result"))
    (sb-ext:with-locked-hash-table ((node-rung-answers node))
      (let ((l (gethash rung0 (node-rung-answers node))))
        (when (< (length l) 256) (setf (gethash rung0 (node-rung-answers node)) (cons (w:jget resp "result") l)))))))

(defun forget-rung-answers (node rung0)
  (remhash rung0 (node-rung-answers node))
  (sb-ext:with-locked-hash-table ((node-rung-requests node))
    (loop for id being the hash-keys of (node-rung-requests node) using (hash-value r)
          when (equal r rung0) collect id into ids
          finally (dolist (id ids) (remhash id (node-rung-requests node))))))

(defparameter *rung-sign-timeout* 90 "Seconds whoever gathers a move's rung signatures waits on the vault's keys.")

;;; BEGIN-QUORUM records a rotation's QuorumBegin and gathers its rung signatures; the watch
;;; (DRIVE-ROTATION-REBROADCAST, a timer of its own) resumes a rotation recorded and not yet
;;; signed.  A pass that fell while the call was still waiting on the keys saw just that, and asked
;;; them again: every key signed the ladder twice and the move was assembled and broadcast twice.
;;; A ledger is marked while a thread gathers its rotation's signatures, and has one gatherer.
(defun claim-rung-gathering (node rec)
  "Mark REC as ours to gather its rotation's rung signatures.  NIL when another thread is at it."
  (let ((table (node-rung-gathering node)) (id (record-id-hex rec)))
    (sb-ext:with-locked-hash-table (table)
      (unless (gethash id table) (setf (gethash id table) t)))))

(defmacro gathering-rungs ((node rec) &body body)
  "BODY, as the one gatherer of the rung signatures of REC's rotation.  Returns NIL, BODY not
   run, while another thread gathers them."
  (let ((n (gensym "NODE")) (r (gensym "REC")))
    `(let ((,n ,node) (,r ,rec))
       (when (claim-rung-gathering ,n ,r)
         (unwind-protect (progn ,@body)
           (remhash (record-id-hex ,r) (node-rung-gathering ,n)))))))

(defun sign-rotation-rungs (node rec qb-update &key (timeout *rung-sign-timeout*))
  "DEP-03 Rotation ordering, steps 3-4: QB-UPDATE (final, published) names the rungs of the
   pending rotation.  Gather the spent vault's signatures on every rung from its keys
   (rotation_sign, carrying QB-UPDATE: a member signs only rungs a final QuorumBegin names),
   assemble, verify, broadcast rung 0, publish every rung (Kind 9107) and keep them to
   rebroadcast and bump.  Returns rung 0's txid; signals when too few members sign (the
   rotation stays pending: DRIVE-ROTATION-REBROADCAST retries)."
  (let* ((r (or (pending-rotation node rec) (fail "no pending rotation")))
         (plan (getf r :plan))
         (c (node-chain node)) (ledger (record-ledger rec))
         (rungs (mapcar (lambda (h) (chain:parse-tx c (hex->bytes h))) (getf r :rungs)))
         (cur (or (spent-vault node rec (getf plan :governing-seq)) (fail "the spent vault's QuorumBegin is gone")))
         (prevouts (plan-prevouts node plan cur))
         (vault-splice (getf plan :splice-vault-p))
         (keys (rs:reserves-keys cur))
         (me (our-chain-key node ledger))
         ;; (chain-key sigs-per-rung splice-sigs-per-rung)
         (sigs (list (list me (mapcar (lambda (tx) (chain:sign-rung c tx 0 prevouts cur (chain-secret node))) rungs)
                           (and vault-splice (mapcar (lambda (tx) (chain:sign-rung c tx 1 prevouts cur (chain-secret node))) rungs)))))
         (need (rs:reserves-threshold cur))
         (rung0 (bytes->hex (chain:tx-id c (first rungs)))))
    (flet ((short () (max 0 (- need (count-if (lambda (s) (member (first s) keys :test #'equalp)) sigs))))
           (count-answers ()
             (dolist (res (reverse (gethash rung0 (node-rung-answers node))))
               (ignore-errors
                (let* ((res (if (stringp res) (w:parse-json res) res))
                       (pk (chain:chain-key c ledger (hex->bytes (w:jget res "signer"))))
                       (ss (mapcar #'hex->bytes (coerce (or (w:jget res "signatures") #()) 'list)))
                       (ss1 (mapcar #'hex->bytes (coerce (or (w:jget res "splice_signatures") #()) 'list))))
                  (when (and (member pk keys :test #'equalp) (not (assoc pk sigs :test #'equalp))
                             (= (length ss) (length rungs)) (every (lambda (tx sg) (chain:verify-rung c tx 0 prevouts cur pk sg)) rungs ss)
                             (or (not vault-splice)
                                 (and (= (length ss1) (length rungs)) (every (lambda (tx sg) (chain:verify-rung c tx 1 prevouts cur pk sg)) rungs ss1))))
                    (push (list pk ss ss1) sigs)))))))
      (count-answers)
      (when (plusp (short))
        (dolist (resp (send-request node (record-id-hex rec) "rotation_sign"
                                    (w:json-object "quorum_begin" (base64-encode (up:encode-update qb-update))
                                                   "unsigned_rungs" (coerce (getf r :rungs) 'vector)
                                                   "splice_in_outpoint" (let ((sp (getf plan :splice-in)))
                                                                          (and sp (format nil "~a:~a" (first sp) (second sp)))))
                                    :want (short) :timeout timeout :successes-only t
                                    :on-publish (lambda (id) (setf (gethash id (node-rung-requests node)) rung0))))
          (keep-rung-answer node rung0 resp))
        (count-answers)))
    (let ((have (remove-if-not (lambda (s) (member (first s) keys :test #'equalp)) sigs)))
      ;; DEP-23 §4 duty to sign: who signed is kept while the move waits (REPORT-REFUSALS)
      (note-rung-signers node rec qb-update (mapcar #'first have) (>= (length have) need))
      (when (< (length have) need)
        (fail "rotation: only ~a of ~a signatures on its rungs" (length have) need))
      (let* (;; the witness carries the threshold and no more: two answers can come in one read
             (have (last have need))
             (signed
              (loop for tx in rungs for i from 0
                    collect (let ((s (chain:assemble c tx 0 cur (mapcar (lambda (e) (cons (first e) (nth i (second e)))) have))))
                              (cond (vault-splice
                                     (chain:assemble c s 1 cur (mapcar (lambda (e) (cons (first e) (nth i (third e)))) have)))
                                    ;; a splice-in at our own key (the key path)
                                    ;; (DEP-20 §4: the witness the cosigners of the QuorumBegin verified)
                                    ((getf plan :splice-in)
                                     (chain:with-input-witness c s 1 (let ((w (nth i (getf r :splice-witnesses))))
                                                                       (if w
                                                                           (mapcar #'hex->bytes w)
                                                                           (list (key-path-signature node s 1 prevouts))))))
                                    (t s))))))
        (dolist (s signed)
          (unless (chain:verify-move c s prevouts) (fail "the assembled rotation does not verify")))
        (let ((bytes (chain:rung-bytes c signed))
              (txid0 (chain:tx-id c (first signed))))
          (note-rotation-rungs node txid0 bytes (up:update-block-height qb-update))
          (handler-case (broadcast-rung node txid0 0)
            (error (e) (log! node "rotation ~a broadcast failed: ~a" (subseq (bytes->hex txid0) 0 16) e)))
          (loop for b in bytes for i from 0
                do (bus:bus-publish (node-bus node) (w:rotation-tx-event (node-keypair node) (record-id-hex rec)
                                                                         (up:update-seq qb-update) (bytes->hex b) i)))
          (log! node "rotation of ~a broadcast after its QuorumBegin (seq ~a): ~a rungs signed by ~a"
                (subseq (record-id-hex rec) 0 8) (up:update-seq qb-update) (length signed) (length have))
          (clear-rotation node rec)
          (forget-rung-answers node rung0)
          txid0)))))

(defun begin-quorum (node rec &key funding-txid funding-vout amount-msats collateral-msats splice-collateral-msats
                                   ruleset (expiry-blocks 4320) (spending-txid funding-txid))
  "Promote the staged members: chain a QuorumBegin.  The first one points at the
   outpoint funding the reserves output prepared by PREPARE-QUORUM (or built now);
   every later one names the rungs of the rotation ROTATE-VAULT planned (DEP-03): built on
   the tip the QuorumBegin extends (their anchor), recorded, then signed and broadcast.  A
   vault is never replaced by a fresh one while the old lingers.  Returns (values update
   reserves rotation-txid), the last NIL for a first QuorumBegin or while the rungs await
   signatures."
  (let ((rotation (and (has-quorum-begin-p rec)
                       (or (pending-rotation node rec)
                           (fail "a rotation must spend the old vault: rotate-vault first")))))
    (when (and rotation (getf rotation :qb-seq))
      ;; recorded already; only its signatures are missing
      (let ((qu (record-update-at rec (getf rotation :qb-seq))))
        (return-from begin-quorum
          (values qu (record-reserves rec) (ignore-errors (gathering-rungs (node rec) (sign-rotation-rungs node rec qu)))))))
    (when rotation
      (let* ((new-msats (* 1000 (getf rotation :sats)))
             (ledger (record-ledger rec))
             (added (if (getf rotation :splice) (* 1000 (third (getf rotation :splice))) 0))
             (c0 (- (rotation-collateral ledger (getf rotation :vault-sats) (getf rotation :fee))
                    (* 1000 (+ (or (getf rotation :dormancy-cost) 0) (or (getf rotation :premium) 0)))))
             (coll (multiple-value-bind (least most need)
                       (rotation-collateral-bounds ledger (lg:ledger-next-quorum-members ledger) c0 added new-msats
                                                   (settled-msats ledger (height node) (getf rotation :cutoff)))
                     (declare (ignore least))
                     ;; DEP-20 §4: a splice's value goes to collateral unless told otherwise.
                     (let ((c (max (+ c0 (min added (or splice-collateral-msats added))) (min need most))))
                       (when (< c need)
                         (fail "collateral pays the rotation's fee, and ~a msat of it is below the members' floor of ~a: splice funds in"
                               c need))
                       c))))
        (setf funding-vout 0 amount-msats (- new-msats coll) collateral-msats coll)
        (unless (record-pinned rec)
          (setf (record-pinned rec)
                (cons (vault-of node ledger :operator (node-pubkey node) :members (mapcar #'hex->bytes (getf rotation :members))
                                :standbys (mapcar #'hex->bytes (getf rotation :standbys))
                                :ledger-hash (hex->bytes (getf rotation :ledger-hash)) :quorum-expiry (getf rotation :expiry)
                                :ruleset (getf rotation :ruleset))
                      (getf rotation :expiry)))))))
  (let* ((rotation (and (has-quorum-begin-p rec) (pending-rotation node rec)))
         (ledger (record-ledger rec))
         (staged (lg:ledger-next-quorum-members ledger))
         (members (staged-seats staged))
         (standbys (nth-value 1 (staged-seats staged)))
         (pinned (or (record-pinned rec) (progn (prepare-quorum node rec :ruleset ruleset :expiry-blocks expiry-blocks)
                                                 (record-pinned rec))))
         (reserves (car pinned)) (expiry (cdr pinned)))
    (unless (and (equalp (rs:reserves-members reserves) members) (equalp (rs:reserves-standbys reserves) standbys))
      (fail "staged members changed since the reserves were prepared; prepare again"))
    (flet ((build-op (anchor)
             ;; DEP-03: a rotation's rungs carry the chain hash the QuorumBegin extends, so they are
             ;; built here, on the tip, under the append lock.
             (let* ((rungs (and rotation
                                (or (plan-ladder node (getf rotation :plan) anchor collateral-msats)
                                    (fail "the rotation leaves the new vault below dust"))))
                    (txid (if rungs (chain:tx-id (node-chain node) (first rungs)) funding-txid))
                    (op (list :type :quorum-begin :reserves-id (rs:reserves-address reserves)
                              :spending-txid (if rungs txid spending-txid) :new-outpoint-txid txid :new-outpoint-vout funding-vout
                              :amount amount-msats :quorum-expiry expiry :ledger-hash (rs:reserves-ledger-hash reserves)
                              :quorum-members members :collateral-amount collateral-msats
                              ;; DEP-23 §2: parallel to the members and then the standbys
                              :quorum-member-ledger-ids (flet ((id-of (k) (lg:member-ledger-id (find k staged :key #'lg:member-pubkey :test #'equalp))))
                                                          (mapcar #'id-of (append members standbys)))
                              :protocol-version (rs:reserves-ruleset reserves)
                              :max-op-expiry-blocks *max-op-expiry-blocks*)))
               (when standbys (setf op (append op (list :quorum-standbys standbys))))
               (when rungs
                 (unless (= (chain:vault-value (node-chain node) (first rungs) reserves) (getf rotation :sats))
                   (fail "the rotation's new vault moved since it was planned; rotate-vault again"))
                 (setf (getf (record-rotation rec) :rungs) (mapcar (lambda (tx) (unsigned-tx-hex node tx)) rungs))
                 ;; DEP-20 §4: a splice-in at our own key is signed now, on every rung, and the
                 ;; witnesses ride in the request to cosign the record: a cosigner verifies them
                 ;; before it signs.  They are kept with the plan and are the ones we assemble with.
                 (let ((plan (getf rotation :plan)))
                   (setf (getf (record-rotation rec) :splice-witnesses)
                         (and (getf plan :splice-in) (not (getf plan :splice-vault-p))
                              (mapcar (lambda (w) (mapcar #'bytes->hex w))
                                      (own-splice-witnesses
                                       node rungs
                                       (plan-prevouts node plan (or (spent-vault node rec (getf plan :governing-seq))
                                                                    (fail "the spent vault's QuorumBegin is gone")))))))))
               (if (and rotation (getf rotation :cutoff))
                   (let ((entries (nth-value 1 (settlement ledger (height node) (getf rotation :cutoff))))
                         (dentries (nth-value 2 (settlement ledger (height node) (getf rotation :cutoff))))
                         (mig (nth-value 5 (settlement ledger (height node) (getf rotation :cutoff))))
                         (sp (getf rotation :splice)))
                     (append op (list :exit-cutoff-height (getf rotation :cutoff))
                             (let ((m (median-feerate node (height node)))) (when m (list :reference-feerate (max 2 m))))
                             (when entries (list :exit-outputs entries))
                             (when dentries (list :dormancy-outputs dentries))
                             (let ((cid (lg:consumed-notice-id ledger (getf rotation :cutoff))))
                               (when cid (list :consumed-notice cid)))
                             (when mig (list :migration-manifest (getf mig :entries)
                                             :migration-receiver (getf (lg:ledger-dormancy-notice ledger) :receiver)
                                             :migration-vout (getf mig :vout)))
                             (when sp (list :splice-in-outpoint (splice-outpoint-bytes (hex->bytes (first sp)) (second sp))
                                            :splice-in-amount (* 1000 (third sp))))
                             (when rungs (list :rotation-rungs (apply #'cat (mapcar (lambda (tx) (chain:tx-id (node-chain node) tx)) rungs))))))
                   op))))
      (let ((update (append-operation node rec nil :op-fn #'build-op)))
        (setf (record-reserves rec) reserves (record-pinned rec) nil)
        (if (null rotation)
            (values update reserves nil)
            (flet ((recorded ()
                     ;; Persisted before anyone signs: a restart resumes at the signatures.
                     (save-rotation node rec (append (list :qb-seq (up:update-seq update)) (record-rotation rec)))))
              (values update reserves
                      ;; marked before the watch can see it recorded: the gathering is ours
                      (or (gathering-rungs (node rec)
                            (recorded)
                            (handler-case (sign-rotation-rungs node rec update)
                              (error (c) (log! node "rotation of ~a recorded at seq ~a; its rungs await signatures: ~a"
                                               (subseq (record-id-hex rec) 0 8) (up:update-seq update) c)
                                nil)))
                          (progn (unless (getf (record-rotation rec) :qb-seq) (recorded)) nil)))))))))

(defun repeat-credit-refusal (rec o)
  "Member policy, never judged (a repeated outpoint is no rule break: ledgers were seeded with
   hundreds of credits naming one): NIL, or why we do not cosign O.  An OnchainCredit that names a
   funding address is the credit of a payment to an offer (DEP-10 §Completion), owed once; a second
   one for the same output and address, in the history we hold, is an operator crediting one
   payment twice.  A credit that names no address (the operator's own word, a seeded balance) is
   not looked at."
  (flet ((same (a b) (and (eq (op:operation-type a) :onchain-credit) (eq (op:operation-type b) :onchain-credit)
                          (equalp (op:field a :txid) (op:field b :txid)) (eql (op:field a :vout) (op:field b :vout))
                          (equal (op:field a :funding-address) (op:field b :funding-address)))))
    (let ((new (remove-if-not (lambda (l) (and (eq (op:operation-type l) :onchain-credit)
                                               (plusp (length (or (op:field l :funding-address) "")))))
                              (op:leaves o))))
      (when new
        (or (loop for (l . rest) on new when (some (lambda (m) (same l m)) rest)
                    return "refused: one payment credited twice in one update")
            (loop for u in (credit-updates rec)
                  when (and (let ((p (ignore-errors (op:update-op u))))
                              (and p (some (lambda (old) (some (lambda (l) (same l old)) new)) (op:leaves p)))))
                    return (format nil "refused: the payment this credits was credited at sequence ~a" (up:update-seq u))))))))

(defun credit-updates (rec)
  "Every update of REC's history that may credit an on-chain payment, newest first: what is credited once
   is so for good, where RECORD-HOT forgets it with the updates that leave memory (2026-12-16: a payment
   claimed again then was credited again, and its members cosigned it)."
  (append (record-updates-of rec :onchain-credit) (record-updates-of rec :batch)))

(defvar *require-chain-view* t
  "A member with no chain view, or one that cannot give an output's script, refuses to cosign a
   QuorumBegin over a vault it cannot see, or the credit of a payment it cannot.  NIL only for the offline gates whose nodes have no chain.")

(defvar *deposit-depth* nil "The offline gates': one depth for every node, whose chains are a few blocks long.  NIL: the network's.")

(defun deposit-depth (node)
  "DEP-10 §Depth: the confirmations a payment needs on NODE's network before we credit it, or cosign its
   credit.  The network's own, whatever CLD_MIN_CONFS asks of our other coins: the operator's deadline
   counts from this depth, and a node that waited longer would be late by its own choice."
  (or *deposit-depth* (fr::network-deposit-depth (node-network node))))

(defun paid-output (node txid vout)
  "Output VOUT of TXID (internal byte order) in our chain view, spent since or not:
   (values scriptPubKey sats confirmations), or NIL when we do not see it."
  (let ((info (and (node-chain-fn node) (funcall (node-chain-fn node) txid vout))))
    (if (getf info :spk)
        (values (getf info :spk) (getf info :value-sats) (or (getf info :confirmations) 0))
        (multiple-value-bind (tx confs) (and (node-tx-fn node) (funcall (node-tx-fn node) txid))
          (let ((out (and tx (nth vout (coerce (btx:tx-outputs tx) 'list)))))
            (when out (values (btx:txout-script out) (btx:txout-value out) (or confs 0))))))))

(defun credit-depth-refusal (node rec o)
  "DEP-10 §Depth, member policy and never judged (whether an update conforms cannot hang on how deep a
   chain was when someone looked): NIL, or why O, which credits REC's ledger with money from the chain,
   is not credited yet.  An OnchainCredit that names a funding address must name an output that pays it,
   worth what is credited or more, DEPOSIT-DEPTH deep; one that names none is the operator's own word
   and is not looked at (as REPEAT-CREDIT-REFUSAL).  A MigrationCredit of an accept its operator made
   (DEP-20 §8.3) needs the migration output as deep; one it took over with custody is owed whatever
   became of that output (DEP-06 §Residue), and one past the accept's expiry credits nothing."
  (let ((depth (deposit-depth node)))
    (flet ((why (txid vout spk msats what)
             (if (null (node-chain-fn node))
                 (and *require-chain-view* (format nil "not yet: no chain view to see ~a in" what))
                 (multiple-value-bind (paid sats confs) (paid-output node txid vout)
                   (cond ((null paid) (format nil "not yet: ~a, ~a:~a, is not in our chain view" what (txid-hex txid) vout))
                         ((not (equalp paid spk)) (format nil "refused: ~a:~a does not pay the address ~a names" (txid-hex txid) vout what))
                         ((< (* 1000 sats) msats) (format nil "refused: ~a:~a is ~a sats, less than ~a msat" (txid-hex txid) vout sats msats))
                         ((< confs depth) (format nil "not yet: ~a has ~a of ~a confirmations" what confs depth)))))))
      (loop for l in (op:leaves o)
            do (let ((r (case (op:operation-type l)
                          (:onchain-credit
                           (let ((address (or (op:field l :funding-address) "")))
                             (when (plusp (length address))
                               (why (op:field l :txid) (op:field l :vout) (ignore-errors (address-spk node address)) (op:field l :amount) "the payment"))))
                          (:migration-credit
                           (let* ((ledger (record-ledger rec)) (a (lg:ledger-dormancy-accept ledger)))
                             (when a
                               (multiple-value-bind (notice qb qu to-us)
                                   (lg:migration-evidence ledger (op:field l :source-notice-update) (op:field l :source-qb-update))
                                 ;; past the accept's expiry it credits nothing
                                 (when (and to-us (op:field qb :migration-vout) (< (up:update-block-height qu) (getf a :expires)))
                                   (why (op:field qb :new-outpoint-txid) (op:field qb :migration-vout) (getf a :spk)
                                        (* 1000 (floor (+ (reduce #'+ (op:field qb :migration-manifest) :key (lambda (e) (getf e :amount)))
                                                          (or (op:field notice :premium) 0))
                                                       1000))
                                        "the migration")))))))))
                 (when r (return r)))))))

(defun credit-onchain (node rec deposit-id amount-msats &key txid (vout 0) (funding-address "") direct)
  "An OnchainCredit on REC.  DIRECT: the operator's own word (the control socket), which must leave
   what it has promised alone; that room is read under the append lock, where the credit is built."
  (let ((op (list :type :onchain-credit :txid txid :vout vout :deposit-id deposit-id
                  :amount amount-msats :funding-address funding-address)))
    (if direct
        (append-operation node rec nil :op-fn (lambda (tip) (declare (ignore tip))
                                                (check-direct-credit-room node rec amount-msats)
                                                op))
        (append-operation node rec op))))

;;; ---------------------------------------------------------------------------
;;; Inbound: dispatch

(defun seen-before-p (node event)
  "T if this event id was handled already; remembers the last 5000 ids."
  (let ((id (ev:event-id event)))
    (bt:with-lock-held ((node-lock node))
      (if (gethash id (node-seen node))
          t
          (progn (setf (gethash id (node-seen node)) t)
                 (push id (node-seen-order node))
                 (when (> (length (node-seen-order node)) 5000)
                   (remhash (car (last (node-seen-order node))) (node-seen node))
                   (setf (node-seen-order node) (butlast (node-seen-order node))))
                 nil)))))

(defun handle-event (node event)
  (when (and (/= (ev:event-kind event) w:+kind-response+) (seen-before-p node event))
    (return-from handle-event nil))
  (handler-case
      (case (ev:event-kind event)
        (#.w:+kind-response+ (handle-response node event))
        (#.w:+kind-request+ (unless (string= (ev:event-pubkey event) (k:public-hex (node-keypair node)))
                              (handle-request node event)))
        (#.w:+kind-update+ (unless (string= (ev:event-pubkey event) (k:public-hex (node-keypair node)))
                             (handle-update node event)))
        (#.w:+kind-fraud-proof+ (handle-fraud node event))
        (#.w:+kind-rotation-tx+ (handle-rotation-tx node event))
        (#.w:+kind-spend-challenge+ (handle-spend-challenge node event))
        (#.w:+kind-challenge-answer+ (handle-challenge-answer node event)))
    (error (e) (log! node "event ~a (kind ~a from ~a): ~a" (subseq (ev:event-id event) 0 8) (ev:event-kind event) (subseq (ev:event-pubkey event) 0 8) e))))

(defun handle-response (node event)
  (let ((wt (gethash (w:event-request-id event) (node-pending node))))
    (unless wt
      ;; An answer to a cosign request after its round's deadline: kept for the retry.
      (let ((data (gethash (w:event-request-id event) (node-late-cosign-requests node))))
        ;; Off the reader thread when there is one: taking a cosignature may fetch its signer's
        ;; ledger, and a fetch on the thread that delivers the relay's answers gets none.
        (when data
          (let ((response (w:parse-json (ev:event-content event))))
            (if (node-worker node)
                (enqueue node (lambda () (keep-late-cosignature node data response)))
                (keep-late-cosignature node data response)))))
      ;; and one to a rotation_sign after its round: the next count has it (KEEP-RUNG-ANSWER)
      (let ((rung0 (gethash (w:event-request-id event) (node-rung-requests node))))
        (when rung0 (keep-rung-answer node rung0 (w:parse-json (ev:event-content event)))))
      (return-from handle-response nil))
    (progn
      (bt:with-lock-held ((waiter-lock wt))
        ;; relays redeliver: one response per event id
        (when (member (ev:event-id event) (waiter-ids wt) :test #'string=) (return-from handle-response nil))
        (push (ev:event-id event) (waiter-ids wt))
        (push (w:parse-json (ev:event-content event)) (waiter-responses wt))
        ;; carry the responder's pubkey alongside
        (setf (gethash "responder" (car (waiter-responses wt))) (ev:event-pubkey event))
        (bt:condition-notify (waiter-cv wt))))))

;;; Who may ask us for what (DEP-04 §Who may ask; docs/ADVERSARIAL.md §Who may ask says why).
;;; HANDLE-REQUEST reads this table before anything answers, an action that is not in it is refused,
;;; and a gate (inspect/request-auth-test.lisp) compares it with the dispatch below, so a new action
;;; has to say here who may call it.  Nothing here acts on the operator's own word: credit, quorum and
;;; vault commands are the control socket's (src/daemon.lisp), on the loopback interface.

(defparameter +request-rules+
  ;; caller:
  ;;   :ledger-operator  the operator of the ledger named: its key, or one its key attests (v/va)
  ;;   :updates-operator the same, of the replica (or fork) the handler picks (HANDLE-COSIGN checks it)
  ;;   :depositor        anyone; the operation inside carries the deposit's authorisation
  ;;   :evidence         anyone; we sign only what we rebuild, or act only on what proves itself
  ;;   :anyone           anyone, by design
  ;;   :adversary        nobody: answered only under a red-team switch
  ;; about:
  ;;   :operated  a ledger we operate      :any  the handler judges from what it holds
  ;;   :addressed only when the p tag is ours
  '(("cosign_update"         :updates-operator :any)
    ("cosign_offer"          :ledger-operator :any)
    ("cosign_invoice"        :ledger-operator :any)
    ("consent_request"       :evidence        :any)
    ("rotation_sign"         :evidence        :any)
    ("theft_sign"            :adversary       :any)
    ("ledger_history"        :anyone          :any)
    ("transfer_lock"         :depositor       :operated)
    ("transfer_complete"     :depositor       :operated)
    ("exit_request"          :depositor       :operated)
    ("exit_cancel"           :depositor       :operated)
    ("pay_invoice"           :depositor       :operated)
    ("deposit_open"          :anyone          :operated)
    ("make_offer"            :anyone          :operated)
    ("complete_offer"        :anyone          :operated)
    ("make_invoice"          :anyone          :operated)
    ("balance_query"         :anyone          :operated)
    ("delivery_embed"        :anyone          :operated)
    ("request_route"         :anyone          :addressed)))

(defun request-rule (action) (rest (assoc action +request-rules+ :test #'equal)))

(defun register-action (node action fn)
  "Let a role layered on the node (a courier) answer ACTION, which the table must already allow."
  (unless (eq (second (request-rule action)) :addressed)
    (error "~a is not an addressed action of +REQUEST-RULES+: say there who may ask for it" action))
  (setf (gethash action (extra-actions node)) fn))

(defun speaks-for-p (operator33 sender-hex &optional account sig)
  "Whether a request SENDER-HEX sent, carrying ACCOUNT and SIG (its v and va tags), is OPERATOR33's:
   sent by its key, or by one its key attests (DEP-04 §Subkeys: BIP-340 over
   SHA256(\"nostr301:\" || sender))."
  (let ((x (bytes->hex (up:x-only operator33))))
    (or (equal sender-hex x)
        (and (equal account x) (stringp sig) (= (length sig) 128)
             (ignore-errors (schnorr:schnorr-verify (up:x-only operator33)
                                                    (sha256 (ascii->bytes (concatenate 'string "nostr301:" sender-hex)))
                                                    (hex->bytes sig)))
             t))))

(defun not-the-operators (rec event action)
  "Why EVENT, asking for ACTION, is not the word of REC's operator; NIL when it is."
  (unless (let ((op (lg:ledger-operator-key (record-ledger rec))))   ; NIL: a vacant seat (DEP-23 §5)
            (and op (speaks-for-p op (ev:event-pubkey event) (ev:first-tag-value event "v") (ev:first-tag-value event "va"))))
    (format nil "~a is for this ledger's operator, not ~a" action (subseq (ev:event-pubkey event) 0 8))))

(defun vault-key-asking (rec event)
  "DEP-23 §4: the key of REC's vault whose word EVENT is, or NIL.  A QuorumRemoval and an OperatorSeat
   are a vault key's to record, so it is a vault key that asks for their cosignatures."
  (let ((l (record-ledger rec)))
    (and (lg:one-vault-p l)
         (find-if (lambda (k) (speaks-for-p k (ev:event-pubkey event) (ev:first-tag-value event "v") (ev:first-tag-value event "va")))
                  (lg:vault-keys l)))))

(defun request-refusal (node event action params)
  "Why EVENT may not ask for ACTION, or NIL.  Second value: T when we do not answer at all."
  (destructuring-bind (&optional caller about) (request-rule action)
    (let ((rec (find-record node (w:event-ledger-id event))))
      (case about
        (:operated (unless (and rec (record-owned-p rec)) (return-from request-refusal (values "not our ledger" t))))
        (:addressed (unless (and (ev:first-tag-value event "p") (gethash action (extra-actions node)))
                      (return-from request-refusal (values "not addressed to us" t)))))
      (ecase caller
        ((nil) (values (format nil "unknown action ~a" action) (not (and rec (record-owned-p rec)))))
        (:adversary (unless (getf (node-adversary node) :theft-sign) (values "refused" t)))
        ;; DEP-10: our signature on an offer or an invoice is evidence of the operator's debt.  Given
        ;; to anyone, it lets them make the operator owe, or a wallet pay, an address of their own.
        (:ledger-operator
         (cond ((or (null rec) (record-owned-p rec)) (values "not a ledger we cosign" t))
               ((not-the-operators rec event action))
               ((let ((named (w:jget params "operator_id")))
                  (and named (not (equalp named (bytes->hex (lg:ledger-operator-key (record-ledger rec)))))))
                "not this ledger's operator")))
        ((:updates-operator :depositor :evidence :anyone) nil)))))

(defun handle-request (node event)
  ;; Addressed requests (a "p" tag) for someone else are not ours: the reference
  ;; CLI talks to its own daemon this way, encrypted, over the same relay.
  (let ((to (ev:first-tag-value event "p")))
    (when (and to (string/= to (k:public-hex (node-keypair node))))
      (return-from handle-request nil)))
  ;; ADVERSARY :mute — a member that answers nothing at all (no cosign, no rotation_sign):
  ;; a watcher that only replicates.
  (when (getf (node-adversary node) :mute) (return-from handle-request nil))
  ;; The l tag names a ledger by its id as BYTES->HEX writes it, or it names none (CANONICAL-HEX-P): a replica
  ;; is found, kept and remembered by that text, and one spelled otherwise was a second ledger to every table.
  (let ((l (w:event-ledger-id event)))
    (when (and l (not (canonical-hex-p l 32))) (return-from handle-request nil)))
  (let ((action (w:event-action event)) (params (w:parse-json (ev:event-content event))))
    (multiple-value-bind (why silent) (request-refusal node event action params)
      (when why
        (cond
              ((not silent)
               (log! node "refused ~a from ~a: ~a" action (subseq (ev:event-pubkey event) 0 8) why)
               (respond node event nil :error why)))
        (return-from handle-request nil)))
    (dispatch-request node event action params)))

(defun dispatch-request (node event action params)
  "Answer ACTION, which REQUEST-REFUSAL let through."
  (cond ((string= action "cosign_update") (handle-cosign node event params))
        ((string= action "theft_sign") (handle-theft-sign node event params))
        ((string= action "rotation_sign") (handle-rotation-sign node event params))
        ((string= action "cosign_offer") (handle-cosign-offer node event params))
        ((string= action "consent_request") (handle-consent node event params))
        ((string= action "cosign_invoice") (handle-cosign-invoice node event params))
        ((string= action "ledger_history") (handle-ledger-history node event params))
        ((string= action "request_route") (funcall (gethash action (extra-actions node)) event params))
        (t (handle-wallet-request node (find-record node (w:event-ledger-id event)) event action params))))

;;; ---------------------------------------------------------------------------
;;; Inbound: another operator's published update (we replicate ledgers we cosign)

(defun lagging-p (node id-hex)
  "Fault switch :lag-replica (a ledger id prefix): our replica of that ledger applies nothing, as a
   replica under backpressure that keeps missing updates (red team: a lagging honest watcher)."
  (let ((p (getf (node-adversary node) :lag-replica)))
    (and (stringp p) (plusp (length p)) (<= (length p) (length id-hex)) (string= p id-hex :end2 (length p)))))

(defun restored-in (node id-hex update)
  "UPDATE with its header keys in the forms NODE's own record of ID-HEX seats them in (RESTORED-UPDATE, HELD-SEATS;
   anyone else's even): what every update that enters a node singly goes through, as a relay read goes through
   ONE-PER-UPDATE.  A relay that delivered the parity copy of a member's DisputeArmed in place of the update left the
   node with no arm of that member's (its signer was no quorum member, byte for byte), and one that delivered the
   copy of the operator's update left its replica behind, cosigning nothing (the twin bus, review 2026-12-23)."
  (let ((seats (held-seats node id-hex)))
    ;; a ledger we hold no record of names nobody here: left as it came, for the whole read that judges it
    ;; one update is a part of a ledger: a signer our record does not seat (a custodian since replaced, an armer
    ;; from outside the quorum) keeps the form it is written in
    (if seats (restored-update update (key-forms '() seats) :unnamed :as-given) update)))
(defun vault-record-p (rec update)
  "DEP-23 §4: UPDATE is a record REC's ledger takes from a key of its vault, not from its operator:
   a QuorumRemoval or an OperatorSeat."
  (let ((l (record-ledger rec)))
    (and (not (record-fork-p rec)) (lg:one-vault-p l)
         (member (ignore-errors (%op-type update)) '(:quorum-removal :operator-seat))
         (member (up:update-operator-id update) (lg:vault-keys l) :test #'same-party-p)
         t)))

(defun settle-ownership (node rec)
  "After a record of REC's one-vault ledger: we operate it exactly when its operator's key is ours
   (a removal vacates the seat, an OperatorSeat fills it)."
  (unless (record-fork-p rec)
    (setf (record-owned-p rec) (and (same-party-p (lg:ledger-operator-key (record-ledger rec)) (node-pubkey node)) t))))

(defun accused-operator-update-p (node rec update)
  "UPDATE is signed by the operator of REC, a one-vault ledger we follow and hold a proof against
   (DEP-23 §4), or is the vault record of its that we set aside (SET-ASIDE-P): it is not applied.  It
   is kept beside the ledger, as evidence."
  (when (and (not (record-owned-p rec)) (not (record-fork-p rec)) (record-ledger rec) (lg:one-vault-p (record-ledger rec))
             (same-party-p (up:update-operator-id update) (lg:ledger-operator-key (record-ledger rec)))
             (or (holds-proof-against-operator-p node rec) (set-aside-p node rec update)))
    (keep-beside node rec (list update))
    t))

(defun standing-removal-p (node rec update)
  "UPDATE is a QuorumRemoval at or below REC's tip that is not the update we hold there, extends
   the one we hold before it, and is valid on the ledger as it stood then: recorded by a key of
   that vault, cosigned by its threshold, conforming.  Never across a record that made a vault or
   seated an operator (DEP-06 §Acting on a proof); one whose move never took effect made none
   (UNSENT-FROM)."
  (let ((seq (up:update-seq update)) (tip (lg:ledger-sequence (record-ledger rec))))
    (and (eq (ignore-errors (%op-type update)) :quorum-removal)
         (<= 1 seq tip) (not (record-fork-p rec)) (not (record-fork-base rec))
         (let ((ours (record-update-at rec seq)) (before (record-update-at rec (1- seq))))
           (and ours before
                (not (equalp (up:chain-hash ours) (up:chain-hash update)))
                (equalp (up:update-prev-hash update) (up:chain-hash before))
                (let ((crossed (loop for s from seq to tip for type = (ignore-errors (op:update-type (record-update-at rec s)))
                                     when (member type '(:quorum-begin :quorum-removal :operator-seat)) collect (cons s type))))
                  (or (null crossed)
                      (and (not (find :operator-seat crossed :key #'cdr))
                           (let ((unsent (unsent-from node rec update))) (and unsent (<= unsent (car (first crossed))))))))
                (handler-case
                    (let ((prefix (ledger-at rec (1- seq))) (o (op:update-op update)))
                      (and (up:authentic-p update)
                           (member (up:update-operator-id update) (lg:vault-keys prefix) :test #'same-party-p)
                           (multiple-value-bind (required signers allowed)
                               (lg:cosign-requirement prefix o (up:update-block-height update))
                             (and allowed
                                  (or (not (plusp required))
                                      (up:verify-cosignatures update :quorum (mapcar #'lg:member-pubkey signers) :threshold required))))
                           (null (up:header-violation before update (lg:signed-header-applies-p prefix update)))
                           (null (cf:violation prefix o (up:update-block-height update)))
                           (progn (lg:apply-update prefix update) t)))
                  (error (c)
                    (log! node "a removal on ~a at seq ~a, below our tip, does not stand: ~a" (subseq (record-id-hex rec) 0 8) seq c)
                    nil)))))))

(defun seek-standing-removal (node rec)
  "Our copy of REC may run along a branch the vault left: a removal recorded below our tip while
   we were away, which a catch-up, reading only past the tip, never meets.  Read the relays from
   the last record that made the vault or seated the operator to our tip, once per tip, and take a
   removal that stands.  Returns true when one was taken."
  (let* ((id (record-id-hex rec)) (tip (lg:ledger-sequence (record-ledger rec))))
    (unless (or (record-fork-p rec) (record-fork-base rec) (lagging-p node id) (eql (gethash id (node-sought node)) tip))
      (setf (gethash id (node-sought node)) tip)
      (let* ((floor (record-floor node rec))
             (updates (and (< floor tip)
                           (handler-case (ledger-updates-from-relays node id :from (1+ floor) :to tip)
                             (error (e) (log! node "looking below our tip on ~a: fetch failed: ~a" (subseq id 0 8) e) '())))))
        (dolist (u updates)
          (when (and (eq (ignore-errors (%op-type u)) :quorum-removal) (standing-removal-p node rec u))
            (log! node "ledger ~a: a removal stands at seq ~a, below our tip ~a" (subseq id 0 8) (up:update-seq u) tip)
            (take-vault-record node rec u)
            (return (let ((ours (ignore-errors (record-update-at rec (up:update-seq u)))))
                      (and ours (equalp (up:chain-hash ours) (up:chain-hash u)))))))))))

(defun take-vault-record (node rec update)
  "A record by a vault key, published: onto our replica, or (we operate the ledger) onto our own
   chain, between two appends of ours."
  ;; §8.1: the next round's seat extends the ledger from before a first rotation that was never sent
  (when (eq (ignore-errors (%op-type update)) :operator-seat) (follow-succession node rec))
  (flet ((take ()
           ;; §5: a removal that extends an update below our tip, signed by the vault as it stood
           ;; there, is the ledger's: what we hold past that update is not (ours too, if we are the
           ;; operator it removes)
           (cond ((standing-removal-p node rec update)
                  (check-removal-proofs node rec (op:update-op update) :unknown-ok t :standing t :height (up:update-block-height update))
                  (step-record-back node rec (1- (up:update-seq update))))
                 ;; ...or one that extends a branch of the operator's we did not take (an
                 ;; equivocation's standing one), which the relays hold cosigned link by link
                 ((and fr:*cosignatures-decide* (eq (%op-type update) :quorum-removal) (not (record-owned-p rec))
                       (not (chains-on-p rec update)))
                  (adopt-removal-anchor node rec update)))
           (let ((next (1+ (lg:ledger-sequence (record-ledger rec)))))
             (when (and (> (up:update-seq update) next) (not (record-owned-p rec))) (catch-up node rec))
             (cond ((> (up:update-seq update) (1+ (lg:ledger-sequence (record-ledger rec))))
                    (unless (record-owned-p rec) (hold-early node rec update)))
                   (t (when (eq (%op-type update) :quorum-removal)
                        ;; §5: a replica takes no removal whose proof it can judge and finds false
                        (check-removal-proofs node rec (op:update-op update) :unknown-ok t
                                                                              :standing (not (fr:record-draft-p (record-ledger rec) update))
                                                                              :height (up:update-block-height update)))
                      (accept-update node rec update) (settle-ownership node rec))))))
    (if (record-owned-p rec)
        (with-appends (rec) (take))
        (take))))

(defun handle-update (node event)
  (let* ((update (w:event->update event))
         (id (bytes->hex (up:update-ledger-id update)))
         (update (restored-in node id update))
         (rec (and (not (lagging-p node id)) (find-record node id)))
         (signer (up:update-operator-id update)))
    ;; Before anything else is spent on it, a relay fetch above all: anyone can publish this.
    (when (and rec (not (up:authentic-p update)))
      (log! node "ignored an update on ~a at seq ~a that its author did not sign" (subseq id 0 8) (up:update-seq update))
      (return-from handle-update nil))
    (when rec
      (cond
        ;; DEP-23: a record by a key of the vault (ours we applied when we recorded it).
        ((vault-record-p rec update)
         (unless (same-party-p signer (node-pubkey node))
           (take-vault-record node rec update)
           ;; not ours afterwards: it follows something we do not hold
           (unless (let ((ours (ignore-errors (record-update-at rec (up:update-seq update)))))
                     (and ours (equalp (up:chain-hash ours) (up:chain-hash update))))
             (when (seek-standing-removal node rec) (take-vault-record node rec update)))))
        ;; DEP-23 §4: we hold a proof against this operator; nothing more of its own is the ledger's
        ((accused-operator-update-p node rec update) nil)
        ;; A key of the vault signs as the operator and our copy seats another: a removal and a
        ;; seat we never saw.  Find them, then judge this one again.
        ((and (not (record-fork-p rec)) (record-ledger rec) (lg:one-vault-p (record-ledger rec))
              (not (same-party-p signer (lg:ledger-operator-key (record-ledger rec))))
              (not (same-party-p signer (node-pubkey node)))
              (member signer (lg:vault-keys (record-ledger rec)) :test #'same-party-p)
              (seek-standing-removal node rec))
         (unless (record-owned-p rec) (catch-up node rec))
         nil)
        ;; The operator's own chain.
        ((and (not (record-owned-p rec)) (equalp signer (lg:ledger-operator-key (record-ledger rec))))
         (let ((ledger (record-ledger rec)))
           (when (> (up:update-seq update) (1+ (lg:ledger-sequence ledger))) (operator-resumes node rec (up:update-block-height update)))
           (cond
             ;; DEP-02 §Sequence: chained onto our tip but numbered past tip+1 is a skip, a
             ;; NonConformingUpdate provable on sight, not a gap to backfill.
             ((and (not (record-fork-p rec))
                   (> (up:update-seq update) (1+ (lg:ledger-sequence ledger)))
                   (equalp (up:update-prev-hash update) (lg:ledger-chain-tip ledger)))
              (report-non-conforming node rec update
                                     (format nil "sequence skip: ~a follows ~a" (up:update-seq update) (lg:ledger-sequence ledger))))
             (t
              (when (and (not (record-fork-p rec)) (> (up:update-seq update) (1+ (lg:ledger-sequence ledger))))
                (catch-up node rec))
              (if (and (not (record-fork-p rec)) (> (up:update-seq update) (1+ (lg:ledger-sequence ledger))))
                  (hold-early node rec update)
                  (accept-update node rec update))))))
        ;; FAULT :blind-relay: we follow the operator's chain but read none of the dispute's
        ;; updates, on the live subscription either (regtest 1121-next4c).
        ((relay-blind-p node id) nil)))))

;;; DEP-03 "The dispute": a disputant's counted DisputeEnter is a function of the SET of its
;;; updates, never of their order (two honest nodes receive them in different orders).


(defun accept-update (node rec update)
  "Validate an operator's update against our replica and apply it, one writer at a time."
  (with-replica-writer (rec)
    (let ((r (%accept-update node rec update)))
      (when (eq r :applied) (apply-early node rec))
      r)))

(defun serves-p (node rec)
  "We cosign REC's ledger: a member of its quorum, or (DEP-23) any key of its vault."
  (let ((l (record-ledger rec)))
    (and (member (node-pubkey node)
                 (if (lg:one-vault-p l) (lg:vault-keys l) (mapcar #'lg:member-pubkey (lg:ledger-quorum-members l)))
                 :test #'equalp)
         t)))

(defun report-conflict (node rec update)
  "Same sequence, different content, both signed by the operator: equivocation, whether UPDATE's
   rival is the one we applied or another we hold and could not apply (HOLD-EARLY)."
  (when (and (not (record-fork-p rec))            ; a fork's is not the operator's
             (serves-p node rec))
    (let* ((seq (up:update-seq update))
           (applied (and (<= seq (lg:ledger-sequence (record-ledger rec))) (record-update-at rec seq)))
           ;; By what the operator signed, not CONTENT-HASH, which also covers each cosignature's
           ;; member_ledger_hash: anyone can alter that in a copy of an honest update.
           (ours (find-if (lambda (u) (and (= (up:update-seq u) seq)
                                           (not (equalp (up:operator-digest u) (up:operator-digest update)))
                                           (fr:equivocation-pair-p u update)))
                          (append (and applied (list applied)) (gethash (record-id-hex rec) (node-early node))))))
      (when ours
        ;; ...and only if both follow this ledger's chain.  ledger_id is unsigned and
        ;; the operator signs its other ledgers with the same key: one of their
        ;; updates, relabelled with this ledger's id, is not an equivocation.
        (if (let ((bound (if (record-fork-base rec) (fr:bound-hashes (record-history rec)) (record-by-hash (ensure-indexed rec)))))
              ;; our chain-hash index is exactly BOUND-HASHES of the history
              (and (fr:update-binds-to-ledger-p update (up:update-ledger-id ours) bound)
                   (fr:update-binds-to-ledger-p ours (up:update-ledger-id ours) bound)))
            (progn (log! node "EQUIVOCATION on ~a at seq ~a" (subseq (record-id-hex rec) 0 8) seq)
                   (broadcast-fraud node (fr:make-equivocation-proof (up:update-operator-id update) (up:update-ledger-id update) ours update)))
            (log! node "ignored an update on ~a at seq ~a that is not on its chain (another ledger's, relabelled?)"
                  (subseq (record-id-hex rec) 0 8) seq))))))

(defun cosigned-p (ledger op update)
  "Whether UPDATE, of the operation OP on LEDGER as it stands before it, carries the cosignatures its
   tier asks of the quorum in force, and none by anyone else, also when none is needed (DEP-05 §\"Only
   the quorum's\").  Else (values NIL why), :UNCOSIGNABLE when no threshold allows the operation there.
   Mirrors deposits-rust's acceptance::cosigned; vector update_acceptance.json."
  (multiple-value-bind (required signers allowed)
      (lg:cosign-requirement ledger op (up:update-block-height update))
    (cond ((not allowed) (values nil :uncosignable))
          ((and (zerop required) (null (up:update-cosignatures update))) t)
          (t (up:verify-cosignatures update :quorum (mapcar #'lg:member-pubkey signers) :threshold required)))))

(defun may-write-p (ledger op by)
  "Whether the key BY may write the operation OP as the next update of LEDGER: a QuorumRemoval or an
   OperatorSeat any key of its vault (DEP-23 §4), a LedgerOpen the operator it names, every other update,
   a DisputeEnter among them (DEP-23 §5), the ledger's operator; each by party.  As deposits-rust's
   acceptance::authored; vector own_dispute_enter.json."
  (let ((type (op:operation-type op)))
    (cond ((eq type :ledger-open) (same-party-p by (op:field op :operator-id)))
          ((member type '(:quorum-removal :operator-seat))
           (and (lg:one-vault-p ledger) (member by (lg:vault-keys ledger) :test #'same-party-p) t))
          (t (same-party-p by (lg:ledger-operator-key ledger))))))

(defun %accept-update (node rec update)
  (let ((ledger (record-ledger rec)) (op (op:decode-operation (up:update-message update))))
    (unless (up:authentic-p update) (fail "bad operator signature or cosignature at seq ~a" (up:update-seq update)))
    (when (and (not (record-fork-p rec)) (set-aside-p node rec update))
      (fail "seq ~a: the vault it names was never made, and we set it aside" (up:update-seq update)))
    (when (and (record-fork-p rec) (not (same-party-p (up:update-operator-id update) (record-fork-operator rec))))
      (fail "fork update not signed by the fork's operator"))
    (when (<= (up:update-seq update) (lg:ledger-sequence ledger))
      (report-conflict node rec update)
      (return-from %accept-update :echo))
    ;; whoever brings it: the history sent with a request came here unasked (2026-12-30)
    (unless (or (record-fork-p rec) (may-write-p ledger op (up:update-operator-id update)))
      (fail "seq ~a: not by who may write it" (up:update-seq update)))
    (multiple-value-bind (ok why) (cosigned-p ledger op update)
      (unless ok
        ;; Still the operator's word, against another it signed for this sequence: one we hold
        ;; already, or one yet to come.
        (when (and (not (eq why :uncosignable)) (= (up:update-seq update) (1+ (lg:ledger-sequence ledger))))
          (report-conflict node rec update)
          (hold-update node rec update))
        (if (eq why :uncosignable)
            (fail "uncosignable operation at seq ~a" (up:update-seq update))
            (fail "seq ~a: ~a" (up:update-seq update) why))))
    (handler-case (let ((v (or (up:header-violation (tip rec) update
                                                    (lg:signed-header-applies-p ledger update))
                               (cf:violation ledger op (up:update-block-height update)))))
                    (when v (lg::fail (if (cf:unjudged-p v) :unjudged :non-conforming) v))
                    (lg:apply-update-atomically ledger update))
      (lg:ledger-error (e)
        ;; Signed by the operator, cosigned by the threshold, the next sequence —
        ;; and the rules reject it.  That is provable fraud, not a glitch to retry.  What we cannot
        ;; evaluate we do not apply, and convict nobody on (DEP-16 §Errors).
        (unless (eq (lg::ledger-error-kind e) :unjudged) (report-non-conforming node rec update e))
        (error e)))
    (record-push rec update)
    (when (and (not (record-fork-p rec)) (equalp (up:chain-hash update) (second (set-aside-entry node rec)))) (forget-set-aside node rec))
    (save-record node rec)
    (run-hooks node rec update)
    :applied))

;;; Following a ledger we are not a member of (couriers, watchers): bootstrap a
;;; replica from what the relays hold, then keep it current like any replica.


(defmacro with-whole-reads (&body body)
  "BODY's values, a proof's (ok why unknown), or (NIL why :UNKNOWN) when a relay read in it was cut short or
   failed: no verdict yet.  So is whatever rests on it: a confiscation not rebuilt from half a ledger is not
   one nobody can rebuild."
  (let ((v (gensym)) (cut (gensym)))
    `(let* ((,cut nil)
            (,v (unwind-protect (let ((*cut-read* nil))
                                  (unwind-protect (multiple-value-list (progn ,@body)) (setf ,cut *cut-read*)))
                  (when ,cut (setf *cut-read* t)))))     ; also when an error leaves it
       (if ,cut (values nil "not judged yet: a relay read was cut short or not made" :unknown) (values-list ,v)))))

(defun relay-bus (node &optional id-hex)
  "NODE's relays, to read ID-HEX by; signals when it has none."
  (or (node-bus node) (fail "no relay to read ~a from" (subseq (or id-hex "it") 0 (min 8 (length (or id-hex "it")))))))

(defun relay-read (node id-hex filter)
  "BUS-FETCH for ID-HEX; a read the relays did not finish, or that failed, sets *CUT-READ*."
  (multiple-value-bind (events cut) (handler-bind ((error (lambda (e) (declare (ignore e)) (setf *cut-read* t))))
                                      (bus:bus-fetch (relay-bus node id-hex) filter))
    (when cut (setf *cut-read* t))
    events))

(defun ledger-updates-from-relays (node id-hex &key from to)
  "Updates the relays hold for ID-HEX, deduplicated, in sequence order — all of
   them, or just sequences FROM..TO (the `n` tag every update event carries).
   A gap is usually one or two updates; fetching a 6000-update history to fill
   it took 3 s a time and put the replica lane into a spiral.
   Only the authentic ones (remembered, AUTHENTIC-MEMO-P): anyone can publish under the tag, and
   an update with a junk signature naming an honest key as its signer changed a confiscation
   judge's verdict (reader-poison gate, \"a junk-signed update on the relay\").  As deposits-rust's
   fetchers (decode_authentic)."
  (let ((events (relay-read node id-hex
                            (flt:make-filter :kinds (list w:+kind-update+)
                                                :tags (append (list (cons "d" (list (subseq id-hex 0 16))))
                                                              (when (and from to)
                                                                (list (cons "n" (loop for i from from to to collect (princ-to-string i))))))))))
    ;; Dedup through a hash table: REMOVE-DUPLICATES on a 6000-update list was
    ;; quadratic in EQUALP on 300-byte vectors and took minutes per ledger.
    (let ((seen (make-hash-table :test #'equalp)) (out '())
          ;; FAULT :blind-relay: of a ledger we are blind to, only its operator's own chain (we
          ;; follow the base ledger), never a member's dispute fork.  This is the one funnel every
          ;; relay read of a ledger's updates goes through; the sites that must read nothing of it
          ;; ask RELAY-BLIND-P before calling.
          (only (and (relay-blind-p node id-hex)
                     (let ((r (find-record node id-hex)))
                       (if (and r (not (record-fork-p r))) (lg:ledger-operator-key (record-ledger r)) :none)))))
      (dolist (e events)
        ;; anyone publishes under the tag: one event that did not decode failed every read of the ledger
        (let* ((u (ignore-errors (w:event->update e))) (k (and u (ignore-errors (up:encode-update u)))))
          (when (and k (string= (bytes->hex (up:update-ledger-id u)) id-hex) (not (gethash k seen))
                     (or (null only) (and (not (eq only :none)) (same-party-p (up:update-operator-id u) only)))
                     (authentic-memo-p u))
            (setf (gethash k seen) t) (push u out))))
      ;; a parity copy is the update it copies (ONE-PER-UPDATE): no reader picks the copy
      ;; a window (FROM..TO) need not hold the LedgerOpen: what the replica seats names the forms, as a whole read's
      (sort (one-per-update out :seed (held-seats node id-hex)) #'< :key #'up:update-seq))))

(defun held-seats (node id-hex)
  "The keys NODE's own record of ID-HEX seats (its operator, its quorum and the next), none when it holds none: what
   names the forms of a read that need not hold the LedgerOpen (ONE-PER-UPDATE's SEED; deposits-rust's held_seats)."
  (let ((r (find-record node id-hex)))
    (when r
      (let ((l (record-ledger r)))
        (remove nil (cons (lg:ledger-operator-key l)
                          (mapcar #'lg:member-pubkey (append (lg:ledger-quorum-members l) (lg:ledger-next-quorum-members l)))))))))

(defun chains-on-p (rec u)
  "U continues REC's chain: the LedgerOpen that derives its id, or an update
   whose previous_hash is its tip.  The relays hold whatever anyone tags with
   the ledger's id, and ledger_id is signed by no one: the operator's updates of
   its other ledgers, relabelled, sit beside the real ones at the same sequences."
  (if (zerop (up:update-seq u))
      (fr:update-opens-ledger-p u (hex->bytes (record-id-hex rec)))
      (equalp (up:update-prev-hash u) (lg:ledger-chain-tip (record-ledger rec)))))

(defun catch-up (node rec)
  "A replica that missed an update (a restart, a relay that dropped us) can never
   apply another: every later one fails 'expected seq N'.  Fetch the operator's
   chain past our sequence and apply it in order.  Returns how many applied."
  (with-replica-writer (rec) (%catch-up node rec)))

(defun %catch-up (node rec)
  (let ((ledger (record-ledger rec)) (n 0) (from (lg:ledger-sequence (record-ledger rec))) (window 200))
    ;; The operator's next update was already refused by the rules (reported and
    ;; disputed then): nothing past it can chain onto our tip.  Every later update
    ;; showed a gap and sent us back into the same refusal, logged each time.
    (when (or (eql (gethash (record-id-hex rec) (node-refused node)) (1+ (lg:ledger-sequence ledger)))
              (lagging-p node (record-id-hex rec)))
      (return-from %catch-up 0))
    ;; Windows of WINDOW sequences past our tip, until a window adds nothing.
    (loop
      (let* ((lo (1+ (lg:ledger-sequence ledger))) (hi (+ lo window -1)) (applied 0)
             (updates (handler-case (ledger-updates-from-relays node (record-id-hex rec) :from lo :to hi)
                        (error (e) (log! node "catch-up on ~a: fetch failed: ~a" (subseq (record-id-hex rec) 0 8) e) '()))))
        (dolist (u updates)
          (when (<= (up:update-seq u) (lg:ledger-sequence ledger)) (note-rival node rec u))
          (when (and (= (up:update-seq u) (1+ (lg:ledger-sequence ledger)))
                     (or (zerop (up:update-seq u))   ; a replica followed before the relay held anything
                         (and (same-party-p (up:update-operator-id u) (lg:ledger-operator-key ledger))
                              ;; DEP-23 §4: nothing more of an operator we hold a proof against
                              (not (accused-operator-update-p node rec u)))
                         (vault-record-p rec u))
                     ;; Not one that follows something else: a relabelled update here
                     ;; failed the chain check, was taken for a rule the operator broke,
                     ;; and stopped this replica's catch-up for good.
                     (chains-on-p rec u))
            (handler-case (when (eq (accept-update node rec u) :applied) (incf n) (incf applied))
              (lg:ledger-error (e)
                (setf (gethash (record-id-hex rec) (node-refused node)) (up:update-seq u))
                (log! node "catch-up on ~a stopped at seq ~a, which the rules reject: ~a (not retried)"
                      (subseq (record-id-hex rec) 0 8) (up:update-seq u) e)
                ;; A cosigned update the rules reject is a fault whether it arrived live or by
                ;; catch-up: report it as the live path does, so our dispute carries its proof
                ;; (DEP-03 §Grounded arms).  REPORT-NON-CONFORMING checks the cosignatures and
                ;; verifies the proof by replay before publishing anything.
                (ignore-errors (report-non-conforming node rec u e))
                (return))
              ;; Not one we take (short of its cosignatures): the one that counts may be beside
              ;; it at the same sequence.
              (error (e) (log! node "catch-up on ~a: not seq ~a: ~a" (subseq (record-id-hex rec) 0 8) (up:update-seq u) e)))))
        (when (zerop applied) (return))))
    (when (plusp n) (log! node "caught up ~a from seq ~a to ~a" (subseq (record-id-hex rec) 0 8) from (lg:ledger-sequence ledger)))
    n))

;;; AN UPDATE AHEAD OF OUR REPLICA whose predecessor the relays do not have yet.  The relay
;;; delivers an event once: dropped, the replica stays behind until the next update shows the gap
;;; again, and a quiet ledger has none (deposits-rust, regtest 2026-12-16, its early_updates.rs).

(defparameter *early-max* 16 "Updates held ahead of one replica, those nearest its tip.")

(defun note-rival (node rec update)
  "UPDATE, met in a run whose sequence REC is past: judged if it is not the one REC holds there."
  (let ((ours (record-update-at rec (up:update-seq update))))
    (when (and ours (not (equalp (up:content-hash ours) (up:content-hash update))) (up:authentic-p update))
      (report-conflict node rec update))))

(defun hold-early (node rec update)
  "Keep UPDATE, REC's operator's and authentic, until what it follows is here (APPLY-EARLY), and
   have the watch chase that (CHASE-COSIGNED-GAPS): its signature proves there is something to chase."
  (hold-update node rec update)
  (note-cosigned node rec (1- (up:update-seq update)))
  :held)

(defun parity-copy-p (ledger update)
  "UPDATE names a key that is one LEDGER seats (its operator, a member of its quorum or of the next)
   but for the parity byte: a copy someone altered (PARITY-COPIES), never an update of its own."
  (let ((seated (cons (lg:ledger-operator-key ledger)
                      (mapcar #'lg:member-pubkey (append (lg:ledger-quorum-members ledger) (lg:ledger-next-quorum-members ledger))))))
    (flet ((altered (k) (some (lambda (s) (and s (not (equalp s k)) (equalp (subseq s 1) (subseq k 1)))) seated)))
      (or (altered (up:update-operator-id update))
          (some (lambda (c) (altered (up:cosig-pubkey c))) (up:update-cosignatures update))))))

(defun hold-update (node rec update)
  (let ((key (record-id-hex rec)) (table (node-early node)))
    ;; Not a parity copy, and the same update only once, by its whole encoding: held by chain
    ;; hash, a copy that came first was all that was replayed when the gap closed.
    (unless (or (record-fork-p rec) (parity-copy-p (record-ledger rec) update))
      (sb-ext:with-locked-hash-table (table)
        (let ((held (gethash key table)))
          (unless (find (up:encode-update update) held :key #'up:encode-update :test #'equalp)
            (let ((l (merge 'list (list update) held #'< :key #'up:update-seq)))
              (setf (gethash key table) (subseq l 0 (min *early-max* (length l)))))))))))

(defun apply-early (node rec)
  "What was held for REC and now continues it, in order; what was held at the sequence now applied
   is the operator's other word there (REPORT-CONFLICT).  Each one applied comes back here."
  (unless (or *replaying* (record-fork-p rec))
    (let* ((key (record-id-hex rec)) (table (node-early node)) (next (1+ (lg:ledger-sequence (record-ledger rec))))
           ;; The ones beside the update just applied: dropped below, so judged now.
           (past (remove next (gethash key table) :key #'up:update-seq :test #'<=))
           (now (sb-ext:with-locked-hash-table (table)
                  (let ((held (remove-if (lambda (u) (< (up:update-seq u) next)) (gethash key table))))
                    (if held (setf (gethash key table) held) (remhash key table))
                    (remove next held :key #'up:update-seq :test-not #'eql)))))
      (dolist (u past) (report-conflict node rec u))
      (apply-update-run node rec now :source "held"))))


;;; DEP-05 §Cosign Rounds, catching up to answer (red team catchup-amplify, 2026-12-12).  A cosign
;;; request is unauthenticated until its update is checked (its Nostr author may be a delegate's
;;; key, DEP-04), so a member that fetched the relay for every request ahead of its replica let
;;; anyone turn requests into relay load on the one cosigner lane.  It fetches only a short gap
;;; (further behind is a resync: the gap triggers and the startup catch-up do that), one fetch per
;;; replica at a time, and at most one per replica every +CATCHUP-MIN-INTERVAL-MS+.

(defconstant +catchup-max-gap+ 4 "The most updates a cosign request fetches to answer.")
(defparameter +catchup-min-interval-ms+ 2000 "Least time between two cosign catch-ups of one replica.")

(defun catchup-admit-p (have need inflight last-ms now-ms)
  "Whether a member whose replica's next sequence is HAVE fetches the relays to answer a cosign
   request for sequence NEED: 1 <= NEED - HAVE <= +CATCHUP-MAX-GAP+, no catch-up of this replica
   INFLIGHT, and none started at LAST-MS (NIL: never) within +CATCHUP-MIN-INTERVAL-MS+ of NOW-MS.
   Pure; vector catchup_gate.json, shared with deposits-rust (cosign.rs, catchup_admit)."
  (and (< have need) (<= (- need have) +catchup-max-gap+)
       (not inflight)
       (or (null last-ms) (>= (- now-ms last-ms) +catchup-min-interval-ms+))))

(defun %now-ms () (floor (* 1000 (get-internal-real-time)) internal-time-units-per-second))

(defun cosign-catch-up (node rec need)
  "Catch REC up to answer a cosign request for NEED, when CATCHUP-ADMIT-P allows; T if it fetched."
  (let* ((key (if (record-fork-p rec)
                  (concatenate 'string (record-id-hex rec) ":" (bytes->hex (record-fork-operator rec)))
                  (record-id-hex rec)))
         (table (node-cosign-catchups node))
         (have (1+ (lg:ledger-sequence (record-ledger rec))))
         (now (%now-ms)))
    (when (sb-ext:with-locked-hash-table (table)
            (let ((st (gethash key table)))
              (when (catchup-admit-p have need (car st) (cdr st) now)
                (setf (gethash key table) (cons t now)))))
      (unwind-protect (progn (catch-up-to node rec (1- need)) t)
        (sb-ext:with-locked-hash-table (table)
          (setf (car (gethash key table)) nil))))))

(defun catch-up-to (node rec seq)
  "Bring REC to SEQ from the relays: the operator's chain, or a fork's by its operator."
  (declare (ignore seq))
  (catch-up node rec))

(defun catch-up-all (node)
  "At startup: every replica we cosign, before the first cosign request arrives."
  (loop for (id . rec) in (alexandria:hash-table-alist (node-ledgers node))
        do (cond ((not (record-p rec)) (log! node "catch-up: ~a holds ~s, not a record; dropped" id rec)
                                       (remhash id (node-ledgers node)))
                 ((record-owned-p rec))
                 (t (ignore-errors (catch-up node rec))))))

;;; A COSIGNED UPDATE WE NEVER RECEIVED (signet, 2026-12-12, ledger F).  ref4 committed seq 722066
;;; of 5effb9e8 with our late cosignatures in an 18% relay-drop window; the committed update never
;;; reached the four cl members, the relay had no copy for COSIGN-CATCH-UP to fetch, and every later
;;; request was refused "expected seq 722066" until the quorum expired
;;; (cld1 alone: 2779 refusals).  The same froze our replica of D at 794552.  Three ways
;;; out, each of which would have healed it alone:
;;;   1. previous_updates: the reference's operator attaches up to 20 of the updates before the one it
;;;      asks about to every cosign_update (deposits-rust coordination.rs, "Piggyback previous
;;;      updates"); 722066 rode along on every request we refused.  We apply them first, each through
;;;      ACCEPT-UPDATE (operator signature, cosign threshold, chain link, the rules) exactly as a
;;;      relayed one; and our own requests carry them too, for a reference member in our place.
;;;   2. the relay, by ledger + sequence, retried from the watch (CHASE-COSIGNED-GAPS) rather than
;;;      once per request on the cosign lane.
;;;   3. the operator itself (ledger_history, DEP-04 / DEP-11 §History Service): a member that
;;;      cosigned a sequence and still lacks it after the relay retries asks the one party that
;;;      certainly holds it.
;;; previous_updates is NOT in the specification (DEP-04 and DEP-05 name cosign_update's purpose
;;; only), and ledger_history's parameters are not specified either: see docs/REPLICA-GAPS.md.

(defparameter *piggyback-send-max* 20
  "previous_updates we attach to a cosign request: the reference's MAX_PIGGYBACK.")
(defparameter *piggyback-accept-max* 64
  "previous_updates we look at in one request.  Each costs a signature check or more, and a cosign
   request is unauthenticated until its update is checked (DEP-05 §Cosign Rounds).")

(defun previous-updates-param (rec update)
  "The previous_updates of a cosign request for UPDATE on REC: the up to *PIGGYBACK-SEND-MAX*
   updates before it, oldest first, each the base64 of its TLV encoding (the reference's)."
  (let* ((s (up:update-seq update)) (lo (max 0 (- s *piggyback-send-max*)))
         (us (loop for q from lo below s for u = (record-update-at rec q) when u collect u)))
    (and us (coerce (mapcar (lambda (u) (base64-encode (up:encode-update u))) us) 'vector))))

(defun piggybacked-updates (params)
  "PARAMS' previous_updates, decoded: at most *PIGGYBACK-ACCEPT-MAX*, ascending by sequence; an
   entry that is not a base64 TLV update is skipped."
  (let ((items (w:jget params "previous_updates")))
    (when (and (typep items 'sequence) (not (stringp items)))
      (sort (loop for b64 in (coerce items 'list) for i from 0 below *piggyback-accept-max*
                  for u = (and (stringp b64) (ignore-errors (up:decode-update (base64-decode b64))))
                  when u collect u)
            #'< :key #'up:update-seq))))

(defun apply-update-run (node rec updates &key (below most-positive-fixnum) (source "piggybacked"))
  "Apply, in order, the run of UPDATES (ascending) that continues REC's chain, stopping at sequence
   BELOW, at a gap, and at the first the rules refuse.  Only the ledger's operator's (a fork's: its
   operator's) and only for this ledger: anything else, or what ACCEPT-UPDATE refuses for its
   signatures, is passed over, for the genuine one may follow it at the same sequence.  Returns
   how many."
  (let ((n 0) (id (hex->bytes (record-id-hex rec))))
    (when (or (record-owned-p rec) (lagging-p node (record-id-hex rec))) (return-from apply-update-run 0))
    (with-replica-writer (rec)
      (let ((ledger (record-ledger rec))
            (operator (if (record-fork-p rec) (record-fork-operator rec) (lg:ledger-operator-key (record-ledger rec)))))
        (dolist (u (mapcar (lambda (u) (restored-in node (record-id-hex rec) u)) updates))   ; as HANDLE-UPDATE
          (let ((next (1+ (lg:ledger-sequence ledger))))
            (cond ((< (up:update-seq u) next)                         ; held already, or its rival
                   (unless (record-fork-p rec) (note-rival node rec u)))
                  ((or (> (up:update-seq u) next) (>= (up:update-seq u) below)) (return))
                  ;; the rules already refused the operator's update at this sequence
                  ((eql (gethash (record-id-hex rec) (node-refused node)) next) (return))
                  ((not (and (equalp (up:update-ledger-id u) id)
                             (or (and (same-party-p (up:update-operator-id u) (if (record-fork-p rec) operator (lg:ledger-operator-key ledger)))
                                      (not (accused-operator-update-p node rec u)))
                                 (vault-record-p rec u))
                             (chains-on-p rec u))))
                  (t (flet ((note (e) (log! node "~a update ~a of ~a not applied: ~a" source (up:update-seq u)
                                            (subseq (record-id-hex rec) 0 8) e)))
                       (handler-case (when (eq (accept-update node rec u) :applied) (incf n))
                         (lg:ledger-error (e) (note e) (return))
                         (error (e) (note e))))))))))
    (when (plusp n)
      (log! node "applied ~a ~a update(s) of ~a, now at seq ~a" n source (subseq (record-id-hex rec) 0 8)
            (lg:ledger-sequence (record-ledger rec))))
    n))

;;; What we cosigned past our replica (the watch's CHASE-COSIGNED-GAPS).

(defparameter *cosigned-gap-wait-seconds* 20
  "How long a sequence we cosigned may be missing from our replica before the watch chases it: a
   committed update normally arrives within a relay round trip of our cosignature.")
(defparameter *cosigned-gap-max-backoff* 900 "Longest wait between two chases of one gap, in seconds.")
(defparameter *ledger-history-max* 64 "Updates one ledger_history answer carries at most.")

(defun cosign-key (rec)
  (if (record-fork-p rec)
      (concatenate 'string (record-id-hex rec) ":" (bytes->hex (record-fork-operator rec)))
      (record-id-hex rec)))

(defun cosigned-record (node key)
  "The replica COSIGN-KEY named KEY: looked up afresh, never kept (a refollow or a reload replaces
   the record object, and a kept one goes on answering for a replica we no longer hold)."
  (let ((colon (position #\: key)))
    (and (not colon) (find-record node key))))

(defun note-cosigned (node rec seq)
  "SEQ of REC exists, for we cosigned it or hold what follows it (HOLD-EARLY): until our replica
   has it, the watch chases it.  Kept per replica, the
   highest sequence only (every one below it is on the same chain)."
  (let ((table (node-cosigned-ahead node)) (key (cosign-key rec)))
    (sb-ext:with-locked-hash-table (table)
      (let ((e (gethash key table)))
        (when (or (null e) (> seq (getf e :seq)))
          (setf (gethash key table)
                (list :seq seq :since (get-universal-time)
                      :next (+ (get-universal-time) *cosigned-gap-wait-seconds*) :tries 0)))))))

(defun fetch-from-operator (node rec from to &key (timeout 10))
  "Ask REC's operator (a fork: its operator) for sequences FROM..TO by ledger_history, addressed to
   it.  The updates it answers with, decoded, ascending; NIL when it does not answer."
  (let* ((operator (if (record-fork-p rec) (record-fork-operator rec) (lg:ledger-operator-key (record-ledger rec))))
         (rs (ignore-errors
              (send-request node (record-id-hex rec) "ledger_history"
                            (w:json-object "from_sequence" from "to_sequence" to)
                            :want 1 :timeout timeout :successes-only t
                            :extra-tags (list (list "p" (x-hex operator)))))))
    (loop for r in rs
          for items = (and (hash-table-p r) (w:jget r "result" "updates"))
          when items
            return (sort (loop for b64 in (coerce items 'list)
                               for u = (and (stringp b64) (ignore-errors (up:decode-update (base64-decode b64))))
                               when u collect u)
                         #'< :key #'up:update-seq))))

(defun chase-cosigned-gap (node rec want)
  "Bring REC to WANT, a sequence we cosigned: the relay by ledger + sequence, then the operator.
   Returns how far it got (REC's sequence)."
  (let ((have (lambda () (lg:ledger-sequence (record-ledger rec)))))
    (when (< (funcall have) want)
      (let ((got (handler-case (ledger-updates-from-relays node (record-id-hex rec) :from (1+ (funcall have)) :to want)
                   (error (e) (log! node "gap chase on ~a: relay fetch failed: ~a" (subseq (record-id-hex rec) 0 8) e) '()))))
        (apply-update-run node rec got :below (1+ want) :source "relayed")))
    ;; a fork's updates are on its operator's own fork, which ledger_history does not name
    (when (and (< (funcall have) want) (not (record-fork-p rec)))
      (let ((got (fetch-from-operator node rec (1+ (funcall have)) want)))
        (apply-update-run node rec got :below (1+ want) :source "operator-served")))
    (funcall have)))

(defun chase-cosigned-gaps (node &key (now (get-universal-time)))
  "The watch's step: every replica that still lacks a sequence we cosigned, once its wait is up,
   chased (CHASE-COSIGNED-GAP), backing off to *COSIGNED-GAP-MAX-BACKOFF* while it stays missing.
   Returns the keys still missing."
  (let ((table (node-cosigned-ahead node)) (due '()) (missing '()))
    (sb-ext:with-locked-hash-table (table)
      (maphash (lambda (k e)
                 (let ((rec (cosigned-record node k)))
                   (cond ((or (null rec) (>= (lg:ledger-sequence (record-ledger rec)) (getf e :seq))) (remhash k table))
                         ((>= now (getf e :next)) (push (list* k rec e) due)))))
               table))
    (loop for (k rec . e) in due
          for at = (ignore-errors (chase-cosigned-gap node rec (getf e :seq)))
          do (sb-ext:with-locked-hash-table (table)
               (let ((cur (gethash k table)))
                 (when cur
                   (if (and at (>= at (getf cur :seq)))
                       (remhash k table)
                       (let ((tries (1+ (getf cur :tries))))
                         (setf (getf cur :tries) tries
                               (getf cur :next) (+ now (min *cosigned-gap-max-backoff* (* *cosigned-gap-wait-seconds* (expt 2 tries)))))
                         (setf (gethash k table) cur)
                         (push k missing)
                         (when (= tries 1)
                           (log! node "seq ~a of ~a exists and we still hold only ~a: neither the relay nor its operator has sent it"
                                 (getf cur :seq) (subseq (record-id-hex rec) 0 8) (or at "?")))))))))
    missing))

(defparameter *history-member-interval-ms* 2000
  "Least time between two ledger_history answers to one member of the ledger's quorum (current or
   staged): the interval of DEP-05's catch-up gate.")
(defparameter *history-stranger-interval-ms* 10000
  "Least time between two ledger_history answers to anyone outside the quorum, all of them
   together, per ledger.  Strangers share one budget so that no number of keys buys more answers,
   and they do not share the members' so that they cannot starve one.")

(defun history-admit-p (last-ms now-ms interval-ms)
  "An answer is due: none given under this key (LAST-MS NIL), or the last INTERVAL-MS ago.  Pure."
  (or (null last-ms) (>= (- now-ms last-ms) interval-ms)))

(defun history-requester-key (rec author-xhex)
  "The budget a ledger_history request from AUTHOR-XHEX (its Nostr key, x-only hex) draws on: the
   member's own, or the ledger's one stranger budget.  (A member whose Nostr key is a DEP-04 delegate
   is a stranger here.)"
  (let* ((l (record-ledger rec))
         (member (find author-xhex (append (lg:ledger-quorum-members l) (lg:ledger-next-quorum-members l))
                       :key (lambda (m) (x-hex (lg:member-pubkey m))) :test #'string-equal)))
    (if member
        (values (concatenate 'string (record-id-hex rec) ":" (string-downcase author-xhex)) *history-member-interval-ms*)
        (values (concatenate 'string (record-id-hex rec) ":stranger") *history-stranger-interval-ms*))))

(defun handle-ledger-history (node event params)
  "DEP-04 ledger_history / DEP-11 §History Service: sequences from_sequence..to_sequence (at most
   *LEDGER-HISTORY-MAX*) of the ledger the request names, as base64 TLV updates.  Answered by its
   operator always, and by a member only when the request is addressed to it (a \"p\" tag): an
   unaddressed request goes to the whole quorum and the operator's answer is enough."
  (let* ((rec (find-record node (w:event-ledger-id event)))
         (from (w:jget params "from_sequence")) (to (w:jget params "to_sequence")))
    (when (and rec (not (record-fork-p rec))
               (or (record-owned-p rec) (ev:first-tag-value event "p")))
      ;; One unauthenticated request made us encode, sign and publish up to 64 updates: answer each
      ;; member at most once per *HISTORY-MEMBER-INTERVAL-MS*, everyone else together once per
      ;; *HISTORY-STRANGER-INTERVAL-MS*; over budget, no answer at all (a refusal is a signed event too).
      (multiple-value-bind (key interval) (history-requester-key rec (ev:event-pubkey event))
        (let ((table (node-history-answers node)) (now (%now-ms)))
          (unless (sb-ext:with-locked-hash-table (table)
                    (when (history-admit-p (gethash key table) now interval)
                      (setf (gethash key table) now)))
            (return-from handle-ledger-history nil))))
      (if (not (and (integerp from) (>= from 0)))
          (respond node event nil :error "from_sequence must be a sequence")
          (let* ((tip (lg:ledger-sequence (record-ledger rec)))
                 (hi (min tip (+ from *ledger-history-max* -1) (if (integerp to) to most-positive-fixnum))))
            (respond node event t
                     :result (w:json-object "updates" (coerce (loop for s from from to hi for u = (record-update-at rec s)
                                                                    while u collect (base64-encode (up:encode-update u)))
                                                              'vector)
                                            "tip_sequence" tip)))))))

(defun quorum-names-us-p (node id-hex)
  "Cheap membership pre-check from the relays (update events carry the operation discriminant as their
   `t` tag): the latest QuorumBegin some one key signed for the ledger names us.  Of any key, since who
   operates it is not known yet: taking the newest of all, one a stranger signed and dated last hid
   the quorum we sit in.  NIL also when the relays have none."
  (let ((latest '()))
    (dolist (u (relay-updates-of-type node id-hex :quorum-begin))
      (let ((e (assoc (up:update-operator-id u) latest :test #'equalp)))
        (cond ((null e) (push (cons (up:update-operator-id u) u) latest))
              ((> (up:update-seq u) (up:update-seq (cdr e))) (setf (cdr e) u)))))
    (some (lambda (e) (and (member (node-pubkey node) (op:field (op:update-op (cdr e)) :quorum-members) :test #'same-party-p) t)) latest)))

(defvar *deferred-saves* nil "When a list, SAVE-RECORD queues the record here instead of writing.")
(defvar *verify-on-load* (let ((v (uiop:getenv "CLD_VERIFY_ON_LOAD"))) (and v (plusp (length v)) (not (string= v "0"))))
  "Re-verify every signature when loading our own data dir (default: trust it).")

(defun refollow-if-member (node id-hex)
  "Rebuild ID-HEX from the relay if its quorum names us; else remember it as not
   ours for six hours.  NIL when not ours or not reconstructible.  The rebuild
   used to run FIRST — every signature verified and a file write per update
   for a 90k-update ledger, then discarded because we were not a member, then
   again ten minutes later: the replica lane spent its life on it."
  (let ((until (gethash id-hex (node-not-ours node))))
    (when (and until (< (get-universal-time) until)) (return-from refollow-if-member nil)))
  (unless (handler-case (quorum-names-us-p node id-hex)
            (error () (return-from refollow-if-member nil)))   ; not known: asked again, never remembered as not ours
    (setf (gethash id-hex (node-not-ours node)) (+ (get-universal-time) 21600))
    (return-from refollow-if-member nil))
  (handler-case
      (let* ((rec (let ((*deferred-saves* (list nil))) (follow-ledger node id-hex)))   ; one write at the end, below
             (l (record-ledger rec)))
        (if (or (member (node-pubkey node) (lg:vault-keys l) :test #'same-party-p)
                (member (node-pubkey node) (lg:ledger-next-quorum-members l) :key #'lg:member-pubkey :test #'same-party-p))
            (progn (log! node "rebuilt our replica of ~a from the relay (seq ~a)" (subseq id-hex 0 8) (lg:ledger-sequence l))
                   (remhash id-hex (node-not-ours node)) (save-record node rec) rec)
            (progn (remhash id-hex (node-ledgers node))
                   ;; never deleted: a file here is one that did not load, and the relays may hold less
                   (set-aside-file node (record-file-name rec))
                   nil)))
    (error (e) (log! node "cannot follow ~a: ~a" (subseq id-hex 0 8) e) nil)))

(defun follow-ledger (node id-hex)
  (or (find-record node id-hex)
      (let* ((updates (ledger-updates-from-relays node id-hex))
             (rec (make-record :id-hex id-hex :ledger (lg:make-ledger))))
        ;; Build the chain, not whatever the relays hold at each sequence: two
        ;; updates at seq 0 (one another ledger's, relabelled) made the first one
        ;; the genesis — the rebuilt replica was the operator's other ledger.
        (dolist (u updates)
          ;; ...and the operator's chain: the relay also holds every dispute
          ;; fork's updates under this id, chaining onto the fork point.  Only the
          ;; next link is taken; whatever else sits at a sequence is not ours to judge.
          (when (and (= (up:update-seq u) (1+ (lg:ledger-sequence (record-ledger rec))))
                     (or (zerop (up:update-seq u))
                         (equalp (up:update-operator-id u) (lg:ledger-operator-key (record-ledger rec)))
                         (vault-record-p rec u))
                     (chains-on-p rec u)
                     (up:authentic-p u))
            ;; One short of its cosignatures is passed over: the genuine one may be beside it.
            (handler-case (accept-update node rec u)
              (lg:ledger-error (e) (error e))
              (error (e) (log! node "following ~a: not seq ~a: ~a" (subseq id-hex 0 8) (up:update-seq u) e)))))
        (setf (gethash id-hex (node-ledgers node)) rec)
        rec)))

;;; ---------------------------------------------------------------------------
;;; Inbound: cosign_update (we are a quorum member of this ledger)

(defun declared-ledger (node rec)
  "The ledger of ours that REC's quorum holds us to: the one our seat there names, while we operate
   it (DEP-05); our own ledger when REC seats us nowhere."
  (let* ((l (and rec (record-ledger rec)))
         (seat (and l (flet ((in (ms) (find (node-pubkey node) ms :key #'lg:member-pubkey :test #'same-party-p)))
                        (or (in (lg:ledger-quorum-members l)) (in (lg:ledger-quorum-standbys l)) (in (lg:ledger-next-quorum-members l))))))
         (id (and seat (lg:member-ledger-id seat))) (r (and (stringp id) (find-record node id))))
    (if (and r (record-owned-p r) (not (record-fork-p r))) r (own-ledger node))))

(defun member-ledger-hash (node &optional rec)
  "The content hash of the latest update of the ledger we vouch with: the one we declared to REC."
  (let ((own (declared-ledger node rec)))
    (if (and own (tip own)) (up:content-hash (tip own)) (make-array 32 :element-type '(unsigned-byte 8)))))

(defun handle-cosign (node event params)
  (let* ((rec (or (find-record node (w:event-ledger-id event))
                  ;; A ledger we do not hold — perhaps a replica we LOST (see
                  ;; save-record).  Rebuild it from the relay; keep it only if
                  ;; its quorum names us, and cosign again from here on.
                  (refollow-if-member node (w:event-ledger-id event))))
         (data (hex->bytes (w:jget params "cosign_data_hex")))
         (seq (w:jget params "sequence_number")))
    ;; DEP-23 §8.1: what our chain says of a drawn operator's first rotation comes before whose ledger it
    ;; is and who its keys are: both are others once that operator was passed over
    (when rec (follow-succession node rec))
    (cond
      ;; not a ledger we replicate (one whose seat we were passed over in is: its vault's key is ours)
      ((or (null rec) (and (record-owned-p rec) (not (lost-seat-p node rec)))) nil)
      ;; FAULT :refuse-cosign — a member that cosigns nothing (a member declining past expiry,
      ;; one at a time: the answer-floor gate needs fewer cosigners than DEP-05 alone requires).
      ((getf (node-adversary node) :refuse-cosign) nil)
      ;; Only a member (or a staged member, for the QuorumBegin that promotes it) answers.
      ((not (let ((l (record-ledger rec)))
              (or (member (node-pubkey node) (lg:ledger-quorum-members l) :key #'lg:member-pubkey :test #'same-party-p)
                  (member (node-pubkey node) (lg:ledger-next-quorum-members l) :key #'lg:member-pubkey :test #'same-party-p)
                  ;; DEP-23 §4: a standby signs the records
                  (member (node-pubkey node) (lg:ledger-quorum-standbys l) :key #'lg:member-pubkey :test #'same-party-p))))
       nil)
      ;; DEP-04 §Who may ask: its operator's word.  The request carries no signature of the operator's,
      ;; and a member that signs a stranger's draft at the next sequence spends its one signature there
      ;; (a deposits-signer remembers it on disk, and refused the operator's own for good, 2026-12-17).
      ;; DEP-23 §4: a QuorumRemoval and an OperatorSeat are a vault key's to record, so for those, and
      ;; for nothing else, the word is the recording key's, which must be a key of the vault.
      ((let ((r (w:jget params "recorder")))
         (if (stringp r)
             (let ((k (vault-key-asking rec event)))
               (not (and k (same-party-p k (ignore-errors (hex->bytes r)))
                         (member (ignore-errors (op:operation-type (op:decode-operation (subseq data 112))))
                                 '(:quorum-removal :operator-seat)))))
             (not-the-operators rec event "cosign_update")))
       (respond node event nil :error (if (stringp (w:jget params "recorder"))
                                          (format nil "cosign_update of a vault key's record is for a key of the vault, not ~a" (subseq (ev:event-pubkey event) 0 8))
                                          (not-the-operators rec event "cosign_update"))))
      ((not (and (>= (length data) 112) (= (length data) (+ 112 (le->int (subseq data 108 112))))))
       (respond node event nil :error "malformed cosign_data"))
      (t
       ;; DEP-02 v2 cosign_data: seq8 || ledger_id32 || height4 || block_hash32 || prev32 || len4 || message.
       ;; We sign exactly these, so we check what they claim.
       ;; DEP-23 §5: a removal extends the last conforming update.  One that does not extend our tip
       ;; may be right about where that is: its proofs say.
       (when (and (stringp (w:jget params "recorder")) (integerp seq)
                  (if fr:*cosignatures-decide*
                      ;; an equivocation's standing branch may run past our copy, or beside it
                      (not (and (= seq (1+ (lg:ledger-sequence (record-ledger rec))))
                                (equalp (subseq data 76 108) (lg:ledger-chain-tip (record-ledger rec)))))
                      (<= seq (lg:ledger-sequence (record-ledger rec)))))
         (let ((o (ignore-errors (op:decode-operation (subseq data 112)))))
           (when (and o (eq (op:operation-type o) :quorum-removal))
             (let ((*removal-anchor* (cons (1- seq) (subseq data 76 108)))) (hear-removal-proofs node rec o))
             ;; ...and it may extend the ledger from before a move that was never sent
             (handler-case (step-back-for-removal node rec o seq (subseq data 76 108) (le->int (subseq data 40 44)))
               (error (c) (log! node "ledger ~a not stepped back for a removal: ~a" (subseq (record-id-hex rec) 0 8) c))))))
       (let* ((ledger (record-ledger rec))
              (ledger-id (subseq data 8 40)) (block-height (le->int (subseq data 40 44)))
              (block-hash (subseq data 44 76)) (prev (subseq data 76 108)) (message (subseq data 112))
              ;; DEP-23 §4: a QuorumRemoval and an OperatorSeat are recorded by a key of the vault
              ;; named in either form of its key, the recorder is the vault's key as the vault's record writes it
              (recorder (let* ((r (w:jget params "recorder")) (b (and (stringp r) (hex->bytes r))))
                          (and b (or (find b (lg:vault-keys ledger) :test #'same-party-p) b))))
              (candidate (up:make-signed-update :operator-id (or recorder (lg:ledger-operator-key ledger)) :ledger-id ledger-id
                                                :seq seq :prev-hash prev :message message
                                                :block-height block-height :block-hash block-hash)))
         (handler-case
             ;; What a cosignature has shown us is judged first: a proof against this ledger's
             ;; operator ends our cosigning here.  MLH is read before the checks: read after, a
             ;; DisputeEnter we record meanwhile would be among what this cosignature cites, and
             ;; we would seem to extend a ledger with the proof in hand (DEP-06, visibility).
             (let ((mlh (progn (drain-disclosures node) (member-ledger-hash node rec))))
               (unless (equalp ledger-id (hex->bytes (record-id-hex rec))) (fail "ledger_id mismatch"))
               ;; DEP-06 §Acting on a proof: a record on a ledger whose operator signed twice extends what
               ;; stands, and which version was built on is read off the relays: whole, or no signature yet
               (when (and recorder (unsettled-p node rec))
                 (settle-equivocation node rec)
                 (when (unsettled-p node rec)
                   (fail "not yet: the relays could not be read whole, and they show what was built on the operator's two updates"))
                 (setf ledger (record-ledger rec)))          ; settling may have moved our copy
               ;; DEP-18 "advertising is a promise": we never cosign under a ruleset whose rules we
               ;; do not enforce, even if seated.
               (let ((r (lg:ledger-active-ruleset ledger)))
                 (when (and r (not (member r lg:+supported-rulesets+ :test #'string=)))
                   (fail "the ledger's ruleset ~a is not one we enforce" r)))
               (multiple-value-bind (fault cosign-too) (chain-fault node :ask nil) (when (and fault cosign-too) (fail "not yet: ~a" fault)))
               ;; DEP-02: our tip is only a bound.  A height a little above it we wait for (the
               ;; operator saw a block before we did); the hash is never judged against our chain.
               ;; Only a height within the tolerance is worth waiting for: one further above is
               ;; refused below whatever arrives in the wait, and the wait held the one cosigner
               ;; lane *COSIGN-TIP-WAIT-SECONDS* per request (red team catchup-amplify).
               (let ((ours (loop repeat *cosign-tip-wait-seconds*
                                 while (and (> block-height (height node))
                                            (<= (- block-height (height node)) *cosign-height-tolerance*))
                                 do (own:pause-for 1)
                                 finally (return (height node)))))
                 (when (plusp ours)
                   (when (> (- block-height ours) *cosign-height-tolerance*)
                     (fail "block_height ~a is more than ~a above our tip ~a" block-height *cosign-height-tolerance* ours))
                   (when (> (- ours block-height) *cosign-height-tolerance*)
                     (fail "block_height ~a is more than ~a below our tip ~a" block-height *cosign-height-tolerance* ours))))
               (when (and (not recorder) (> seq (1+ (lg:ledger-sequence ledger)))) (operator-resumes node rec block-height))
               ;; previous_updates first (no relay, no lane time beyond their checks), then the relay
               (when (> seq (1+ (lg:ledger-sequence ledger)))
                 (apply-update-run node rec (piggybacked-updates params) :below seq))
               (when (> seq (1+ (lg:ledger-sequence ledger)))
                 (cosign-catch-up node rec seq))
               (unless (= seq (1+ (lg:ledger-sequence ledger)))
                 (fail "expected seq ~a" (1+ (lg:ledger-sequence ledger))))
               (unless (equalp prev (lg:ledger-chain-tip ledger)) (fail "chain mismatch: not our tip"))
               (let ((v (up:header-violation (tip rec) candidate
                                                 (lg:signed-header-applies-p ledger candidate))))
                 ;; ADVERSARY :cosign-blind signs a header that breaks the rules too.
                 (when (and v (not (getf (node-adversary node) :cosign-blind))) (fail "~a" v)))
               (let ((o (op:decode-operation message)))
                 (unless (eq (and recorder t) (and (member (op:operation-type o) '(:quorum-removal :operator-seat)) t))
                   (fail "a vault key records a removal or a seat, and nothing else"))
                 (when (and recorder (not (vault-record-p rec candidate)))
                   (fail "the recorder is not a key of this ledger's vault"))
                 ;; Speculative apply on a fresh replica: the op must be valid on our state.
                 ;; ADVERSARY :cosign-blind — a member that signs whatever chains (red team #1).
                 (unless (getf (node-adversary node) :cosign-blind)
                   ;; Depositor authorization, nonce window, expiry: at the height we sign.
                   (let ((v (or (cf:violation (record-ledger rec) o block-height)
                                (cf:descriptor-refusal (record-ledger rec) o)
                                (cf:expiry-window-refusal (record-ledger rec) o block-height *cosign-beyond-expiry-window*)
                                (cf:lock-timeout-refusal (record-ledger rec) o block-height)
                                (taken-refusal rec o)
                                (repeat-credit-refusal rec o))))
                     (when v (fail "~a" v)))
                   (if recorder
                       (let ((lg::*update-operator* recorder)) (lg:speculate (record-ledger rec) o block-height seq))
                       (lg:speculate (record-ledger rec) o block-height seq)))
                 (multiple-value-bind (required signers allowed)
                     (lg:cosign-requirement ledger o block-height)
                   (declare (ignore required signers))
                   (unless allowed (fail "not cosignable at this height")))
                 ;; DEP-23 §4: a record is signed at any height
                 (unless (or (lg:record-p o)
                             (member-cosigns-post-expiry-p block-height (lg:ledger-quorum-expiry ledger)
                                                           (lg::establishment-p o) *cosign-post-expiry-establishment*))
                   (fail "member policy: we do not cosign a rotation past quorum_expiry"))
                 (unless (getf (node-adversary node) :cosign-blind)
                   (let ((why (credit-depth-refusal node rec o))) (when why (fail "~a" why))))
                 ;; DEP-23 §4: who holds a proof against the operator signs nothing more of its own
                 (when (and (lg:one-vault-p ledger) (not recorder) (holds-proof-against-operator-p node rec))
                   (fail "we hold a proof against this ledger's operator: we cosign only its removal"))
                 ;; ADVERSARY :cosign-blind signs on a ledger whose vault was taken, too
                 (unless (getf (node-adversary node) :cosign-blind) (check-vault-not-robbed node rec o))
                 ;; DEP-23 §8.1: a drawn operator that was passed over is no operator, read at the
                 ;; height its update is signed at
                 (when (and (not recorder) (not (getf (node-adversary node) :cosign-blind)) (passed-over-p node rec block-height))
                   (fail "the drawn operator was passed over before block_height ~a: the seat is the next round's" block-height))
                 (when (eq (op:operation-type o) :quorum-begin) (check-quorum-begin-vault node rec o params block-height))
                 (when (eq (op:operation-type o) :quorum-removal)
                   ;; ADVERSARY :hold-removals — a vault key that signs no removal (red team: a
                   ;; removal that cannot form leaves the ledger running, and its cosigners derelict).
                   (when (getf (node-adversary node) :hold-removals) (fail "red team: we sign no removal"))
                   (check-removal-proofs node rec o :height block-height) (check-removal-absence node rec o block-height) (check-removal-move node rec o recorder params))
                 (when (eq (op:operation-type o) :operator-seat) (check-operator-seat node rec o recorder))
                 (when (eq (op:operation-type o) :dormancy-accept) (check-dormancy-accept node rec o params))
                 (dolist (leaf (op:leaves o))
                   (when (eq (op:operation-type leaf) :migration-credit)
                     (check-migration-credit node (record-ledger rec) leaf)))
                 (when (and (eq (op:operation-type o) :dormancy-notice) (op:field o :migration-receiver))
                   (check-migration-receiver node o (lg:ledger-id (record-ledger rec)))))
               (unless recorder (note-cosigned-staging node rec (op:decode-operation message) block-height seq))
               (when (and recorder (eq (ignore-errors (op:operation-type (op:decode-operation message))) :quorum-removal))
                 (note-removal-signed node rec))
               (let ((c (up:sign-cosignature candidate (node-priv node) (or (seat-key node ledger) (node-pubkey node)) mlh)))
                 (log! node "cosigned ~a seq ~a" (subseq (record-id-hex rec) 0 8) seq)
                 (note-cosigned node rec seq)
                 (let ((o (ignore-errors (op:decode-operation message)))) (when (and o (eq (op:operation-type o) :quorum-challenge)) (publish-cosigned-challenge node data o)))
                 (respond node event t
                          :result (w:json-object "cosign_signature_hex" (bytes->hex (up:cosig-signature c))
                                                 "cosigner_pubkey" (bytes->hex (up:cosig-pubkey c))
                                                 "sequence_number" seq
                                                 "member_ledger_hash_hex" (bytes->hex mlh)))))
           (error (e) (log! node "refused cosign seq ~a: ~a" seq e)
             (respond node event nil :error (princ-to-string e)))))))))

;;; ---------------------------------------------------------------------------
;;; Inbound: consent_request (an operator wants us in their quorum)

(defparameter *consent-catchup-min-interval-ms* 10000
  "Least time between two relay fetches consent requests about one ledger make us do (*COSIGN-CATCHUP*'s
   gate, for a whole ledger rather than a few updates): anybody can ask, and each fetch may read it all.")

(defun call-with-consent-fetch (node id-hex fn)
  "FN of a function that the request calls before it reads the relays for ID-HEX: it returns once per
   *CONSENT-CATCHUP-MIN-INTERVAL-MS*, one request at a time, and signals \"not yet\" otherwise."
  (let ((table (node-cosign-catchups node)) (key (concatenate 'string "consent:" id-hex)) (mine nil))
    (unwind-protect
         (funcall fn (lambda ()
                       (unless mine
                         (let ((now (%now-ms)))
                           (sb-ext:with-locked-hash-table (table)
                             (let ((st (gethash key table)))
                               (when (or (car st) (and (cdr st) (< (- now (cdr st)) *consent-catchup-min-interval-ms*)))
                                 (fail "not yet: we asked the relays for ~a a moment ago; retry" (subseq id-hex 0 8)))
                               (setf (gethash key table) (cons t now) mine t)))))))
      (when mine (sb-ext:with-locked-hash-table (table) (setf (car (gethash key table)) nil))))))

(defun asked-sequence (params)
  "The `ledger_sequence` a request's PARAMS name, or NIL.  Anybody's word: one no update can have is refused
   (DEP-02, vector sequence_bounds.json)."
  (let ((want (w:jget params "ledger_sequence")))
    (cond ((null want) nil)
          ((and (integerp want) (<= 0 want #xfffffffffffffffe)) want)
          (t (fail "ledger_sequence is no sequence")))))

;;; DEP-05 §Joining "What a member writes for an asker": a granted consent puts a QuorumJoin on our own
;;; ledger, and anyone can open a ledger and ask.  What one is asked to write in a day is bounded,
;;; counted on the ledger itself, so a restart forgets nothing.  Shared with deposits-rust's
;;; consent_verdict; vector consent_bounds.json.

(defparameter +consent-window+ 144 "The blocks the counts run over, and the least a renewal adds.")
(defparameter +consents-per-asker+ 8 "QuorumJoins in a window for one operator's ledgers that do not seat us.")
(defparameter +consents-no-vault+ 32 "In a window for all such ledgers: the last the owner of a ledger with no vault gets.")
(defparameter +consents-total+ 128 "And the last anybody gets.")

(defun consent-verdict (&key tip expires held seated vault (by-asker 0) (joins 0))
  "What we do with a consent request whose membership would run to EXPIRES: :WRITE a QuorumJoin, grant
   it :ON-RECORD (on the one we have, which runs to HELD), or :REFUSE.  SEATED: the ledger's quorum
   seats us.  VAULT: a vault of it confirmed.  BY-ASKER, JOINS: the window's QuorumJoins for ledgers
   that do not seat us, this operator's and everyone's."
  (cond ((and held (or (<= expires held)
                       (and (< expires (+ held +consent-window+)) (>= held (+ tip +consent-window+)))))
         :on-record)
        ((or seated (and (< by-asker +consents-per-asker+)
                         (< joins (if vault +consents-total+ +consents-no-vault+))))
         :write)
        (t :refuse)))

(defun a-vault-confirmed-p (node updates)
  "Whether a vault that one of the newest two QuorumBegins of UPDATES (oldest first) names confirmed,
   paying the reserves_id it names: that cost its operator a transaction, and a script is one ledger's."
  (flet ((confirmed-p (o)
           (let ((spk (ignore-errors (address-spk node (op:field o :reserves-id)))) (vout (op:field o :new-outpoint-vout)))
             (and spk
                  (loop for txid in (or (fr:rotation-rungs o) (list (op:field o :new-outpoint-txid))) repeat 8
                          thereis (multiple-value-bind (tx confs) (ignore-errors (funcall (node-tx-fn node) txid))
                                    (and tx (plusp (or confs 0)) (< vout (length (btx:tx-outputs tx)))
                                         (equalp spk (btx:txout-script (elt (btx:tx-outputs tx) vout))))))))))
    (and (node-tx-fn node)
         (let ((begins (loop for u in updates when (eq (op:message-type (up:update-message u)) :quorum-begin) collect u)))
           (some (lambda (u) (confirmed-p (op:update-op u))) (last begins 2))))))

(defun consent-asked (node operator their-id expires sent)
  "CONSENT-VERDICT on OPERATOR's request that we sit in its ledger THEIR-ID until EXPIRES, and the
   expiry our QuorumJoin on record has.  SENT: the ledger's updates as asked with, while we hold none."
  (let* ((own (joining-ledger node)) (tip (known-height node))
         (seats-us-p (lambda (id)
                       (let ((r (find-record node id)))
                         (and r (member (node-pubkey node) (lg:vault-keys (record-ledger r)) :test #'same-party-p)   ; a member or a standby (DEP-23 §2)
                              t))))
         (held (let ((j (find-if (lambda (j) (and (equalp (getf j :operator-id) operator) (string= (getf j :ledger-id) their-id)))
                                 (lg:ledger-joined-quorums (record-ledger own)))))
                 (and j (getf j :membership-expires))))
         (window (loop for u in (record-updates-of own :quorum-join)
                       while (> (+ (up:update-block-height u) +consent-window+) tip)
                       for o = (op:update-op u)
                       unless (funcall seats-us-p (op:field o :ledger-id)) collect (op:field o :operator-id))))
    (flet ((verdict (vault)
             (consent-verdict :tip tip :expires expires :held held :seated (funcall seats-us-p their-id) :vault vault
                              :by-asker (count operator window :test #'equalp) :joins (length window))))
      ;; The chain is asked only where its answer decides.
      (let ((with (verdict t)) (without (verdict nil)))
        (values (cond ((eq with without) with)
                      ((a-vault-confirmed-p node (let ((r (find-record node their-id)))
                                                   (if r (reverse (record-updates-of r :quorum-begin)) sent)))
                       with)
                      (t without))
                held)))))

(defun too-many-joins () (fail "not now: we joined as many new quorums as we do in a day; ask again in ~a blocks" +consent-window+))

(defun handle-consent (node event params)
  ;; For us if the l tag names a ledger we operate (the reference's addressing),
  ;; or the p tag names our key.
  (let* ((to (ev:first-tag-value event "p"))
         (l (w:event-ledger-id event))
         (ours (and l (find-record node l))))
    (unless (or (and ours (record-owned-p ours))
                (and to (string= to (k:public-hex (node-keypair node)))))
      (return-from handle-consent nil))
    (when (and ours (record-owned-p ours)) (setf (node-member-ledger-hex node) l)))
  (let* ((their-id (w:jget params "operator_ledger_id"))
         (operator (hex->bytes (w:jget params "operator_pubkey")))
         (history (map 'list (lambda (b64) (up:decode-update (base64-decode b64))) (w:jget params "ledger_history"))))
    (unless (own-ledger node) (return-from handle-consent (respond node event nil :error "no ledger of our own")))
    ;; THEIR-ID is the asker's word, and what the replica, the QuorumJoin on our ledger and our consent signature
    ;; are kept and made by: one spelling, or an id in upper case was a second replica of the ledger, left behind
    ;; at the sequence it was built at, on which we cosigned again a sequence the ledger had settled (RUN, gate
    ;; hex-case).  deposits-rust refuses it the same way (the id it computes, encoded, is not the text).
    (unless (canonical-hex-p their-id 32)
      (return-from handle-consent
        (respond node event nil :error "operator_ledger_id is not a ledger id: 64 hex digits, lower case")))
    ;; A member watches the vault it guards: with no chain backend it can see no theft, so it takes no seat
    ;; (policy 2026-12-22; CLD_ALLOW_NO_VAULT_WATCH=1 for test rigs)
    ;; and one whose backend does not answer now takes none, nor renews one, until it does
    (let ((why (and (not (vault-watch-waived-p)) (vault-backend-fault node))))
      (when why
        (let ((text (if (node-spender-fn node) (format nil "this node can't watch a vault now: ~a" why) "no chain backend: this node can't watch a vault")))
          (log! node "consent refused: ~a" text)
          (return-from handle-consent (respond node event nil :error text)))))
    ;; The operator's word (DEP-04 §Who may ask): a consent puts a QuorumJoin on our ledger, and what we
    ;; write for askers is bounded.  Anyone's word would use that up in others' names.
    (unless (speaks-for-p operator (ev:event-pubkey event) (ev:first-tag-value event "v") (ev:first-tag-value event "va"))
      (return-from handle-consent (respond node event nil :error "consent_request is for the operator it names")))
    ;; Before we hold and store a ledger for an asker we would refuse.
    (unless (find-record node their-id)
      (when (eq (consent-asked node operator their-id (+ (known-height node) 4320) history) :refuse)
        (return-from handle-consent
          (respond node event nil :error (handler-case (too-many-joins) (error (e) (princ-to-string e)))))))
    (handler-case
       (call-with-consent-fetch node their-id (lambda (may-fetch)
        (let* ((asked (asked-sequence params))
               (genesis-operator (if history (up:update-operator-id (first history)) operator))
               (base (or (find-record node their-id)
                         ;; No replica yet: build it from the history's base prefix,
                         ;; or — no history sent (a long ledger) — from the relay.
                         (if history
                             (let ((b (make-record :id-hex their-id :ledger (lg:make-ledger))))
                               ;; THEIR-ID is the asker's word: a chain that opens another ledger, its own,
                               ;; would stand as our replica of this one (found 2026-12-16)
                               (unless (and (fr:update-opens-ledger-p (first history) (hex->bytes their-id))
                                            (every (lambda (u) (equalp (up:update-ledger-id u) (hex->bytes their-id))) history))
                                 (fail "that history is not of ledger ~a" (subseq their-id 0 8)))
                               ;; its first operator's own part; the rest follows below
                               (dolist (u (loop for u in history while (equalp (up:update-operator-id u) genesis-operator) collect u))
                                 (accept-update node b u))
                               (setf (gethash their-id (node-ledgers node)) b)
                               b)
                             (progn (funcall may-fetch) (follow-ledger node their-id)))))
               (rec base))
          ;; Catch up from the piggybacked history, or from the relay when none came.
          (dolist (u history)
            (when (> (up:update-seq u) (lg:ledger-sequence (record-ledger rec)))
              (accept-update node rec u)))
          (let ((want asked))
            (when (and want (> want (lg:ledger-sequence (record-ledger rec))))
              (funcall may-fetch) (catch-up-to node rec want))
            (unless (equalp (lg:ledger-operator-key (record-ledger rec)) operator)
              (if (and want (< (lg:ledger-sequence (record-ledger rec)) want))
                  (fail "not yet: our replica of ~a is at seq ~a, behind the operator's ~a; retry"
                        (subseq their-id 0 8) (lg:ledger-sequence (record-ledger rec)) want)
                  (fail "history is not this operator's"))))
          (setf (gethash their-id (node-ledgers node)) rec)
          ;; Member policy: a seat on a quorum past its expiry is offered, never owed.
          (let ((e (lg:ledger-quorum-expiry (record-ledger rec))))
            (unless (member-cosigns-post-expiry-p (known-height node) e t *cosign-post-expiry-establishment*)
              (fail "member policy: we do not join a rotation past quorum_expiry ~a" e)))
          (let* ((until (let ((u (w:jget params "membership_until")) (most (+ (known-height node) 4320)))
                          (if (integerp u) (min u most) most)))
                 (verdict (multiple-value-bind (v held) (consent-asked node operator their-id until nil)
                            (case v (:refuse (too-many-joins)) (:on-record (setf until held)))
                            v))
                 (consent (schnorr:schnorr-sign (node-priv node)
                                                (sha256 (cat (ascii->bytes "COLLATERAL_CONSENT") operator (ascii->bytes their-id)))
                                                (random-aux)))
                 (own (own-ledger node))
                 (blob (member-response-blob node operator their-id (w:jget params "chosen_ruleset") until params
                                             (record-id-hex own)))
                 (blob-sig (schnorr:schnorr-sign (node-priv node) (tagged-hash "deposits/quorum-member-response/v1" blob) (random-aux))))
            ;; Record the membership on OUR ledger.
            (when (eq verdict :write)
              (append-operation node own
                                (list :type :quorum-join :operator-id operator :ledger-id their-id :membership-expires until)))
            (respond node event t
                     :result (w:json-object "status" "CONSENT_GRANTED" "consent_signature" (bytes->hex consent)
                                            "membership_expires" until "member_ledger_id" (record-id-hex own)
                                            "member_response" (base64-encode blob) "member_signature" (bytes->hex blob-sig)))))))
      (error (e) (log! node "refused consent: ~a" e) (respond node event nil :error (princ-to-string e))))))

(defun address-spk (node address) (chain:destination (node-chain node) address))

(defun check-relayable (node tx)
  "DEP-20 §3: every output of a rotation must relay — a standard type at or above its dust
   floor — or one bad exit makes the whole rotation unbroadcastable."
  (let ((why (chain:unrelayable (node-chain node) tx))) (when why (fail "~a" why))))

(defvar *judged-spend* nil
  "(TX . PREVOUTS) while a spend is judged: PREVOUTS ((sats . spk)...) in TX's input order, from our
   own chain read or committed by TX's own signatures (BIP341 sighashes commit every input's amount and script).
   Without PREVOUTS, (TX): the spend is known and what its inputs held is asked of the chain.")

(defun judged-splice-prevout (node txid vout owner)
  "DEP-06 §Spend challenge: what the splice-in TXID:VOUT of a recorded move held, for a judge that
   rebuilds the move: (values sats spk).  A move that has confirmed has spent its own splice-in, so
   the UTXO set no longer shows it, and a judge that asked only there rebuilt no rotation with a
   splice-in once it was in a block: every key challenged it, and its lapse convicted its signers
   (signet rehearsal, 2026-12-30).  Read from the spend being judged (*JUDGED-SPEND*: its prevouts
   are our own chain read, or committed by the spend's signatures); else from the output while it
   is unspent; else from the transaction that made it.  A judged spend that does not spend the
   outpoint is not the record's move, whatever the chain shows.  Signals CHAIN-UNREAD when nothing
   shows the output: no verdict, never \"not rebuilt\"."
  (destructuring-bind (&optional tx . prevouts) *judged-spend*
    (let ((i (and tx (position-if (lambda (in) (and (equalp (btx:txin-prev-hash in) txid) (= (btx:txin-prev-index in) vout)))
                                  (btx:tx-inputs tx)))))
      (when (and tx (null i))
        (fail "the spend does not spend the splice-in ~a:~a its record names" (bytes->hex txid) vout))
      (when (and i (< i (length prevouts)))
        (let ((pv (elt prevouts i)))
          (return-from judged-splice-prevout (values (car pv) (cdr pv)))))))
  (let ((info (and (node-chain-fn node) (funcall (node-chain-fn node) txid vout))))
    (when info
      (return-from judged-splice-prevout
        (values (getf info :value-sats) (or (getf info :spk) (p2tr-spk (up:x-only owner) (octets)))))))
  (let ((made (and (node-tx-fn node) (funcall (node-tx-fn node) txid))))
    (if (and made (< vout (length (btx:tx-outputs made))))
        (let ((out (elt (btx:tx-outputs made) vout)))
          (values (btx:txout-value out) (btx:txout-script out)))
        (chain-unread "our chain shows nothing of the splice-in ~a:~a, spent or not" (bytes->hex txid) vout))))

(defun expected-ladder (node rec o height anchor &key judging)
  "DEP-03: the rungs of the rotation the QuorumBegin O (signed at HEIGHT, extending the update
   whose chain hash is ANCHOR) records, built from REC as it stood before O.  The
   new vault is the reserves O's own fields give (members, ledger hash, expiry, ruleset), which
   must be O's reserves_id.  (values rungs prevouts reserves splice new-vault).  A signer looks a
   splice-in up unspent and confirmed (DEP-20 §4); JUDGING, the move may have confirmed and spent
   it (JUDGED-SPLICE-PREVOUT)."
  (multiple-value-bind (cur txid vout sats operator) (named-reserves node rec)
    (let* ((sp (op:field o :splice-in-outpoint))
           (splice (when sp
                     (let ((stxid (subseq sp 0 32)) (svout (be->int sp :start 32)))
                       (multiple-value-bind (ssats sspk)
                           (if judging
                               (judged-splice-prevout node stxid svout (lg:ledger-operator-key (record-ledger rec)))
                               (splice-prevout node stxid svout (lg:ledger-operator-key (record-ledger rec))))
                         (unless (eql (op:field o :splice-in-amount) (* 1000 ssats))
                           (fail "splice_in_amount_msats is not the outpoint's value"))
                         (list stxid svout ssats sspk)))))
           (c (node-chain node))
           (prevouts (chain:spent-outputs c cur txid sats splice))
           (ledger (record-ledger rec))
           (next (vault-of node ledger :operator operator :members (op:field o :quorum-members) :standbys (op:field o :quorum-standbys)
                           :ledger-hash (op:field o :ledger-hash) :quorum-expiry (op:field o :quorum-expiry)
                           :ruleset (or (op:field o :protocol-version) lg:+current-ruleset+)))
           (cutoff (or (op:field o :exit-cutoff-height) (- height lg:+exit-cutoff-margin+))))
      (unless (chain:vault-named-p c next (op:field o :reserves-id))
        (fail "reserves_id is not the reserves the QuorumBegin's quorum gives"))
      (values (chain:rotation-rungs c :vault-txid txid :vault-vout vout :vault-sats sats
                                      :feerate (lg:rotation-feerate ledger)
                                      :voters (length (rs:reserves-voters cur))
                                      :new-vault-spk (rs:reserves-spk next) :extras (settlement ledger height cutoff)
                                      :splice (and splice (subseq splice 0 3))
                                      :splice-vault-p (and splice (equalp (fourth splice) (rs:reserves-spk cur)))
                                      :anchor anchor :collateral-msats (op:field o :collateral-amount)
                                      :max-rungs (if (op:field o :migration-manifest) 1 (chain:max-rungs c)))
              prevouts cur splice next))))

(defun rung-ids (node rungs) (mapcar (lambda (tx) (chain:tx-id (node-chain node) tx)) rungs))

(defun same-rungs-p (node ours theirs)
  "Rung for rung, OURS and THEIRS are the same unsigned transactions."
  (let ((c (node-chain node)))
    (every (lambda (a b) (equalp (chain:tx-unsigned-bytes c a) (chain:tx-unsigned-bytes c b))) ours theirs)))

(defun check-rotation-rungs (node rec o proposed &optional (height (height node)) params)
  "DEP-03 Rotation ordering, step 2: PROPOSED (unsigned rungs, rung order) is, byte for byte, the
   ladder we build for the QuorumBegin O extending our tip, their txids are O's rotation_rungs
   (rung 0's its new outpoint), every output relays, and rung 0's amounts are O's.  Signals
   otherwise.  The vault's input is signed only once O is final, so it has no witness to check; a
   splice-in at the operator's own key has one for every rung, in PARAMS, the request's (DEP-20 §4)."
  (unless proposed (fail "a rotating QuorumBegin must carry rotation_rungs_tx"))
  (unless (and (equalp (chain:tx-id (node-chain node) (first proposed)) (op:field o :new-outpoint-txid))
               (equalp (op:field o :spending-txid) (op:field o :new-outpoint-txid)))
    (fail "rung 0 is not the QuorumBegin's new outpoint"))
  (let ((c (node-chain node)))
      (multiple-value-bind (ours prevouts cur2 splice next)
          (expected-ladder node rec o height (lg:ledger-chain-tip (record-ledger rec)))
        (unless (and ours (= (length ours) (length proposed)) (same-rungs-p node ours proposed))
          (fail "rotation_rungs_tx differ from the DEP-03 ladder we build"))
        ;; DEP-20 §4: a recorded rotation must be broadcastable.  A splice-in whose script is the
        ;; spent vault's own (a migration output, §8.3) is signed by the vault's keys with the
        ;; rungs; any other is the operator's own, and its witness for every rung came with the request.
        (when (and splice (not (equalp (fourth splice) (rs:reserves-spk cur2))))
          (check-splice-witnesses node (record-ledger rec) ours prevouts (lg:ledger-operator-key (record-ledger rec))
                                  (and params (w:jget params "splice_witnesses")) :what "rotation" :who "operator"))
        (unless (eql (op:field o :new-outpoint-vout) (chain:vault-vout c (first ours) next))
          (fail "rung 0 is not the QuorumBegin's new outpoint"))
        (unless (equal (mapcar #'bytes->hex (rung-ids node ours)) (mapcar #'bytes->hex (fr:rotation-rungs o)))
          (fail "rotation_rungs is not the ladder's txids"))
        (dolist (tx proposed) (check-relayable node tx))
        (let* ((ledger (record-ledger rec)) (tx (first proposed))
               (vault-sats (nth-value 3 (named-reserves node rec)))
               (cutoff (or (op:field o :exit-cutoff-height) (- height lg:+exit-cutoff-margin+)))
               (extras (settlement ledger height cutoff))
               (exits-cost (nth-value 3 (settlement ledger height cutoff)))
               (dorm-cost (nth-value 4 (settlement ledger height cutoff)))
               (new (chain:vault-value c tx next)))
          (unless (= new (floor (+ (op:field o :amount) (op:field o :collateral-amount)) 1000))
            (fail "QuorumBegin amounts do not sum to the rotation's new vault"))
          (let* ((added (if splice (third splice) 0))
                 (seated (remove-if-not (lambda (m) (member (lg:member-pubkey m) (op:field o :quorum-members) :test #'same-party-p))
                                        (lg:ledger-next-quorum-members ledger)))
                 (c0 (- (rotation-collateral ledger vault-sats (- (+ vault-sats added) (reduce #'+ extras :key #'cdr) new exits-cost dorm-cost))
                        (* 1000 (+ dorm-cost (nth-value 6 (settlement ledger height cutoff)))))))
            (multiple-value-bind (least most)
                (rotation-collateral-bounds ledger seated c0 (* 1000 added) (* 1000 new) (settled-msats ledger height cutoff))
              (unless (<= least (op:field o :collateral-amount) most)
                (fail "QuorumBegin collateral ~a is outside DEP-20 §3-4's [~a, ~a]" (op:field o :collateral-amount) least most))))))))

(defun check-reference-feerate (node o height)
  "DEP-03: a recorded reference feerate must lie within the bounds the last 6 blocks give."
  (let ((f (op:field o :reference-feerate)) (m (median-feerate node height)))
    (when (and f m)
      (multiple-value-bind (lo hi) (feerate-bounds m)
        (unless (<= lo f hi) (fail "reference feerate ~a outside [~a, ~a] (median ~a)" f lo hi m))))))

(defun check-quorum-begin-vault (node rec o params &optional (height (height node)))
  "A QuorumBegin that rotates a current vault is checked against the unsigned rungs it carries
   (DEP-03 Rotation ordering); one with no current vault (the first) against the chain."
  ;; A vault already spent on chain cannot be rotated, so we never record a rotation of it.  Read
  ;; from the chain, not from what a watch pass has noted: that lags the block by a pass.  Its
  ;; rungs are signed only after it is final, so any confirmed spend of the vault is another's.
  (when (and (has-quorum-begin-p rec) (not (record-fork-p rec)))
    (multiple-value-bind (r txid vout) (ignore-errors (named-reserves node rec))
      (when (and r txid (vault-spent-confirmed-p node txid vout))
        ;; Refused either way (P1 decides which vault such a ledger names), but a vault that never
        ;; existed was not spent (deposits-rust 2bd1eb5 says the same).
        (if (eq (nth-value 7 (ignore-errors (disputed-reserves node rec))) :never-confirmed)
            (fail "the vault the ledger names is not on chain (the rotation recorded to create it never executed): no rotation of it can be spent")
            (fail "the vault was spent on chain: no rotation of it can be spent")))))
  (if (and (has-quorum-begin-p rec) (not (record-fork-p rec)))
      (let ((rungs (mapcar (lambda (h) (chain:parse-tx (node-chain node) (hex->bytes h)))
                           (coerce (or (w:jget params "rotation_rungs_tx") #()) 'list))))
        (check-rotation-rungs node rec o rungs height params)
        (check-reference-feerate node o height))
      (progn (check-reserves-outpoint node rec o) (check-reference-feerate node o height))))

;;; DEP-03 §Fee ladder: every rung of a recorded rotation we hold, (re)broadcast until one confirms.
;;; Rung 0 goes out first, however old its record is.  Rung i + 1 goes out only once rung i has
;;; been broadcast (by us, or seen in our mempool) and 6 blocks have passed since with none
;;; confirmed.  The clock is each rung's own: a record whose signatures came late, or whose
;;; holder was down, starts at rung 0 and pays rung 0's fee.

(defparameter *rung-bump-blocks* 6 "DEP-03: blocks a rung may stay unconfirmed before the next replaces it.")

(defun note-rotation-rungs (node rung0-txid rung-bytes qb-height)
  "Keep RUNG-BYTES (signed, rung order; NIL where unknown) of the rotation whose rung 0 is RUNG0-TXID."
  (let* ((e (gethash rung0-txid (node-inflight-rotations node)))
         (have (and e (getf e :rungs)))
         (n (max (length rung-bytes) (length have)))
         (merged (loop for i below n collect (or (nth i rung-bytes) (nth i have)))))
    (setf (gethash rung0-txid (node-inflight-rotations node))
          (list :rungs merged :qb-height (or qb-height (and e (getf e :qb-height)) 0)
                ;; ((rung . height) ...): the height at which we first broadcast each rung, or saw it
                :sent (and e (getf e :sent))))))

(defun rung-txid (node bytes) (chain:tx-id (node-chain node) (chain:parse-tx (node-chain node) bytes)))

(defun note-rung-sent (node rung0-txid i)
  "Rung I of the move whose rung 0 is RUNG0-TXID was broadcast, or is in our mempool, at our height:
   its six blocks run from the first time (DEP-03 §Fee ladder)."
  (let ((e (gethash rung0-txid (node-inflight-rotations node))))
    (when (and e (not (assoc i (getf e :sent))))
      (setf (gethash rung0-txid (node-inflight-rotations node))
            (list :rungs (getf e :rungs) :qb-height (getf e :qb-height)
                  :sent (acons i (height node) (getf e :sent)))))))

(defun broadcast-rung (node rung0-txid i)
  "Broadcast rung I of the move whose rung 0 is RUNG0-TXID, if we hold it, and start its clock.
   Signals what the broadcast signals."
  (let ((b (nth i (getf (gethash rung0-txid (node-inflight-rotations node)) :rungs))))
    (when (and b (node-broadcast-fn node))
      ;; a broadcast that is refused signals, and starts no clock
      (multiple-value-prog1 (funcall (node-broadcast-fn node) b)
        (note-rung-sent node rung0-txid i)))))

(defun rung-to-broadcast (node rung0-txid)
  "DEP-03 §Fee ladder: the rung of the unconfirmed move whose rung 0 is RUNG0-TXID to broadcast now.
   The highest rung broadcast so far (by us, or one our mempool shows), or the one above it once
   that rung is *RUNG-BUMP-BLOCKS* old and we hold the next; rung 0 while none was broadcast."
  (let* ((e (gethash rung0-txid (node-inflight-rotations node))) (rungs (getf e :rungs)))
    ;; a rung another holder broadcast: our mempool shows the vault it makes
    (when (node-chain-fn node)
      (loop for b in rungs for i from 0
            when (and b (not (assoc i (getf (gethash rung0-txid (node-inflight-rotations node)) :sent)))
                      (ignore-errors (funcall (node-chain-fn node) (rung-txid node b) 0)))
              do (note-rung-sent node rung0-txid i)))
    (let* ((sent (getf (gethash rung0-txid (node-inflight-rotations node)) :sent))
           (top (and sent (reduce #'max sent :key #'car))))
      (cond ((null top) 0)
            ((and (>= (- (height node) (cdr (assoc top sent))) *rung-bump-blocks*) (nth (1+ top) rungs)) (1+ top))
            (t top)))))

(defun handle-rotation-tx (node event)
  "Kind 9107: keep a rung of a recorded rotation to (re)broadcast and bump, as any watcher may."
  (ignore-errors
   (let* ((c (w:parse-json (ev:event-content event)))
          (rec (find-record node (w:jget c "ledger_id")))
          (bytes (hex->bytes (w:jget c "tx")))
          (txid (rung-txid node bytes))
          (qu (and rec (record-update-at rec (w:jget c "sequence"))))
          (o (and qu (op:decode-operation (up:update-message qu))))
          (rungs (and o (member (op:operation-type o) '(:quorum-begin :quorum-removal)) (fr:rotation-rungs o)))
          (i (and rungs (position txid rungs :test #'equalp))))
     (when i
       (note-rotation-rungs node (first rungs) (loop for k from 0 to i collect (and (= k i) bytes)) (up:update-block-height qu))))))

(defun vault-spent-confirmed-p (node txid vout)
  "TXID:VOUT is spent by a CONFIRMED transaction: gone from the confirmed UTXO set (a mempool
   spend leaves it there).  A chain view that takes no mempool switch is asked as it is.  NIL where
   the chain does not answer: that was \"spent\" (found 2026-12-16)."
  (and (node-chain-fn node)
       (null (handler-case (funcall (node-chain-fn node) txid vout nil)
               (program-error () (handler-case (funcall (node-chain-fn node) txid vout) (error () :unread)))
               (error () :unread)))))

(defun vault-spent-p (node txid vout)
  "TXID:VOUT (internal-order bytes), a vault the ledger names, is not unspent in our chain view
   (mempool included).  NIL without a chain view, or where it does not answer: never judged blind."
  (and (node-chain-fn node) (null (handler-case (funcall (node-chain-fn node) txid vout) (error () :unread)))))

(defun rotation-rung-confirmed-p (node qu)
  "Some rung of the rotation QuorumBegin QU has its new vault (output 0) in our chain view."
  (let ((o (op:decode-operation (up:update-message qu))))
    (and (node-chain-fn node)
         (some (lambda (txid) (ignore-errors (funcall (node-chain-fn node) txid 0))) (fr:rotation-rungs o))
         t)))

(defun drive-rotation-rebroadcast (node)
  "DEP-03: rebroadcast every recorded rotation we hold until a rung confirms, moving up a rung
   once the rung below has been out six blocks (RUNG-TO-BROADCAST).  Also resumes the signing of
   a rotation of ours that was recorded but not yet signed (a restart, or too few members answered)."
  (loop for rec in (held-records node)
        when (and (record-owned-p rec) (not (record-fork-p rec)))
          do (let ((r (pending-rotation node rec)))
               (when (and r (getf r :qb-seq))
                 (let ((qu (record-update-at rec (getf r :qb-seq))))
                   (cond
                     ((null qu) (clear-rotation node rec))
                     ;; Its vault is gone (another spend confirmed first): nothing to sign or
                     ;; broadcast, and asking the members again only collects refusals.
                     ((let ((plan (getf r :plan)))
                        (and plan (getf plan :vault-txid)
                             (vault-spent-p node (hex->bytes (getf plan :vault-txid)) (getf plan :vault-vout))
                             (not (rotation-rung-confirmed-p node qu))))
                      (log! node "rotation of ~a: its vault ~a:~a was spent by another transaction; abandoned"
                            (subseq (record-id-hex rec) 0 8) (subseq (getf (getf r :plan) :vault-txid) 0 16)
                            (getf (getf r :plan) :vault-vout))
                      (clear-rotation node rec))
                     (t
                       ;; not beside a call that is gathering them now (BEGIN-QUORUM's): it has
                       ;; asked the keys.  Read again once the gathering is ours: it may just have ended.
                       (gathering-rungs (node rec)
                         (when (getf (pending-rotation node rec) :qb-seq)
                           (handler-case (sign-rotation-rungs node rec qu :timeout 30)
                             (error (c) (log! node "rotation of ~a still awaits its rung signatures: ~a" (subseq (record-id-hex rec) 0 8) c)))))))))))
  (when (and (node-broadcast-fn node) (node-chain-fn node))
    (loop for rung0 being the hash-keys of (node-inflight-rotations node) using (hash-value e)
          do (let* ((rungs (getf e :rungs))
                    ;; by its new vault while that is unspent, and by the transaction itself: a rung
                    ;; whose vault was spent on (the next rotation, a confiscation) is settled too
                    (confs (loop for b in rungs
                                 for txid = (and b (rung-txid node b))
                                 maximize (max (or (and b (getf (ignore-errors (funcall (node-chain-fn node) txid 0)) :confirmations)) 0)
                                               (or (and b (node-tx-confs-fn node) (ignore-errors (funcall (node-tx-confs-fn node) txid))) 0)))))
               ;; The rungs are let go of only once one is settled: one that a reorganisation
               ;; unconfirms is sent again, and so is the rung the schedule names by then.
               (cond
                 ((>= confs (settled-min-confs node)) (remhash rung0 (node-inflight-rotations node)))
                 ((plusp confs))
                 (t (ignore-errors (broadcast-rung node rung0 (rung-to-broadcast node rung0)))))))))

(defun check-reserves-outpoint (node rec o)
  "DEP-05 §QuorumBegin, a QuorumBegin with no vault to rotate: its reserves_id is the script of the quorum it
   declares, under REC's operator, and its outpoint, in our own chain view, is that script's,
   confirmed, unspent and worth reserves + collateral.  What our chain view cannot say refuses for
   now."
  (let* ((vault (vault-of node (record-ledger rec) :operator (lg:ledger-operator-key (record-ledger rec))
                          :members (op:field o :quorum-members) :standbys (op:field o :quorum-standbys)
                          :ledger-hash (op:field o :ledger-hash) :quorum-expiry (op:field o :quorum-expiry)
                          :ruleset (or (op:field o :protocol-version) lg:+current-ruleset+)))
         (spk (rs:reserves-spk vault))
         (want (floor (+ (op:field o :amount) (op:field o :collateral-amount)) 1000)))
    (unless (ignore-errors (chain:vault-named-p (node-chain node) vault (op:field o :reserves-id)))
      (fail "reserves_id ~a is not the vault of the quorum the QuorumBegin declares" (op:field o :reserves-id)))
    (if (null (node-chain-fn node))
        (when *require-chain-view* (fail "not yet: no chain view to see the reserves outpoint in"))
        (let ((info (funcall (node-chain-fn node) (op:field o :new-outpoint-txid) (op:field o :new-outpoint-vout))))   ; internal-order bytes
          (unless info (fail "reserves outpoint not found or spent"))
          (if (getf info :spk)
              (unless (equalp (getf info :spk) spk) (fail "reserves outpoint does not pay reserves_id ~a" (op:field o :reserves-id)))
              (when *require-chain-view* (fail "not yet: our chain view does not give the reserves outpoint's script")))
          (unless (= (getf info :value-sats) want) (fail "reserves outpoint value ~a != ~a" (getf info :value-sats) want))
          ;; DEP-03 §QuorumBegin: 6 on mainnet, 3 on signet, 1 on regtest, as deposits-rust; more if asked
          (let ((need (max (or (node-min-confs node) 1) (deposit-depth node))))
            (unless (>= (getf info :confirmations) need) (fail "not yet: the reserves outpoint has ~a of ~a confirmations" (getf info :confirmations) need)))))))

(defun member-response-blob (node operator their-id ruleset until params own-id)
  "QuorumMemberResponse TLV (deposits-protocol/src/types/quorum_member_response.rs)."
  (tlv:encode
   (remove nil
           (list (cons 1 (int->be 1 2)) (cons 2 (node-pubkey node)) (cons 3 operator)
                 (cons 4 (ascii->bytes their-id)) (cons 5 (ascii->bytes (or ruleset lg:+current-ruleset+)))
                 (cons 6 (ascii->bytes own-id))
                 ;; ADVERSARY :withhold-rulesets — a member that declares fewer rulesets (red team:
                 ;; DEP-18's refusal of a ruleset a seated member did not declare).
                 (cons 7 (apply #'cat (mapcar (lambda (s) (cat (octets (length s)) (ascii->bytes s)))
                                              (set-difference lg:+supported-rulesets+ (getf (node-adversary node) :withhold-rulesets)
                                                              :test #'string=))))
                 (let ((v (w:jget params "min_fee_bps"))) (and v (cons 10 (int->be v 2))))
                 (let ((v (w:jget params "min_fee_fixed"))) (and v (cons 11 (int->be v 8))))
                 (let ((v (w:jget params "max_fee_period"))) (and v (cons 12 (int->be v 4))))
                 (and (integerp until) (cons 13 (int->be until 4)))))))

;;; ---------------------------------------------------------------------------
;;; DEP-10 funding offers (we are the operator, or a member cosigning one)

(defun offer-terms-digest (ledger-id-hex offer operator33)
  "DEP-10: the digest OPERATOR33 signed of OFFER, a JSON object that names its terms (an answer of
   make_offer or a cosign_offer request), by the signature the object carries; fails unless it verifies.
   Second value: that signature."
  (flet ((bytes (k n) (let ((b (ignore-errors (hex->bytes (w:jget offer k))))) (if (= (length b) n) b (fail "the offer has no ~a" k))))
         (int (k bits) (let ((v (w:jget offer k))) (if (typep v `(unsigned-byte ,bits)) v (fail "the offer has no ~a" k)))))
    (let* ((address (w:jget offer "funding_address")) (sig (bytes "operator_signature" 64))
           (digest (progn (unless (and (stringp address) (< 0 (length address) 256) (every (lambda (c) (< (char-code c) 128)) address))
                            (fail "the offer has no funding_address"))
                          (lg:offer-digest ledger-id-hex (bytes "offer_id" 32) (bytes "deposit_id" 16) address
                                           (int "deadline_block" 32) (int "min_sats" 64) (int "max_sats" 64)))))
      (unless (ignore-errors (schnorr:schnorr-verify (up:x-only operator33) digest sig))
        (fail "the operator's signature on the offer does not verify"))
      (values digest sig))))

(defun offer-address (node offer-id)
  "A key-path P2TR of our key committing OFFER-ID (tweaked by it), so each offer's payments are its own."
  (let ((spk (p2tr-spk (up:x-only (node-pubkey node)) (sha256 offer-id))))
    (values (cl-consensus.encoding:segwit-encode (rs:hrp-for (intern (string-upcase (node-network node)) :keyword)) 1
                                                 (subseq spk 2))
            spk)))

;;; DEP-10 §Obligation Limits: "The operator must not create offers or invoices that would push total
;;; obligations above" the reserves.  An offer or an invoice is a promise to credit: once it is paid
;;; the operator owes the credit (DEP-06 uncredited payments) and the fold refuses a credit past
;;; reserves (DEP-05), so the room is checked when the promise is made, against every promise still
;;; open, and never after the payer has paid.

(defparameter +offer-grace-blocks+ 6 "An offer still counts this many blocks past its deadline (its payment confirms by the deadline; we may see it late).")
(defparameter +invoice-grace-seconds+ 600 "An invoice still counts this long past its expiry.")

;;; Operator policy (DEP-10 §Obligation Limits, "MAY refuse"): make_offer and make_invoice are
;;; anyone's to ask, and a promise holds room until it lapses.  Unbounded, one free request for all
;;; the room, open for years, stops every deposit on the ledger (2026-12).  So an offer is open for
;;; at most *MAX-OFFER-BLOCKS*, and at most *UNBACKED-PROMISE-SHARE-BPS* of the free room is held
;;; for deposits that do not hold as much themselves.  A promise is backed, up to its deposit's
;;; balance, when the deposit's own key asked for it.  Nothing here is judged: it only refuses.
;;; Pinned by inspect/vectors/promise_policy.json, shared with deposits-rust.

(defparameter *max-offer-blocks* 1008
  "The most blocks an offer we make stays open: about a week, as long as a lock may be held by
   default.  Long enough for an exit that pays the offer to wait for its source's next rotation
   (DEP-20 §10).")
(defparameter *unbacked-promise-share-bps* 5000
  "Of the free room (reserves less obligations and an accepted migration), the share, in basis
   points, that promises not backed by their deposit's own balance may hold.")

(defun requester-keys (event)
  "The x-only keys (hex) EVENT speaks with: its sender, and the account it is attested for (DEP-04
   §Subkeys: v, and va its BIP-340 signature over SHA256(\"nostr301:\" || sender))."
  (let ((sender (ev:event-pubkey event)) (v (ev:first-tag-value event "v")) (va (ev:first-tag-value event "va")))
    (cons sender
          (and (stringp v) (= (length v) 64) (stringp va) (= (length va) 128)
               (ignore-errors (schnorr:schnorr-verify (hex->bytes v) (sha256 (ascii->bytes (concatenate 'string "nostr301:" sender)))
                                                      (hex->bytes va)))
               (list v)))))

(defun descriptor-names-key-p (descriptor x-only-hex)
  "Whether X-ONLY-HEX is the x coordinate of a compressed key written in DESCRIPTOR."
  (let ((d (string-downcase descriptor)) (x (string-downcase x-only-hex)))
    (and (= (length x) 64)
         (or (search (concatenate 'string "02" x) d) (search (concatenate 'string "03" x) d))
         t)))

(defun requester-owns-p (event descriptor)
  "Whether EVENT was sent by a key of DESCRIPTOR (or by one attested for it)."
  (and event descriptor (some (lambda (k) (descriptor-names-key-p descriptor k)) (requester-keys event)) t))

(defstruct (offer-watch (:conc-name ow-))
  scanned        ; the last height whose block the watch has read, NIL before the first
  hashes         ; ((height . hash) ...) of the blocks it read, newest first
  owed           ; ((offer-id txid vout sats height) ...): payments read from a block and not credited yet
  tried-at)      ; the tip OWED was last tried at (not persisted)

(defun offer-open-p (node offer)
  "Whether OFFER may still be owed a payment we have not read.  Only its deadline ends an offer
   (DEP-10 §Completion), whatever we hold it as: it is open until the tip is +OFFER-GRACE-BLOCKS+
   past the deadline and, where we watch blocks, the watch has read through the deadline."
  (let ((tip (height node)) (deadline (getf offer :deadline)))
    (or (<= tip (+ deadline +offer-grace-blocks+))
        (and (node-block-outputs-fn node)
             (let ((scanned (ow-scanned (offer-watch-state node)))) (or (null scanned) (< scanned deadline)))))))

(defun open-promises (node rec &key (now (get-universal-time)))
  "((deposit-id amount-msats by-owner) ...): what REC may still have to credit.  Unpaid invoices
   not yet expired; every offer still open, at its maximum, completed or not (a second payment is
   owed as the first); and payments the watch read for an offer since closed and has not credited."
  (append
   (loop for inv being the hash-values of (node-invoices node)
         when (and (eq (getf inv :rec) rec)
                   (<= now (+ (or (getf inv :created) now) (or (getf inv :expiry) 3600) +invoice-grace-seconds+)))
           collect (list (getf inv :deposit-id) (getf inv :amount) (getf inv :by-owner)))
   (loop for offer being the hash-values of (record-offers rec)
         when (offer-open-p node offer)
           collect (list (getf offer :deposit-id) (* 1000 (getf offer :max)) (getf offer :by-owner)))
   (and (node-block-outputs-fn node)
        (loop for (oid txid vout sats) in (ow-owed (offer-watch-state node))
              for offer = (gethash oid (record-offers rec))
              when (and offer (not (offer-open-p node offer)) (not (offer-credit rec offer txid vout)))
                collect (list (getf offer :deposit-id) (* 1000 (min sats (getf offer :max))) (getf offer :by-owner))))))

(defun accepted-msats (node rec)
  "What REC must keep room for beside its promises: an outstanding DormancyAccept's total."
  (let ((ledger (record-ledger rec)))
    (if (lg::accept-outstanding-p ledger (height node)) (getf (lg:ledger-dormancy-accept ledger) :total) 0)))

(defun promised-msats (node rec &key (now (get-universal-time)))
  "What REC's open promises could still add to its obligations, an outstanding DormancyAccept's
   total included."
  (+ (reduce #'+ (open-promises node rec :now now) :key #'second) (accepted-msats node rec)))

(defun promise-refusal (reserves owed promised more what)
  "NIL, or why a promise of MORE msats may not be made on a ledger with RESERVES, OWED to its
   deposits and PROMISED in promises still open.  Pinned by reserve_rules.json (`promises`) and
   promise_policy.json, shared with deposits-rust."
  (when (> (+ owed promised more) reserves)
    (format nil "~a refused: would exceed reserves: ~a owed + ~a promised + ~a > ~a msat" what owed promised more reserves)))

(defun unbacked-msats (promises balance-of)
  "Of PROMISES ((deposit-id amount by-owner) ...), what their deposits' own balances do not back:
   a deposit backs, up to its balance (BALANCE-OF its id), the promises its own key asked for."
  (let ((by-owner (make-hash-table :test #'equalp)) (total 0))
    (loop for (id amount owner) in promises
          do (incf total amount) (when owner (incf (gethash id by-owner 0) amount)))
    (- total (loop for id being the hash-keys of by-owner using (hash-value asked)
                   sum (min asked (funcall balance-of id))))))

(defun promise-policy-refusal (&key what reserves owed accepted open balance-of deposit amount owner blocks-valid
                                 (max-offer-blocks *max-offer-blocks*) (share-bps *unbacked-promise-share-bps*))
  "NIL, or why this operator does not promise AMOUNT msats to DEPOSIT (WHAT: \"offer\" or
   \"invoice\"; OWNER: its own key asks; BLOCKS-VALID: an offer's lifetime) on a ledger with
   RESERVES, OWED to its deposits, ACCEPTED for a migration and OPEN promises
   ((deposit-id amount by-owner) ...).  In order: the offer's lifetime, the reserves (never a
   promise we could not credit), then the share of the free room left to unbacked promises."
  (or (and blocks-valid (> blocks-valid max-offer-blocks)
           (format nil "~a refused: open for ~a blocks, the most is ~a" what blocks-valid max-offer-blocks))
      (promise-refusal reserves owed (+ accepted (reduce #'+ open :key #'second)) amount what)
      (let* ((before (unbacked-msats open balance-of))
             (after (unbacked-msats (cons (list deposit amount owner) open) balance-of))
             (cap (floor (* (max 0 (- reserves owed accepted)) share-bps) 10000)))
        (and (> after before) (> after cap)
             (format nil "~a refused: ~a msat would be held for deposits that do not hold as much, the most is ~a" what after cap)))))

;;; An offer paid again and again (2026-12-16).  Every output that pays an offer's address by its
;;; deadline is owed its own credit (DEP-10 §Completion) and convicts us uncredited (DEP-06), while
;;; a promise holds its maximum once.  Whoever held one offer paid it until the credits filled the
;;; reserves, then once more: we could not credit that payment, our members disputed us on it, and
;;; the confiscation paid the payer back.  What DEP-06 judges is that an OnchainCredit names the
;;; output, not its amount.  So a payment the room cannot hold in full is credited what the room
;;; holds, and one it cannot hold at all is credited 1 msat out of a slack that nothing else may
;;; take: promises and our own credits stop *REPEAT-CREDIT-SLACK-MSAT* short of the reserves.  The
;;; rest of such a payment stays with us on the chain, owed back to its payer by hand (logged);
;;; nothing here refunds it.
;;;
;;; The slack is that many payments nobody was promised.  Past it one is owed and cannot be credited,
;;; and from its due block we sign nothing: whoever makes that many has stopped the ledger.  Each is an
;;; output of 330 sats or more and its fees, kept by us.  So 1,000,000 msat (the default, 2026-12-16;
;;; it was 1000) makes it 1,000,000 payments and 330,000,000 sats, and costs 1000 sats of room.
(defconstant +repeat-credit-slack-default-msat+ 1000000)
(defun slack-setting (text)
  "What CLD_REPEAT_CREDIT_SLACK_MSAT says: a whole number below 2^64, else the default."
  (let ((n (and text (ignore-errors (parse-integer text))))) (if (and n (<= 0 n (1- (expt 2 64)))) n +repeat-credit-slack-default-msat+)))
(defparameter *repeat-credit-slack-msat* (slack-setting (uiop:getenv "CLD_REPEAT_CREDIT_SLACK_MSAT"))
  "Room, in msat, kept from every promise and direct credit, for the 1 msat credits that answer
   payments the ledger has no room for.  Operator policy, never judged; DEPOSITS_REPEAT_CREDIT_SLACK_MSAT
   in deposits-rust, with the same default.")

(defvar *slack-alarms* (make-hash-table :test #'equal :synchronized t) "(node pubkey . ledger id) -> the slack left when we last said it runs out.")

(defun slack-alarm-p (slack left last)
  "Whether to say that LEFT msat of SLACK are left, LAST being what was left when we last did (or NIL):
   when half is gone, and again each time half of what was left then is."
  (and (<= (* 2 left) slack) (plusp slack) (or (null last) (and (< left last) (<= (* 2 left) last)))))

(defun note-slack (node rec left)
  "After a credit that leaves LEFT msat of REC's reserves free: say so while there is time to act."
  (let ((key (cons (node-pubkey-hex node) (record-id-hex rec))) (slack *repeat-credit-slack-msat*) (left (max 0 left)))
    (cond ((> (* 2 left) slack) (remhash key *slack-alarms*))
          ((slack-alarm-p slack left (gethash key *slack-alarms*))
           (setf (gethash key *slack-alarms*) left)
           (log! node "WARNING: SLACK RUNNING OUT on ledger ~a: ~a of ~a msat left.  Each payment to an offer that the ledger has no room for takes 1 msat of it; after the last, such a payment cannot be credited and stops the ledger.  Unless you have just raised the setting or lost reserves, someone is paying offers again and again to do that: make room (more reserves, or deposits paid out) and make no new offers"
                 (subseq (record-id-hex rec) 0 16) left slack)))))

(defun promisable-reserves (ledger)
  "LEDGER's reserves less the slack kept for payments nobody was promised."
  (max 0 (- (lg:ledger-reserves-amount ledger) *repeat-credit-slack-msat*)))

(defun check-promise-room (node rec deposit-id amount-msats what &key owner blocks-valid)
  "Fail unless we may promise AMOUNT-MSATS to DEPOSIT-ID on REC (PROMISE-POLICY-REFUSAL).  A ledger
   the fold does not hold to its reserves is held only to the offer lifetime."
  (let* ((ledger (record-ledger rec))
         (why (if (lg::%reserves-bind-p ledger)
                  ;; The slack stays free: the reserves a promise may count on are that much less.  The
                  ;; share left to unbacked promises is of the whole free room, as the shared vector has it.
                  (or (and (not (and blocks-valid (> blocks-valid *max-offer-blocks*)))
                           (promise-refusal (promisable-reserves ledger) (lg:total-obligations ledger) (promised-msats node rec) amount-msats what))
                      (promise-policy-refusal
                       :what what :reserves (lg:ledger-reserves-amount ledger) :owed (lg:total-obligations ledger)
                       :accepted (accepted-msats node rec) :open (open-promises node rec)
                       :balance-of (lambda (id) (let ((d (gethash id (lg:ledger-deposits ledger)))) (if d (lg:deposit-balance d) 0)))
                       :deposit deposit-id :amount amount-msats :owner owner :blocks-valid blocks-valid))
                  (and blocks-valid (> blocks-valid *max-offer-blocks*)
                       (format nil "~a refused: open for ~a blocks, the most is ~a" what blocks-valid *max-offer-blocks*)))))
    (when why (fail "~a" why))))

(defun check-direct-credit-room (node rec amount-msats)
  "An operator's own credit (the control socket's) must leave room for what it has promised."
  (let* ((ledger (record-ledger rec))
         (why (and (lg::%reserves-bind-p ledger)
                   (promise-refusal (promisable-reserves ledger) (lg:total-obligations ledger)
                                    (promised-msats node rec) amount-msats "credit"))))
    (when why (fail "~a" why))))

(defvar *max-promised-descriptor-bytes* 8192
  "The longest descriptor we promise a credit under where the quorum declares no shorter limit (DEP-08):
   its DepositOpen must still reach the members, encrypted, in one relay event.")

(defun strict-member-refusal (op)
  "Why we do not seat the member OP, a QuorumAddMember, names: its limit on descriptors is below what we
   promise credits under, and the offers we signed outlive the quorum that would have opened their deposits."
  (let ((max (and (eq (op:operation-type op) :quorum-add-member) (op:field op :max-descriptor-bytes))))
    (when (and max (< max *max-promised-descriptor-bytes*))
      (format nil "a member that takes descriptors of ~a bytes at most: we promise credits under ~a" max *max-promised-descriptor-bytes*))))

(defun check-promised-descriptor (rec descriptor)
  "Fail unless the deposit of DESCRIPTOR is open on REC, or can be.  An offer is a debt from the moment a
   payment to it confirms, and its first credit needs the deposit: one whose DepositOpen no member cosigns
   can never be paid, and a payment to it, of any size, convicted us, or stopped our ledger at the block it was due."
  (unless (stringp descriptor) (fail "offer refused: a descriptor is a string"))
  (unless (gethash (op:deposit-id descriptor) (lg:ledger-deposits (record-ledger rec)))
    (let ((long (length (sb-ext:string-to-octets descriptor :external-format :utf-8)))
          (why (cf:descriptor-refusal (record-ledger rec) (list :type :deposit-open :descriptor descriptor))))
      (when (> long *max-promised-descriptor-bytes*)
        (fail "offer refused: a descriptor of ~a bytes, the most is ~a" long *max-promised-descriptor-bytes*))
      (when why (fail "offer refused: ~a" why)))))

;;; DEP-10 §Offers: an offer cosigned by a member of a quorum whose term is over commits nobody, and a payment
;;; to one is credited by nobody while the ledger has no operator that may take it.  So none is given, cosigned
;;; or taken then (vector offer_term.json; wallet-seat-check RUN, 2026-12-23: an honest operator gave one after
;;; its quorum ended, cosigned by a member of that quorum, and the wallet took it).

(defun offer-term-refusal (quorum-state expiry height vacant)
  "Why no offer is given on a ledger whose QUORUM-STATE is :PRE-QUORUM or :ACTIVE, its QuorumBegin's EXPIRY (NIL
   or 0 when none is recorded), at HEIGHT; VACANT when it has no operator, or its seated winner has not recorded
   its first rotation (DEP-23 §7, §8.4: such a ledger takes no credit).  :VACANT, :TERM-OVER, or NIL (before any
   quorum an offer is given that nobody cosigns, as before)."
  (cond ((eq quorum-state :pre-quorum) nil)
        (vacant :vacant)
        ((and expiry (plusp expiry) height (>= height expiry)) :term-over)))

(defun offer-term-sentence (why expiry height)
  (ecase why
    (:vacant "the ledger has no operator that may take a payment")
    (:term-over (format nil "its quorum's term ended at block ~d, and it is block ~d" expiry height))))

(defun ledger-takes-no-credit-p (ledger)
  "Whether LEDGER is vacant, or its seated winner has not recorded its first rotation."
  (and (or (lg:ledger-vacant ledger) (lg:ledger-seated ledger)) t))

(defun check-offer-term (node rec)
  "Fail when no offer is given or cosigned on REC's ledger now (OFFER-TERM-REFUSAL); nor does a key that holds a
   proof against its operator cosign one (DEP-23 §4)."
  (let* ((l (record-ledger rec)) (height (known-height node)) (expiry (lg:ledger-quorum-expiry l))
         (why (offer-term-refusal (lg:ledger-quorum-state l) expiry height (ledger-takes-no-credit-p l))))
    (when why (fail "no offer: ~a" (offer-term-sentence why expiry height)))
    (when (getf (gethash (record-id-hex rec) (node-pending-removals node)) :proofs)
      (fail "no offer: we hold a proof against this ledger's operator"))))

(defun make-offer (node rec descriptor max-sats min-sats blocks-valid &key by-owner)
  "DEP-10: a funding offer for DESCRIPTOR's deposit, cosigned by a member once the quorum is
   active.  BY-OWNER: the deposit's own key asked.  Returns the response object."
  (unless (< 0 min-sats max-sats) (fail "need 0 < min_sats < max_sats"))
  (unless (and (integerp blocks-valid) (plusp blocks-valid)) (fail "blocks_valid must be a positive number of blocks"))
  (check-vault-not-robbed node rec)
  (check-offer-term node rec)
  (check-promised-descriptor rec descriptor)
  (check-promise-room node rec (op:deposit-id descriptor) (* 1000 max-sats) "offer" :owner by-owner :blocks-valid blocks-valid)
  (let* ((offer-id (random-aux)) (deadline (+ (known-height node) blocks-valid)))
    (multiple-value-bind (address spk) (offer-address node offer-id)
      (let* ((id (record-id-hex rec)) (deposit-id (op:deposit-id descriptor))
             ;; ADVERSARY :offer-signature — an operator whose offers are no evidence against it: :none
             ;; sends them unsigned, :bad under its signature on other terms.
             (how (getf (node-adversary node) :offer-signature))
             (sig (schnorr:schnorr-sign (node-priv node) (lg:offer-digest id offer-id deposit-id address deadline min-sats
                                                                          (if (eq how :bad) (1+ max-sats) max-sats))
                                        (random-aux)))
             (terms (append (list "offer_id" (bytes->hex offer-id) "operator_id" (bytes->hex (writing-key node rec))
                                  "deposit_id" (bytes->hex deposit-id) "funding_address" address "deadline_block" deadline
                                  "max_sats" max-sats "min_sats" min-sats)
                            (unless (eq how :none) (list "operator_signature" (bytes->hex sig)))))
             (cosign nil))
        ;; Kept before anyone sees our signature: with it, any member we ever seat can cosign the offer,
        ;; whether or not it answers us, and a payment to it is then owed (DEP-10 §Completion).
        (setf (gethash offer-id (record-offers rec))
              (list :offer-id offer-id :descriptor descriptor :deposit-id deposit-id
                    :address address :spk spk :deadline deadline :min min-sats :max max-sats :status :pending
                    :created (- deadline blocks-valid) :by-owner by-owner :signature sig))
        (save-offers node rec)
        (when (eq (lg:ledger-quorum-state (record-ledger rec)) :active)
          ;; Whoever holds a copy of the ledger may answer: a member it had before and whose copy is behind
          ;; still thinks it sits (signet copy, 2026-12-17), and a wallet refuses that one's signature.
          (let ((members (lg:ledger-quorum-members (record-ledger rec)))
                (digest (lg:offer-digest id offer-id deposit-id address deadline min-sats max-sats)))
            (flet ((cosigned (r)
                     (ignore-errors
                      (let* ((res (w:jget r "result")) (res (if (stringp res) (w:parse-json res) res)) (pk (hex->bytes (w:jget res "cosigner_pubkey"))))
                        (and (member pk members :key #'lg:member-pubkey :test #'same-party-p)
                             (schnorr:schnorr-verify (up:x-only pk) (lg:signed-offer-cosign-digest digest (writing-key node rec) sig   ; the operator_id of the terms
                                                      (hex->bytes (w:jget res "member_ledger_hash_hex")))
                                                     (hex->bytes (w:jget res "signature_hex")))
                             res)))))
              (setf cosign (some #'cosigned (send-request node id "cosign_offer" (apply #'w:json-object terms) :want 1 :successes-only t :counts #'cosigned)))
              (unless cosign (fail "no member cosigned the offer")))))
        (apply #'w:json-object
               (append terms
                       (list "credit_confirmations" (deposit-depth node) "cosign_required" (and cosign t))
                       (when cosign (list "cosigner_pubkey" (w:jget cosign "cosigner_pubkey")
                                          "cosigner_ledger_hash" (w:jget cosign "member_ledger_hash_hex")
                                          "cosign_signature" (w:jget cosign "signature_hex")))))))))

;;; An offer is a debt for as long as its evidence can convict us (DEP-06 §The payment): the member's
;;; cosignature and any output paying its address by its deadline, whether or not a completion was
;;; ever sent and whatever we remember of the offer.  So offers are kept on disk (they were in
;;; memory only: after a restart a completion met "unknown offer", the payment stayed uncredited
;;; and its proof was true), every payment to one is credited (not only the first), and the
;;; addresses are watched (DRIVE-OFFER-WATCH) instead of waiting to be told.

(defun offers-file (node rec)
  (and (node-data-dir node)
       (merge-pathnames (format nil "offers_~a.sexp" (subseq (record-id-hex rec) 0 16)) (node-data-dir node))))

(defun save-offers (node rec)
  "Persist REC's offers (write beside, rename): what we owe must survive us."
  (let ((f (and (record-owned-p rec) (not (record-fork-p rec)) (offers-file node rec))))
    (when f
      (ensure-directories-exist f)
      (let ((tmp (make-pathname :type "tmp" :defaults f))
            (offers (loop for o being the hash-values of (record-offers rec)
                          collect (list :offer-id (bytes->hex (getf o :offer-id)) :descriptor (getf o :descriptor)
                                        :deposit-id (bytes->hex (getf o :deposit-id)) :address (getf o :address)
                                        :spk (bytes->hex (getf o :spk)) :deadline (getf o :deadline)
                                        :min (getf o :min) :max (getf o :max) :status (getf o :status) :credited (getf o :credited)
                                        :created (getf o :created) :by-owner (getf o :by-owner)
                                        :signature (and (getf o :signature) (bytes->hex (getf o :signature)))
                                        :credits (loop for (txid vout msat) in (getf o :credits)
                                                       collect (list (bytes->hex txid) vout msat))))))
        (with-open-file (out tmp :direction :output :if-exists :supersede)
          (with-standard-io-syntax (let ((*print-readably* nil)) (prin1 offers out))))
        (uiop:rename-file-overwriting-target tmp f)))))

(defun load-offers (node)
  "Every offer we made on a ledger we operate, back from disk."
  (loop for rec in (held-records node)
        when (and (record-owned-p rec) (not (record-fork-p rec)))
          do (let ((f (offers-file node rec)))
               (when (and f (probe-file f))
                 (dolist (o (ignore-errors (with-open-file (in f) (with-standard-io-syntax (let ((*read-eval* nil)) (read in))))))
                   (ignore-errors
                    (let ((id (hex->bytes (getf o :offer-id))))
                      (unless (gethash id (record-offers rec))
                        (setf (gethash id (record-offers rec))
                              (list :offer-id id :descriptor (getf o :descriptor) :deposit-id (hex->bytes (getf o :deposit-id))
                                    :address (getf o :address) :spk (hex->bytes (getf o :spk)) :deadline (getf o :deadline)
                                    :min (getf o :min) :max (getf o :max) :status (getf o :status) :credited (getf o :credited)
                                    :created (getf o :created) :by-owner (getf o :by-owner)
                                    :signature (and (getf o :signature) (hex->bytes (getf o :signature)))
                                    :credits (loop for (txid vout msat) in (getf o :credits)
                                                   collect (list (hex->bytes txid) vout msat))))))))))))

(defun offer-credit (rec offer txid vout)
  "What we credited output VOUT of TXID for under OFFER (msat), or NIL: by the offer's own record,
   or by an OnchainCredit naming it in REC's history, however old."
  (let ((c (find-if (lambda (c) (and (equalp (first c) txid) (eql (second c) vout))) (getf offer :credits))))
    (cond (c (third c))
          ((fr::onchain-credited-p (credit-updates rec) most-positive-fixnum txid vout) (or (getf offer :credited) 0)))))

(define-condition offer-refused (simple-error) ()
  (:documentation "A payment an offer does not owe a credit: below its minimum, or confirmed after its deadline.
   Final for that output, where any other failure to credit is tried again."))

(define-condition credit-not-yet (simple-error) ()
  (:documentation "A payment not yet deep enough to credit (DEP-10 §Depth): the watch credits it when it is."))

(defun offer-credit-room (node rec offer txid vout full)
  "What REC can still take for output VOUT of TXID, FULL msat owed to OFFER, once every other promise is
   kept and the slack is left alone, and what it has free with the slack: (values room free).  What OFFER
   itself holds is this payment's to use: its maximum while it is open, then what the watch read.
   Its first payment was promised, so it is not cut short to keep the slack: that matters only where the slack
   was raised, or reserves were lost, after the promise."
  (let* ((ledger (record-ledger rec))
         (own (cond ((offer-open-p node offer) (* 1000 (getf offer :max)))
                    ((and (node-block-outputs-fn node)
                          (find-if (lambda (o) (and (equalp (second o) txid) (eql (third o) vout))) (ow-owed (offer-watch-state node))))
                     full)
                    (t 0)))
         (free (- (lg:ledger-reserves-amount ledger) (lg:total-obligations ledger) (- (promised-msats node rec) own)))
         (first-p (and (null (getf offer :credits)) (not (eq (getf offer :status) :completed))
                       ;; the offer's own record can lag the ledger after a crash
                       (notany (lambda (u) (equal (op:field (op:update-op u) :funding-address) (getf offer :address)))
                               (record-updates-of rec :onchain-credit))))
         (room (- free *repeat-credit-slack-msat*)))
    (values (if (and first-p (<= full (min free own))) full room) free)))

(defun credit-offer-output (node rec offer-id txid vout sats confirmed-height)
  "DEP-10 §Completion: credit output VOUT of TXID, SATS to the offer's address, confirmed at
   CONFIRMED-HEIGHT (the caller read all three from the chain), once.  Returns the msat credited,
   and T as a second value when another caller had credited it already."
  (let ((offer (or (gethash offer-id (record-offers rec)) (fail "unknown offer"))) (*crediting-offers* t))
    (let ((done (offer-credit rec offer txid vout))) (when done (return-from credit-offer-output done)))
    (when (> confirmed-height (getf offer :deadline))
      (error 'offer-refused :format-control "funding confirmed after the offer's deadline ~a" :format-arguments (list (getf offer :deadline))))
    (when (< sats (getf offer :min))
      (error 'offer-refused :format-control "funding ~a sats below the minimum ~a" :format-arguments (list sats (getf offer :min))))
    ;; Before anything is recorded, the deposit it would open included: what a reorganisation takes back
    ;; now leaves nothing on the ledger.
    (let ((confs (1+ (- (height node) confirmed-height))))
      (when (< confs (deposit-depth node))
        (error 'credit-not-yet :format-control "not yet: the payment has ~a of ~a confirmations" :format-arguments (list (max 0 confs) (deposit-depth node)))))

    ;; Decided and committed as one step (2026-12-16: one payment was credited twice when a named
    ;; completion overlapped the watch).  Whether the output is credited already, and the room it
    ;; may take, were read before the append lock and never again under it, so two callers each
    ;; found it uncredited and each appended a credit, which the members cosigned.  Both are read
    ;; where the operation is built, under the lock, on the history the credit extends.
    (let* ((full (* 1000 (min sats (getf offer :max)))) (id (getf offer :deposit-id)) (msat nil) (left nil))
      (catch 'deposit-open
        (append-operation node rec nil
                          :op-fn (lambda (tip) (declare (ignore tip))
                                   (when (gethash id (lg:ledger-deposits (record-ledger rec))) (throw 'deposit-open nil))
                                   (list :type :deposit-open :deposit-id id :descriptor (getf offer :descriptor)
                                         :fees (op:make-fees :frequency-blocks 2016) :receive-requires-sig nil))))
      (let ((before (catch 'credited
                      (append-operation
                       node rec nil
                       :op-fn (lambda (tip) (declare (ignore tip))
                                (let* ((offer (gethash offer-id (record-offers rec)))
                                       (done (offer-credit rec offer txid vout))
                                       (ledger (record-ledger rec)))
                                  (when done (throw 'credited done))
                                  (setf msat full left nil)
                                  (when (lg::%reserves-bind-p ledger)
                                    (multiple-value-bind (room free) (offer-credit-room node rec offer txid vout full)
                                      (setf msat (if (<= full room) full (max 1 room)) left (- free msat))))
                                  (list :type :onchain-credit :txid txid :vout vout :deposit-id id
                                        :amount msat :funding-address (getf offer :address)))))
                      nil)))
        (when before (return-from credit-offer-output (values before t))))
      (when left (note-slack node rec left))
      (when (< msat full)
        (log! node "offer ~a: payment ~a:~a credited ~a msat of ~a: the ledger has no room for more; ~a msat of it are owed back to its payer on the chain"
              (subseq (bytes->hex offer-id) 0 16) (subseq (txid-hex txid) 0 16) vout msat full (- (* 1000 sats) msat)))
      ;; The offer's own record follows the ledger and is not what says "credited": lost in a crash
      ;; here, the OnchainCredit on the ledger still answers OFFER-CREDIT.
      (let ((o (gethash offer-id (record-offers rec))))
        (push (list txid vout msat) (getf o :credits))
        (unless (eq (getf o :status) :completed) (setf (getf o :status) :completed (getf o :credited) msat))
        (setf (gethash offer-id (record-offers rec)) o))
      (save-offers node rec)
      msat)))

(defun complete-offer (node rec offer-id txid vout)
  "DEP-10 §Completion, when someone names the payment: credit output VOUT of TXID if it pays the
   offer's address and confirmed at a height <= its deadline; the credit is the output's value
   (capped at the maximum).  Every such output is owed its own credit, once: a completed offer
   still credits a second payment.  This reads the output from the UTXO set, so one already spent
   is not found here: the watch (DRIVE-OFFER-WATCH), which reads blocks, credits it."
  (let ((offer (or (gethash offer-id (record-offers rec)) (fail "unknown offer"))))
    (let ((done (offer-credit rec offer txid vout))) (when done (return-from complete-offer done)))
    (let ((info (or (and (node-chain-fn node) (funcall (node-chain-fn node) txid vout)) (fail "no such unspent output"))))
      (unless (equalp (getf info :spk) (getf offer :spk)) (fail "the output does not pay the offer's address"))
      (let ((confs (or (getf info :confirmations) 0)))
        (unless (plusp confs)
          (error 'credit-not-yet :format-control "not yet: the payment has 0 of ~a confirmations" :format-arguments (list (deposit-depth node))))
        (credit-offer-output node rec offer-id txid vout (getf info :value-sats)
                             (or (output-block-height node info) (- (height node) (1- confs))))))))

;;; The watch reads blocks, not the UTXO set.  It first asked bitcoind for the coins at each
;;; offer's address (scantxoutset), once per offer per block.  That call flushes the chainstate
;;; under cs_main: on regtest (2026-12) back-to-back scans with the disk loaded kept getblockcount
;;; waiting 13 s and were part of what froze every node for minutes; it costs far more on mainnet;
;;; and it cannot see a payment that was spent before it looked.  Now each new block is read once
;;; and its outputs are matched against every watched address, however many there are.

(defparameter *offer-watch-past-deadline* 144
  "Blocks past its deadline an offer stays watched: nothing confirmed after the deadline is owed,
   but a reorganisation within this depth is scanned again for it.")
(defparameter *offer-watch-blocks-per-pass* 24
  "The most blocks one pass reads: a restart, or a watch that fell behind, catches up over passes.")
(defparameter *offer-watch-kept-hashes* 288
  "How many scanned blocks' hashes are kept, to find where a reorganisation left our scan.")

(defun offer-watch-file (node)
  (and (node-data-dir node) (merge-pathnames "offer-watch.sexp" (node-data-dir node))))

(defun offer-watch-state (node)
  "The watch's place in the chain, loaded from disk once."
  (or (node-offer-watch node)
      (setf (node-offer-watch node)
            (let* ((f (offer-watch-file node))
                   (p (and f (probe-file f) (ignore-errors (with-open-file (in f) (with-standard-io-syntax (let ((*read-eval* nil)) (read in))))))))
              (make-offer-watch :scanned (getf p :scanned)
                                :hashes (loop for (h . hex) in (getf p :hashes) collect (cons h (hex->bytes hex)))
                                :owed (loop for (oid txid vout sats h) in (getf p :owed)
                                            collect (list (hex->bytes oid) (hex->bytes txid) vout sats h)))))))

(defun save-offer-watch (node)
  (let ((f (offer-watch-file node)) (st (offer-watch-state node)))
    (when f
      (ensure-directories-exist f)
      (let ((tmp (make-pathname :type "tmp" :defaults f)))
        (with-open-file (out tmp :direction :output :if-exists :supersede)
          (with-standard-io-syntax
            (let ((*print-readably* nil))
              (prin1 (list :scanned (ow-scanned st)
                           :hashes (loop for (h . hash) in (ow-hashes st) collect (cons h (bytes->hex hash)))
                           :owed (loop for (oid txid vout sats h) in (ow-owed st)
                                       collect (list (bytes->hex oid) (bytes->hex txid) vout sats h)))
                     out))))
        (uiop:rename-file-overwriting-target tmp f)))))

(defun watched-offers (node tip scanned)
  "((rec offer-id offer) ...): every offer of a ledger we operate whose blocks are not all read
   (SCANNED, the last height read, is below its deadline: a node that was down past a deadline
   still owes what confirmed before it), or that a reorganisation could still reach (TIP is
   within *OFFER-WATCH-PAST-DEADLINE* of its deadline)."
  (loop for rec in (held-records node)
        when (and (record-owned-p rec) (not (record-fork-p rec)))
          append (loop for oid being the hash-keys of (record-offers rec) using (hash-value o)
                       when (or (<= tip (+ (getf o :deadline) *offer-watch-past-deadline*))
                                (null scanned) (< scanned (getf o :deadline)))
                         collect (list rec oid o))))

(defun offer-made-at (offer)
  "The height OFFER was made at; one kept before that was recorded is taken a difficulty period old."
  (or (getf offer :created) (max 0 (- (getf offer :deadline) 2016))))

(defun offer-watch-rewind (node)
  "Our scan against the chain as it is now: drop every scanned block the chain no longer has (a
   reorganisation), and every payment read from one, so the next read starts from the fork.  With
   no block left the scan starts over from the offers' own heights."
  (let ((st (offer-watch-state node)))
    (loop while (ow-hashes st)
          do (destructuring-bind (h . stored) (first (ow-hashes st))
               (when (equalp stored (if (node-block-hash-fn node)
                                        (funcall (node-block-hash-fn node) h)
                                        (values (funcall (node-block-outputs-fn node) h))))
                 (return))
               (pop (ow-hashes st))))
    (setf (ow-scanned st) (car (first (ow-hashes st)))
          (ow-owed st) (remove-if (lambda (e) (or (null (ow-scanned st)) (> (fifth e) (ow-scanned st)))) (ow-owed st)))))

(defun offer-watch-credit (node rec oid txid vout sats h)
  "Credit one payment the watch read from block H: :credited, :settled (already credited, or not
   owed a credit), or :owed (it failed for now: no cosigner answered, the ledger is frozen)."
  (handler-case
      (cond ((offer-credit rec (gethash oid (record-offers rec)) txid vout) :settled)
            ((nth-value 1 (credit-offer-output node rec oid txid vout sats h)) :settled)
            (t (log! node "offer ~a: credited its payment ~a:~a" (subseq (bytes->hex oid) 0 16) (subseq (txid-hex txid) 0 16) vout)
               :credited))
    (offer-refused (e)
      (log! node "offer ~a: payment ~a:~a is not owed a credit: ~a" (subseq (bytes->hex oid) 0 16) (subseq (txid-hex txid) 0 16) vout e)
      :settled)
    (error (e)
      (log! node "offer ~a: payment ~a:~a not credited yet: ~a" (subseq (bytes->hex oid) 0 16) (subseq (txid-hex txid) 0 16) vout e)
      :owed)))

(defun offer-sign-limit (node rec)
  "The greatest block_height we may sign on REC, NIL when our offers set none.  An update dated
   CREDIT-TERMS after a payment confirmed, by a ledger that has not credited it, is the whole proof
   that it was left out (DEP-06 §The payment), whatever we were doing at the time: blocks may come
   faster than our passes, and the first thing signed after them be a wallet's transfer.  So the
   earliest payment that may be uncredited sets the limit: one the watch read and could not credit, or
   one in the first block it has not read that an offer still open at it may have been paid in."
  (when (and (node-block-outputs-fn node) (record-owned-p rec) (not (record-fork-p rec))
             (plusp (hash-table-count (record-offers rec)))
             (not (getf (node-adversary node) :withhold-credit)))
    (let* ((st (offer-watch-state node)) (scanned (ow-scanned st)) (first nil))
      (flet ((paid-at (h) (when (or (null first) (< h first)) (setf first h))))
        (loop for (nil nil o) in (remove rec (watched-offers node (height node) scanned) :key #'first :test-not #'eq)
              ;; only what would convict us: an offer we did not sign (from before operators signed theirs)
              ;; is no evidence, and one nobody can credit would stop us for nothing
              when (getf o :signature)
              do (let ((unread (if scanned (max (1+ scanned) (offer-made-at o)) (offer-made-at o))))
                   (when (<= unread (getf o :deadline)) (paid-at unread))))
        (loop for (oid txid vout nil h) in (ow-owed st)
              for o = (gethash oid (record-offers rec))
              when (and o (getf o :signature) (not (offer-credit rec o txid vout))) do (paid-at h)))
      (and first (+ first -1 (fr::credit-terms (governing-terms (record-ledger rec)) (deposit-depth node)))))))

(defparameter *robbed-ledger-takes* '(:quorum-begin :quorum-removal :operator-seat :quorum-challenge :dispute-enter)
  "What is still signed on a ledger whose vault was taken: the vault's records (their own rules decide), and the
   spend challenge and the disclosure of a proof, which a key records on a ledger of its own, and this may be it.")

(defun owes-nothing-first-p (node rec op)
  "DEP-23 §4: OP is a record still signed on REC, whose vault was taken.  Nothing can be credited there, and
   what falls due there is not owed: no debt of ours comes before OP."
  (and (member (op:operation-type op) *robbed-ledger-takes*) (robbing-spend node (record-id-hex rec)) t))

(defun credit-before-signing (node rec &optional op)
  "Credit what REC's offers were paid, when an update dated at our tip would leave a payment out."
  (unless (or *crediting-offers* (and op (owes-nothing-first-p node rec op)))
    (loop repeat 200
          for limit = (offer-sign-limit node rec) for before = (ow-scanned (offer-watch-state node))
          while (and limit (> (height node) limit))
          do (drive-offer-watch node :again t)
          until (eql before (ow-scanned (offer-watch-state node))))))

(defun check-offers-credited (node rec op height)
  "Refuse to sign OP at HEIGHT when that would leave out a payment owed its credit (OFFER-SIGN-LIMIT).
   The quorum's own operations go through: past quorum_expiry no credit can be cosigned until a
   QuorumBegin is, so nothing else could ever be signed again.  So do the credits themselves, and what is
   still signed on a ledger whose vault was taken (OWES-NOTHING-FIRST-P)."
  (unless (or *crediting-offers* *forging* (lg::establishment-p op) (owes-nothing-first-p node rec op)
              (member (op:operation-type op) '(:onchain-credit :migration-credit)))
    (let ((limit (offer-sign-limit node rec)))
      (when (and limit (> height limit))
        (fail "not yet: a payment to an offer of ours may still be owed its credit, due before block ~a (our tip is ~a)" (1+ limit) height)))))

(defun drive-offer-watch (node &key again)
  "DEP-10 §Completion: credit what our offers' addresses were paid, without waiting to be told
   (the evidence against us needs no completion).  One read per new block (NODE-BLOCK-OUTPUTS-FN),
   whatever the number of offers: its outputs are matched against every watched address, so a
   payment already spent is seen as any other.  The scan resumes from its persisted height; a new
   offer, or offers with no scan on record, starts it at the earliest watched offer's own height;
   at most *OFFER-WATCH-BLOCKS-PER-PASS* blocks a pass.  A scanned block the chain no longer has
   is a reorganisation: the scan goes back to the fork.  A payment whose credit failed is kept
   (persisted) and tried again at each new block (AGAIN: now), without holding the scan back.  A block
   is read once it is DEPOSIT-DEPTH deep (DEP-10 §Depth), so nothing is noted of a payment that a
   shallower reorganisation may still take back.  Returns how many outputs were credited."
  (let ((n 0) (read (node-block-outputs-fn node)) (*crediting-offers* t))
    ;; ADVERSARY :withhold-credit — an operator that leaves what its offers were paid uncredited
    (when (and read (not (getf (node-adversary node) :withhold-credit)))
     (own:with-owner-lock ((list :offer-watch (bytes->hex (node-pubkey node))))
      (let* ((tip (height node))
             (last (- tip (1- (deposit-depth node))))   ; DEP-10 §Depth: what is in it is deep enough
             (st (offer-watch-state node))
             (watched (watched-offers node tip (ow-scanned st)))
             (dirty nil))
        ;; the block we last scanned is still the chain's
        (when (and (or watched (ow-owed st)) (ow-hashes st) (node-block-hash-fn node)
                   (not (equalp (cdr (first (ow-hashes st))) (funcall (node-block-hash-fn node) (car (first (ow-hashes st)))))))
          (log! node "offer watch: block ~a was reorganised out; scanning again from the fork" (ow-scanned st))
          (offer-watch-rewind node) (setf dirty t))
        ;; what an earlier pass read and could not credit
        (when (and (ow-owed st) (or again (not (eql (ow-tried-at st) tip))))
          (setf (ow-tried-at st) tip)
          (setf (ow-owed st)
                (loop for e in (ow-owed st)
                      for (oid txid vout sats h) = e
                      for rec = (loop for r in (held-records node)
                                      when (and (record-owned-p r) (not (record-fork-p r)) (gethash oid (record-offers r))) return r)
                      for did = (if rec (offer-watch-credit node rec oid txid vout sats h) :settled)
                      do (when (eq did :credited) (incf n))
                         (unless (eq did :owed) (setf dirty t))
                      when (eq did :owed) collect e)))
        (when watched
          (let ((by-spk (make-hash-table :test #'equalp))
                (first-made (reduce #'min watched :key (lambda (e) (offer-made-at (third e))))))
            (dolist (e watched) (push e (gethash (getf (third e) :spk) by-spk)))
            (loop with from = (if (ow-scanned st) (max (1+ (ow-scanned st)) first-made) first-made)
                  for h from from to (min last (+ from *offer-watch-blocks-per-pass* -1))
                  do (multiple-value-bind (hash prev outputs)
                         ;; a block that was not read ends the pass, what was read before it kept
                         (handler-case (funcall read h)
                           (error (e) (log! node "offer watch: block ~a not read: ~a" h e) nil))
                       (unless hash (return))
                       (let ((below (cdr (assoc (1- h) (ow-hashes st)))))
                         (when (and below prev (not (equalp below prev)))
                           (log! node "offer watch: block ~a does not follow the block we scanned below it; scanning again from the fork" h)
                           (offer-watch-rewind node) (setf dirty t)
                           (return)))
                       (loop for (txid vout sats spk) in outputs
                             do (loop for (rec oid offer) in (gethash spk by-spk)
                                      when (<= (offer-made-at offer) h)
                                        do (ecase (offer-watch-credit node rec oid txid vout sats h)
                                             (:credited (incf n))
                                             (:settled)
                                             (:owed (pushnew (list oid txid vout sats h) (ow-owed st) :test #'equalp)
                                                    (setf (ow-tried-at st) tip)))))
                       (setf (ow-scanned st) h dirty t)
                       (push (cons h hash) (ow-hashes st))
                       (when (> (length (ow-hashes st)) *offer-watch-kept-hashes*)
                         (setf (ow-hashes st) (subseq (ow-hashes st) 0 *offer-watch-kept-hashes*)))))))
        (when dirty (save-offer-watch node)))))
    n))

(defun dormancy-offer (node rec)
  "DEP-20 §8.3: what a DormancyOffer (Kind 9110) offers now: (values manifest-entries hash total)."
  (let ((m (lg:dormancy-offer-entries (record-ledger rec) (height node))))
    (values m (sha256 (op:encode-manifest m)) (reduce #'+ m :key (lambda (e) (getf e :amount))))))

(defun accept-address (node rec)
  "DEP-20 §8.3: the address a receiver's accept names — its current vault, so the migration sits
   under the quorum's keys until spliced.  (values address spk)."
  (let ((reserves (named-reserves node rec)))
    (values (rs:reserves-address reserves) (rs:reserves-spk reserves))))

(defun dormancy-accept (node rec manifest offer-event-id total &key (expiry-blocks 288) premium-deposit source-ledger)
  "DEP-20 §8.3 receiver: accept a manifest.  Cosigners check its hash, our capacity and fee floors.
   Returns the signed update (its bytes go into the source's DormancyNotice)."
  (unless source-ledger (fail "a DormancyAccept names its source ledger (DEP-20 §8.3)"))
  (check-migration-terms node rec)
  ;; the accept it took over may still wait for the credit of what the confiscation left (DEP-06 §Residue)

  (let ((hash (sha256 (op:encode-manifest manifest))))
    (multiple-value-bind (address spk) (accept-address node rec)
      (declare (ignore address))
      (let ((*extra-cosign-params* (list "migration_manifest" (bytes->hex (op:encode-manifest manifest)))))
        (append-operation node rec (%strip-nil-fields
                                    (list :type :dormancy-accept :deposit-id premium-deposit :exit-address spk
                                          :expires-at-height (+ (known-height node) expiry-blocks) :manifest-hash hash
                                          :offer-event-id offer-event-id :accepted-total total
                                          :source-ledger-id source-ledger)))))))

(defun governing-terms (ledger)
  "DEP-05: LEDGER's service_response_blocks as it stands, the largest a seated member declared."
  (let ((vs (loop for m in (lg:ledger-quorum-members ledger) for v = (lg::member-service-response-blocks m) when v collect v)))
    (if vs (reduce #'max vs) fr::+default-service-response-blocks+)))

(defun check-migration-terms (node rec)
  "DEP-10 §Depth: a migration accepted is owed its credit within the terms the accept is made under
   (DEP-20 §8.3 *Proof*), and is credited only once it is deep.  Where the terms are shorter than that
   takes, accepting one is promising to be late: it is neither accepted nor cosigned."
  (let* ((terms (governing-terms (record-ledger rec))) (need (fr::credit-terms 0 (deposit-depth node))))
    (when (< terms need)
      (fail "the ledger's service_response_blocks, ~a, leave no time to credit a migration ~a confirmations deep (~a needed)"
            terms (deposit-depth node) need))))

(defun check-dormancy-accept (node rec o params)
  "A receiver's cosigner: the accept names our current vault script, the manifest the request
   carries hashes to the accept's, and our quorum's fee floors are at or below every deposit's
   schedule (DEP-20 §8.3)."
  (check-migration-terms node rec)
  (unless (equalp (op:field o :exit-address) (ignore-errors (rs:reserves-spk (named-reserves node rec))))
    (fail "the accept does not name our current vault script"))
  (unless (op:field o :source-ledger-id) (fail "the accept does not name its source ledger"))
  (let* ((hex (or (w:jget params "migration_manifest") (fail "a DormancyAccept cosign must carry the manifest")))
         (m (op:decode-manifest (hex->bytes hex))))
    (unless (equalp (sha256 (hex->bytes hex)) (op:field o :manifest-hash)) (fail "manifest does not hash to the accept's"))
    (dolist (mem (lg:ledger-quorum-members (record-ledger rec)))
      (dolist (e m)
        (let ((f (getf e :fees)))
          (when (or (and (lg::member-min-fee-bps mem) (< (op:fees-annualized-bps f) (lg::member-min-fee-bps mem)))
                    (and (lg::member-min-fee-fixed mem) (< (op:fees-annualized-msats f) (lg::member-min-fee-fixed mem))))
            (fail "deposit ~a's fees are below a member's floor" (bytes->hex (getf e :deposit-id)))))))))

(defun receiver-history (node ledger-id-hex)
  "A receiver ledger's history, ascending: our replica if we hold one, else the relays'."
  (let ((r (find-record node ledger-id-hex)))
    (if (and r (not (record-fork-p r))) (reverse (record-history r)) (relay-chain node ledger-id-hex))))

(defun relay-chain (node id-hex)
  "ID-HEX's own chain as the relays give it, ascending, for a ledger we hold no replica of.  Never
   the whole set under its tag: anyone signs a DormancyNotice, a QuorumBegin or a MigrationCredit
   there, and what picked \"the notice carrying our accept\" or \"a credit of this migration\"
   out of the set took a stranger's (a credit committed for a stranger's manifest; an uncredited
   migration never proven)."
  (chain-proved-by node id-hex (ledger-updates-from-relays node id-hex)))

(defvar *proved-chains* (make-hash-table :test #'equal :synchronized t) "CHAIN-PROVED-BY's last answers.")

(defun chain-proved-by (node id-hex updates)
  "The chain of ID-HEX that UPDATES (anyone's) prove, ascending; NIL when they prove none (DEP-02 §A
   reader without a replica).  The custodians' own updates, a custody change counting only as our
   chain upholds its claim (OWN-CHAIN), then folded from the LedgerOpen the id derives from, every
   cosignature and rule checked (VERIFIED-LEDGER).  The custodians' signatures alone were not enough:
   an operator alone signs any QuorumBegin, and a stranger's DisputeEnter, DisputeAcquire and copied
   QuorumBegin made it the custodian (sweep 3, 2026-12-16; inspect/sweep-3-test.lisp)."
  (let* ((id (hex->bytes id-hex)) (mine (remove-if-not (lambda (u) (equalp (up:update-ledger-id u) id)) updates))
         (key (list (node-pubkey-hex node) id-hex (height node)
                    (bytes->hex (sha256 (apply #'cat (octets 0) (mapcar #'up:content-hash mine)))))))
    (multiple-value-bind (hit found) (gethash key *proved-chains*)
      (if found
          hit
          (let ((chain (nth-value 1 (verified-ledger mine id-hex :authentic #'authentic-memo-p))))
            (when (> (hash-table-count *proved-chains*) 256) (clrhash *proved-chains*))
            (setf (gethash key *proved-chains*) chain))))))

(defun source-chains-fn (node)
  "SOURCE-CHAINS as a proof's verifier asks for them (FR::NO-SOURCE-CHAIN)."
  (lambda (id carried) (source-chains node (bytes->hex id) carried)))

(defun source-chains (node id-hex carried)
  "The verified chains of the source ledger ID-HEX: our replica's, what the relays prove, and what
   CARRIED, the updates a proof brought of it, proves alone and with the relays'.  A relay that withholds
   the ledger so hides nothing from whoever is given its chain."
  (let ((r (find-record node id-hex)) (relay (unless (relay-blind-p node id-hex) (ignore-errors (ledger-updates-from-relays node id-hex)))))
    (remove nil (append (and r (not (record-fork-p r)) (list (reverse (record-history r))))
                        (and carried (list (ignore-errors (chain-proved-by node id-hex carried))))
                        (and relay (list (ignore-errors (chain-proved-by node id-hex (append carried relay)))))))))

(defun check-migration-credit (node ledger o)
  "The MigrationCredit O is one LEDGER's members may stand behind: signals why not.  The fold asks only
   that its evidence be signed by one key, and anyone has one: a credit of invented deposits, or one that
   ends the accept with nothing credited while the real migration is on its way, passed (sweep 3).
   A migration must be borne out by the accept and our chain (FR:MIGRATION-FAULT), and its evidence stand
   on the chain of the ledger the accept names as its source."
  (let ((a (or (lg:ledger-dormancy-accept ledger) (fail "no accept to resolve"))))
    (multiple-value-bind (notice qb qu to-us) (lg:migration-evidence ledger (op:field o :source-notice-update) (op:field o :source-qb-update))
      (let ((fault (and to-us (< (up:update-block-height qu) (getf a :expires)) (recorded-migration-fault node a notice qu qb))))
        (when fault (fail "~a" fault)))
      ;; an accept that names no source: its migration rests on the chain alone
      (unless (and to-us (null (getf a :source)) (< (up:update-block-height qu) (getf a :expires)))
        (unless (equalp (getf a :source) (up:update-ledger-id qu)) (fail "the evidence is not of the source ledger the accept names"))
        (ecase (fr:on-source-chain (source-chains node (bytes->hex (getf a :source)) nil)
                                   (list (up:decode-update (op:field o :source-notice-update)) qu))
          (:on t)
          (:off (fail "the evidence is not on the source ledger's chain"))
          (:unknown (fail "not yet: the source ledger's chain is not read as far as seq ~a" (up:update-seq qu)))))
      t)))

(defun receiver-governing-quorum-begin (node accept-update)
  "DEP-20 §8.3: the receiver's latest QuorumBegin before ACCEPT-UPDATE, from its history."
  (let ((qb nil))
    (dolist (u (receiver-history node (bytes->hex (up:update-ledger-id accept-update))))
      (when (and (< (up:update-seq u) (up:update-seq accept-update))
                 (eq (ignore-errors (op:update-type u)) :quorum-begin))
        (setf qb u)))
    (or qb (fail "the receiver's ledger has no QuorumBegin before the accept"))))

(defun check-accept-source (accept-update id)
  "docs/RULINGS.md 15: the source ledger ID takes only an accept that names it as its source.  Asked at
   the door and of the cosigners, not by the fold: a recorded notice replays whatever its accept says."
  (unless (equalp (op:field (op:update-op accept-update) :source-ledger-id) id)
    (fail "the accept does not name this ledger as its source")))

(defun check-migration-receiver (node o id)
  "DEP-20 §8.3 (L4), a source cosigner: the accept is in the receiver's canonical history, the
   carried QuorumBegin is the receiver's latest (its quorum is current), and that vault is funded
   and unspent on chain."
  (check-accept-source (up:decode-update (op:field o :dormancy-accept)) id)
  (let* ((au (up:decode-update (op:field o :dormancy-accept)))
         (qu (up:decode-update (or (op:field o :receiver-quorum-begin) (fail "no receiver_quorum_begin"))))
         (qb (op:decode-operation (up:update-message qu)))
         (hist (receiver-history node (bytes->hex (up:update-ledger-id au))))
         (ours (find (up:update-seq au) hist :key #'up:update-seq))
         (latest-qb (let ((q nil))
                      (dolist (u hist q)
                        (when (eq (ignore-errors (op:update-type u)) :quorum-begin)
                          (setf q u))))))
    (unless (and ours (equalp (up:chain-hash ours) (up:chain-hash au)))
      (fail "the accept is not in the receiver's history"))
    (unless (and latest-qb (equalp (up:chain-hash latest-qb) (up:chain-hash qu)))
      (fail "the carried QuorumBegin is not the receiver's current one"))
    (when (node-chain-fn node)
      (let ((info (funcall (node-chain-fn node) (op:field qb :new-outpoint-txid) (op:field qb :new-outpoint-vout))))
        (unless (and info (plusp (or (getf info :confirmations) 0))
                     (= (getf info :value-sats) (floor (+ (op:field qb :amount) (op:field qb :collateral-amount)) 1000)))
          (fail "the receiver's vault is not funded and unspent on chain"))))
    t))

(defun migration-source-updates (node accept source-ledger-hex)
  "DEP-20 §8.3 receiver: from SOURCE-LEDGER-HEX's history, the notice carrying ACCEPT (our accept
   record) and the QuorumBegin that consumed it: (values notice-update qb-update) or NIL."
  (let* ((hist (receiver-history node source-ledger-hex))
         (nu (find-if (lambda (u) (let ((o (ignore-errors (op:decode-operation (up:update-message u)))))
                                    (and o (eq (op:operation-type o) :dormancy-notice)
                                         (equalp (op:field o :manifest-hash) (getf accept :hash)))))
                      hist :from-end t))
         (id (and nu (sha256 (up:update-message nu))))
         (qu (and id (find-if (lambda (u) (let ((o (ignore-errors (op:decode-operation (up:update-message u)))))
                                            (and o (eq (op:operation-type o) :quorum-begin)
                                                 (equalp (op:field o :consumed-notice) id))))
                              hist))))
    (when qu (values nu qu))))

(defun dormancy-credit (node rec source-ledger-hex)
  "DEP-20 §8.3 receiver: resolve our accept with positive evidence — the source's notice and the
   QuorumBegin that consumed it (MigrationCredit); the fold credits exactly what migrated."
  (let ((a (or (lg:ledger-dormancy-accept (record-ledger rec)) (fail "no accept to resolve"))))
    (multiple-value-bind (nu qu) (migration-source-updates node a source-ledger-hex)
      (unless qu (fail "the source has not yet consumed the notice"))
      (let* ((o (list :type :migration-credit :source-notice-update (up:encode-update nu) :source-qb-update (up:encode-update qu)))
             (why (credit-depth-refusal node rec o)))
        (when why (fail "~a" why))
        (append-operation node rec o)))))

(defun handle-cosign-offer (node event params)
  "A member: cosign an operator's funding offer (DEP-10) unless its operator is deposed."
  (let* ((id (w:event-ledger-id event)) (rec (find-record node id)))
    (unless rec (return-from handle-cosign-offer nil))
    (when (standby-of-p node rec) (return-from handle-cosign-offer nil))
    (handler-case
        (progn
          (unless (member (node-pubkey node) (mapcar #'lg:member-pubkey (lg:ledger-quorum-members (record-ledger rec))) :test #'same-party-p)
            (fail "not a quorum member"))
          (check-vault-not-robbed node rec)
          (check-offer-term node rec)
          (let* ((operator (lg:ledger-operator-key (record-ledger rec))) (mlh (member-ledger-hash node rec)))
            (unless (w:jget params "deposit_id") (fail "an offer names its deposit_id (DEP-10)"))
            (unless (equalp (hex->bytes (w:jget params "operator_id")) operator) (fail "not this ledger's operator"))
            ;; Our signature makes the offer evidence against the operator, so it goes only on what the
            ;; operator itself signed: not on the word of a key it speaks with.
            (multiple-value-bind (terms signature) (offer-terms-digest id params operator)
              (unless (<= (w:jget params "min_sats") (w:jget params "max_sats")) (fail "malformed offer: its minimum is above its maximum"))
              (respond node event t
                       :result (w:json-object "signature_hex" (bytes->hex (schnorr:schnorr-sign (node-priv node)
                                                                                              (lg:signed-offer-cosign-digest terms operator signature mlh)
                                                                                              (random-aux)))
                                              "cosigner_pubkey" (bytes->hex (or (seat-key node (record-ledger rec)) (node-pubkey node)))
                                              "member_ledger_hash_hex" (bytes->hex mlh))))))
      (error (e) (respond node event nil :error (princ-to-string e))))))

;;; ---------------------------------------------------------------------------
;;; Inbound: wallet requests (we are the operator)

(defun handle-wallet-request (node rec event action params)
  (when (member action (node-ignore-actions node) :test #'string=)
    (log! node "ignoring ~a (test switch)" action)
    (return-from handle-wallet-request nil))
  ;; ADVERSARY :ignore-requests — an operator that answers nothing, with no
  ;; error either: the wallet's request times out and nothing on the ledger
  ;; records why (red team: DEP-12 censorship, the escalation path's start).
  (when (getf (node-adversary node) :ignore-requests)
    (log! node "ADVERSARY: dropping wallet request ~a on ~a" action (subseq (record-id-hex rec) 0 8))
    (return-from handle-wallet-request nil))
  (handler-case
      (cond
        ;; What these promise or do comes before any update does, or hides why there is none; every other
        ;; request is refused by APPEND-OPERATION, and one already answered by the ledger is answered again.
        ((and (find action '("make_offer" "complete_offer" "make_invoice" "pay_invoice") :test #'string=)
              (robbed-refusal node rec))
         (fail "~a" (robbed-refusal node rec)))
        ((string= action "delivery_embed")
         ;; DEP-12: a wallet asks us (a quorum member) to anchor its unanswered request.
         (let ((h (hex->bytes (w:jget params "request_hash")))
               (target (hex->bytes (w:jget params "target_ledger_id")))
               (operator (hex->bytes (w:jget params "target_operator"))))
           (unless (= (length h) 32) (fail "request_hash must be 32 bytes"))
           (append-operation node rec (list :type :delivery-embed :request-hash h :target-ledger-id target :target-operator operator))
           (respond node event t :result (w:json-object "ledger_id" (record-id-hex rec)
                                                        "event_id" (record-last-event-id rec)
                                                        "sequence" (lg:ledger-sequence (record-ledger rec))
                                                        "tip_hash" (bytes->hex (lg:ledger-chain-tip (record-ledger rec)))
                                                        "request_hash" (bytes->hex h)))))
        ((string= action "deposit_open")
         (let* ((descriptor (w:jget params "descriptor"))
                (id (op:deposit-id descriptor)))
           (unless (d17:descriptor-key descriptor) (d16:parse-descriptor descriptor))   ; must be a descriptor we can evaluate
           (append-operation node rec (list :type :deposit-open :deposit-id id :descriptor descriptor
                                            :fees (op:make-fees :annualized-msats (or (w:jget params "annualized_msats") 0)
                                                                :annualized-bps (or (w:jget params "annualized_bps") 0)
                                                                :frequency-blocks (or (w:jget params "frequency_blocks") 2016))
                                            ;; the owner's choice (DEP-08), which was dropped here
                                            :receive-requires-sig (eq (w:jget params "receive_requires_sig") t)))
           (respond node event t :result (w:json-object "deposit_id" (bytes->hex id)))))
        ((string= action "balance_query")
         (let ((d (lg:find-deposit (record-ledger rec) (deposit-id-param params))))
           (respond node event t :result (w:json-object "deposit_id" (bytes->hex (lg:deposit-id d))
                                                        "balance_msats" (lg:deposit-balance d)
                                                        "locked_msats" (lg:deposit-locked-balance d)
                                                        "available_msats" (lg:deposit-available-balance d)
                                                        "balance" (lg:deposit-balance d)
                                                        "locked_balance" (lg:deposit-locked-balance d)
                                                        "block_height" (height node)
                                                        ;; DEP-08: the update these stand after, for a wallet whose relay may be behind
                                                        "sequence" (lg:ledger-sequence (record-ledger rec))
                                                        "chain_hash" (bytes->hex (lg:ledger-chain-tip (record-ledger rec)))))))
        ((string= action "transfer_lock")
         (let* ((o (transfer-lock-from-request params))
                (src (lg:find-deposit (record-ledger rec) (op:field o :source-deposit-id))))
           (unless (eq (op:operation-type o) :transfer-lock) (fail "not a TransferLock"))
           (unless (authorized-p node rec o src (op:field o :witness)) (fail "witness does not authorize this operation"))
           ;; a lock we hold already is that lock sent again: its witness was taken with it
           (unless (check-nonce node rec o)
             ;; DEP-07: the lock's fee is the most the transfer may cost its sender.  Whether it is enough is
             ;; ours to say, and nobody else's: below the deposit's schedule we do not take the lock.
             (let ((due (lg:transfer-fee-due src (op:field o :amount))) (fee (or (op:field o :fee) 0)))
               (when (< fee due)
                 (fail "the fee of ~a msat is below the ~a msat this deposit's schedule asks for ~a msat" fee due (op:field o :amount))))
             (check-receive node rec (op:field o :destination-deposit-id) params (list :transfer (op:field o :transfer-id)))
             (append-operation node rec o))
           (respond node event t :result (w:json-object "transfer_id" (bytes->hex (op:field o :transfer-id))))))
        ((member action '("exit_request" "exit_cancel") :test #'string=)
         ;; DEP-20 §3: a depositor-signed ExitRequest / ExitCancel, appended as signed.
         (let* ((o (op:decode-operation (base64-decode (or (w:jget params "operation") (fail "operation required")))))
                (want (if (string= action "exit_request") :exit-request :exit-cancel))
                (d (lg:find-deposit (record-ledger rec) (op:field o :deposit-id))))
           (unless (eq (op:operation-type o) want) (fail "not an ~a" want))
           (unless (authorized-p node rec o d (op:field o :witness)) (fail "witness does not authorize this operation"))
           (let ((u (or (nth-value 1 (check-nonce node rec o)) (append-operation node rec o))))
             (respond node event t :result (w:json-object "exit_request_id" (bytes->hex (if (eq want :exit-request)
                                                                                          (sha256 (op:encode-operation o))
                                                                                          (op:field o :exit-request-id)))
                                                          "sequence" (up:update-seq u))))))
        ((string= action "transfer_complete")
         (let* ((o (if (w:jget params "operation")
                       (op:decode-operation (base64-decode (w:jget params "operation")))
                       (list :type :transfer-complete :transfer-id (hex->bytes (w:jget params "transfer_id"))
                             :script-witness (list (hex->bytes (or (w:jget params "preimage") (w:jget params "scalar") (fail "preimage required")))))))
                (pending (gethash (op:field o :transfer-id) (lg:ledger-pending-transfers (record-ledger rec)))))
           (unless pending (fail "no such transfer"))
           ;; whoever holds the preimage sends this; what the operator collects is not theirs to say
           (remf o :fee)
           (unless (lg:completion-satisfied-p (getf pending :completion-script) (op:field o :script-witness)
                                               :transfer-id (op:field o :transfer-id) :height (height node))
             (fail "completion script not satisfied"))
           (append-operation node rec o)
           (respond node event t :result (w:json-object "transfer_id" (bytes->hex (op:field o :transfer-id))))))
        ((string= action "make_offer")
         (let ((descriptor (or (w:jget params "descriptor") (fail "descriptor required")))
               (max-sats (cf:json-term params "max_sats")) (min-sats (cf:json-term params "min_sats"))
               (blocks-valid (cf:json-term params "blocks_valid")))
           (let ((why (cf:offer-terms-refusal max-sats min-sats blocks-valid))) (when why (fail "~a" why)))
           (check-receive node rec (op:deposit-id descriptor) params (list :offer max-sats min-sats blocks-valid descriptor))
           (respond node event t :result (make-offer node rec descriptor max-sats min-sats blocks-valid
                                                     :by-owner (requester-owns-p event descriptor)))))
        ((string= action "complete_offer")
         (let* ((tx (w:jget params "txid"))
                ;; display or internal hex: try the display order (what wallets print) first
                (raw (hex->bytes tx))
                (oid (hex->bytes (w:jget params "offer_id"))) (vout (or (w:jget params "vout") (fail "vout required")))
                (msat (handler-case (complete-offer node rec oid (reverse raw) vout)
                        (credit-not-yet (e) (error e))     ; that is the payment: say how deep it is
                        (error () (complete-offer node rec oid raw vout)))))
           (respond node event t :result (w:json-object "status" "SUCCESS" "credited_msats" msat))))
        ((string= action "make_invoice") (handle-make-invoice node rec event params))
        ((string= action "pay_invoice") (handle-pay-invoice node rec event params))
        (t (respond node event nil :error (format nil "unknown action ~a" action))))
    (error (e) (respond node event nil :error (princ-to-string e)))))

;;; Authorization: pk(K) deposits take the direct ECDSA path; anything else is
;;; a DEP-16 descriptor evaluated against the deposit's state snapshot.

(defun deposit-snapshot (node ledger d)
  (declare (ignore ledger))
  (cf::snapshot d (height node)))

(defun authorized-p (node rec o d witness)
  "Does deposit D's descriptor authorize operation O with WITNESS (a stack)?
   (The rule itself, with the nonce window and expiry, is CF:VIOLATION: cosigners
   and replicas apply it too.)"
  (declare (ignore rec))
  (let ((o (if (equal witness (op:field o :witness)) o (list* :witness witness (copy-list o)))))
    (cf:authorized-p o d (height node))))

;;; Requests in the reference wallet's shape (field by field, signature = witness)

(defun witness-from-json (v)
  "A DescriptorWitness as the reference serialises it: {\"stack\": [...]}, a bare
   array, or a single hex signature; elements as hex strings or byte arrays."
  (let ((stack (cond ((hash-table-p v) (gethash "stack" v)) (t v))))
    (cond ((stringp stack) (list (hex->bytes stack)))
          ((vectorp stack) (map 'list (lambda (e) (if (stringp e) (hex->bytes e) (coerce (map 'list #'identity e) 'octets))) stack))
          (t '()))))

(defun transfer-lock-from-request (params)
  (if (w:jget params "operation")
      (op:decode-operation (base64-decode (w:jget params "operation")))
      (list :type :transfer-lock
            :transfer-nonce (hex->bytes (w:jget params "transfer_nonce"))
            :source-deposit-id (hex->bytes (w:jget params "source_deposit_id"))
            :destination-deposit-id (hex->bytes (w:jget params "destination_deposit_id"))
            :amount (w:jget params "amount") :fee (or (w:jget params "fee") 0)
            :completion-script (w:jget params "completion_script") :timeout-height (w:jget params "timeout_height")
            :transfer-id (hex->bytes (w:jget params "transfer_id"))
            :nonce (w:jget params "op_nonce") :expiry (w:jget params "op_expiry")
            :witness (or (witness-from-json (w:jget params "witness"))
                         (list (hex->bytes (or (w:jget params "signature") (fail "signature required"))))))))

;;; ---------------------------------------------------------------------------
;;; Lightning: pay_invoice (DEP-10 pay).  InvoiceLock on the deposit, pay through
;;; the node's Lightning backend, then InvoiceFulfill with the preimage or
;;; InvoiceFail.

(defun settle-invoice-lock (node rec payment-id outcome preimage)
  "Append the InvoiceFulfill or InvoiceFail that OUTCOME calls for, if the lock is
   still open.  Only a definitive outcome settles: :succeeded with a preimage that
   hashes to the payment id, or :failed.  Returns the operation appended, or NIL."
  (let ((lock (gethash payment-id (lg:ledger-open-invoice-locks (record-ledger rec)))))
    (when lock
      (cond
        ((and (eq outcome :succeeded) preimage (equalp (sha256 preimage) payment-id))
         (let ((o (list :type :invoice-fulfill :deposit-id (getf lock :deposit-id) :amount (getf lock :amount)
                        :payment-id payment-id :sequence-number (1+ (lg:ledger-sequence (record-ledger rec)))
                        :witness (getf lock :witness) :preimage preimage)))
           (append-operation node rec o) o))
        ((eq outcome :failed)
         (let ((o (list :type :invoice-fail :deposit-id (getf lock :deposit-id) :payment-id payment-id
                        :sequence-number (1+ (lg:ledger-sequence (record-ledger rec))))))
           (append-operation node rec o) o))))))

(defvar *pay-poll-rounds* 60 "Half-second polls a pay_invoice handler waits before answering pending.")

;;; DEP-17 §duplicate delivery.  A relay can deliver one request twice, and a wallet retries a
;;; request whose answer it missed.  The operation it carries is then already on the ledger:
;;; answer as we answered it, never append it again and never answer with a replay error.

(defun nonce-check (node rec o)
  "Classify depositor-signed operation O against REC's ledger at our height:
   (values verdict original-op original-update), VERDICT one of cf:nonce-verdict's.  The
   ledger's seen nonces say whether a live operation shares O's nonce; only then is the history
   read for those operations' sighashes."
  (let* ((h (height node)) (nonce (op:field o :nonce)) (expiry (op:field o :expiry))
         (d (lg:find-deposit (record-ledger rec) (cf:operation-deposit-id o)))
         (live (if (and d (integerp nonce)) (lg:nonce-set-live-count (lg:deposit-nonces d) nonce h) 0))
         (sighash (cf:signed-sighash o)) (accepted '()) (hit nil))
    (when (plusp live)
      (do-history (u rec)
        (let ((a (and (member (ignore-errors (op:update-type u))
                              '(:invoice-lock :onchain-lock :transfer-lock :deposit-key-rotate :exit-request :exit-cancel))
                      (ignore-errors (op:decode-operation (up:update-message u))))))
          (when (and a (eql (ignore-errors (op:field a :nonce)) nonce)
                     (equalp (cf:operation-deposit-id a) (cf:operation-deposit-id o))
                     (cf:signed-sighash a))
            (let ((sh (cf:signed-sighash a)))
              (push (list nonce (op:field a :expiry) sh) accepted)
              (when (and (null hit) (equalp sh sighash)) (setf hit (cons a u)))))
          (when (>= (count-if (lambda (x) (>= (second x) h)) accepted) live) (return)))))
    (values (cf:nonce-verdict accepted nonce expiry sighash h) (car hit) (cdr hit))))

(defun check-nonce (node rec o)
  "Fail on an expired or replayed O; return the accepted original when O is its duplicate."
  (multiple-value-bind (verdict original update) (nonce-check node rec o)
    (ecase verdict
      (:expired (fail "operation expired"))
      (:replay (fail "nonce replayed"))
      (:duplicate (values original update))
      (:accept nil))))

(defun invoice-fulfill-preimage (rec payment-id)
  "(values preimage deposit-id) of the payment PAYMENT-ID in the history we hold of REC."
  (loop for u in (append (record-updates-of rec :invoice-fulfill) (record-updates-of rec :batch))
        for a = (ignore-errors (op:update-op u))
        do (dolist (leaf (and a (op:leaves a)))
             (when (and (eq (op:operation-type leaf) :invoice-fulfill) (equalp (op:field leaf :payment-id) payment-id))
               (return-from invoice-fulfill-preimage (values (op:field leaf :preimage) (op:field leaf :deposit-id)))))))

(defun paid-in (u payment-id)
  "The deposit from which the update U paid the invoice PAYMENT-ID, or NIL."
  (loop for leaf in (let ((o (ignore-errors (op:update-op u)))) (and o (op:leaves o)))
        when (and (eq (op:operation-type leaf) :invoice-fulfill) (equalp (op:field leaf :payment-id) payment-id))
          return (op:field leaf :deposit-id)))

(defun invoice-payer (rec payment-id)
  "The deposit that paid the invoice PAYMENT-ID on REC, however long ago, or NIL.  A base record keeps the paid
   hashes (about 100 bytes each) and reads only what is new: the first question after a start reads the
   InvoiceFulfills and Batches of the cold store from its file, no other update."
  (if (record-fork-base rec)
      (nth-value 1 (invoice-fulfill-preimage rec payment-id))
      (let* ((from (record-paid-to (ensure-indexed rec))) (tip (if (tip rec) (up:update-seq (tip rec)) -1)) (cold (record-cold rec)))
        (flet ((note (u)
                 (dolist (leaf (let ((o (ignore-errors (op:update-op u)))) (and o (op:leaves o))))
                   (when (eq (op:operation-type leaf) :invoice-fulfill)
                     (setf (gethash (op:field leaf :payment-id) (record-paid rec)) (up:update-seq u))))))
          (dolist (type '(:invoice-fulfill :batch))
            (when (and cold (< from (cold-top cold)))
              (with-cold-cursor ()
                (dolist (s (reverse (loop for s in (gethash type (cold-by-type cold)) while (> s from) collect s)))
                  (note (cold-read rec s :cache nil)))))
            (dolist (u (reverse (loop for u in (gethash type (record-index rec)) while (> (up:update-seq u) from) collect u)))
              (note u)))
          (setf (record-paid-to rec) (max from tip)))
        ;; (an update that another took the place of has paid nothing)
        (let* ((seq (gethash payment-id (record-paid rec))) (u (and seq (ignore-errors (record-update-at rec seq)))))
          (and u (paid-in u payment-id))))))

(defconstant +bought-blocks+ 1008
  "For how many blocks a deposit's completed transfer keeps it from locking to the same hash again: the default cap
   on a lock's timeout (deposits-rust BOUGHT_BLOCKS).")

(defun holds-octets (message what)
  "Whether the octets WHAT are in MESSAGE."
  (declare (type (simple-array (unsigned-byte 8) (*)) message what) (optimize speed))
  (let ((n (length what)) (first (aref what 0)))
    (loop for i of-type fixnum from 0 to (- (length message) n)
          thereis (and (= (aref message i) first)
                       (loop for j of-type fixnum from 1 below n always (= (aref message (+ i j)) (aref what j)))))))

(defun bought-p (rec deposit hash)
  "Whether DEPOSIT completed a transfer locked to sha256(HASH) on REC in the last +BOUGHT-BLOCKS+, as far back as REC
   has its updates in memory.  Read afresh for each lock: to remember every transfer would take an entry for each of
   millions."
  (let ((top (if (tip rec) (up:update-block-height (tip rec)) 0)) (ids '())
        (script (coerce (ascii->bytes (format nil "sha256(~a)" (bytes->hex hash))) '(simple-array (unsigned-byte 8) (*)))))
    (flet ((walk (type blocks fn)         ; newest first, a fork's own and then its base's through the fork point
             (loop for r = rec then (record-fork-base r) while r
                   for through = nil then (min (or through most-positive-fixnum) seq)
                   for seq = (or (record-fork-seq r) 0)
                   do (dolist (u (gethash type (record-index (ensure-indexed r))))
                        (when (< (+ (up:update-block-height u) blocks) top) (return))
                        (when (or (null through) (<= (up:update-seq u) through)) (funcall fn u))))))
      ;; the lock may be as old again as the longest timeout
      (walk :transfer-lock (* 2 +bought-blocks+)
            (lambda (u)
              (when (holds-octets (coerce (up:update-message u) '(simple-array (unsigned-byte 8) (*))) script)
                (let ((o (ignore-errors (op:decode-operation (up:update-message u)))))
                  (when (and o (equalp (op:field o :source-deposit-id) deposit)) (push (op:field o :transfer-id) ids))))))
      (when ids
        (walk :transfer-complete +bought-blocks+
              (lambda (u)
                (when (member (op:field (ignore-errors (op:decode-operation (up:update-message u))) :transfer-id) ids :test #'equalp)
                  (return-from bought-p t))))))))

(defun taken-refusal (rec o)
  "NIL, or why an operator does not build O on REC and a member does not cosign it: a lock under an id that is
   taken, or a second one of its deposit to one hash (DEP-09)."
  (flet ((paid (hash) (invoice-payer rec hash)))
    (or (cf:pending-id-refusal (record-ledger rec) o #'paid)
        (cf:repeated-hash-refusal (record-ledger rec) o #'paid (lambda (deposit hash) (bought-p rec deposit hash))))))

(defun handle-pay-invoice (node rec event params)
  (unless (node-ln node) (fail "no lightning node"))
  (let* ((deposit-id (deposit-id-param params))
         (bolt11 (w:jget params "invoice"))
         (hash (or (and (w:jget params "payment_hash") (hex->bytes (w:jget params "payment_hash"))) (ln:invoice-payment-hash bolt11)))
         (amount (w:jget params "amount_msats"))
         (fee (or (w:jget params "fee_msats") 0))
         (o (if (w:jget params "operation")
                (op:decode-operation (base64-decode (w:jget params "operation")))
                (list :type :invoice-lock :deposit-id deposit-id :amount amount :payment-id hash
                      :sequence-number (1+ (lg:ledger-sequence (record-ledger rec)))
                      :nonce (w:jget params "nonce") :expiry (w:jget params "expiry") :fee fee
                      :witness (witness-from-json (w:jget params "witness")))))
         (d (lg:find-deposit (record-ledger rec) (op:field o :deposit-id)))
         (asked (ln:invoice-amount-msat bolt11)))
    (unless (equalp (ln:invoice-payment-hash bolt11) (op:field o :payment-id)) (fail "payment_hash does not match the invoice"))
    ;; The lock is what the depositor authorised.  An invoice for any other
    ;; amount is refused here, before anything is locked or sent.
    (when (and asked (/= asked (op:field o :amount)))
      (fail (format nil "the invoice is for ~d msat but the lock is for ~d" asked (op:field o :amount))))
    (unless (authorized-p node rec o d (op:field o :witness)) (fail "witness does not authorize this lock"))
    (when (check-nonce node rec o)
      ;; Already locked: answer as the original does now, and never pay twice.
      (let* ((pid (op:field o :payment-id)) (preimage (invoice-fulfill-preimage rec pid)))
        (return-from handle-pay-invoice
          (cond (preimage
                 (respond node event t :result (w:json-object "payment_id" (bytes->hex pid)
                                                              "deposit_id" (bytes->hex (op:field o :deposit-id))
                                                              "amount_msat" (op:field o :amount) "preimage" (bytes->hex preimage)
                                                              "status" "succeeded")))
                ((gethash pid (lg:ledger-open-invoice-locks (record-ledger rec)))
                 (respond node event nil :error "payment pending; the lock stays until it settles or fails"))
                (t (respond node event nil :error "payment failed; lock released"))))))
    ;; One payment per hash.  The Lightning node pays a hash once, so a second lock for it is a
    ;; second debit for the one payment (and the ledger keeps one open lock per payment id: the
    ;; first would be lost, its amount locked for good).  Refused before anything is locked: a
    ;; hash with a lock open on any of our ledgers, or one the Lightning node already holds as
    ;; in flight or paid; and nothing is locked while it cannot be asked.
    (let ((pid (op:field o :payment-id)))
      (let ((lock (loop for r in (held-records node)
                          thereis (gethash pid (lg:ledger-open-invoice-locks (record-ledger r))))))
        (when (or lock (gethash pid (node-ln-polling node)))
          (fail (format nil "this invoice is already being paid; its lock stays until it settles or fails~@[ (PendingIdTaken: payment_id ~a~]~@[ is pending already, locked from deposit ~a)~]"
                        (and lock (bytes->hex pid)) (and lock (bytes->hex (getf lock :deposit-id)))))))
      (case (handler-case (ln:ln-payment-record (node-ln node) pid)
              (error (e) (fail (format nil "Lightning node unavailable: ~a" e))))
        (:pending (fail "the operator's Lightning node is already paying this invoice"))
        (:succeeded (fail "the operator's Lightning node has already paid this invoice"))))
    (let ((pid (op:field o :payment-id)) (outcome :pending) (preimage nil))
      (setf (gethash pid (node-ln-polling node)) t)
      (append-operation node rec o)
      (unwind-protect
           (progn
             (handler-case
                 (progn (ln:ln-pay (node-ln node) bolt11 :amount-msat (op:field o :amount) :height (height node))
                        (loop repeat *pay-poll-rounds*
                              do (multiple-value-bind (st pre) (ln:ln-payment-status (node-ln node) pid)
                                   (case st
                                     (:succeeded (setf outcome :succeeded preimage pre) (return))
                                     (:failed (setf outcome :failed) (return))
                                     (t (own:pause-for 0.5))))))
               ;; Declined before any HTLC went out: nothing was sent, so the lock
               ;; can be released.
               ;; Unless the Lightning node holds the payment on record all the same (in flight,
               ;; or paid), or cannot say: then its record decides, later.
               (ln:ln-refused (e)
                 (log! node "pay refused: ~a" e)
                 (when (member (ignore-errors (ln:ln-payment-record (node-ln node) pid)) '(:unknown :failed))
                   (setf outcome :failed)))
               ;; Anything else (a dropped socket, a status we could not read) says
               ;; nothing about whether the payment is in flight: keep the lock.
               (error (e) (log! node "pay ~a: ~a — the lock stays until it resolves" (subseq (bytes->hex pid) 0 8) e)))
             (let ((settled (settle-invoice-lock node rec pid outcome preimage)))
               (cond
                 ((and settled (eq (op:operation-type settled) :invoice-fulfill))
                  (respond node event t :result (w:json-object "payment_id" (bytes->hex pid)
                                                               "deposit_id" (bytes->hex (op:field o :deposit-id))
                                                               "amount_msat" (op:field o :amount) "preimage" (bytes->hex preimage)
                                                               "status" "succeeded")))
                 (settled (respond node event nil :error "payment failed; lock released"))
                 (t (respond node event nil :error "payment pending; the lock stays until it settles or fails")))))
        (remhash pid (node-ln-polling node))))))

(defun settle-pending-payments (node)
  "Every open InvoiceLock on a ledger we operate whose payment is not being polled
   by its handler: ask the Lightning node, and settle the ones it can vouch for.
   The ledger's open locks are the persisted list, so this resumes after a restart.
   Returns the payment ids settled."
  (let ((settled '()))
    (when (node-ln node)
      (loop for rec in (held-records node)
            when (and (record-owned-p rec) (not (record-fork-p rec)))
              do (loop for pid in (loop for k being the hash-keys of (lg:ledger-open-invoice-locks (record-ledger rec)) collect k)
                       unless (gethash pid (node-ln-polling node))
                         do (handler-case
                                (multiple-value-bind (st pre) (ln:ln-payment-status (node-ln node) pid)
                                  (when (settle-invoice-lock node rec pid st pre) (push pid settled)))
                              (error (e) (log! node "settle ~a: ~a" (subseq (bytes->hex pid) 0 8) e))))))
    settled))

;;; ---------------------------------------------------------------------------
;;; Lightning: make_invoice (operator), cosign_invoice (member), crediting

(defun tip-content-hash (rec)
  (if (tip rec) (up:content-hash (tip rec)) (make-array 32 :element-type '(unsigned-byte 8))))

(defun check-receive (node rec deposit-id params request)
  "DEP-08 §Receive authorization: a deposit that asked for it takes no offer, invoice or incoming transfer
   without a receive_witness of its descriptor for this ledger, this network and REQUEST (CF:RECEIVE-ARGS),
   judged at our tip, its expiry within the quorum's window, and its nonce not spent: one witness, one
   request.  The nonce is spent here, on disk, before the request is acted on."
  (let* ((ledger (record-ledger rec)) (d (ignore-errors (lg:find-deposit ledger deposit-id))))
    (when (and d (lg::deposit-receive-requires-sig d))
      (let* ((witness (w:jget params "receive_witness"))
             (why (cf:receive-refusal d witness (height node) :ledger-id (hex->bytes (record-id-hex rec)) :network (node-network node)
                                      :request request
                                      :window (or (lg:ledger-max-op-expiry-blocks ledger) cf:+default-max-op-expiry-blocks+))))
        (when why (fail "~a" why))
        (spend-receive-nonce node (record-id-hex rec) (bytes->hex deposit-id) (w:jget witness "nonce") (w:jget witness "expiry"))))))

(defun receive-nonces-file (node)
  (and (node-data-dir node) (merge-pathnames "receive-nonces.sexp" (node-data-dir node))))

(defconstant +flock-ex+ 2)
(defconstant +flock-nb+ 4)

(defun flock-fd (fd how)
  (sb-alien:alien-funcall (sb-alien:extern-alien "flock" (function sb-alien:int sb-alien:int sb-alien:int)) fd how))

(defun call-with-file-lock (path fn)
  "FN called holding an exclusive flock(2) on PATH (created): one process at a time, and one node of
   this process at a time, since each call opens it anew."
  (ensure-directories-exist path)
  (let ((fd (sb-posix:open (namestring path) (logior sb-posix:o-rdwr sb-posix:o-creat) #o600)))
    (unwind-protect (progn (when (minusp (flock-fd fd +flock-ex+)) (error "could not lock ~a" path))
                           (funcall fn))
      (sb-posix:close fd))))

(defvar *data-dir-locks* (make-hash-table :test #'equal) "data dir -> the fd whose flock holds it, for this process's life")

(defun lock-data-dir (dir)
  "Hold DIR for this process, or fail: two operator processes on one data dir would each act on what
   the other wrote (a receive witness taken twice, invoices, routes, records overwritten).  A daemon
   takes it before it reads anything there; it is held until the process ends."
  (let* ((path (merge-pathnames "cld.lock" (uiop:ensure-directory-pathname dir))) (key (namestring path)))
    (or (gethash key *data-dir-locks*)
        (progn
          (ensure-directories-exist path)
          (let ((fd (sb-posix:open key (logior sb-posix:o-rdwr sb-posix:o-creat) #o600)))
            (when (minusp (flock-fd fd (logior +flock-ex+ +flock-nb+)))
              (sb-posix:close fd)
              (error "another process holds the data dir ~a (~a): one operator process per data dir" dir key))
            (setf (gethash key *data-dir-locks*) fd))))))

(defvar *receive-nonce-lock* (sb-thread:make-mutex :name "receive nonces"))

(defparameter *receive-nonce-compact-after* 256
  "Rewrite the nonce file, keeping the live entries only, when more than this many are dead.")

(defun read-receive-nonces (f)
  "The entries (ledger-hex deposit-hex nonce expiry) of nonce file F, one a line, oldest first.  A last
   line with no newline is an append a crash interrupted before it was synced, so before its request was
   acted on: it is dropped (and SPEND-RECEIVE-NONCE cuts it off the file before it appends).  Any other
   line that does not read as exactly one entry, nothing after it, is an error, not a fresh start, which
   would take every witness again."
  (if (probe-file f)
      (let* ((text (uiop:read-file-string f))
             (lines (uiop:split-string text :separator '(#\Newline)))
             (torn (and (plusp (length text)) (char/= (char text (1- (length text))) #\Newline))))
        (loop for (line . more) on lines
              for e = (and (plusp (length line))
                           (ignore-errors
                            (with-standard-io-syntax
                              (let ((*read-eval* nil))
                                (multiple-value-bind (form end) (read-from-string line)
                                  (and (every (lambda (c) (member c '(#\Space #\Tab #\Return))) (subseq line end)) form))))))
              when (plusp (length line))
                if (and (consp e) (= 4 (length e)) (stringp (first e)) (stringp (second e))
                        (integerp (third e)) (integerp (fourth e)))
                  collect e
                else do (unless (and torn (null more)) (error "~a: not a nonce entry: ~a" f line))))
      '()))

(defun cut-torn-tail (f)
  "Truncate nonce file F back to its last complete line, synced, when a crash left it ending without a
   newline: else the next append is written onto the fragment, a line that never reads again (or, after a
   whole entry, two entries on one line).  Returns the bytes cut."
  (with-open-file (in f :element-type '(unsigned-byte 8) :if-does-not-exist nil)
    (when in
      (let* ((n (file-length in)) (buf (make-array n :element-type '(unsigned-byte 8))))
        (read-sequence buf in)
        (when (and (plusp n) (/= (aref buf (1- n)) 10))
          (let ((keep (let ((p (position 10 buf :from-end t))) (if p (1+ p) 0))))
            (let ((fd (sb-posix:open (namestring f) sb-posix:o-rdwr)))
              (unwind-protect (progn (sb-posix:ftruncate fd keep) (sb-posix:fsync fd)) (sb-posix:close fd)))
            (- n keep)))))))

(defvar *receive-nonce-tips* (make-hash-table :test #'equal)
  "nonce file -> the tip of the last spend this process made on it: compaction drops an entry only when it
   is dead at both that reading and this one.")

(defun spend-receive-nonce (node ledger-hex deposit-hex nonce expiry)
  "Spend NONCE of a receive_witness to the deposit DEPOSIT-HEX on LEDGER-HEX, kept until EXPIRY +
   +RECEIVE-REORG-MARGIN+: fail when it was spent already.  With a data dir the store is the file, read
   under its lock before the check and appended (synced) before we return, so another node or process on
   the dir, or this one after a restart, refuses it too; when the write fails it is not spent.  A file that
   does not read refuses every receive, with why, and the node stays up: never a fresh start.  Any entry
   on file refuses its nonce, live or not (a dead one's witness has expired anyway); compaction drops one
   only when it is dead at the lower of this spend's tip and the last one's, so one reading of a tip too
   high purges nothing.  Without a data dir, this node's memory."
  (let ((key (list (string-downcase ledger-hex) (string-downcase deposit-hex) nonce)) (tip (height node))
        (f (receive-nonces-file node)))
    (flet ((live (e at) (>= (+ (fourth e) cf:+receive-reorg-margin+) at))
           (spent () (fail "the receive_witness nonce ~a was used already" nonce)))
      (if (null f)
          (sb-thread:with-recursive-lock (*receive-nonce-lock*)
            (let ((h (or (node-receive-nonces node) (setf (node-receive-nonces node) (make-hash-table :test #'equal)))))
              (when (gethash key h) (spent))
              (loop for k in (loop for k being the hash-keys of h using (hash-value e)
                                   when (< (+ e cf:+receive-reorg-margin+) tip) collect k)
                    do (remhash k h))
              (setf (gethash key h) expiry)))
          (sb-thread:with-recursive-lock (*receive-nonce-lock*)
            (call-with-file-lock (make-pathname :type "lock" :defaults f)
              (lambda ()
                (cut-torn-tail f)
                (let* ((all (handler-case (read-receive-nonces f)
                              (error (e) (fail "the receive nonce file does not read (~a): receives are refused until it is repaired" e))))
                       (prev (gethash (namestring f) *receive-nonce-tips*))
                       (at (if prev (min prev tip) 0))
                       (live (remove-if-not (lambda (e) (live e at)) all)))
                  (when (find key all :key (lambda (e) (subseq e 0 3)) :test #'equal) (spent))
                  (if (> (- (length all) (length live)) *receive-nonce-compact-after*)
                      ;; mostly dead: write the live ones and ours anew
                      (let ((tmp (make-pathname :type "tmp" :defaults f)))
                        (with-open-file (out tmp :direction :output :if-exists :supersede)
                          (with-standard-io-syntax
                            (dolist (e (append live (list (append key (list expiry))))) (prin1 e out) (terpri out)))
                          (fsync-stream out))
                        (uiop:rename-file-overwriting-target tmp f))
                      (with-open-file (out f :direction :output :if-exists :append :if-does-not-exist :create)
                        (with-standard-io-syntax (prin1 (append key (list expiry)) out) (terpri out))
                        (fsync-stream out)))
                  (fsync-dir (node-data-dir node))
                  (setf (gethash (namestring f) *receive-nonce-tips*) tip)))))))))

(defun receive-witness (deposit-id priv &key ledger-id network request expiry (nonce (be->int (subseq (random-aux) 0 8))))
  "What a wallet sends as receive_witness: PRIV's signature of the receive by DEPOSIT-ID of REQUEST on the
   ledger LEDGER-ID (bytes or hex) of NETWORK (DEP-08), good until EXPIRY, which has no default: a wallet
   signs its tip + 144 (CF:OP-EXPIRY-FOR).  NONCE: fresh by default; an operator takes it once."
  (check-type expiry (integer 0 #xffffffff))
  (let* ((ledger-id (if (stringp ledger-id) (hex->bytes ledger-id) ledger-id))
         (pre (cf:receive-preimage deposit-id ledger-id network request nonce expiry)))
    (w:json-object "nonce" nonce "expiry" expiry
                   "signatures" (w:json-object (bytes->hex (up:compressed-pubkey priv)) (bytes->hex (first (d17::%sign-preimage priv pre)))))))

(defun deposit-id-param (params)
  "Wallets name a deposit by id or by descriptor (the reference wallet sends the descriptor)."
  (cond ((w:jget params "deposit_id") (hex->bytes (w:jget params "deposit_id")))
        ((w:jget params "descriptor") (op:deposit-id (w:jget params "descriptor")))
        (t (fail "deposit_id or descriptor required"))))

(defun handle-make-invoice (node rec event params)
  (unless (node-ln node) (fail "no lightning node"))
  (let* ((amount (or (w:jget params "amount_msats") (let ((s (w:jget params "amount_sats"))) (and s (* 1000 s)))
                     (fail "amount_msats required")))
         (deposit-id (deposit-id-param params))
         (ledger (record-ledger rec))
         (by-owner (requester-owns-p event (lg:deposit-descriptor (lg:find-deposit ledger deposit-id)))))
    (unless (and (integerp amount) (plusp amount)) (fail "amount_msats must be a positive number"))
    (check-receive node rec deposit-id params (list :invoice amount))
    (check-promise-room node rec deposit-id amount "invoice" :owner by-owner)
    (multiple-value-bind (bolt11 hash) (ln:ln-make-invoice (node-ln node) amount (w:jget params "description"))
      (setf (gethash hash (node-invoices node))
            (list :rec rec :deposit-id deposit-id :amount amount :bolt11 bolt11 :created (get-universal-time) :by-owner by-owner
                  :expiry (or (ignore-errors (cl-deposits.lightning.decode:invoice-expiry-seconds bolt11)) 3600)))
      (save-invoices node)
      (let* ((operator-hash (tip-content-hash rec))
             (operator-sig (schnorr:schnorr-sign (node-priv node)
                                                 (ln:invoice-cosign-message (record-id-hex rec) hash deposit-id amount operator-hash)
                                                 (random-aux)))
             (result (w:json-object "invoice" bolt11 "amount_msat" amount "amount_sats" (floor amount 1000)
                                    "deposit_id" (bytes->hex deposit-id) "payment_hash" (bytes->hex hash)
                                    "operator_pubkey" (bytes->hex (writing-key node rec))
                                    "operator_ledger_hash" (bytes->hex operator-hash)
                                    "operator_signature" (bytes->hex operator-sig))))
        (when (eq (lg:ledger-quorum-state ledger) :active)
          (let* ((members (lg:ledger-quorum-members ledger))
                 (responses (send-request node (record-id-hex rec) "cosign_invoice"
                                          (w:json-object "payment_hash" (bytes->hex hash) "deposit_id" (bytes->hex deposit-id)
                                                         "amount_msat" amount "invoice" bolt11)
                                          :successes-only t))   ; a standby answers that it is no member
                 (good (find-if (lambda (r)
                                  (let ((res (w:jget r "result")))
                                    (and (w:jget r "success") res
                                         (let ((pk (hex->bytes (w:jget res "cosigner_pubkey"))))
                                           (and (member pk members :key #'lg:member-pubkey :test #'equalp)
                                                (schnorr:schnorr-verify
                                                 (up:x-only pk)
                                                 (ln:invoice-cosign-message (record-id-hex rec) hash deposit-id amount
                                                                            (hex->bytes (w:jget res "cosigner_ledger_hash")))
                                                 (hex->bytes (w:jget res "cosign_signature"))))))))
                                responses)))
            (unless good (fail "no quorum member cosigned the invoice"))
            (let ((res (w:jget good "result")))
              (setf (gethash "cosign_required" result) t
                    (gethash "cosigner_pubkey" result) (w:jget res "cosigner_pubkey")
                    (gethash "cosigner_ledger_hash" result) (w:jget res "cosigner_ledger_hash")
                    (gethash "cosign_signature" result) (w:jget res "cosign_signature")))))
        (respond node event t :result result)))))

(defun standby-of-p (node rec)
  "We hold a standby's key of REC's vault and no member's: we sign its records and nothing else
   (DEP-23 §4), so an offer or an invoice to cosign is not asked of us and gets no answer."
  (let ((l (record-ledger rec)))
    (and l (member (node-pubkey node) (lg:ledger-quorum-standbys l) :key #'lg:member-pubkey :test #'same-party-p)
         (not (member (node-pubkey node) (lg:ledger-quorum-members l) :key #'lg:member-pubkey :test #'same-party-p)))))

(defun handle-cosign-invoice (node event params)
  (let ((rec (find-record node (w:event-ledger-id event))))
    (when (and rec (not (record-owned-p rec)) (not (standby-of-p node rec)))
      (handler-case
          (let* ((hash (progn
                         (unless (member (node-pubkey node) (lg:ledger-quorum-members (record-ledger rec))
                                         :key #'lg:member-pubkey :test #'same-party-p)
                           (fail "not a quorum member"))
                         (hex->bytes (w:jget params "payment_hash"))))
                 (deposit-id (hex->bytes (w:jget params "deposit_id")))
                 (amount (w:jget params "amount_msat"))
                 (ledger (record-ledger rec)))
            (check-vault-not-robbed node rec)
            (lg:find-deposit ledger deposit-id)
            (unless (<= (+ (lg:total-obligations ledger) amount) (lg:ledger-reserves-amount ledger))
              (fail "invoice would exceed reserves"))
            (let* ((mlh (member-ledger-hash node rec))
                   (sig (schnorr:schnorr-sign (node-priv node)
                                              (ln:invoice-cosign-message (record-id-hex rec) hash deposit-id amount mlh)
                                              (random-aux))))
              (respond node event t :result (w:json-object "cosign_signature" (bytes->hex sig)
                                                           "cosigner_pubkey" (bytes->hex (or (seat-key node ledger) (node-pubkey node)))
                                                           "cosigner_ledger_hash" (bytes->hex mlh)))))
        (error (e) (respond node event nil :error (princ-to-string e)))))))

(defun invoices-file (node)
  (and (node-data-dir node) (merge-pathnames "invoices.sexp" (node-data-dir node))))

(defun save-invoices (node)
  "Persist the invoices we issued and have not credited (write beside, rename).  They were kept
   in memory only: a restart forgot every outstanding invoice, and one paid afterwards was never
   credited.  Paid and uncredited convicts (DEP-06)."
  (let ((f (invoices-file node)))
    (when f
      (ensure-directories-exist f)
      (let ((tmp (make-pathname :type "tmp" :defaults f))
            (invoices (loop for hash being the hash-keys of (node-invoices node) using (hash-value inv)
                            collect (list :payment-hash (bytes->hex hash) :ledger (record-id-hex (getf inv :rec))
                                          :deposit-id (bytes->hex (getf inv :deposit-id)) :amount (getf inv :amount)
                                          :bolt11 (getf inv :bolt11) :created (getf inv :created)
                                          :by-owner (getf inv :by-owner) :expiry (getf inv :expiry)))))
        (with-open-file (out tmp :direction :output :if-exists :supersede)
          (with-standard-io-syntax (let ((*print-readably* nil)) (prin1 invoices out))))
        (uiop:rename-file-overwriting-target tmp f)))))

(defun load-invoices (node)
  "Every invoice we issued and had not credited, back from disk, for the ledgers we still operate."
  (let ((f (invoices-file node)))
    (when (and f (probe-file f))
      (dolist (i (ignore-errors (with-open-file (in f) (with-standard-io-syntax (let ((*read-eval* nil)) (read in))))))
        (ignore-errors
         (let ((hash (hex->bytes (getf i :payment-hash))) (rec (find-record node (getf i :ledger))))
           (when (and rec (record-owned-p rec) (not (record-fork-p rec)) (not (gethash hash (node-invoices node))))
             (setf (gethash hash (node-invoices node))
                   (list :rec rec :deposit-id (hex->bytes (getf i :deposit-id)) :amount (getf i :amount)
                         :bolt11 (getf i :bolt11) :created (getf i :created) :by-owner (getf i :by-owner)
                         :expiry (getf i :expiry))))))))))

(defun credit-paid-invoices (node)
  "Ask the Lightning node about every outstanding invoice; credit the paid ones.
   Returns the payment hashes credited.  An invoice stays until it is credited: one the
   Lightning node cannot be asked about, or will not vouch for, is asked about again."
  (let ((credited '()) (changed nil))
    (when (node-ln node)
      (loop for (hash . inv) in (loop for hash being the hash-keys of (node-invoices node) using (hash-value inv)
                                      collect (cons hash inv))
            when (gethash hash (lg:ledger-credited-payments (record-ledger (getf inv :rec))))
              ;; Already on the ledger (credited before a restart that lost the note of it).
              do (remhash hash (node-invoices node)) (setf changed t)
            else when (handler-case
                          (multiple-value-bind (st received) (ln:ln-invoice-status (node-ln node) hash)
                            ;; The Lightning node answers that nothing was paid to it, and it has
                            ;; been expired for a while: it can no longer be paid.  Only then is
                            ;; an invoice dropped; never because we could not ask.
                            (when (and (member st '(:unpaid :unknown))
                                       (> (get-universal-time)
                                          (+ (or (getf inv :created) (get-universal-time)) (or (getf inv :expiry) 3600)
                                             +invoice-grace-seconds+)))
                              (remhash hash (node-invoices node)) (setf changed t))
                            ;; Paid means at least the invoiced amount ARRIVED.  A status
                            ;; without a received amount is not enough to credit on.
                            (and (eq st :paid) received (>= received (getf inv :amount))))
                        (error (e) (log! node "invoice ~a: ~a" (subseq (bytes->hex hash) 0 8) e) nil))
              do (handler-case
                     (let ((rec (getf inv :rec)))
                       (setf changed t)
                       (append-operation node rec
                                         (list :type :invoice-credit :payment-hash hash :deposit-id (getf inv :deposit-id)
                                               :amount (getf inv :amount)
                                               :invoice-id (format nil "bolt11:~a" (subseq (getf inv :bolt11) 0 (min 32 (length (getf inv :bolt11)))))
                                               :sequence-number (1+ (lg:ledger-sequence (record-ledger rec)))))
                       (push hash credited)
                       (remhash hash (node-invoices node)))
                   (error (e) (log! node "credit ~a: ~a" (subseq (bytes->hex hash) 0 8) e)))))
    (when changed (save-invoices node))
    credited))

(defun fail-expired-transfers (node &key (per-ledger 20))
  "DEP-11 §Transfer Timeout: on every ledger we operate, append TransferFail
   for each pending transfer whose timeout_height has passed.  Never done
   before this: after two days of a soak nearly every sat on our ledgers sat
   locked behind a completion that had timed out, and every update we signed
   past those heights was provable non-conformance.  Bounded per pass so a
   backlog does not monopolise the ledger's append lock."
  (let ((h (height node)) (n 0))
    (when (plusp h)
      (loop for rec in (held-records node)
            when (and (record-owned-p rec) (not (record-fork-p rec)))
              do (let ((expired '()))
                   (maphash (lambda (tid p) (let ((th (getf p :timeout-height)))
                                              (when (and (integerp th) (>= h th)) (push tid expired))))
                            (lg:ledger-pending-transfers (record-ledger rec)))
                   (dolist (tid (subseq expired 0 (min per-ledger (length expired))))
                     (handler-case
                         (progn (append-operation node rec (list :type :transfer-fail :transfer-id tid
                                                                 :block-hash (or (and (node-block-hash-fn node) (funcall (node-block-hash-fn node) h))
                                                                                 (make-array 32 :element-type '(unsigned-byte 8)))
                                                                 :reason 1))
                                (incf n))
                       (error (e) (log! node "transfer-fail on ~a: ~a" (subseq (record-id-hex rec) 0 8) e) (return)))))))
    (when (plusp n) (log! node "failed ~a expired transfer~:p at height ~a" n h))
    n))

(defun start-transfer-timeout-poller (node &key (interval 30))
  "FAIL-EXPIRED-TRANSFERS every INTERVAL s, a timer on the owner thread (OWN:CANCEL-TIMER stops it)."
  (own:every-seconds interval (lambda () (ignore-errors (fail-expired-transfers node))) :name "cld-timeouts"))

;;; DEP-19 / DEP-11: a quorum member disputes an operator who let the quorum
;;; lapse.  CHECK-EXPIRED-QUORUMS was only reachable from the control socket,
;;; so no cl member ever noticed an expired quorum by itself: on the soak a
;;; reference-operated ledger sat hours past quorum_expiry, still appending,
;;; with no dispute from either implementation (docs/REDTEAM.md claim #4).
(defparameter *dispute-read-age* 30 "Seconds a READ-DISPUTE serves the votes after it; a proposal always reads.")

(defparameter *expiry-grace-blocks*
  (or (ignore-errors (parse-integer (uiop:getenv "CLD_AUTO_DISPUTE_GRACE_BLOCKS"))) 144)
  "Blocks past quorum_expiry before a member acts on it: time for an operator that is late, not
   gone, to rotate.  3 until 2026-12, when deposits-rust waited 720.")

(defparameter *behind-grace-blocks* 144
  "Blocks past our wait before an expiry dispute that a replica the relays do not show current is left to
   catch up.  Past that the chain decides (JUDGE-LAPSE).")
(defun late-after (wait)
  "Blocks past its expiry from which the chain alone decides about a quorum the relays do not show us
   current on: *BEHIND-GRACE-BLOCKS* after WAIT.  (DEP-23: no timelock opens the vault to one key, so
   nothing bounds it.)"
  (+ wait *behind-grace-blocks*))


(defun relay-tip-seq (node id-hex operator33)
  "The highest sequence among the newest updates the relays hold for ID-HEX from
   its OPERATOR33 (members' forks share the ledger's tag), or NIL when none of them is the
   operator's.  (It was a LOOP MAXIMIZE, which SBCL answers with 0 over no values: a lookup that
   found none of the operator's updates -- the 20 newest all members' forks, as on a ledger in
   dispute -- read as \"the relay's tip is 0\", i.e. as our replica being current.)"
  (let ((best nil))
    (dolist (e (bus:bus-fetch (node-bus node)
                              (flt:make-filter :kinds (list w:+kind-update+) :limit 20
                                               :tags (list (cons "d" (list (subseq id-hex 0 16))))))
               best)
      (let ((u (ignore-errors (w:event->update e))))
        ;; the operator's own, by its signature: a junk-signed update naming it at a huge sequence
        ;; read as "our replica is behind", and no expired quorum was disputed while it stayed
        ;; among the newest
        (when (and u (string= (bytes->hex (up:update-ledger-id u)) id-hex) (same-party-p (up:update-operator-id u) operator33)
                   (authentic-memo-p u))
          (setf best (max (or best 0) (up:update-seq u))))))))

(defparameter *currency-probe-window* 8
  "Sequences past our tip REPLICA-CURRENCY asks the relays for by number: a relay that lost one
   (or a few) of them still shows the ones after.")

(defun replica-currency (node rec)
  "Whether the relays SHOW our replica REC of another operator's ledger to be current: :CURRENT
   when they hold the operator's update at our tip's sequence, the same update as ours, and
   nothing of the operator's past it (by number, *CURRENCY-PROBE-WINDOW* past the tip, nor among
   the newest RELAY-TIP-SEQ reads); :BEHIND when they hold the operator's update past our tip;
   :UNKNOWN otherwise -- the lookup failed or was cut short (large updates of a stranger's run out the
   time before the operator's next one), or the relays do not hold even our tip.  Unknown is not current (signet 2026-12-11, cld3 on L: a lookup that found none of the operator's updates
   read as current, and it disputed from seq 730422, ~86k behind, quoting an expiry the operator
   had long since moved; ref3 rejected the proof)."
  (handler-case
      (let* ((*cut-read* nil) (id (record-id-hex rec)) (ledger (record-ledger rec)) (ours (lg:ledger-sequence ledger))
             (operator (lg:ledger-operator-key ledger)) (mine-tip (tip rec))
             (near (remove-if-not (lambda (u) (same-party-p (up:update-operator-id u) operator))
                                  (ledger-updates-from-relays node id :from ours :to (+ ours *currency-probe-window*))))
             (newest (relay-tip-seq node id operator)))
        (cond ((or (some (lambda (u) (> (up:update-seq u) ours)) near) (and newest (> newest ours))) :behind)
              ((and (not *cut-read*) mine-tip (find-if (lambda (u) (and (= (up:update-seq u) ours)
                                                       (equalp (up:content-hash u) (up:content-hash mine-tip))))
                                      near))
               :current)
              (t :unknown)))
    (error () :unknown)))

(defparameter *advancing-blocks* 6
  "Blocks an update that follows our tip still puts an expiry dispute off while our tip does not move: past that
   it is one we refuse, and an operator could sign it for that.")
(defparameter *next-read-max* 2000 "Events OPERATOR-NEXT reads at one sequence before it judges on what it read.")
(defparameter *next-read-seconds* 10 "Seconds OPERATOR-NEXT reads in one pass; the next pass goes on from there.")

(defun judge-lapse (shown-current next late advancing vault)
  "DEP-05 §\"A replica that is behind\": what a member does about an expired quorum on the replica it holds:
   :DISPUTE, :CATCH-UP, :RELAYS-UNREAD or :CHAIN-UNREAD.  SHOWN-CURRENT: the relays hold our tip and nothing of
   the operator's past it.  NEXT (OPERATOR-NEXT): whether an update of its FOLLOWS our tip.  LATE:
   *BEHIND-GRACE-BLOCKS* have passed as well.  ADVANCING: our tip moved within *ADVANCING-BLOCKS*.  VAULT, a
   function: VAULT-SAYS.  A sequence nothing leads up to proves nothing: the operator of a lapsed quorum signed
   one far ahead, and no member disputed it, ever (found 2026-12-17).  And the chain is asked whatever the
   relays show: they may not hold yet, or may hide, that we are behind.  Vector expired_replica.json."
  (cond ((eq next :unread) :relays-unread)
        ((and (not late) (or (eq next :follows) (not shown-current))) :catch-up)
        ((and (eq next :follows) advancing) :catch-up)
        (t (ecase (funcall vault) (:unspent :dispute) (:spent :catch-up) (:unread :chain-unread)))))

(defun operator-next (node rec)
  "Whether the relays hold an update of the operator's that follows REC's tip: :FOLLOWS, :NONE, or :UNREAD while
   we cannot tell.  One at that sequence that follows something else is nothing.  All of those there are read,
   newest first, over as many passes as it takes: a stranger's, or its own, may be many and large."
  (let* ((id (record-id-hex rec)) (seq (1+ (lg:ledger-sequence (record-ledger rec)))) (tip (tip rec))
         (operator (lg:ledger-operator-key (record-ledger rec)))
         (at (gethash id (node-next-reads node)))        ; (seq until count seen)
         (end (+ (get-internal-real-time) (* *next-read-seconds* internal-time-units-per-second))))
    (destructuring-bind (until count seen) (if (and at (= (first at) seq)) (rest at) (list nil 0 (make-hash-table :test 'equal)))
      (flet ((done (says) (remhash id (node-next-reads node)) (return-from operator-next says)))
        (loop with limit = 64
              do (when (> (get-internal-real-time) end)
                   (setf (gethash id (node-next-reads node)) (list seq until count seen))
                   (return :unread))
                 (let* ((*cut-read* nil)
                        (es (handler-case
                                (relay-read node id (flt:make-filter :kinds (list w:+kind-update+) :limit limit :until until
                                                                     :tags (list (cons "d" (list (subseq id 0 16)))
                                                                                 (cons "n" (list (princ-to-string seq))))))
                              (error () (return :unread))))
                        (new (remove-if (lambda (e) (gethash (ev:event-id e) seen)) es)))
                   (dolist (e new)
                     (let ((u (ignore-errors (w:event->update e))))
                       (when (and u (= (up:update-seq u) seq) (string= (bytes->hex (up:update-ledger-id u)) id)
                                  ;; by party (DEP-02): a relay may hold only a parity copy of the operator's update
                                  (same-party-p (up:update-operator-id u) operator) (equalp (up:update-prev-hash u) (up:chain-hash tip))
                                  (authentic-memo-p u))
                         (done :follows))))
                   (cond (*cut-read* (when (= limit 1) (return :unread)) (setf limit (max 1 (floor limit 8))))
                         ((< (length es) limit) (done :none))
                         (t (dolist (e new) (setf (gethash (ev:event-id e) seen) t))
                            (when (>= (incf count (length new)) *next-read-max*)
                              (log! node "~a: more at seq ~a than we read" (subseq id 0 8) seq)
                              (done :none))
                            (let ((oldest (reduce #'min es :key #'ev:event-created-at)))
                              ;; the same second again, for the rest of it; a page of nothing new goes past it
                              (cond (new (setf until oldest))
                                    ((< limit 256) (setf limit (* limit 4)))
                                    (t (setf until (1- oldest)))))))))))))

(defparameter *vault-walk-max* 4
  "QuorumBegins LIVE-VAULT-QUORUM-BEGIN looks back over for an unspent vault.")

(defun vault-says (node rec)
  "What our chain says of the quorum our replica REC holds: :UNSPENT, no rotation of it confirmed (a rotation
   spends the vault); :SPENT; or :UNREAD.  Not the newest QuorumBegin's vault alone: one that was recorded and
   never broadcast has none at all."
  (if (null (node-chain-fn node))
      :unspent     ; no chain view to ask, as LIVE-VAULT-QUORUM-BEGIN takes it: a node in a test
      (handler-case
          (let ((*vault-walk-max* most-positive-fixnum))
            (multiple-value-bind (qbu status) (live-vault-quorum-begin node rec)
              (cond ((null qbu) :unread) ((eq status :spent) :spent) (t :unspent))))
        (error () :unread))))

(defun replica-advancing-p (node rec h)
  "Whether REC's tip moved within the last *ADVANCING-BLOCKS* before H, as far as we have watched it."
  (let ((seq (lg:ledger-sequence (record-ledger rec))) (at (gethash (record-id-hex rec) (node-lapse-tips node))))
    (unless (and at (= (car at) seq))
      (setf at (cons seq h) (gethash (record-id-hex rec) (node-lapse-tips node)) at))
    (< h (+ (cdr at) *advancing-blocks*))))

(defun lapse-call (node rec h grace)
  "JUDGE-LAPSE for REC, a ledger whose quorum expired more than GRACE blocks before H."
  (let* ((current (eq :current (replica-currency node rec)))
         (next (if current :none (operator-next node rec))) (ledger (record-ledger rec))
         (late (late-after grace)) (expiry (or (governing-expiry node rec) (lg:ledger-quorum-expiry ledger))))
    (judge-lapse current next (> h (+ expiry late))
                 (replica-advancing-p node rec h) (lambda () (vault-says node rec)))))

(defun dispute-expired-quorums (node &key (grace *expiry-grace-blocks*))
  "Dispute every quorum we sit on that is past expiry by GRACE blocks — judged only on a replica
   that is current.  One that missed its QuorumBegin shows the old expiry and
   would accuse an operator who rotated: on the soak cld1, just restarted, held
   ledger D at 127572 of 138728, a rotation at 128928 never reached, and
   disputed it.  A replica behind the relay is left alone (the replica lane
   catches it up; catching up here raced that lane), and so is one the relays cannot show current
   either way (REPLICA-CURRENCY: unknown is not current), for *BEHIND-GRACE-BLOCKS*: then the chain
   decides (JUDGE-LAPSE).  Returns the ids disputed."
  ;; ADVERSARY :ignore-fraud — a derelict member also lets an expired quorum lie.
  (when (getf (node-adversary node) :ignore-fraud) (return-from dispute-expired-quorums nil))
  (when (chain-fault node) (return-from dispute-expired-quorums nil))
  (let ((h (height node)))
    (when (plusp h)
      (let* ((stale (loop for rec in (held-records node)
                          ;; judged only on a replica the relays show current: one behind, or one
                          ;; we cannot show either way, is not
                          for call = (and (expired-quorum-p node rec h grace) (lapse-call node rec h grace))
                          when (and call (not (eq call :dispute)))
                            collect (list (record-id-hex rec) call)))
             (disputed (check-expired-quorums node :grace grace :skip (mapcar #'car stale)
                                                   :anchor-block-hash (and (node-block-hash-fn node) (funcall (node-block-hash-fn node) h)))))
        (loop for (id call) in stale
              do (if (eq call :catch-up)
                     (note-dispute node id "quorum looks expired but our replica is behind the relay, or the relays do not show it current: not judging yet")
                     (note-dispute node id "WARNING: its quorum expired and we record no removal: ~a"
                                   (if (eq call :chain-unread) "our chain view does not say whether its vault was spent"
                                       "the relays have not finished saying what follows our copy"))))
        (dolist (id disputed) (log! node "quorum expired on ~a at height ~a: disputed" (subseq id 0 8) h))
        disputed))))


(defvar *disputed-reserves-memo* nil
  "When bound, (alist): rec -> DISPUTED-RESERVES's values, for one judgement that asks many times
   (VAULT-RUNG asks the chain for each rung of a spent vault).")


(defun output-block-height (node info)
  "The height of the block the output INFO (a chain-fn answer) confirmed in, or NIL while it is
   unconfirmed or the block cannot be named.  Read from INFO's own view of the chain: its
   :BESTBLOCK, the tip that same answer counted its :CONFIRMATIONS against, named by
   HEIGHT-OF-BLOCK.  Never (1+ (- (height node) confirmations)): our tip is cached and was read at
   another moment, and that mix put a height two blocks early (regtest n9b, cld364: c34cac2e noted
   at 65989, confirmed in 65991).  A chain
   view that names no :BESTBLOCK (the offline suite's) is counted against our tip, as before."
  (let ((c (getf info :confirmations)))
    (when (and c (plusp c))
      (cond ((getf info :height))
            ((getf info :bestblock)
             (let ((tip (and (node-height-of-block node) (ignore-errors (funcall (node-height-of-block node) (getf info :bestblock))))))
               (and (integerp tip) (1+ (- tip c)))))
            (t (1+ (- (height node) c)))))))


(defun note-dispute (node id-hex fmt &rest args)
  "Log a dispute's state only when it changes: a stuck dispute is retried every
   pass and would otherwise fill the log."
  (let ((line (apply #'format nil fmt args)))
    (unless (equal line (gethash id-hex (node-dispute-notes node)))
      (setf (gethash id-hex (node-dispute-notes node)) line)
      (log! node "dispute ~a: ~a" (subseq id-hex 0 8) line))))

(defun expiry-reason-p (reason)
  "A DisputeEnter for a lapsed quorum, in either spelling we ever wrote."
  (and (stringp reason) (string= (substitute #\_ #\- reason) "quorum_expired")))


(defvar *confirmed-rungs* (make-hash-table :test #'equalp :synchronized t) "Rung txids seen confirmed ACQUISITION-MIN-CONFS deep: not asked of again.")
(defvar *unconfirmed-rungs* (make-hash-table :test #'equalp :synchronized t) "Rung txid -> when last seen unconfirmed: asked again after 60 s.")


(defun member-cosigns-post-expiry-p (height quorum-expiry establishment policy)
  "Whether a member signs an op of class ESTABLISHMENT at HEIGHT: before QUORUM-EXPIRY always (the
   protocol's own checks still apply), past it only an establishment op, and that only by POLICY
   (*COSIGN-POST-EXPIRY-ESTABLISHMENT*).  Vector: post_expiry_rotation.json."
  (cond ((or (null quorum-expiry) (< height quorum-expiry)) t)
        ((not establishment) nil)
        (t (and policy t))))

(defun rung-sign-policy-allows-p (qb-height old-quorum-expiry policy)
  "REVIEW 11: whether a member signs the rungs of a rotation whose QuorumBegin is at QB-HEIGHT,
   judged against the SPENT vault's quorum expiry OLD-QUORUM-EXPIRY (the replica before the
   QuorumBegin), never the new quorum's.  Rungs are establishment: the same opt-out as the
   cosign.  Vector: post_expiry_rotation.json (its rung_sign cases)."
  (member-cosigns-post-expiry-p qb-height old-quorum-expiry t policy))


(defparameter *watch-log-ms* 120000 "A watch pass at least this long logs its step breakdown.")
(defvar *watch-stats* (make-hash-table :test #'equalp :synchronized t)
  "node pubkey -> plist: :passes, :last-ms / :last-steps (the last whole pass), :max-ms / :max-steps
   (the longest), :totals (step -> (ms . calls)), and :current (step . start-time) while a pass runs.
   regtest 1119-214607: cld364's once-a-minute pass took 7-15 minutes, so its vault watch saw a
   theft 407 s late and a dispute waited a whole pass between drives; nothing said where it went.")


(defun ms-since (t0)
  (round (* 1000 (- (get-internal-real-time) t0)) internal-time-units-per-second))


(defun watch-pass (node)
  "One pass of the expiry watch, each step timed (WATCH-STATS); one over *WATCH-LOG-MS* logs its
   breakdown.  The steps run in this order and each one waits for the one before."
  (let ((pk (node-pubkey node)) (t0 (get-internal-real-time)) (steps '()))
    (flet ((wstep (name fn)
             (let ((s0 (get-internal-real-time)))
               (let ((st (gethash pk *watch-stats*)))
                 (setf (gethash pk *watch-stats*) (list* :current (cons name (get-universal-time)) (alexandria:remove-from-plist st :current))))
               (handler-case (progn (funcall fn) (verdict-reached node (format nil "the watch's step ~(~a~)" name)))
                 (error (e) (await-verdict node (format nil "the watch's step ~(~a~)" name) e)))
               (push (cons name (ms-since s0)) steps))))
      (wstep :chain-fault (lambda () (chain-fault node)))   ; asked whether or not anything needs judging
      ;; before any judgement: what we were not listening for
      (wstep :relays-gone (lambda () (note-relays-gone node)))
      (wstep :outbox (lambda () (weed-outbox node)))
      (wstep :missed (lambda () (read-missed node)))
      (wstep :parked-proofs (lambda () (rejudge-parked-proofs node)))
      (wstep :accusations (lambda () (drive-accusations node)))
      ;; before the expiry judgement: a replica missing what we cosigned is not current
      (wstep :cosigned-gaps (lambda () (chase-cosigned-gaps node)))
      (wstep :dispute-expired (lambda () (dispute-expired-quorums node)))
      (wstep :inactive-operators (lambda () (note-inactive-operators node)))
      (wstep :disclosures (lambda () (drive-disclosures node)))
      (wstep :removals (lambda () (drive-removals node)))
      (wstep :refusals (lambda () (report-refusals node)))
      (wstep :seats (lambda () (drive-seats node) (drive-first-rotations node)))
      ;; The vault watch is not a step: VAULT-WATCH-PASS runs it on its own timer.
      (wstep :migration-watch (lambda () (drive-migration-watch node)))
      (wstep :offer-watch (lambda () (drive-offer-watch node)))
      (wstep :rotation-rebroadcast (lambda () (drive-rotation-rebroadcast node))))
    (let* ((ms (ms-since t0)) (steps (nreverse steps))
           (st (alexandria:remove-from-plist (gethash pk *watch-stats*) :current))
           (totals (copy-alist (getf st :totals))))
      (dolist (e steps)
        (let ((c (assoc (car e) totals)))
          (if c (setf (cdr c) (cons (+ (cadr c) (cdr e)) (1+ (cddr c)))) (push (list* (car e) (cdr e) 1) totals))))
      (setf (getf st :passes) (1+ (or (getf st :passes) 0)) (getf st :last-ms) ms (getf st :last-steps) steps
            (getf st :totals) totals)
      (when (> ms (or (getf st :max-ms) -1)) (setf (getf st :max-ms) ms (getf st :max-steps) steps))
      (setf (gethash pk *watch-stats*) st)
      (when (>= ms *watch-log-ms*)
        (log! node "watch pass took ~a s [~{~a~^ ~}]" (round ms 1000)
              (loop for (name . sms) in (sort (copy-list steps) #'> :key #'cdr)
                    when (>= sms 100) collect (format nil "~(~a~) ~as" name (/ (round sms 100) 10.0))))))))

(defun watch-stats (node)
  "The expiry watch's timing for NODE (WATCH-PASS), with the step running now and for how long."
  (let ((st (gethash (node-pubkey node) *watch-stats*)))
    (append (alexandria:remove-from-plist st :current)
            (let ((c (getf st :current))) (and c (list :current (list (car c) (- (get-universal-time) (cdr c)))))))))

(defvar *vault-watch-stats* (make-hash-table :test #'equalp :synchronized t)
  "node pubkey -> plist :passes :last-ms :max-ms :current-since (universal time, while a pass runs).")

(defun vault-watch-pass (node)
  "One timed DRIVE-VAULT-WATCH, never two at once for a node (its thread and the :vault-watch
   control command).  It has its own timer, not a step of WATCH-PASS: regtest 1120-063204 (40cb3c4)
   had cld364's first pass after a restart spend 20 minutes in another step before the vault
   watch's turn, and a theft went unreported for the 300 s it had.  A theft proof must not wait
   on that."
  (let* ((pk (node-pubkey node))
         (t0 (get-internal-real-time)))
    ;; held by a pass suspended in a wait: the caller runs it again later (OWN:OWNER-BUSY)
    (own:with-owner-lock ((list :vault-watch (bytes->hex pk)))
      (setf (getf (gethash pk *vault-watch-stats*) :current-since) (get-universal-time))
      (unwind-protect (drive-vault-watch node)
        (let ((st (alexandria:remove-from-plist (gethash pk *vault-watch-stats*) :current-since))
              (ms (ms-since t0)))
          (setf (getf st :passes) (1+ (or (getf st :passes) 0)) (getf st :last-ms) ms
                (getf st :max-ms) (max ms (or (getf st :max-ms) 0)))
          (setf (gethash pk *vault-watch-stats*) st))))))

(defun vault-watch-stats (node)
  (let ((st (gethash (node-pubkey node) *vault-watch-stats*)))
    (append (alexandria:remove-from-plist st :current-since)
            (let ((c (getf st :current-since))) (and c (list :current (- (get-universal-time) c)))))))

(defun start-expiry-watch (node &key (interval 60) (vault-interval 30))
  "Start the expiry watch (WATCH-PASS every INTERVAL s), the vault watch (VAULT-WATCH-PASS every VAULT-INTERVAL
   s) and START-RELAY-GAP-WATCH, timers of their own on the owner thread; return (values expiry-timer
   vault-timer gaps-timer) (OWN:CANCEL-TIMER stops one).  Separate timers, so a watch pass waiting in a step
   does not hold the vault watch back: the wait pumps, and the vault timer runs inside it."
  (let ((vault (own:every-seconds vault-interval
                                  (lambda () (handler-case (progn (vault-watch-pass node) (verdict-reached node "the vault watch"))
                                               (error (e) (await-verdict node "the vault watch" e))))
                                  :name "cld-vault-watch")))
    (values (own:every-seconds interval (lambda () (watch-pass node)) :name "cld-expiry")
            vault
            (start-relay-gap-watch node))))
(defun start-invoice-poller (node &key (interval 3))
  (own:every-seconds interval (lambda ()
                                (ignore-errors (credit-paid-invoices node))
                                (ignore-errors (settle-pending-payments node)))
                     :name "cld-invoices"))

;;; ---------------------------------------------------------------------------
;;; Wallet: a key, a bus, and the requests it can make

;;; Which of the updates under a ledger's tag are the ledger (DEP-02 §Co-signing, What a replica
;;; takes; deposits-rust's deposits_core::chain, and the shared vector verified_chain.json).  A relay
;;; returns whatever anyone published there, so a reader with no replica of its own (a wallet)
;;; builds the chain: from the LedgerOpen the id derives from, each update authentic, by whoever
;;; could write it, cosigned at its tier's threshold, and applying.  What is not on it is absent.

(defun chain-may-follow (ledger after update)
  "Why UPDATE may not come next on LEDGER, whose last update AFTER (an operator key, NIL before the
   genesis) wrote; or NIL.  As ACCEPT-UPDATE judges an update on arrival; the caller has checked
   that it is authentic.  A QuorumRemoval or an OperatorSeat is a vault key's to write (DEP-23 §4),
   every other update the operator's, each by party."
  (declare (ignore after))
  (let ((op (op:decode-operation (up:update-message update))))
    (or (unless (may-write-p ledger op (up:update-operator-id update)) "not by who may write it")
        (multiple-value-bind (ok why) (cosigned-p ledger op update)
          (unless ok (if (eq why :uncosignable) "no threshold cosigns it" (or why "not cosigned")))))))

;;; A branch of the updates published under a ledger's tag, as VERIFIED-LEDGER walks it.
(defstruct (chain-step (:conc-name cs-))
  u below                ; the update, and the step it stands on (both NIL below the genesis)
  ledger                 ; the state after it, until the last branch on it takes it over
  todo                   ; the updates that may come next and are not folded yet
  acquire-p              ; it is a vault key's record: a QuorumRemoval or an OperatorSeat (DEP-23 §4)
  (place 0)              ; its place among the updates given that stand beside it: the first wins a tie
  best (acq nil) (length 0))   ; the best branch on it: its first step, whether it carries a vault key's record, its length

(defun verified-ledger (updates id-hex &key (authentic #'up:authentic-p) base last)
  "The ledger ID-HEX as UPDATES prove it: (values ledger chain), the fold and the updates of the
   best valid chain from the LedgerOpen that derives the id; or (values NIL NIL why).  AUTHENTIC
   judges each update's signatures (a reader that has checked some before passes its memory).
   BASE: a ledger already proven up to the update LAST, which this takes over; the chain is then what
   follows LAST.
   At a fork that is the branch that carries a vault key's record (a QuorumRemoval, an OperatorSeat), else the longer.  Every branch is
   folded from genesis, each update judged once on the state below it: by whoever may write it there,
   cosigned at its tier, applying, breaking no rule.  One refused is absent, with what stands on it: it
   neither counts towards a branch's length nor lends it an acquire, and any number cost one look each.
   (Until 2026-12 the walk chose first and judged after.  It looked for the acquire down the first child
   alone, so one DisputeEnter that anybody can publish on the winner's chain hid it; and it gave up past
   64 refusals, so 65 forged custody changes left a reader with the deposed operator.)"
  ;; every key in its party's one form first (ONE-PER-UPDATE): a relay that holds only a parity copy of the
  ;; LedgerOpen holds no update that derives the id until it is restored (review 2026-12-23, the twin bus)
  (setf updates (one-per-update (decodable-updates updates)
                                ;; on a base the LedgerOpen is not among them: the base's own seats name the forms
                                :seed (and base (remove nil (cons (lg:ledger-operator-key base)
                                                                  (mapcar #'lg:member-pubkey (append (lg:ledger-quorum-members base)
                                                                                                     (lg:ledger-next-quorum-members base))))))))
  (let* ((id (hex->bytes id-hex)) (by-prev (make-hash-table :test #'equalp)) (n 0) (root (make-chain-step :u last)) (kept nil)
         (on (make-hash-table :test #'equalp)))   ; chain hash -> how many updates stand on it, refused or not
    (dolist (u updates)
      (when (and (equalp (up:update-ledger-id u) id) (funcall authentic u))
        (incf n) (push u (gethash (up:update-prev-hash u) by-prev))))
    (maphash (lambda (k v) (setf (gethash k by-prev) (nreverse v))) by-prev)
    ;; the last written first: an update's hash covers the one below it
    (when (loop for v being the hash-values of by-prev thereis (cdr v))
      (dolist (u (sort (loop for v being the hash-values of by-prev append v) #'> :key #'up:update-seq))
        (incf (gethash (up:update-prev-hash u) on 0) (incf (gethash (up:chain-hash u) on 0)))))
    (labels ((next (ledger u)
               ;; of each chain hash one.  The parity byte of an update's operator key and of its
               ;; cosigners' is in no hash and under no signature: a copy with one flipped verifies but
               ;; names a key nobody seated, and the one the state takes is the update (review, 2026-12-16)
               ;; (place . update), the one with the most on it last: it takes the state over, so of n
               ;; updates at most log2(n) states are kept at a time (a member can enter a dispute at
               ;; every update of a long ledger, and each would have kept one)
               (let ((took '()) (seen (make-hash-table :test #'equalp)) (after (up:update-operator-id u)))
                 (loop for c in (gethash (up:chain-hash u) by-prev) for place from 0 for h = (up:chain-hash c)
                       do (when (and (not (gethash h seen)) (= (up:update-seq c) (1+ (up:update-seq u)))
                                     (ignore-errors (null (chain-may-follow ledger after c))))
                            (setf (gethash h seen) t) (push (cons place c) took)))
                 (setf took (nreverse took))
                 (if (cdr took) (stable-sort took #'< :key (lambda (c) (gethash (up:chain-hash (cdr c)) on 0))) took)))
             (refused (ledger after u)
               (handler-case
                   (or (up:header-violation after u (lg:signed-header-applies-p ledger u))
                       (cf:violation ledger (op:decode-operation (up:update-message u)) (up:update-block-height u))
                       (progn (lg:apply-update ledger u) nil))
                 (error (e) (princ-to-string e))))
             (better-p (acq length place s)
               (or (null (cs-best s)) (and acq (not (cs-acq s)))
                   (and (eq acq (cs-acq s)) (or (> length (cs-length s))
                                                (and (= length (cs-length s)) (< place (cs-place (cs-best s)))))))))
      (setf (cs-ledger root) (or base (lg:make-ledger))
            (cs-todo root) (if last (next base last) (mapcar (lambda (u) (cons 0 u)) (remove-if-not (lambda (u) (fr:update-opens-ledger-p u id)) (gethash (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0) by-prev)))))
      (when (and base (cs-todo root)) (setf kept (lg:copy-ledger base)))   ; one tried on it may spoil it
      (unless (cs-todo root)
        (when last (return-from verified-ledger (values base '())))
        (return-from verified-ledger
          (values nil nil (format nil "no LedgerOpen that derives this ledger's id among the ~a authentic updates read" n))))
      (loop with at = root
            do (destructuring-bind (&optional (place 0) . u) (pop (cs-todo at))
                 (cond (u
                        (let ((ledger (if (cs-todo at) (lg:copy-ledger (cs-ledger at)) (shiftf (cs-ledger at) nil))))
                          (unless (refused ledger (cs-u at) u)
                            (setf at (make-chain-step :u u :below at :place place :ledger ledger :todo (next ledger u) :acquire-p (and (member (%op-type u) '(:quorum-removal :operator-seat)) t))))))
                       ((eq at root) (return))
                       (t (let ((acq (and (or (cs-acquire-p at) (cs-acq at)) t)) (length (1+ (cs-length at))) (below (cs-below at)))
                            (when (better-p acq length (cs-place at) below)
                              (setf (cs-best below) at (cs-acq below) acq (cs-length below) length))
                            (setf at below))))))
      (let* ((chain (loop for s = (cs-best root) then (cs-best s) while s collect s))
             (us (mapcar #'cs-u chain)))
        ;; the tip's own state, unless an update that did not apply was tried on it
        (if (or chain base)
            (values (or (cs-ledger (if chain (first (last chain)) root)) (if base (dolist (u us kept) (lg:apply-update kept u)) (lg:replay us))) us)
            (values nil nil "its LedgerOpen does not apply"))))))

(defvar *wallet-whole-chain* t
  "Whether a new wallet reads a ledger's whole chain (WALLET-LEDGER).  NIL, the custody reading, is proposed (DEP-04
   \"Reading a long ledger\"): it shows a lock its operator alone made up, and pays twice what it no longer finds
   (review 2026-12-24).")

(defstruct (wallet (:constructor %make-wallet)) priv pubkey keypair bus (pending (make-hash-table :test #'equal)) (nonce 0)
  ;; ledger id -> (:verified ledger chain responder-keys) or (:unverified why): WALLET-LEDGER
  (ledgers (make-hash-table :test #'equal))
  ;; chain hashes of updates whose signatures this wallet has checked
  (checked (make-hash-table :test #'equalp))
  ;; ledger id -> (newest-created-at . updates): what it has read under the ledger's tag
  (read (make-hash-table :test #'equal))
  ;; judge every update of a ledger from its start (VERIFIED-LEDGER), not only those that decide whose it is
  (whole-chain *wallet-whole-chain*)
  (store nil)                                 ; a directory that keeps what that came to (%KEPT-CHAIN), or NIL
  (custody-views (make-hash-table :test #'equal))   ; ledger id -> CUSTODY-VIEW (WALLET-CUSTODY)
  ;; ledger id -> (priv . pubkey): WALLET-LEDGER-KEY
  (network "signet") (keys (make-hash-table :test #'equal))
  ;; what it signed behind a secret another may hold, newest first (LOCK-ONCE); SENT-FILE keeps them
  ;; for the next command, NIL: for this wallet's lifetime only
  (sent '()) sent-file)

(defun make-wallet (&key priv bus store (network "signet") sent-file)
  "A wallet of the key PRIV on NETWORK.  Its deposits have a key of their own on each ledger (WALLET-LEDGER-KEY).
   STORE: a directory that keeps what the reading of a ledger came to."
  (let* ((priv (w:even-y-privkey priv))     ; a pooled copy this wallet owns
         (wal (gossamer:own (%make-wallet :priv priv :pubkey (up:compressed-pubkey priv) :keypair (w:nostr-keypair priv) :bus bus :network network
                                             :sent-file sent-file :store (and store (uiop:ensure-directory-pathname store))) priv)))
    (bus:bus-subscribe bus (flt:make-filter :kinds (list w:+kind-response+))
                       (lambda (event)
                         (let ((wt (gethash (w:event-request-id event) (wallet-pending wal))))
                           (when wt (bt:with-lock-held ((waiter-lock wt))
                                      (unless (member (ev:event-id event) (waiter-ids wt) :test #'string=)
                                        (push (ev:event-id event) (waiter-ids wt))
                                        ;; The request's id is public: only the one asked answers.  What
                                        ;; another said is held, in case the ledger has changed hands
                                        ;; since we read it (WALLET-REQUEST reads it again, once).
                                        (if (and (listp (waiter-from wt))
                                                 (not (member (ev:event-pubkey event) (waiter-from wt) :test #'string=))
                                                 ;; nor vouched for by the one asked, in the answer itself
                                                 ;; (DEP-04 §Delegated responders)
                                                 (not (and (waiter-about wt)
                                                           (delegation-names-p
                                                            (ignore-errors (w:jget (w:parse-json (ev:event-content event)) "delegation"))
                                                            (first (waiter-from wt)) (waiter-about wt) (ev:event-pubkey event)))))
                                            (push (cons (ev:event-pubkey event) (ignore-errors (w:parse-json (ev:event-content event))))
                                                  (waiter-held wt))
                                            (push (w:parse-json (ev:event-content event)) (waiter-responses wt)))
                                        (bt:condition-notify (waiter-cv wt))))))))
    wal))

(defun wallet-ledger-key (wal ledger-id-hex)
  "The key of WAL's deposit on a ledger, as (priv . pubkey): HMAC-SHA256 of the key file's secret over a tag, the
   network and the ledger id.  What a deposit signs does not say which ledger it is for (before ruleset v10), and
   ledgers are public: a payment signed on one is valid wherever the same key has a deposit, and anybody can take it
   there.  One-way, so that no ledger's key tells another's."
  (or (gethash ledger-id-hex (wallet-keys wal))
      (let ((k (gossamer:acquire :octets 32)))
        (natrium:hmac-sha256-into (wallet-priv wal)
                                  (list (ascii->bytes "deposits/wallet-key/v1") (ascii->bytes (wallet-network wal)) (octets 0)
                                        (hex->bytes ledger-id-hex))
                                  k)
        (let ((priv (w:even-y-privkey k)))
          (gossamer:free k)
          (gossamer:own wal priv)
          (setf (gethash ledger-id-hex (wallet-keys wal)) (cons priv (up:compressed-pubkey priv)))))))

(defun opened-under (wal ledger-id-hex deposit-id)
  "The descriptor DEPOSIT-ID was opened under, read off the relays: a custody reading holds no deposits.  A deposit's id is
   its descriptor's hash, so whoever published the DepositOpen it is in, the descriptor is the deposit's.  NIL when none
   is found."
  (let ((updates (handler-case (%walk-updates (wallet-bus wal) ledger-id-hex (constantly t) :ops '(20 90)
                                              :tags (list (cons "i" (list (bytes->hex deposit-id)))))
                   (relays-unread () nil))))
    (loop for s in updates
          thereis (loop for o in (ignore-errors (op:leaves (op:decode-operation (up:update-message (sent-u s)))))
                        for d = (and (eq (op:operation-type o) :deposit-open) (op:field o :descriptor))
                        thereis (and (stringp d) (equalp (op:deposit-id d) deposit-id) d)))))

(defun wallet-signer (wal ledger-id-hex deposit-id)
  "The private key DEPOSIT-ID on this ledger is signed for with, and its descriptor: the ledger's own key, or the key
   file's bare one, which deposits had that were opened before there was one for each ledger.  A descriptor that says
   more than pk() is read off the ledger."
  (let ((keys (list (wallet-ledger-key wal ledger-id-hex) (cons (wallet-priv wal) (wallet-pubkey wal)))))
    (flet ((pk (key) (format nil "pk(~a)" (bytes->hex (cdr key)))))
      (dolist (key keys)
        (when (equalp deposit-id (op:deposit-id (pk key))) (return-from wallet-signer (values (car key) (pk key)))))
      (let* ((deposit (loop for refresh in '(nil t)       ; opened since we read it
                            for ledger = (wallet-ledger wal ledger-id-hex :refresh refresh)
                            thereis (and ledger (gethash deposit-id (lg:ledger-deposits ledger)))))
             (descriptor (if deposit (lg:deposit-descriptor deposit) (opened-under wal ledger-id-hex deposit-id)))
             (key (and descriptor (find-if (lambda (key) (search (bytes->hex (cdr key)) descriptor)) keys))))
        (if key
            (values (car key) descriptor)
            (fail "deposit ~a on ledger ~a is of neither of this key file's keys there (network ~a)"
                  (bytes->hex deposit-id) (subseq ledger-id-hex 0 (min 16 (length ledger-id-hex))) (wallet-network wal)))))))

(defun wallet-shared-key-warning (wal ledger-id-hex deposit-id)
  "What to tell whoever signs for a deposit of the bare key, or NIL: it names the other ledgers where the relays show
   a deposit of that key."
  (when (equalp deposit-id (op:deposit-id (format nil "pk(~a)" (bytes->hex (wallet-pubkey wal)))))
    (let* ((events (bus:bus-fetch (wallet-bus wal)
                                  (flt:make-filter :kinds (list w:+kind-update+) :tags (list (cons "i" (list (bytes->hex deposit-id)))))))
           (others (remove ledger-id-hex
                           (remove-duplicates
                            (loop for e in events for u = (ignore-errors (w:event->update e))
                                  when (and u (up:authentic-p u)) collect (bytes->hex (up:update-ledger-id u)))
                            :test #'string=)
                           :test #'string=)))
      (format nil "this deposit has the key file's bare key.  Whatever it signs on one ledger is valid on every other where that key has a deposit, and anybody can take it there: ~:[the relays asked show no other~;it is on ~:*~{~a~^, ~} too~].  Move it to a deposit opened now, which has a key of its own"
              others))))

(defun wallet-action-deposit (wal ledger-id-hex action args)
  "The deposit of ours that the command ACTION, with ARGS as its command line has them, signs for or is paid into, or
   NIL: whoever uses one of the bare key is warned (WALLET-SHARED-KEY-WARNING)."
  (flet ((hx (x) (and (stringp x) (ignore-errors (hex->bytes x)))))
    (cond ((member action '("transfer" "pay" "exit" "exit-cancel" "migrate" "invoice") :test #'string=) (hx (first args)))
          ((string= action "offer") (hx (third args)))
          ;; what it completes pays a deposit of ours
          ((string= action "complete")
           (let ((l (wallet-ledger wal ledger-id-hex)) (tid (hx (first args))))
             (and l tid (getf (gethash tid (lg:ledger-pending-transfers l)) :destination)))))))

(defun wallet-height (wal ledger-id-hex given &key deposit)
  "The height to sign at, and the last block the operation may be taken at (as the reference's clock).  The verified
   chain's newest update is a floor: its quorum signed it near the tip.  Above it GIVEN, if the caller gives one, else
   the operator's (WALLET-TOLD-HEIGHT).  Nothing is signed past the end of the quorum's term.  Third value: the height
   the caller or the operator told, 0 if neither did (the newest update can be far behind the chain); fourth, who told
   it: :GIVEN, :ANSWER, :ADVERTISEMENT or NIL."
  (multiple-value-bind (ledger chain responders why) (wallet-ledger wal ledger-id-hex)
    (unless ledger (fail "ledger ~a is UNVERIFIED (~a): nothing signed" (subseq ledger-id-hex 0 (min 16 (length ledger-id-hex))) why))
    (multiple-value-bind (told by) (if (plusp given) (values given :given) (wallet-told-height wal ledger-id-hex (first responders) deposit))
    (let* ((seen (up:update-block-height (first (last chain))))
           (tip (max seen told)) (end (lg:ledger-quorum-expiry ledger)))
      (when (zerop tip) (fail "nothing signed: the block height is not known; give it"))
      (when (and end (plusp end) (>= tip end))
        (fail "nothing signed: the ledger's quorum ended at block ~d and it is block ~d.  It takes no payment until its operator seats a quorum again" end tip))
      (values tip (reduce #'min (remove nil (list (+ tip (min 144 (or (lg:ledger-max-op-expiry-blocks ledger) 144)))
                                                  (and end (plusp end) end))))
              told by)))))

(defparameter *advertisement-fresh-seconds* 1200
  "An operator's advertised block counts for the height only this long after the advertisement was made, by our clock:
   a relay may serve an old one, really signed (the reviewer's replay, 2026-12-22).")

(defparameter *advertised-margin* 12
  "The blocks a lock must have left past a height only an advertisement told, to give its secret (6 for any other):
   the height is up to *ADVERTISEMENT-FRESH-SECONDS* old, and the blocks mined since come on top (ruled, 2026-12-22).")

(defun wallet-told-height (wal ledger-id-hex operator-x deposit)
  "The block height the operator tells, and how: its signed answer to a balance query of our own about DEPOSIT (a
   random ask makes it a request no earlier answer fits), :ANSWER; else its advertisement if that is fresh,
   :ADVERTISEMENT; else 0 and NIL."
  (let ((answered (and deposit
                       (multiple-value-bind (ok res)
                           (ignore-errors (wallet-request wal ledger-id-hex "balance_query"
                                                          (w:json-object "deposit_id" (bytes->hex deposit) "ask" (bytes->hex (random-aux)))))
                         (let ((h (and ok (hash-table-p res) (w:jget res "block_height"))))
                           (and (typep h '(integer 1)) h))))))
    (if answered
        (values answered :answer)
        (let ((h (wallet-advertised-height wal ledger-id-hex operator-x)))
          (values h (and (plusp h) :advertisement))))))

(defun wallet-advertised-height (wal ledger-id-hex operator-x &optional (now (- (get-universal-time) 2208988800)))
  "The current_block of OPERATOR-X's newest advertisement for the ledger, if it is at most *ADVERTISEMENT-FRESH-SECONDS*
   old (and not from the future by more than that); 0 if not."
  (let ((ad (first (sort (remove-if-not (lambda (e) (string= (ev:event-pubkey e) operator-x))
                                        (bus:bus-fetch (wallet-bus wal)
                                                       (flt:make-filter :kinds (list w:+kind-advertisement+) :authors (list operator-x)
                                                                        :tags (list (cons "d" (list ledger-id-hex))))))
                         #'> :key #'ev:event-created-at))))
    (let ((h (and ad (<= (abs (- now (ev:event-created-at ad))) *advertisement-fresh-seconds*)
                  (ignore-errors (w:jget (w:parse-json (ev:event-content ad)) "current_block")))))
      (if (typep h '(integer 0)) h 0))))

(defun wallet-ledger (wal ledger-id-hex &key refresh)
  "What WAL knows of a ledger, read off its relays and verified: (values ledger chain responders), or
   (values NIL NIL NIL why) when it cannot be.  LEDGER names the operator and the quorum, read off the updates
   that decide them (CUSTODY-OF-LEDGER), which are CHAIN, with the newest; it holds no deposit and no balance.
   With WALLET-WHOLE-CHAIN, all of them from the ledger's start (VERIFIED-LEDGER): on a ledger of hundreds of
   thousands that takes many minutes and gigabytes.
   RESPONDERS are the x-only keys whose answer about it counts: its operator, and the delegate an
   advertisement signed by that operator names (DEP-04 §Wallet trust path).  A read the relays did
   not finish is tried again with longer to finish before it counts as a ledger that does not verify."
  (loop for timeout in (list bus:*fetch-timeout* (* 2 bus:*fetch-timeout*) (* 6 bus:*fetch-timeout*))
        for again = refresh then t
        do (multiple-value-bind (ledger chain responders why cut)
               (let ((bus:*fetch-timeout* timeout)) (%wallet-ledger wal ledger-id-hex again))
             (when (or ledger (not cut) (= timeout (* 6 bus:*fetch-timeout*)))
               (return (values ledger chain responders
                               (if (and cut why) (format nil "~a; the relays did not finish answering" why) why)))))))

(defun %responders (wal ledger-id-hex ledger)
  "The x-only keys whose answer about LEDGER counts: its operator's, and the delegate's its own ad names.  None
   while it is vacant (DEP-23 §7)."
  (unless (lg:ledger-operator-key ledger) (return-from %responders '()))
  (let* ((x (bytes->hex (up:x-only (lg:ledger-operator-key ledger))))
         (ads (bus:bus-fetch (wallet-bus wal) (flt:make-filter :kinds (list w:+kind-advertisement+) :authors (list x)
                                                               :tags (list (cons "d" (list ledger-id-hex))))))
         (ad (first (sort (remove-if-not (lambda (e) (string= (ev:event-pubkey e) x)) ads) #'> :key #'ev:event-created-at)))
         (delegate (let ((d (and ad (ignore-errors (w:jget (w:parse-json (ev:event-content ad)) "delegate_pubkey")))))
                     (and (stringp d) (= (length d) 66) (subseq d 2)))))
    (remove-duplicates (remove nil (list x delegate)) :test #'string=)))

(defun %wallet-ledger (wal ledger-id-hex refresh)
  "One read for WALLET-LEDGER; fifth value :CUT when the relays did not finish it."
  (let ((known (gethash ledger-id-hex (wallet-ledgers wal))) (cut nil) (now (- (get-universal-time) 2208988800)))
    (when (and (or refresh (null known)) (not (wallet-whole-chain wal)))
      (multiple-value-bind (read why)
          (handler-case (%read-custody (wallet-bus wal) (wallet-custody wal ledger-id-hex) ledger-id-hex)
            (relays-unread (e) (setf cut t) (values nil (princ-to-string e))))
        (setf known (if read
                        (list :verified (cr-ledger read) (append (cr-rows read) (cr-newest read)) (%responders wal ledger-id-hex (cr-ledger read)))
                        (list :unverified why)))
        (unless (and cut (null read)) (setf (gethash ledger-id-hex (wallet-ledgers wal)) known))))
    (when (and (or refresh (null known)) (wallet-whole-chain wal))
      (multiple-value-bind (ledger chain) (%extend-kept-chain wal ledger-id-hex)
        (when ledger
          (return-from %wallet-ledger (values ledger chain (%responders wal ledger-id-hex ledger)))))
      (let* ((had (gethash ledger-id-hex (wallet-read wal)))
             ;; only what is new since the last read (a minute of overlap: relays index by second)
             (events (multiple-value-bind (es end)
                         (bus:bus-fetch (wallet-bus wal)
                                        (flt:make-filter :kinds (list w:+kind-update+)
                                                         :tags (list (cons "d" (list (subseq ledger-id-hex 0 16))))
                                                         :since (and had (max 0 (- (car had) 60)))))
                       (setf cut end)
                       es))
             (seen (let ((h (make-hash-table :test #'equalp)))
                     (dolist (u (cdr had) h) (setf (gethash (up:encode-update u) h) t))))
             ;; by the whole encoding, never by a hash (PARITY-COPIES): kept by chain hash, a copy
             ;; that came first kept the update out, and the wallet stopped short of the tip
             (updates (append (cdr had)
                              (loop for e in events for u = (ignore-errors (w:event->update e))
                                    for k = (and u (up:encode-update u))
                                    when (and u (not (gethash k seen)))
                                      do (setf (gethash k seen) t) and collect u)))
             (checked (wallet-checked wal)))
        (setf (gethash ledger-id-hex (wallet-read wal))
              ;; The next read starts where this one ended, if it did end: past the newest event of a
              ;; part, the rest would never be asked for again.  Nor past our own clock: anyone can
              ;; publish under the tag, with any created_at.
              (cons (if cut
                        (if had (car had) 0)
                        (min now (reduce #'max events :key #'ev:event-created-at :initial-value (if had (car had) 0))))
                    updates))
        (multiple-value-bind (ledger chain why)
            (if (and (eq (first known) :verified) (= (length updates) (length (cdr had))))
                (values (second known) (third known))          ; nothing new: judged already
                (verified-ledger updates ledger-id-hex
                                 :authentic (lambda (u) (let ((h (up:encode-update u)))
                                                          (or (gethash h checked)
                                                              (and (up:authentic-p u) (setf (gethash h checked) t)))))))
          (setf known
                (if ledger (list :verified ledger chain (%responders wal ledger-id-hex ledger)) (list :unverified why)))
          (when (and ledger (not cut)) (%keep-chain wal ledger-id-hex ledger chain updates now))
          ;; nothing learned from a part of a ledger is remembered against it
          (unless (and cut (null ledger)) (setf (gethash ledger-id-hex (wallet-ledgers wal)) known)))))
    (if (eq (first known) :verified)
        (values (second known) (third known) (fourth known))
        (values nil nil nil (second known) cut))))

(defparameter +wallet-questions+ '("balance_query" "offer_status" "quote_invoice")
  "The requests that change nothing and release nothing: an unverified ledger may still be asked
   these, and the answer is whoever's that sends one.")

(defconstant +kind-responder-delegation+ 9115
  "DEP-04 §Delegated responders: \"this key answers for my ledger\", a Nostr event signed by the
   ledger's operator, tags d (the ledger id) and p (the delegate's x-only key).  Carried in the
   delegate's responses (their \"delegation\"), never published.")

(defparameter *delegation-max-validity* 86400 "The longest a responder delegation may say it is valid (seconds).")
(defparameter *delegation-clock-tolerance* 300 "Clock difference allowed either way (seconds).")

(defun delegation-names-p (delegation operator-x ledger-id-hex delegate-x &optional (now (- (get-universal-time) 2208988800)))
  "DELEGATION (a response's, parsed JSON) is OPERATOR-X's signed statement, valid at NOW (unix
   seconds), that DELEGATE-X answers for LEDGER-ID-HEX.  It is valid from its created_at to its
   expiration tag, which it must carry: a delegate key that leaked answers for the operator no
   longer than that after the operator's node stops reissuing it."
  (let* ((e (and (hash-table-p delegation) (ignore-errors (ev:json->event delegation))))
         (from (and e (ev:event-created-at e)))
         (until (and e (ignore-errors (parse-integer (ev:first-tag-value e "expiration"))))))
    (and e (eql (ev:event-kind e) +kind-responder-delegation+)
         (stringp (ev:event-pubkey e)) (string-equal (ev:event-pubkey e) operator-x)
         (ev:valid-event-p e)
         (equal (ev:first-tag-value e "d") ledger-id-hex)
         (stringp (ev:first-tag-value e "p")) (string-equal (ev:first-tag-value e "p") delegate-x)
         (integerp from) (integerp until) (> until from) (<= (- until from) *delegation-max-validity*)
         (<= from (+ now *delegation-clock-tolerance*)) (<= now (+ until *delegation-clock-tolerance*))
         t)))

(defun wallet-request (wal ledger-id-hex action params &key (timeout *cosign-timeout*) extra-tags signer)
  "Send a request; return (values success result error request-hash unverified-p heard-p).  The answer
   that counts is the ledger's operator's (WALLET-LEDGER), or, for a request addressed to an
   agent (a p tag), that agent's.  A request that moves value is not sent about a ledger whose
   chain could not be verified; a question (+WALLET-QUESTIONS+) is, and UNVERIFIED-P says that
   whoever answered is not known to be its operator.  HEARD-P: it was not sent, or its answer came.
   SIGNER: a deposit's private key to ask with, in place of WAL's: an operator promises a deposit more where its own
   key asks."
  (let* ((addressee (second (find "p" extra-tags :key #'first :test #'equal)))
         (from (if addressee
                   (list addressee)
                   ;; read afresh: a dispute moves a ledger, and its ousted operator still answers
                   (multiple-value-bind (ledger chain responders why) (wallet-ledger wal ledger-id-hex :refresh t)
                     (declare (ignore chain))
                     (cond (ledger responders)
                           ((member action +wallet-questions+ :test #'string=) :anyone)
                           (t (return-from wallet-request
                                (values nil nil (format nil "ledger ~a is UNVERIFIED (~a): ~a not sent"
                                                        (subseq ledger-id-hex 0 (min 16 (length ledger-id-hex))) why action)
                                        nil t t)))))))
         (event (w:request-event (if signer (w:nostr-keypair signer) (wallet-keypair wal)) ledger-id-hex action params :extra-tags extra-tags))
         (wt (make-waiter :want 1 :from from :about (and (not addressee) ledger-id-hex))))
    (setf (gethash (ev:event-id event) (wallet-pending wal)) wt)
    (bus:bus-publish (wallet-bus wal) event)
    (loop with deadline = (+ (get-internal-real-time) (* timeout internal-time-units-per-second))
          with reread = nil
          do (own:wait-until (lambda () (or (waiter-responses wt) (and (waiter-held wt) (not reread))))
                             :timeout (max 0 (/ (- deadline (get-internal-real-time)) internal-time-units-per-second)) :step 0.2)
             (when (or (waiter-responses wt) reread (null (waiter-held wt))) (return))
             ;; Someone we do not take for the operator answered.  A dispute may have moved the
             ;; ledger since we read it: read it again, once, and take what its operator said.
             (setf reread t)
             (let ((now (nth-value 2 (wallet-ledger wal ledger-id-hex :refresh t))))
               (bt:with-lock-held ((waiter-lock wt))
                 (setf (waiter-from wt) (or now (waiter-from wt)))
                 (dolist (h (reverse (waiter-held wt)))
                   (when (and (cdr h)
                              (or (member (car h) (waiter-from wt) :test #'string=)
                                  ;; DEP-04 §Delegated responders: the answer carries its
                                  ;; operator's signed word for the key that signed it
                                  (and now (delegation-names-p (w:jget (cdr h) "delegation") (first now) ledger-id-hex (car h)))))
                     (push (cdr h) (waiter-responses wt)))))))
    (remhash (ev:event-id event) (wallet-pending wal))
    ;; The FIRST response is the answer.  An operator that receives the request twice
    ;; (a relay redelivery) answers twice, and the second answer to a lock is "nonce
    ;; already accepted": the signet soak (2026-10-21) took that one, since responses
    ;; are pushed newest first, and logged a committed lock as a failure.
    (let ((r (car (last (waiter-responses wt)))) (h (sha256 (ascii->bytes (ev:event-content event)))))
      (cond (r (values (w:jget r "success") (w:jget r "result") (w:jget r "error") h (eq from :anyone) t))
            ;; Someone answered, and we did not take their word: say so, it is not a timeout.
            ((waiter-held wt)
             (values nil nil
                     (format nil "an answer came, signed by ~a, but the ledger's operator does not vouch for that key: it is not the operator's, no advertisement signed by the operator names it as its delegate, and the answer carries no delegation signed by the operator that is valid now (DEP-04).  Not taken."
                             (car (first (waiter-held wt))))
                     h (eq from :anyone)))
            (t (values nil nil "timeout" h (eq from :anyone)))))))

(defun wallet-request-hash (wal ledger-id-hex action params)
  "The request hash DEP-12 anchors: SHA256 of the signed request's content."
  (declare (ignore wal ledger-id-hex action))
  (sha256 (ascii->bytes (w:json params))))

(defun wallet-descriptor (wal ledger-id-hex)
  "What WAL opens a deposit under on that ledger."
  (format nil "pk(~a)" (bytes->hex (cdr (wallet-ledger-key wal ledger-id-hex)))))

(defun wallet-open-deposit (wal ledger-id-hex &key descriptor)
  (check-flagged-quorum wal ledger-id-hex :deposit)
  (multiple-value-bind (ok res err) (wallet-request wal ledger-id-hex "deposit_open" (w:json-object "descriptor" (or descriptor (wallet-descriptor wal ledger-id-hex))))
    (unless ok (fail "deposit_open: ~a" err))
    (hex->bytes (w:jget res "deposit_id"))))

(defun wallet-balance (wal ledger-id-hex deposit-id)
  (multiple-value-bind (ok res err) (wallet-request wal ledger-id-hex "balance_query" (w:json-object "deposit_id" (bytes->hex deposit-id)))
    (unless ok (fail "balance_query: ~a" err))
    (values (w:jget res "balance_msats") (w:jget res "locked_msats"))))

(defun wallet-failed (what err heard &optional unanswered)
  "Fail a request WHAT that moves money.  HEARD: the operator answered it, and ERR is why not.  Else it may have
   taken the request all the same, or may yet, and the user has to know what that means: UNANSWERED."
  (fail "~a: ~a~@[.  ~a~]" what (nonce-used err) (unless heard unanswered)))

(defun nonce-used (err)
  "ERR, and what it means when a ledger has taken a request with this one's nonce."
  (if (and (stringp err) (search "nonce" err :test #'char-equal))
      (format nil "~a.  The ledger has taken a request of ours for this payment already, and took nothing now.  The relay asked may be behind: look at the balance, and ask another relay" err)
      err))

;;; A second lock behind one payment hash is a second payment: one secret opens both, and who has it
;;; takes both.  So nothing is signed behind a hash twice.  Another try sends the operation signed the
;;; first time, which a ledger takes once, until the chain shows that it has come to nothing.  While the
;;; ledger has not taken it, other terms may take its place, with its nonce and its expiry: no ledger that
;;; keeps the rules takes two operations of a deposit with one nonce before the first has expired (DEP-17),
;;; and an update that breaks this convicts the operator and the members that signed it.
;;;
;;; That list can be lost, and the chain a relay serves can end before our lock.  So the nonce comes from the
;;; payment itself (PAYMENT-NONCE): whoever signs for it again with the same key uses the same one.  And nothing
;;; new is signed on a chain that ends before the one its operator has (CURRENT-LEDGER).

(defun payment-nonce (priv network ledger-id pays n)
  "The nonce of the Nth request of the deposit key PRIV that pays PAYS (LOCK-PAYS), the same in both wallets
   (inspect/vectors/wallet_nonce.json).  The key is secret, so nobody else can tell it, or use it up before us."
  (let ((key (w:even-y-privkey priv)) (mac (make-array 32 :element-type '(unsigned-byte 8))))
    (unwind-protect
         (natrium:hmac-sha256-into key (list (ascii->bytes "deposits/wallet-nonce/v1")
                                             (ascii->bytes (if (string= network "mainnet") "bitcoin" network)) (octets 0)
                                             ledger-id (int->be n 4) (ascii->bytes pays))
                                   mac)
      (gossamer:free key))
    (ash (be->int (subseq mac 0 8)) -1)))

(defun payment-secret (priv network ledger-id to amount-msats &optional (n 0))
  "The secret of the Nth further payment (0: the first) of AMOUNT-MSATS to the deposit TO that the wallet makes up
   itself, from the paying deposit's key PRIV: the same for the same payment, list or no list, so that the same command
   run again is that payment and not a second one.  The payee learns the secrets it was paid with, and nothing of
   another's: that takes the key.  The same in both wallets (inspect/vectors/wallet_secret.json)."
  (let ((key (w:even-y-privkey priv)) (mac (make-array 32 :element-type '(unsigned-byte 8))))
    (unwind-protect
         (natrium:hmac-sha256-into key (list (ascii->bytes "deposits/wallet-secret/v1")
                                             (ascii->bytes (if (string= network "mainnet") "bitcoin" network)) (octets 0)
                                             ledger-id to (int->be amount-msats 8) (int->be n 4))
                                   mac)
      (gossamer:free key))
    mac))

(defparameter *max-lock-blocks* 288
  "The longest a lock of ours holds the money, in blocks (about two days), unless the caller allows more.")

(defun lock-blocks-allowed (blocks max-blocks)
  (when (> blocks (or max-blocks *max-lock-blocks*))
    (fail "nothing was locked: the funds could be held for ~d blocks and the most allowed is ~d" blocks (or max-blocks *max-lock-blocks*))))

(defun lock-pays (o)
  "What the operation O pays, as its nonce has it."
  (if (eq (op:operation-type o) :exit-request)
      (format nil "exit ~d ~a" (op:field o :amount) (bytes->hex (op:field o :exit-address)))
      (format nil "hash ~a" (string-downcase (lock-key o)))))

(defparameter +deposit-locks+ '(31 36 70 90 100) "The operations that lock or spend a deposit's money (DEP-04 tag t).")
(defparameter +deposit-ends+ '(32 33 37 38 71 72 90) "The operations that settle a lock.")
(defparameter *paid-from* (* 4 24 3600)
  "How far back (seconds) what a deposit of ours paid is looked for in a custody reading: longer than any lock of ours is
   held (288 blocks by default) and any request may be taken (its expiry).  The same in the reference (PAID_FROM).")

(defun wallet-deposit-updates (wal ledger-id-hex deposit-id chain)
  "The updates of CHAIN, the ledger as WAL read it, that show what DEPOSIT-ID paid, oldest first.  A
   custody reading holds the updates that decide whose the ledger is and its newest alone: there the deposit's own locks
   of the last *PAID-FROM* seconds, and what settled locks since, are read apart, each cosigned by the quorum in force
   at its sequence (CUSTODY-REFUSAL).  What is older is not seen: a lock of ours outlives it no more, and what the ledger
   took is still refused by its nonce (PAYMENT-NONCE) within the expiry.  (values NIL why) when the relays did not finish."
  (if (wallet-whole-chain wal)
      chain
      (let* ((view (wallet-custody wal ledger-id-hex)) (read (cv-now view)) (since (max 0 (- (unix-now) *paid-from* 60))))
        (unless read (return-from wallet-deposit-updates (values nil "there is no custody reading")))
        (flet ((vouched (s) (null (custody-refusal read (sent-u s))))
               (senders () (%known-senders view (hex->bytes ledger-id-hex))))
          (handler-case
              (let* ((got (append (%walk-updates (wallet-bus wal) ledger-id-hex #'vouched :ops +deposit-locks+ :senders #'senders
                                                 :tags (list (cons "i" (list (bytes->hex deposit-id)))) :since since)
                                  (%walk-updates (wallet-bus wal) ledger-id-hex #'vouched :ops +deposit-ends+ :senders #'senders :since since)))
                     (seen (make-hash-table :test #'equalp))
                     (once (loop for u in (append chain (mapcar #'sent-u got))
                                 unless (gethash (up:encode-update u) seen) do (setf (gethash (up:encode-update u) seen) t) and collect u)))
                ;; never empty: a verified CHAIN has its open
                (stable-sort once #'< :key #'up:update-seq))
            (relays-unread (e) (values nil (princ-to-string e))))))))

(defun current-ledger (wal ledger-id-hex deposit-id)
  "(values leaves height) of the chain of a ledger, no shorter than the one its operator has: the chain's operations
   in order.  A relay can serve a chain that ends where it likes, and a lock of ours may come after that: the operator
   says in its signed answer to our question how far it goes.  One that gives no chain_hash yet is asked what DEPOSIT-ID
   holds instead.  Its answer convicts nobody; an operator that lies here, about a payment still within its expiry, has
   to commit two operations with one nonce to gain by it.  NIL and why, when the chain could not be verified."
  (let ((short (subseq ledger-id-hex 0 (min 16 (length ledger-id-hex)))))
    (dotimes (round 3)
      (multiple-value-bind (ok told err)
          ;; a question of its own, that no answer given before fits
          (wallet-request wal ledger-id-hex "balance_query" (w:json-object "deposit_id" (bytes->hex deposit-id) "ask" (bytes->hex (random-aux))))
        (multiple-value-bind (ledger chain responders why) (wallet-ledger wal ledger-id-hex :refresh t)
          (declare (ignore responders))
          (unless ledger (return (values nil why)))
          (unless ok
            (fail "nothing sent: the operator of ledger ~a does not say how far its chain goes (~a), so what was paid before cannot be told" short err))
          (let ((seq (w:jget told "sequence")) (hash (w:jget told "chain_hash")) (d (gethash deposit-id (lg:ledger-deposits ledger))))
            (unless (or (and (integerp seq) (stringp hash)) (wallet-whole-chain wal))
              (fail "nothing sent: the operator of ledger ~a names no update of its chain, and a reading of its custody has no balances to set against what it says" short))
            (when (if (and (integerp seq) (stringp hash))
                      (let ((u (find seq chain :key #'up:update-seq :from-end t)))
                        (and u (string-equal hash (bytes->hex (up:chain-hash u)))))
                      (and (eql (w:jget told "balance_msats") (if d (lg:deposit-balance d) 0))
                           (eql (w:jget told "locked_msats") (if d (lg:deposit-locked-balance d) 0))))
              (multiple-value-bind (own why) (wallet-deposit-updates wal ledger-id-hex deposit-id chain)
                (unless own
                  (fail "nothing sent: what deposit ~a... paid on ledger ~a cannot be told (~a)" (subseq (bytes->hex deposit-id) 0 8) short why))
                (return (values (loop for u in own append (op:leaves (op:decode-operation (up:update-message u))))
                                (up:update-block-height (first (last chain)))))))
            (when (= round 2)
              (fail "nothing sent: the relays' chain of ledger ~a ends at update ~d, and its operator has another end, so what was paid before cannot be told"
                    short (lg:ledger-sequence ledger)))
            (own:pause-for 1)))))))


(defun call-with-sent (wal fn)
  "FN with WAL's list read and nobody else between reading it and adding to it: no other task of ours
   (OWN:OWNER-BUSY: FN waits for answers), and no other command with the same SENT-FILE."
  (own:with-owner-lock ((list :wallet-sent (let ((file (wallet-sent-file wal))) (if file (namestring file) wal))))
    (let ((file (wallet-sent-file wal)))
      (if (null file)
          (funcall fn)
          (let ((fd (sb-posix:open (format nil "~a.lock" (namestring file)) (logior sb-posix:o-creat sb-posix:o-rdwr) #o600)))
            (unwind-protect
                 (progn (sb-posix:lockf fd sb-posix:f-lock 0)
                        (setf (wallet-sent wal)
                              (let ((all '()))
                                (with-open-file (in file :if-does-not-exist nil)
                                  (when in
                                    (loop for line = (read-line in nil) while line
                                          for row = (with-standard-io-syntax (let ((*read-eval* nil)) (ignore-errors (read-from-string line))))
                                          when (and (consp row) (getf row :operation)) do (push row all))))
                                all))
                        (funcall fn))
              (sb-posix:close fd)))))))

(defun keep-sent (wal row)
  "On disk before it returns, for the next command to find."
  (push row (wallet-sent wal))
  (let ((file (wallet-sent-file wal)))
    (when file
      (let ((fd (sb-posix:open (namestring file) (logior sb-posix:o-creat sb-posix:o-wronly sb-posix:o-append) #o600)))
        (with-open-stream (out (sb-sys:make-fd-stream fd :output t :auto-close t))
          ;; on a line of its own, whatever a crash left of the one before
          (with-standard-io-syntax (format out "~%~s~%" row))
          (fsync-stream out))))))

(defun lock-key (o)
  "What opens the lock O, as a string: its payment hash, or the script that names a point.  Of an exit: what is
   paid to whom.  NIL: O is neither."
  (case (op:operation-type o)
    (:invoice-lock (bytes->hex (op:field o :payment-id)))
    (:transfer-lock (let ((s (string-downcase (op:field o :completion-script))))
                      (if (and (= (length s) 72) (uiop:string-prefix-p "sha256(" s)) (subseq s 7 71) s)))
    (:exit-request (format nil "exit ~a ~d ~a" (bytes->hex (op:field o :deposit-id)) (op:field o :amount) (bytes->hex (op:field o :exit-address))))))

(defun lock-source (o)
  (op:field o (if (eq (op:operation-type o) :transfer-lock) :source-deposit-id :deposit-id)))

(defun became-of-lock (leaves o)
  "What LEAVES, a chain's operations in order, show of O of ours, or of what took its place (the same deposit and
   nonce): :PAID, :RETURNED, :HELD, or NIL when neither is there.  An invoice's end carries a sequence number of its
   own, but a payment hash has one lock at a time: the first end after the lock is its own.  An exit stays :HELD."
  (let ((after (member-if (lambda (e) (and (member (op:operation-type e) '(:invoice-lock :transfer-lock :exit-request))
                                           (eql (op:field e :nonce) (op:field o :nonce)) (equalp (lock-source e) (lock-source o))))
                          leaves)))
    (when after
      (destructuring-bind (paid returned id) (ecase (op:operation-type (first after))
                                               (:invoice-lock '(:invoice-fulfill :invoice-fail :payment-id))
                                               (:transfer-lock '(:transfer-complete :transfer-fail :transfer-id))
                                               (:exit-request '(nil nil nil)))
        (dolist (e (rest after) :held)
          (let ((type (op:operation-type e)))
            (when (and (or (eq type paid) (eq type returned)) (equalp (op:field e id) (op:field (first after) id)))
              (return (if (eq type paid) :paid :returned)))))))))

(defun lock-once (wal ledger-id-hex o &key again go-on (told 0) told-by)
  "The signed operation to send for the lock or exit O, not signed yet: O itself, kept (KEEP-SENT); the one signed for
   the same before, as it was; or, where the terms differ and the ledger has not taken that one, O in its place, with
   its nonce and expiry.  Refused when that one was paid or is held for something else, or is another deposit's.  The
   ledger is read too: a wallet that was restored has no list.  NIL and why, when the ledger's chain could not be
   verified.  AGAIN: an exit like one that is open is wanted once more.  A new one has a nonce of its own
   (PAYMENT-NONCE).  GO-ON: the caller holds the secret, so our own lock of this very payment that the ledger holds
   is gone on with where the list is lost (OWN-HELD-LOCK-P), by the height TOLD (the caller's or the operator's)."
  (call-with-sent wal
    (lambda ()
      (let ((key (lock-key o)) (checked '()) (replaces nil) (exit (eq (op:operation-type o) :exit-request)))
        (flet ((leaves (id)
                 (multiple-value-bind (ledger chain responders why) (wallet-ledger wal id :refresh t)
                   (declare (ignore responders))
                   (unless ledger (return-from lock-once (values nil why)))
                   (multiple-value-bind (own why) (wallet-deposit-updates wal id (lock-source o) chain)
                     (unless own (return-from lock-once (values nil (format nil "what this deposit paid cannot be told (~a)" why))))
                     (values (loop for u in own append (op:leaves (op:decode-operation (up:update-message u))))
                             (up:update-block-height (first (last chain)))))))
               (terms (x) (list (op:operation-type x) (op:field x :amount) (op:field x :fee) (op:field x :destination-deposit-id))))
          (dolist (row (and (not again) (wallet-sent wal)))
            (let ((had (op:decode-operation (base64-decode (getf row :operation)))))
              (when (equal (lock-key had) key)
                (multiple-value-bind (leaves tip) (leaves (getf row :ledger))
                  (push (op:field had :nonce) checked)
                  (let ((became (became-of-lock leaves had))
                        (ours (and (string= (getf row :ledger) ledger-id-hex) (equalp (lock-source had) (lock-source o)))))
                    (cond ((eq became :paid) (fail "nothing sent: this is paid already"))
                          ((eq became :returned))
                          ;; no ledger takes it any more: a member signs up to 6 blocks off its tip
                          ((and (null became) (> tip (+ (op:field had :expiry) 6))))
                          ((and became exit))         ; pending or paid: the ledger says, below
                          ((and ours (equalp (terms had) (terms o))) (return-from lock-once had))
                          ((and ours (null became))
                           (setf (getf o :nonce) (op:field had :nonce) (getf o :expiry) (op:field had :expiry))
                           ;; whichever of two transfers the ledger takes is the one we look for
                           (when (and (eq (op:operation-type o) :transfer-lock) (eq (op:operation-type had) :transfer-lock))
                             (setf (getf o :transfer-id) (op:field had :transfer-id) (getf o :transfer-nonce) (op:field had :transfer-nonce)))
                           (setf replaces t)
                           (return))
                          (t (fail "nothing sent: another lock behind this hash is not settled (~d msats, ledger ~a...).  One secret opens both"
                                   (op:field had :amount) (subseq (getf row :ledger) 0 16)))))))))
          (multiple-value-bind (leaves tip) (current-ledger wal ledger-id-hex (lock-source o))
            (unless (integerp tip) (return-from lock-once (values nil tip)))
            (dolist (had leaves)
              (when (and (member (op:operation-type had) '(:transfer-lock :invoice-lock :exit-request)) (equal (lock-key had) key)
                         (equalp (lock-source had) (lock-source o)) (not (member (op:field had :nonce) checked)))
                (case (became-of-lock leaves had)
                  (:paid (fail "nothing sent: the ledger shows that this was paid already"))
                  (:held (unless exit
                           ;; without the list: our own lock of this very payment is gone on with, as it is on the
                           ;; ledger, whose secret the caller can make again (WALLET-TRANSFER-SECRET)
                           (when (and go-on (own-held-lock-p wal ledger-id-hex had o tip told told-by))
                             (return-from lock-once had))
                           (fail "nothing sent: the ledger holds ~d msats of ours for this very payment~@[ until block ~d~]"
                                 (op:field had :amount) (op:field had :timeout-height)))))))
            (when (and exit (not again)
                       (if (wallet-whole-chain wal)
                           (loop for e being the hash-values of (lg:ledger-pending-exits (wallet-ledger wal ledger-id-hex))
                                 thereis (every (lambda (k) (equalp (getf e k) (op:field o k))) '(:deposit-id :amount :exit-address)))
                           ;; read apart, and not known to be paid out: taken for open, as --again says
                           (loop for e in leaves
                                 thereis (and (eq (op:operation-type e) :exit-request)
                                              (every (lambda (k) (equalp (op:field e k) (op:field o k))) '(:deposit-id :amount :exit-address))))))
              (fail "nothing sent: the ledger has the same exit open already.  --again (:again t) makes another"))
            (unless replaces
              ;; the first of this payment's nonces that neither the chain nor a kept request still open has
              (let ((priv (wallet-signer wal ledger-id-hex (lock-source o))) (pays (lock-pays o)) (used (make-hash-table)))
                (dolist (e leaves)
                  (when (and (op:field e :nonce) (equalp (lock-source e) (lock-source o))) (setf (gethash (op:field e :nonce) used) t)))
                (dolist (row (wallet-sent wal))
                  (let ((had (op:decode-operation (base64-decode (getf row :operation)))))
                    (when (and (string= (getf row :ledger) ledger-id-hex) (equalp (lock-source had) (lock-source o))
                               (<= tip (+ (op:field had :expiry) 6)))
                      (setf (gethash (op:field had :nonce) used) t))))
                (setf (getf o :nonce) (loop for n from 0
                                            for nonce = (payment-nonce priv (wallet-network wal) (hex->bytes ledger-id-hex) pays n)
                                            unless (gethash nonce used) return nonce)))))
          (setf (getf o :witness) (d17:sign-operation o (wallet-signer wal ledger-id-hex (lock-source o))))
          (keep-sent wal (list :ledger ledger-id-hex :operation (base64-encode (op:encode-operation o))))
          o)))))

(defun own-held-lock-p (wal ledger-id-hex had o seen told &optional told-by)
  "Whether the lock HAD the ledger holds is the payment O itself, as a wallet without its list makes it again: a
   transfer from the same deposit to the same deposit, of the same amount and fee, behind the same hash, with one of
   the payment's own nonces (PAYMENT-NONCE).  A lock that merely shares the hash is not it.  Then, that it is not about
   to lapse: more than 6 blocks before its timeout, by the height TOLD by the caller or the operator, and never below
   SEEN, the ledger's newest update; more than *ADVERTISED-MARGIN* where only an advertisement told it (TOLD-BY
   :ADVERTISEMENT).  With no height told, how near it is cannot be said, and that is refused."
  (and (eq (op:operation-type had) :transfer-lock) (eq (op:operation-type o) :transfer-lock)
       (every (lambda (k) (equalp (op:field had k) (op:field o k)))
              '(:source-deposit-id :destination-deposit-id :amount :fee :completion-script))
       (let ((priv (wallet-signer wal ledger-id-hex (lock-source o))) (pays (lock-pays o)))
         (loop for n below 64
               thereis (eql (op:field had :nonce) (payment-nonce priv (wallet-network wal) (hex->bytes ledger-id-hex) pays n))))
       (let ((timeout (op:field had :timeout-height)))
         (unless (plusp told)
           (fail "nothing sent: the ledger holds our lock for this payment until block ~d, and how near that is cannot be told: give the height" timeout))
         (let ((margin (if (eq told-by :advertisement) *advertised-margin* 6)))
           (when (<= timeout (+ (max seen told) margin))
             (fail "nothing sent: the ledger holds our lock for this payment until block ~d, too near (block ~d, by ~a) to give its secret, which goes only more than ~d blocks before the timeout by that height; it comes back after it~@[.  ~a~]"
                   timeout (max seen told)
                   (case told-by (:given "the height given") (:answer "the operator's answer to our question")
                     (:advertisement "the operator's advertisement, up to 20 minutes old") (t "the ledger's newest update"))
                   margin
                   (unless (eq told-by :given) "Give the HEIGHT for a better one"))))
         t)))

(defparameter +again+ "Try again with the same: that sends this same request, not a second payment")

(defun lock-unanswered (amount-msats timeout)
  "A lock of ours that got no answer.  Its secret has gone to nobody, so it pays nobody."
  (format nil "It pays nobody: the secret was not given.  But the ledger may hold the ~d msats until block ~d" amount-msats timeout))

(defun wallet-transfer-secret (wal ledger-id-hex from to amount-msats &optional (n 0))
  "The secret of the Nth further payment of AMOUNT-MSATS from deposit FROM to deposit TO (PAYMENT-SECRET): a command
   that pays with it is the same payment when it is run again.  N is the user's, not the list's: the same without it."
  (payment-secret (wallet-signer wal ledger-id-hex from) (wallet-network wal) (hex->bytes ledger-id-hex) to amount-msats n))

(defun wallet-transfer (wal ledger-id-hex from to amount-msats &key (fee (lg:transfer-fee-due nil amount-msats)) preimage (timeout-blocks 144) (height 0) max-blocks receive-key)
  "Lock AMOUNT from deposit FROM to deposit TO behind sha256(PREIMAGE), at random if not given.  Returns (values
   transfer-id preimage).  A transfer behind a hash is signed once (LOCK-ONCE): with the secret of the payment
   (WALLET-TRANSFER-SECRET) the same call again is the same payment.  The lock holds the money for TIMEOUT-BLOCKS, at
   most MAX-BLOCKS (*MAX-LOCK-BLOCKS*).  FEE is the most the transfer may cost us (DEP-07): unless given, what the
   schedule of a deposit that names none asks, below which its operator does not take the lock.  RECEIVE-KEY: the destination owner's key, to sign the receive of this
   transfer (DEP-08)."
  (lock-blocks-allowed timeout-blocks max-blocks)
  (multiple-value-bind (height expiry told told-by) (wallet-height wal ledger-id-hex height :deposit from)
    (let* ((preimage (or preimage (random-aux)))
           (transfer-nonce (random-aux))
           (transfer-id (sha256 (cat transfer-nonce from to)))
           (o (list :type :transfer-lock :transfer-nonce transfer-nonce :source-deposit-id from :destination-deposit-id to
                    :amount amount-msats :fee fee :completion-script (format nil "sha256(~a)" (bytes->hex (sha256 preimage)))
                    :timeout-height (+ height timeout-blocks) :transfer-id transfer-id
                    :nonce (incf (wallet-nonce wal)) :expiry expiry :witness '())))
      (multiple-value-bind (once why) (lock-once wal ledger-id-hex o :go-on t :told told :told-by told-by)
        (unless once (fail "transfer_lock: ledger ~a is UNVERIFIED (~a): not sent" (subseq ledger-id-hex 0 16) why))
        (setf o once transfer-nonce (op:field o :transfer-nonce) transfer-id (op:field o :transfer-id) fee (op:field o :fee)))
      (wallet-send-lock wal ledger-id-hex o :unanswered (lock-unanswered (+ amount-msats fee) (getf o :timeout-height))
                        :receive-witness (and receive-key (receive-witness to receive-key :ledger-id ledger-id-hex :network (wallet-network wal)
                                                                           :request (list :transfer transfer-id) :expiry expiry)))
      (values transfer-id preimage))))

(defun address->spk (address)
  "The scriptPubKey of a segwit ADDRESS (any network: the hrp is read off the address)."
  (let ((hrp (subseq address 0 (position #\1 address :from-end t))))
    (multiple-value-bind (witver program) (cl-consensus.encoding:segwit-decode address hrp)
      (cat (octets (if (zerop witver) 0 (+ #x50 witver)) (length program)) program))))

(defun wallet-exit (wal ledger-id-hex deposit-id amount-msats address &key expires-at (height 0) again)
  "DEP-20 §3: request an exit of AMOUNT-MSATS from DEPOSIT-ID to ADDRESS at the next rotation.
   Returns the request id (the ExitRequest update's chain_hash, hex).  Every request is paid, so the same amount to
   the same address is signed once (LOCK-ONCE); AGAIN makes another."
  (multiple-value-bind (height expiry) (wallet-height wal ledger-id-hex height)
    (declare (ignore height))
    (multiple-value-bind (o why)
        (lock-once wal ledger-id-hex
                   (append (list :type :exit-request :deposit-id deposit-id :amount amount-msats
                                 :exit-address (address->spk address))
                           (when expires-at (list :expires-at-height expires-at))
                           (list :nonce (incf (wallet-nonce wal)) :expiry expiry :witness '()))
                   :again again)
      (unless o (fail "exit_request: ledger ~a is UNVERIFIED (~a): not sent" (subseq ledger-id-hex 0 16) why))
      (multiple-value-bind (ok res err hash unverified heard)
          (wallet-request wal ledger-id-hex "exit_request" (w:json-object "operation" (base64-encode (op:encode-operation o))))
        (declare (ignore hash unverified))
        (unless ok
          (wallet-failed "exit_request" err heard
                         (format nil "The ledger may have taken it, or may until block ~d.  Asking again sends this same request, which is paid once"
                                 (getf o :expiry))))
        (w:jget res "exit_request_id")))))

(defun wallet-make-offer (wal ledger-id-hex max-sats &key (min-sats 1) (blocks-valid 144) deposit-id)
  "DEP-10: ask LEDGER-ID-HEX's operator for a cosigned funding offer crediting our pk() deposit there
   (DEPOSIT-ID, for one of the bare key).
   Returns the response object (funding_address, deadline_block, offer_id, cosign...)."
  (check-flagged-quorum wal ledger-id-hex :offer)
  (multiple-value-bind (ok res err)
      ;; An offer waits on the operator's own cosign round with its quorum (DEP-10): give it
      ;; that round plus slack, not one cosign timeout (a reference operator took 14 s).
      (wallet-request wal ledger-id-hex "make_offer"
                      (w:json-object "descriptor" (if deposit-id (nth-value 1 (wallet-signer wal ledger-id-hex deposit-id)) (wallet-descriptor wal ledger-id-hex))
                                     "max_sats" max-sats
                                     "min_sats" min-sats "blocks_valid" blocks-valid)
                      :signer (if deposit-id (values (wallet-signer wal ledger-id-hex deposit-id)) (car (wallet-ledger-key wal ledger-id-hex)))
                      :timeout (* 4 *cosign-timeout*))
    (unless ok (fail "make_offer: ~a" err))
    (let ((offer (if (stringp res) (w:parse-json res) res)))
      (wallet-check-offer wal ledger-id-hex offer :min-sats min-sats :max-sats max-sats :deposit-id deposit-id)
      offer)))

(defun wallet-check-offer (wal ledger-id-hex offer &key min-sats max-sats deposit-id height)
  "DEP-10: an offer's funding address is taken only if the operator the ledger's verified chain ends
   with signed exactly this offer, for our deposit and for payments of MIN-SATS to MAX-SATS, and a
   seated member cosigned it.  The answer alone is the word of whoever holds the operator's messaging
   key, and a payment to an offer the operator did not sign is no evidence against it.  A ledger with
   no quorum has nobody to cosign: returns :UNVOUCHED for it, T otherwise, and fails when the address
   must not be used."
  (multiple-value-bind (ledger chain) (wallet-ledger wal ledger-id-hex)
   (let ((operator (lg:ledger-operator-key (or ledger (fail "make_offer: ledger is UNVERIFIED")))))
    (flet ((bytes (k n) (let ((b (ignore-errors (hex->bytes (w:jget offer k))))) (and b (= (length b) n) b)))
           (refuse (why) (fail "make_offer: the offer is not vouched for (~a): its funding address is not used" why)))
      (unless (equalp (bytes "operator_id" 33) operator) (refuse "it does not name this ledger's operator"))
      (multiple-value-bind (terms signature)
          (handler-case (offer-terms-digest ledger-id-hex offer operator) (node-error (e) (refuse e)))
        (unless (equalp (bytes "deposit_id" 16) (op:deposit-id (if deposit-id (nth-value 1 (wallet-signer wal ledger-id-hex deposit-id)) (wallet-descriptor wal ledger-id-hex)))) (refuse "it is for another deposit"))
        (when (or (and min-sats (> (w:jget offer "min_sats") min-sats)) (and max-sats (< (w:jget offer "max_sats") max-sats)))
          (refuse (format nil "it credits ~a to ~a sats, not what was asked" (w:jget offer "min_sats") (w:jget offer "max_sats"))))
        (when (<= (w:jget offer "deadline_block") (reduce #'max chain :key #'up:update-block-height :initial-value 0))
          (refuse "its deadline has passed"))
        ;; The height: the chain's floor, or what the operator tells (its answer, a fresh advertisement), whichever
        ;; is higher; HEIGHT when the caller gives one.
        (let* ((floor (reduce #'max chain :key #'up:update-block-height :initial-value 0))
               (tip (max floor (or height
                                   (ignore-errors (wallet-told-height wal ledger-id-hex (bytes->hex (up:x-only operator))
                                                                      (op:deposit-id (if deposit-id (nth-value 1 (wallet-signer wal ledger-id-hex deposit-id)) (wallet-descriptor wal ledger-id-hex)))))
                                   0)))
               (expiry (lg:ledger-quorum-expiry ledger))
               (why (offer-term-refusal (lg:ledger-quorum-state ledger) expiry tip (ledger-takes-no-credit-p ledger))))
          (when why (refuse (offer-term-sentence why expiry tip))))
        (if (null (lg:ledger-quorum-members ledger))
            :unvouched
            (let ((pk (bytes "cosigner_pubkey" 33)) (sig (bytes "cosign_signature" 64)) (hash (bytes "cosigner_ledger_hash" 32)))
              (unless (and pk sig hash) (refuse "it carries no cosignature"))
              (unless (member pk (lg:ledger-quorum-members ledger) :key #'lg:member-pubkey :test #'equalp)
                (refuse "its cosigner is not in the ledger's quorum"))
              (unless (ignore-errors (schnorr:schnorr-verify (up:x-only pk) (lg:signed-offer-cosign-digest terms operator signature hash) sig))
                (refuse "its cosignature does not verify"))
              t)))))))

(defun wallet-complete-offer (wal ledger-id-hex offer-id-hex txid-hex vout)
  "DEP-10 §Completion: name the payment (TXID-HEX display order, VOUT) of an offer on LEDGER-ID-HEX."
  (multiple-value-bind (ok res err)
      (wallet-request wal ledger-id-hex "complete_offer"
                      (w:json-object "offer_id" offer-id-hex "txid" txid-hex "vout" vout "amount_sats" 0))
    (unless ok (fail "complete_offer: ~a" err))
    res))

;;; A payment its operator never credited, proven by the depositor (DEP-06, proof type 1).  The reference's
;;; wallet has the same command: deposits-rust `deposits-wallet/src/wallet_cli/proof.rs`.

(defun payments-in (tx addresses)
  "The outputs of an explorer's transaction (TX, an Esplora GET /tx/<txid> answer) that pay one of
   ADDRESSES: a list of (:vout :sats :address :block :height), BLOCK as a chain holds it."
  (let* ((status (w:jget tx "status")) (block (and status (w:jget status "block_hash"))) (height (and status (w:jget status "block_height"))))
    (unless (and status (eq (w:jget status "confirmed") t) (stringp block) (integerp height))
      (fail "it has not confirmed: nothing is owed for it yet"))
    (loop for out across (coerce (w:jget tx "vout") 'vector) for i from 0
          for address = (w:jget out "scriptpubkey_address")
          when (and address (member address addresses :test #'equal))
            collect (list :vout i :sats (w:jget out "value") :address address :block (reverse (hex->bytes block)) :height height))))

(defun payment-proof (ledger-id-hex history offer descriptor txid paid)
  "The proof that OFFER, to the deposit of DESCRIPTOR, was paid by output PAID (PAYMENTS-IN's) of TXID (as
   a chain holds it) and never credited on the ledger whose verified chain HISTORY is, judged here by the
   rules each member judges it by, on PAID's word.  Fails, saying why, when it would count for nothing,
   or not yet."
  (unless (w:jget offer "operator_signature")
    (fail "its operator did not sign this offer, so no member will count a proof of it.  Ask the operator to credit the payment; there is nothing to prove it with"))
  (unless (w:jget offer "cosign_signature") (fail "no member of the quorum cosigned this offer, so nobody will count a proof of it"))
  (let* ((history (sort (copy-list history) #'< :key #'up:update-seq)) (accused (hex->bytes (w:jget offer "operator_id"))) (height (getf paid :height))
         ;; the operator's newest update: what it signed last, the payment still not on the ledger
         (last (or (find accused history :key #'up:update-operator-id :test #'same-party-p :from-end t)   ; the party, by x
                   (fail "the operator that made this offer signed nothing on this ledger")))
         (due (+ height (fr:credit-terms (fr:governing-service-response-blocks history (up:update-seq last)) (fr:address-deposit-depth (w:jget offer "funding_address")))))
         (proof (fr:make-uncredited-offer-proof ledger-id-hex offer descriptor txid (getf paid :vout) (getf paid :sats) (getf paid :block) 0 last)))
    ;; its deposit by the descriptor, which an operator's answer may leave out
    (setf (getf (getf proof :evidence) :deposit-id) (bytes->hex (op:deposit-id descriptor)))
    (when (< (up:update-block-height last) due)
      (fail "too early: the payment confirmed at block ~a, and the operator has until block ~a to credit it.  Its newest update is dated block ~a.  Try again once it has signed one at block ~a or later"
            height due (up:update-block-height last) due))
    (multiple-value-bind (ok why)
        (fr:verify-proof proof :history history
                               :output-in-block (lambda (txid vout block)
                                                  (declare (ignore txid vout block))
                                                  (values :paid height (address->spk (getf paid :address)) (getf paid :sats))))
      (unless ok (fail "~a" why)))
    proof))

(defun wallet-prove-payment (wal ledger-id-hex offers descriptor txid payments &key (wait 20))
  "Prove each of PAYMENTS (PAYMENTS-IN's) that an offer of OFFERS is owed, to our deposit of its \"descriptor\"
   or else of DESCRIPTOR, and publish the proofs under the
   ledger's tag, where every member reads them.  Returns the proofs, each seen on a relay; fails, saying
   why, when there is none."
  (let ((whys '()) (proofs '())
        (history (multiple-value-bind (ledger chain responders why) (wallet-ledger wal ledger-id-hex)
                   (declare (ignore responders))
                   (if ledger chain (fail "the ledger is UNVERIFIED (~a): its operator is not accused on it" why)))))
    (dolist (paid payments)
      (dolist (offer offers)
        (when (equal (w:jget offer "funding_address") (getf paid :address))
          (handler-case (push (payment-proof ledger-id-hex history offer (or (w:jget offer "descriptor") descriptor) txid paid) proofs)
            (error (e) (push (princ-to-string e) whys))))))
    (unless proofs (fail "nothing was sent: ~:[that transaction pays none of the offers this wallet holds for the deposit~;~:*~{~a~^; ~}~]" whys))
    (dolist (proof proofs (nreverse proofs))
      (let ((event (w:fraud-event (wallet-keypair wal) ledger-id-hex (getf proof :accused) (fr:broadcast->json proof)))
            (end (+ (get-universal-time) wait)))
        (bus:bus-publish (wallet-bus wal) event)
        ;; sent is not stored, and the command exits
        (loop until (bus:bus-fetch (wallet-bus wal) (flt:make-filter :ids (list (ev:event-id event))))
              do (when (> (get-universal-time) end) (fail "no relay holds the proof just sent: send it again"))
                 (own:pause-for 0.5))))))

(defun wallet-migrate (wal from-ledger-hex deposit-id amount-msats to-ledger-hex &key (height 0) (blocks-valid 288))
  "DEP-20 §10: move AMOUNT-MSATS from DEPOSIT-ID on FROM-LEDGER-HEX to our deposit on
   TO-LEDGER-HEX: a cosigned offer there, then an exit here paying its address that is released
   if not settled 6 blocks before the offer's deadline.  Returns (values request-id offer)."
  (multiple-value-bind (height) (wallet-height wal from-ledger-hex height)
    (let* ((sats (floor amount-msats 1000))
           (offer (wallet-make-offer wal to-ledger-hex sats :min-sats 1 :blocks-valid blocks-valid))   ; the output is sats less its own cost
           (address (or (w:jget offer "funding_address") (fail "offer without funding_address")))
           (deadline (or (w:jget offer "deadline_block") (fail "offer without deadline_block"))))
      (when (<= (- deadline 6) height) (fail "offer deadline ~a leaves no room to settle" deadline))
      (values (wallet-exit wal from-ledger-hex deposit-id amount-msats address :expires-at (- deadline 6) :height height)
              offer))))

(defun wallet-exit-cancel (wal ledger-id-hex deposit-id request-id &key (height 0))
  (multiple-value-bind (height expiry) (wallet-height wal ledger-id-hex height)
    (declare (ignore height))
    (let ((o (list :type :exit-cancel :deposit-id deposit-id :exit-request-id request-id
                   :nonce (incf (wallet-nonce wal)) :expiry expiry :witness '())))
      (setf (getf o :witness) (d17:sign-operation o (wallet-signer wal ledger-id-hex deposit-id)))
      (multiple-value-bind (ok res err)
          (wallet-request wal ledger-id-hex "exit_cancel" (w:json-object "operation" (base64-encode (op:encode-operation o))))
        (declare (ignore res))
        (unless ok (fail "exit_cancel: ~a" err))
        t))))

(defun wallet-complete-transfer (wal ledger-id-hex transfer-id preimage)
  (let ((o (list :type :transfer-complete :transfer-id transfer-id :script-witness (list preimage))))
    (multiple-value-bind (ok res err)
        (wallet-request wal ledger-id-hex "transfer_complete"
                        (w:json-object "operation" (base64-encode (op:encode-operation o))
                                       "transfer_id" (bytes->hex transfer-id) "preimage" (bytes->hex preimage)))
      (declare (ignore res))
      (unless ok (fail "transfer_complete: ~a" err))
      t)))

;;; Wallet: pay a Lightning invoice from a deposit

(defun wallet-pay-invoice (wal ledger-id-hex deposit-id bolt11 amount-msat &key (fee 0) (height 0))
  "InvoiceLock signed by us, once for each invoice (LOCK-ONCE); the operator pays and settles.  Returns (values ok preimage error)."
  (multiple-value-bind (height expiry) (wallet-height wal ledger-id-hex height)
    (declare (ignore height))
    (let ((hash (ln:invoice-payment-hash bolt11)))
      (multiple-value-bind (o why)
          (handler-case
              (lock-once wal ledger-id-hex
                         (list :type :invoice-lock :deposit-id deposit-id :amount amount-msat :payment-id hash :sequence-number 0
                               :nonce (incf (wallet-nonce wal)) :expiry expiry :fee fee :witness '()))
            (node-error (e) (return-from wallet-pay-invoice (values nil nil (princ-to-string e)))))
        (unless o
          (return-from wallet-pay-invoice
            (values nil nil (format nil "ledger ~a is UNVERIFIED (~a): pay_invoice not sent" (subseq ledger-id-hex 0 16) why))))
        (multiple-value-bind (ok res err req unverified heard)
            (wallet-request wal ledger-id-hex "pay_invoice"
                            (w:json-object "descriptor" (nth-value 1 (wallet-signer wal ledger-id-hex deposit-id)) "invoice" bolt11 "payment_hash" (bytes->hex hash)
                                           "amount_msats" (op:field o :amount) "fee_msats" (op:field o :fee)
                                           "nonce" (op:field o :nonce) "expiry" (op:field o :expiry)
                                           "witness" (w:json-object "stack" (coerce (mapcar #'bytes->hex (op:field o :witness)) 'vector)))
                            :timeout 40)
          (declare (ignore req unverified))
          (values ok (and ok (hex->bytes (w:jget res "preimage")))
                  (cond (ok err)
                        (heard (format nil "~a.  ~a" (nonce-used err) +again+))
                        (t (format nil "~a.  It may be paid, or may yet be until block ~d.  ~a; pay another invoice for the same thing only once that block is past and the balance shows this one was not"
                                   err (op:field o :expiry) +again+)))))))))

;;; Completion scripts (DEP-09/13): sha256(H) opened by a preimage, pointlock(P)
;;; opened by the scalar s with s*G = P.

(defun completion-satisfied-p (script witness) (lg:completion-satisfied-p script witness))

;;; Wallet: DEP-12 escalation through a quorum member

(defun wallet-escalate (wal member-ledger-hex request-hash target-ledger-hex target-operator-hex)
  "Ask a quorum member to anchor our unanswered request on its ledger.
   Returns the member's reply (sequence, tip_hash)."
  (multiple-value-bind (ok res err)
      (wallet-request wal member-ledger-hex "delivery_embed"
                      (w:json-object "request_hash" (bytes->hex request-hash) "target_ledger_id" target-ledger-hex
                                     "target_operator" target-operator-hex))
    (unless ok (fail "delivery_embed: ~a" err))
    res))

(defun sign-lock (wal ledger-id-hex from to amount-msats hash &key (fee (lg:transfer-fee-due nil amount-msats)) point timeout-height nonce expiry)
  "A TransferLock of WAL's behind an externally chosen sha256 HASH, or a POINT (33 bytes) for a PTLC leg."
  (let* ((transfer-nonce (random-aux))
         (o (list :type :transfer-lock :transfer-nonce transfer-nonce :source-deposit-id from :destination-deposit-id to
                  :amount amount-msats :fee fee
                  :completion-script (if point (format nil "pointlock(~a)" (bytes->hex point)) (format nil "sha256(~a)" (bytes->hex hash)))
                  :timeout-height timeout-height :transfer-id (sha256 (cat transfer-nonce from to))
                  :nonce nonce :expiry expiry :witness '())))
    (setf (getf o :witness) (d17:sign-operation o (wallet-signer wal ledger-id-hex from)))
    o))

(defun wallet-send-lock (wal ledger-id-hex o &key unanswered receive-witness)
  "Send the signed TransferLock O; its transfer id, or an error if it was refused or not answered (UNANSWERED: what that
   means, WALLET-FAILED).
   Both shapes: our operator takes the encoded operation; the reference operator wants the fields
   (and a 64-byte \"signature\" for the witness).  RECEIVE-WITNESS: the destination's, when it asks
   for one (DEP-08)."
  (multiple-value-bind (ok res err hash unverified heard)
      (wallet-request wal ledger-id-hex "transfer_lock"
                      (w:json-object "receive_witness" receive-witness
                                     "operation" (base64-encode (op:encode-operation o))
                                     "transfer_nonce" (bytes->hex (getf o :transfer-nonce))
                                     "source_deposit_id" (bytes->hex (getf o :source-deposit-id))
                                     "destination_deposit_id" (bytes->hex (getf o :destination-deposit-id))
                                     "amount" (getf o :amount) "fee" (getf o :fee)
                                     "completion_script" (getf o :completion-script) "timeout_height" (getf o :timeout-height)
                                     "transfer_id" (bytes->hex (getf o :transfer-id))
                                     "op_nonce" (getf o :nonce) "op_expiry" (getf o :expiry)
                                     "signature" (bytes->hex (first (getf o :witness)))))
    (declare (ignore res hash unverified))
    (unless ok (wallet-failed "transfer_lock" err heard unanswered))
    (getf o :transfer-id)))

(defun wallet-lock-to (wal ledger-id-hex from to amount-msats hash &key (fee (lg:transfer-fee-due nil amount-msats)) (timeout-blocks 144) (height 0) point max-blocks)
  "A TransferLock behind an externally chosen sha256 HASH, or a POINT (33 bytes)
   for a PTLC leg; one for each (LOCK-ONCE).  Returns the transfer id.  At most MAX-BLOCKS (*MAX-LOCK-BLOCKS*)."
  (lock-blocks-allowed timeout-blocks max-blocks)
  (multiple-value-bind (height expiry) (wallet-height wal ledger-id-hex height)
    (let* ((transfer-nonce (random-aux))
           (transfer-id (sha256 (cat transfer-nonce from to)))
           (o (list :type :transfer-lock :transfer-nonce transfer-nonce :source-deposit-id from :destination-deposit-id to
                    :amount amount-msats :fee fee
                    :completion-script (if point (format nil "pointlock(~a)" (bytes->hex point)) (format nil "sha256(~a)" (bytes->hex hash)))
                    :timeout-height (+ height timeout-blocks) :transfer-id transfer-id
                    :nonce (incf (wallet-nonce wal)) :expiry expiry :witness '())))
      (multiple-value-bind (once why) (lock-once wal ledger-id-hex o)
        (unless once (fail "transfer_lock: ledger ~a is UNVERIFIED (~a): not sent" (subseq ledger-id-hex 0 16) why))
        (setf o once))
      (wallet-send-lock wal ledger-id-hex o :unanswered
                        (format nil "The ledger may have taken it, or may until block ~d: it then holds ~d msats until block ~d, for whoever has the secret.  ~a"
                                (getf o :expiry) (+ amount-msats fee) (getf o :timeout-height) +again+)))))

(defun wallet-pending-lock (node ledger-id-hex hash to-deposit &key point)
  "In a followed/replicated ledger, the pending TransferLock to TO-DEPOSIT behind HASH (or POINT), or NIL."
  (let ((rec (find-record node ledger-id-hex))
        (script (if point (format nil "pointlock(~a)" (bytes->hex point)) (format nil "sha256(~a)" (bytes->hex hash)))))
    (when rec
      (loop for tid being the hash-keys of (lg:ledger-pending-transfers (record-ledger rec)) using (hash-value p)
            when (and (equalp (getf p :destination) to-deposit) (string= (getf p :completion-script) script))
              return (list :transfer-id tid :amount (getf p :amount) :timeout-height (getf p :timeout-height) :source (getf p :source))))))

(defun wallet-verified-lock (wal ledger-id-hex hash to-deposit &key point)
  "As WALLET-PENDING-LOCK for a wallet with no replica: the lock to TO-DEPOSIT behind HASH (or POINT)
   that is pending on the ledger's verified chain, read afresh (WALLET-LEDGER), or NIL.  This is
   what a preimage is revealed against: a TransferLock merely published under the ledger's tag is
   anyone's, and one that was on the chain may since have been completed or refunded."
  (let ((ledger (wallet-ledger wal ledger-id-hex :refresh t))
        (script (if point (format nil "pointlock(~a)" (bytes->hex point)) (format nil "sha256(~a)" (bytes->hex hash)))))
    (when (and ledger (not (wallet-whole-chain wal)))
      (return-from wallet-verified-lock (custody-pending-lock wal ledger-id-hex to-deposit script)))
    (when ledger
      (loop for tid being the hash-keys of (lg:ledger-pending-transfers ledger) using (hash-value p)
            when (and (equalp (getf p :destination) to-deposit) (string= (getf p :completion-script) script))
              return (list :transfer-id tid :amount (getf p :amount) :timeout-height (getf p :timeout-height) :source (getf p :source))))))

;;; Wallet: receive over Lightning

(defun wallet-make-invoice (wal ledger-id-hex deposit-id amount-msat &key description operator-pubkey)
  "Ask the operator for an invoice; verify the attestation signatures it and a
   cosigner put on (ledger, payment hash, deposit, amount).  Returns
   (values bolt11 payment-hash attestation)."
  (check-flagged-quorum wal ledger-id-hex :invoice)
  (multiple-value-bind (ok res err)
      (wallet-request wal ledger-id-hex "make_invoice"
                      (w:json-object "amount_msats" amount-msat "deposit_id" (bytes->hex deposit-id) "description" description)
                      ;; another's deposit, whose key is not ours: asked for with the wallet's own
                      :signer (handler-case (values (wallet-signer wal ledger-id-hex deposit-id)) (node-error () nil)))
    (unless ok (fail "make_invoice: ~a" err))
    (let* ((hash (hex->bytes (w:jget res "payment_hash")))
           (op-pk (hex->bytes (w:jget res "operator_pubkey"))))
      (when (and operator-pubkey (not (equalp op-pk operator-pubkey))) (fail "invoice attested by the wrong operator"))
      (unless (= (w:jget res "amount_msat") amount-msat) (fail "amount mismatch"))
      (unless (schnorr:schnorr-verify (up:x-only op-pk)
                                      (ln:invoice-cosign-message ledger-id-hex hash deposit-id amount-msat
                                                                 (hex->bytes (w:jget res "operator_ledger_hash")))
                                      (hex->bytes (w:jget res "operator_signature")))
        (fail "operator invoice attestation does not verify"))
      (when (w:jget res "cosign_signature")
        (unless (schnorr:schnorr-verify (up:x-only (hex->bytes (w:jget res "cosigner_pubkey")))
                                        (ln:invoice-cosign-message ledger-id-hex hash deposit-id amount-msat
                                                                   (hex->bytes (w:jget res "cosigner_ledger_hash")))
                                        (hex->bytes (w:jget res "cosign_signature")))
          (fail "cosigner invoice attestation does not verify")))
      (values (w:jget res "invoice") hash res))))

;;; ---------------------------------------------------------------------------
;;; Disputes (DEP-06, DEP-23 §5): grounds, and the removal they ask for


(defun ledger-chain-record (node id-hex)
  "The record holding ID-HEX's ledger as it now runs."
  (find-record node id-hex))


(defvar *held-verdict*)   ; bound by DRIVE-ACCUSATIONS alone: what was made of the proof held

(defvar *received-broadcast* nil
  "The broadcast JSON text of the fraud proof being handled, so a DisputeEnter it grounds carries
   it exactly as received (DEP-02 TLV 345), embedding and causal chain included.")


(defun self-dispute-refusal (us accused33 operator33)
  "Why US must not dispute a ledger whose current operator is OPERATOR33 on a proof accusing
   ACCUSED33, or NIL when it may.  DEP-06 §Enter: the accused operator never signs a DisputeEnter
   on its own ledger.  Its key already signs the ledger's chain, so a fork it opened would put a
   second update under that key at the fork's first sequence: an equivocation proof against
   itself (signet soak, 2026-11-19: deposits-rust ref4 forked its own 5effb9e8 at 432509 on a
   QuorumExpired proof against it, then signed the main chain's 432510).  Vector
   self_dispute.json."
  (cond ((and accused33 (same-party-p accused33 us)) "the proof accuses us")   ; US in either parity: a proof names a party, whatever the form
        ((and operator33 (same-party-p operator33 us)) "we operate the ledger")))

(defun enter-lock (node id-hex)
  "The owner lock (OWN:WITH-OWNER-LOCK) of one (node, disputed ledger), held across ENTER-DISPUTE."
  (list :enter (bytes->hex (node-pubkey node)) id-hex))
(defun our-target-address (node)
  (cl-consensus.encoding:segwit-encode (rs:hrp-for (intern (string-upcase (node-network node)) :keyword)) 1
                                       (subseq (cl-deposits.onevault:pay-to-key-spk (node-pubkey node)) 2)))


(defparameter +custody-ops+ '(:quorum-begin :quorum-removal :operator-seat :dispute-enter)
  "The operations a judge reads a vault's keys and its operator from.")
(defun %op-type (u)
  "The type of U's operation, NIL if it can't be told.  Anyone signs an update under a ledger's id, and the
   type is its first bytes: of +CUSTODY-OPS+, whose fields the judges go on to read, one that does not
   decode is of no type.  A stranger's stopped every judge, and a confiscation nobody could judge was one
   nobody answered for, its honest signers convicted when the challenge lapsed.  As deposits-rust's
   custody.rs, which decodes first."
  (let ((type (ignore-errors (op:update-type u))))
    (if (and (member type +custody-ops+) (not (ignore-errors (op:update-op u)))) nil type)))


(defun chain-outputs (node) (or (node-output-in-block node) #'fr:no-chain-view))

(defun verify-proof-here (node proof &rest args)
  "FR:VERIFY-PROOF of PROOF on NODE's own view of the chain; ARGS its :HISTORY and the rest."
  (apply #'fr:verify-proof proof
         :output-in-block (chain-outputs node)
         :source-chains (source-chains-fn node)
         ;; a recorded removal's lapsed proofs: the spent ledger's window, from our copy of it
         :spend-window (lambda (p) (lapsed-spend-window node p)) args))

(defun verify-received-proof (node proof)
  "VERIFY-PROOF-HELD; a failure while a replica it rests on stops short of what it needs is :UNKNOWN
   too (DEP-06 §Judging a proof: the history is missing, the proof is not invalid).  A member 3 s
   behind took the grounds of an honest entry for good."
  (multiple-value-bind (ok why unknown) (let ((fault (chain-fault node))) (if fault (values nil fault :unknown) (verify-proof-held node proof)))
    (cond (ok (values ok why))
          (unknown (values nil why :unknown))
          ;; a vault spend's chain is read, and measured, in its own verdict
          ((and (not (eq (getf proof :type) :unauthorized-vault-spend))
                (proof-unmet-needs node (ignore-errors (fr:proof-history-needs proof))))
           (values nil (format nil "our replicas stop short of what it rests on (~a)" why) :unknown))
          (t (values nil why)))))

(defun verify-proof-held (node proof)
  "Whether PROOF's evidence verifies (DEP-06 §Verification, the per-type check; DEP-03 §Grounded
   arms: its embedding is not asked for, the DisputeEnter that carries it being a signed, dated
   update on a fork of the accused ledger): (values ok why), third value :UNKNOWN when we cannot
   judge it yet (evidence we do not hold)."
  (let* ((id (getf proof :ledger-id)))
    (handler-case
        (case (getf proof :type)
          (:unauthorized-vault-spend (vault-spend-proof-verdict node proof))
          (:dispute-dereliction (verify-dereliction-here node proof))
          (:vault-signature-refusal (verify-refusal-here node proof))
          (:non-conforming-cosignature
           (let* ((ev (getf proof :evidence))
                  (fault-id (getf ev :fault-ledger-id))
                  (fault (up:decode-update (hex->bytes (getf ev :fault-update-hex))))
                  (prefix (fault-prefix node fault-id fault)))
             (if prefix
                 (fr:verify-non-conforming-cosignature proof prefix :prefix-ledger-fn (prefix-ledger-fn (find-record node fault-id)))
                 (values nil "the fault ledger's history is not held" :unknown))))
          (t
           (let ((rec (find-record node id)))
             (if (null rec)
                 (values nil "the accused ledger is not held" :unknown)
                 (case (getf proof :type)
                   (t (apply #'verify-proof-here node proof (proof-history-args node rec proof))))))))
      (error (e) (values nil (format nil "not judged yet: ~a" e) :unknown)))))


(defun disputed-reserves (node rec)
  "The vault that holds REC's reserves on chain (LIVE-VAULT-QUORUM-BEGIN): (values reserves-struct
   txid vout sats operator33 collateral-msats feerate status skipped), FEERATE its QuorumBegin's
   reference_feerate_sat_vb (2 when none; DEP-03).  STATUS and SKIPPED as
   LIVE-VAULT-QUORUM-BEGIN's.  What the dispute and removal code asks; the rotation code asks
   NAMED-RESERVES."
  (let ((memo *disputed-reserves-memo*))
    (if memo
        (values-list (cdr (or (assoc rec (car memo) :test #'eq)
                              (car (push (cons rec (multiple-value-list (%disputed-reserves node rec))) (car memo))))))
        (%disputed-reserves node rec))))

(defun chain-operator-at (rec seq)
  "Who operated REC's ledger just before SEQ: the key that took its seat last below SEQ (DEP-23
   §8.4), else the key its LedgerOpen names."
  (let ((seat (record-latest rec :operator-seat :below seq)) (open (record-latest rec :ledger-open)))
    (cond (seat (up:update-operator-id seat))
          (open (op:field (op:update-op open) :operator-id)))))

(defun named-reserves (node rec)
  "DISPUTED-RESERVES of the latest QuorumBegin, whether or not its rotation ever confirmed: the vault
   the ledger NAMES.  The rotation and DormancyAccept checks ask this (a rotation is built and
   judged from the vault its predecessor names, by both implementations; which vault a ledger names
   when a rotating QuorumBegin's rungs never confirm is open, P1 in docs/REPLICA-GAPS.md)."
  (%disputed-reserves node rec :resolve nil))


(defun vault-unspent-p (node txid vout)
  "TXID:VOUT is in our chain view's UTXO set (mempool included: a rung in the mempool spends it).  Signals
   where the chain does not answer: a vault not asked of is not a spent one."
  (and (node-chain-fn node) (funcall (node-chain-fn node) txid vout) t))

(defun live-vault-quorum-begin (node rec)
  "DEP-03: the QuorumBegin whose vault holds REC's reserves on chain.  (values qbu status skipped):
   :NAMED     the latest QuorumBegin's vault is unspent (or there is no chain view to ask);
   :NEVER-CONFIRMED  the latest's vault does not exist: QBU, an earlier QuorumBegin, has an unspent
              vault, and every rung of the QuorumBegin after it spends that vault, so no rung of it
              (nor of any later one, SKIPPED, newest first) ever confirmed.  An outpoint that never
              existed is not spent (signet B, H, J, D, read as spent with the real vault unspent);
   :SPENT     no vault among the newest *VAULT-WALK-MAX* is unspent: QBU is the latest, its vault
              spent (a rotation, a removal's move, or theft)."
  (let ((qbs (record-updates-of rec :quorum-begin)))    ; newest first
    (cond ((null qbs) (values nil nil nil))
          ((null (node-chain-fn node)) (values (first qbs) :named nil))
          (t (loop for qbu in qbs for i from 0 below *vault-walk-max*
                   for o = (op:update-op qbu)
                   when (vault-unspent-p node (vault-rung node o) (op:field o :new-outpoint-vout))
                     return (values qbu (if (zerop i) :named :never-confirmed) (subseq qbs 0 i))
                   finally (return (values (first qbs) :spent nil)))))))
(defvar *rotation-heights* (make-hash-table :test #'equalp :synchronized t)
  "A QuorumBegin's rung 0 -> the block that confirmed one of its rungs, once settled.")

(defun seated-service-response-blocks (ledger)
  "DEP-05: the largest service_response_blocks a seated member declared, 72 when none did."
  (let ((vs (loop for m in (lg:ledger-quorum-members ledger) for v = (lg::member-service-response-blocks m) when v collect v)))
    (if vs (reduce #'max vs) fr::+default-service-response-blocks+)))

(defun rotation-height (node rungs)
  "The block that confirmed one of RUNGS, or NIL."
  (or (gethash (elt rungs 0) *rotation-heights*)
      (let ((c (some (lambda (txid) (tx-block-height node txid)) rungs)))
        (when (and c (>= (1+ (- (height node) c)) (settled-min-confs node)))
          (setf (gethash (elt rungs 0) *rotation-heights*) c))
        c)))
(defun latest-vault-record (rec &key (below most-positive-fixnum))
  "REC's newest update that made a vault: a QuorumBegin or (DEP-23) a QuorumRemoval."
  (let ((qb (record-latest rec :quorum-begin :below below)) (rm (record-latest rec :quorum-removal :below below)))
    (cond ((null rm) qb) ((null qb) rm) ((> (up:update-seq rm) (up:update-seq qb)) rm) (t qb))))

(defun vault-record-terms (rec u)
  "(values ruleset quorum-expiry) of the vault U made: its own, or (a QuorumRemoval names neither)
   those of the QuorumBegin before it."
  (let* ((o (op:update-op u))
         (qb (if (eq (op:operation-type o) :quorum-begin) o
                 (let ((q (record-latest rec :quorum-begin :below (up:update-seq u)))) (and q (op:update-op q))))))
    (values (or (and qb (op:field qb :protocol-version)) lg:+current-ruleset+) (and qb (op:field qb :quorum-expiry)))))

(defun %disputed-reserves (node rec &key (resolve t))
  (let* ((latest (if resolve (record-latest rec :quorum-begin) (latest-vault-record rec))))
    (unless latest (fail "no QuorumBegin"))
    (multiple-value-bind (qbu status skipped) (if resolve (live-vault-quorum-begin node rec) (values latest :named nil))
     (let ((qb (op:update-op qbu)) (operator (chain-operator-at rec (up:update-seq qbu))))
      (multiple-value-bind (txid sats) (vault-rung node qb)
      (values (multiple-value-bind (ruleset expiry) (vault-record-terms rec qbu)
                (vault-of node (record-ledger rec) :operator operator :members (op:field qb :quorum-members)
                          :standbys (op:field qb :quorum-standbys)
                          :ledger-hash (op:field qb :ledger-hash) :quorum-expiry expiry :ruleset ruleset))
              txid (op:field qb :new-outpoint-vout) sats operator (op:field qb :collateral-amount)
              (let ((f (op:field qb :reference-feerate))) (if (and f (plusp f)) f 2))
              status skipped))))))

(defvar *vault-rungs* (make-hash-table :test #'equalp :synchronized t)
  "rung-0 txid -> (txid sats): which rung of a fee ladder confirmed (DEP-03), once seen confirmed.")

(defun judged-spend-rung (rungs vout)
  "DEP-03 §Fee ladder: the rung the spend being judged (*JUDGED-SPEND*) spends, as (txid sats), read
   from the spend itself: its input names the rung that confirmed, its prevout the vault's value.
   Literal, and it holds after the vault is spent, when the UTXO set no longer shows any rung."
  (destructuring-bind (&optional tx . prevouts) *judged-spend*
    (when (and tx prevouts)
      (loop for in in (btx:tx-inputs tx) for i from 0
            when (and (= (btx:txin-prev-index in) vout) (member (btx:txin-prev-hash in) rungs :test #'equalp)
                      (< i (length prevouts)))
              return (list (btx:txin-prev-hash in) (car (elt prevouts i)))))))

(defun vault-rung (node qb)
  "DEP-03 §Fee ladder: the vault QuorumBegin QB created, (values txid sats): output 0 of the rung
   that confirmed: the one the spend being judged spends (JUDGED-SPEND-RUNG), else the one our chain
   holds (unspent; once spent, the one we saw confirm), else rung 0 at QB's amounts.  Judging a
   spend from the UTXO set alone fell back to rung 0 once the vault was spent: a node that had not
   seen the bumped rung confirm (cld4, Nov 8 soak) rebuilt a spend of G's vault 6076 sats off,
   challenged it, and its lapse convicted the three members that signed it."
  (let* ((rungs (fr:rotation-rungs qb)) (vout (op:field qb :new-outpoint-vout))
         (recorded (floor (+ (op:field qb :amount) (op:field qb :collateral-amount)) 1000))
         (spent (judged-spend-rung rungs vout))
         (known (or spent (gethash (first rungs) *vault-rungs*))))
    (when spent (setf (gethash (first rungs) *vault-rungs*) spent))
    (cond (known (values-list known))
          ((or (null (cdr rungs)) (null (node-chain-fn node))) (values (first rungs) recorded))
          (t (loop for txid in rungs for i from 0
                   for info = (funcall (node-chain-fn node) txid vout)
                   when info
                     ;; rung 0 holds the recorded amounts; a higher rung, what the chain says
                     do (let ((sats (if (zerop i) recorded (getf info :value-sats))))
                          ;; kept only once no reorganisation is expected to put another rung in
                          ;; its place: until then the chain is asked each time
                          (when (>= (or (getf info :confirmations) 0) (settled-min-confs node))
                            (setf (gethash (first rungs) *vault-rungs*) (list txid sats)))
                          (return (values txid sats)))
                   ;; None is unspent.  The vault was the rung that confirmed, if our chain view
                   ;; can still say which (a vault spent before it was settled was never remembered).
                   finally (return
                             (loop for txid in rungs for i from 0
                                   do (multiple-value-bind (tx confs) (and (node-tx-fn node) (ignore-errors (funcall (node-tx-fn node) txid)))
                                        (when (and tx (plusp (or confs 0)) (< vout (length (btx:tx-outputs tx))))
                                          (let ((sats (if (zerop i) recorded (btx:txout-value (elt (btx:tx-outputs tx) vout)))))
                                            (when (>= confs (settled-min-confs node))
                                              (setf (gethash (first rungs) *vault-rungs*) (list txid sats)))
                                            (return (values txid sats)))))
                                   finally (return (values (first rungs) recorded)))))))))


(defun unsigned-tx-hex (node tx)
  "An unsigned transaction as we send it to other signers: the legacy form.
   BIP-144 serializes a transaction without witness data without the segwit
   marker and flag; rust-bitcoin refuses the marker with empty witnesses.
   Neither the txid nor any sighash depends on the form."
  (bytes->hex (chain:tx-unsigned-bytes (node-chain node) tx)))


(defun broadcast (node tx)
  (push tx (node-broadcasts node))
  (when (node-broadcast-fn node)
    (handler-case (funcall (node-broadcast-fn node) (btx:serialize-tx tx))
      (error (c) (log! node "broadcast of ~a failed: ~a" (bytes->hex (reverse (btx:tx-txid tx))) c) nil))))

;;; ---------------------------------------------------------------------------
;;; Red team: unauthorised vault spend (DEP-06 proof 10).  A colluding majority of the vault's
;;; keys spends the reserves outpoint to an address of theirs: no rotation, no removal.  This is
;;; the theft the contagion simulation models, made concrete on the devnet.

(defun build-vault-theft (node id-hex destination-address &key anchor)
  "The theft transaction: the reserves outpoint spent through the vault's leaf to
   DESTINATION-ADDRESS.  Built from public state only, so every colluder rebuilds
   the same one.  Returns (values tx prevouts reserves)."
  (let* ((base (or (find-record node id-hex) (fail "unknown ledger")))
         (network (intern (string-upcase (node-network node)) :keyword)))
    (multiple-value-bind (reserves txid vout sats) (disputed-reserves node base)
      (let* ((locktime 0)
             (spk (multiple-value-bind (witver program)
                      (cl-consensus.encoding:segwit-decode destination-address (rs:hrp-for network))
                    (cat (octets (if (zerop witver) 0 (+ #x50 witver)) (length program)) program)))
             (prevouts (vector (cons sats (rs:reserves-spk reserves))))
             (tx (rot:build-spend :prev-txid txid :prev-vout vout :reserves-amount sats
                                  :destination-spk spk :fee-rate 2 :locktime locktime))   ; 1 is below the relay minimum with five keys' script
             ;; ANCHOR: a forged anchor (red team: a theft that names a place in the ledger no
             ;; rotation answers for, DEP-06 §Spend challenge), as the last output
             (tx (if anchor
                     (btx:parse-tx (bw:make-reader
                                    (btx:serialize-tx
                                     (btx:make-tx :version 2 :locktime locktime :segwit-p t :inputs (btx:tx-inputs tx)
                                                  :outputs (append (btx:tx-outputs tx)
                                                                   (list (btx:make-txout :value 0 :script (rot:anchor-script anchor))))
                                                  :witnesses (list nil)))))
                     tx)))
        (values tx prevouts reserves)))))

(defun vault-spend (node id-hex destination-address &key (broadcast-p t) anchor)
  "Spend a ledger's vault outside any recorded rotation or dispute: build the
   theft, sign with our key, collect the rest of the threshold's
   signatures from our co-conspirators over the relay (theft_sign), assemble,
   and broadcast.  Returns (values tx sig-count)."
  (multiple-value-bind (tx prevouts reserves) (build-vault-theft node id-hex destination-address :anchor anchor)
    (let* ((sighash (rot:leaf-sighash tx 0 prevouts (rs:reserves-leaf reserves)))
           (threshold (rs:reserves-threshold reserves))
           (keys (rs:reserves-keys reserves))
           (ours (schnorr:schnorr-sign (node-priv node) sighash (random-aux)))
           (sigs (list (cons (up:x-only (node-pubkey node)) ours)))
           (responses (send-request node id-hex "theft_sign"
                                    (w:json-object "sighash" (bytes->hex sighash)
                                                   "anchor" (and anchor (bytes->hex anchor))
                                                   "unsigned_tx" (unsigned-tx-hex node tx))
                                    :want (1- threshold) :timeout 90 :successes-only t)))
      (log! node "vault-spend: ~a of ~a theft_sign responses in time"
            (count-if (lambda (r) (w:jget r "success")) responses) threshold)
      (dolist (r responses)
        (let ((res (w:jget r "result")))
          (when (and (w:jget r "success") res)
            (let ((pk (up:x-only (hex->bytes (w:jget res "signer")))) (sig (hex->bytes (w:jget res "signature"))))
              (when (and (member pk keys :test #'equalp) (schnorr:schnorr-verify pk sighash sig)
                         (not (assoc pk sigs :test #'equalp)))
                (push (cons pk sig) sigs))))))
      (when (< (length sigs) threshold)
        (fail "only ~a of ~a theft signatures" (length sigs) threshold))
      (let* ((ordered (mapcar (lambda (k) (cdr (assoc k sigs :test #'equalp))) keys))
             (signed (rot:attach-witness tx 0 reserves ordered)))
        (unless (rot:verify-spend signed 0 prevouts) (fail "assembled theft does not verify"))
        (when broadcast-p (broadcast node signed))
        (values signed (length sigs))))))

(defun handle-theft-sign (node event params)
  "A co-conspirator: rebuild the theft from public state and sign the proposer's
   sighash.  Gated on the ADVERSARY switch :theft-sign — an honest node never
   answers, which is the point: the theft needs colluders, and the switch is
   what makes a node one."
  (unless (getf (node-adversary node) :theft-sign)
    (return-from handle-theft-sign nil))
  (let ((id (w:event-ledger-id event)))
    (handler-case
        (let* ((proposed (btx:parse-tx (bw:make-reader (hex->bytes (or (w:jget params "unsigned_tx") (fail "no unsigned_tx"))))))
               (destination (arg-theft-destination node proposed)))
          (multiple-value-bind (tx prevouts reserves)
              (build-vault-theft node id destination :anchor (let ((a (w:jget params "anchor"))) (and a (hex->bytes a))))
            (declare (ignore tx))
            (let ((expected (rot:leaf-sighash proposed 0 prevouts (rs:reserves-leaf reserves))))
              (unless (equalp expected (hex->bytes (w:jget params "sighash")))
                (fail "sighash is not for the theft we expect"))
              (log! node "ADVERSARY: signing vault theft of ~a proposed by ~a" (subseq id 0 8) (subseq (ev:event-pubkey event) 0 8))
              (respond node event t :result (w:json-object "signer" (bytes->hex (self-key node (w:event-ledger-id event)))
                                                           "signature" (bytes->hex (schnorr:schnorr-sign (node-priv node) expected (random-aux))))))))
      (error (e) (log! node "refused theft_sign: ~a" e) (respond node event nil :error (princ-to-string e))))))

;;; An operator rotates its vault into the reserves of the next quorum and asks the vault's keys
;;; for the leaf's script-path signature with `rotation_sign`.  A key's node rebuilds both ends
;;; from the replica it holds and signs only that.

(defun parse-splice-param (node param)
  "\"txidhex:vout\" (rotation_sign) -> (txid vout sats spk), looked up on our chain (DEP-20 §4)."
  (when param
    (let* ((colon (position #\: param)) (txid (hex->bytes (subseq param 0 colon))) (vout (digits->int param :start (1+ colon))))
      (multiple-value-bind (sats spk) (splice-prevout node txid vout) (list txid vout sats spk)))))

(defun pre-update-view (rec seq)
  "REC as it stood before sequence SEQ: a scratch record whose history and ledger stop at SEQ - 1."
  (if (< (lg:ledger-sequence (record-ledger rec)) seq)
      rec
      (make-view rec (1- seq) :owned-p (record-owned-p rec))))

(defun handle-rotation-sign (node event params)
  "DEP-03 Rotation ordering, step 3: sign the rungs a FINAL QuorumBegin names, never a vault
   spend no QuorumBegin names.  The QuorumBegin (carried) must be operator-signed and cosigned to
   its requirement, extend our replica, and its rungs be the ladder we build from the ledger as it
   stood before it.  One signature per rung (and per rung for a vault-script splice-in)."
  (let* ((id (w:event-ledger-id event)) (rec (find-record node id)))
    (unless rec (return-from handle-rotation-sign nil))
    ;; ADVERSARY :withhold-rungs (a ledger id prefix) — a vault key that signs no move of that
    ;; ledger's vault while it goes on signing elsewhere (DEP-23 §10, refusal)
    (let ((p (getf (node-adversary node) :withhold-rungs)))
      (when (and (stringp p) (<= (length p) (length id)) (string= p id :end2 (length p)))
        (return-from handle-rotation-sign (respond node event nil :error "red team: we sign no move of this vault"))))
    ;; DEP-23 §4: the record is a QuorumBegin or a QuorumRemoval
    (when (eq (ignore-errors (%op-type (up:decode-update (base64-decode (w:jget params "quorum_begin"))))) :quorum-removal)
      (return-from handle-rotation-sign (handle-removal-sign node event params)))
    (handler-case
        (let* ((qu (restored-in node id (up:decode-update (base64-decode (or (w:jget params "quorum_begin") (fail "no quorum_begin"))))))
               (o (op:decode-operation (up:update-message qu)))
               (c (node-chain node))
               (proposed (mapcar (lambda (h) (chain:parse-tx c (hex->bytes h)))
                                 (coerce (or (w:jget params "unsigned_rungs") (fail "no unsigned_rungs")) 'list))))
          (when (record-fork-p rec) (fail "not a base ledger"))
          (unless (eq (op:operation-type o) :quorum-begin) (fail "not a QuorumBegin"))
          (unless (and (equalp (up:update-ledger-id qu) (hex->bytes id)) (equalp (up:update-operator-id qu) (lg:ledger-operator-key (record-ledger rec)))
                       (up:verify-operator-signature qu))
            (fail "the QuorumBegin is not this ledger's operator's"))
          ;; it extends what we hold: our tip, or (applied already) the update before it
          (when (< (lg:ledger-sequence (record-ledger rec)) (1- (up:update-seq qu))) (catch-up node rec))
          (let* ((view (pre-update-view rec (up:update-seq qu)))
                 (vtip (tip view)))
            (unless (and vtip (equalp (up:chain-hash vtip) (up:update-prev-hash qu)) (= (up:update-seq qu) (1+ (up:update-seq vtip))))
              (fail "the QuorumBegin does not extend our replica"))
            (multiple-value-bind (required signers) (lg:cosign-requirement (record-ledger view) o (up:update-block-height qu))
              (multiple-value-bind (ok why) (up:verify-cosignatures qu :quorum (mapcar #'lg:member-pubkey signers) :threshold required)
                (unless ok (fail "the QuorumBegin is not final: ~a" why))))
            ;; Member policy (REVIEW 11): an opt-out covers the rungs too, judged against the spent
            ;; vault's quorum (the replica before the QuorumBegin), never the new one: else our
            ;; signature could still carry a rotation we declined over its threshold.
            (let ((old-expiry (lg:ledger-quorum-expiry (record-ledger view))))
              (unless (rung-sign-policy-allows-p (up:update-block-height qu) old-expiry *cosign-post-expiry-establishment*)
                (fail "member policy: we do not sign the rungs of a rotation past quorum_expiry ~a" old-expiry)))
            (multiple-value-bind (cur) (named-reserves node view)
              (unless (member (node-pubkey node) (append (rs:reserves-members cur) (rs:reserves-standbys cur)) :test #'same-party-p)
                (fail "not a member of the spent vault")))
            (multiple-value-bind (ours prevouts cur splice)
                ;; recorded: how deep its splice-in had to be was asked before it was cosigned
                (let ((*deposit-depth* 1)) (expected-ladder node view o (up:update-block-height qu) (up:update-prev-hash qu)))
              (unless (and ours (= (length ours) (length proposed)) (same-rungs-p node ours proposed)
                           (equal (mapcar #'bytes->hex (rung-ids node ours)) (mapcar #'bytes->hex (fr:rotation-rungs o))))
                (fail "the rungs are not the ladder the QuorumBegin names"))
              ;; the vault the ladder spends: the one the replica names
              (multiple-value-bind (v txid vout) (named-reserves node view)
                (declare (ignore v))
                (when (and (node-chain-fn node) (null (funcall (node-chain-fn node) txid vout)))
                  (fail "vault outpoint is spent or unknown")))
              (dolist (tx ours) (check-relayable node tx))
              (let ((vault-splice (and splice (equalp (fourth splice) (rs:reserves-spk cur)))))
                (log! node "signing the ~a rungs of ~a's rotation (QuorumBegin seq ~a)"
                      (length ours) (subseq id 0 8) (up:update-seq qu))
                (respond node event t
                         :result (w:json-object
                                  "signer" (bytes->hex (self-key node (w:event-ledger-id event)))
                                  "signatures" (coerce (mapcar (lambda (tx) (bytes->hex (chain:sign-rung c tx 0 prevouts cur (chain-secret node)))) ours) 'vector)
                                  ;; DEP-03: a vault-script splice-in is signed through the same leaf
                                  "splice_signatures" (and vault-splice
                                                           (coerce (mapcar (lambda (tx) (bytes->hex (chain:sign-rung c tx 1 prevouts cur (chain-secret node)))) ours) 'vector))))))))
      (error (e) (log! node "refused rotation_sign for ~a: ~a" (subseq id 0 8) e)
        (respond node event nil :error (princ-to-string e))))))

(defun arg-theft-destination (node tx)
  "The destination address of a theft tx: its single output's spk, re-encoded as
   an address.  The conspirators rebuild the same tx from the same public state,
   so this is only a cross-check that the proposer's tx is the one we would build."
  (let* ((spk (btx:txout-script (first (btx:tx-outputs tx))))
         (witver (aref spk 0)) (program (subseq spk (if (>= witver #x50) 2 1))))
    (cl-consensus.encoding:segwit-encode (rs:hrp-for (intern (string-upcase (node-network node)) :keyword))
                                         (if (>= witver #x50) (- witver #x50) witver) program)))


;;; Testing only: the operator publishes a conflicting update at its current tip
;;; sequence, so members can be seen catching it.

(defun equivocate (node rec)
  (let* ((last (tip rec))
         (o (op:decode-operation (up:update-message last)))
         (u (up:make-signed-update :operator-id (node-pubkey node) :ledger-id (hex->bytes (record-id-hex rec))
                                   :seq (up:update-seq last) :prev-hash (up:update-prev-hash last)
                                   :message (op:encode-operation (append (list :type :onchain-credit :txid (random-aux) :vout 0
                                                                               :deposit-id (or (op:field o :deposit-id) (make-array 16 :element-type '(unsigned-byte 8)))
                                                                               :amount 1 :funding-address "equivocation")))
                                   :block-height (up:update-block-height last) :block-hash (up:update-block-hash last))))
    (up:sign-operator u (node-priv node))
    (bus:bus-publish (node-bus node) (w:update-event (node-keypair node) u))
    u))

;;; Respectful disputes: the quorum expired and the operator has not rotated.

(defun enter-dispute (node rec last-valid-seq &key (reason "fraud") fraud-proof &allow-other-keys)
  "We serve REC's ledger and hold grounds every caller has verified: a proof against its operator or
   a key of its vault, or a lapsed quorum.  DEP-23 §5: the ledger is not forked.  The grounds are
   kept and end in a QuorumRemoval that a vault key records (NOTE-REMOVAL-GROUNDS).  One caller at
   a time per ledger (ENTER-LOCK): a fault reaches here from the replica lane and the proof another
   member broadcast for it from the main worker.  Never on a ledger we operate, nor on a proof
   against us (DEP-06)."
  (declare (ignore last-valid-seq))
  ;; nothing is acted on while our own chain cannot be read: what we would judge by is not there
  (let ((fault (chain-fault node))) (when fault (chain-unread "~a" fault)))
  (own:with-owner-lock ((enter-lock node (record-id-hex rec)))
    (let ((why (self-dispute-refusal (node-pubkey node) (and fraud-proof (ignore-errors (hex->bytes (getf fraud-proof :accused))))
                                     (let ((l (record-ledger rec))) (and l (lg:ledger-operator-key l))))))
      (cond (why (note-dispute node (record-id-hex rec) "not acting (~a): ~a" reason why))
            ((record-ledger rec) (note-removal-grounds node rec :reason reason :proof fraud-proof))))
    nil))

(defun check-expired-quorums (node &key (grace 0) skip height &allow-other-keys)
  "For every ledger we serve whose quorum_expiry is more than GRACE blocks behind the chain tip (and
   whose id is not in SKIP), keep the lapse as grounds for a removal (DEP-23 §5, reason 3).
   Returns the ledger ids.  HEIGHT, when given, is the tip; else the node's cached height."
  (let ((h (or height (height node))) (lapsed '()))
    (loop for rec in (held-records node)
          when (and (expired-quorum-p node rec h grace) (not (member (record-id-hex rec) skip :test #'equal)))
            do (enter-dispute node rec (lg:ledger-sequence (record-ledger rec)) :reason "quorum_expired")
               (push (record-id-hex rec) lapsed))
    lapsed))

(defun expired-quorum-p (node rec h grace)
  "REC is a ledger we cosign whose quorum_expiry, that of its vault on chain (GOVERNING-EXPIRY), is more
   than GRACE blocks behind H."
  (let ((ledger (record-ledger rec)))
    (and (not (record-owned-p rec)) (not (record-fork-p rec))
         (lg:ledger-quorum-expiry ledger) (serves-p node rec)
         ;; DEP-23: an expiry vacates the seat once; a vacant ledger has no operator to expire
         (not (or (lg:ledger-vacant ledger) (null (lg:ledger-operator-key ledger))))
         (let ((expiry (governing-expiry node rec))) (and expiry (> h (+ expiry grace)))))))


(defun outpoint-key (txid vout) (format nil "~a:~a" (txid-hex txid) vout))


;;; Key-path Taproot spend of our own P2TR (the funding inputs of a splice-in).

(defun attach-key-path-witness (tx in-index sig)
  (let ((witnesses (let ((w (copy-list (btx:tx-witnesses tx)))) (setf (nth in-index w) (list sig)) w)))
    (btx:parse-tx (bw:make-reader
                   (btx:serialize-tx
                    (btx:make-tx :version (btx:tx-version tx) :inputs (btx:tx-inputs tx) :outputs (btx:tx-outputs tx)
                                 :locktime (btx:tx-locktime tx) :witnesses witnesses :segwit-p t))))))

(defun key-path-signature (node tx in-index prevouts &optional (root (octets)))
  "BIP-341 key-path signature for input IN-INDEX under our key tweaked by ROOT (empty: no tree;
   an offer or accept address commits a 32-byte root)."
  (let* ((xonly (up:x-only (node-pubkey node)))
         (n secp256k1-fast:*secp256k1-n*)
         (tweak (mod (be->int (tagged-hash "TapTweak" (cat xonly root))) n))   ; public
         (sighash (cl-consensus.script:taproot-sighash tx in-index prevouts 0 :ext-flag 0)))
    (multiple-value-bind (spk parity) (p2tr-spk xonly root)
      (declare (ignore spk))
      ;; d = (d0 + t) mod n, negated when Q has odd Y; d0 = our key with even-Y P.
      (gossamer:with-fixed-scratch ((d :octets 32) (tw :octets 32))
        (secp256k1-fast:seckey-negate-into (node-priv node) d :negate (/= (aref (node-pubkey node) 0) 2))
        (replace tw (int->be tweak 32))
        (secp256k1-fast:seckey-tweak-add-into d tw d)
        (secp256k1-fast:seckey-negate-into d d :negate (= parity 1))
        (schnorr:schnorr-sign d sighash (random-aux))))))

;;; Fraud broadcasts (Kind 9101): verify, and if we are a member, dispute.

(defun repair-replica (node rec)
  "Rebuild REC's state from its history, one update per sequence along the chain, and forget
   the refusal, so catch-up resumes.  For a replica whose state disagrees with a replay."
  (with-replica-writer (rec)
    (let* ((seen (make-hash-table)) (chain '()))
      (dolist (u (reverse (record-history rec)))
        (unless (gethash (up:update-seq u) seen)
          (setf (gethash (up:update-seq u) seen) t) (push u chain)))
      (let ((chron (reverse chain)))
        (setf (record-ledger rec) (lg:replay chron)
              (record-history rec) chain
              ;; the replay just made is a checkpoint at the tip
              (record-checkpoints rec) (list (cons (lg:ledger-sequence (record-ledger rec)) (lg:copy-ledger (record-ledger rec))))
              (record-persisted rec) 0)        ; the next save rewrites the file
        (index-record rec))
      (remhash (record-id-hex rec) (node-refused node))
      (save-record node rec)
      (log! node "repaired ~a: replayed ~a updates to seq ~a" (subseq (record-id-hex rec) 0 8)
            (length chain) (lg:ledger-sequence (record-ledger rec))))))

(defun report-non-conforming (node rec update condition)
  ;; ADVERSARY :ignore-fraud — a passive derelict member: it refuses the bad update
  ;; (never applies it) but takes no dispute action, self-detected or received.
  (when (getf (node-adversary node) :ignore-fraud) (return-from report-non-conforming nil))
  "UPDATE passed every signature check on REC (operator, cosign threshold, chain)
   and the ledger rules reject it: publish a NonConformingUpdate proof and, as a
   quorum member, dispute from the last valid sequence.  A member that could only
   refuse such an update left the ledger's fraud to someone else — on the soak a
   majority-cosigned credit of twice the reserves went unreported by every
   replica that rejected it (docs/REDTEAM.md attack #1)."
  (let ((id (record-id-hex rec)) (ledger (record-ledger rec)))
    (when (and (not (record-owned-p rec)) (not (record-fork-p rec))
               (equalp (up:update-prev-hash update) (lg:ledger-chain-tip ledger))
               (> (up:update-seq update) (lg:ledger-sequence ledger)))
      (log! node "NON-CONFORMING cosigned update on ~a at seq ~a: ~a" (subseq id 0 8) (up:update-seq update) condition)
      (let ((proof (fr:make-non-conforming-update-proof (up:update-operator-id update) (up:update-ledger-id update) update)))
        ;; A proof is what every verifier will judge, so judge it first as they will: from a
        ;; replay of the history, not from the replica that refused the update.  A replica can be
        ;; wrong (an update applied twice); a replay that accepts the update means the fault is
        ;; ours.  Repair the replica and accuse no one.
        (multiple-value-bind (ok why) (ignore-errors (fr:verify-proof proof :history (reverse (record-history rec))
                                                                             :prefix-ledger-fn (prefix-ledger-fn rec)
                                                                             :spend-window (lambda (p) (lapsed-spend-window node p))))
          (unless ok
            (log! node "NOT REPORTED: our replica of ~a refused seq ~a (~a) but a replay of its history accepts it (~a): repairing the replica"
                  (subseq id 0 8) (up:update-seq update) condition why)
            (repair-replica node rec)
            (return-from report-non-conforming nil)))
        (broadcast-fraud node proof)
        (broadcast-cosigner-contagion node rec update)
        (when (serves-p node rec)
          (enter-dispute node rec (lg:ledger-sequence ledger) :reason "non_conforming_update" :fraud-proof proof))))))

;;; Contagion (DEP-19 §5-6).  A cosigner of a non-conforming update is slashable on
;;; every ledger it operates, by that ledger's own quorum.  Without it, signing a
;;; theft cost a colluder nothing (docs/TRUST-MODEL.md §2a: the difference between
;;; ~5% and ~30% collusion tolerated at Q = 7).

(defun other-key-form (key33)
  "KEY33 with the other parity byte: the same party's key (DEP-02)."
  (let ((k (copy-seq key33))) (setf (aref k 0) (logxor 1 (aref k 0))) k))

(defun ledgers-operated-by (node pubkey33 &key strict)
  "Ledger ids PUBKEY33 operates: its advertisements (Kind 39100, tag o) and our
   replicas of ledgers it operates.  Second value: NIL if the relay fetch failed (so the
   list may be incomplete); STRICT callers retry later instead of treating it as final.  Third value:
   ((id . key33) ...), the form each ledger has the party's key in (our replica's operator key, else the
   advertisement's), for whoever names the party on that ledger.  The party is found by x."
  (declare (ignore strict))
  (let ((ids '()) (ok t) (forms '()))
    (dolist (e (handler-case (bus:bus-fetch (node-bus node)
                                            (flt:make-filter :kinds (list w:+kind-advertisement+)
                                                             ;; the party, under either form of its key (DEP-02 "Keys are
                                                             ;; compared by x"): a ledger may seat it, and a proof name
                                                             ;; it, in the form it does not advertise under
                                                             :tags (list (cons "o" (list (bytes->hex pubkey33)
                                                                                         (bytes->hex (other-key-form pubkey33)))))))
                 (error () (setf ok nil) '())))
      (let ((d (ev:first-tag-value e "d")) (o (ignore-errors (hex->bytes (ev:first-tag-value e "o")))))
        (when (canonical-hex-p d 32)   ; one spelling of a ledger: an id in another case is a target named twice
          (pushnew d ids :test #'string=)
          (when (and (same-party-p o pubkey33) (not (assoc d forms :test #'string=))) (push (cons d o) forms)))))
    (loop for rec in (held-records node)
          when (and (not (record-fork-p rec)) (same-party-p (lg:ledger-operator-key (record-ledger rec)) pubkey33))
            do (pushnew (record-id-hex rec) ids :test #'string=)
               (setf forms (acons (record-id-hex rec) (lg:ledger-operator-key (record-ledger rec))
                                  (remove (record-id-hex rec) forms :key #'car :test #'string=))))
    (values ids ok forms)))

(defun governing-quorum-begin-seq (rec seq)
  (let ((qb (latest-vault-record rec :below (1+ seq))))   ; the latest at or before SEQ
    (and qb (up:update-seq qb))))


(defun broadcast-cosigner-contagion (node rec update)
  "Everyone who signed the non-conforming UPDATE on REC, against every other ledger
   they operate: each cosigner, and the operator (DEP-19 §5; operator contagion
   puts the operator's whole collateral at stake, not just this ledger's)."
  ;; The governing record a contagion proof names is the one that seats the fault's cosigners: the
  ;; latest QuorumBegin or QuorumRemoval below the fault, never the QuorumRemoval that answered
  ;; the fault at the same sequence.
  (let ((qb (let ((u (latest-vault-record rec :below (up:update-seq update)))) (and u (up:update-seq u)))))
    (when qb
      (dolist (signer (cons (up:update-operator-id update) (mapcar #'up:cosig-pubkey (remove-if-not (lambda (c) (up:verify-cosignature update c)) (up:update-cosignatures update)))))
        (dolist (target (remove (record-id-hex rec) (ledgers-operated-by node signer) :test #'string=))
          (log! node "contagion: ~a signed the fault on ~a; proof against its ledger ~a"
                (subseq (bytes->hex signer) 0 8) (subseq (record-id-hex rec) 0 8) (subseq target 0 8))
          (broadcast-fraud node (fr:make-non-conforming-cosignature-proof signer (hex->bytes target) update qb)))))))

(defun fault-prefix (node fault-id-hex fault)
  "The fault ledger's updates before FAULT, as FAULT's signed previous_hash pins them:
   walked back link by link from our replica or the relay.  Oldest first."
  (let* ((rec (find-record node fault-id-hex))
         (pool (if (and rec (not (record-fork-p rec))) (record-history rec) (ledger-updates-from-relays node fault-id-hex)))
         (by-chain (make-hash-table :test #'equalp)) (out '()))
    (dolist (u pool) (setf (gethash (up:chain-hash u) by-chain) u))
    (loop for u = (gethash (up:update-prev-hash fault) by-chain) then (gethash (up:update-prev-hash u) by-chain)
          while u do (push u out)
          until (zerop (up:update-seq u)))
    out))

(defun handle-cosigner-fraud (node proof)
  "A NonConformingCosignature: dispute every ledger we cosign whose operator is the
   accused, whichever of its ledgers the proof names."
  (let* ((accused (hex->bytes (getf proof :accused)))
         (targets (loop for rec in (held-records node)
                        when (and (not (record-owned-p rec)) (not (record-fork-p rec))
                                  ;; the fault ledger itself is judged by its own proof, from before the fault
                                  (not (string= (record-id-hex rec) (getf (getf proof :evidence) :fault-ledger-id)))
                                  (same-party-p (lg:ledger-operator-key (record-ledger rec)) accused)
                                  (serves-p node rec))
                          collect rec)))
    (when targets
      (let* ((fault (up:decode-update (hex->bytes (getf (getf proof :evidence) :fault-update-hex))))
             (prefix (fault-prefix node (getf (getf proof :evidence) :fault-ledger-id) fault)))
        (multiple-value-bind (ok why) (fr:verify-non-conforming-cosignature
                                        proof prefix :prefix-ledger-fn (prefix-ledger-fn (find-record node (getf (getf proof :evidence) :fault-ledger-id))))
          (if (not ok)
              (unless (judge-later-p node proof why)
                (log! node "contagion proof against ~a rejected: ~a" (subseq (getf proof :accused) 0 8) why))
              (dolist (rec targets)
                (log! node "contagion: ~a cosigned a non-conforming update on ~a; disputing its ledger ~a"
                      (subseq (getf proof :accused) 0 8) (subseq (getf (getf proof :evidence) :fault-ledger-id) 0 8) (subseq (record-id-hex rec) 0 8))
                (enter-dispute node rec (lg:ledger-sequence (record-ledger rec)) :reason "non_conforming_cosignature" :fraud-proof proof))))))))

(defun updates-of-ledger (node id-hex)
  "Every update we hold of ID-HEX or, holding none, what the relays have."
  (let ((rec (find-record node id-hex)))
    (if rec (record-history rec) (ledger-updates-from-relays node id-hex))))


(defun governing-quorum-begin (rec seq)
  "REC's latest QuorumBegin at or before SEQ."
  (record-latest rec :quorum-begin :below (1+ seq)))


;;; Unauthorised vault spend (DEP-06).  A reserves outpoint is spent by its QuorumBegin's
;;; rotation (with its recorded exits) or a QuorumRemoval's move.  Anything else that clears the
;;; vault's threshold is a theft by exactly the keys that signed it, and every one of them is
;;; slashable on every ledger it operates (contagion).


;;; DEP-06 §Spend challenge.  A vault spend is judged by its anchor H (its last output): none is
;;; theft on its face; with one, H names the one place in the ledger that must answer for it.  A
;;; judge looks for the answer among everything it holds of the spent ledger, the relay's copies,
;;; and the answers others published (Kind 9112).  Finding nothing proves nothing: the judge
;;; challenges (QuorumChallenge on its own ledger, Kind 9111) and proves the spend only when the
;;; challenge lapses unanswered.

(defun relay-updates-past (node id-hex from &key (page 200) (max-pages 1000))
  "Every update the relays hold of ID-HEX at sequence FROM or later, a page of sequences at a
   time until a page comes back empty."
  (loop for lo from from by page repeat max-pages
        for got = (ledger-updates-from-relays node id-hex :from lo :to (+ lo page -1))
        while got append got))

(defun spend-answer-updates (node id-hex gseq &optional anchor)
  "Everything we can find of ID-HEX past its QuorumBegin at GSEQ that could answer a spend anchored
   at ANCHOR: our replica, the relay's copies (signals when the relay holds nothing at all of the
   ledger, so the caller judges later), and the answers published to challenges of it.  When our
   replica holds the update ANCHOR names, only the sequence after it is read (an answer is that
   update's child); otherwise the relay is read past our own tip, since anything at or below it we
   hold.  Reading every update past an old QuorumBegin, page by page, was hundreds of relay round
   trips per judgement on a soaked ledger."
  (let* ((rec (find-record node id-hex))
         (base (and rec (not (record-fork-p rec)) rec))
         (k (and base anchor (record-seq-of-hash base anchor)))
         (history (cond ((null base) nil)
                        (k (let ((u (record-update-at base (1+ k)))) (and u (list u))))
                        (t (let ((out '()))
                             (do-history (u base) (unless (> (up:update-seq u) gseq) (return)) (push u out))
                             (nreverse out)))))
         ;; FAULT :blind-relay (a ledger id prefix): we read none of that ledger's updates on the
         ;; relay, only our replica and published answers (redteam/check-rotation-lag.sh)
         (blind (relay-blind-p node id-hex))
         (relay (and (not blind)
                     (if k
                         (ledger-updates-from-relays node id-hex :from (1+ k) :to (1+ k))
                         (relay-updates-past node id-hex (1+ (max gseq (if base (lg:ledger-sequence (record-ledger base)) gseq))))))))
    (unless (or blind relay (ledger-updates-from-relays node id-hex :from gseq :to gseq))
      (error "the relay holds nothing of ~a at ~a" (subseq id-hex 0 8) gseq))
    (append history relay (mapcar #'cdr (gethash id-hex (node-spend-answers node))))))

(defun answer-rebuilds-p (node id-hex ans tx)
  "DEP-23 §4: the record ANS (a QuorumBegin or a QuorumRemoval) excuses the vault spend TX only
   when the move the rules build from the ledger as it stood before ANS is TX, byte for byte
   (witness aside).  A record that names TX's txid and does not rebuild it excuses nothing.
   Signals when we do not hold the ledger up to ANS's parent: no verdict, the caller judges later."
  (let* ((rec (find-record node id-hex))
         (seq (up:update-seq ans))
         (anchor (up:update-prev-hash ans)))
    (unless (and rec (record-ledger rec) (>= (lg:ledger-sequence (record-ledger rec)) (1- seq)))
      (error "we do not hold ~a up to seq ~a: its move cannot be rebuilt" (subseq id-hex 0 8) (1- seq)))
    (let ((view (pre-update-view rec seq))
          (o (op:update-op ans)))
      (and (equalp (lg:ledger-chain-tip (record-ledger view)) anchor)
           ;; a move the rules do not build from the record is not rebuilt; one our chain did not
           ;; answer for is not judged (DEP-06: an unanswered question is never \"no such output\")
           (let ((rungs (handler-case
                            (let ((*judged-spend* (or *judged-spend* (list tx))))
                              (ecase (op:update-type ans)
                                (:quorum-removal (removal-ladder node view o anchor :recorder (up:update-operator-id ans)))
                                (:quorum-begin (expected-ladder node view o (up:update-block-height ans) anchor :judging t))))
                          (chain-unread (e) (error e))
                          (error () nil))))
             (and (find (btx:serialize-tx tx :witness nil) rungs
                        :key (lambda (r) (btx:serialize-tx r :witness nil)) :test #'equalp)
                  t))))))

(defun base-record (node id-hex)
  "Our replica of ID-HEX's own chain (not a fork of it), or NIL."
  (let ((r (find-record node id-hex))) (and r (not (record-fork-p r)) r)))

(defun spend-answered-p (node id-hex tx gseq reserves &key prevouts)
  "DEP-06 §Spend challenge, DEP-23 §4: TX's spend of ID-HEX's vault (RESERVES, made by the record
   at GSEQ) has an answer we can find: a QuorumBegin or QuorumRemoval that is the child of its
   anchor, final by the vault's keys (FR:ROTATION-ANSWER), and from which we rebuild TX
   (ANSWER-REBUILDS-P).  NIL for an unanchored spend.  Signals when we cannot read the relay or
   do not hold the ledger the move is rebuilt from."
  (let ((anchor (chain:spend-anchor (node-chain node) tx))
        (*judged-spend* (if prevouts (cons tx (coerce prevouts 'list)) *judged-spend*)))
    (when anchor
      (let* ((updates (spend-answer-updates node id-hex gseq anchor))
             (rec (base-record node id-hex))
             ;; DEP-06: a QuorumBegin answers when the ledger's operator at that update signed it.
             ;; The seats are our replica's; where it does not reach the anchor, those found with
             ;; the answer too, which lead to no verdict (ANSWER-REBUILDS-P signals).
             (seats (append (and rec (record-updates-of rec :operator-seat))
                            (unless (and rec (record-seq-of-hash rec anchor))
                              (remove :operator-seat updates :key (lambda (u) (ignore-errors (op:update-type u))) :test-not #'eq))))
             (ans (fr:rotation-answer updates anchor (chain:tx-id (node-chain node) tx) reserves :seats seats)))
        (and ans (answer-rebuilds-p node id-hex ans tx) ans)))))

(defun move-rebuilt-p (node id-hex tx gseq reserves &key prevouts)
  "DEP-23 §4 \"A vault that was taken\": the record that moved ID-HEX's vault by TX, or NIL.  Asked of
   what we do with the ledger ourselves (the stop), not of a proof (SPEND-ANSWERED-P): a record counts
   when it follows an update our own copy holds, caught up with the relays first, and we rebuild TX from
   it.  One that follows nothing we can find answers nothing, whoever signed it: the keys that took the
   vault can sign any number of those.  Every candidate is tried, so none hides another.  Signals when
   we could not look: no copy of the ledger, a relay that did not answer, a chain that did not."
  (let ((rec (base-record node id-hex)) (anchor (chain:spend-anchor (node-chain node) tx)) (txid (chain:tx-id (node-chain node) tx))
        (*judged-spend* (if prevouts (cons tx (coerce prevouts 'list)) *judged-spend*)) (unread nil))
    (when anchor
      (unless (and rec (record-ledger rec)) (error "we hold no copy of ~a to follow its records from" (subseq id-hex 0 8)))
      (unless (or (record-seq-of-hash rec anchor) (record-owned-p rec)) (catch-up node rec))
      (let ((updates (spend-answer-updates node id-hex gseq anchor)) (parent (record-seq-of-hash rec anchor)))
        (when parent
          (loop for ans = (fr:rotation-answer updates anchor txid reserves :seats (record-updates-of rec :operator-seat))
                while ans
                do (when (= (up:update-seq ans) (1+ parent))
                     (handler-case (when (answer-rebuilds-p node id-hex ans tx) (return-from move-rebuilt-p ans))
                       (error (c) (setf unread c))))
                   (setf updates (remove ans updates :test #'eq)))
          (when unread (error unread)))))
    nil))


(defparameter *answers-per-member* 64
  "How many challenge answers we read, and keep, of each key seated on or operating a ledger: a
   member publishes one per rung of each confiscation and re-arm spend it signs.")
(defparameter *answers-of-others* 32 "How many of everyone else's together.")

(defun node-author (node)
  "The key our Nostr events are signed by, our operator key, as an event names it (x-only hex)."
  (bytes->hex (up:x-only (node-pubkey node))))

(defun ledger-parties (node id-hex &optional updates)
  "The x-only keys (hex) of everyone ID-HEX's own chain has seated or been operated by, among
   UPDATES (every signer's) or on our replica: whose challenge answers are kept apart from
   everyone else's.  A stranger's QuorumBegin under the ledger's id seats nobody."
  (let* ((base (let ((r (find-record node id-hex))) (and r (not (record-fork-p r)) r)))
         (chain (and updates (nth-value 1 (verified-ledger updates id-hex :authentic #'authentic-memo-p))))
         (out '()))
    (flet ((party (k) (pushnew (bytes->hex (up:x-only k)) out :test #'string=)))
      (dolist (u (append chain
                         (and base (append (record-updates-of base :quorum-begin) (record-updates-of base :quorum-removal)
                                           (record-updates-of base :operator-seat)
                                           (remove nil (list (record-update-at base 0))))))
                 out)
        (party (up:update-operator-id u))
        (when (member (%op-type u) '(:quorum-begin :quorum-removal))
          (let ((o (op:update-op u)))
            (mapc #'party (op:field o :quorum-members))
            (mapc #'party (op:field o :quorum-standbys))))))))

(defun keep-newest (list owner cap others parties)
  "Of LIST, newest first, the first CAP of each of PARTIES and the first OTHERS of everyone else
   together.  OWNER is an entry's key (x-only hex).  One bound for all let any key push an honest
   member's out."
  (let ((n (make-hash-table :test #'equal)))
    (remove-if (lambda (e)
                 (let ((who (find (funcall owner e) parties :test #'equal)))
                   (> (incf (gethash who n 0)) (if who cap others))))
               list)))

(defparameter *large-answer* 250000 "An answer longer than this (characters) is no honest one: the longest on record has 98 kB.")

(defparameter *updates-per-publisher* 512
  "Answering updates of one ledger we keep of what one key published: several disputes' worth.")

(defun read-by-name (node id-hex key kind tags take)
  "Hand TAKE the events of KIND with TAGS that the relays hold of KEY (x-only hex), oldest first: the
   newest *ANSWERS-PER-MEMBER*.  T when they finished, or when KEY's own are too large for it: its flood
   hides only its own, and holds off no verdict.  Large ones take long, and a relay goes on sending what
   we gave up on, so a few are asked for first, then more."
  (let ((bus:*fetch-timeout* (* 2 bus:*fetch-timeout*)) (flooding nil))
    (loop for limit = 4 then (min *answers-per-member* (* limit 4))
          do (multiple-value-bind (whole n large) (read-some node id-hex limit kind tags take key)
               (setf flooding (or flooding large))
               (cond ((not whole) (return flooding))
                     ((or (< n limit) (>= limit *answers-per-member*)) (return t)))))))

(defun read-some (node id-hex limit kind tags take &rest author)
  "One read of at most LIMIT: (values finished-p count whether one is larger than any honest one)."
  (let* ((*cut-read* nil)
         (es (ignore-errors (relay-read node id-hex (flt:make-filter :kinds (list kind) :authors author :limit limit :tags tags)))))
    ;; a fetch, unlike a subscription, hands over what the relay said unchecked
    (setf es (remove-if-not #'ev:valid-event-p es))
    (mapc take (sort (copy-list es) #'< :key #'ev:event-created-at))   ; what is heard last is kept
    (values (not *cut-read*) (length es) (and (some (lambda (e) (> (length (ev:event-content e)) *large-answer*)) es) t))))

(defun dispute-acts-on-relays (node id-hex members)
  "The DisputeEnters and DisputeArmeds the relays hold of ID-HEX; second value T when they finished giving
   those published under the keys of MEMBERS (x-only hex), whose absence is held against them: an honest
   member's are under its own.  Everyone else's are read as far as they come, or any friend of the
   accused's could hold the verdict off."
  (let* ((out '()) (whole t) (tags (list (cons "d" (list (subseq id-hex 0 16))) (cons "t" (list "54" "57"))))
         (take (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                             (when (and u (string= (bytes->hex (up:update-ledger-id u)) id-hex) (authentic-memo-p u))
                               (push (restored-in node id-hex u) out))))))
    (dolist (m members) (unless (read-by-name node id-hex m w:+kind-update+ tags take) (setf whole nil)))
    (read-some node id-hex 400 w:+kind-update+ tags take)
    (values out whole)))

(defun refresh-spend-answers (node id-hex &key (parties (ledger-parties node id-hex)) spend)
  "Read the answers (Kind 9112) the relays hold to challenges of ID-HEX's spends into our store, so
   a judgement sees every answer published, not only those our subscription delivered.  A relay
   returns its newest few hundred, so each of PARTIES is asked for by name: a stranger's flood hid
   an honest signer's.  T when the relays finished giving each party's; else NIL, and *CUT-READ*: a
   judge that takes a cut read for \"nobody answered\" accuses a signer that did.
   Large answers take long, and a relay goes on sending what we gave up on: a party is asked for a
   few, then for more, and one whose answers are too large to be read is at its own loss: a thief's
   flood holds off no verdict.  Everyone else's come as far as they do.
   A party's answers to SPEND (a txid in hex, as answers write it) are read by themselves as well, and
   last, so that they are the last heard: challenged over 70 other spends an honest signer answers, and
   its own answers hid the one that matters.  (An older node's have no tag for their spend.)"
  (let ((take (lambda (e) (handle-challenge-answer node e parties))))
   (labels ((tags (spend) (list* (cons "d" (list (subseq id-hex 0 16))) (and spend (list (cons "x" (list spend))))))
            (party (p spend) (read-by-name node id-hex p w:+kind-challenge-answer+ (tags spend) take)))
    (let ((whole t))
      (flet ((unread () (setf whole nil *cut-read* t))
             (others (spend)
               (multiple-value-bind (all n) (read-some node id-hex *answers-of-others* w:+kind-challenge-answer+ (tags spend) take)
                 ;; nobody to ask for by name: an honest signer's may be among them, so all or we cannot tell
                 (or parties (and all (< n *answers-of-others*))))))
        (dolist (s (if spend (list nil spend) '(nil)))
          (dolist (p parties) (unless (party p s) (unread))))
        (dolist (s (if spend (list nil spend) '(nil)))
          (unless (others s) (unread))))
      whole))))

(defun answers-readable-p (node id-hex gseq)
  "DEP-06 §Spend challenge: whether we can read the places answers to a challenge of ID-HEX's spend
   go: the relays (they hold the spent ledger at its governing QuorumBegin GSEQ) and our own store.
   A judge that cannot reaches no verdict on a lapse."
  (and (not (relay-blind-p node id-hex))
       (ledger-updates-from-relays node id-hex :from gseq :to gseq)
       t))

(defun authorised-spend-p (node rec tx)
  "DEP-06 §Spend challenge: TX's spend of one of REC's vaults is answered: a QuorumBegin or
   QuorumRemoval extends its anchor and rebuilds it (SPEND-ANSWERED-P)."
  (loop for u in (append (record-updates-of rec :quorum-begin) (record-updates-of rec :quorum-removal))
        thereis (multiple-value-bind (reserves rungs vout) (fr:spent-vault (spent-vault-updates rec) (up:update-seq u))
                  (and reserves
                       (some (lambda (in) (and (member (btx:txin-prev-hash in) rungs :test #'equalp)
                                               (= (btx:txin-prev-index in) vout)))
                             (btx:tx-inputs tx))
                       (spend-answered-p node (record-id-hex rec) tx (up:update-seq u) reserves)))))

(defun open-spend-challenge (node e)
  "Record the challenge of owed entry E's anchored spend on our own ledger (QuorumChallenge,
   cosigned as any update) and publish it (Kind 9111).  Returns the challenge update, or NIL when
   we hold no ledger of our own to record it on.  One whose quorum has begun first: only there is it cosigned."
  (let ((own (or (own-challenge-ledger node) (and (node-member-ledger-hex node) (find-record node (node-member-ledger-hex node))))))
    (when (and own (record-owned-p own))
      (let* ((tx (chain:parse-tx (node-chain node) (hex->bytes (getf e :tx))))
             (u (append-operation node own (list :type :quorum-challenge
                                                 :challenged-ledger-id (hex->bytes (getf e :id))
                                                 :challenged-txid (chain:tx-id (node-chain node) tx)
                                                 :challenged-anchor (chain:spend-anchor (node-chain node) tx)))))
        (bus:bus-publish (node-bus node) (w:spend-challenge-event (node-keypair node) (getf e :id) (bytes->hex (chain:tx-id (node-chain node) tx))
                                                                  (bytes->hex (chain:spend-anchor (node-chain node) tx)) (base64-encode (up:encode-update u))))
        u))))

(defun publish-cosigned-challenge (node data o)
  "DEP-06 §Spend challenge (decision 48): a member that cosigns a QuorumChallenge publishes it (Kind 9111) tagged
   with the spent ledger, when it signs: its operator could keep the final update off the relays, and a challenge
   only its cosigners saw is no challenge the spend's signers could answer.  Its `update` is DATA, the cosign_data we
   signed (DEP-04)."
  (ignore-errors
   (bus:bus-publish (node-bus node) (w:spend-challenge-event (node-keypair node) (bytes->hex (op:field o :challenged-ledger-id)) (bytes->hex (op:field o :challenged-txid))
                                                             (bytes->hex (op:field o :challenged-anchor)) (base64-encode data)))))

(defun own-challenge-ledger (node)
  "The ledger of our own whose quorum has begun and is not past its expiry, on which we record our challenges (and
   the only kind a record on counts for, being cosigned); NIL when we have none.  Past its expiry a quorum cosigns
   nothing: a judge that went on asking it began no window and had no verdict, ever (review 2026-12-24)."
  (flet ((ok (r) (let ((qb (and r (record-p r) (record-owned-p r) (not (record-fork-p r)) (record-latest r :quorum-begin))))
                   (and qb (< (height node) (op:field (op:update-op qb) :quorum-expiry)) r))))
    (or (ok (and (node-member-ledger-hex node) (find-record node (node-member-ledger-hex node))))
        (loop for r in (held-records node) thereis (ok r)))))

(defparameter *answer-again-seconds* 3600
  "A challenge repeated within this of our answer is not answered again with the same.")

(defun answer-challenge (node id-hex txid anchor updates-b64)
  "Publish UPDATES-B64 as our answer (Kind 9112) to a challenge of ID-HEX's spend TXID; NIL when we just
   have.  Anyone may repeat a challenge as often as it likes, and an answer to each buried the others of
   ours: a judge reads the newest of each signer's."
  (let ((key (cons (bytes->hex txid) (sort (copy-list updates-b64) #'string<))) (now (get-universal-time))
        (seen (node-answered-challenges node)))
    (when (> (hash-table-count seen) 4096) (clrhash seen))
    (unless (< (- now (gethash key seen 0)) *answer-again-seconds*)
      (bus:bus-publish (node-bus node) (w:challenge-answer-event (node-keypair node) id-hex (bytes->hex txid) (bytes->hex anchor) updates-b64))
      (setf (gethash key seen) now)
      t)))

(defun handle-spend-challenge (node event)
  "Kind 9111: a challenge of a spend of a vault we follow.  If we hold its answer (the QuorumBegin
   or QuorumRemoval that extends its anchor and names it), publish it (Kind 9112): anyone may
   answer, not only the accused.  The judge rebuilds the spend from it."
  (ignore-errors
   (let* ((c (w:parse-json (ev:event-content event)))
          (id (w:jget c "challenged_ledger_id"))
          (txid (hex->bytes (w:jget c "txid"))) (anchor (hex->bytes (w:jget c "anchor")))
          (rec (find-record node id)))
     (when rec
       (let ((answer (find-if (lambda (u) (let ((o (ignore-errors (op:update-op u))))
                                            (and o (equalp (up:update-prev-hash u) anchor)
                                                 (member txid (fr:rotation-rungs o) :test #'equalp))))
                              (append (record-updates-of rec :quorum-begin) (record-updates-of rec :quorum-removal)))))
         (when (and answer (answer-challenge node id txid anchor (list (base64-encode (up:encode-update answer)))))
           (log! node "answered the challenge of ~a's spend ~a: the record that makes it (seq ~a)"
                 (subseq id 0 8) (subseq (bytes->hex txid) 0 16) (up:update-seq answer))))))))


(defun handle-challenge-answer (node event &optional parties)
  "Kind 9112: keep the updates answering a challenge, for every later judgement of that ledger's
   spends, within the bounds of KEEP-NEWEST,
   by who published it.  (Updates were kept by who signed them: a stranger publishing an honest
   signer's own old ones pushed its answer out.)  PARTIES (LEDGER-PARTIES) adds to
   those our replica names."
  (ignore-errors
   (let* ((c (w:parse-json (ev:event-content event)))
          ;; one spelling of the ledger and of the spend, or the answer is filed where no judge looks and
          ;; every spelling has a bound of its own (CANONICAL-HEX-P)
          (id (let ((id (w:jget c "challenged_ledger_id"))) (and (canonical-hex-p id 32) id)))
          (parties (and (stringp id) (union parties (ledger-parties node id) :test #'string=))))
     (let* ((c c) (id (or id (return-from handle-challenge-answer nil)))
          (updates (loop for b in (coerce (or (w:jget c "updates") #()) 'list)
                         for u = (ignore-errors (up:decode-update (base64-decode b)))
                         when (and u (equalp (up:update-ledger-id u) (hex->bytes id)) (authentic-memo-p u)) collect (restored-in node id u))))
     (when updates
       (let* ((by (string-downcase (ev:event-pubkey event))) (hs (mapcar #'up:chain-hash updates))
              ;; what is heard again is the last heard
              (have (remove-if (lambda (e) (and (equal (car e) by) (member (up:chain-hash (cdr e)) hs :test #'equalp)))
                               (gethash id (node-spend-answers node)))))
         (dolist (u updates) (push (cons by u) have))
         (setf (gethash id (node-spend-answers node))
               (keep-newest have #'car *updates-per-publisher* *updates-per-publisher* parties))))))))


(defparameter *vault-spend-grace-blocks* 3
  "A rotation's QuorumBegin may reach us a block or two after the spend confirms, so a
   spend is judged only once it is this deep.")
(defparameter *vault-scan-depth* 30 "Blocks before our first scan to look back over.")

(defparameter *vault-spend-publish-blocks* 144
  "Blocks after a theft's block during which we keep (re)publishing its proofs: to targets a
   relay error hid, and to ledgers its signers start advertising later.")

(defun vault-watch-file (node) (and (node-data-dir node) (merge-pathnames "vault-watch.sexp" (node-data-dir node))))

(defun save-vault-watch (node)
  "Persist the scan height and every theft we still owe proofs for (write beside, rename)."
  (let ((f (vault-watch-file node)))
    (when f
      (ensure-directories-exist f)
      (let ((tmp (make-pathname :type "tmp" :defaults f))
            (plist (list :scanned (node-vault-scanned node) :marks (node-vault-scan-marks node)
                         :spends (loop for k being the hash-keys of (node-reported-vault-spend node) using (hash-value v)
                                       collect (cons k v)))))
        (with-open-file (out tmp :direction :output :if-exists :supersede)
          (with-standard-io-syntax (let ((*print-readably* nil)) (prin1 plist out))))
        (uiop:rename-file-overwriting-target tmp f)))))

(defun load-vault-watch (node)
  (let ((f (vault-watch-file node)))
    (when (and f (probe-file f))
      (let ((plist (ignore-errors (with-open-file (in f) (with-standard-io-syntax (read in))))))
        (when plist
          (setf (node-vault-scanned node) (getf plist :scanned) (node-vault-scan-marks node) (getf plist :marks))
          (dolist (e (getf plist :spends)) (setf (gethash (car e) (node-reported-vault-spend node)) (cdr e))))))))

(defparameter *vault-unread-blocks* 288
  "How far back the vault watch waits for a block its chain does not give: what a pruned node keeps.")

(defun vault-watch-targets (node)
  "((rec qb-seq txid vout) ...): for every base ledger we hold, the vault of each of its QuorumBegins: output
   VOUT of every rung (DEP-03 §Fee ladder, only one can confirm).  Every one, not the latest two: a vault the
   later QuorumBegins pass over still holds its money until it is spent, and the old quorum could take it
   unseen (review 2026-12-22).  And the vault of each of its QuorumRemovals (DEP-23 §5: a removal's move makes
   the vault of the keys left, which holds the ledger's money from then on): the watch read QuorumBegins alone,
   so after a removal it watched the vault the move had spent and not the one it made."
  (let ((out '()))
    (loop for rec in (held-records node)
          unless (record-fork-p rec)
            do (ignore-errors
                (dolist (u (append (record-updates-of rec :quorum-begin) (record-updates-of rec :quorum-removal)))
                  (let ((qb (op:update-op u)))
                    (dolist (txid (fr::rotation-rungs qb))
                      (push (list rec (up:update-seq u) txid (op:field qb :new-outpoint-vout)) out))))))
    out))

(defun vault-watch-waived-p ()
  "CLD_ALLOW_NO_VAULT_WATCH=1: a node with no chain backend may take a seat (test rigs and regtest only)."
  (equal (uiop:getenv "CLD_ALLOW_NO_VAULT_WATCH") "1"))

(defun bitcoind-chain-name (network)
  "What bitcoind's getblockchaininfo calls NETWORK's chain."
  (let ((n (string-downcase (princ-to-string network))))
    (cond ((member n '("mainnet" "bitcoin" "main") :test #'string=) "main")
          ((member n '("testnet" "testnet3" "test") :test #'string=) "test")
          (t n))))

(defun vault-backend-fault (node)
  "NIL when our chain backend answers so that we can watch a vault: it gives the tip's block hash, and its
   chain is our network's.  Else why not (review 2026-12-22: a CLD_BITCOIN_CLI that is set is no backend
   that answers: a wrong path, the wrong network or a bitcoind that is down took seats it could not watch)."
  (cond ((null (node-spender-fn node)) "no chain backend (CLD_BITCOIN_CLI)")
        ;; review 2026-12-22: an answer that names no chain is no pass: the network was never checked
        ((null (node-chain-state-fn node)) "the chain backend cannot say which chain it is on")
        (t (let ((state (handler-case (funcall (node-chain-state-fn node)) (error (e) e))))
             (cond ((typep state 'error) (format nil "the chain backend does not answer (~a)" state))
                   ((null state) "the chain backend does not answer")
                   ((not (stringp (getf state :chain))) "the chain backend does not say which chain it is on")
                   ((string/= (getf state :chain) (bitcoind-chain-name (node-network node)))
                    (format nil "the chain backend is on ~a, and we are on ~a" (getf state :chain) (node-network node)))
                   ((null (block-hash-hex-at node (height node)))
                    (format nil "the chain backend gives no hash for the tip, ~a" (height node))))))))

(defun seats-unwatched (node)
  "How many quorums seat us that our vault watch cannot watch now: the ledgers we replicate and do not own."
  (count-if (lambda (r) (and (not (record-fork-p r)) (not (record-owned-p r)))) (alexandria:hash-table-values (node-ledgers node))))

(defun vault-op-key (txid vout) (format nil "~a:~a" (bytes->hex txid) vout))

(defparameter *vault-readback-blocks* 500
  "Blocks one pass reads back for vaults first learned of, beside the live watch (review 2026-12-22: one cursor
   served both, and every vault newly learned of lowered it, so an upgraded node read years of blocks back
   before it judged a theft at the tip).")

(defparameter *vault-header-slack* 6 "DEP-02: how far below the chain's tip an update's signed height may lie.")

(defun vault-outpoint-check (node targets)
  "The watch's truth is the outpoint, not the scan (review 2026-12-22): a reorganisation deeper than the scan
   goes back, a chain shorter than the scan height, a backend that once answered an empty block, and a
   QuorumBegin that reached us after its vault's block was read all end the same way: the output is spent,
   and we hold no spend of it.
   A vault first learned of has its blocks read from its QuorumBegin's height (less DEP-02's slack): a new
   member, or one the QuorumBegin reached late, never saw it unspent, and may join after it was spent.
   Then per ledger, newest QuorumBegin first: a rung the chain gives is SEEN, at our tip and at its
   confirmation; one whose spend we read is settled, and the next QuorumBegin's vault existed from that
   spend's block if the spend is one of its rungs; a vault we saw and the chain no longer gives is spent
   unread.  The walk stops below a QuorumBegin only where its vault is the read spend of the one before (the
   rotation, authorised); a vault an operator funded otherwise leaves the one before it still to be asked
   about.  (values the lowest block to read again from, or NIL; the lowest a vault learned of this pass is read
   from, beside the live watch: :READBACK of the marks)."
  (let* ((chain (node-chain-fn node)) (tip (height node)) (marks (node-vault-scan-marks node))
         (settled (getf marks :settled)) (by (getf marks :spent-by)) (seen (getf marks :seen)) (known (getf marks :known))
         (ledgers (make-hash-table :test #'eq)) (back nil) (first nil) (now-seen '()) (tip-hash :unread) (learned '()))
    (flet ((from (h why op)
             ;; said when it moves the scan back (as DRIVE-VAULT-WATCH decides): a spend not yet *VAULT-SPEND-GRACE-BLOCKS*
             ;; deep is unread every time, and its block is still ahead of the scan
             (when (or (null (node-vault-scanned node)) (> (node-vault-scanned node) (1- h)))
               (log! node "VAULT WATCH: ~a ~a; reading the blocks from ~a again" op why h))
             (setf back (min (or back h) h)))
           (bound (e)
             ;; just above the tip we saw it unspent at, if that block is still the chain's; else from its
             ;; confirmation, if that one is; else further back than any reorganisation we wait for
             (destructuring-bind (op at at-hash conf conf-hash) e
               (declare (ignore op))
               (cond ((equal (block-hash-hex-at node at) at-hash) (1+ at))
                     ((and conf (equal (block-hash-hex-at node conf) conf-hash)) conf)
                     (t (max 0 (- (or conf at) *vault-unread-blocks*)))))))
      (loop for (rec seq txid vout) in targets
            for key = (vault-op-key txid vout)
            do (push (list key txid vout) (getf (gethash rec ledgers) seq))
               (unless (or (member key known :test #'string=) (member key learned :test #'string=))
                 (push key learned)
                 (let ((h (max 0 (- (or (ignore-errors (up:update-block-height (record-update-at rec seq))) 0) *vault-header-slack*))))
                   (setf first (min (or first h) h)))))
      (when chain
        (loop for qbs being the hash-values of ledgers
              do (let ((seqs (sort (loop for (seq) on qbs by #'cddr collect seq) #'>)))
                   (loop for (seq older) on seqs
                         for rungs = (getf qbs seq)
                         ;; the read spend of the vault before, where it is one of this vault's rungs: its rotation
                         for made = (let* ((before (and older (getf qbs older)))
                                           (r (find-if (lambda (r) (assoc (first r) settled :test #'string=)) before))
                                           (spender (and r (cdr (assoc (first r) by :test #'string=)))))
                                      (and spender (find spender rungs :key (lambda (x) (bytes->hex (second x))) :test #'string=) r))
                         do (let ((alive (loop for r in rungs
                                               ;; one ledger's unanswered question costs that ledger's look this pass, and is
                                               ;; never taken for "spent" or "unspent"
                                               for info = (handler-case (funcall chain (second r) (third r))
                                                            (error (e)
                                                              (log! node "VAULT WATCH: vault ~a was not read (~a); asked again next pass" (first r) e)
                                                              (return :unread)))
                                               when info return (cons r info))))
                              (when (eq alive :unread) (return))
                              (cond (alive
                                     (let* ((c (or (getf (cdr alive) :confirmations) 0)) (conf (and (plusp c) (- tip c -1))))
                                       (when (eq tip-hash :unread) (setf tip-hash (block-hash-hex-at node tip)))   ; once a pass
                                       (push (list (first (car alive)) tip tip-hash conf
                                                   ;; its confirmation's hash once, while that block stands
                                                   (let ((old (assoc (first (car alive)) seen :test #'string=)))
                                                     (if (and old (eql (fourth old) conf) (fifth old)) (fifth old) (and conf (block-hash-hex-at node conf)))))
                                             now-seen)))
                                    ((find-if (lambda (r) (assoc (first r) settled :test #'string=)) rungs))   ; read and judged
                                    (made (from (second (assoc (first made) settled :test #'string=))
                                                "was made by the read spend of the vault before, is spent, and no spend of it was read" (first (first rungs))))
                                    (t (let ((e (find-if (lambda (r) (assoc (first r) seen :test #'string=)) rungs)))
                                         (when e (from (bound (assoc (first e) seen :test #'string=)) "is spent, and no spend of it was read" (first e))))))
                              ;; below this one only if it is the read rotation of the one before
                              (when made (return))))))))
    (setf (getf (node-vault-scan-marks node) :seen)
          (append now-seen (remove-if (lambda (e) (or (assoc (first e) now-seen :test #'string=) (assoc (first e) settled :test #'string=))) seen))
          (getf (node-vault-scan-marks node) :known) (append learned known))
    (values back first)))

(defun spends-in-blocks (node from to outpoints tip)
  "(values spends hold blind): the spends of OUTPOINTS in blocks FROM..TO; the lowest of those blocks that was
   not read and that a chain at TIP should still give (all of them, when it does not give TIP's either); and the
   highest not read that a pruned one no longer does.  One such block stopped the scan for good."
  (flet ((scan (from to) (funcall (node-spender-fn node) from to outpoints)))
    (handler-case (scan from to)
      (error (e)
        (log! node "vault watch: blocks ~a..~a were not all read (~a)" from to e)   ; at once, not after the wait
        (if (handler-case (progn (scan tip tip) nil) (error () t))
            (values '() from nil)
            (let ((hold nil) (blind nil))
              (values (loop for h from from to to
                            append (handler-case (scan h h)
                                     (error () (if (> h (- tip *vault-unread-blocks*)) (unless hold (setf hold h)) (setf blind h)) '())))
                      hold blind)))))))

(defun block-hash-hex-at (node h)
  (let ((b (and (node-block-hash-fn node) (ignore-errors (funcall (node-block-hash-fn node) h)))))
    (and b (bytes->hex b))))

(defun recheck-vault-marks (node)
  "After a reorganisation the blocks below our scan height are other blocks, and a theft in them was never
   read (deposits-rust's recheck_marks).  The block we scanned last, and each block a spend of a vault was
   read from: one the chain no longer has moves the scan height below it (the first scan's depth below the
   mark).  A block the chain does not answer for changes nothing."
  (let* ((marks (node-vault-scan-marks node)) (back nil) (kept '()))
    (let ((at (getf marks :at)))
      (when at
        (let ((now (block-hash-hex-at node (car at))))
          (when (and now (string/= now (cdr at))) (setf back (max 0 (- (car at) *vault-scan-depth*)))))))
    (dolist (e (getf marks :settled))
      (destructuring-bind (op h . hash) e
        (let ((now (block-hash-hex-at node h)))
          (if (and now (string/= now hash))
              (setf back (min (or back (1- h)) (1- h)))
              (push (list* op h hash) kept)))))
    (when (and back (node-vault-scanned node) (> (node-vault-scanned node) back))
      (log! node "vault watch: the chain was reorganised below block ~a; reading from ~a again" (node-vault-scanned node) (1+ back))
      (setf (node-vault-scanned node) back))
    (setf (getf (node-vault-scan-marks node) :settled) (nreverse kept))))

(defun drive-vault-watch (node)
  "Scan the blocks that are now GRACE deep for spends of any vault outpoint we replicate.
   A spend its ledger's history does not account for becomes an owed theft record (keyed by
   ledger and spending txid, persisted) BEFORE the scan height moves past it; each pass then
   (re)publishes an UnauthorizedVaultSpend against each signer on each ledger that signer
   operates, until every target found has its proof and the publish window has passed.  A spend
   we could not judge holds the scan height below its block, so the next pass retries it."
  (unless (node-spender-fn node)
    ;; a node with no bitcoind reads no vault's spend: say so at start and once a day
    (let ((said (getf (node-vault-scan-marks node) :said-blind)) (now (get-universal-time)))
      (when (or (null said) (> (- now said) 86400))
        (setf (getf (node-vault-scan-marks node) :said-blind) now)
        (log! node "VAULT WATCH OFF: no chain backend (CLD_BITCOIN_CLI): no theft of a vault is seen but by another's proof~:[~;; seated in ~:*~a quorum~:p, which it cannot watch~]"
              (let ((k (count-if (lambda (r) (and (not (record-fork-p r)) (not (record-owned-p r)))) (alexandria:hash-table-values (node-ledgers node)))))
                (and (plusp k) k))))))
  ;; one that stops answering says so every pass: its seats are not watched, and it takes no new one
  (let ((why (and (node-spender-fn node) (vault-backend-fault node))))
    (when why
      (log! node "VAULT WATCH DOWN: ~a; ~a quorum~:p seating us not watched, no new seat or renewal until it answers"
            why (seats-unwatched node))))
  (when (node-spender-fn node)
    (recheck-vault-marks node)
    (multiple-value-bind (back first)
        (handler-case (vault-outpoint-check node (vault-watch-targets node))
          (error (e) (log! node "VAULT WATCH: the vaults' outputs were not read (~a)" e) nil))
      (when (and back (or (null (node-vault-scanned node)) (> (node-vault-scanned node) (1- back))))
        (setf (node-vault-scanned node) (1- back)))
      ;; a vault first learned of is read back from its QuorumBegin beside the live watch, never instead of it
      (let ((live (or (node-vault-scanned node) (max 0 (- (height node) *vault-spend-grace-blocks* *vault-scan-depth* 1))))
            (rb (getf (node-vault-scan-marks node) :readback)))
        (when (and first (<= first live))
          (setf rb (if rb (cons (min (car rb) first) (max (cdr rb) live)) (cons first live))
                (getf (node-vault-scan-marks node) :readback) rb)
          (log! node "VAULT WATCH: a vault we had not watched; reading blocks ~a..~a beside the live watch" (car rb) (cdr rb)))))
    (let* ((to (- (height node) *vault-spend-grace-blocks*))
           (from (or (and (node-vault-scanned node) (1+ (node-vault-scanned node))) (max 0 (- to *vault-scan-depth*))))
           (rb (getf (node-vault-scan-marks node) :readback))
           (watched (make-hash-table :test #'equalp)) (outpoints '()) (hold nil) (back-hold nil) (dirty nil))
      (when (or (>= to from) rb)
        ;; The current vault, and the one before it: a QuorumBegin is recorded before its
        ;; rotation confirms (DEP-03), so the old vault stays watched until it is spent by
        ;; that rotation (authorised) or by anything else (theft under the old quorum).
        (loop for (rec seq txid vout) in (vault-watch-targets node)
              do (push (cons rec seq) (gethash (cons txid vout) watched))
                 (pushnew (cons txid vout) outpoints :test #'equalp))
        (flet ((judge (spends)
                 ;; each spend judged, then settled; one not judged is not settled, and its block is read again:
                 ;; the lowest such block, or NIL
                 (let ((unjudged nil))
                   (dolist (spend spends unjudged)
                     (let ((judged t))
                       (dolist (w (gethash (cons (getf spend :txid) (getf spend :vout)) watched))
                         (destructuring-bind (rec . qb-seq) w
                           (handler-case (when (note-vault-spend node rec spend qb-seq) (setf dirty t))
                             (error (e)
                               (log! node "vault watch on ~a: ~a (retrying)" (subseq (record-id-hex rec) 0 8) e)
                               (setf judged nil)
                               (let ((h (getf spend :height))) (when h (setf unjudged (min (or unjudged h) h))))))))
                       (let ((b (getf spend :block-hash)) (h (getf spend :height)))
                         (when (and judged b h)
                           (let ((op (format nil "~a:~a" (bytes->hex (getf spend :txid)) (getf spend :vout))))
                             (setf (getf (node-vault-scan-marks node) :settled)
                                   (cons (list* op h (if (stringp b) b (bytes->hex b)))
                                         (remove op (getf (node-vault-scan-marks node) :settled) :key #'first :test #'string=))
                                   (getf (node-vault-scan-marks node) :spent-by)
                                   (cons (cons op (or (ignore-errors (bytes->hex (btx:tx-txid (btx:parse-tx (bw:make-reader (hex->bytes (getf spend :tx))))))) ""))
                                         (remove op (getf (node-vault-scan-marks node) :spent-by) :key #'car :test #'string=)))))))))))
          (when (>= to from)
            (let ((spends (multiple-value-bind (spends unread blind) (spends-in-blocks node from to outpoints (height node))
                            ;; what was found above a block not read is owed all the same
                            (when blind
                              (log! node "VAULT WATCH BLIND: block ~a cannot be read and is ~a below the tip; a theft in it goes unseen"
                                    blind (- (height node) blind)))
                            (if unread
                                (progn (await-verdict node "the spends of our vaults" (format nil "block ~a is not read" unread)) (setf hold unread))
                                (verdict-reached node "the spends of our vaults"))
                            spends)))
              (let ((h (judge spends))) (when h (setf hold (min (or hold h) h))))))
          ;; the read-back, *VAULT-READBACK-BLOCKS* a pass
          (when rb
            (let ((last (min (cdr rb) (+ (car rb) *vault-readback-blocks* -1))))
              (multiple-value-bind (spends unread blind) (spends-in-blocks node (car rb) last outpoints (height node))
                (when blind
                  (log! node "VAULT WATCH BLIND: block ~a, read back, cannot be read; a theft in it goes unseen" blind))
                (when unread (log! node "VAULT WATCH: block ~a, read back, is not read; asked again next pass" unread))
                (let ((h (judge spends)) (stop unread))
                  (when h (setf stop (min (or stop h) h)))
                  (setf back-hold (or stop (1+ last)))))
              (setf (getf (node-vault-scan-marks node) :readback)
                    (and (<= back-hold (cdr rb)) (cons back-hold (cdr rb))))))
          (when (>= to from)
            (setf (node-vault-scanned node) (if hold (min to (1- hold)) to))))
        ;; only what we still watch, and the block we stopped at
        (let ((ops (mapcar (lambda (o) (format nil "~a:~a" (bytes->hex (car o)) (cdr o))) outpoints))
              (at (block-hash-hex-at node (node-vault-scanned node))))
          (setf (getf (node-vault-scan-marks node) :settled)
                (remove-if-not (lambda (e) (member (first e) ops :test #'string=)) (getf (node-vault-scan-marks node) :settled))
                (getf (node-vault-scan-marks node) :spent-by)
                (remove-if-not (lambda (e) (member (car e) ops :test #'string=)) (getf (node-vault-scan-marks node) :spent-by))
                (getf (node-vault-scan-marks node) :seen)
                (remove-if-not (lambda (e) (member (first e) ops :test #'string=)) (getf (node-vault-scan-marks node) :seen))
                (getf (node-vault-scan-marks node) :known)
                (remove-if-not (lambda (k) (member k ops :test #'string=)) (getf (node-vault-scan-marks node) :known))
                (getf (node-vault-scan-marks node) :at) (and at (cons (node-vault-scanned node) at))))
        (setf dirty t))
      (when (stop-robbed-ledgers node) (setf dirty t))
      (when (publish-owed-vault-spends node) (setf dirty t))
      (when dirty (ignore-errors (save-vault-watch node))))))

;;; DEP-06 §Spend challenge, DEP-23 §4: a ledger whose vault was taken.  The T keys that took it could go on
;;; cosigning for an operator that knew nothing of it, and an honest operator and honest members went on with
;;; ordinary updates over a vault that holds nothing.  The watch's own verdict ends that: a spend it keeps as
;;; owed (*VAULT-SPEND-GRACE-BLOCKS* deep, not answered by any record, no signature of ours on it) stops its
;;; ledger here, as operator and as cosigner, for as long as the entry is unanswered and its block stands.

(defun robbing-spend (node id-hex)
  "The owed entry (NODE-REPORTED-VAULT-SPEND) that stops ledger ID-HEX, or NIL."
  (let ((table (node-reported-vault-spend node)))
    (sb-ext:with-locked-hash-table (table)
      (loop for e being the hash-values of table
            when (and (consp e) (getf e :stop) (not (getf e :answered)) (not (getf e :own)) (equal (getf e :id) id-hex))
              return e))))

(defun credit-due-height (node proof)
  "The height from which an update that leaves it out convicts, of the payment PROOF (an uncredited payment) says
   was left out, as its verifier counts it.  A lightning payment has none that its evidence states: that of the
   update it shows is taken.  Signals when our chain or our copy of the accused's ledger cannot say."
  (let* ((ev (getf proof :evidence)) (rec (or (base-record node (getf proof :ledger-id)) (error "the accused ledger is not held")))
         (seats (sort (append (record-updates-of rec :quorum-add-member) (record-updates-of rec :quorum-begin)) #'< :key #'up:update-seq)))
    (flet ((confirmed (txid vout)
             (let ((b (getf ev :confirmed-at-block-hash)))
               (values (fr::chain-payment (chain-outputs node) txid vout (if (stringp b) (hex->bytes b) b) most-positive-fixnum)))))
      (cond ((eq (getf proof :type) :uncredited-lightning-payment)
             (up:update-block-height (or (record-update-at rec (getf ev :proof-sequence)) (error "the update it shows is not held"))))
            ((fr:migration-proof-p proof)
             (let ((qb (op:update-op (up:decode-update (hex->bytes (getf ev :source-qb-update))))))
               (+ (confirmed (op:field qb :new-outpoint-txid) (op:field qb :migration-vout))
                  (fr::answer-window proof seats))))
            (t (+ (confirmed (hex->bytes (getf ev :txid)) (getf ev :vout))
                  (fr::credit-terms (fr::governing-service-response-blocks seats (getf ev :proof-sequence))
                                    (fr::address-deposit-depth (getf ev :funding-address)))))))))

(defun excused-while-stopped (node proof)
  "DEP-23 §4 \"A vault that was taken\": why PROOF is no ground of ours, or NIL.  The operator of a ledger whose
   vault was taken can record no credit on it, so what falls due there from the spend's block on is not owed.  We
   say so only where we hold that verdict ourselves; what was overdue before the theft is judged as before, and
   the proof's evidence verifies as it always did, here and for anyone.  Signals when we cannot tell."
  (when (member (getf proof :type) '(:uncredited-onchain-payment :uncredited-lightning-payment))
    (let ((e (robbing-spend node (getf proof :ledger-id))))
      (when (and e (getf e :height))
        (let ((due (credit-due-height node proof)))
          (when (>= due (getf e :height))
            (format nil "the credit fell due at block ~a, and ~a's vault was taken in block ~a: a stopped ledger owes nothing that falls due on it"
                    due (subseq (getf proof :ledger-id) 0 8) (getf e :height))))))))

(defun no-grounds-now (node proof)
  "Why we do not act on PROOF while its ledger is stopped (EXCUSED-WHILE-STOPPED), or NIL; could we not tell, that."
  (handler-case (excused-while-stopped node proof)
    (error (c) (format nil "whether its ledger's stop excuses it is not known: ~a" c))))

(defun robbed-refusal (node rec &optional op)
  "Why we sign OP (default: any ordinary update) neither on nor for REC, whose vault was taken; or NIL."
  (unless (and op (member (op:operation-type op) *robbed-ledger-takes*))
    (let ((e (robbing-spend node (record-id-hex rec))))
      (when e
        (format nil "the vault was spent by a transaction no record authorises (~a, block ~a): no ordinary update is signed on this ledger"
                (getf e :txid) (getf e :height))))))

(defun check-vault-not-robbed (node rec &optional op)
  (let ((why (robbed-refusal node rec op))) (when why (fail "~a" why))))

(defun spend-answer-now (node e tx)
  "Owed entry E's spend TX, judged now: (values answered sure).  SURE only when everything an answer could be
   found in was read whole and our chain view is in order; an unanchored spend has no answer to look for."
  (let ((*cut-read* nil) (id (getf e :id)))
    (cond ((chain-fault node) (values nil nil))
          ((null (chain:spend-anchor (node-chain node) tx)) (values nil t))
          (t (let* ((rec (find-record node id))
                    (reserves (and rec (fr:spent-vault (spent-vault-updates rec) (getf e :qb)))))
               (if (null reserves)
                   (values nil nil)
                   (let ((answer (move-rebuilt-p node id tx (getf e :qb) reserves
                                                 :prevouts (fr::parse-prevouts (getf e :prevouts)))))
                     (values (and answer t)
                             (and (not *cut-read*)
                                  (or answer (getf e :stop) (answers-readable-p node id (getf e :qb)))
                                  (not *cut-read*))))))))))

(defun forget-if-reorganised (node key e)
  "DEP-06: owed entry E's block was reorganised out.  Not a fault, and not proof: forget it and rescan from
   below it, so the spend is judged again where it confirms.  T if so.  A chain view that is not in order
   (a bitcoind syncing from nothing) has lost no block."
  (when (and (node-height-of-block node) (getf e :block-hash) (not (chain-fault node))
             (null (funcall (node-height-of-block node) (hex->bytes (getf e :block-hash)))))
    (remhash key (node-reported-vault-spend node))
    (when (getf e :height)
      (setf (node-vault-scanned node) (min (or (node-vault-scanned node) 0) (1- (getf e :height)))))
    (log! node "vault spend ~a: its block was reorganised out; re-checking" (subseq key 0 8))
    t))

(defun stop-robbed-ledgers (node)
  "Stop each one-vault ledger a spend we keep as owed took the vault of, before anything is published over it,
   and let it go on once the spend is answered (a record that reached us late) or its block is gone.  Judged
   until it stops, then once a block: a judgement that could not be made changes nothing.  T if anything
   changed; what changed is saved with the watch, so a restart keeps it."
  (let ((changed nil) (h (height node)) (table (node-reported-vault-spend node)))
    (loop for (key . e) in (sb-ext:with-locked-hash-table (table) (alexandria:hash-table-alist table))
          for rec = (and (consp e) (not (getf e :own)) (find-record node (getf e :id)))
          when (and rec (lg:one-vault-p (record-ledger rec)) (or (getf e :stop) (not (getf e :answered)))
                    (not (and (getf e :stop) (not (getf e :answered)) (eql (getf e :stop-judged) h))))
            do (handler-case
                   (if (forget-if-reorganised node key e)
                       (setf changed t)
                       (let* ((tx (chain:parse-tx (node-chain node) (hex->bytes (getf e :tx))))
                              (txid (txid-hex (chain:tx-id (node-chain node) tx))) (was (getf e :stop)))
                         (multiple-value-bind (answered sure) (if (getf e :answered) (values t t) (spend-answer-now node e tx))
                           (when sure
                             (setf (getf e :stop) (not answered) (getf e :stop-judged) h (getf e :txid) txid
                                   (gethash key table) e changed t)
                             (cond ((and was answered)
                                    (log! node "~a's vault was moved by a record after all (~a): its updates go on" (subseq (getf e :id) 0 8) (subseq txid 0 16)))
                                   ((not (or was answered))
                                    (log! node "VAULT TAKEN: ~a's vault was spent by ~a in block ~a, which no record of it authorises; no ordinary update is signed on it from here on"
                                          (subseq (getf e :id) 0 8) (subseq txid 0 16) (getf e :height))))))))
                 (error (c) (log! node "vault spend ~a: not judged for its ledger (~a); retrying" (subseq key 0 8) c))))
    changed))

(defun drive-migration-watch (node)
  "DEP-20 §8.3: for each ledger we hold whose latest rotation migrated deposits, note the block
   the migration output confirmed in (while it is still unspent), and once the receiver has signed
   an update its own service_response_blocks later without crediting every migrated entry,
   broadcast the UncreditedOnchainPayment proof against it."
  (loop for rec in (held-records node)
        unless (record-fork-p rec)
          do (let ((source (sort (append (record-updates-of rec :quorum-begin) (record-updates-of rec :dormancy-notice))
                                 #'< :key #'up:update-seq)))   ; what LATEST-MIGRATION reads; the full chain only for a proof
               (multiple-value-bind (qu nu qb) (fr:latest-migration source)
                 (let* ((key (and qu (format nil "~a:~a" (record-id-hex rec) (up:update-seq qu))))
                        (seen (and key (gethash key (node-migrations-watched node)))))
                   (when (and qu (not (eq seen :done)))
                     (handler-case
                         (let* ((txid (op:field qb :new-outpoint-txid)) (vout (op:field qb :migration-vout))
                                (conf (or seen
                                          (let ((info (and (node-chain-fn node) (funcall (node-chain-fn node) txid vout))))
                                            (when (and info (plusp (or (getf info :confirmations) 0)) (node-block-hash-fn node))
                                              (let* ((h (output-block-height node info))   ; not our cached tip: it is memoized
                                                     (b (and h (funcall (node-block-hash-fn node) h))))
                                                (when b (setf (gethash key (node-migrations-watched node)) (list :height h :hash b)))))))))
                           (when conf
                             (let* ((au (up:decode-update (op:field (op:decode-operation (up:update-message nu)) :dormancy-accept)))
                                    (rid (bytes->hex (up:update-ledger-id au)))
                                    (rrec (find-record node rid))
                                    (held (and rrec (not (record-fork-p rrec))))
                                    ;; the tips this verdict is a function of (a receiver we hold; from the relay: none)
                                    (tips (and held (list (tip rec) (tip rrec) (getf conf :height))))
                                    (memo (and tips (equal (gethash key (node-watch-memo node)) tips))))
                               (unless memo
                               (let* ((rhist (if held (record-chain rrec) (relay-chain node rid)))
                                      (proof (fr:uncredited-migration-proof (record-chain rec) rhist (getf conf :hash) (getf conf :height))))
                               (cond (proof
                                      (multiple-value-bind (ok why)
                                          (verify-proof-here node proof :history rhist)
                                        (let ((excuse (and ok (no-grounds-now node proof)))) (when excuse (setf ok nil why excuse)))
                                        (if ok
                                            (progn (log! node "UNCREDITED MIGRATION: ~a has not credited ~a's migration; proof broadcast"
                                                         (subseq rid 0 8) (subseq (record-id-hex rec) 0 8))
                                                   (setf (gethash key (node-migrations-watched node)) :done)
                                                   (broadcast-fraud node (fr:with-source-chain proof (record-chain rec))))
                                            (log! node "uncredited-migration proof against ~a not broadcast: ~a" (subseq rid 0 8) why))))
                                     ;; nothing late enough yet, or all credited: done only when all are
                                     ((and rhist (multiple-value-bind (q n qbo) (fr:latest-migration source)
                                                   (declare (ignore q n))
                                                   (fr::migration-credited-p qbo rhist (up:update-seq (car (last rhist)))
                                                                             (op:field qbo :new-outpoint-txid) (op:field qbo :migration-vout))))
                                      (setf (gethash key (node-migrations-watched node)) :done))
                                     (tips (setf (gethash key (node-watch-memo node)) tips))))))))
                       (error (e) (log! node "migration watch on ~a: ~a" (subseq (record-id-hex rec) 0 8) e)))))))))

(defun vault-spend-key (id-hex txid) (format nil "~a:~a" id-hex (txid-hex txid)))

(defun note-vault-spend (node rec spend &optional qb-seq)
  "DEP-06: judge SPEND of REC's vault (under the QuorumBegin at QB-SEQ, default the latest).
   Answered (a QuorumBegin or QuorumRemoval our copy follows rebuilds it): nothing.  Unanchored: an owed theft, proven at
   once.  Anchored and unanswered: an owed challenge, never a proof until it lapses.  T when newly
   recorded; signals (the scan retries) when we cannot read the relay."
  (let* ((id (record-id-hex rec))
         (tx (chain:parse-tx (node-chain node) (hex->bytes (getf spend :tx))))
         (key (vault-spend-key id (chain:tx-id (node-chain node) tx))))
    (unless (gethash key (node-reported-vault-spend node))
      (let* ((qb (or qb-seq (governing-quorum-begin-seq rec (lg:ledger-sequence (record-ledger rec)))))
             (probe (fr:make-unauthorized-vault-spend-proof (node-pubkey node) (hex->bytes id) (hex->bytes id) qb tx
                                                           (getf spend :prevouts) (getf spend :block-hash))))
        (multiple-value-bind (reserves rungs vvout operator ruleset) (fr:spent-vault (spent-vault-updates rec) qb)
          (declare (ignore operator))
          (multiple-value-bind (signers idx)
              (fr:vault-spend-signers tx (fr::parse-prevouts (getf (getf probe :evidence) :prevouts)) reserves rungs vvout)
            (declare (ignore idx))
            ;; DEP-18: a vault created under a ruleset without vault-spend proofs is never
            ;; proven against and opens no challenge (dormant: it can only excuse).
            (unless (lg:ruleset-rule-p ruleset :vault-spend-proofs) (setf signers nil))
            (when signers
              (let ((anchor (chain:spend-anchor (node-chain node) tx)))
                (cond ((move-rebuilt-p node id tx qb reserves :prevouts (getf spend :prevouts))
                       (log! node "vault watch: ~a's spend ~a is answered by its anchor (~a)" (subseq id 0 8)
                             (subseq (txid-hex (chain:tx-id (node-chain node) tx)) 0 16) (if (chain:spend-anchor (node-chain node) tx) "a record that rebuilds it" "-"))
                       nil)
                      ;; DEP-06 §Spend challenge: a spend our own key signed is one we rebuilt from a final
                      ;; record before we signed it.  A judgement of ours that finds it unanswered is our
                      ;; judge's fault: we challenge nothing and accuse nobody over it.  Kept, done, so
                      ;; that it is said once.
                      ((own-signature-p node signers)
                       (log-own-conduct node id tx)
                       (setf (gethash key (node-reported-vault-spend node))
                             (list :id id :qb qb :tx (getf spend :tx) :height (getf spend :height)
                                   :block-hash (bytes->hex (getf spend :block-hash))
                                   :prevouts (getf (getf probe :evidence) :prevouts)
                                   :form (if anchor :challenge :unanchored)
                                   :signers (mapcar #'bytes->hex signers) :published (list "self") :own t :done t))
                       t)
                      (t
                       (if anchor
                           (log! node "VAULT SPEND CHALLENGED: ~a's reserves were spent by ~a, anchored at ~a, and nothing we hold answers it; challenging (~a signers)"
                                 (subseq id 0 8) (subseq (txid-hex (chain:tx-id (node-chain node) tx)) 0 16) (subseq (bytes->hex anchor) 0 16) (length signers))
                           (log! node "VAULT SPEND: ~a's reserves were spent by ~a, which carries no anchor: theft on its face; ~a signers"
                                 (subseq id 0 8) (subseq (txid-hex (chain:tx-id (node-chain node) tx)) 0 16) (length signers)))
                       (setf (gethash key (node-reported-vault-spend node))
                             (list :id id :qb qb :tx (getf spend :tx) :height (getf spend :height)
                                   :block-hash (bytes->hex (getf spend :block-hash))
                                   :prevouts (getf (getf probe :evidence) :prevouts)
                                   :form (if anchor :challenge :unanchored)
                                   :signers (mapcar #'bytes->hex signers) :published '()))
                       t))))))))))

(defun own-signature-p (node signers)
  "Our own key is among SIGNERS (x-only keys, bytes or hex) of a vault spend."
  (let ((x (up:x-only (node-pubkey node))))
    (and (member x signers :test (lambda (a b) (equalp a (if (stringp b) (hex->bytes b) b)))) t)))

(defun own-signed-spend-p (node history gseq tx prevouts)
  "DEP-06 §Spend challenge, \"Why this cannot frame an honest signer\": our own key's signature
   verifies on TX's spend of the vault the record at GSEQ of HISTORY made (PREVOUTS as a proof
   carries them, \"sats:script\").  We sign a rung only for a final record that names it, and
   only as the byte-identical rebuild from our replica: such a spend has an answer, and we hold no
   proof over it true, against any of its signers."
  (ignore-errors
   (multiple-value-bind (reserves rungs vout) (fr:spent-vault history gseq)
     (and reserves
          (own-signature-p node (fr:vault-spend-signers tx (fr::parse-prevouts prevouts) reserves rungs vout))))))

(defun log-own-conduct (node id-hex tx)
  (log! node "VAULT SPEND JUDGEMENT DISAGREES WITH OUR OWN CONDUCT: ~a's spend ~a is one we signed, and our judge finds nothing that answers it; no challenge and no proof against anyone"
        (subseq id-hex 0 8) (subseq (txid-hex (chain:tx-id (node-chain node) tx)) 0 16)))

(defun challenge-heard (node e cu)
  "The height at which a relay first had CU, our challenge of owed entry E's spend, or NIL: nobody's silence
   counts before.  Remembered in E itself, which its owner holds too."
  (flet ((remember (key value) (unless (getf e key) (nconc e (list key value))) value))
    (cond ((getf e :heard-at))
          ((challenge-unheard-p node (getf e :id) (btx:tx-txid (btx:parse-tx (bw:make-reader (hex->bytes (getf e :tx))))))
           (remember :unheard t) nil)
          (t (remember :heard-at (if (getf e :unheard) (height node) (up:update-block-height cu)))))))

(defun lapsed-challenge (node e)
  "For owed challenge E: (values challenge-update lapse-block-hash new-challenge-hex), the first
   two once its window has passed (the caller then checks for an answer); NIL while open.  Opens
   the challenge first if it is not yet (third value: the update to remember)."
  (let* ((opened (unless (getf e :challenge)
                   (let ((u (ignore-errors (open-spend-challenge node e))))
                     (when u
                       (log! node "challenge of ~a's spend recorded on our ledger at seq ~a" (subseq (getf e :id) 0 8) (up:update-seq u))
                       (bytes->hex (up:encode-update u))))))
         (hex (or (getf e :challenge) opened))
         (cu (and hex (up:decode-update (hex->bytes hex)))))
    (if (null cu)
        (values nil nil opened)
        (let* ((rec (find-record node (getf e :id)))
               (w (fr:spend-window (if rec
                                       (append (record-updates-of rec :quorum-add-member) (record-updates-of rec :quorum-begin))
                                       (relay-chain node (getf e :id)))
                                   (getf e :qb)))
               (heard (challenge-heard node e cu))
               (end (+ (max (up:update-block-height cu) (or (getf e :height) 0) (or heard 0)) w))
               (hash (and heard (>= (height node) end) (node-block-hash-fn node) (funcall (node-block-hash-fn node) end))))
          (when heard
            (note-answer-by node (answer-key (getf e :id) (btx:parse-tx (bw:make-reader (hex->bytes (getf e :tx))))) end))
          (values (and hash cu) hash opened)))))

(defun seated-ledgers (node id-hex pubkey33)
  "DEP-19 §10: ((ledger id . key as seated) ...), the ledgers ID-HEX's own chain seated PUBKEY33 with, in either
   form of its key (its QuorumAddMembers' member_ledger_id).
   Every member holds them; no advertisement is needed (regtest 2026-12-22: a theft by a member whose
   ledger was never advertised was seen by every member and proven by none)."
  (let ((rec (find-record node id-hex)) (ids '()))
    (when rec
      (dolist (u (record-updates-of rec :quorum-add-member) ids)
        (let* ((o (op:update-op u)) (lid (op:field o :member-ledger-id)))
          (when (and (same-party-p (op:field o :quorum-member) pubkey33) (canonical-hex-p lid 32))
            (pushnew (cons lid (op:field o :quorum-member)) ids :key #'car :test #'string=)))))))

(defun publish-owed-vault-spends (node)
  "Publish every owed theft proof not yet published; T if anything changed.  An owed challenge
   is re-judged each pass: answered, it is done; lapsed, its proofs go out in the lapsed form."
  (let ((changed nil) (h (height node)))
    (loop for key being the hash-keys of (node-reported-vault-spend node) using (hash-value e)
          when (and (listp e) (not (getf e :done)))
            do (handler-case
                   (if (forget-if-reorganised node key e)
                       (setf changed t)
                   (let* ((tx (chain:parse-tx (node-chain node) (hex->bytes (getf e :tx))))
                          (prevouts (coerce (fr::parse-prevouts (getf e :prevouts)) 'list))
                          (bh (hex->bytes (getf e :block-hash))) (complete t)
                          (lapse nil) (cu nil))
                     ;; an entry kept before forms existed is judged by its anchor
                     (unless (getf e :form) (setf (getf e :form) (if (chain:spend-anchor (node-chain node) tx) :challenge :unanchored)))
                     (when (eq (getf e :form) :challenge)
                       (multiple-value-bind (c l opened) (let ((n (length e))) (multiple-value-prog1 (lapsed-challenge node e) (when (> (length e) n) (setf changed t))))
                         (setf cu c lapse l)
                         (when opened (setf (getf e :challenge) opened changed t)))
                       ;; DEP-06 "Verify before publishing": a lapse is judged afresh, over every
                       ;; answer the relays hold now (re-read, not only what our subscription delivered).
                       (let ((*cut-read* nil))
                       (when lapse (refresh-spend-answers node (getf e :id) :spend (bytes->hex (btx:tx-txid tx))))
                       (multiple-value-bind (reserves) (fr:spent-vault (let ((r (find-record node (getf e :id)))) (if r (spent-vault-updates r) '())) (getf e :qb))
                         (multiple-value-bind (answered unjudged)
                             (and reserves (ignore-errors (spend-answered-p node (getf e :id) tx (getf e :qb) reserves
                                                                            :prevouts (ignore-errors (fr::parse-prevouts (getf e :prevouts))))))
                           (cond (answered
                                  (log! node "the challenge of ~a's spend ~a is answered; nothing to prove" (subseq (getf e :id) 0 8)
                                        (subseq (txid-hex (chain:tx-id (node-chain node) tx)) 0 16))
                                  (setf (getf e :done) t (getf e :answered) t lapse nil changed t))
                                 ;; we could not look for an answer, or could not rebuild the move one
                                 ;; names (we do not hold the ledger that far): no verdict, judged again
                                 ;; later, and said so (AWAIT-VERDICT)
                                 ((and lapse unjudged)
                                  (await-verdict node (format nil "vault spend ~a" key) unjudged)
                                  (unless (getf e :unjudged-logged)
                                    (log! node "the challenge of ~a's spend ~a has lapsed, but we cannot judge its answers yet (~a): no verdict"
                                          (subseq (getf e :id) 0 8) (subseq (txid-hex (chain:tx-id (node-chain node) tx)) 0 16) unjudged)
                                    (setf (getf e :unjudged-logged) t changed t))
                                  (setf lapse nil)))))
                       ;; DEP-06: a lapse asserts that no answer exists, which only a judge that reads
                       ;; where answers go can say.  One that cannot reaches no verdict and judges again
                       ;; later; the entry stays owed.
                       ;; Nor can one whose reads were cut short (here or in the rebuild above).
                       (let ((waits (and lapse (unheard node (format nil "vault spend ~a" key)))))
                         (when waits
                           (await-verdict node (format nil "vault spend ~a" key) (format nil "its challenge has lapsed, but ~a" waits))
                           (setf lapse nil)))
                       (when (and lapse (or (not (answers-readable-p node (getf e :id) (getf e :qb))) *cut-read*))
                         (unless (getf e :unreadable-logged)
                           (log! node "the challenge of ~a's spend ~a has lapsed, but we cannot read where its answers go: no verdict"
                                 (subseq (getf e :id) 0 8) (subseq (txid-hex (chain:tx-id (node-chain node) tx)) 0 16))
                           (setf (getf e :unreadable-logged) t changed t))
                         (setf lapse nil))))
                     (when (and (chain-fault node) (or lapse (eq (getf e :form) :unanchored)))
                       (await-verdict node (format nil "vault spend ~a" key) (chain-fault node))
                       (setf lapse nil complete nil))
                     (when (or lapse (getf e :answered)) (verdict-reached node (format nil "vault spend ~a" key)))
                     ;; DEP-06: never a proof over a spend our own key signed, against any of its signers.
                     ;; We signed it as the rebuild of a final record, so a judgement that calls it theft
                     ;; is our judge's error, and the proofs it would send are ones we know to be false
                     ;; (signet rehearsal, 2026-12-30: three keys proved their two co-signers each over a
                     ;; rotation all of them had signed, and removals were recorded on those proofs).
                     (when (and (or (eq (getf e :form) :unanchored) lapse) (own-signature-p node (getf e :signers)))
                       (unless (member "self" (getf e :published) :test #'string=)
                         (log-own-conduct node (getf e :id) tx)
                         (push "self" (getf e :published)))
                       (setf lapse nil complete nil (getf e :own) t (getf e :done) t changed t))
                     (when (and (not (getf e :own)) (or (and (eq (getf e :form) :unanchored) (not (chain-fault node))) lapse))
                       (dolist (xh (getf e :signers))
                         (let ((x (hex->bytes xh)))
                          ;; Never a proof against our own key: we know our own signatures were not a
                          ;; theft, so a judgement that says so is our judge's error (signet soak,
                          ;; 2026-11-19: C's operator proved itself and its four co-signers over an
                          ;; honest rescue it had broadcast).  Said loudly; the others are judged on.
                          (if (equalp x (up:x-only (node-pubkey node)))
                              (unless (member "self" (getf e :published) :test #'string=)
                                (log! node "VAULT SPEND JUDGEMENT DISAGREES WITH OUR OWN CONDUCT: ~a's spend ~a is one we signed; no proof against ourselves"
                                      (subseq (getf e :id) 0 8) (subseq (txid-hex (chain:tx-id (node-chain node) tx)) 0 16))
                                (push "self" (getf e :published)) (setf changed t))
                           ;; x-only key; the operated ledgers are found by x, and the signer is named on each in
                           ;; the form that ledger has its key in: one proof for one signer and ledger, never one
                           ;; for each form (a proof in the other form is the same proof, DEP-06)
                           (let ((targeted nil))
                             (multiple-value-bind (targets ok forms) (ledgers-operated-by node (cat (octets 2) x) :strict t)
                               (unless ok (setf complete nil))
                               (loop for (id . key) in (seated-ledgers node (getf e :id) (cat (octets 2) x))
                                     do (pushnew id targets :test #'string=)
                                        ;; (a ledger we neither hold nor see advertised: the form it was seated in)
                                        (unless (assoc id forms :test #'string=) (push (cons id key) forms)))
                               (when targets (setf targeted t))
                               (dolist (target targets)
                                 (let* ((full (or (cdr (assoc target forms :test #'string=)) (cat (octets 2) x)))
                                        (pk (format nil "~a:~a" (bytes->hex full) target)))
                                   (unless (or (member pk (getf e :published) :test #'string=)
                                               (member (format nil "~a:~a" (bytes->hex (other-key-form full)) target) (getf e :published) :test #'string=))
                                     (log! node "vault spend: ~a signed it; ~a proof against its ledger ~a" (subseq xh 0 8)
                                           (if lapse "lapsed-challenge" "unanchored") (subseq target 0 8))
                                     (broadcast-fraud node (fr:make-unauthorized-vault-spend-proof
                                                            full (hex->bytes target) (hex->bytes (getf e :id)) (getf e :qb) tx prevouts bh
                                                            :challenge-update cu :lapse-block-hash lapse))
                                     (push pk (getf e :published))
                                     (setf changed t)))))
                           ;; owed, never done with nothing sent: said at every pass until a ledger is known
                           (unless targeted
                             (setf complete nil)
                             (log! node "VAULT SPEND UNPROVEN: ~a signed ~a's spend ~a, and no ledger of its is known (none advertised, none held, none seated by the vault's chain); kept owed"
                                   (subseq xh 0 8) (subseq (getf e :id) 0 8) (subseq (txid-hex (btx:tx-txid tx)) 0 16))))))))
                     (when (and complete (or (eq (getf e :form) :unanchored) lapse)
                                (> h (+ (or (getf e :height) 0) *vault-spend-publish-blocks*)))
                       (setf (getf e :done) t changed t))
                     (setf (gethash key (node-reported-vault-spend node)) e)))
                 (error (err) (log! node "vault spend ~a: publishing failed (~a); retrying" (subseq key 0 8) err))))
    changed))

(defparameter *vault-spend-verdict-ttl* 600
  "Seconds a spend's verdict is reused: long enough to absorb one theft's proof storm, short
   enough that a QuorumBegin or QuorumRemoval learned later changes the answer.")

;;; A lapsed challenge (DEP-06 §Spend challenge) says that nobody answered it.  That it was ever published only
;;; its challenger says, and it carries the date it was given: one signature by anybody, shown to nobody, had
;;; the signers of an honest rotation convicted and their vaults confiscated (2026-12-17).  So a judge counts the
;;; window from when the challenge was published as far as it knows: its own, or the one a proof carries, which
;;; it publishes itself the first time it finds nothing else wrong with that proof.
;;; A dereliction has no such window of the judge's: it is judged by what the accused's own signatures reach
;;; (DEP-23 §10, FR:VERIFY-DISPUTE-DERELICTION), never by a height someone else wrote.  A key that holds a lapsed
;;; proof enters it nowhere before its own window here has ended, so for such a proof its dereliction is counted
;;; from the end of that window (FR:DERELICTION-OPENS).

(defvar *standing-removal* nil
  "True while the proofs a final QuorumRemoval carries are judged (CHECK-REMOVAL-PROOFS, :STANDING): the removal
   has the signatures of its vault's keys, each of which signed after its own window on a lapsed proof had
   ended, and it is conforming whatever is published afterwards (DEP-23 §5).  A lapsed proof is then judged by
   its spend, its challenge and its lapse: no answer rebuts it, and no window of ours is waited for.")

(defun answer-by-file (node) (and (node-data-dir node) (merge-pathnames "answer-by.sexp" (node-data-dir node))))

(defvar *answer-by-lock* (bt:make-lock "answer-by"))

(defun answer-by (node)
  "FR:RESTS-ON-SILENCE -> the height until which the accused may answer, set once and kept; loaded from disk once.
   Only proofs that are otherwise valid have one."
  (or (node-answer-by node)
      (let ((f (answer-by-file node)) (h (make-hash-table :test #'equal :synchronized t)))
        (loop for (k until) in (and f (probe-file f) (ignore-errors (with-open-file (in f) (with-standard-io-syntax (let ((*read-eval* nil)) (read in))))))
              do (setf (gethash k h) until))
        (setf (node-answer-by node) h))))

(defun note-answer-by (node key until)
  "The height kept under KEY: UNTIL, unless there was one."
  (bt:with-lock-held (*answer-by-lock*)
    (let ((h (answer-by node)) (f (answer-by-file node)))
      (or (gethash key h)
          (progn (setf (gethash key h) until)
                 (when f
                   (ensure-directories-exist f)
                   (let ((tmp (make-pathname :type "tmp" :defaults f)))
                     (with-open-file (out tmp :direction :output :if-exists :supersede)
                       (with-standard-io-syntax (prin1 (loop for k being the hash-keys of h using (hash-value v) collect (list k v)) out)))
                     (uiop:rename-file-overwriting-target tmp f)))
                 until)))))

(defun answer-key (spent-id tx) (format nil "~(~a~):~a" spent-id (bytes->hex (btx:tx-txid tx))))

(defun answer-by-height (kept tip w)
  "The height until which a judge at TIP has no verdict on a lapsed proof that is otherwise valid, and whether it
   waits: KEPT is what it keeps for the spend, W the signers' window.  Vector answer_by.json."
  (let ((until (or kept (+ tip w)))) (values until (< tip until))))

(defun publish-what-is-to-be-answered (node proof)
  "Publish the challenge the lapsed PROOF carries."
  (let* ((ev (getf proof :evidence)) (tx (btx:parse-tx (bw:make-reader (hex->bytes (getf ev :spend-tx-hex))))))
    (bus:bus-publish (node-bus node) (w:spend-challenge-event (node-keypair node) (getf ev :spent-ledger-id) (bytes->hex (btx:tx-txid tx)) (bytes->hex (rot:anchor-of tx))
                                                              (base64-encode (hex->bytes (getf ev :challenge-update)))))))

(defun may-still-answer (node proof w)
  "The height until which the accused of PROOF, which rests on their silence (FR:RESTS-ON-SILENCE) and is
   otherwise valid here, may still answer, W blocks their window; NIL once it has passed.  It runs from our own
   challenge of the spend (PUBLISH-OWED-VAULT-SPENDS), else, the first time, from one we record now on a ledger of
   our own, cosigned (decision 45); a judge with no such ledger publishes the one PROOF carries, and counts
   from then."
  (let* ((key (fr:rests-on-silence proof)) (ev (getf proof :evidence))
         (until (or (gethash key (answer-by node))
                    (and (fr:lapsed-spend-p proof) (own-challenge-ledger node)
                         (let ((u (handler-case (open-spend-challenge node (list :tx (getf ev :spend-tx-hex) :id (getf ev :spent-ledger-id)))
                                    (error (e) (log! node "could not record the challenge a proof carries: ~a" e) nil))))
                           (if u
                               (let ((until (+ (up:update-block-height u) w)))
                                 (log! node "recorded a challenge of ~a's spend on our ledger at seq ~a: its signers may answer until ~a"
                                       (subseq (getf ev :spent-ledger-id) 0 8) (up:update-seq u) until)
                                 (note-answer-by node key until))
                               ;; not recorded: no window yet
                               (answer-by-height nil (height node) w))))
                    (let ((until (answer-by-height nil (height node) w)))
                      (handler-case
                          (progn (publish-what-is-to-be-answered node proof)
                                 (log! node "published what a ~(~a~) proof against ~a says it left unanswered: it may answer until ~a"
                                       (getf proof :type) (subseq (getf proof :accused) 0 8) until)
                                 (note-answer-by node key until))
                        ;; nobody was asked: no window has begun
                        (error (e) (log! node "could not publish what a proof says was left unanswered: ~a" e) until))))))
    (and (nth-value 1 (answer-by-height until (height node) w)) until)))

(defun %vault-spend-proof-verdict (node proof)
  "Whether the UnauthorizedVaultSpend PROOF verifies as a received proof does: (values ok why),
   third value :UNKNOWN when it cannot be judged yet, and a fourth, the height until which its signers may
   answer, when nothing else is in doubt.  Cached per proof for a while."
  (let* ((ev (getf proof :evidence)) (spent-id (getf ev :spent-ledger-id)))
    ;; The blocks are part of what is judged: a verdict on one block's claim is none on another's
    ;; (a copy naming a wrong block must not answer for the proof that names the right one).
    (let* ((key (list (ignore-errors (bytes->hex (up:x-only (hex->bytes (getf proof :accused))))) spent-id (getf ev :spend-tx-hex) (getf ev :governing-quorumbegin-seq)
                            (getf ev :challenge-update)
                            (bytes->hex (getf ev :spend-block-hash))
                            (and (getf ev :lapse-block-hash) (bytes->hex (getf ev :lapse-block-hash)))))
                 (lapsed (getf ev :challenge-update))
                 ;; a lapsed proof in a removal that is final: nothing of it rests on anyone's silence now
                 (standing (and lapsed *standing-removal*))
                 (hit (gethash key (node-vault-spend-verdicts node))))
            ;; A lapsed form is judged afresh every time: an answer, however late, rebuts it.
            (if (and hit (not lapsed) (< (- (get-universal-time) (first hit)) *vault-spend-verdict-ttl*))
                (values (second hit) (third hit))
                (let* ((srec (find-record node spent-id))
                       ;; The relay's are every signer's and unjudged: the spent vault, its operator and
                       ;; its quorum are read from the chain they prove (RELAY-CHAIN).  Read
                       ;; from the set, a stranger's LedgerOpen or DisputeAcquire under the id named
                       ;; another operator's vault (review 2026-12-16).
                       (relay (relay-chain node spent-id))
                       (history (if (and srec (not (record-fork-p srec))) (append (record-history srec) relay) relay))
                       (tx (ignore-errors (chain:parse-tx (node-chain node) (hex->bytes (getf ev :spend-tx-hex)))))
                       (gseq (getf ev :governing-quorumbegin-seq)))
                  ;; Who sat on it is read from its chain, not only from a replica of ours: judged without
                  ;; one we knew nobody to ask for by name, and the thief's 32 answers, or anyone's, kept
                  ;; us from ever saying that nobody had answered (recorded spend 3f0e3cf8, 2026-12-17).
                  (when (and lapsed (not standing)) (refresh-spend-answers node spent-id :parties (ledger-parties node spent-id history)
                                                                    :spend (and tx (bytes->hex (btx:tx-txid tx)))))
                  ;; A chain that stops short of the QuorumBegin the proof names says nothing of it: not
                  ;; "no such QuorumBegin", which refused a true proof for good wherever a relay withheld
                  ;; the spent ledger, and took the grounds of the disputes entered on it.
                  (unless (and gseq (some (lambda (u) (>= (up:update-seq u) gseq)) history))
                    (return-from %vault-spend-proof-verdict (values nil "the spent ledger is not held as far as the QuorumBegin the proof names" :unknown)))
                  (multiple-value-bind (ok why unknown)
                      (handler-case
                          (fr:verify-unauthorized-vault-spend
                           proof history (or (node-height-of-block node) (lambda (h) (declare (ignore h)) (height node)))
                           ;; DEP-06: a lapsed challenge is rebutted by any answer we can find, and is
                           ;; no verdict where we cannot read the places answers go
                           ;; ... at the height our own chain holds the spend at, never one the
                           ;; proof names.
                           ;; A spend our own key signed has an answer, whatever our judge finds now: we
                           ;; signed it as the rebuild of a final record (OWN-SIGNED-SPEND-P).
                           :answered-fn (lambda (txid anchor reserves spend-height)
                                          (declare (ignore txid anchor spend-height))
                                          (flet ((answered ()
                                                   (spend-answered-p node spent-id tx gseq reserves
                                                                     :prevouts (ignore-errors (fr::parse-prevouts (getf ev :prevouts))))))
                                            (if (own-signed-spend-p node history gseq tx (getf ev :prevouts))
                                                (or (ignore-errors (answered))
                                                    (progn (unless (gethash (getf ev :spend-tx-hex) (node-own-conduct-said node))
                                                             (setf (gethash (getf ev :spend-tx-hex) (node-own-conduct-said node)) t)
                                                             (log-own-conduct node spent-id tx))
                                                           t))
                                                (answered))))
                           :answers-readable (or (not lapsed) standing (answers-readable-p node spent-id gseq))
                           :standing standing
                           :output-in-block (chain-outputs node))
                        (error (e) (return-from %vault-spend-proof-verdict
                                     (values nil (format nil "not judged yet: ~a" e) :unknown))))
                    (let ((waits (and ok lapsed (not standing) (not *cut-read*) (unheard node (parked-name proof)))))
                      (when waits (return-from %vault-spend-proof-verdict (values nil (format nil "not judged yet: ~a" waits) :unknown))))
                    (if unknown
                        (values nil why :unknown)
                        (progn (unless (or *cut-read* standing) (setf (gethash key (node-vault-spend-verdicts node)) (list (get-universal-time) ok why)))
                               ;; that its challenge went unanswered is its challenger's word, at a date of its choosing
                               (let ((until (and ok lapsed (not standing) (not *cut-read*)
                                                 (may-still-answer node proof (fr:spend-window history gseq)))))
                                 (if until
                                     (values nil (format nil "no verdict: the spend's signers may answer until block ~a" until) :unknown until)
                                     (values ok why)))))))))))

(defun vault-spend-proof-verdict (node proof) (with-whole-reads (%vault-spend-proof-verdict node proof)))

(defun handle-vault-spend-fraud (node proof)
  "An UnauthorizedVaultSpend: it convicts every key that signed the spend (DEP-23 §10).  Verified,
   it is grounds on every ledger we serve that its accused operates (the seat is vacated for
   fraud) or whose vault seats a signer (the key is removed, §5 \"wherever it sits\").  Never on
   the spent ledger: its vault is gone, and no removal's move can be built from it."
  (let* ((ev (getf proof :evidence))
         (accused (hex->bytes (getf proof :accused)))
         (spent-id (getf ev :spent-ledger-id))
         (signers (fr:proof-accused-keys proof))
         (targets (loop for rec in (held-records node)
                        when (and (not (record-owned-p rec)) (not (record-fork-p rec))
                                  (not (string-equal (record-id-hex rec) spent-id))   ; the spent ledger, however the proof spells it
                                  (let ((l (record-ledger rec)))
                                    (or (same-party-p (lg:ledger-operator-key l) accused)
                                        (and (lg:one-vault-p l)
                                             (intersection signers (mapcar #'up:x-only (lg:vault-keys l)) :test #'equalp))))
                                  (serves-p node rec))
                          collect rec)))
    (when targets
      (multiple-value-bind (ok why unknown until) (vault-spend-proof-verdict node proof)
          (when (or until (not unknown)) (settle-parked-proof node proof))
          ;; only what was held itself ends the wait (DRIVE-ACCUSATIONS)
          (when (boundp '*held-verdict*) (setf *held-verdict* (cond (ok :stands) (unknown :unknown) (t :false))))
          (when until
            (hold-accusation node proof until)
            (log! node "vault-spend proof against ~a held: ~a" (subseq (getf proof :accused) 0 8) why)
            (return-from handle-vault-spend-fraud nil))
          (if (not ok)
              (unless (judge-later-p node proof why unknown)
                (log! node "vault-spend proof against ~a rejected: ~a" (subseq (getf proof :accused) 0 8) why))
              (dolist (rec targets)
                (log! node "contagion: ~a signed an unauthorised spend of ~a's vault; disputing its ledger ~a"
                      (subseq (getf proof :accused) 0 8) (subseq spent-id 0 8) (subseq (record-id-hex rec) 0 8))
                (enter-dispute node rec (lg:ledger-sequence (record-ledger rec)) :reason "unauthorized_vault_spend" :fraud-proof proof)))))))

(defun broadcast-fraud (node proof)
  (bus:bus-publish (node-bus node) (w:fraud-event (node-keypair node) (getf proof :ledger-id) (getf proof :accused) (fr:broadcast->json proof))))

(defun handle-fraud (node event)
  ;; ADVERSARY :ignore-fraud — a member that drops every fraud proof while it keeps
  ;; operating its own ledgers.  DEP-19 §6 makes that provable dereliction; the harness
  ;; redteam/attack-dereliction.sh drives it (docs/REDTEAM.md).
  (when (getf (node-adversary node) :ignore-fraud) (return-from handle-fraud nil))
  (let ((proof (fr:json->broadcast (w:parse-json (ev:event-content event))))
        (*received-broadcast* (ev:event-content event)))
    (dispatch-fraud node proof)))

(defun dispatch-fraud (node proof)
  (case (getf proof :type)
    (:non-conforming-cosignature (handle-cosigner-fraud node proof))
    (:unauthorized-vault-spend (handle-vault-spend-fraud node proof))
    (:dispute-dereliction (handle-dereliction-fraud node proof))
    (:vault-signature-refusal (handle-refusal-fraud node proof))
    (t (handle-operator-fraud node proof))))

;;; ---------------------------------------------------------------------------
;;; Proofs we cannot judge YET.  Regtest 1120-075609 (2026-11-20T08:02:51Z): the reference
;;; member ref7, 3 s behind ledger 7341c3d1 at seq 4, got four NonConformingUpdate proofs whose
;;; fault is at seq 9, refused each for good ("follows an update that is not in this ledger's
;;; history"), caught up milliseconds later and never judged them again: no dispute.  This
;;; daemon did the same ("fraud proof rejected" with the replica behind).  A member briefly
;;; behind must not lose its standing, and delivering a proof ahead of its updates must not be a
;;; way to silence one.  So a proof that fails while our replica of a ledger it rests on is
;;; behind (FR:PROOF-HISTORY-NEEDS) is parked while that ledger is caught up off the worker, and
;;; judged again once the replica gets there: at most *PARKED-PROOFS-PER-LEDGER* per accused ledger, each for
;;; *PARKED-PROOF-TTL* seconds, re-judged by the watch pass.

(defparameter *parked-proof-ttl* 3600)
(defparameter *parked-proofs-per-ledger* 32)

(defun replica-tip (node id)
  (let ((r (find-record node id))) (and r (record-p r) (lg:ledger-sequence (record-ledger r)))))

(defun proof-unmet-needs (node needs)
  "NEEDS our replicas have not reached.  A ledger we hold no replica of has met none of its needs
   (DEP-06 vector proof_history_needs.json, as the reference): such a proof is parked and expires
   unless we come to hold that ledger."
  (fr:unmet-history-needs needs (lambda (id) (replica-tip node id))))

(defun proof-need-tips (node needs) (mapcar (lambda (n) (or (replica-tip node (car n)) -1)) needs))

(defun proof-shortfall (node needs)
  (reduce #'max (mapcar (lambda (n) (max 0 (- (cdr n) (or (replica-tip node (car n)) 0)))) needs)
          :initial-value 0))

(defparameter *chain-rejudge-seconds* 60 "How often a proof that waits for our chain is judged again.")

(defun parked-proof-key (proof)
  "What tells two parked proofs apart: every term.  A proof's hash does not cover the signatures, the block or
   the proof update, so anyone can make a copy that is refused and has the hash of one that waits."
  (sha256 (sb-ext:string-to-octets (w:json (fr:proof->json proof)) :external-format :utf-8)))

(defun settle-parked-proof (node proof)
  "PROOF reached a verdict: it waits for nothing."
  (let* ((id (getf proof :ledger-id)) (set (gethash id (node-parked-proofs node))))
    (let* ((key (parked-proof-key proof)) (hash (fr:proof-hash proof)) (keep (remove key set :key (lambda (p) (getf p :key)) :test #'equalp)))
      ;; a copy of it may wait still, under the same name
      (unless (find hash keep :key (lambda (p) (getf p :hash)) :test #'equalp) (verdict-reached node (parked-name proof)))
      (when set
        (if keep (setf (gethash id (node-parked-proofs node)) keep) (remhash id (node-parked-proofs node)))))))

(defparameter *parked-proof-variants* 4 "At most this many copies of one proof wait, equal in what its hash covers.")

(defun park-proof (node proof needs &key (now (get-universal-time)) on-chain)
  "Park PROOF under its accused ledger, ON-CHAIN when it waits for our chain view and not for an
   update.  Returns :parked, :already-parked, :parked-displacing
   (the set was full and PROOF reaches less far than the one it displaced) or :full.  Proofs of one fault
   (FR:SAME-FAULT-KEY: one hash, or hashes that differ only by the parity form a key is named in) take
   one place together, a few of them (*PARKED-PROOF-VARIANTS*), and leave it together: anybody can make any
   number of copies of a proof, so a copy puts nothing out, its own kind or another."
  (let* ((id (getf proof :ledger-id)) (key (parked-proof-key proof)) (hash (fr:proof-hash proof))
         (fault (or (ignore-errors (fr:same-fault-key proof)) hash))
         (set (gethash id (node-parked-proofs node)))     ; expired ones too: REJUDGE-PARKED-PROOFS drops them
         (kinds (remove-duplicates (mapcar (lambda (p) (getf p :fault)) set) :test #'equalp))
         (entry (list :key key :hash hash :fault fault :proof proof :content *received-broadcast* :needs needs :at now :on-chain on-chain :judged now
                      :tips (proof-need-tips node needs))))
    (labels ((done (set outcome) (setf (gethash id (node-parked-proofs node)) set) outcome)
             (kin (h) (remove h set :key (lambda (p) (getf p :fault)) :test-not #'equalp))
             ;; by the copy that reaches least far, or a copy that reaches further would put the kind out
             (reach (h) (reduce #'min (kin h) :key (lambda (p) (proof-shortfall node (getf p :needs))))))
      (cond ((not (canonical-hex-p id 32)) :full)   ; no ledger's id: no verifier accepts it, and it waits nowhere
            ((find key set :key (lambda (p) (getf p :key)) :test #'equalp) :already-parked)
            ((kin fault) (if (< (length (kin fault)) *parked-proof-variants*) (done (cons entry set) :parked) :full))
            ((< (length kinds) *parked-proofs-per-ledger*) (done (cons entry set) :parked))
            (t (let ((worst (reduce (lambda (a b) (if (>= (reach a) (reach b)) a b)) kinds)))
                 (if (> (reach worst) (proof-shortfall node needs))
                     (done (cons entry (set-difference set (kin worst) :test #'eq)) :parked-displacing)
                     :full)))))))

(defun relay-blind-p (node id-hex)
  "FAULT :blind-relay (a ledger id prefix, redteam): true when NODE must read none of ID-HEX's updates
   on the relays, only its replica and published answers (redteam/check-rotation-lag.sh).  Every relay read of a ledger's updates asks this."
  (let ((p (getf (node-adversary node) :blind-relay)))
    (and (stringp p) (>= (length id-hex) (length p)) (string-equal p (subseq id-hex 0 (length p))))))

(defun judge-later-p (node proof why &optional unknown)
  "PROOF failed verification for WHY.  When our replica of a ledger it rests on is behind, park
   it and start a catch-up of that ledger (KICK-PROOF-CATCH-UP): true, and the caller reports no
   rejection.  UNKNOWN: our chain could not say (DEP-06 §The payment), so it is parked too, and
   judged again every *CHAIN-REJUDGE-SECONDS*.  NIL otherwise (the proof is invalid).  Nothing here waits on a relay:
   fraud proofs are handled on the main worker, which also answers consent requests, and a
   catch-up is a 5 s fetch per 200-sequence window for as many windows as the replica is behind."
  (let* ((needs (fr:proof-history-needs proof)) (unmet (proof-unmet-needs node needs)))
    (when (or unknown unmet) (await-verdict node (parked-name proof) why))
    (when (and unknown (null unmet))
      (log! node "fraud proof ~a on ~a not judgeable yet (~a); ~(~a~)" (getf proof :type) (subseq (getf proof :ledger-id) 0 8) why
            (park-proof node proof needs :on-chain t))
      (return-from judge-later-p t))
    (when (eq (fr:proof-verdict needs (lambda (id) (replica-tip node id)) nil) :park)
      (let ((n (first unmet)) (id (getf proof :ledger-id)))
        (log! node "fraud proof ~a on ~a not judgeable yet (~a): it needs seq ~a of ~a, our replica is at ~a; ~(~a~), catching up"
              (getf proof :type) (subseq id 0 8) why (cdr n) (subseq (car n) 0 8)
              (replica-tip node (car n)) (park-proof node proof needs)))
      (dolist (n unmet)
        (cond ((not (find-record node (car n))))
              ;; Blind to that ledger on the relays (redteam :blind-relay): parked, never fetched.
              ;; regtest 1120-112248: a catch-up that ignored the switch let a blind judge read the
              ;; dispute it is there to miss.
              ((relay-blind-p node (car n))
               (log! node "not catching up ~a for a parked proof: blind to it on the relays" (subseq (car n) 0 8)))
              (t (kick-proof-catch-up node (car n) (cdr n)))))
      t)))

(defun kick-proof-catch-up (node id seq)
  "Catch our replica of ID up to SEQ on a lane of its own (one per ledger at a time; OWN:MAKE-LANE),
   not on the handler's, then have the parked proofs judged again: on the main worker when the node
   runs one, else on that lane.  Returns the lane, or NIL when one is already running for ID, or
   when we are blind to ID on the relays (RELAY-BLIND-P)."
  (let ((running (gethash id (node-proof-catch-ups node))))
    (unless (or (own:lane-live-p running) (relay-blind-p node id))
      (let ((lane (own:make-lane :name "cld-proof-catch-up" :close-when-empty t)))
        (own:lane-push lane
                       (lambda ()
                         (unwind-protect
                              (let ((r (find-record node id)))
                                (when r (ignore-errors (catch-up-to node r seq)))
                                (if (node-worker node)
                                    (enqueue node (lambda () (rejudge-parked-proofs node)))
                                    (ignore-errors (rejudge-parked-proofs node))))
                           (remhash id (node-proof-catch-ups node)))))
        (setf (gethash id (node-proof-catch-ups node)) lane)))))


(defun stop-node-work (node)
  "Close the lanes a node started for itself (its proof catch-ups): STOP-NODE."
  (loop for lane being the hash-values of (node-proof-catch-ups node) do (own:lane-close lane))
  (clrhash (node-proof-catch-ups node)))
(defun parked-name (proof)
  (format nil "fraud proof ~a (~(~a~)) against ~a" (subseq (bytes->hex (fr:proof-hash proof)) 0 16) (getf proof :type) (subseq (getf proof :ledger-id) 0 8)))

(defun rejudge-parked-proofs (node &optional (now (get-universal-time)))
  "Drop expired parked proofs and judge again every one whose needs our replicas now meet, or
   whose replicas have advanced since it was last judged: the needs are an upper bound (a fault
   that SKIPS, signed at T+2 onto T, needs T, not T+1).  An advanced one stays parked, so its
   expiry runs from when it was first parked.  Returns how many were judged."
  (let ((ready '()) (expired 0))
    (loop for id in (loop for k being the hash-keys of (node-parked-proofs node) collect k)
          do (let ((keep '()))
               (dolist (p (gethash id (node-parked-proofs node)))
                 (let ((tips (proof-need-tips node (getf p :needs))))
                   (cond ((>= (- now (getf p :at)) *parked-proof-ttl*)
                          (verdict-reached node (parked-name (getf p :proof)))
                          ;; while our chain cannot say it is not the proof that is late
                          (if (and (getf p :on-chain) (or (chain-fault node) (awaits-a-relay-p node)))
                              (push p keep)
                              (progn (log! node "dropping ~a: what it waits for did not come" (parked-name (getf p :proof))) (incf expired))))
                         ((getf p :on-chain)
                          (when (>= (- now (getf p :judged)) *chain-rejudge-seconds*) (setf (getf p :judged) now) (push p ready))
                          (push p keep))
                         ((null (proof-unmet-needs node (getf p :needs))) (push p ready))
                         ((some #'> tips (getf p :tips))
                          (setf (getf p :tips) tips) (push p ready) (push p keep))
                         (t (push p keep)))))
               (if keep (setf (gethash id (node-parked-proofs node)) (nreverse keep))
                   (remhash id (node-parked-proofs node)))))
    (when (plusp expired)
      (log! node "dropped ~a parked fraud proof(s) unjudged: what they wait for did not come in ~a s" expired *parked-proof-ttl*))
    (dolist (p ready (length ready))
      (log! node "judging parked fraud proof ~a on ~a again"
            (getf (getf p :proof) :type) (subseq (getf (getf p :proof) :ledger-id) 0 8))
      (let ((*received-broadcast* (getf p :content)))
        (ignore-errors (dispatch-fraud node (getf p :proof)))))))


(defun handle-operator-fraud (node proof)
  (let* ((proof proof)
         (id (getf proof :ledger-id))
         (rec (find-record node id)))
    ;; DEP-06 §Enter: a proof against us, or on a ledger we operate, is never ours to act on.
    (when (and rec (self-dispute-refusal (node-pubkey node) (ignore-errors (hex->bytes (getf proof :accused)))
                                         (let ((l (record-ledger rec))) (and l (lg:ledger-operator-key l)))))
      (when (and (record-owned-p rec) (not (record-fork-p rec)) (fr:migration-proof-p proof) (verify-proof-here node proof :history (reverse (record-history rec))))
        (answer-accusation node rec proof))
      (return-from handle-operator-fraud nil))
    ;; DEP-06 Entering a dispute: a type that needs an embedding is entered only on a verified one.
    ;; We verify none (and have no lightning verifier), so we decline every such proof.
    (when (and rec (fr:requires-embedding-p (getf proof :type)))
      (log! node "fraud proof ~a on ~a: needs an embedding we do not verify; not disputing"
            (getf proof :type) (subseq id 0 8))
      (return-from handle-operator-fraud nil))
    (when (and rec (not (record-owned-p rec))
               (serves-p node rec)
               ;; an expiry our own watch enters on, once the wait is over and our copy is judged
               ;; (LAPSE-CALL): anyone can publish this proof (DEP-05 "A replica that is behind")
               (not (eq (getf proof :type) :quorum-expired)))
      (multiple-value-bind (ok why unknown)
          (apply #'verify-proof-here node proof (proof-history-args node rec proof))
        ;; true, and no ground of ours while the ledger is stopped: judged again later, as the stop may lift
        (let ((excuse (and ok (no-grounds-now node proof))))
          (when excuse (setf ok nil why excuse unknown :unknown)))
        (unless unknown (settle-parked-proof node proof))
        (when (fr:migration-proof-p proof)
          (cond ((and ok (< (height node) (getf (note-accusation node rec proof) :until)))
                 (log! node "an uncredited migration on ~a, verified: the accused has until ~a to credit it" (subseq id 0 8)
                       (getf (note-accusation node rec proof) :until))
                 (return-from handle-operator-fraud nil))
                ;; only what was held itself ends the wait, and not whatever comes with its hash
                ((boundp '*held-verdict*) (setf *held-verdict* (cond (ok :stands) (unknown :unknown) (t :false))))))
        (if ok
            (progn
              (log! node "fraud proof ~a on ~a verified" (getf proof :type) (subseq id 0 8))
              ;; Contagion follows the verified fault, whoever saw it first: a member that learns
              ;; of the fault from another's proof holds the same update and other ledgers.
              (when (eq (getf proof :type) :non-conforming-update)
                (let ((fault (ignore-errors (up:decode-update (hex->bytes (getf (getf proof :evidence) :fault-update-hex))))))
                  (when fault (broadcast-cosigner-contagion node rec fault))))
              (enter-dispute node rec (lg:ledger-sequence (record-ledger rec))
                             :reason (substitute #\_ #\- (string-downcase (symbol-name (getf proof :type))))
                             :fraud-proof proof))
            (unless (judge-later-p node proof why unknown)
              (park-unbound-proof node rec proof)
              (log! node "fraud proof rejected: ~a" why)))))))

;;; ---------------------------------------------------------------------------
;;; Persistence: the fixture format — a JSON array of base64 updates, oldest first.

(defun record-file-name (rec)
  (if (record-fork-p rec)
      (format nil "ledger_~a_fork_~a.json" (subseq (record-id-hex rec) 0 16) (subseq (bytes->hex (record-fork-operator rec)) 0 16))
      (format nil "ledger_~a.json" (subseq (record-id-hex rec) 0 16))))

;;; Verified checkpoints on disk: ckpt_<id16>.sexp holds the newest one, so a restart loads it and
;;; replays forward instead of from genesis.  Its digest guards against a damaged file, and the
;;; update it was taken at must be the one in the ledger file (same chain hash), or it is ignored.

(defun checkpoint-path (node rec)
  (merge-pathnames (format nil "ckpt_~a.sexp" (subseq (record-id-hex rec) 0 16)) (node-data-dir node)))

(defun drain-checkpoint-events (node rec)
  (loop for m = (sb-ext:atomic-pop (record-ckpt-events rec)) while m do (log! node "~a" m)))

(defun persist-checkpoint (node rec)
  "Write REC's newest checkpoint if it is newer than the one on disk (base records only)."
  (let ((cp (first (record-checkpoints rec))))
    (when (and cp (node-data-dir node) (not (record-fork-p rec)) (not (record-fork-base rec))
               (> (car cp) (record-ckpt-persisted rec)))
      (setf (record-ckpt-path rec) (checkpoint-path node rec))
      (persist-checkpoint-state rec (car cp) (lambda () (lg:encode-state (cdr cp)))))))

(defun read-checkpoint (path)
  "(values seq chain-hash-hex ledger) from a checkpoint file, or NIL if absent or damaged."
  (handler-case
      (when (probe-file path)
        (let ((f (with-open-file (in path :external-format :utf-8)
                   (with-standard-io-syntax (let ((*read-eval* nil)) (read in))))))
          (when (string= (getf f :digest) (bytes->hex (sha256 (sb-ext:string-to-octets (getf f :state) :external-format :utf-8))))
            (values (getf f :seq) (getf f :chain-hash) (lg:decode-state (getf f :state))))))
    (error () nil)))

(defun newest-update-on-file (path)
  "The last entry of the ledger file PATH that decodes, or NIL: read back from its end."
  (with-open-file (in path :external-format :latin-1)
    (let ((len (file-length in)))
      (loop for tail = (* 4 1024 1024) then (* 8 tail)
            do (let* ((from (max 0 (- len tail))) (buf (make-string (- len from) :element-type 'base-char)))
                 (file-position in from)
                 (read-sequence buf in)
                 (loop with end = (length buf)
                       for nl = (position #\Newline buf :end end :from-end t)
                       do (let ((u (and (or nl (zerop from)) (ignore-errors (%line-update (subseq buf (if nl (1+ nl) 0) end))))))
                            (when u (return-from newest-update-on-file u)))
                          (if nl (setf end nl) (return)))
                 (when (zerop from) (return nil)))))))

(defun keep-if-shortened (node path seq)
  "PATH, a ledger's file, is about to be replaced by one that ends at SEQ.  When it holds updates past
   SEQ it is kept in superseded/ first, whatever the reason: a load that stopped at one damaged entry
   rewrote the file without the good ones behind it.  An error when it cannot be kept: it stays."
  (let ((u (and (probe-file path) (newest-update-on-file path))))
    (when (and u (> (up:update-seq u) seq))
      (let ((kept (merge-pathnames (format nil "~a.kept-~a-~a" (file-namestring path) (up:update-seq u)
                                           (subseq (bytes->hex (up:chain-hash u)) 0 16))
                                   (superseded-dir node))))
        (log! node "WARNING ~a holds updates to seq ~a and is being rewritten to end at ~a: the old file is kept as ~a"
              (file-namestring path) (up:update-seq u) seq (namestring kept))
        (ensure-directories-exist kept)
        ;; a link: the rename then replaces only the name
        (unless (probe-file kept) (sb-posix:link (namestring path) (namestring kept)))
        kept))))

(defun save-record (node rec)
  "Persist the history as a JSON array of base64 updates, one per line (a fork: only the
   updates after its fork point; LOAD-RECORD takes the rest from the base).  The
   common case — one new update on a file we wrote — APPENDS inside the closing
   bracket; rewriting the whole file per update was O(sequence) and at seq 1800
   (a 5.7 MB file, six updates a second across the ledgers a node replicates)
   it pegged a core in base64 alone."
  (when (and *deferred-saves* (not (member rec (car *deferred-saves*))))
    (push rec (car *deferred-saves*)))
  (when (and (node-data-dir node) (not *deferred-saves*))
    (ensure-directories-exist (node-data-dir node))
    (unless (record-ladder-dir rec) (discover-ladder rec (node-data-dir node)))
    (let* ((path (merge-pathnames (record-file-name rec) (node-data-dir node)))
           (n (- (record-count rec) (record-file-base rec)))   ; entries the file should hold
           (p (record-persisted rec))
           ;; the file holds the first P of the N entries, and ends in the closing bracket: append
           ;; the rest (a catch-up's batch as well as one update; a 1 GB file was rewritten whole
           ;; for every deferred batch)
           (appendable (and (plusp p) (>= n p) (probe-file path)
                            (with-open-file (in path :external-format :latin-1)
                              (and (> (file-length in) 2)
                                   (progn (file-position in (- (file-length in) 2))
                                          (and (char= (read-char in) #\]) (char= (read-char in) #\Newline))))))))
      (if appendable
          (when (> n p)
            (let ((new (reverse (subseq (record-hot rec) 0 (- n p))))
                  (offs (let ((o (record-line-offsets rec))) (and o (= (length o) p) o))))
              (unless offs (setf (record-line-offsets rec) nil))   ; out of step with the file: unknown
              (with-open-file (out path :direction :output :if-exists :overwrite :external-format :latin-1)
                (file-position out (- (file-length out) 2))
                (dolist (u new)
                  (format out ",~%")
                  (when offs (vector-push-extend (file-position out) offs))
                  (format out "~s" (base64-encode (up:encode-update u))))
                (format out "]~%")
                (when *durable* (fsync-stream out)))))
          ;; Whole file: write beside it and rename.  SBCL DELETES a :supersede
          ;; target when the write is aborted — and a node killed mid-write (or
          ;; an error inside FORMAT) aborts it: that is how replicas vanished.
          (let ((tmp (make-pathname :type "tmp" :defaults path))
                (offs (make-array (max n 16) :element-type '(unsigned-byte 64) :adjustable t :fill-pointer 0)))
            (with-open-file (out tmp :direction :output :if-exists :supersede :external-format :latin-1)
              ;; A fork's file holds its own updates only; its base's file holds the rest.  (A
              ;; compacted record's history is read back from the old file before it is replaced.)
              (write-char #\[ out)
              (loop for u in (reverse (subseq (record-history rec) 0 n)) for i from 0
                    do (when (plusp i) (format out ",~%") (vector-push-extend (file-position out) offs))
                       (when (zerop i) (vector-push-extend 0 offs))
                       (format out "~s" (base64-encode (up:encode-update u))))
              (format out "]~%")
              ;; what replaces a ledger's file is on the disk before it does
              (when (or *durable* (probe-file path)) (fsync-stream out)))
            (keep-if-shortened node path (lg:ledger-sequence (record-ledger rec)))
            (uiop:rename-file-overwriting-target tmp path)
            (setf (record-line-offsets rec) offs)
            (when (record-cold rec) (setf (cold-path (record-cold rec)) path))
            (when *durable* (fsync-dir (node-data-dir node)))))
      (setf (record-persisted rec) n)
      (compact-record rec path)
      (persist-checkpoint node rec)))
  (drain-checkpoint-events node rec))

(defparameter *load-chunk-bytes* (* 32 1024 1024)
  "LOAD-RECORD reads a ledger file in pieces of about this size, one thread each.")
(defparameter *load-max-threads-per-file* 8
  "Measured on a 937 MB file (765k entries): decoding every entry, chain hash included, 46 s on one
   thread, 18 s on 4, 17 s on 8 (the collector, not the cores, is what more threads wait on);
   decoding only (the entries a bounded history leaves on disk) 23 s, 6 s, 3 s.")

(defun %b64-octets (buf start end)
  "Base64 BUF[START, END) (octets), decoded."
  (declare (type (simple-array (unsigned-byte 8) (*)) buf) (fixnum start end) (optimize speed (safety 1)))
  (let* ((out (make-array (* 3 (ceiling (- end start) 4)) :element-type '(unsigned-byte 8)))
         (table cl-deposits.util::+b64-values+) (bits 0) (nbits 0) (j 0))
    (declare (fixnum nbits j) (type (unsigned-byte 32) bits) (type (simple-array (signed-byte 8) (128)) table)
             (type (simple-array (unsigned-byte 8) (*)) out))
    (loop for i of-type fixnum from start below end
          do (let* ((code (aref buf i)) (v (if (< code 128) (aref table code) -1)))
               (cond ((>= v 0)
                      (setf bits (logior (logand (ash bits 6) #xffffff) v)) (incf nbits 6)
                      (when (>= nbits 8) (decf nbits 8) (setf (aref out j) (ldb (byte 8 nbits) bits)) (incf j)))
                     ((= code 61))      ; padding: our own files' lines, written by BASE64-ENCODE
                     (t (error "bad base64 byte ~a" code)))))
    (if (= j (length out)) out (subseq out 0 j))))

(defun %map-file-lines (path from end fn &key skip-first)
  "Call FN with (buf line-start line-end file-offset) for each line of PATH (bytes; LINE-END excludes
   the newline) that starts in [FROM, END), reading in blocks.  SKIP-FIRST: the line at FROM is the
   tail of one that started earlier."
  (with-open-file (in path :element-type '(unsigned-byte 8))
    (let* ((len (file-length in))
           (buf (make-array (* 8 1024 1024) :element-type '(unsigned-byte 8)))
           (base from) (fill 0) (skip skip-first))
      (file-position in from)
      (loop
        (setf fill (read-sequence buf in :start fill))
        (let ((i 0) (eof (>= (+ base fill) len)))
          (loop
            (let ((nl (position 10 buf :start i :end fill)))
              (cond (nl
                     (if skip (setf skip nil)
                         (progn (when (>= (+ base i) end) (return-from %map-file-lines))
                                (funcall fn buf i nl (+ base i))))
                     (setf i (1+ nl)))
                    (eof
                     (when (and (< i fill) (not skip) (< (+ base i) end)) (funcall fn buf i fill (+ base i)))
                     (return-from %map-file-lines))
                    (t (return)))))
          ;; keep the partial line, read more behind it (a line longer than the buffer grows it)
          (replace buf buf :start2 i :end2 fill)
          (incf base i) (decf fill i)
          (when (= fill (length buf))
            (let ((b2 (make-array (* 2 (length buf)) :element-type '(unsigned-byte 8)))) (replace b2 buf) (setf buf b2))))))))

(defun %read-ledger-chunk (path start end cold-below)
  "The entries of PATH's lines that START in byte range [START, END), each #(update seq type
   chain-hash offset) -- for a line below byte COLD-BELOW (a cold entry: only what the cold store
   keeps) the update and its chain hash NIL -- or :CLOSING for a lone closing bracket, or NIL for a
   line that does not decode.  Every line is decoded in full, whatever is kept."
  (let ((out '()))
    (%map-file-lines
     path (if (plusp start) (1- start) 0) end
     (lambda (buf ls le pos)
       (let* ((q1 (position 34 buf :start ls :end le))
              (q2 (and q1 (position 34 buf :start (1+ q1) :end le)))
              (u (and q2 (handler-case (up:decode-update (%b64-octets buf (1+ q1) q2)) (error () nil)))))
         (push (cond (u (if (>= pos cold-below)
                            (vector u (up:update-seq u) (op:update-type u) (up:chain-hash u) pos)
                            (vector nil (up:update-seq u) (op:update-type u) nil pos)))
                     ((let ((trim (string-trim '(#\Space #\Return #\Tab) (map 'string #'code-char (subseq buf ls le)))))
                        (string= trim "]"))
                      :closing)
                     (t nil))
               out)))
     :skip-first (plusp start))
    (nreverse out)))

(defun read-ledger-file (path &key (cold-below 0))
  "PATH's entries (see %READ-LEDGER-CHUNK), in file order, up to the first line that does not
   decode: (values entries clean), CLEAN NIL when that line is not a lone closing bracket (a
   truncated or damaged tail).  Read in parallel pieces of *LOAD-CHUNK-BYTES*."
  (let* ((len (with-open-file (in path :element-type '(unsigned-byte 8)) (file-length in)))
         (k (max 1 (min *load-max-threads-per-file* (ceiling len *load-chunk-bytes*))))
         (bounds (loop for i from 0 to k collect (floor (* i len) k)))
         (parts (if (= k 1)
                    (list (%read-ledger-chunk path 0 len cold-below))
                    (mapcar #'bt:join-thread
                            (loop for (a b) on bounds while b
                                  collect (let ((a a) (b b))
                                            (bt:make-thread (lambda () (%read-ledger-chunk path a b cold-below))
                                                            :name "cld-load-read"))))))
         (entries '()) (clean t))
    (block scan
      (dolist (part parts)
        (dolist (x part)
          (cond ((null x) (setf clean nil) (return-from scan))
                ((eq x :closing) (return-from scan))       ; a lone "]": the end (as the stream read had it)
                (t (push x entries))))))
    (values (nreverse entries) clean)))

(defun cold-below-for (path)
  "The byte below which a base ledger file's lines are left cold at load: all but about its newest
   *HISTORY-RETAIN* entries (sized from the first lines' length; COMPACT-RECORD trims exactly)."
  (with-open-file (in path :element-type '(unsigned-byte 8))
    (let* ((len (file-length in))
           (buf (make-array (min len 262144) :element-type '(unsigned-byte 8)))
           (got (read-sequence buf in))
           (lines (max 1 (count 10 buf :end got)))
           (avg (/ got lines)))
      (max 0 (floor (- len (* (+ *history-retain* (* 4 *checkpoint-every*)) avg 1.25)))))))

(defun entries-offsets (entries)
  (let ((v (make-array (max 16 (length entries)) :element-type '(unsigned-byte 64) :adjustable t :fill-pointer 0)))
    (dolist (e entries v) (vector-push-extend (svref e 4) v))))

(defun cold-from-entries (path entries)
  "A cold store for ENTRIES (#(nil seq type hash offset) for seqs 0..n-1, oldest first)."
  (let ((c (make-cold :path path)))
    (dolist (e entries)
      (push (svref e 1) (gethash (svref e 2) (cold-by-type c)))
      (if (svref e 3) (cold-note c nil (svref e 1) (svref e 3)) (setf (cold-unhashed-top c) (svref e 1)))
      (setf (cold-top c) (svref e 1)))
    c))

(defun cold-load-checkpoint (node path entries)
  "(cseq ledger ncold) when ENTRIES (a base file read with its older entries left cold) can load
   from the on-disk checkpoint: the entries are seqs 0..n-1 in order, the cold ones a prefix, and
   the checkpoint verified (digest), on this file's chain and at or past the last cold entry.
   Else NIL (the caller decodes every entry and loads as before)."
  (declare (ignore path))
  (let ((ncold (or (position-if (lambda (e) (svref e 0)) entries) (length entries))))
    (when (and (plusp ncold) (< ncold (length entries))
               (loop for e in entries for i from 0 always (eql (svref e 1) i))
               (loop for e in (nthcdr ncold entries) always (svref e 0)))
      (let* ((id-hex (bytes->hex (up:update-ledger-id (svref (nth ncold entries) 0))))
             (ckpt (merge-pathnames (format nil "ckpt_~a.sexp" (subseq id-hex 0 16)) (node-data-dir node))))
        (multiple-value-bind (cseq chash cledger) (read-checkpoint ckpt)
          (let ((at (and cseq (nth cseq entries))))
            (when (and at (>= cseq ncold) (svref at 3) (= (svref at 1) cseq) (string= (bytes->hex (svref at 3)) chash)
                       (= (lg:ledger-sequence cledger) cseq))
              (list cseq cledger ncold))))))))

(defun load-record (node path &key owned-p)
  "Rebuild a record from a saved (or fixture) file, validating as we go."
  (let* (;; One entry per line, streamed: slurping an 84 MB file into a Lisp
         ;; string (4 bytes a character, then a SUBSEQ copy) blew a 1 GB heap
         ;; at startup.  A node killed mid-append leaves a truncated last entry:
         ;; keep what decodes, drop the tail, catch-up refills it from the relay.
         (clean t)   ; NIL if we stopped before the end: the file must be REWRITTEN, never appended to
         ;; A ledger with a bounded history: its older entries are read for their index only
         ;; (LOAD-COLD-BASE), when its checkpoint lets the rest stay on disk.
         (lazy (and *history-retain* (node-data-dir node) (not *verify-on-load*)))
         (entries (multiple-value-bind (es ok) (read-ledger-file path :cold-below (if lazy (cold-below-for path) 0))
                    (setf clean ok) es))
         (cold-ckpt (and lazy (cold-load-checkpoint node path entries)))
         (entries (if (and lazy (not cold-ckpt) (some (lambda (e) (null (svref e 0))) entries))
                      ;; no checkpoint that spares the cold entries a replay: decode them all
                      (multiple-value-bind (es ok) (read-ledger-file path) (setf clean ok) es)
                      entries))
         (hashes (let ((h (make-hash-table :test #'eq)))   ; update -> its chain hash, computed by the parallel read
                   (dolist (e entries h) (when (svref e 0) (setf (gethash (svref e 0) h) (svref e 3))))))
         (updates (loop for e in entries when (svref e 0) collect (svref e 0)))
         (first (first updates))
         (id-hex (bytes->hex (up:update-ledger-id first)))
         (rec (make-record :id-hex id-hex :ledger (lg:make-ledger) :owned-p owned-p)))
    ;; An entry that does not chain (a gap or a bad update mid-file, from a
    ;; rewrite of a history that was itself loaded past damage) ends the load
    ;; there, like a damaged tail: keep the prefix, rewrite, catch up.
    ;;
    ;; Our own data dir holds only what we validated before persisting it, so by
    ;; default a load re-applies without re-verifying signatures (CLD_VERIFY_ON_LOAD
    ;; restores the full check) and never writes: ACCEPT-UPDATE's SAVE-RECORD
    ;; rewrote the file being loaded from its first entry and then appended every
    ;; other one, one open-seek-write each.  With a million updates across the
    ;; soak's replicas and forks, that and ~2M Schnorr verifications made a
    ;; restart take 20 minutes.
    ;; A verified checkpoint on disk: take its state and the updates through it as they are, and
    ;; replay only what follows.  It must sit on this file's chain (same update, same hash).
    (discover-ladder rec (node-data-dir node))
    (when cold-ckpt
      ;; entries 0..C-1 stay on disk; C..cseq are taken as they are, under the checkpoint's state
      (destructuring-bind (cseq cledger ncold) cold-ckpt
        (let ((prefix (loop for u in updates while (<= (up:update-seq u) cseq) collect u)))
          (setf (record-ledger rec) cledger
                (record-cold rec) (cold-from-entries path (subseq entries 0 ncold))
                (record-hot rec) (reverse prefix)
                (record-checkpoints rec) (list (cons cseq (lg:copy-ledger cledger)))
                (record-ckpt-persisted rec) cseq)
          (let ((*known-chain-hashes* hashes)) (index-record rec))
          (log! node "~a: from its checkpoint at seq ~a, replaying ~a (~a entries left on disk)"
                (file-namestring path) cseq (- (length entries) cseq 1) ncold))))
    (unless (or cold-ckpt *verify-on-load* (null (node-data-dir node)))
      (multiple-value-bind (cseq chash cledger) (read-checkpoint (checkpoint-path node rec))
        (let ((at (and cseq (nth cseq updates))))
          (if (and at (= (up:update-seq at) cseq) (string= (bytes->hex (up:chain-hash at)) chash)
                   (= (lg:ledger-sequence cledger) cseq))
              (let ((prefix (subseq updates 0 (1+ cseq))))
                (setf (record-ledger rec) cledger
                      (record-history rec) (reverse prefix)
                      (record-checkpoints rec) (list (cons cseq (lg:copy-ledger cledger)))
                      (record-ckpt-persisted rec) cseq)
                (let ((*known-chain-hashes* hashes)) (index-record rec))
                (log! node "~a: from its checkpoint at seq ~a, replaying ~a" (file-namestring path) cseq (- (length updates) cseq 1)))
              (when cseq (log! node "~a: checkpoint at seq ~a is not on this file's chain; replaying from genesis" (file-namestring path) cseq))))))
    (let ((*deferred-saves* (list nil)) (*replaying* t))
     (dolist (u updates)
      (when (> (up:update-seq u) (lg:ledger-sequence (record-ledger rec)))
        (handler-case
            (cond ((record-owned-p rec)
                   (lg:apply-update-atomically (record-ledger rec) u) (record-push rec u))
                  (*verify-on-load* (accept-update node rec u))
                  (t (lg:apply-update-atomically (record-ledger rec) u) (record-push rec u)))
          (error (e)
            (log! node "~a: entry at seq ~a does not apply (~a); keeping ~a entries"
                  (file-namestring path) (up:update-seq u) e (record-count rec))
            (setf clean nil) (return))))))
    (setf (gethash (record-id-hex rec) (node-ledgers node)) rec)
    (when clean (ignore-errors (persist-checkpoint node rec)))
    ;; A damaged file is rewritten whole on the next save.
    (setf (record-persisted rec) (if clean (- (record-count rec) (record-file-base rec)) 0))
    ;; where each persisted entry's line is (an entry that did not apply ends the file's use)
    (setf (record-line-offsets rec) (and (plusp (record-persisted rec)) (= (record-persisted rec) (length entries))
                                         (entries-offsets entries)))
    ;; The seat may have changed hands since the LedgerOpen (DEP-23 §8): the ledger is its
    ;; current operator's.
    (setf owned-p (and (lg:ledger-operator-key (record-ledger rec))
                       (same-party-p (lg:ledger-operator-key (record-ledger rec)) (node-pubkey node)))
          (record-owned-p rec) owned-p)
    (compact-record rec path :force t)
    (unless clean (log! node "~a: damaged after seq ~a; will rewrite, catch-up refills the rest" (file-namestring path) (lg:ledger-sequence (record-ledger rec))))
    ;; Our own ledger is one we opened, when we operate one: a seat a succession drew us into is
    ;; operated too, and it takes no QuorumJoin before its first rotation (the first one loaded
    ;; was taken, and after a restart a node holding such a seat refused every consent asked of it).
    (flet ((opened-by-us-p (r) (let ((u (and r (record-update-at r 0))))
                                 (and u (same-party-p (up:update-operator-id u) (node-pubkey node))))))
      (when (and owned-p
                 (or (null (node-member-ledger-hex node))
                     (and (opened-by-us-p rec)
                          (not (opened-by-us-p (find-record node (node-member-ledger-hex node)))))))
        (setf (node-member-ledger-hex node) (record-id-hex rec))))
    rec))

(defun load-data-dir (node &rest args)
  "Reload everything we knew: our ledgers and the ones we cosign.
   Then release the worker lanes (see make-node)."
  (unwind-protect (apply #'%load-data-dir node args)
    (setf (node-loading node) nil)))

(defun %load-data-dir (node &key (log-fn (lambda (fmt &rest args) (apply #'log! node fmt args))))
  (load-vault-watch node)
  (load-onevault node)
  (let* ((dir (node-data-dir node))
         (log-lock (bt:make-lock "load-log"))
         (files (directory (merge-pathnames "ledger_*.json" dir))))
    (declare (ignorable log-lock))
    (flet ((load-one (f)
             (handler-case
                 (let* ((first (with-open-file (in f) (read-line in)))
                        (u (up:decode-update (base64-decode (string-trim '(#\[ #\] #\" #\, #\Space #\Return) first))))   ; one update: ["…"]
                        (owned (same-party-p (up:update-operator-id u) (node-pubkey node)))
                        (rec (load-record node f :owned-p owned)))
                   (bt:with-lock-held (log-lock)
                     (funcall log-fn "loaded ~a (~a)" (file-namestring f) (if (record-owned-p rec) "ours" "replica"))))
               (error (e) (bt:with-lock-held (log-lock) (funcall log-fn "could not load ~a: ~a" f e))))))
      ;; On the owner thread, one file at a time: a record is the node's.  (Its lines are read and
      ;; decoded in parallel, READ-LEDGER-FILE.)  A fork file (ledger_<id>_fork_<op>.json) is of the design DEP-23 replaced: not loaded.
      (mapc #'load-one (remove-if (lambda (f) (search "_fork_" (file-namestring f))) files)))
    (handler-case (load-offers node) (error (e) (funcall log-fn "could not load offers: ~a" e)))
    (handler-case (load-invoices node) (error (e) (funcall log-fn "could not load invoices: ~a" e)))
    (loop for rec in (held-records node) do (drain-checkpoint-events node rec))
    (publish-pending node)
    (when *fill-ladder-after-load* (start-ladder-fill node))
    node))

(defun start-ladder-fill (node)
  "A lane of its own: each base record's missing rungs, largest ledger first."
  (let ((recs (sort (loop for r in (held-records node)
                          when (and (ladder-base-p r) (record-ladder-dir r)) collect r)
                    #'> :key #'record-count)))
    (when recs
      (let ((lane (own:make-lane :name "cld-ladder-fill" :close-when-empty t)))
        (dolist (r recs lane)
          (let ((r r))
            (own:lane-push lane (lambda ()
                                  (let ((n (handler-case (fill-ladder r) (error () 0))))
                                    (when (plusp n) (log! node "ladder: wrote ~a rungs of ~a" n (subseq (record-id-hex r) 0 8))))))))))))

;;; ---------------------------------------------------------------------------
;;; Helpers of the checks above

(defun settled-min-confs (node)
  "Confirmations every cosigner will ask of a vault before it is settled (DEP-03: 6 on mainnet, 3 on signet, 1 on regtest)."
  (max 1 (node-min-confs node)
       (let ((n (string-downcase (node-network node))))
         (cond ((member n '("mainnet" "bitcoin" "main") :test #'string=) 6) ((string= n "regtest") 1) (t 3)))))

(defun joining-ledger (node)
  "The ledger of ours a QuorumJoin goes on: our own while it can take one; else another we operate that
   can.  A ledger past its quorum_expiry takes none."
  (flet ((takes-join-p (r)
           (and (record-owned-p r) (not (record-fork-p r))
                (nth-value 2 (lg:cosign-requirement (record-ledger r) (list :type :quorum-join) (height node))))))
    (let ((own (own-ledger node)))
      (cond ((and own (takes-join-p own)) own)
            ((loop for r in (held-records node) when (takes-join-p r) return r))
            (t own)))))

(defun superseded-dir (node) (merge-pathnames "superseded/" (node-data-dir node)))

(defun set-aside-file (node name)
  "Move NAME out of the data dir into superseded/ (kept as evidence, never loaded again)."
  (when (node-data-dir node)
    (let ((f (merge-pathnames name (node-data-dir node))))
      (when (probe-file f)
        (ensure-directories-exist (superseded-dir node))
        (uiop:rename-file-overwriting-target
         f (merge-pathnames (format nil "~a.~a" name (get-universal-time)) (superseded-dir node)))))))

(defun relay-updates-of-type (node id-hex type)
  "The updates of TYPE the relays hold of ID-HEX, whoever signed them (the signatures verified)."
  (remove-if-not
   (lambda (u) (and u (string= (bytes->hex (up:update-ledger-id u)) id-hex) (eq (%op-type u) type)
                    (ignore-errors (up:verify-operator-signature u))))
   (mapcar (lambda (e) (let ((u (ignore-errors (w:event->update e)))) (and u (restored-in node id-hex u))))   ; as HANDLE-UPDATE
           (bus:bus-fetch (node-bus node)
                          (flt:make-filter :kinds (list w:+kind-update+)
                                           :tags (list (cons "d" (list (subseq id-hex 0 16)))
                                                       (cons "t" (list (princ-to-string (op:discriminant type))))))))))

(defun tx-block-height (node txid)
  "The height of the block TXID confirmed in (TX-HEIGHT-FN: its blockhash, that block's header), or
   NIL while unconfirmed or unknown.  Without one, from TX-CONFS-FN counted against our tip (the
   offline suite)."
  (cond ((node-tx-height-fn node) (ignore-errors (funcall (node-tx-height-fn node) txid)))
        ((node-tx-confs-fn node)
         (let ((c (ignore-errors (funcall (node-tx-confs-fn node) txid))))
           (and (integerp c) (plusp c) (1+ (- (height node) c)))))))

(defun latest-quorum-begin-seq (rec)
  "The sequence of REC's latest QuorumBegin, or 0."
  (let ((u (record-latest rec :quorum-begin))) (if u (up:update-seq u) 0)))

(defun recorded-migration-fault (node accept notice qu qb)
  "FR:MIGRATION-FAULT on our own view of the chain; signals while it cannot say."
  (handler-case (values (fr:migration-fault accept (up:update-ledger-id qu) notice qu qb (chain-outputs node)))
    (fr:no-verdict (c) (chain-unread "~a" c))))

;;; A migration proof is held until its window closes (DEP-06 §The migration, A late credit answers).

(defun accusations-file (node) (and (node-data-dir node) (merge-pathnames "accusations.sexp" (node-data-dir node))))

(defun fault-key (proof)
  "What an accusation is filed under: the migration it is about, so the accused's ledger, the source's notice
   and its QuorumBegin.  The proof's own hash covers PROOF-UPDATE as well, and the accused signs a new one of
   those with each update: one unpaid migration had a window for each.  Of a lapsed vault spend, the spend
   and the signer: anybody signs any number of challenges."
  (let ((on (fr:rests-on-silence proof)))
    (when on
      (return-from fault-key
        (bytes->hex (sha256 (cat (ascii->bytes (string-downcase (getf proof :ledger-id))) ;; the party, not the form of its key the proof names (DEP-06)
                                 (let ((a (string-downcase (getf proof :accused)))) (ascii->bytes (subseq a (max 0 (- (length a) 64))))) (ascii->bytes on)))))))
  (let ((us (loop for k in '(:source-notice-update :source-qb-update)
                  collect (ignore-errors (up:chain-hash (up:decode-update (hex->bytes (fr::e proof k))))))))
    (bytes->hex (if (every #'identity us)
                    (sha256 (apply #'cat (ascii->bytes (string-downcase (getf proof :ledger-id))) us))
                    (fr:same-fault-key proof)))))

(defun accusations (node)
  "FAULT-KEY -> (:until HEIGHT :proof JSON :content BROADCAST :mine BOOLEAN), loaded from disk once."
  (or (node-accusations node)
      (let* ((f (accusations-file node)) (h (make-hash-table :test #'equal :synchronized t)))
        (dolist (a (and f (probe-file f) (ignore-errors (with-open-file (in f) (with-standard-io-syntax (let ((*read-eval* nil)) (read in)))))))
          ;; an older build filed them by proof: of several about one migration the first window counts
          (let* ((key (or (ignore-errors (fault-key (fr:json->proof (w:parse-json (getf (cdr a) :proof))))) (car a))) (have (gethash key h)))
            (when (or (null have) (< (getf (cdr a) :until) (getf have :until))) (setf (gethash key h) (cdr a)))))
        (setf (node-accusations node) h))))

(defun save-accusations (node)
  (let ((f (accusations-file node)))
    (when f
      (ensure-directories-exist f)
      (let ((tmp (make-pathname :type "tmp" :defaults f)))
        (with-open-file (out tmp :direction :output :if-exists :supersede)
          (with-standard-io-syntax (prin1 (loop for k being the hash-keys of (accusations node) using (hash-value a)
                                                collect (list k :until (getf a :until) :mine (getf a :mine) :proof (getf a :proof) :content (getf a :content)))
                                          out)))
        (uiop:rename-file-overwriting-target tmp f)))))

(defun note-accusation (node rec proof &key mine)
  "PROOF's entry, made now when it is new: its window runs from here."
  (let ((key (fault-key proof)) (h (accusations node)))
    (or (gethash key h)
        (prog1 (setf (gethash key h) (list :until (+ (height node) (fr:answer-window proof (reverse (record-history rec)))) :mine mine
                                           :proof (w:json (fr:proof->json proof)) :content *received-broadcast*))
          (save-accusations node)))))

(defparameter *most-against-one* 32 "Accusations held against one key, as many as proofs are parked against one ledger.")

(defun hold-accusation (node proof until)
  "PROOF, whose accused may answer until UNTIL, is judged again then (DRIVE-ACCUSATIONS)."
  (let ((key (fault-key proof)) (h (accusations node)))
    (unless (or (gethash key h)
                ;; any number of proofs may name one key: as many are held as are parked against one ledger
                (>= (loop for a being the hash-values of h
                          count (let ((other (or (getf (fr:json->proof (w:parse-json (getf a :proof))) :accused) "")))
                                  (flet ((party (k) (subseq k (max 0 (- (length k) 64))))) (string-equal (party (getf proof :accused)) (party other)))))
                    *most-against-one*))
      (setf (gethash key h) (list :until until :mine nil :proof (w:json (fr:proof->json proof)) :content *received-broadcast*))
      (save-accusations node))))

(defun forget-accusation (node proof)
  (when (remhash (fault-key proof) (accusations node)) (save-accusations node)))

(defun answer-accusation (node rec proof)
  "We are accused of not crediting a migration.  Credit it, if we can: our members look for a credit until
   their window closes.  What the proof carries of the source's ledger is published first, for them and
   us to read: a source that kept it from the relays is how an honest receiver came to be accused."
  (let* ((a (note-accusation node rec proof :mine t)) (qu (up:decode-update (hex->bytes (fr::e proof :source-qb-update)))))
    (unless (getf a :published)
      (setf (gethash (fault-key proof) (accusations node)) (list* :published t a))
      (dolist (u (append (ignore-errors (fr::carried-source-chain proof)) (list (up:decode-update (hex->bytes (fr::e proof :source-notice-update))) qu)))
        (ignore-errors (bus:bus-publish (node-bus node) (w:update-event (node-keypair node) u)))))
    (if (let ((accept (lg:ledger-dormancy-accept (record-ledger rec)))) (or (null accept) (getf accept :resolved)))
        (forget-accusation node proof)
        (handler-case (progn (dormancy-credit node rec (bytes->hex (up:update-ledger-id qu)))
                             (log! node "credited the migration we were accused of not crediting on ~a" (subseq (record-id-hex rec) 0 8))
                             (forget-accusation node proof))
          (error (c) (log! node "accused of not crediting a migration on ~a, and cannot credit it yet: ~a" (subseq (record-id-hex rec) 0 8) c))))))

(defun drive-accusations (node)
  "Each proof whose window has closed is judged again, and acted on now if it still stands; one against us
   is answered, once a block.  Nothing but this ends a wait (DEP-06 §The migration, A late credit answers):
   the proof held is judged false, or it was acted on.  One not judged since (we were down, or cannot yet) is held until it is."
  (let ((h (accusations node)) (tip (height node)))
    (loop for k in (loop for k being the hash-keys of h collect k)
          for a = (gethash k h)
          for proof = (and a (fr:json->proof (w:parse-json (getf a :proof))))
          for rec = (and proof (find-record node (getf proof :ledger-id)))
          do (cond ((null a))
                   ((or (and (null rec) (not (fr:rests-on-silence proof))) (and (> tip (+ (getf a :until) 144)) (getf a (if (getf a :mine) :tried :judged)))) (remhash k h) (save-accusations node))   ; acted on, or nothing of ours
                   ((getf a :mine) (unless (eql (getf a :tried) tip)
                                     (setf (gethash k h) (list* :tried tip (alexandria:remove-from-plist a :tried)))
                                     (answer-accusation node rec proof)))
                   ((>= tip (getf a :until))
                    (let ((*received-broadcast* (getf a :content)) (*held-verdict* nil))
                      (ignore-errors (dispatch-fraud node proof))
                      (if (eq *held-verdict* :false)
                          (forget-accusation node proof)
                          (setf (gethash k h) (list* :judged (not (eq *held-verdict* :unknown)) (alexandria:remove-from-plist a :judged))))))))))
