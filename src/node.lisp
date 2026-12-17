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
                    (#:fr #:cl-deposits.fraud) (#:lot #:cl-deposits.lottery) (#:rot #:cl-deposits.rotation)
                    (#:d16 #:cl-deposits.dep16)
                    (#:btx #:cl-consensus.tx) (#:bw #:cl-consensus.wire)
                    (#:schnorr #:secp256k1-fast.schnorr))
  (:export #:node #:make-node #:node-pubkey #:node-pubkey-hex #:node-ledgers #:node-log
           #:record #:record-ledger #:record-history #:record-owned-p #:record-id-hex #:record-reserves
           #:find-record #:own-ledger
           #:open-ledger #:append-operation #:add-member #:trim-staged #:prepare-quorum #:begin-quorum #:credit-onchain
           #:node-chain-fn #:node-pledge-fn #:lottery-armers #:split-armers #:eligibility-floor-sats #:node-min-confs #:node-data-dir #:record-pinned #:height #:tip
           #:node-error #:request #:wallet #:make-wallet #:wallet-pubkey #:wallet-request
           #:wallet-open-deposit #:wallet-balance #:wallet-transfer #:wallet-complete-transfer #:wallet-exit #:wallet-exit-cancel #:wallet-migrate #:wallet-make-offer #:wallet-complete-offer #:address->spk
           #:wallet-make-invoice #:wallet-pay-invoice #:credit-paid-invoices #:settle-pending-payments #:start-invoice-poller #:node-ln #:node-invoices
           #:enter-dispute #:arm-dispute #:fork-key #:find-fork #:forks-of #:armers-of #:disputed-reserves
           #:rotate-vault #:pending-rotation #:build-confiscation #:confiscate #:publish-reveal #:reveals-of #:claim-or-yield #:node-broadcast-fn
           #:node-broadcasts #:broadcast-fraud #:record-fork-p #:record-preimage #:record-lottery #:record-confiscation
           #:chain-fault #:awaited #:node-height-of-block #:fork-live-p #:live-fork #:fork-summaries #:equivocate #:node-spender-fn #:drive-vault-watch #:node-reported-vault-spend
           #:check-expired-quorums #:collateral-floor-sats #:follow-ledger #:wallet-escalate #:node-ignore-actions #:wallet-request-hash #:wallet-lock-to #:wallet-ledger #:wallet-verified-lock #:verified-ledger
           #:node-hooks #:add-hook #:wallet-pending-lock #:completion-satisfied-p #:node-busy
           #:save-record #:load-record #:load-data-dir #:stop-node #:lottery-seed #:*cosign-timeout* #:*cosign-response-seconds* #:*drive-dispute-async* #:inbox-depths #:catch-up #:catch-up-all #:read-missed #:read-dispute #:fail-expired-transfers #:start-transfer-timeout-poller #:node-adversary
           #:dispute-expired-quorums #:start-expiry-watch #:*expiry-grace-blocks*
           #:required-replacement-sats #:pledge-collateral #:release-pledges #:our-utxos #:node-pledges
           #:drive-disputes #:dispute-arm-closes #:outpoint-key #:save-pledges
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
  (append-lock (bt:make-lock "append"))        ; one append at a time per owned ledger, cosign wait included
  (drive-lock (bt:make-recursive-lock "dispute-drive"))   ; a fork of ours: one drive of it at a time (DRIVE-LOCK)
  ;; One writer at a time on a replica: the replica lane, a cosign or consent request and a
  ;; rotation check each caught up the same record from their own threads, applied the same
  ;; update twice, and the doubled balance read as a cl operator's BalanceCommitmentMismatch
  ;; (signet soak, 2026-10-30).  Recursive: catch-up applies through ACCEPT-UPDATE.
  (apply-lock (sb-thread:make-mutex :name "replica apply"))
  preimage lottery confiscation                ; our lottery secret; the built lottery; the confiscation tx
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

(defstruct (node (:constructor %make-node))
  priv pubkey pubkey-hex keypair bus network
  (ledgers (make-hash-table :test #'equal :synchronized t))    ; ledger id hex -> record (both lanes add records)
  (pending (make-hash-table :test #'equal :synchronized t))    ; request event id -> waiter
  ;; DEP-05 §Cosign Rounds: cosign_data -> cosign-round, kept past the deadline, and the
  ;; request ids whose (late) answers feed each one.
  (cosign-rounds (make-hash-table :test #'equalp :synchronized t))
  (late-cosign-requests (make-hash-table :test #'equal :synchronized t))
  ;; DEP-06 Phase 4 re-arm signatures, kept like late cosignatures: request event id -> the
  ;; sighash it asked about, and sighash hex -> ((voter-xonly . signature) ...) collected so far.
  ;; A voter's answer can take longer than the 30 s wait (its worker is behind slow dispute work),
  ;; and every proposer dropped every late answer: d5880288 and a2d44d7a sat at "only 1 of 3 re-arm
  ;; signatures" while all three voters signed on every pass (signet soak, 2026-11-11).
  (rearm-late-requests (make-hash-table :test #'equal :synchronized t))
  (rearm-sigs (make-hash-table :test #'equal :synchronized t))
  ;; DEP-03 "When the set is final": ledger id -> the block its confiscation confirmed in.
  (confiscation-heights (make-hash-table :test #'equal :synchronized t))
  ;; ledger id -> the height we last asked the chain for C and it had no answer (CONFISCATION-HEIGHT)
  (confiscation-height-probes (make-hash-table :test #'equal :synchronized t))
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
  (offer-watch-lock (bt:make-lock "offer-watch"))  ; one pass of the offer watch at a time: it owns the scan state and its file
  (height-of-block nil)                        ; (lambda (hash32)) -> height or NIL (fraud-proof anchors)
  (block-hash-fn nil)                          ; (lambda (height)) -> hash32 or NIL (TransferFail anchors)
  (reveals (make-hash-table :test #'equal :synchronized t))    ; ledger id hex -> alist (member-pubkey33 . preimage)
  ;; DEP-06 Phase 4 (re-arm, provisional): ledger id hex -> the re-arm rounds whose lottery
  ;; output we have seen on chain, newest first: plists (:round r :tx tx :height h).
  (rearms (make-hash-table :test #'equal :synchronized t))
  (relays '())                                 ; relay URLs, for advertisements
  (ignore-actions '())                         ; testing: wallet actions the operator silently drops
  (adversary '())                              ; red team (docs/REDTEAM.md): plist of misbehaviours this node performs on purpose
  (hooks '())                                  ; (lambda (rec update op)) called after every accepted/committed update
  (invoices (make-hash-table :test #'equalp :synchronized t))  ; payment hash -> plist (:rec :deposit-id :amount :bolt11)
  ;; Payment ids a pay_invoice handler is polling right now; SETTLE-PENDING-PAYMENTS
  ;; leaves those to the handler so a lock is never settled twice.
  (ln-polling (make-hash-table :test #'equalp :synchronized t))
  (chain-fn nil)                               ; (lambda (txid vout)) -> plist :value-sats :confirmations, or NIL
  (pledge-fn nil)                              ; (lambda (txid vout scan-from)) -> plist :created :value-sats :spend (DEP-03 cut), or NIL
  (utxos-fn nil)                               ; (lambda (address)) -> list of plists :txid :vout :sats :confirmations
  (pledges (make-hash-table :test #'equal :synchronized t))   ; "txidhex:vout" -> ledger id hex we pledged it to
  (outrun (make-hash-table :test #'equal :synchronized t)) ; dispute -> the forks that left our entry behind (OUTRUN-HOLD)
  (superseded '())                             ; what our superseded forks still hold (NOTE-SUPERSEDED)
  ;; "ledger_disputant" -> that member's updates not on the fork we hold of it (INGEST-MEMBER-UPDATE)
  (side-forks (make-hash-table :test #'equal :synchronized t))
  (dispute-notes (make-hash-table :test #'equal :synchronized t))   ; ledger id -> the last dispute-driver state we logged
  (parent nil)                                 ; a DISPUTE-VIEW's node: whose records judge an arm's grounds
  (grounds-verdicts (make-hash-table :test #'equalp :synchronized t)) ; DisputeEnter chain hash -> (verdict why . until), UNTIL NIL for good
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
  (tx-fn nil)                                  ; (lambda (txid)) -> (values parsed-tx confirmations), or NIL when unknown
  (chain-state-fn nil)                         ; (lambda ()) -> plist :blocks :headers :ibd :tip-time :chain (CHAIN-FAULT)
  (chain-state (list :at 0))   ; what CHAIN-FAULT last found
  (awaited (make-hash-table :test (quote equal) :synchronized t))   ; what -> (since why logged-at), AWAIT-VERDICT
  (feerate-fn nil)                             ; (lambda (height)) -> block feerate (DEP-03 Reference feerate)
  (vault-scanned nil)                          ; the last block height scanned for vault spends
  (reported-vault-spend (make-hash-table :test (quote equal) :synchronized t))
  (migrations-watched (make-hash-table :test (quote equal) :synchronized t)) ; "ledger:seq" -> (:height h :hash b) | :done
  (obligation-proofs (make-hash-table :test (quote equal) :synchronized t))  ; ledger id hex -> verified offer-evidence proof JSON texts
  ;; ledger id hex -> proofs we could not judge yet: our replica was behind the sequence they
  ;; rest on (JUDGE-LATER-P).  Each a plist (:hash :proof :content :needs :at).
  (parked-proofs (make-hash-table :test (quote equal) :synchronized t))
  (accusations nil)                            ; proof hash hex -> plist (ACCUSATIONS)
  ;; (ledger id hex . quorum_expiry) -> (next-republish . interval): the QuorumExpired proofs we
  ;; published (CHECK-EXPIRED-QUORUMS), each once, then on backoff or when the relays lost it.
  (expiry-proofs (make-hash-table :test (quote equal) :synchronized t))
  (dispute-reads (make-hash-table :test (quote equal) :synchronized t))   ; ledger id hex -> READ-DISPUTE's state
  (missed-mark nil) (missed-whole-p nil)       ; READ-MISSED: read through then; whether its last pass finished
  (ingest-lock (bt:make-recursive-lock "ingest"))   ; members' forks are taken in by the replica lane and by what reads what it missed
  (proof-catch-ups (make-hash-table :test (quote equal) :synchronized t)) ; ledger id hex -> catch-up thread (KICK-PROOF-CATCH-UP)
  ;; ledger id hex -> txids of confiscations we saw confirmed.  Kept apart from the forks: a fork
  ;; forgets its confiscation once the lottery output is spent (the winner's claim), and the vault
  ;; watch must still excuse it.  Persisted in confiscations.txt.
  (known-confiscations (make-hash-table :test (quote equal) :synchronized t))
  ;; ledger id hex -> ((tx . lottery) ...): every confiscation proposal we signed.  Two
  ;; proposers can race (cl and reference); whichever lands is one we verified.
  (signed-confiscations (make-hash-table :test (quote equal) :synchronized t))
  (signed-rotations (make-hash-table :test (quote equal) :synchronized t))   ; ledger id hex -> rotation txids we signed
  (inflight-rotations (make-hash-table :test (quote equalp) :synchronized t)) ; rung-0 txid -> (:rungs signed bytes :qb-height h), rebroadcast and bumped until one confirms
  (spend-answers (make-hash-table :test (quote equal) :synchronized t))   ; ledger id hex -> updates answering spend challenges (Kind 9112)
  ;; DEP-06 §Arm manifests: ledger id hex -> ((round txid-hex arms) ...), arms ((pubkey33 seq) ...)
  (kept-manifests (make-hash-table :test (quote equal) :synchronized t))   ; ledger id hex -> ((round txid-hex event-json) ...), our own, on disk
  (manifest-lock (bt:make-lock "kept-manifests")) (manifests-mended 0)
  (arm-manifests (make-hash-table :test (quote equal) :synchronized t))
  ;; ledger id hex -> proposed confiscation txs we received, signed or not: a proposal we
  ;; refused (a different view of the cut, a fee we would not pick) may be the one that lands.
  (seen-confiscations (make-hash-table :test (quote equal) :synchronized t))
  ;; (accused spent-ledger spend-tx governing-seq) -> (universal-time ok why): one theft yields a proof
  ;; per signer, key parity and operated ledger, and verifying fetches the spent ledger's history
  (vault-spend-verdicts (make-hash-table :test (quote equal) :synchronized t))
  (view-read-passes (make-hash-table :test (quote equalp) :synchronized t))   ; entry -> its unfinished passes (CALL-WITH-VIEW-READS)
  (derelict-watch (make-hash-table :test (quote equal) :synchronized t))
  (reported-derelict (make-hash-table :test (quote equal) :synchronized t))
  ;; drive-migration-watch / drive-obligation-watch: watch key -> the tips (EQ) of the histories a
  ;; pass judged and found nothing to prove on.  The verdict is a function of those histories
  ;; alone, so a pass whose tips have not moved is skipped instead of reversing two whole chains.
  (watch-memo (make-hash-table :test (quote equal) :synchronized t))
  (min-confs 1)
  (member-ledger-hex nil))                     ; our own ledger used for QuorumJoin / member_ledger_hash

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
    (dolist (h (node-hooks node)) (handler-case (funcall h rec update o) (error (e) (log! node "hook: ~a" e))))))

(defun make-node (&key chain-state-fn priv bus (network "signet") height-fn data-dir chain-fn pledge-fn spender-fn utxos-fn (min-confs 1) ln relays broadcast-fn height-of-block output-in-block block-hash-fn feerate-fn tx-confs-fn tx-fn tx-height-fn block-outputs-fn)
  (let* ((priv (w:even-y-privkey priv))     ; a pooled copy this node owns
         (pub (up:compressed-pubkey priv))
         (node (gossamer:own (%make-node :priv priv :pubkey pub :pubkey-hex (bytes->hex pub)
                           :keypair (w:nostr-keypair priv) :bus bus :network network
                           :height-fn (or height-fn (lambda () 0)) :data-dir data-dir
                           :chain-fn chain-fn :pledge-fn pledge-fn :spender-fn spender-fn :utxos-fn utxos-fn :min-confs min-confs :ln ln :relays relays
                           :feerate-fn feerate-fn :tx-confs-fn tx-confs-fn :tx-fn tx-fn :tx-height-fn tx-height-fn
                           :chain-state-fn chain-state-fn :broadcast-fn broadcast-fn :height-of-block height-of-block :output-in-block output-in-block :block-hash-fn block-hash-fn
                           :block-outputs-fn block-outputs-fn
                           ;; We subscribe below, before the caller loads the data dir.  A
                           ;; cosign request handled then found no record, took the ledger
                           ;; for a replica we had lost, and rebuilt it from the relay: 80k
                           ;; updates, racing the load, through every fork's updates too.
                           :loading (and data-dir t)) priv)))
    ;; On a real relay, events arrive on the reader thread.  Responses are
    ;; consumed inline (they only wake a waiter); requests and updates go to a
    ;; worker, because handling a request may itself wait for responses.
    (when (bus:bus-async-p bus)
      (setf (node-worker node)
            (bt:make-thread (lambda () (worker-loop node)) :name "cld-worker"))
      (setf (node-fast-worker node)
            (bt:make-thread (lambda () (fast-worker-loop node)) :name "cld-cosigner"))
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
                                                              w:+kind-fraud-proof+ w:+kind-lottery-reveal+ w:+kind-rotation-tx+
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
  (when (node-worker node) (ignore-errors (bt:destroy-thread (node-worker node))) (setf (node-worker node) nil))
  (when (node-fast-worker node) (ignore-errors (bt:destroy-thread (node-fast-worker node))) (setf (node-fast-worker node) nil))
  node)

(defun enqueue (node event)
  (bt:with-lock-held ((node-inbox-lock node))
    (setf (node-inbox node) (append (node-inbox node) (list event)))
    (bt:condition-notify (node-inbox-cv node))))

(defun worker-loop (node)
  (loop while (node-loading node) do (sleep 0.1))   ; see make-node
  (loop
    (let ((event (bt:with-lock-held ((node-inbox-lock node))
                   (loop until (node-inbox node) do (bt:condition-wait (node-inbox-cv node) (node-inbox-lock node)))
                   (setf (node-busy node) t)
                   (pop (node-inbox node)))))
      ;; A function is work queued for this lane (KICK-PROOF-CATCH-UP's re-judge).
      (unwind-protect (if (functionp event) (ignore-errors (funcall event)) (handle-event node event))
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
  (bt:with-lock-held ((node-fast-lock node))
    (setf (node-fast-inbox node)
          (if (cosign-request-event-p event)
              (let* ((inbox (node-fast-inbox node)) (ledger (fast-event-ledger event))
                     (after (position-if (lambda (e) (or (cosign-request-event-p e) (equal (fast-event-ledger e) ledger)))
                                         inbox :from-end t)))
                (if after
                    (append (subseq inbox 0 (1+ after)) (list event) (nthcdr (1+ after) inbox))
                    (cons event inbox)))
              (append (node-fast-inbox node) (list event))))
    (bt:condition-notify (node-fast-cv node))))

(defun fast-worker-loop (node)
  ;; Replicas are applied and read here only; the main worker mutates owned
  ;; records.  What the two share (the seen table, the ledgers table) is locked.
  (loop while (node-loading node) do (sleep 0.1))   ; see make-node
  (loop
    (let ((event (bt:with-lock-held ((node-fast-lock node))
                   (loop until (node-fast-inbox node) do (bt:condition-wait (node-fast-cv node) (node-fast-lock node)))
                   (setf (node-fast-busy node) t)
                   (pop (node-fast-inbox node)))))
      (unwind-protect (handle-event node event)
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

(defun find-record (node id-hex) (gethash id-hex (node-ledgers node)))
(defun own-ledger (node)
  "Our own ledger, what we vouch with: the one named at start, else (its custody moved, and we follow
   its new operator now) another we operate."
  (let ((r (and (node-member-ledger-hex node) (find-record node (node-member-ledger-hex node)))))
    (if (or (null r) (record-owned-p r))
        r
        (or (loop for x being the hash-values of (node-ledgers node)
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
(defvar *ckpt-queue* '())
(defvar *ckpt-lock* (bt:make-lock "checkpoint queue"))
(defvar *ckpt-cv* (bt:make-condition-variable))
(defvar *ckpt-worker* nil)
(defvar *ckpt-busy* nil)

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
  (bt:with-lock-held (*ckpt-lock*)
    (setf *ckpt-queue* (append *ckpt-queue* (list (list rec seq snapshot))))
    (unless (and *ckpt-worker* (bt:thread-alive-p *ckpt-worker*))
      (setf *ckpt-worker* (bt:make-thread #'checkpoint-worker-loop :name "cld-checkpoints")))
    (bt:condition-notify *ckpt-cv*)))

(defun checkpoint-worker-loop ()
  (loop (let ((job (bt:with-lock-held (*ckpt-lock*)
                     (loop until *ckpt-queue* do (bt:condition-wait *ckpt-cv* *ckpt-lock*))
                     (setf *ckpt-busy* t)
                     (pop *ckpt-queue*))))
          (unwind-protect (ignore-errors (apply #'finish-checkpoint job))
            (bt:with-lock-held (*ckpt-lock*) (setf *ckpt-busy* nil) (bt:condition-notify *ckpt-cv*))))))

(defun checkpoint-quiesce (&optional (timeout 600))
  "Wait until every queued checkpoint is finished (tests, shutdown).  T if it is."
  (let ((deadline (+ (get-universal-time) timeout)))
    (loop (when (bt:with-lock-held (*ckpt-lock*) (and (null *ckpt-queue*) (not *ckpt-busy*))) (return t))
          (when (> (get-universal-time) deadline) (return nil))
          (sleep 0.01))))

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
      (dolist (ty (union types '(:quorum-begin :dispute-enter :dispute-armed :dispute-acquire :obligation-record)))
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
               (a (ignore-errors (ledger-at rec seq)))
               (b (ignore-errors (lg:replay (reverse (remove-if (lambda (u) (> (up:update-seq u) seq)) hist))))))
          (when (and b (not (and a (= (lg:ledger-sequence a) (lg:ledger-sequence b))
                                 (equalp (lg:ledger-chain-tip a) (lg:ledger-chain-tip b))
                                 (equalp (lg:ledger-quorum-members a) (lg:ledger-quorum-members b))
                                 (= (lg:ledger-reserves-amount a) (lg:ledger-reserves-amount b))
                                 (= (hash-table-count (lg:ledger-deposits a)) (hash-table-count (lg:ledger-deposits b)))
                                 (loop for k being the hash-keys of (lg:ledger-deposits b) using (hash-value d)
                                       always (let ((e (gethash k (lg:ledger-deposits a))))
                                                (and e (= (lg:deposit-balance e) (lg:deposit-balance d))
                                                     (= (lg:deposit-locked-balance e) (lg:deposit-locked-balance d))))))))
            (bad "~a: ledger-at ~a differs from a replay" (subseq (record-id-hex rec) 0 8) seq)))))))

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

(defun fork-own-segment (fork)
  "FORK's own updates (after its fork point), newest first; all of a scratch fork's."
  (if (record-fork-base fork)
      (loop for u in (record-hot fork) while (> (up:update-seq u) (record-fork-seq fork)) collect u)
      (record-history fork)))

(defun fork-own-updates (fork type)
  "FORK's own updates of TYPE (after its fork point; a view or scratch fork with no base: all of
   them), newest first."
  (if (record-fork-base fork) (gethash type (record-index (ensure-indexed fork))) (record-updates-of fork type)))

(defun spent-vault-updates (rec &optional seq)
  "What FR:SPENT-VAULT reads of REC: its LedgerOpen, DisputeAcquires and QuorumBegins (all of them
   when SEQ is NIL, else the one at SEQ), not the whole chain."
  (remove nil (cons (record-update-at rec 0)
                    (append (record-updates-of rec :dispute-acquire)   ; whose vault it is after a custody change
                            (if seq (list (record-update-at rec seq)) (record-updates-of rec :quorum-begin))))))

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
  (let ((wt (gethash request-id (node-pending node))))
    (bt:with-lock-held ((waiter-lock wt))
      (loop with deadline = (+ (get-internal-real-time) (* timeout internal-time-units-per-second))
            until (or (waiter-done wt) (>= (waiter-count wt) want)
                      (and (waiter-settled wt) (funcall (waiter-settled wt) (waiter-responses wt)))
                      (> (get-internal-real-time) deadline))
            do (bt:condition-wait (waiter-cv wt) (waiter-lock wt) :timeout 0.2)))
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
    (up:make-signed-update :operator-id (node-pubkey node) :ledger-id (hex->bytes (record-id-hex rec))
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
  "A dispute or rotation update (anything on a fork: DisputeEnter, Armed, Yield, Acquire, residue
   credits; a QuorumBegin; a ledger's continuation after its rotation), or any update when
   *FSYNC-OPERATOR-UPDATES*."
  (or *fsync-operator-updates*
      (record-fork-p rec)
      (member (getf (ignore-errors (op:update-op update)) :type)
              '(:quorum-begin :dispute-enter :dispute-armed :dispute-yield :dispute-acquire))))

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
                             (list (find-record node id) (find-fork node id (node-pubkey node))))))
            (cond (held (bus:bus-publish (node-bus node) (w:update-event (node-keypair node) u))
                        (log! node "published saved update ~a seq ~a (killed before its publish)" (subseq id 0 8) (up:update-seq u)))
                  (t (log! node "dropped pending ~a seq ~a: never saved, so never published" (subseq id 0 8) (up:update-seq u))))
            (delete-file f))
        (error (e) (log! node "pending ~a: ~a" (file-namestring f) e))))))

;; Red team: true around one append that the control socket forges, so the operator's own check lets
;; that operation through and no other (:SIGN-INVALID lets everything through while it is set).
(defvar *forging* nil)

(defun commit-update (node rec update)
  "Operator-sign, apply, record, persist, publish (WRITE-AHEAD: saved before any relay sees it).
   The update's cosignatures must already be in place."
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
  (record-push rec update)
  (let ((pending (let ((*durable* (durable-update-p rec update))) (write-ahead node rec update))))
    (when *before-publish-hook* (funcall *before-publish-hook* node rec update))
    (setf (record-last-event-id rec) (ev:event-id (bus:bus-publish (node-bus node) (w:update-event (node-keypair node) update))))
    (when pending (ignore-errors (delete-file pending))))
  (run-hooks node rec update)
  update)

;;; A DisputeYield of ours is signed at most once per sequence.  The relays may already hold one
;;; our disk does not (killed between the publish and the save, or a node that broadcast without
;;; recording: the Rust loser path until b758991, regtest 1120-next4's ref6), and signing another
;;; there, at a later height, is an equivocation by us.

(defun our-updates-at (node rec seq)
  "Our own updates of REC's ledger at SEQ as the relays hold them: signed by us and verifying,
   distinct by bytes.  A failed query signals."
  (let ((out '()))
    (dolist (u (ledger-updates-from-relays node (record-id-hex rec) :from seq :to seq) out)
      (when (and (= (up:update-seq u) seq) (equalp (up:update-operator-id u) (node-pubkey node))
                 (ignore-errors (up:verify-operator-signature u)))
        (pushnew u out :test #'equalp :key #'up:encode-update)))))

(defun adopt-update (node rec update)
  "Record UPDATE, already signed and published by us, on REC: apply, record, persist.  No
   signing, no publishing: these are the bytes the relays hold."
  (lg:apply-update-atomically (record-ledger rec) update)
  (record-push rec update)
  (save-record node rec)
  (run-hooks node rec update)
  update)

(defun fork-yield-evidence-p (fork)
  "FORK's yields are judged under yield-evidence-v9 (its ruleset, the fork point's)."
  (lg:ruleset-rule-p (lg:ledger-active-ruleset (record-ledger fork)) :yield-evidence))

;; Case C5 of the yield-builder audit, ruled 2026-11-24 (option B): an un-armed expiry fork
;; standing down for our punitive dispute of the same ledger yields naming that dispute's
;; DisputeEnter, reason 4 superseded_by (TLV 373: its content hash; DEP-06 "What a yield must say").
;;; DEP-03 "MUST sign at most one update per parent": ONE lock per (node, disputed ledger), the
;;; FORK-LOCK, for everything that signs on our fork of it, held from reading the fork's tip to
;;; committing on it: entering (ENTER-DISPUTE), standing down (YIELD-ONCE), arming, recording and
;;; acquiring (SIGNING-ON-FORK).  They had three locks, none for re-arms, so a re-arm pass and a
;;; drive, or an entry's stand-down yield and the expiry watch's, could each find our fork's tip
;;; free and both sign at its next sequence.  Recursive: entering stands down while it holds it.
;;;   A drive does not hold it throughout: one waits on signatures and walks the chain for minutes
;;; (signet logs: p99 366 s, the longest 1617 s, in CONFISCATE; regtest 1161 s, in FORK-LOTTERY),
;;; and an entry waiting behind it would miss the arm window (6 blocks by default, and a member
;;; may name fewer).  Its own lock, the DRIVE-LOCK of the fork's record, keeps two drives of one
;;; fork (a re-arm pass is one) apart; a fork that replaces it has its own, so it is driven, and
;;; arms, at once.  The drive of a fork that was replaced meanwhile signs no more on it, and
;;; neither notes nor releases anything for the dispute that replaced it (FORK-REPLACED-P).
;;; Order: DRIVE-LOCK before FORK-LOCK; whoever holds a FORK-LOCK only tries a DRIVE-LOCK.

(defvar *fork-locks* (make-hash-table :test #'equalp))
(defvar *fork-locks-lock* (bt:make-lock "fork-locks"))

(defun fork-lock (node id-hex)
  "The recursive lock of (NODE, the disputed ledger ID-HEX)."
  (let ((key (cons (node-pubkey node) id-hex)))
    (bt:with-lock-held (*fork-locks-lock*)
      (or (gethash key *fork-locks*) (setf (gethash key *fork-locks*) (bt:make-recursive-lock "dispute-fork"))))))

(defun try-fork-lock (lock &key (wait 0))
  "Take LOCK, waiting WAIT seconds at most: T when taken (release it with RELEASE-FORK-LOCK), :HELD
   when this thread already holds it (nothing to release), NIL when another thread does."
  (cond ((sb-thread:holding-mutex-p lock) :held)
        ((if (plusp wait) (sb-thread:grab-mutex lock :timeout wait) (sb-thread:grab-mutex lock :waitp nil)) t)
        (t nil)))

(defun release-fork-lock (lock taken)
  (when (eq taken t) (sb-thread:release-mutex lock)))

(defun fork-replaced-p (node fork)
  "Whether our table holds another fork where FORK was: a later DisputeEnter's, or a reload's."
  (and (record-fork-of fork) (record-fork-operator fork)
       (let ((now (gethash (fork-key (record-fork-of fork) (record-fork-operator fork)) (node-ledgers node))))
         (and now (not (eq now fork))))))

(defvar *driving-fork* nil "Inside a drive or a re-arm pass: the fork driven.")

(defun drive-replaced-p (node)
  "Inside a drive whose fork was replaced since: what it found is about a dispute of ours that is over."
  (and *driving-fork* (fork-replaced-p node *driving-fork*)))

(defmacro signing-on-fork ((node fork) &body body)
  "BODY, which reads FORK's tip and signs on it, under its FORK-LOCK; an error when FORK was replaced."
  (let ((n (gensym)) (f (gensym)))
    `(let ((,n ,node) (,f ,fork))
       (bt:with-recursive-lock-held ((fork-lock ,n (record-id-hex ,f)))
         (when (fork-replaced-p ,n ,f)
           (fail "not signing: a later dispute of ours replaced this fork of ~a" (subseq (record-id-hex ,f) 0 8)))
         ,@body))))

(defun stand-down-for-punitive (node expiry superseding)
  "Yield our un-armed expiry fork EXPIRY because our DisputeEnter SUPERSEDING (a signed update, not
   yet committed) of the same ledger supersedes it.  Earlier rulesets: no reason, as before."
  (yield-once node expiry :reason (and (fork-yield-evidence-p expiry)
                                       (list :superseded-by (up:content-hash superseding)))
                          :also (list superseding)))

(defun yield-self-check (node fork reason &key also (height (known-height node)))
  "DEP-06 \"What a yield must say\": our own judge's verdict on the yield REASON (a plist,
   YIELD-ONCE's) we would sign on FORK at HEIGHT: REENTRY-YIELD-VERDICT over the ledger's replica, FORK and ALSO (updates signed and not yet
   committed, as STAND-DOWN-FOR-PUNITIVE's DisputeEnter), on our chain view.  A builder signs only
   on :VALID: :INVALID is never signed or broadcast, :PENDING waits."
  (let* ((base (find-record node (record-fork-of fork)))
         (enter (fork-op fork :dispute-enter))
         (tip (tip fork)))
    (if (not (and enter tip))
        :valid
        (let ((draft (up:make-signed-update
                      :operator-id (node-pubkey node) :ledger-id (up:update-ledger-id tip)
                      :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip) :block-height height
                      :message (op:encode-operation
                                (append (list :type :dispute-yield)
                                        (loop for k in '(:lost-to :reestablished :excluded-by :superseded-by)
                                              when (getf reason k) append (list k (getf reason k))))))))
          (reentry-yield-verdict (append (and base (reverse (record-history base))) (reverse (record-history fork)) also)
                                 enter draft :chain (node-chain-view node))))))

(defun yield-once (node fork &key reason also)
  "%YIELD-ONCE under FORK's FORK-LOCK (waiting for it: a stand-down is not skipped); NIL for a fork
   replaced meanwhile, whose stand-down its replacement saw to."
  (bt:with-recursive-lock-held ((fork-lock node (record-id-hex fork)))
    (unless (fork-replaced-p node fork)
      (%yield-once node fork :reason reason :also also))))

(defun %yield-once (node fork &key reason also)
  "Yield our FORK: adopt the DisputeYield of ours the relays already hold at its next sequence,
   or sign one only when nothing of ours is there.  NIL (and a note) when holding: the query
   failed, or something of ours other than that yield is already at that sequence.  REASON is
   the yield's evidence, a plist of one of :LOST-TO :REESTABLISHED :EXCLUDED-BY (DEP-06 \"What a
   yield must say\"): carried whenever known, and required under yield-evidence-v9, where a yield
   without one is never signed (the fold would refuse it).  Nor one our own judge does not find
   valid (YIELD-SELF-CHECK, ALSO its extra updates): invalid is never signed, pending waits."
  (when (and (fork-yield-evidence-p fork) (/= 1 (count-if (lambda (k) (getf reason k)) '(:lost-to :reestablished :excluded-by :superseded-by))))
    (log! node "yield of ~a held: yield-evidence-v9 needs exactly one reason, have ~s" (subseq (record-id-hex fork) 0 8) reason)
    (return-from %yield-once nil))
  (let* ((tip (tip fork)) (seq (if tip (1+ (up:update-seq tip)) 0))
         (ours (handler-case (our-updates-at node fork seq)
                 (error (e) (log! node "yield of ~a held: the relay query failed: ~a" (subseq (record-id-hex fork) 0 8) e)
                   (return-from %yield-once nil)))))
    (cond ((and (null ours) (not (eq :valid (yield-self-check node fork reason :also also))))
           (log! node "yield of ~a held: our own judge reads ~s as ~(~a~) (DEP-06 \"What a yield must say\")"
                 (subseq (record-id-hex fork) 0 8) reason (yield-self-check node fork reason :also also))
           nil)
          ((null ours) (commit-update node fork (new-update node fork (append (list :type :dispute-yield)
                                                                               (loop for k in '(:lost-to :reestablished :excluded-by :superseded-by)
                                                                                     when (getf reason k) append (list k (getf reason k)))))))
          ((and (null (rest ours))
                (eq (getf (ignore-errors (op:update-op (first ours))) :type) :dispute-yield)
                (chains-on-p fork (first ours)))
           (log! node "yield of ~a: adopting ours already published at seq ~a" (subseq (record-id-hex fork) 0 8) seq)
           (adopt-update node fork (first ours)))
          (t (log! node "yield of ~a held: ~a update~:p of ours other than its yield at seq ~a"
                   (subseq (record-id-hex fork) 0 8) (length ours) seq)
             nil))))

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
   from its own chain tip: the height decides the lifecycle tier.")

(defvar *extra-cosign-params* nil
  "Extra (key value ...) for the cosign request of the update being appended (DEP-20 §8.3's manifest).")

;;; DEP-05 §Cosign Rounds.  A cosignature binds cosign_data, not the moment it arrived: one that
;;; reaches us after we stopped waiting still counts for that update.  A round is kept per
;;; cosign_data; late answers land in it (HANDLE-RESPONSE) and a retry of the same update
;;; starts from them.

(defstruct cosign-round (started (get-universal-time)) update signers (cosigs '()) (request-ids '()) (lock (bt:make-lock "round")))

(defun response-cosignature (response)
  "The cosignature a successful cosign_update response carries, or NIL."
  (let ((res (w:jget response "result")))
    (when (and (w:jget response "success") (hash-table-p res) (w:jget res "cosigner_pubkey"))
      (ignore-errors
       (up:make-cosignature :pubkey (hex->bytes (w:jget res "cosigner_pubkey"))
                            :signature (hex->bytes (w:jget res "cosign_signature_hex"))
                            :member-ledger-hash (hex->bytes (w:jget res "member_ledger_hash_hex")))))))

(defun round-add (round c)
  "Keep C if it is a signer's valid cosignature over the round's cosign_data, one per signer."
  (when (and c (member (up:cosig-pubkey c) (cosign-round-signers round) :key #'lg:member-pubkey :test #'equalp)
             (ignore-errors (up:verify-cosignature (cosign-round-update round) c)))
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
    (when (and round (round-add round c))
      (log! node "late cosignature for ~a seq ~a from ~a kept (~a held)"
            (subseq (bytes->hex (up:update-ledger-id (cosign-round-update round))) 0 8)
            (up:update-seq (cosign-round-update round)) (subseq (bytes->hex (up:cosig-pubkey c)) 0 16)
            (length (cosign-round-cosigs round))))))

(defun begin-cosign-round (node update signers)
  "The round for UPDATE's cosign_data: the one kept from an earlier attempt, or a fresh one."
  (let ((rounds (node-cosign-rounds node)) (now (get-universal-time)))
    (sb-ext:with-locked-hash-table (rounds)
      (loop for data being the hash-keys of rounds using (hash-value r)
            when (> (- now (cosign-round-started r)) *cosign-round-keep*)
              do (remhash data rounds)
                 (dolist (id (cosign-round-request-ids r)) (remhash id (node-late-cosign-requests node))))
      (let* ((data (up::cosign-data update))
             (round (or (gethash data rounds)
                        (setf (gethash data rounds) (make-cosign-round :update (up::copy-signed-update update) :signers signers)))))
        (setf (cosign-round-signers round) signers)   ; the requirement may have moved (another tier)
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
         (round (begin-cosign-round node update signers))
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
                                *extra-cosign-params*))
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
                 (round-add round (response-cosignature r))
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
               (unless (enough) (sleep 0.3))))
    (when (< (length (up:update-cosignatures update)) required)
      (fail "only ~a of ~a cosignatures for seq ~a" (length (up:update-cosignatures update)) required (up:update-seq update)))
    (end-cosign-round node update)
    update))

(defun custody-acquired-p (rec)
  "REC's chain changed custody and its new operator has not yet begun a quorum: its next
   QuorumBegin is the acquisition rotation (DEP-06 §Phase 4)."
  (let ((qb (record-latest rec :quorum-begin)) (acq (record-latest rec :dispute-acquire)))
    (and acq (or (null qb) (< (up:update-seq qb) (up:update-seq acq))))))

(defvar *crediting-offers* nil "True while this thread is crediting what our offers were paid.")

(defun append-operation (node rec op &key (height nil height-p) op-fn tier-floor staged-floor)
  "The operator's one entry point: chain OP onto REC's ledger with whatever
   cosignatures DEP-05 requires at HEIGHT.  With OP-FN, OP is (funcall OP-FN tip-chain-hash),
   built under the append lock on the tip it extends (a rotation's anchor, DEP-03).  TIER-FLOOR
   (keys . need): also NEED valid cosignatures by KEYS, or nothing is recorded (a rotating
   QuorumBegin answers its rungs only at the spent tier's floor, FR:ANSWER-COSIGN-NEED).
   STAGED-FLOOR: a majority of the staged set, whatever the lifecycle tier asks (an acquisition's
   QuorumBegin is judged at the tier of the quorum_expiry it inherits, and long past that tier asks
   for no cosignature at all: nobody but us would then have looked for its vault on chain).
   HEIGHT defaults to our tip read under the append lock; a defaulted draft whose height falls out
   of the cosigners' window before its cosignatures are in is re-stamped (DRAFT-STALE-P)."
  (unless (record-owned-p rec) (fail "not our ledger"))
  (credit-before-signing node rec)      ; before the append lock: each credit takes it
  ;; Serialised per ledger, cosign round included: the control socket (a
  ;; rotation's QuorumAddMember) and the worker (a wallet's transfer) both
  ;; append here, and an update built from a tip that moved during its own
  ;; cosign round commits as "SEQUENCE (expected N+1, got N)".  Under steady
  ;; traffic a rotation never won that race and only succeeded post-expiry,
  ;; when value-moving operations were being refused and nothing competed.
  (bt:with-lock-held ((record-append-lock rec))
   ;; again, under the lock: an acquired fork may have become its ledger's base while we waited
   ;; (PROMOTE-FORK), and an update signed on the retired record would be a second one at its sequence
   (unless (record-owned-p rec) (fail "not our ledger any more"))
   ;; RE-STAMPING.  An update that needs cosignatures is a DRAFT until COMMIT-UPDATE: we sign it
   ;; only after the cosignatures are in (DEP-02 §Operator, "the operator signs after collecting
   ;; the required majority"), and only a signed update is written ahead.  So a draft whose
   ;; block_height has fallen behind the cosigners' window (DEP-02: "a cosigner refuses a
   ;; block_height more than 6 blocks below its own tip") may be rebuilt at our tip and asked for
   ;; again: we have signed nothing at its (ledger, sequence), and DEP-02's write-ahead rule ("MUST
   ;; NOT sign a different update at a (ledger, sequence) it has already signed") is about what
   ;; we sign.  DEP-05 §Cosign Rounds names the case: cosignatures kept for the old cosign_data
   ;; are dead once we sign a different update at that sequence; they are never attached to it.
   ;; The whole draft is rebuilt, not just its height: the height decides the tier and threshold
   ;; (DEP-05), the balance commitments and the validity checks.  HEIGHT is read HERE, under the
   ;; lock: read on entry it was as old as the wait for another append's cosign round.
   (let ((op0 op) (stale-drafts '()) (restamps 0))
    (loop
     (block attempt
     (let ((height (if height-p height (height node))) (op op0))
    (when op-fn (setf op (funcall op-fn (up:chain-hash (tip rec)))))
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
    ;; Would it apply?  Check on a copy before asking anyone to cosign it.
    ;; ADVERSARY :sign-invalid — an operator that asks its quorum to cosign an
    ;; operation its own validator rejects (red team #1).
    (unless (or *forging* (getf (node-adversary node) :sign-invalid) (getf (node-adversary node) :omit-commitments)
                (getf (node-adversary node) :falsify-commitments))
      ;; The request was judged before we had the append lock: another one may since have taken its
      ;; nonce.  An operation that no longer conforms is never signed.
      (let ((why (or (cf:descriptor-refusal (record-ledger rec) op) (strict-member-refusal op)
                     (cf:violation (record-ledger rec) op (max height (if (tip rec) (up:update-block-height (tip rec)) 0)))
                     (cf:expiry-window-refusal (record-ledger rec) op (max height (if (tip rec) (up:update-block-height (tip rec)) 0))
                                               *cosign-beyond-expiry-window*)
                     (cf:lock-timeout-refusal (record-ledger rec) op (max height (if (tip rec) (up:update-block-height (tip rec)) 0))))))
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
      (multiple-value-bind (required signers tier operator-alone allowed)
          (lg:cosign-requirement (record-ledger rec) op height)
        (declare (ignore operator-alone))
        (unless allowed (fail "~a not cosignable at ~a" (op:operation-type op) tier))
        (when (plusp required)
          ;; Members that forked against this quorum refuse every cosign: once too few
          ;; are left to reach REQUIRED, stand down now instead of timing out each time.
          (let ((disputing (disputing-members node rec)) (custodian (custody-moved-to node rec)))
            (when custodian
              (fail "ledger disputed: custody moved to ~a by DisputeAcquire; this operator stands down"
                    (subseq (bytes->hex custodian) 0 16)))
            (when (> required (count-if-not (lambda (m) (member (lg:member-pubkey m) disputing :test #'equalp)) signers))
              (fail "ledger disputed: ~a of ~a members forked it; ~a cosignatures are out of reach (custody follows the dispute)"
                    (length disputing) (length signers) required)))
          (when (eq (solicit-cosignatures node rec update signers required :stale-p (and may-restamp #'stale-p)) :stale)
            (restamp update)))
        (when (and staged-floor signers (null tier-floor))
          (setf tier-floor (cons (mapcar (lambda (m) (up:x-only (lg:member-pubkey m))) signers)
                                 (lg:majority-threshold (length signers)))))
        (when (and tier-floor (plusp (cdr tier-floor)))
          (let ((have (fr:tier-cosignatures update (car tier-floor))))
            (when (< have (cdr tier-floor))
              ;; The members not yet in: ask for the rest, then judge again.
              (when (eq (ignore-errors (solicit-cosignatures node rec update signers
                                                             (+ (length (up:update-cosignatures update)) (- (cdr tier-floor) have))
                                                             :stale-p (and may-restamp #'stale-p)))
                        :stale)
                (restamp update))
              (let ((have (fr:tier-cosignatures update (car tier-floor))))
                (when (< have (cdr tier-floor))
                  (if staged-floor
                      (fail "~a: ~a of the ~a cosignatures a majority of its new quorum makes; not recording a vault its members did not look at"
                            (op:operation-type op) have (cdr tier-floor))
                      (fail "~a: ~a of the ~a cosignatures by the spent vault's tier that answer its rungs (DEP-06); not recording a rotation no judge could answer"
                            (op:operation-type op) have (cdr tier-floor)))))))))
      (commit-update node rec update)
      ;; DEP-05 §Cosign Rounds: a different update is signed at this sequence; the stale drafts' rounds are dead.
      (dolist (d stale-drafts) (end-cosign-round node d))
      (return update)))))))))

(defun open-ledger (node &key reserves-id (genesis-block (height node)) (reserves 0) (collateral 0)
                         (ruleset lg:+current-ruleset+))
  "Genesis: LedgerOpen at sequence 0.  Returns the record."
  (let* ((id (op:compute-ledger-id (node-pubkey node) reserves-id genesis-block))
         (rec (make-record :id-hex (bytes->hex id) :ledger (lg:make-ledger) :owned-p t)))
    (setf (gethash (record-id-hex rec) (node-ledgers node)) rec)
    (unless (node-member-ledger-hex node) (setf (node-member-ledger-hex node) (record-id-hex rec)))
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
  "How much of the history a consent request carries: the reference's nostr client drops any
   event over 70 KB (~70 updates), and it needs LedgerOpen; the rest is gap-filled from the relay.")

(defun add-member (node rec member-pubkey &key member-ledger-id (membership-blocks 4320) ruleset (min-fee-bps 0) (min-fee-fixed 0) (max-fee-period 2016) dispute-response-blocks dormancy-blocks dormancy-notice-blocks within)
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
         (params (w:json-object "operator_pubkey" (node-pubkey-hex node) "operator_ledger_id" (record-id-hex rec)
                                "ledger_history" (coerce (let ((h (oldest-updates rec +consent-history-limit+)))
                                                           (mapcar (lambda (u) (base64-encode (up:encode-update u))) h))
                                                         'vector)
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
                                                       (sha256 (cat (ascii->bytes "COLLATERAL_CONSENT") (node-pubkey node)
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

(defun prepare-quorum (node rec &key ruleset (expiry-blocks 4320))
  "Build (and pin) the reserves output the next QuorumBegin will point at, so
   it can be funded on chain first.  Returns the reserves.  RULESET defaults to the reference
   operator policy (DEP-18 §operator policy, LG:PLANNED-RULESET)."
  (let* ((h (known-height node))
         (staged (lg:ledger-next-quorum-members (record-ledger rec)))
         (ruleset (or ruleset (lg:planned-ruleset (lg:ledger-active-ruleset (record-ledger rec)) (mapcar #'lg:member-supported-rulesets staged))))
         ;; DEP-05: quorum_expiry is the shortest member commitment.
         (expiry (lg:planned-quorum-expiry staged h expiry-blocks))
         (reserves (rs:build-reserves :operator (node-pubkey node) :members (mapcar #'lg:member-pubkey staged)
                                      :ledger-hash (up:chain-hash (tip rec)) :quorum-expiry expiry
                                      :ruleset ruleset :network (intern (string-upcase (node-network node)) :keyword))))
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
  "REC holds a vault its next QuorumBegin must rotate: a QuorumBegin with no DisputeAcquire
   after it (an acquisition's first QuorumBegin is funded by the lottery claim instead)."
  (let ((qb (record-latest rec :quorum-begin)) (acq (record-latest rec :dispute-acquire)))
    (and qb (or (null acq) (> (up:update-seq qb) (up:update-seq acq))))))

(defun rotation-tier-index (reserves height)
  "The highest-numbered tier whose CLTV is satisfied at HEIGHT (Tier 0 before expiry)."
  (loop for tier in (rs:reserves-tiers reserves) for i from 0
        when (<= (rs:tier-locktime tier) height) maximize i))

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

(defun splice-prevout (node txid vout)
  "DEP-20 §4: a splice-in outpoint, confirmed to the policy depth and unspent: (values sats spk)."
  (let ((info (and (node-chain-fn node) (funcall (node-chain-fn node) txid vout))))
    (unless info (fail "splice-in outpoint ~a:~a is spent or unknown" (bytes->hex txid) vout))
    (unless (>= (or (getf info :confirmations) 0) (deposit-depth node))
      (fail "not yet: the splice-in outpoint has ~a of ~a confirmations" (or (getf info :confirmations) 0) (deposit-depth node)))
    (values (getf info :value-sats)
            (or (getf info :spk) (lot:p2tr-spk (up:x-only (node-pubkey node)) (octets))))))

(defun rotation-collateral (ledger vault-sats fee-sats)
  "DEP-20 §3 Amounts: collateral bears only its share of FEE-SATS, the vault's part of the
   rotation fee (the fee less what the exits paid themselves)."
  (let ((old (+ (lg:ledger-reserves-amount ledger) (lg:ledger-collateral-amount ledger))))
    (if (plusp old) (floor (* (lg:ledger-collateral-amount ledger) (- vault-sats fee-sats) 1000) old) 0)))

(defun rotate-vault (node rec &key ruleset (expiry-blocks 4320) (timeout 90) splice)
  "DEP-03 rotation, first step: plan the spend of the current vault into the reserves of the
   staged quorum with the shared builder (rot:build-ladder).  Nothing is signed yet: BEGIN-QUORUM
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
  (let* ((staged (mapcar #'lg:member-pubkey (lg:ledger-next-quorum-members (record-ledger rec))))
         (new (if (and (record-pinned rec) (equalp (rs:reserves-members (car (record-pinned rec))) staged))
                  (car (record-pinned rec))       ; prepared already (prepare-quorum)
                  (prepare-quorum node rec :ruleset ruleset :expiry-blocks expiry-blocks)))
         (expiry (cdr (record-pinned rec))))
    (multiple-value-bind (cur txid vout sats) (named-reserves node rec)
      ;; The vault a confiscation (or another rotation) already spent cannot be rotated: every
      ;; member refuses its rungs ("vault outpoint is spent") and the attempt repeats for good.
      ;; ADVERSARY :rotate-spent-vault — an operator that asks its quorum to record a rotation of
      ;; a vault already spent (red team: DEP-06 §Race, members refuse a QuorumBegin over a vault
      ;; whose confiscation confirmed; regtest rotation-post-expiry-confiscated).
      (when (and (vault-spent-p node txid vout) (not (getf (node-adversary node) :rotate-spent-vault)))
        (fail "the vault ~a:~a is already spent (confiscated or rotated); not rotating" (bytes->hex txid) vout))
      (let* ((tier-index (rotation-tier-index cur (height node)))
             (tier (nth tier-index (rs:reserves-tiers cur)))
             (cutoff (height node))
             (exits-cost (nth-value 3 (settlement (record-ledger rec) (height node) cutoff)))
             (dorm-cost (nth-value 4 (settlement (record-ledger rec) (height node) cutoff)))
             (extras (settlement (record-ledger rec) (height node) cutoff))
             ;; DEP-20 §4: SPLICE is (txid vout) of a confirmed UTXO paying our key-path P2TR.
             (splice-in (when splice
                          (multiple-value-bind (ssats sspk) (splice-prevout node (first splice) (second splice))
                            (list (first splice) (second splice) ssats sspk))))
             ;; DEP-20 §8.3: a migration output at our own vault script is spent through the same tier.
             (vault-splice (and splice-in (equalp (fourth splice-in) (rs:reserves-spk cur))))
             (plan (list :vault-txid (bytes->hex txid) :vault-vout vout :vault-sats sats
                         :voters (length (rs:reserves-voters cur)) :feerate (lg:rotation-feerate (record-ledger rec))
                         :locktime (rs:tier-locktime tier) :tier-index tier-index
                         :new-vault-spk (bytes->hex (rs:reserves-spk new))
                         :extras (mapcar (lambda (e) (cons (bytes->hex (car e)) (cdr e))) extras)
                         :splice-in (and splice-in (list (bytes->hex (first splice-in)) (second splice-in) (third splice-in)
                                                         (bytes->hex (fourth splice-in))))
                         :splice-vault-p vault-splice
                         ;; DEP-03 §Fee ladder: a migration output's outpoint is named by txid, so one rung
                         :max-rungs (if (nth-value 5 (settlement (record-ledger rec) (height node) cutoff)) 1 rot:+rungs+)
                         :governing-seq (governing-quorum-begin-seq rec (lg:ledger-sequence (record-ledger rec)))))
             (tx (or (first (plan-ladder plan (up:chain-hash (tip rec)) 0))
                     (fail "the rotation leaves the new vault below dust")))
             (new-sats (btx:txout-value (first (btx:tx-outputs tx)))))
        (save-rotation node rec (list :plan plan :sats new-sats :vault-sats sats :cutoff cutoff
                                      :tx (unsigned-tx-hex tx)    ; rung 0 as planned on this tip (inspection only)
                                      :fee (- (+ sats (if splice-in (third splice-in) 0)) (reduce #'+ extras :key #'cdr) new-sats exits-cost dorm-cost)
                                      :dormancy-cost dorm-cost
                                      :premium (nth-value 6 (settlement (record-ledger rec) (height node) cutoff))
                                      :splice (and splice-in (list (bytes->hex (first splice-in)) (second splice-in) (third splice-in)))
                                      :ledger-hash (bytes->hex (rs:reserves-ledger-hash new)) :expiry expiry
                                      :ruleset (rs:reserves-ruleset new)
                                      :members (mapcar #'bytes->hex (rs:reserves-members new))))
        (log! node "rotation of ~a planned: ~a sats into the next vault, spending ~a:~a at tier ~a; recording its QuorumBegin next"
              (subseq (record-id-hex rec) 0 8) new-sats (subseq (bytes->hex txid) 0 16) vout tier-index)
        (values (btx:tx-txid tx) new-sats)))))

(defun plan-ladder (plan anchor collateral-msats)
  "DEP-03 §Fee ladder: the unsigned rungs ROTATE-VAULT's PLAN gives under ANCHOR (the chain hash
   the QuorumBegin extends) and COLLATERAL-MSATS (its collateral_amount)."
  (rot:build-ladder :vault-txid (hex->bytes (getf plan :vault-txid)) :vault-vout (getf plan :vault-vout)
                    :vault-sats (getf plan :vault-sats) :voters (getf plan :voters) :feerate (getf plan :feerate)
                    :locktime (getf plan :locktime) :new-vault-spk (hex->bytes (getf plan :new-vault-spk))
                    :extras (mapcar (lambda (e) (cons (hex->bytes (car e)) (cdr e))) (getf plan :extras))
                    :splice (let ((sp (getf plan :splice-in))) (and sp (list (hex->bytes (first sp)) (second sp) (third sp))))
                    :splice-vault-p (getf plan :splice-vault-p) :anchor anchor :collateral-msats collateral-msats
                    :max-rungs (or (getf plan :max-rungs) rot:+rungs+)))

(defun plan-prevouts (plan cur)
  (let ((sp (getf plan :splice-in)))
    (if sp
        (vector (cons (getf plan :vault-sats) (rs:reserves-spk cur)) (cons (third sp) (hex->bytes (fourth sp))))
        (vector (cons (getf plan :vault-sats) (rs:reserves-spk cur))))))

(defun sign-rotation-rungs (node rec qb-update &key (timeout 90))
  "DEP-03 Rotation ordering, steps 3-4: QB-UPDATE (final, published) names the rungs of the
   pending rotation.  Gather the spent vault's tier signatures on every rung from its members
   (rotation_sign, carrying QB-UPDATE: a member signs only rungs a final QuorumBegin names),
   assemble, verify, broadcast rung 0, publish every rung (Kind 9107) and keep them to
   rebroadcast and bump.  Returns rung 0's txid; signals when too few members sign (the
   rotation stays pending: DRIVE-ROTATION-REBROADCAST retries)."
  (let* ((r (or (pending-rotation node rec) (fail "no pending rotation")))
         (plan (getf r :plan))
         (rungs (mapcar (lambda (h) (btx:parse-tx (bw:make-reader (hex->bytes h)))) (getf r :rungs)))
         (cur (or (fr:spent-vault (spent-vault-updates rec) (getf plan :governing-seq)) (fail "the spent vault's QuorumBegin is gone")))
         (tier-index (getf plan :tier-index))
         (tier (nth tier-index (rs:reserves-tiers cur)))
         (leaf (nth tier-index (rs:reserves-leaves cur)))
         (prevouts (plan-prevouts plan cur))
         (vault-splice (getf plan :splice-vault-p))
         (hashes (mapcar (lambda (tx) (rot:tier-sighash tx 0 prevouts leaf)) rungs))
         (hashes1 (and vault-splice (mapcar (lambda (tx) (rot:tier-sighash tx 1 prevouts leaf)) rungs)))
         (keys (if (and (= (rs:tier-threshold tier) 1) (rs:tier-tie-breaker-p tier))
                   (list (up:x-only (node-pubkey node)))
                   (rs:tier-keys tier)))
         (me (up:x-only (node-pubkey node)))
         ;; (xonly sigs-per-rung splice-sigs-per-rung)
         (sigs (list (list me (mapcar (lambda (h) (schnorr:schnorr-sign (node-priv node) h (random-aux))) hashes)
                           (mapcar (lambda (h) (schnorr:schnorr-sign (node-priv node) h (random-aux))) hashes1))))
         (need (rs:tier-threshold tier)))
    (when (< (count-if (lambda (s) (member (first s) keys :test #'equalp)) sigs) need)
      (let ((responses (send-request node (record-id-hex rec) "rotation_sign"
                                     (w:json-object "quorum_begin" (base64-encode (up:encode-update qb-update))
                                                    "unsigned_rungs" (coerce (getf r :rungs) 'vector)
                                                    "tier_index" tier-index
                                                    "splice_in_outpoint" (let ((sp (getf plan :splice-in)))
                                                                           (and sp (format nil "~a:~a" (first sp) (second sp)))))
                                     :want (max 0 (- need (count-if (lambda (s) (member (first s) keys :test #'equalp)) sigs)))
                                     :timeout timeout :successes-only t)))
        (dolist (resp responses)
          (let ((res (w:jget resp "result")))
            (when (and (w:jget resp "success") res)
              (let* ((res (if (stringp res) (w:parse-json res) res))
                     (pk (up:x-only (hex->bytes (w:jget res "signer"))))
                     (ss (mapcar #'hex->bytes (coerce (or (w:jget res "signatures") #()) 'list)))
                     (ss1 (mapcar #'hex->bytes (coerce (or (w:jget res "splice_signatures") #()) 'list))))
                (when (and (member pk keys :test #'equalp) (not (assoc pk sigs :test #'equalp))
                           (= (length ss) (length hashes)) (every (lambda (h sg) (schnorr:schnorr-verify pk h sg)) hashes ss)
                           (or (not vault-splice)
                               (and (= (length ss1) (length hashes1)) (every (lambda (h sg) (schnorr:schnorr-verify pk h sg)) hashes1 ss1))))
                  (push (list pk ss ss1) sigs))))))))
    (let ((have (remove-if-not (lambda (s) (member (first s) keys :test #'equalp)) sigs)))
      (when (< (length have) need)
        (fail "rotation: only ~a of ~a signatures on its rungs" (length have) need))
      (let ((signed
              (loop for tx in rungs for i from 0
                    collect (let* ((ordered (mapcar (lambda (k) (let ((e (assoc k have :test #'equalp))) (and e (nth i (second e))))) keys))
                                   (s (rot:attach-tier-witness tx 0 cur tier-index ordered)))
                              (cond (vault-splice
                                     (rot:attach-tier-witness s 1 cur tier-index
                                                              (mapcar (lambda (k) (let ((e (assoc k have :test #'equalp))) (and e (nth i (third e))))) keys)))
                                    ((getf plan :splice-in) (attach-key-path-witness s 1 (key-path-signature node s 1 prevouts)))
                                    (t s))))))
        (dolist (s signed)
          (dotimes (i (length (btx:tx-inputs s)))
            (unless (rot:verify-spend s i prevouts) (fail "assembled rotation input ~a does not verify" i))))
        (let ((bytes (mapcar #'btx:serialize-tx signed)))
          (note-rotation-rungs node (btx:tx-txid (first signed)) bytes (up:update-block-height qb-update))
          (when (node-broadcast-fn node)
            (handler-case (funcall (node-broadcast-fn node) (first bytes))
              (error (c) (log! node "rotation ~a broadcast failed: ~a" (subseq (bytes->hex (btx:tx-txid (first signed))) 0 16) c))))
          (loop for b in bytes for i from 0
                do (bus:bus-publish (node-bus node) (w:rotation-tx-event (node-keypair node) (record-id-hex rec)
                                                                         (up:update-seq qb-update) (bytes->hex b) i)))
          (log! node "rotation of ~a broadcast after its QuorumBegin (seq ~a): ~a rungs signed by ~a"
                (subseq (record-id-hex rec) 0 8) (up:update-seq qb-update) (length signed) (length have))
          (clear-rotation node rec)
          (btx:tx-txid (first signed)))))))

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
          (values qu (record-reserves rec) (ignore-errors (sign-rotation-rungs node rec qu))))))
    (when rotation
      (let* ((new-msats (* 1000 (getf rotation :sats)))
             (ledger (record-ledger rec))
             (coll (+ (rotation-collateral ledger (getf rotation :vault-sats) (getf rotation :fee))
                      (- (* 1000 (+ (or (getf rotation :dormancy-cost) 0) (or (getf rotation :premium) 0))))
                      ;; DEP-20 §4: a splice's value goes to collateral unless told otherwise.
                      (if (getf rotation :splice)
                          (min (* 1000 (third (getf rotation :splice)))
                               (or splice-collateral-msats (* 1000 (third (getf rotation :splice)))))
                          0))))
        (setf funding-vout 0 amount-msats (- new-msats coll) collateral-msats coll)
        (unless (record-pinned rec)
          (setf (record-pinned rec)
                (cons (rs:build-reserves :operator (node-pubkey node) :members (mapcar #'hex->bytes (getf rotation :members))
                                         :ledger-hash (hex->bytes (getf rotation :ledger-hash)) :quorum-expiry (getf rotation :expiry)
                                         :ruleset (getf rotation :ruleset)
                                         :network (intern (string-upcase (node-network node)) :keyword))
                      (getf rotation :expiry)))))))
  (let* ((rotation (and (has-quorum-begin-p rec) (pending-rotation node rec)))
         (ledger (record-ledger rec))
         (staged (lg:ledger-next-quorum-members ledger))
         (members (mapcar #'lg:member-pubkey staged))
         (pinned (or (record-pinned rec) (progn (prepare-quorum node rec :ruleset ruleset :expiry-blocks expiry-blocks)
                                                 (record-pinned rec))))
         (reserves (car pinned)) (expiry (cdr pinned)))
    (unless (equalp (rs:reserves-members reserves) members)
      (fail "staged members changed since the reserves were prepared; prepare again"))
    (flet ((build-op (anchor)
             ;; DEP-03: a rotation's rungs carry the chain hash the QuorumBegin extends, so they are
             ;; built here, on the tip, under the append lock.
             (let* ((rungs (and rotation
                                (or (plan-ladder (getf rotation :plan) anchor collateral-msats)
                                    (fail "the rotation leaves the new vault below dust"))))
                    (txid (if rungs (btx:tx-txid (first rungs)) funding-txid))
                    (op (list :type :quorum-begin :reserves-id (rs:reserves-address reserves)
                              :spending-txid (if rungs txid spending-txid) :new-outpoint-txid txid :new-outpoint-vout funding-vout
                              :amount amount-msats :quorum-expiry expiry :ledger-hash (rs:reserves-ledger-hash reserves)
                              :quorum-members members :collateral-amount collateral-msats
                              :quorum-member-ledger-ids (mapcar #'lg:member-ledger-id staged)
                              :protocol-version (rs:reserves-ruleset reserves)
                              :max-op-expiry-blocks *max-op-expiry-blocks*)))
               (when rungs
                 (unless (= (btx:txout-value (first (btx:tx-outputs (first rungs)))) (getf rotation :sats))
                   (fail "the rotation's new vault moved since it was planned; rotate-vault again"))
                 (setf (getf (record-rotation rec) :rungs) (mapcar #'unsigned-tx-hex rungs)))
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
                             (when rungs (list :rotation-rungs (apply #'cat (mapcar #'btx:tx-txid rungs))))))
                   op))))
      (let ((update (append-operation node rec nil :op-fn #'build-op
                                      ;; DEP-06: the QuorumBegin is the answer to a challenge of its rungs;
                                      ;; recorded below the spent tier's floor, nothing answers them.
                                      ;; ADVERSARY :skip-answer-floor — an operator that records the
                                      ;; QuorumBegin at DEP-05's requirement alone, as before 2026-11-19
                                      ;; (red team: the members' rung gate is what must stop it).
                                      :tier-floor (when (and rotation (not (getf (node-adversary node) :skip-answer-floor)))
                                                    (let* ((plan (getf rotation :plan))
                                                           (cur (fr:spent-vault (spent-vault-updates rec) (getf plan :governing-seq))))
                                                      (when cur
                                                        (multiple-value-bind (keys need) (fr:answer-cosign-need cur (getf plan :tier-index))
                                                          (cons keys need)))))
                                      :staged-floor (and (null rotation) (custody-acquired-p rec)))))
        (setf (record-reserves rec) reserves (record-pinned rec) nil)
        (if (null rotation)
            (values update reserves nil)
            (progn
              ;; Persisted before anyone signs: a restart resumes at the signatures.
              (save-rotation node rec (append (list :qb-seq (up:update-seq update)) (record-rotation rec)))
              (values update reserves
                      (handler-case (sign-rotation-rungs node rec update)
                        (error (c) (log! node "rotation of ~a recorded at seq ~a; its rungs await signatures: ~a"
                                         (subseq (record-id-hex rec) 0 8) (up:update-seq update) c)
                          nil)))))))))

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
                             (when (and a (not (lg::accept-taken-over ledger)))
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
        (#.w:+kind-lottery-reveal+ (handle-reveal node event))
        (#.w:+kind-rotation-tx+ (handle-rotation-tx node event))
        (#.w:+kind-spend-challenge+ (handle-spend-challenge node event))
        (#.w:+kind-challenge-answer+ (handle-challenge-answer node event)))
    (error (e) (log! node "event ~a (kind ~a from ~a): ~a" (subseq (ev:event-id event) 0 8) (ev:event-kind event) (subseq (ev:event-pubkey event) 0 8) e))))

(defun handle-response (node event)
  (let ((wt (gethash (w:event-request-id event) (node-pending node))))
    (unless wt
      ;; An answer to a cosign request after its round's deadline: kept for the retry.
      (let ((data (gethash (w:event-request-id event) (node-late-cosign-requests node))))
        (when data (keep-late-cosignature node data (w:parse-json (ev:event-content event)))))
      (let ((sh (gethash (w:event-request-id event) (node-rearm-late-requests node))))
        (when sh (keep-rearm-signature node sh (w:parse-json (ev:event-content event)) :late t)))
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
  ;;   :depositor        anyone; the operation inside carries the deposit's authorisation
  ;;   :evidence         anyone; we sign only what we rebuild, or act only on what proves itself
  ;;   :anyone           anyone, by design
  ;;   :adversary        nobody: answered only under a red-team switch
  ;; about:
  ;;   :operated  a ledger we operate      :any  the handler judges from what it holds
  ;;   :addressed only when the p tag is ours
  '(("cosign_update"         :evidence        :any)
    ("cosign_offer"          :ledger-operator :any)
    ("cosign_invoice"        :ledger-operator :any)
    ("consent_request"       :evidence        :any)
    ("rotation_sign"         :evidence        :any)
    ("acquisition_sign"      :evidence        :any)
    ("confiscation_sign"     :evidence        :any)
    ("lottery_subset_attest" :evidence        :any)
    ("lottery_rearm_sign"    :evidence        :any)
    ("lottery_reveal"        :evidence        :any)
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
               ((not (speaks-for-p (lg:ledger-operator-key (record-ledger rec)) (ev:event-pubkey event)
                                   (ev:first-tag-value event "v") (ev:first-tag-value event "va")))
                (format nil "~a is for this ledger's operator, not ~a" action (subseq (ev:event-pubkey event) 0 8)))
               ((let ((named (w:jget params "operator_id")))
                  (and named (not (equalp named (bytes->hex (lg:ledger-operator-key (record-ledger rec)))))))
                "not this ledger's operator")))
        ((:depositor :evidence :anyone) nil)))))

(defun handle-request (node event)
  ;; Addressed requests (a "p" tag) for someone else are not ours: the reference
  ;; CLI talks to its own daemon this way, encrypted, over the same relay.
  (let ((to (ev:first-tag-value event "p")))
    (when (and to (string/= to (k:public-hex (node-keypair node))))
      (return-from handle-request nil)))
  ;; ADVERSARY :mute — a member that answers nothing at all (no cosign, no rotation_sign):
  ;; a watcher that only replicates.
  (when (getf (node-adversary node) :mute) (return-from handle-request nil))
  (let ((action (w:event-action event)) (params (w:parse-json (ev:event-content event))))
    (multiple-value-bind (why silent) (request-refusal node event action params)
      (when why
        (cond ((and silent (eq (second (request-rule action)) :operated)
                    ;; Not ours to operate yet: say so, or a wallet times out on every request.
                    (let* ((rec (find-record node (w:event-ledger-id event)))
                           (f (and rec (find-fork node (record-id-hex rec) (node-pubkey node)))))
                      (and f (custody-acquired-p f) (acquire-binds-p node f))))
               (respond node event nil :error "we took custody of this ledger and are establishing its new quorum; retry"))
              ((not silent)
               (log! node "refused ~a from ~a: ~a" action (subseq (ev:event-pubkey event) 0 8) why)
               (respond node event nil :error why)))
        (return-from handle-request nil)))
    (dispatch-request node event action params)))

(defun dispatch-request (node event action params)
  "Answer ACTION, which REQUEST-REFUSAL let through."
  (cond ((string= action "cosign_update") (handle-cosign node event params))
        ((string= action "confiscation_sign") (handle-confiscation-sign node event params))
        ((string= action "theft_sign") (handle-theft-sign node event params))
        ((string= action "rotation_sign") (handle-rotation-sign node event params))
        ((string= action "acquisition_sign") (handle-acquisition-sign node event params))
        ((string= action "cosign_offer") (handle-cosign-offer node event params))
        ((string= action "lottery_subset_attest") (handle-lottery-subset-attest node event params))
        ((string= action "lottery_rearm_sign") (handle-lottery-rearm-sign node event params))
        ((string= action "lottery_reveal") (handle-lottery-reveal-request node event params))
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

(defun handle-update (node event)
  (let* ((update (w:event->update event))
         (id (bytes->hex (up:update-ledger-id update)))
         (rec (and (not (lagging-p node id)) (find-record node id)))
         (signer (up:update-operator-id update)))
    ;; Before anything else is spent on it, a relay fetch above all: anyone can publish this.
    (when (and rec (not (up:authentic-p update)))
      (log! node "ignored an update on ~a at seq ~a that its author did not sign" (subseq id 0 8) (up:update-seq update))
      (return-from handle-update nil))
    (when rec
      (cond
        ;; The operator's own chain.
        ((and (not (record-owned-p rec)) (equalp signer (lg:ledger-operator-key (record-ledger rec))))
         (let ((ledger (record-ledger rec)))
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
        ;; updates (regtest 1121-next4c: confiscation-answer's blind judge saw every member's fork
        ;; and arm on the live subscription, confiscated itself, and had nothing to challenge).
        ((relay-blind-p node id) nil)
        ;; A quorum member's dispute fork (or its continuation).
        ((not (equalp signer (node-pubkey node)))
         (ingest-member-update node rec id signer update)
         ;; the new custodian's QuorumBegin makes its fork the ledger's base
         (when (eq (%op-type update) :quorum-begin) (promote-acquired node id)))))))

;;; DEP-03 "The dispute": a disputant's counted DisputeEnter is a function of the SET of its
;;; updates, never of their order (two honest nodes receive them in different orders).

(defun entry-order< (a b)
  "The canonical order of one disputant's DisputeEnters: sequence; at one sequence a punitive entry
   before a quorum_expired one; then content hash ascending."
  (let ((sa (up:update-seq a)) (sb (up:update-seq b)))
    (if (/= sa sb) (< sa sb)
        (let ((ea (expiry-reason-p (op:field (op:update-op a) :reason)))
              (eb (expiry-reason-p (op:field (op:update-op b) :reason))))
          (if (not (eq ea eb)) eb
              (let ((ha (up:content-hash a)) (hb (up:content-hash b)))
                (loop for x across ha for y across hb
                      when (/= x y) return (< x y) finally (return nil))))))))

(defun counted-entry (enters acquired-p)
  "Of one disputant's ENTERS (all at or above Q), the one it takes part through: in ENTRY-ORDER<,
   the first, replaced by each later one at a higher sequence unless ACQUIRED-P of the counted
   entry (its fork carries its author's DisputeAcquire), which nothing supersedes.  DISPUTE-SCOPE
   and the ingest (INGEST-MEMBER-UPDATE) both ask this, as deposits-rust's
   rotation_order::dispute_scope does.  Vector enter_after_yield.txt (every permutation)."
  (let* ((es (sort (remove-duplicates (copy-list enters) :test #'equalp :key #'up:content-hash) #'entry-order<))
         (cur (first es)))
    (dolist (e (rest es) cur)
      (when (funcall acquired-p cur) (return cur))
      (when (> (up:update-seq e) (up:update-seq cur)) (setf cur e)))))

(defun fork-acquired-p (updates enter)
  (some (lambda (u) (eq (%op-type u) :dispute-acquire)) (fork-from updates enter)))

(defvar *side-fork-limit* 512 "At most this many held updates per disputant's other forks.")

(defun side-key (id signer) (fork-key id signer))

(defun pool-counted (rec pool)
  "The counted entry among POOL (one disputant's updates of REC's ledger): its enters at or above
   Q (REC's latest QuorumBegin at or below their highest fork point), COUNTED-ENTRY."
  (let* ((enters (remove-if-not (lambda (u) (eq (%op-type u) :dispute-enter)) pool))
         (top (and enters (reduce #'max enters :key (lambda (u) (op:field (op:update-op u) :last-valid-sequence)))))
         (q (and top (record-latest rec :quorum-begin :below (1+ top))))
         (in (remove-if (lambda (u) (and q (< (op:field (op:update-op u) :last-valid-sequence) (up:update-seq q)))) enters)))
    (and in (counted-entry in (lambda (e) (fork-acquired-p pool e))))))

(defun ingest-member-update (node rec id signer update)
  "A quorum member's dispute fork (or its continuation).  The fork we hold for it is the one its
   counted DisputeEnter opens (POOL-COUNTED over everything it sent us of this ledger, whatever
   the order it arrived in); its other updates are held aside (NODE-SIDE-FORKS) until they are
   counted or pruned, so a late DisputeAcquire on a superseded fork, or an earlier entry arriving
   after a later one, moves us to the same fork every member holds."
  (bt:with-recursive-lock-held ((node-ingest-lock node)) (%ingest-member-update node rec id signer update)))

(defun %ingest-member-update (node rec id signer update)
  (let* ((o (op:decode-operation (up:update-message update)))
         (f (find-fork node id signer))
         (key (side-key id signer)))
    (when (and f (record-owned-p f))
      (return-from %ingest-member-update (%ingest-on-fork node f update)))
    (unless (member signer (lg:ledger-quorum-members (record-ledger rec)) :key #'lg:member-pubkey :test #'equalp)
      (return-from %ingest-member-update (and f (%ingest-on-fork node f update))))
    (cond ((and f (on-fork-p f update)) (%ingest-on-fork node f update))
          ((and f (not (eq (op:operation-type o) :dispute-enter)) (> (up:update-seq update) (1+ (up:update-seq (tip f))))
                (not (side-chains-p (gethash key (node-side-forks node)) update)))
           ;; a gap on the fork we hold (a burst out of order): CATCH-UP-FORK, as before; what still
           ;; does not land on it is held aside, never dropped
           (handler-case (%ingest-on-fork node f update)
             (error (e) (log! node "fork of ~a by ~a: seq ~a held aside (~a)" (subseq id 0 8) (subseq (bytes->hex signer) 0 8)
                              (up:update-seq update) e)))
           (unless (on-fork-p f update) (hold-aside node key update)))
          ((null f)
           (if (and (eq (op:operation-type o) :dispute-enter) (chains-to-base-p rec update))
               (let ((fork (make-fork node rec (op:field o :last-valid-sequence) signer)))
                 (accept-update node fork update)
                 (log! node "fork of ~a by ~a at seq ~a" (subseq id 0 8) (subseq (bytes->hex signer) 0 8) (op:field o :last-valid-sequence)))
               (hold-aside node key update)))
          (t (hold-aside node key update)))
    (recount-disputant node rec id signer)))

(defun on-fork-p (fork update)
  "UPDATE continues FORK (its previous_hash is FORK's tip's chain hash), or FORK already holds it."
  (let ((tp (tip fork)))
    (or (and tp (equalp (up:update-prev-hash update) (up:chain-hash tp)))
        ;; the newest 64, without LENGTH: a fork's history list runs on into its base's
        (let ((n 0) (h (up:content-hash update)))
          (do-history (u fork)
            (when (equalp h (up:content-hash u)) (return t))
            (when (>= (incf n) 64) (return nil)))))))

(defun side-chains-p (side update)
  (some (lambda (u) (equalp (up:update-prev-hash update) (up:chain-hash u))) side))

(defun %ingest-on-fork (node fork update)
  ;; a burst published out of order (the reference appends its QuorumAddMembers and DisputeArmed
  ;; at once): fill the gap first, or the fork never arms here
  (when (> (up:update-seq update) (1+ (lg:ledger-sequence (record-ledger fork))))
    (catch-up-fork node fork (1- (up:update-seq update))))
  (accept-update node fork update))

(defun hold-aside (node key update)
  (let ((side (gethash key (node-side-forks node))))
    (unless (find (up:content-hash update) side :key #'up:content-hash :test #'equalp)
      (setf (gethash key (node-side-forks node))
            (let ((l (cons update side))) (if (> (length l) *side-fork-limit*) (subseq l 0 *side-fork-limit*) l)))
      (save-side-forks node))))

(defun fork-own-pool (fork signer)
  "FORK's own updates by SIGNER past its fork point: the history is newest first, and past the
   fork point every update is the disputant's."
  (let ((out '()))
    (do-history (u fork) (unless (equalp (up:update-operator-id u) signer) (return)) (push u out))
    (nreverse out)))

(defun chain-from (pool root)
  "ROOT and every update of POOL chained from it (continuation entries included), by sequence."
  (let ((hashes (make-hash-table :test #'equalp)) (out (list root)))
    (setf (gethash (up:chain-hash root) hashes) t)
    (dolist (u (sort (copy-list pool) #'< :key #'up:update-seq) (nreverse out))
      (when (and (not (eq u root)) (gethash (up:update-prev-hash u) hashes))
        (setf (gethash (up:chain-hash u) hashes) t)
        (push u out)))))

(defun chain-root (pool u)
  "The first update of the chain U is on, walking previous_hash back through POOL."
  (loop for p = (find (up:update-prev-hash u) pool :key #'up:chain-hash :test #'equalp)
        while (and p (not (eq p u))) do (setf u p))
  u)

(defun chains-to-base-p (rec enter)
  "ENTER's previous_hash is the chain hash of REC's update at its last_valid_sequence."
  (let* ((lvs (op:field (op:update-op enter) :last-valid-sequence))
         (at (and (integerp lvs) (record-update-at rec lvs))))   ; indexed, not a walk of the history
    (and at (equalp (up:update-prev-hash enter) (up:chain-hash at)))))

(defun drain-aside (node key fork)
  "Move onto FORK, in order, what is held aside under KEY and now continues it."
  (loop for u = (find-if (lambda (u) (on-fork-p fork u)) (gethash key (node-side-forks node)))
        while u
        do (setf (gethash key (node-side-forks node)) (remove u (gethash key (node-side-forks node)) :test #'eq))
           (save-side-forks node)
           (ignore-errors (accept-update node fork u))
           (unless (and (tip fork) (equalp (up:content-hash (tip fork)) (up:content-hash u)))
             (return))))

(defun recount-disputant (node rec id signer)
  "Hold the fork SIGNER's counted DisputeEnter is on (POOL-COUNTED over the fork we hold and
   everything held aside): what continues the fork we hold is moved onto it first; when the counted
   entry is on another chain, and that chain is complete back to REC, swap: the fork we hold goes
   aside and the counted one is rebuilt from its first entry with its whole chain."
  (let ((key (side-key id signer)))
    (let ((f (find-fork node id signer))) (when f (drain-aside node key f)))
    (let* ((f (find-fork node id signer))
           (side (gethash key (node-side-forks node)))
           (mine (and f (fork-own-pool f signer)))
           (pool (append mine side))
           (counted (and side (pool-counted rec pool)))
           (root (and counted (not (member counted mine :test #'eq)) (chain-root pool counted))))
      (when (and root (eq (%op-type root) :dispute-enter) (chains-to-base-p rec root))
        (let ((chain (chain-from pool root)))
          (when f (retire-fork node f :superseded t))
          (let ((fork (make-fork node rec (op:field (op:update-op root) :last-valid-sequence) signer)))
            (dolist (u chain) (ignore-errors (accept-update node fork u)))
            (setf (gethash key (node-side-forks node)) (set-difference pool chain :test #'eq))
            (save-side-forks node)
            (drain-aside node key fork))
          (log! node "fork of ~a by ~a: its counted DisputeEnter is seq ~a (DEP-03, set-wise)" (subseq id 0 8)
                (subseq (bytes->hex signer) 0 8) (up:update-seq counted)))))))

(defun save-side-forks (node)
  (when (node-data-dir node)
    (ensure-directories-exist (node-data-dir node))
    (with-open-file (out (merge-pathnames "side-forks.sexp" (node-data-dir node)) :direction :output :if-exists :supersede)
      (with-standard-io-syntax
        (prin1 (loop for k being the hash-keys of (node-side-forks node) using (hash-value v)
                     when v collect (cons k (mapcar (lambda (u) (bytes->hex (up:encode-update u))) v)))
               out)))))

(defun load-side-forks (node)
  (let ((f (and (node-data-dir node) (probe-file (merge-pathnames "side-forks.sexp" (node-data-dir node))))))
    (when f
      (with-open-file (in f)
        (loop for (k . us) in (with-standard-io-syntax (let ((*read-eval* nil)) (read in nil '())))
              do (setf (gethash k (node-side-forks node)) (mapcar (lambda (h) (up:decode-update (hex->bytes h))) us)))))))

(defun accept-update (node rec update)
  "Validate an operator's update against our replica and apply it, one writer at a time."
  (sb-thread:with-recursive-lock ((record-apply-lock rec))
    (let ((r (%accept-update node rec update)))
      (when (eq r :applied) (apply-early node rec))
      r)))

(defun report-conflict (node rec update)
  "Same sequence, different content, both signed by the operator: equivocation, whether UPDATE's
   rival is the one we applied or another we hold and could not apply (HOLD-EARLY)."
  (when (and (not (record-fork-p rec))            ; a fork's is not the operator's
             (member (node-pubkey node) (lg:ledger-quorum-members (record-ledger rec)) :key #'lg:member-pubkey :test #'equalp))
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
  (multiple-value-bind (required signers tier operator-alone allowed)
      (lg:cosign-requirement ledger op (up:update-block-height update))
    (declare (ignore tier operator-alone))
    (cond ((not allowed) (values nil :uncosignable))
          ((and (zerop required) (null (up:update-cosignatures update))) t)
          (t (up:verify-cosignatures update :quorum (mapcar #'lg:member-pubkey signers) :threshold required)))))

(defun %accept-update (node rec update)
  (let ((ledger (record-ledger rec)) (op (op:decode-operation (up:update-message update))))
    (unless (up:authentic-p update) (fail "bad operator signature or cosignature at seq ~a" (up:update-seq update)))
    (when (and (record-fork-p rec) (not (equalp (up:update-operator-id update) (record-fork-operator rec))))
      (fail "fork update not signed by the fork's operator"))
    (when (<= (up:update-seq update) (lg:ledger-sequence ledger))
      (report-conflict node rec update)
      (return-from %accept-update :echo))
    ;; A dispute's winner's chain re-read from our own file (CLD_VERIFY_ON_LOAD): its DisputeEnter
    ;; opened a fork, which no quorum cosigns; the fold clears the quorum there.
    (multiple-value-bind (ok why) (if (and *replaying* (eq (op:operation-type op) :dispute-enter))
                                      (values (null (up:update-cosignatures update)) "a cosigned DisputeEnter")
                                      (cosigned-p ledger op update))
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
                    (when v (lg::fail :non-conforming v))
                    (lg:apply-update-atomically ledger update))
      (lg:ledger-error (e)
        ;; Signed by the operator, cosigned by the threshold, the next sequence —
        ;; and the rules reject it.  That is provable fraud, not a glitch to retry.
        (report-non-conforming node rec update e)
        (error e)))
    (record-push rec update)
    (save-record node rec)
    (run-hooks node rec update)
    :applied))

;;; Following a ledger we are not a member of (couriers, watchers): bootstrap a
;;; replica from what the relays hold, then keep it current like any replica.

(defvar *cut-read* nil "Set when a relay read was cut short or not made or failed: what was read is not all there is (WITH-WHOLE-READS).")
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
(defvar *view-reads* nil
  "While a judge's view judges a member's ground: the other ledgers it has read for it, a table.")
(defparameter *view-read-limit* 16
  "The ledgers one entry's proof may have a judge read in its first pass that follows none of them, those
   its nested disputes rest on among them.  Past it the ground is not judged yet, and the next pass may
   read twice as many: a limit on a pass, never on the verdict.  One on the verdict would be a rule of
   cl's alone: deposits-rust judges a proof however many ledgers it rests on.")
(defparameter *view-read-wait* 30
  "Seconds before an entry's ground that stayed not judged is read for again; twice as long after each
   pass.  With the limit doubling too, an entry has a judge read some 32 ledgers a minute at most, however
   many disputes its signer nests: no number bounds those, only that each is a ledger whose vault was spent.")
(defparameter *view-read-longest-wait* 3600 "The longest such wait for a ground that was within the limit: what it lacks may turn up.")
(defvar *view-read-clock* #'get-universal-time)
(defvar *view-reads-allowed* 0 "The ledgers the ground being judged may have read in this pass.")

(defun root-node (node) (loop while (node-parent node) do (setf node (node-parent node))) node)

(defparameter *view-verdict-seconds* 600
  "How long the verdict on an entry's ground that other ledgers were read for holds before they are read
   again: a view keeps none, and an answer, however late, rebuts a lapsed challenge.")

(defun call-with-view-reads (judge key account sharers judge-it)
  "JUDGE-IT's (values ok why unknown) for the entry KEY (its chain hash), reading other ledgers by JUDGE's
   node on ACCOUNT's allowance (READS-ACCOUNT; NIL reads nothing); or no verdict, and nothing read, while
   the wait after an earlier pass lasts.  SHARERS entries read on one account and take turns, so one coin
   named under many keys is read for as one, and none of them can keep the others out for good.  An
   account is (times past the limit, passes, earliest next, who had a turn), kept on the node: a new view
   begins no new count."
  (if (or *view-reads* (null account) (node-bus judge))     ; nested: its reads count for the entry being judged
      (let ((*view-reads* (and account *view-reads*))) (funcall judge-it))
      (let ((passes (node-view-read-passes (root-node judge))) (now (funcall *view-read-clock*)))
        (destructuring-bind (&optional (at 0) ok why) (gethash (list :verdict key) passes)
          (when (< now at) (return-from call-with-view-reads (values ok why))))
        (destructuring-bind (past tries next turns) (gethash account passes '(0 0 0 ()))
          (when (>= (length turns) sharers) (setf turns '()))
          (if (or (< now next) (member key turns :test #'equalp))
              (values nil "not judged yet: the ledgers its proof rests on are read again later" :unknown)
              (let ((*view-reads* (make-hash-table :test #'equal)) (*view-reads-allowed* (ash *view-read-limit* past)))
                (multiple-value-bind (ok why unknown) (funcall judge-it)
                  (cond (unknown
                         (let ((over (gethash :past *view-reads*)) (wait (ash *view-read-wait* tries)))
                           (setf (gethash account passes) (list (if over (1+ past) past) (1+ tries)
                                                                (+ now (if over wait (min wait *view-read-longest-wait*))) (cons key turns)))))
                        (t (setf (gethash (list :verdict key) passes) (list (+ now *view-verdict-seconds*) ok why))
                           (if (= sharers 1)
                               (remhash account passes)
                               (setf (gethash account passes) (list past tries next (cons key turns))))))
                  (values ok why unknown))))))))

(defun relay-bus (node &optional id-hex)
  "NODE's relays, or, of a judge's view (DISPUTE-VIEW), those of the node it is a view of, to read ID-HEX
   by.  A ground may rest on another ledger (a vault spend, an obligation, a migration): with no relay to
   read it from, a judge that did not follow the disputed ledger found every such ground \"not judged
   yet\", and the honest confiscation unexcused (regtest b19e890e and others, 2026-12-16).  Only for the
   entry of a seated member or of one with a real pledge (READS-ACCOUNT), and so many ledgers for each in a
   pass (*VIEW-READ-LIMIT*): anyone can enter, with a proof naming one huge ledger after another."
  (cond ((node-bus node))
        ((or (null *view-reads*) (null (node-parent node))) (fail "no relay to read ~a from" (subseq (or id-hex "it") 0 (min 8 (length (or id-hex "it"))))))
        (t (when (and id-hex (not (gethash id-hex *view-reads*)))
             (when (>= (hash-table-count *view-reads*) *view-reads-allowed*)
               (setf (gethash :past *view-reads*) t)
               (fail "its proof rests on more than ~a ledgers we do not follow: the next pass reads on" *view-reads-allowed*))
             (setf (gethash id-hex *view-reads*) t))
           (relay-bus (node-parent node)))))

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
                     (or (null only) (and (not (eq only :none)) (equalp (up:update-operator-id u) only)))
                     (authentic-memo-p u))
            (setf (gethash k seen) t) (push u out))))
      (sort out #'< :key #'up:update-seq))))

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
  (sb-thread:with-recursive-lock ((record-apply-lock rec)) (%catch-up node rec)))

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
                     (equalp (up:update-operator-id u) (lg:ledger-operator-key ledger))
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

(defun catch-up-fork (node fork &optional upto)
  "Another member's dispute fork past whose tip an update arrived (or, at startup, any it
   published while we were down): apply that operator's updates from the relays, in order,
   to UPTO (default 200 past our tip).  Returns how many applied."
  (sb-thread:with-recursive-lock ((record-apply-lock fork)) (%catch-up-fork node fork upto)))

(defun %catch-up-fork (node fork upto)
  (let* ((ledger (record-ledger fork)) (lo (1+ (lg:ledger-sequence ledger))) (n 0))
    (dolist (u (handler-case (ledger-updates-from-relays node (record-id-hex fork) :from lo :to (or upto (+ lo 199)))
                 (error (e) (log! node "fork catch-up on ~a: fetch failed: ~a" (subseq (record-id-hex fork) 0 8) e) '()))
               n)
      (when (and (= (up:update-seq u) (1+ (lg:ledger-sequence ledger)))
                 (equalp (up:update-operator-id u) (record-fork-operator fork))
                 (chains-on-p fork u))
        (handler-case (when (eq (accept-update node fork u) :applied) (incf n))
          (lg:ledger-error (e)
            (log! node "fork catch-up on ~a by ~a stopped at seq ~a: ~a" (subseq (record-id-hex fork) 0 8)
                  (subseq (bytes->hex (record-fork-operator fork)) 0 8) (up:update-seq u) e)
            (return n))
          (error (e)
            (log! node "fork catch-up on ~a by ~a: not seq ~a: ~a" (subseq (record-id-hex fork) 0 8)
                  (subseq (bytes->hex (record-fork-operator fork)) 0 8) (up:update-seq u) e)))))))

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
  (if (record-fork-p rec) (catch-up-fork node rec seq) (catch-up node rec)))

(defun catch-up-all (node)
  "At startup: every replica we cosign, before the first cosign request arrives."
  (loop for id being the hash-keys of (node-ledgers node) using (hash-value rec)
        do (cond ((not (record-p rec)) (log! node "catch-up: ~a holds ~s, not a record; dropped" id rec)
                                       (remhash id (node-ledgers node)))
                 ((record-owned-p rec))
                 ((record-fork-p rec) (ignore-errors (catch-up-fork node rec)))
                 (t (ignore-errors (catch-up node rec))))))

;;; A COSIGNED UPDATE WE NEVER RECEIVED (signet, 2026-12-12, ledger F).  ref4 committed seq 722066
;;; of 5effb9e8 with our late cosignatures in an 18% relay-drop window; the committed update never
;;; reached the four cl members, the relay had no copy for COSIGN-CATCH-UP to fetch, and every later
;;; request was refused "expected seq 722066" until the quorum expired and the ledger was
;;; confiscated (cld1 alone: 2779 refusals).  The same froze our replica of D at 794552.  Three ways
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
    (sb-thread:with-recursive-lock ((record-apply-lock rec))
      (let ((ledger (record-ledger rec))
            (operator (if (record-fork-p rec) (record-fork-operator rec) (lg:ledger-operator-key (record-ledger rec)))))
        (dolist (u updates)
          (let ((next (1+ (lg:ledger-sequence ledger))))
            (cond ((< (up:update-seq u) next)                         ; held already, or its rival
                   (unless (record-fork-p rec) (note-rival node rec u)))
                  ((or (> (up:update-seq u) next) (>= (up:update-seq u) below)) (return))
                  ;; the rules already refused the operator's update at this sequence
                  ((eql (gethash (record-id-hex rec) (node-refused node)) next) (return))
                  ((not (and (equalp (up:update-ledger-id u) id) (equalp (up:update-operator-id u) operator)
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
    (if colon
        (find-fork node (subseq key 0 colon) (hex->bytes (subseq key (1+ colon))))
        (let ((r (find-record node key))) (and r (not (record-fork-p r)) r)))))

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
    (some (lambda (e) (and (member (node-pubkey node) (op:field (op:update-op (cdr e)) :quorum-members) :test #'equalp) t)) latest)))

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
        (if (or (member (node-pubkey node) (lg:ledger-quorum-members l) :key #'lg:member-pubkey :test #'equalp)
                (member (node-pubkey node) (lg:ledger-next-quorum-members l) :key #'lg:member-pubkey :test #'equalp))
            (progn (log! node "rebuilt our replica of ~a from the relay (seq ~a)" (subseq id-hex 0 8) (lg:ledger-sequence l))
                   (remhash id-hex (node-not-ours node)) (save-record node rec) rec)
            ;; Not in its quorum any more, but a fork of it we hold is built on this replica:
            ;; dropping the file lost every such fork at the next restart ("fork file before its
            ;; base ledger"), and with them the custodian's chain we were asked to consent to
            ;; (signet soak, 2026-10-28, ledger E after custody moved).
            (if (forks-of node id-hex)
                (progn (save-record node rec) rec)
                (progn (remhash id-hex (node-ledgers node))
                       (let ((f (merge-pathnames (record-file-name rec) (node-data-dir node)))) (when (probe-file f) (delete-file f)))
                       nil))))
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
                         (equalp (up:update-operator-id u) (lg:ledger-operator-key (record-ledger rec))))
                     (chains-on-p rec u)
                     (up:authentic-p u))
            ;; One short of its cosignatures is passed over: the genuine one may be beside it.
            (handler-case (accept-update node rec u)
              (lg:ledger-error (e) (error e))
              (error (e) (log! node "following ~a: not seq ~a: ~a" (subseq id-hex 0 8) (up:update-seq u) e)))))
        (setf (gethash id-hex (node-ledgers node)) rec)
        ;; ...and on past a custody change: the winner's chain, once its DisputeAcquire binds.
        (ignore-errors (adopt-custodian node rec))
        rec)))

;;; ---------------------------------------------------------------------------
;;; Inbound: cosign_update (we are a quorum member of this ledger)

(defun member-ledger-hash (node)
  "The content hash of our own ledger's latest update — what we vouch with."
  (let ((own (own-ledger node)))
    (if (and own (tip own)) (up:content-hash (tip own)) (make-array 32 :element-type '(unsigned-byte 8)))))

(defun handle-cosign (node event params)
  (let* ((rec (let ((fo (w:jget params "fork_operator")))
                (promote-acquired node (w:event-ledger-id event))
                (if fo
                    (or (find-fork node (w:event-ledger-id event) (hex->bytes fo))
                        ;; the fork is its ledger's base here already (PROMOTE-FORK)
                        (let ((r (find-record node (w:event-ledger-id event))))
                          (and r (equalp (lg:ledger-operator-key (record-ledger r)) (hex->bytes fo)) r)))
                    ;; A winner that names no fork (deposits-rust makes the fork its base at once)
                    ;; means the chain its DisputeAcquire moved custody to.
                    (or (acquired-fork node (w:event-ledger-id event))
                        (find-record node (w:event-ledger-id event))
                        ;; A ledger we do not hold — perhaps a replica we LOST (see
                        ;; save-record).  Rebuild it from the relay; keep it only if
                        ;; its quorum names us, and cosign again from here on.
                        (refollow-if-member node (w:event-ledger-id event))))))
         (data (hex->bytes (w:jget params "cosign_data_hex")))
         (seq (w:jget params "sequence_number")))
    (cond
      ((or (null rec) (record-owned-p rec)) nil)      ; not a ledger we replicate
      ;; FAULT :refuse-cosign — a member that cosigns nothing (a member declining past expiry,
      ;; one at a time: the answer-floor gate needs fewer cosigners than DEP-05 alone requires).
      ((getf (node-adversary node) :refuse-cosign) nil)
      ;; Only a member (or a staged member, for the QuorumBegin that promotes it) answers.
      ((not (let ((l (record-ledger rec)))
              (or (member (node-pubkey node) (lg:ledger-quorum-members l) :key #'lg:member-pubkey :test #'equalp)
                  (member (node-pubkey node) (lg:ledger-next-quorum-members l) :key #'lg:member-pubkey :test #'equalp))))
       nil)
      ((not (and (>= (length data) 112) (= (length data) (+ 112 (le->int (subseq data 108 112))))))
       (respond node event nil :error "malformed cosign_data"))
      (t
       ;; DEP-02 v2 cosign_data: seq8 || ledger_id32 || height4 || block_hash32 || prev32 || len4 || message.
       ;; We sign exactly these, so we check what they claim.
       (let* ((ledger (record-ledger rec))
              (ledger-id (subseq data 8 40)) (block-height (le->int (subseq data 40 44)))
              (block-hash (subseq data 44 76)) (prev (subseq data 76 108)) (message (subseq data 112))
              (candidate (up:make-signed-update :operator-id (lg:ledger-operator-key ledger) :ledger-id ledger-id
                                                :seq seq :prev-hash prev :message message
                                                :block-height block-height :block-hash block-hash)))
         (handler-case
             (progn
               (unless (equalp ledger-id (hex->bytes (record-id-hex rec))) (fail "ledger_id mismatch"))
               ;; DEP-18 "advertising is a promise": we never cosign under a ruleset whose rules we
               ;; do not enforce, even if seated.
               (let ((r (lg:ledger-active-ruleset ledger)))
                 (when (and r (not (member r lg:+supported-rulesets+ :test #'string=)))
                   (fail "the ledger's ruleset ~a is not one we enforce" r)))
               (if (record-fork-p rec) (check-fork-custody node rec) (check-not-deposed node rec))
               (multiple-value-bind (fault cosign-too) (chain-fault node :ask nil) (when (and fault cosign-too) (fail "not yet: ~a" fault)))
               ;; DEP-02: our tip is only a bound.  A height a little above it we wait for (the
               ;; operator saw a block before we did); the hash is never judged against our chain.
               ;; Only a height within the tolerance is worth waiting for: one further above is
               ;; refused below whatever arrives in the wait, and the wait held the one cosigner
               ;; lane *COSIGN-TIP-WAIT-SECONDS* per request (red team catchup-amplify).
               (let ((ours (loop repeat *cosign-tip-wait-seconds*
                                 while (and (> block-height (height node))
                                            (<= (- block-height (height node)) *cosign-height-tolerance*))
                                 do (sleep 1)
                                 finally (return (height node)))))
                 (when (plusp ours)
                   (when (> (- block-height ours) *cosign-height-tolerance*)
                     (fail "block_height ~a is more than ~a above our tip ~a" block-height *cosign-height-tolerance* ours))
                   (when (> (- ours block-height) *cosign-height-tolerance*)
                     (fail "block_height ~a is more than ~a below our tip ~a" block-height *cosign-height-tolerance* ours))))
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
                 (when v (fail "~a" v)))
               (let ((o (op:decode-operation message)))
                 ;; Speculative apply on a fresh replica: the op must be valid on our state.
                 ;; ADVERSARY :cosign-blind — a member that signs whatever chains (red team #1).
                 (unless (getf (node-adversary node) :cosign-blind)
                   ;; Depositor authorization, nonce window, expiry: at the height we sign.
                   (let ((v (or (cf:violation (record-ledger rec) o block-height)
                                (cf:descriptor-refusal (record-ledger rec) o)
                                (cf:expiry-window-refusal (record-ledger rec) o block-height *cosign-beyond-expiry-window*)
                                (cf:lock-timeout-refusal (record-ledger rec) o block-height)
                                (repeat-credit-refusal rec o))))
                     (when v (fail "~a" v)))
                   (lg:speculate (record-ledger rec) o block-height seq))
                 (multiple-value-bind (required signers tier operator-alone allowed)
                     (lg:cosign-requirement ledger o block-height)
                   (declare (ignore required signers tier operator-alone))
                   (unless allowed (fail "not cosignable at this height")))
                 (unless (member-cosigns-post-expiry-p block-height (lg:ledger-quorum-expiry ledger)
                                                       (lg::establishment-p o) *cosign-post-expiry-establishment*)
                   (fail "member policy: we do not cosign a rotation past quorum_expiry"))
                 (unless (getf (node-adversary node) :cosign-blind)
                   (let ((why (credit-depth-refusal node rec o))) (when why (fail "~a" why))))
                 (when (eq (op:operation-type o) :quorum-begin) (check-quorum-begin-vault node rec o params block-height))
                 (when (eq (op:operation-type o) :dormancy-accept) (check-dormancy-accept node rec o params))
                 (dolist (leaf (op:leaves o))
                   (when (eq (op:operation-type leaf) :migration-credit)
                     (check-migration-credit node (record-ledger rec) leaf
                                             (and (op:field leaf :confiscation-tx) (lg:accept-taken-over (record-ledger rec))
                                                  (btx:parse-tx (bw:make-reader (op:field leaf :confiscation-tx)))))))
                 (when (and (eq (op:operation-type o) :dormancy-notice) (op:field o :migration-receiver))
                   (check-migration-receiver node o (lg:ledger-id (record-ledger rec)))))
               (let* ((mlh (member-ledger-hash node))
                      (c (up:sign-cosignature candidate (node-priv node) (node-pubkey node) mlh)))
                 (log! node "cosigned ~a seq ~a" (subseq (record-id-hex rec) 0 8) seq)
                 (note-cosigned node rec seq)
                 (respond node event t
                          :result (w:json-object "cosign_signature_hex" (bytes->hex (up:cosig-signature c))
                                                 "cosigner_pubkey" (node-pubkey-hex node)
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
    (promote-acquired node their-id)
    (handler-case
       (call-with-consent-fetch node their-id (lambda (may-fetch)
        (let* ((genesis-operator (if history (up:update-operator-id (first history)) operator))
               (known (find-record node their-id))
               ;; Forked when the requester is not the operator of our replica: a custodian
               ;; after DisputeAcquire, whose history (a prefix from genesis, or none for a
               ;; long ledger) need not show its fork at all.
               (forked (if known
                           (not (equalp (lg:ledger-operator-key (record-ledger known)) operator))
                           (not (equalp genesis-operator operator))))
               (div (and forked (position-if (lambda (u) (equalp (up:update-operator-id u) operator)) history)))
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
                               ;; its first operator's own part; what later custodians signed is on
                               ;; their forks, followed below
                               (dolist (u (loop for u in history while (equalp (up:update-operator-id u) genesis-operator) collect u))
                                 (accept-update node b u))
                               (setf (gethash their-id (node-ledgers node)) b)
                               b)
                             (progn (funcall may-fetch) (follow-ledger node their-id)))))
               (rec (cond ((not forked) base)
                          ;; A dispute winner re-establishing on its fork: find or build the fork.
                          ((find-fork node their-id operator))
                          ;; Our replica already follows the winner's chain.
                          ((equalp (lg:ledger-operator-key (record-ledger base)) operator) base)
                          ;; The history is a prefix that ends before the fork (the operator
                          ;; sends at most a few dozen updates): the relays hold the fork.
                          ;; First past every custody change that binds: it may have taken the ledger
                          ;; from a custodian we never followed.
                          ((progn (funcall may-fetch)
                                  (ignore-errors (adopt-custodian node base))
                                  (if (equalp (lg:ledger-operator-key (record-ledger base)) operator) base (fork-from-relays node base operator))))
                          ((not div) (fail "not yet: no replica of ~a's fork of ~a; retry once it reaches us"
                                           (subseq (bytes->hex operator) 0 8) (subseq their-id 0 8)))
                          (t (make-fork node base (1- (up:update-seq (nth div history))) operator)))))
          ;; Catch up from the piggybacked history, or from the relay when none came.
          (dolist (u history)
            (when (> (up:update-seq u) (lg:ledger-sequence (record-ledger rec)))
              (accept-update node rec u)))
          ;; A fork lags like any replica (a winner's chain after DisputeAcquire is one): judging
          ;; the operator from a stale copy refused every consent the custodian asked for.
          (let ((want (w:jget params "ledger_sequence")))
            (when (and (integerp want) (> want (lg:ledger-sequence (record-ledger rec))))
              (funcall may-fetch) (catch-up-to node rec want))
            (unless (equalp (lg:ledger-operator-key (record-ledger rec)) operator)
              (if (and (integerp want) (< (lg:ledger-sequence (record-ledger rec)) want))
                  (fail "not yet: our replica of ~a is at seq ~a, behind the operator's ~a; retry"
                        (subseq their-id 0 8) (lg:ledger-sequence (record-ledger rec)) want)
                  (fail "history is not this operator's"))))
          (check-fork-custody node rec)
          (unless (record-fork-p rec) (setf (gethash their-id (node-ledgers node)) rec))
          ;; Member policy: a seat on a quorum past its expiry is offered, never owed.
          (let ((e (lg:ledger-quorum-expiry (record-ledger rec))))
            (unless (member-cosigns-post-expiry-p (known-height node) e t *cosign-post-expiry-establishment*)
              (fail "member policy: we do not join a rotation past quorum_expiry ~a" e)))
          (let* ((until (let ((u (w:jget params "membership_until"))) (if (integerp u) u (+ (known-height node) 4320))))
                 (consent (schnorr:schnorr-sign (node-priv node)
                                                (sha256 (cat (ascii->bytes "COLLATERAL_CONSENT") operator (ascii->bytes their-id)))
                                                (random-aux)))
                 (own (joining-ledger node))
                 (blob (member-response-blob node operator their-id (w:jget params "chosen_ruleset") until params
                                             (record-id-hex own)))
                 (blob-sig (schnorr:schnorr-sign (node-priv node) (tagged-hash "deposits/quorum-member-response/v1" blob) (random-aux))))
            ;; Record the membership on OUR ledger.
            (append-operation node own
                              (list :type :quorum-join :operator-id operator :ledger-id their-id :membership-expires until))
            (respond node event t
                     :result (w:json-object "status" "CONSENT_GRANTED" "consent_signature" (bytes->hex consent)
                                            "membership_expires" until "member_ledger_id" (record-id-hex own)
                                            "member_response" (base64-encode blob) "member_signature" (bytes->hex blob-sig)))))))
      (error (e) (log! node "refused consent: ~a" e) (respond node event nil :error (princ-to-string e))))))

(defun address-spk (node address)
  (multiple-value-bind (witver program)
      (cl-consensus.encoding:segwit-decode address (rs:hrp-for (intern (string-upcase (node-network node)) :keyword)))
    (cat (octets (if (zerop witver) 0 (+ #x50 witver)) (length program)) program)))

(defun check-relayable (tx)
  "DEP-20 §3: every output of a rotation must relay — a standard type at or above its dust
   floor — or one bad exit makes the whole rotation unbroadcastable."
  (loop for out in (btx:tx-outputs tx) for i from 0
        unless (or (lg:standard-output-p (btx:txout-script out) (btx:txout-value out))
                   ;; DEP-03: the anchor, a zero-value OP_RETURN, last (standard: one 32-byte push)
                   (and (= i (1- (length (btx:tx-outputs tx)))) (rot:anchor-of tx)))
          do (fail "rotation output ~a (~a sats, ~a) would not relay" i (btx:txout-value out)
                   (or (lg:spk-type (btx:txout-script out)) "non-standard script"))))

(defun rung-tier-index (cur locktime height)
  "The tier of CUR whose CLTV is LOCKTIME (a rung's nLockTime), when it is open at HEIGHT."
  (let ((i (position locktime (rs:reserves-tiers cur) :key #'rs:tier-locktime)))
    (unless (and i (<= locktime (max height 0))) (fail "nLockTime ~a names no tier open at ~a" locktime height))
    i))

(defun expected-ladder (node rec o height anchor tier-index)
  "DEP-03: the rungs of the rotation the QuorumBegin O (signed at HEIGHT, extending the update
   whose chain hash is ANCHOR) records, built from REC as it stood before O at TIER-INDEX.  The
   new vault is the reserves O's own fields give (members, ledger hash, expiry, ruleset), which
   must be O's reserves_id.  (values rungs prevouts reserves splice)."
  (multiple-value-bind (cur txid vout sats operator) (named-reserves node rec)
    (let* ((sp (op:field o :splice-in-outpoint))
           (splice (when sp
                     (let ((stxid (subseq sp 0 32)) (svout (be->int sp :start 32)))
                       (multiple-value-bind (ssats sspk) (splice-prevout node stxid svout)
                         (unless (eql (op:field o :splice-in-amount) (* 1000 ssats))
                           (fail "splice_in_amount_msats is not the outpoint's value"))
                         (list stxid svout ssats sspk)))))
           (prevouts (if splice
                         (vector (cons sats (rs:reserves-spk cur)) (cons (third splice) (fourth splice)))
                         (vector (cons sats (rs:reserves-spk cur)))))
           (tier (or (nth tier-index (rs:reserves-tiers cur)) (fail "tier ~a out of range" tier-index)))
           (next (rs:build-reserves :operator operator :members (op:field o :quorum-members)
                                    :ledger-hash (op:field o :ledger-hash) :quorum-expiry (op:field o :quorum-expiry)
                                    :ruleset (or (op:field o :protocol-version) "cltv-offset-v2")
                                    :network (intern (string-upcase (node-network node)) :keyword)))
           (ledger (record-ledger rec))
           (cutoff (or (op:field o :exit-cutoff-height) (- height lg:+exit-cutoff-margin+))))
      (unless (equalp (address-spk node (op:field o :reserves-id)) (rs:reserves-spk next))
        (fail "reserves_id is not the reserves the QuorumBegin's quorum gives"))
      (values (rot:build-ladder :vault-txid txid :vault-vout vout :vault-sats sats
                                :feerate (lg:rotation-feerate ledger)
                                :voters (length (rs:reserves-voters cur)) :locktime (rs:tier-locktime tier)
                                :new-vault-spk (rs:reserves-spk next) :extras (settlement ledger height cutoff)
                                :splice (and splice (subseq splice 0 3))
                                :splice-vault-p (and splice (equalp (fourth splice) (rs:reserves-spk cur)))
                                :anchor anchor :collateral-msats (op:field o :collateral-amount)
                                :max-rungs (if (op:field o :migration-manifest) 1 rot:+rungs+))
              prevouts cur splice))))

(defun check-rotation-rungs (node rec o proposed &optional (height (height node)))
  "DEP-03 Rotation ordering, step 2: PROPOSED (unsigned rungs, rung order) is, byte for byte, the
   ladder we build for the QuorumBegin O extending our tip, their txids are O's rotation_rungs
   (rung 0's its new outpoint), every output relays, and rung 0's amounts are O's.  Signals
   otherwise.  Nothing is signed on chain yet, so there is no witness to check."
  (unless proposed (fail "a rotating QuorumBegin must carry rotation_rungs_tx"))
  (unless (and (equalp (btx:tx-txid (first proposed)) (op:field o :new-outpoint-txid)) (eql (op:field o :new-outpoint-vout) 0)
               (equalp (op:field o :spending-txid) (op:field o :new-outpoint-txid)))
    (fail "rung 0 is not the QuorumBegin's new outpoint"))
  (multiple-value-bind (cur) (named-reserves node rec)
    (let ((tier-index (rung-tier-index cur (btx:tx-locktime (first proposed)) height)))
      (multiple-value-bind (ours prevouts cur2 splice)
          (expected-ladder node rec o height (lg:ledger-chain-tip (record-ledger rec)) tier-index)
        (declare (ignore prevouts cur2))
        (unless (and ours (= (length ours) (length proposed))
                     (every (lambda (a b) (equalp (btx:serialize-tx a :witness nil) (btx:serialize-tx b :witness nil))) ours proposed))
          (fail "rotation_rungs_tx differ from the DEP-03 ladder we build"))
        (unless (equal (mapcar #'bytes->hex (mapcar #'btx:tx-txid ours)) (mapcar #'bytes->hex (fr:rotation-rungs o)))
          (fail "rotation_rungs is not the ladder's txids"))
        (dolist (tx proposed) (check-relayable tx))
        (let* ((ledger (record-ledger rec)) (tx (first proposed))
               (vault-sats (nth-value 3 (named-reserves node rec)))
               (cutoff (or (op:field o :exit-cutoff-height) (- height lg:+exit-cutoff-margin+)))
               (extras (settlement ledger height cutoff))
               (exits-cost (nth-value 3 (settlement ledger height cutoff)))
               (dorm-cost (nth-value 4 (settlement ledger height cutoff)))
               (new (btx:txout-value (first (btx:tx-outputs tx)))))
          (unless (= new (floor (+ (op:field o :amount) (op:field o :collateral-amount)) 1000))
            (fail "QuorumBegin amounts do not sum to the rotation's new vault"))
          (let* ((added (if splice (third splice) 0))
                 (c0 (- (rotation-collateral ledger vault-sats (- (+ vault-sats added) (reduce #'+ extras :key #'cdr) new exits-cost dorm-cost))
                        (* 1000 (+ dorm-cost (nth-value 6 (settlement ledger height cutoff)))))))
            (unless (<= c0 (op:field o :collateral-amount) (+ c0 (* 1000 added)))
              (fail "QuorumBegin collateral is not the DEP-20 §3-4 share"))))))))

(defun check-reference-feerate (node o height)
  "DEP-03: a recorded reference feerate must lie within the bounds the last 6 blocks give."
  (let ((f (op:field o :reference-feerate)) (m (median-feerate node height)))
    (when (and f m)
      (multiple-value-bind (lo hi) (feerate-bounds m)
        (unless (<= lo f hi) (fail "reference feerate ~a outside [~a, ~a] (median ~a)" f lo hi m))))))

(defun check-quorum-begin-vault (node rec o params &optional (height (height node)))
  "A QuorumBegin that rotates a current vault is checked against the unsigned rungs it carries
   (DEP-03 Rotation ordering); one with no current vault (the first, or the first after a
   DisputeAcquire) against the chain."
  ;; DEP-06 §Race: a confiscation that confirmed first decided it.  No rotation of that vault
  ;; can be spent, so we never record one (a post-expiry re-establishment races only until then).
  ;; Read from the chain, not from what our dispute pass has noted: that lags the block by a pass
  ;; (regtest 2026-11-15: a member cosigned the QuorumBegin 9 s before it noted the confiscation).
  ;; Its rungs are signed only after it is final, so any confirmed spend of the vault is another's.
  (when (and (has-quorum-begin-p rec) (not (record-fork-p rec)))
    (when (reserves-confiscated-p node rec)
      (fail "the vault's confiscation confirmed: no rotation of it can be spent"))
    (multiple-value-bind (r txid vout) (ignore-errors (named-reserves node rec))
      (when (and r txid (vault-spent-confirmed-p node txid vout))
        ;; Refused either way (P1 decides which vault such a ledger names), but a vault that never
        ;; existed is not a confiscation (deposits-rust 2bd1eb5 says the same).
        (if (eq (nth-value 7 (ignore-errors (disputed-reserves node rec))) :never-confirmed)
            (fail "the vault the ledger names is not on chain (the rotation recorded to create it never executed): no rotation of it can be spent")
            (fail "the vault was spent on chain (a confiscation confirmed): no rotation of it can be spent")))))
  (if (and (has-quorum-begin-p rec) (not (record-fork-p rec)))
      (let ((rungs (mapcar (lambda (h) (btx:parse-tx (bw:make-reader (hex->bytes h))))
                           (coerce (or (w:jget params "rotation_rungs_tx") #()) 'list))))
        (check-rotation-rungs node rec o rungs height)
        (check-reference-feerate node o height))
      (progn (check-reserves-outpoint node rec o) (check-reference-feerate node o height))))

;;; DEP-03 §Fee ladder: every rung of a recorded rotation we hold, (re)broadcast until one confirms.
;;; Rung i goes out once the QuorumBegin is 6·i blocks old with none confirmed: every holder
;;; computes the same schedule, so all of them push the same rung.

(defparameter *rung-bump-blocks* 6 "DEP-03: blocks a rung may stay unconfirmed before the next replaces it.")

(defun note-rotation-rungs (node rung0-txid rung-bytes qb-height)
  "Keep RUNG-BYTES (signed, rung order; NIL where unknown) of the rotation whose rung 0 is RUNG0-TXID."
  (let* ((e (gethash rung0-txid (node-inflight-rotations node)))
         (have (and e (getf e :rungs)))
         (n (max (length rung-bytes) (length have)))
         (merged (loop for i below n collect (or (nth i rung-bytes) (nth i have)))))
    (setf (gethash rung0-txid (node-inflight-rotations node))
          (list :rungs merged :qb-height (or qb-height (and e (getf e :qb-height)) 0)))))

(defun handle-rotation-tx (node event)
  "Kind 9107: keep a rung of a recorded rotation to (re)broadcast and bump, as any watcher may."
  (ignore-errors
   (let* ((c (w:parse-json (ev:event-content event)))
          (rec (find-record node (w:jget c "ledger_id")))
          (bytes (hex->bytes (w:jget c "tx")))
          (txid (btx:tx-txid (btx:parse-tx (bw:make-reader bytes))))
          (qu (and rec (record-update-at rec (w:jget c "sequence"))))
          (o (and qu (op:decode-operation (up:update-message qu))))
          (rungs (and o (eq (op:operation-type o) :quorum-begin) (fr:rotation-rungs o)))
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
  "DEP-03: rebroadcast every recorded rotation we hold until a rung confirms, moving to rung i
   once its QuorumBegin is 6·i blocks old.  Also resumes the signing of a rotation of ours that
   was recorded but not yet signed (a restart, or too few members answered)."
  (loop for rec being the hash-values of (node-ledgers node)
        when (and (record-owned-p rec) (not (record-fork-p rec)))
          do (let ((r (pending-rotation node rec)))
               (when (and r (getf r :qb-seq))
                 (let ((qu (record-update-at rec (getf r :qb-seq))))
                   (cond
                     ((null qu) (clear-rotation node rec))
                     ;; Its vault is gone (a confiscation confirmed first): nothing to sign or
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
                       (handler-case (sign-rotation-rungs node rec qu :timeout 30)
                         (error (c) (log! node "rotation of ~a still awaits its rung signatures: ~a" (subseq (record-id-hex rec) 0 8) c)))))))))
  (when (and (node-broadcast-fn node) (node-chain-fn node))
    (loop for rung0 being the hash-keys of (node-inflight-rotations node) using (hash-value e)
          do (let* ((rungs (getf e :rungs))
                    ;; by its new vault while that is unspent, and by the transaction itself: a rung
                    ;; whose vault was spent on (the next rotation, a confiscation) is settled too
                    (confs (loop for b in rungs
                                 for txid = (and b (btx:tx-txid (btx:parse-tx (bw:make-reader b))))
                                 maximize (max (or (and b (getf (ignore-errors (funcall (node-chain-fn node) txid 0)) :confirmations)) 0)
                                               (or (and b (node-tx-confs-fn node) (ignore-errors (funcall (node-tx-confs-fn node) txid))) 0)))))
               ;; The rungs are let go of only once one is settled: one that a reorganisation
               ;; unconfirms is sent again, and so is the rung the schedule names by then.
               (cond
                 ((>= confs (acquisition-min-confs node)) (remhash rung0 (node-inflight-rotations node)))
                 ((plusp confs))
                 (t
                   (let* ((want (min (1- (length rungs)) (max 0 (floor (- (height node) (getf e :qb-height)) *rung-bump-blocks*))))
                          (b (loop for i from want downto 0 thereis (nth i rungs))))
                     (when b (ignore-errors (funcall (node-broadcast-fn node) b))))))))))

(defun check-reserves-outpoint (node rec o)
  "DEP-05 §QuorumBegin, a QuorumBegin with no vault to rotate: its reserves_id is the script of the quorum it
   declares, under REC's operator (the custodian after a custody change), and its outpoint, in our own
   chain view, is that script's, confirmed, unspent and worth reserves + collateral.  After a
   DisputeAcquire also: it is the claim's output moved whole, the reserves cover what the ledger owes,
   and nothing but the quorum's own operations was recorded since.  What our chain view cannot say
   refuses for now."
  (let* ((acquire (and (custody-acquired-p rec) (record-latest rec :dispute-acquire)))
         (spk (rs:reserves-spk (rs:build-reserves :operator (lg:ledger-operator-key (record-ledger rec)) :members (op:field o :quorum-members)
                                                  :ledger-hash (op:field o :ledger-hash) :quorum-expiry (op:field o :quorum-expiry)
                                                  :ruleset (or (op:field o :protocol-version) "cltv-offset-v2")
                                                  :network (intern (string-upcase (node-network node)) :keyword))))
         (want (floor (+ (op:field o :amount) (op:field o :collateral-amount)) 1000)))
    (unless (equalp (ignore-errors (address-spk node (op:field o :reserves-id))) spk)
      (fail "reserves_id ~a is not the vault of the quorum the QuorumBegin declares" (op:field o :reserves-id)))
    (when acquire (check-acquisition-chain node rec acquire))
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
            (unless (>= (getf info :confirmations) need) (fail "not yet: the reserves outpoint has ~a of ~a confirmations" (getf info :confirmations) need)))
          (when acquire
            (unless (eql (op:field o :new-outpoint-vout) 0) (fail "the vault is not output 0 of its funding transaction"))
            (check-claim-vault node rec acquire (op:field o :new-outpoint-txid) want (op:field o :amount)))))))

(defun random-aux ()
  "32 bytes from the OS.  CL's RANDOM is deterministic in a fresh image — three
   daemons once started with the same key because of it."
  (with-open-file (in "/dev/urandom" :element-type '(unsigned-byte 8))
    (let ((a (make-array 32 :element-type '(unsigned-byte 8)))) (read-sequence a in) a)))

(defun member-response-blob (node operator their-id ruleset until params own-id)
  "QuorumMemberResponse TLV (deposits-protocol/src/types/quorum_member_response.rs)."
  (tlv:encode
   (remove nil
           (list (cons 1 (int->be 1 2)) (cons 2 (node-pubkey node)) (cons 3 operator)
                 (cons 4 (ascii->bytes their-id)) (cons 5 (ascii->bytes (or ruleset "cltv-offset-v2")))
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
  (let ((spk (lot:p2tr-spk (up:x-only (node-pubkey node)) (sha256 offer-id))))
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
  "What REC must keep room for beside its promises: an outstanding DormancyAccept's total, and the
   residue of a confiscation we took custody after and have not credited yet (DEP-06 §Residue)."
  (let ((ledger (record-ledger rec)))
    (+ (if (lg::accept-outstanding-p ledger (height node)) (getf (lg:ledger-dormancy-accept ledger) :total) 0)
       (residue-held-msats node rec))))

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

(defun make-offer (node rec descriptor max-sats min-sats blocks-valid &key by-owner)
  "DEP-10: a funding offer for DESCRIPTOR's deposit, cosigned by a member once the quorum is
   active.  BY-OWNER: the deposit's own key asked.  Returns the response object."
  (unless (< 0 min-sats max-sats) (fail "need 0 < min_sats < max_sats"))
  (unless (and (integerp blocks-valid) (plusp blocks-valid)) (fail "blocks_valid must be a positive number of blocks"))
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
             (terms (append (list "offer_id" (bytes->hex offer-id) "operator_id" (node-pubkey-hex node)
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
          (let* ((r (first (send-request node id "cosign_offer" (apply #'w:json-object terms) :want 1 :successes-only t)))
                 (res (and r (w:jget r "result"))))
            (when (stringp res) (setf res (w:parse-json res)))
            (unless res (fail "no member cosigned the offer"))
            (let ((pk (hex->bytes (w:jget res "cosigner_pubkey"))) (cosig (hex->bytes (w:jget res "signature_hex")))
                  (mlh (hex->bytes (w:jget res "member_ledger_hash_hex"))))
              (unless (schnorr:schnorr-verify (up:x-only pk) (lg:signed-offer-cosign-digest
                                                              (lg:offer-digest id offer-id deposit-id address deadline min-sats max-sats)
                                                              (node-pubkey node) sig mlh)
                                              cosig)
                (fail "offer cosignature does not verify"))
              (setf cosign res))))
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
  (loop for rec being the hash-values of (node-ledgers node)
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
    ;; What was paid before we took custody is the residue's to credit (DRIVE-RESIDUE), whole, where the
    ;; room below may hold less of it.  Tried again here once the residue is settled.
    (let ((acquire (record-latest rec :dispute-acquire)))
      (when (and acquire (<= confirmed-height (up:update-block-height acquire)) (residue-pending-p node rec))
        (fail "not yet: the payment is older than our custody, whose residue is not credited yet")))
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

(defstruct (offer-watch (:conc-name ow-))
  scanned        ; the last height whose block the watch has read, NIL before the first
  hashes         ; ((height . hash) ...) of the blocks it read, newest first
  owed           ; ((offer-id txid vout sats height) ...): payments read from a block and not credited yet
  tried-at)      ; the tip OWED was last tried at (not persisted)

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
  (loop for rec being the hash-values of (node-ledgers node)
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
             (not (getf (node-adversary node) :withhold-credit))
             ;; what was paid before we took custody is the residue's, whose own credits come first
             (not (residue-pending-p node rec)))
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

(defun credit-before-signing (node rec)
  "Credit what REC's offers were paid, when an update dated at our tip would leave a payment out."
  (unless *crediting-offers*
    (loop repeat 200
          for limit = (offer-sign-limit node rec) for before = (ow-scanned (offer-watch-state node))
          while (and limit (> (height node) limit))
          do (drive-offer-watch node :again t)
          until (eql before (ow-scanned (offer-watch-state node))))))

(defun check-offers-credited (node rec op height)
  "Refuse to sign OP at HEIGHT when that would leave out a payment owed its credit (OFFER-SIGN-LIMIT).
   The quorum's own operations go through: past quorum_expiry no credit can be cosigned until a
   QuorumBegin is, so nothing else could ever be signed again.  So do the credits themselves."
  (unless (or *crediting-offers* *forging* (lg::establishment-p op)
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
     (bt:with-lock-held ((node-offer-watch-lock node))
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
                      for rec = (loop for r being the hash-values of (node-ledgers node)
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
   under the quorum's tiers until spliced.  (values address spk)."
  (let ((reserves (named-reserves node rec)))
    (values (rs:reserves-address reserves) (rs:reserves-spk reserves))))

(defun dormancy-accept (node rec manifest offer-event-id total &key (expiry-blocks 288) premium-deposit source-ledger)
  "DEP-20 §8.3 receiver: accept a manifest.  Cosigners check its hash, our capacity and fee floors.
   Returns the signed update (its bytes go into the source's DormancyNotice)."
  (unless source-ledger (fail "a DormancyAccept names its source ledger (DEP-20 §8.3)"))
  (check-migration-terms node rec)
  ;; the accept it took over may still wait for the credit of what the confiscation left (DEP-06 §Residue)
  (when (residue-pending-p node rec) (fail "the residue of its confiscation is not credited yet"))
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
          (let ((chain (nth-value 1 (verified-ledger (own-chain mine (acquire-judge node)) id-hex :authentic #'authentic-memo-p))))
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

(defun check-migration-credit (node ledger o &optional conf)
  "The MigrationCredit O is one LEDGER's members may stand behind: signals why not.  The fold asks only
   that its evidence be signed by one key, and anyone has one: a credit of invented deposits, or one that
   ends the accept with nothing credited while the real migration is on its way, passed (sweep 3).
   A migration must be borne out by the accept and our chain (FR:MIGRATION-FAULT); and, unless CONF, the
   confiscation, swept it, its evidence stand on the chain of the ledger the accept names as its source."
  (let ((a (or (lg:ledger-dormancy-accept ledger) (fail "no accept to resolve"))))
    (multiple-value-bind (notice qb qu to-us) (lg:migration-evidence ledger (op:field o :source-notice-update) (op:field o :source-qb-update))
      (let ((fault (and to-us (< (up:update-block-height qu) (getf a :expires)) (recorded-migration-fault node a notice qu qb))))
        (when fault (fail "~a" fault)))
      (unless (or (and to-us conf (fr::migration-dangled-p qb conf))
                  ;; an accept that names no source: its migration rests on the chain alone
                  (and to-us (null (getf a :source)) (< (up:update-block-height qu) (getf a :expires))))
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
    (handler-case
        (progn
          (check-not-deposed node rec)
          (unless (member (node-pubkey node) (mapcar #'lg:member-pubkey (lg:ledger-quorum-members (record-ledger rec))) :test #'equalp)
            (fail "not a quorum member"))
          (let* ((operator (lg:ledger-operator-key (record-ledger rec))) (mlh (member-ledger-hash node)))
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
                                              "cosigner_pubkey" (node-pubkey-hex node)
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
                                            :receive-requires-sig nil))
           (respond node event t :result (w:json-object "deposit_id" (bytes->hex id)))))
        ((string= action "balance_query")
         (let ((d (lg:find-deposit (record-ledger rec) (deposit-id-param params))))
           (respond node event t :result (w:json-object "deposit_id" (bytes->hex (lg:deposit-id d))
                                                        "balance_msats" (lg:deposit-balance d)
                                                        "locked_msats" (lg:deposit-locked-balance d)
                                                        "available_msats" (lg:deposit-available-balance d)
                                                        "balance" (lg:deposit-balance d)
                                                        "locked_balance" (lg:deposit-locked-balance d)
                                                        "sequence" (lg:ledger-sequence (record-ledger rec))))))
        ((string= action "transfer_lock")
         (let* ((o (transfer-lock-from-request params))
                (src (lg:find-deposit (record-ledger rec) (op:field o :source-deposit-id))))
           (unless (eq (op:operation-type o) :transfer-lock) (fail "not a TransferLock"))
           (unless (authorized-p node rec o src (op:field o :witness)) (fail "witness does not authorize this operation"))
           (unless (check-nonce node rec o) (append-operation node rec o))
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
           (unless (completion-satisfied-p (getf pending :completion-script) (op:field o :script-witness))
             (fail "completion script not satisfied"))
           (append-operation node rec o)
           (respond node event t :result (w:json-object "transfer_id" (bytes->hex (op:field o :transfer-id))))))
        ((string= action "make_offer")
         (let ((descriptor (or (w:jget params "descriptor") (fail "descriptor required"))))
           (respond node event t :result (make-offer node rec descriptor
                                                     (or (w:jget params "max_sats") (fail "max_sats required"))
                                                     (or (w:jget params "min_sats") 1) (or (w:jget params "blocks_valid") 144)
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
  (let ((h (height node)))
    (d16:make-snapshot :balance (lg:deposit-balance d)
                       :blocks-since-activity (max 0 (- h (lg:deposit-last-activity-block d)))
                       :blocks-since-open (max 0 (- h (lg:deposit-opened-at-block d)))
                       :blocks-since-received (max 0 (- h (lg:deposit-last-received-block d)))
                       :height h)
    ))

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
  (loop for u in (append (record-updates-of rec :invoice-fulfill) (record-updates-of rec :batch))
        for a = (ignore-errors (op:update-op u))
        do (dolist (leaf (and a (op:leaves a)))
             (when (and (eq (op:operation-type leaf) :invoice-fulfill) (equalp (op:field leaf :payment-id) payment-id))
               (return-from invoice-fulfill-preimage (op:field leaf :preimage))))))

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
      (when (or (gethash pid (node-ln-polling node))
                (loop for r being the hash-values of (node-ledgers node)
                        thereis (gethash pid (lg:ledger-open-invoice-locks (record-ledger r)))))
        (fail "this invoice is already being paid; its lock stays until it settles or fails"))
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
                                     (t (sleep 0.5))))))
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
      (loop for rec being the hash-values of (node-ledgers node)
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
                                    "operator_pubkey" (node-pubkey-hex node)
                                    "operator_ledger_hash" (bytes->hex operator-hash)
                                    "operator_signature" (bytes->hex operator-sig))))
        (when (eq (lg:ledger-quorum-state ledger) :active)
          (let* ((members (lg:ledger-quorum-members ledger))
                 (responses (send-request node (record-id-hex rec) "cosign_invoice"
                                          (w:json-object "payment_hash" (bytes->hex hash) "deposit_id" (bytes->hex deposit-id)
                                                         "amount_msat" amount "invoice" bolt11)))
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

(defun handle-cosign-invoice (node event params)
  (let ((rec (find-record node (w:event-ledger-id event))))
    (when (and rec (not (record-owned-p rec)))
      (handler-case
          (let* ((hash (progn
                         ;; as for an offer: a member of an operator in good standing
                         (check-not-deposed node rec)
                         (unless (member (node-pubkey node) (lg:ledger-quorum-members (record-ledger rec))
                                         :key #'lg:member-pubkey :test #'equalp)
                           (fail "not a quorum member"))
                         (hex->bytes (w:jget params "payment_hash"))))
                 (deposit-id (hex->bytes (w:jget params "deposit_id")))
                 (amount (w:jget params "amount_msat"))
                 (ledger (record-ledger rec)))
            (lg:find-deposit ledger deposit-id)
            (unless (<= (+ (lg:total-obligations ledger) amount) (lg:ledger-reserves-amount ledger))
              (fail "invoice would exceed reserves"))
            (let* ((mlh (member-ledger-hash node))
                   (sig (schnorr:schnorr-sign (node-priv node)
                                              (ln:invoice-cosign-message (record-id-hex rec) hash deposit-id amount mlh)
                                              (random-aux))))
              (respond node event t :result (w:json-object "cosign_signature" (bytes->hex sig)
                                                           "cosigner_pubkey" (node-pubkey-hex node)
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
      (loop for rec being the hash-values of (node-ledgers node)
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
  (bt:make-thread (lambda () (loop (sleep interval) (ignore-errors (fail-expired-transfers node)))) :name "cld-timeouts"))

;;; DEP-19 / DEP-11: a quorum member disputes an operator who let the quorum
;;; lapse.  CHECK-EXPIRED-QUORUMS was only reachable from the control socket,
;;; so no cl member ever noticed an expired quorum by itself: on the soak a
;;; reference-operated ledger sat hours past quorum_expiry, still appending,
;;; with no dispute from either implementation (docs/REDTEAM.md claim #4).
(defparameter *dispute-read-age* 30 "Seconds a READ-DISPUTE serves the votes after it; a proposal always reads.")

(defparameter *expiry-grace-blocks* 3
  "Blocks past quorum_expiry before a member disputes: room for a QuorumBegin
   still propagating, so a rotation that just made it is not mistaken for a lapse.")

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
        (when (and u (string= (bytes->hex (up:update-ledger-id u)) id-hex) (equalp (up:update-operator-id u) operator33)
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
   :UNKNOWN otherwise -- the lookup failed, or the relays do not hold even our tip.  Unknown is
   not current (signet 2026-12-11, cld3 on L: a lookup that found none of the operator's updates
   read as current, and it disputed from seq 730422, ~86k behind, quoting an expiry the operator
   had long since moved; ref3 rejected the proof)."
  (handler-case
      (let* ((id (record-id-hex rec)) (ledger (record-ledger rec)) (ours (lg:ledger-sequence ledger))
             (operator (lg:ledger-operator-key ledger)) (mine-tip (tip rec))
             (near (remove-if-not (lambda (u) (equalp (up:update-operator-id u) operator))
                                  (ledger-updates-from-relays node id :from ours :to (+ ours *currency-probe-window*))))
             (newest (relay-tip-seq node id operator)))
        (cond ((or (some (lambda (u) (> (up:update-seq u) ours)) near) (and newest (> newest ours))) :behind)
              ((and mine-tip (find-if (lambda (u) (and (= (up:update-seq u) ours)
                                                       (equalp (up:content-hash u) (up:content-hash mine-tip))))
                                      near))
               :current)
              (t :unknown)))
    (error () :unknown)))

(defun dispute-expired-quorums (node &key (grace *expiry-grace-blocks*))
  "Dispute every quorum we sit on that is past expiry — judged only on a replica
   that is current.  One that missed its QuorumBegin shows the old expiry and
   would accuse an operator who rotated: on the soak cld1, just restarted, held
   ledger D at 127572 of 138728, a rotation at 128928 never reached, and
   disputed it.  A replica behind the relay is left alone (the replica lane
   catches it up; catching up here raced that lane), and so is one the relays cannot show current
   either way (REPLICA-CURRENCY: unknown is not current).  Returns the ids disputed."
  ;; ADVERSARY :ignore-fraud — a derelict member also lets an expired quorum lie.
  (when (getf (node-adversary node) :ignore-fraud) (return-from dispute-expired-quorums nil))
  (when (chain-fault node) (return-from dispute-expired-quorums nil))
  (let ((h (height node)))
    (when (plusp h)
      (let* ((stale (loop for rec being the hash-values of (node-ledgers node)
                          ;; judged only on a replica the relays show current: one behind, or one
                          ;; we cannot show either way, is not
                          for currency = (and (expired-quorum-p node rec h grace) (replica-currency node rec))
                          when (and currency (not (eq currency :current)))
                            collect (cons (record-id-hex rec) currency)))
             (disputed (check-expired-quorums node :grace grace :skip (mapcar #'car stale)
                                                   :anchor-block-hash (and (node-block-hash-fn node) (funcall (node-block-hash-fn node) h)))))
        (loop for (id . currency) in stale
              do (note-dispute node id (if (eq currency :behind)
                                           "quorum looks expired but our replica is behind the relay: not judging"
                                           "quorum looks expired but the relays do not show our replica current: not judging")))
        (dolist (id disputed) (log! node "quorum expired on ~a at height ~a: disputed" (subseq id 0 8) h))
        disputed))))

;;; The member's side of a dispute, driven to the end (DEP-06): arm with pledged
;;; collateral, propose the confiscation once the arm window closes, reveal once
;;; it is on chain, claim or yield once every reveal is in.  Until now each step
;;; was a control-socket command, so a cl member's dispute stopped at DisputeEnter.

(defparameter *default-dispute-arm-blocks* 6
  "The arm window when no member's QuorumAddMember terms name one.  The
   reference neither sets nor enforces dispute_arm_blocks; this is our policy.")
(defparameter *proposer-grace-blocks* 3
  "Blocks the lowest-keyed armer has to propose before the others do too.")

(defun fork-op (fork type)
  "FORK's most recent update of operation TYPE its own operator signed, and its decoded operation.
   (A dispute of a ledger after a custody change forks the winner's chain, whose DisputeEnter and
   DisputeAcquire are the winner's, not this fork's.)"
  (let ((u (find-if (lambda (u) (equalp (up:update-operator-id u) (record-fork-operator fork)))
                    (if (record-fork-base fork)
                        (gethash type (record-index fork))      ; its own updates: after the fork point
                        (record-updates-of fork type)))))
    (and u (values u (op:update-op u)))))

(defun dispute-arm-closes (node base)
  "The block the arm window closes: the earliest DisputeEnter on any fork of
   BASE's ledger plus the members' dispute_arm_blocks (the longest named)."
  (let ((entered (loop for f in (forks-of node (record-id-hex base))
                       ;; the counted one: a repeat entry above C does not move the window
                       for (u o) = (multiple-value-list (dispute-enter-of node (record-id-hex base) f))
                       when u minimize (or (op:field o :anchor-block-height) (up:update-block-height u))))
        ;; No member names one (the reference never sets dispute_arm_blocks): ours.
        (window (let ((named (loop for m in (lg:ledger-quorum-members (record-ledger base))
                                   for b = (lg::member-dispute-arm-blocks m) when (and b (plusp b)) collect b)))
                  (if named (reduce #'max named) *default-dispute-arm-blocks*))))
    (and entered (+ entered window))))

(defvar *disputed-reserves-memo* nil
  "Inside one REBUILD-CONFISCATION-ON-CHAIN, (alist): rec -> DISPUTED-RESERVES's values.  Its
   VAULT-RUNG asks the chain for each rung of a spent vault, and a rebuild asked ~100 times.")

(defun rebuild-confiscation-on-chain (node id-hex)
  "Rebuild ID-HEX's confiscation from public state as the one whose lottery
   output is in the UTXO set: (tx lottery prevouts reserves tier), or NIL.  Its
   txid depends on the tier (nLockTime) and on whether it was respectful (the
   operator's change output), so both are tried; a rebuild with the defaults
   (non-respectful) never matched a respectful confiscation after a restart.  On a miss, a second
   value: T when the miss is final (see its end)."
  ;; DEP-03: arms above the confiscation's block do not count.  That block is learned when the
  ;; confiscation is found, so a restarted node rebuilt with every later arm in the cut and missed
  ;; (751e6951).  The txid of a confiscation we saw confirm is kept (known-confiscations): take
  ;; the block from it first.
  (when (node-chain-fn node)
    (dolist (txid (current-confiscations node id-hex))
      (note-confiscation-height node id-hex (funcall (node-chain-fn node) txid 0))))
  ;; One rebuild is up to 2 shapes x 4 tiers x 247 armer sets, and each build used to ask the
  ;; chain again which rung of the (spent) vault confirmed and recompute the eligibility cut twice,
  ;; logging every exclusion each time: ~870 gettxouts for four armers (regtest n9b, cld364, a
  ;; drive of 1161 s against a busy bitcoind).  Both are fixed for the length of a rebuild, so they
  ;; are taken once (*DISPUTED-RESERVES-MEMO*, CUT), and a rung asked about is not asked again.
  (let ((*disputed-reserves-memo* (list nil)))
    (when (and (node-chain-fn node)
               ;; No confiscation can exist while the vault is unspent: one gettxout instead of
               ;; rebuilding every shape x tier x armer subset, each with its obligations (a
               ;; chain walk apiece), on every drive-disputes pass of a fresh dispute.
               (multiple-value-bind (r txid vout) (disputed-reserves node (find-record node id-hex))
                 (declare (ignore r))
                 (not (funcall (node-chain-fn node) txid vout))))
      (let ((cut (ignore-errors (multiple-value-list (lottery-armers node id-hex))))   ; NIL: each build meets the same error
            (asked (make-hash-table :test #'equalp)))
        (flet ((try (armers)
                 (loop for respectful in '(t nil)
                       thereis (loop for ti below (length (rs:reserves-tiers (disputed-reserves node (find-record node id-hex))))
                                     for built = (ignore-errors (multiple-value-list
                                                                 (if cut
                                                                     (build-confiscation node id-hex :tier-index ti :respectful respectful
                                                                                                     :armers (or armers (first cut)) :snapshot (third cut))
                                                                     (build-confiscation node id-hex :tier-index ti :respectful respectful :armers armers))))
                                     ;; DEP-03 §Confiscation ladder: the rung whose output 0 is on chain
                                     for rung = (and built (find-if (lambda (r)
                                                                      (let ((txid (btx:tx-txid r)))
                                                                        (multiple-value-bind (v found) (gethash txid asked)
                                                                          (if found v (setf (gethash txid asked) (funcall (node-chain-fn node) txid 0))))))
                                                                    (sixth built)))
                                     when rung
                                       return (cons rung (rest built))))))
          ;; The eligibility cut first; then every other set of two or more armers, so
          ;; a confiscation built on a different view of the cut (or by an older node,
          ;; over every armer) is still recognised.
          (or (try nil)
              (let ((all (sort (copy-list (armers-of node id-hex)) #'bytes< :key #'first)))
                (when (<= (length all) 8)
                  (loop for mask from (1- (ash 1 (length all))) downto 3
                        for subset = (loop for a in all for i from 0 when (logbitp i mask) collect a)
                        thereis (and (>= (length subset) 2) (try subset)))))
              ;; A miss.  Second value: it is FINAL, nothing the chain can still do changes it, when
              ;; the vault's spend is confirmed (the only transaction that can ever spend it is that
              ;; one), the cut was judged (an arm whose grounds are unknown yet fails every build),
              ;; and the cut's snapshot is 6 blocks deep (pledge facts then final, as
              ;; *PLEDGE-VERDICTS*).  Anything else that could change it is in REBUILD-MISS-STAMP.
              (values nil (and cut (>= (height node) (+ (or (third cut) 0) 6))
                               (multiple-value-bind (r txid vout) (disputed-reserves node (find-record node id-hex))
                                 (declare (ignore r))
                                 (eq (handler-case (funcall (node-chain-fn node) txid vout nil)
                                       (error () :unknown))
                                     nil))))))))))

(defparameter +reveal-depth+ 3
  "Confirmations a confiscation needs before a participant reveals (DEP-06 Phase 3), as deposits-rust.")

(defun tx-standing (node txid)
  "What the chain says of TXID now: :CONFIRMED, :UNCONFIRMED (in the mempool), :ABSENT (bitcoind knows
   no such transaction), or :UNKNOWN (no transaction source, or it did not answer).  Second value: its
   confirmations."
  (if (null (node-tx-fn node))
      :unknown
      (multiple-value-bind (tx confs why) (handler-case (funcall (node-tx-fn node) txid) (error (e) (values nil nil e)))
        (cond ((and tx (plusp (or confs 0))) (values :confirmed confs))
              (tx :unconfirmed)
              (why :unknown)
              (t :absent)))))

(defvar *confiscation-standings* (make-hash-table :test #'equalp :synchronized t)
  "(node pubkey . txid) -> (standing confirmations height asked-at), what CONFISCATION-STANDING last heard.")

(defun confiscation-standing (node txid)
  "TX-STANDING of a known confiscation, asked once a block (and a minute) until it is as deep as we
   take for final; a chain that did not answer is asked again after 10 s."
  (let* ((k (cons (node-pubkey node) txid)) (hit (gethash k *confiscation-standings*))
         (h (height node)) (now (get-universal-time)))
    (destructuring-bind (&optional standing (confs 0) at-height (asked 0)) hit
      (if (and hit (or (and (eq standing :confirmed) (>= confs +reveal-depth+))
                       (if (eq standing :unknown) (< (- now asked) 10) (and (eql at-height h) (< (- now asked) 60)))))
          standing
          (multiple-value-bind (new c) (tx-standing node txid)
            (when (and (member new '(:absent :unconfirmed)) (not (eq new standing)))
              (log! node "confiscation ~a is listed as confirmed and is ~:[in no block~;only in the mempool~]: not counted"
                    (subseq (txid-hex txid) 0 16) (eq new :unconfirmed)))
            (setf (gethash k *confiscation-standings*) (list new (or c 0) h now))
            new)))))

(defun output-spent-p (node txid vout &rest chain-args)
  "TXID:VOUT existed in a block and is spent, as bitcoind answered it.  The chain view says NIL of an
   output that never existed, and of any output when bitcoind does not answer, so NIL alone is not
   'spent': its transaction must be confirmed, asked between two such answers.  CHAIN-ARGS: NIL asks
   for a spend in a block only."
  (flet ((gone () (null (handler-case (apply (node-chain-fn node) txid vout chain-args)
                          (program-error () (funcall (node-chain-fn node) txid vout))))))
    (and (node-chain-fn node) (gone) (eq (tx-standing node txid) :confirmed) (gone))))

(defun current-confiscations (node id-hex)
  "The confiscations of ID-HEX we saw confirmed (known-confiscations), less those the chain does not
   hold and those ID-HEX's own chain has settled.
   The list is judged whenever it is read, never emptied: until 2026-12 a retired fork's confiscation was
   listed whether or not it had confirmed (17 of 111 entries on signet name transactions in no block),
   and a reorganisation can undo one that had.  With no answer from the chain an entry stands.
   Settled: one a DisputeAcquire on the base names is the past custody change's, and judged as the
   next dispute's it put that dispute's whole set above its cut."
  (let* ((base (find-record node id-hex))
         (settled (and base (not (record-fork-p base))
                       (loop for u in (record-updates-of base :dispute-acquire) collect (op:field (op:update-op u) :confiscation-txid)))))
    (remove-if (lambda (txid) (or (member txid settled :test #'equalp)
                                  (member (confiscation-standing node txid) '(:absent :unconfirmed))))
               (gethash id-hex (node-known-confiscations node)))))

(defun lottery-output-spent-p (node id-hex)
  "Literal: a confiscation of ID-HEX is confirmed and its lottery output (output 0) is spent.  An output
   that is merely not there was never claimed: cld2 yielded H's lottery a block after the confiscation,
   on a listed one that had never confirmed (signet, 2026-12-16)."
  (and (node-chain-fn node)
       (loop for txid in (current-confiscations node id-hex)
             thereis (if (node-tx-fn node)
                         (output-spent-p node txid 0)
                         (null (funcall (node-chain-fn node) txid 0))))))

(defun confiscation-on-chain (node id-hex)
  "The confiscation of ID-HEX whose lottery output is in the UTXO set (we
   proposed or signed it, or it rebuilds from public state), or NIL.  Reserves
   that are merely spent prove nothing: a stranded rotation spends them too."
  (when (node-chain-fn node)
    (let ((known (loop for f in (forks-of node id-hex) thereis (record-confiscation f))))
      (or (and known (funcall (node-chain-fn node) (btx:tx-txid known) 0) known)
          (first (rebuild-confiscation-on-chain node id-hex))))))

;;; DEP-06 Phase 4: the full-set leaf when everyone revealed; otherwise, past the
;;; reveal deadline, the leaf of the revealers R, which the recovery voters attest.
;;; Nobody revealing sends the output to a re-arm round (not yet orchestrated), and
;;; no voter signs a recovery spend to the accused operator.

(defconstant +max-arms+ 4 "Arms that count per armer: the first and up to three re-arms (DEP-03).")

(defvar *rebuild-misses* (make-hash-table :test #'equalp)
  "(node pubkey . ledger id) -> (stamp . how): the REBUILD-MISS-STAMP at which rebuilding its spent
   vault's confiscation found nothing.  HOW is NIL for a miss seen in this process, :FINAL for one
   that is also on disk (rebuild-misses.sexp, REBUILD-CONFISCATION-ON-CHAIN's second value), :LOADED
   for one read back from there.")
(defvar *rebuild-misses-lock* (bt:make-lock "rebuild-misses"))

(defun rebuild-miss-stamp (node id-hex)
  "What a confiscation rebuild of ID-HEX is built from, beyond the chain, as (core manifests).
   CORE: its arms (the highest arm sequence on any fork), the block its confiscation confirmed in
   (CONFISCATION-HEIGHT: the arms above it leave the cut), its base's latest QuorumBegin (which vault
   is disputed), and each fork's operator and tip sequence (its DisputeEnter, so the fork point,
   anchor, voters and accused; its ObligationRecords).  MANIFESTS: how many arm manifests we hold
   for it.  A recorded miss is reused only while this is unchanged; one read back from disk after a
   restart, while CORE is (the rebuild reads no manifest, and those are held in memory only)."
  (let ((base (find-record node id-hex)))
    (list (list (loop for a in (%all-arms node id-hex) maximize (or (sixth a) 0))
                (confiscation-height node id-hex)
                (and base (not (record-fork-p base)) (latest-quorum-begin-seq base))
                (sort (loop for f in (forks-of node id-hex)
                            collect (list (bytes->hex (record-fork-operator f)) (lg:ledger-sequence (record-ledger f))))
                      #'string< :key #'first))
          (length (gethash id-hex (node-arm-manifests node))))))

(defun rebuild-miss-hit-p (node id-hex)
  "A recorded miss for ID-HEX whose stamp still holds (REBUILD-MISS-STAMP)."
  (let ((e (bt:with-lock-held (*rebuild-misses-lock*) (gethash (cons (node-pubkey node) id-hex) *rebuild-misses*))))
    (and e (let ((now (rebuild-miss-stamp node id-hex)))
             (if (eq (cdr e) :loaded)
                 (equal (first (car e)) (first now))
                 (equal (car e) now))))))

(defun rebuild-misses-file (node) (and (node-data-dir node) (merge-pathnames "rebuild-misses.sexp" (node-data-dir node))))

(defun save-rebuild-misses (node)
  "This node's final misses (:FINAL or :LOADED) to rebuild-misses.sexp: ((id core) ...)."
  (let ((f (rebuild-misses-file node)) (pk (node-pubkey node)))
    (when f
      (let ((rows (bt:with-lock-held (*rebuild-misses-lock*)
                    (loop for k being the hash-keys of *rebuild-misses* using (hash-value e)
                          when (and (equalp (car k) pk) (member (cdr e) '(:final :loaded)))
                            collect (list (cdr k) (first (car e)))))))
        (ensure-directories-exist f)
        (with-open-file (out f :direction :output :if-exists :supersede)
          (with-standard-io-syntax (prin1 rows out)))))))

(defun load-rebuild-misses (node)
  (let ((f (rebuild-misses-file node)) (pk (node-pubkey node)))
    (when (and f (probe-file f))
      (with-open-file (in f)
        (loop for (id core) in (with-standard-io-syntax (let ((*read-eval* nil)) (read in nil '())))
              do (bt:with-lock-held (*rebuild-misses-lock*)
                   (setf (gethash (cons pk id) *rebuild-misses*) (cons (list core nil) :loaded))))))))

(defun record-rebuild-miss (node id-hex final)
  "Remember that rebuilding ID-HEX's confiscation found nothing at the current stamp; FINAL (the
   vault's spend confirmed, the cut judged and buried) also on disk, so a restart does not rebuild
   it again (regtest n9b: cld364 restarted 9 times in 6 hours, and every restart sent each of ~20
   spent-vault disputes through ~870 gettxouts, one drive 1161 s against a busy bitcoind)."
  (bt:with-lock-held (*rebuild-misses-lock*)
    (setf (gethash (cons (node-pubkey node) id-hex) *rebuild-misses*) (cons (rebuild-miss-stamp node id-hex) (and final :final))))
  (when final (ignore-errors (save-rebuild-misses node))))

(defun output-block-height (node info)
  "The height of the block the output INFO (a chain-fn answer) confirmed in, or NIL while it is
   unconfirmed or the block cannot be named.  Read from INFO's own view of the chain: its
   :BESTBLOCK, the tip that same answer counted its :CONFIRMATIONS against, named by
   HEIGHT-OF-BLOCK.  Never (1+ (- (height node) confirmations)): our tip is cached and was read at
   another moment, and that mix put h_L two blocks early (regtest n9b, cld364: confiscation
   c34cac2e noted at 65989, confirmed in 65991), so cl's re-arm windows opened and closed two
   blocks before the reference's and it proposed a re-arm spend the reference refused.  A chain
   view that names no :BESTBLOCK (the offline suite's) is counted against our tip, as before."
  (let ((c (getf info :confirmations)))
    (when (and c (plusp c))
      (cond ((getf info :height))
            ((getf info :bestblock)
             (let ((tip (and (node-height-of-block node) (ignore-errors (funcall (node-height-of-block node) (getf info :bestblock))))))
               (and (integerp tip) (1+ (- tip c)))))
            (t (1+ (- (height node) c)))))))

(defun tx-block-height (node txid)
  "The height of the block TXID confirmed in (TX-HEIGHT-FN: its blockhash, that block's header), or
   NIL while unconfirmed or unknown.  Without one, from TX-CONFS-FN counted against our tip (the
   offline suite)."
  (cond ((node-tx-height-fn node) (ignore-errors (funcall (node-tx-height-fn node) txid)))
        ((node-tx-confs-fn node)
         (let ((c (ignore-errors (funcall (node-tx-confs-fn node) txid))))
           (and (integerp c) (plusp c) (1+ (- (height node) c)))))))

(defun note-confiscation-height (node id-hex info)
  "INFO is the chain-fn's view of a confiscation's lottery output: once confirmed, remember
   the block it confirmed in (DEP-03: arms above it do not count; DEP-06: h_L).  Returns INFO.
   Only a height OUTPUT-BLOCK-HEIGHT names is kept: one it cannot name is asked again later."
  (let ((h (and info (output-block-height node info))))
    (when (and h (not (gethash id-hex (node-confiscation-heights node))))
      (setf (gethash id-hex (node-confiscation-heights node)) h)))
  info)

(defun confiscation-height (node id-hex)
  "The block ID-HEX's confiscation confirmed in (DEP-03 \"When the set is final\"), or NIL.  Noted
   when the confiscation is found; after a restart that table is empty while the confiscation's
   txid is still known (confiscations.txt), so C is derived from the chain before anything is
   judged by it: the lottery output's confirmations while it is unspent, else the txid's own.
   Without this a restarted node's first passes counted a DisputeEnter signed above C (its fork
   point, its grounds, its later rounds) until something rebuilt the confiscation.  The chain is
   asked at most once a block while it has no answer."
  (or (gethash id-hex (node-confiscation-heights node))
      (let ((known (current-confiscations node id-hex)) (h (height node)))
        (when (and known (or (node-chain-fn node) (node-tx-confs-fn node) (node-tx-height-fn node))
                   (not (eql (gethash id-hex (node-confiscation-height-probes node)) h)))
          (setf (gethash id-hex (node-confiscation-height-probes node)) h)
          (dolist (txid known)
            (when (node-chain-fn node)
              (note-confiscation-height node id-hex (ignore-errors (funcall (node-chain-fn node) txid 0))))
            (when (not (gethash id-hex (node-confiscation-heights node)))
              (let ((b (tx-block-height node txid)))
                (when b (setf (gethash id-hex (node-confiscation-heights node)) b)))))
          (gethash id-hex (node-confiscation-heights node))))))

(defun confiscated-lottery (node id-hex)
  "The confiscation of ID-HEX that is on chain: one we signed, or rebuilt from
   public state.  (values tx lottery :pending) while its lottery output is unspent."
  (when (node-chain-fn node)
    (loop for (tx . l) in (gethash id-hex (node-signed-confiscations node))
          when (note-confiscation-height node id-hex (funcall (node-chain-fn node) (btx:tx-txid tx) 0))
            do (return-from confiscated-lottery (values tx l :pending)))
    ;; A proposal we saw but did not sign: its lottery output names its participant set, so
    ;; recover the set from it (DEP-03: final once a confiscation confirms).
    (loop for tx in (gethash id-hex (node-seen-confiscations node))
          when (note-confiscation-height node id-hex (funcall (node-chain-fn node) (btx:tx-txid tx) 0))
            do (let ((l (lottery-paid-by node id-hex (btx:txout-script (first (btx:tx-outputs tx))))))
                 (when l (return-from confiscated-lottery (values tx l :pending)))))
    ;; We hold this ledger's confiscation and its lottery output is gone (claimed): nothing
    ;; pending, and rebuilding every shape x tier x subset would only rediscover that, at a
    ;; chain walk per obligation, on every pass.
    (unless (or (gethash id-hex (node-signed-confiscations node))
                (gethash id-hex (node-seen-confiscations node))
                (rebuild-miss-hit-p node id-hex))
      (multiple-value-bind (built final) (rebuild-confiscation-on-chain node id-hex)
        (if built
            (values (first built) (second built) :pending)
            ;; Spent vault, no pending lottery it rebuilds to (claimed, or not a confiscation):
            ;; nothing can spend that vault again, so the shape x tier x subset search (4-13 s on
            ;; regtest cld364) is not repeated until what it is built from changes: a new arm,
            ;; fork update or arm manifest can make a confiscation rebuildable that was not
            ;; (REBUILD-MISS-STAMP).  A FINAL miss survives a restart (RECORD-REBUILD-MISS).
            (when (multiple-value-bind (r txid vout) (disputed-reserves node (find-record node id-hex))
                    (declare (ignore r))
                    (not (funcall (node-chain-fn node) txid vout)))
              (record-rebuild-miss node id-hex final)
              nil))))))

(defun lottery-paid-by (node id-hex spk)
  "The lottery over a subset of ID-HEX's armers whose output script is SPK (our cut
   first, then every subset, largest first), or NIL."
  (let* ((network (intern (string-upcase (node-network node)) :keyword)))
    (multiple-value-bind (voters threshold) (lottery-voters node id-hex)
    (flet ((try (armers)
             (let ((ps (loop for (pk c target) in armers collect (lot:make-participant :pubkey (up:x-only pk) :commitment c :target target))))
               (when ps
                 (let ((l (ignore-errors (lot:build-lottery ps voters threshold :network network))))
                   (and l (equalp (lot:lottery-spk l) spk) l))))))
      ;; DEP-06 §Arm manifests: the arm sets the confiscation's signers published first; then our
      ;; cut, then every subset of the latest arms (a judge without a manifest).
      (or (let ((c (confiscation-height node id-hex)))
            (loop for m in (arm-manifests-of node id-hex 1)
                  thereis (let ((named (manifest-armers node id-hex m 1 -1 (or c most-positive-fixnum)))) (and named (try named)))))
          (try (ignore-errors (lottery-armers node id-hex)))
          (let ((all (sort (copy-list (armers-of node id-hex)) #'bytes< :key #'first)))
            (when (<= (length all) 8)
              (loop for mask from (1- (ash 1 (length all))) downto 1
                    thereis (try (loop for a in all for i from 0 when (logbitp i mask) collect a))))))))))

(defun reveal-deadline-passed-p (node conf)
  (let ((info (and (node-chain-fn node) (funcall (node-chain-fn node) (btx:tx-txid conf) 0))))
    (and info (>= (getf info :confirmations) lot:+reveal-csv+))))

(defun revealed-indices (node id-hex lottery)
  "(values indices preimages): the participants whose valid reveals we hold, in
   canonical order."
  (let ((reveals (reveals-of node id-hex)) (idx '()) (pre '()))
    (loop for p in (lot:lottery-participants lottery) for i from 0
          for r = (cdr (find-if (lambda (r) (and (equalp (up:x-only (car r)) (lot:participant-pubkey p))
                                                  (equalp (lot:commitment-of (cdr r)) (lot:participant-commitment p))))
                                reveals))
          when (and r (<= 17 (length r) lot:+max-preimage-len+))
            do (push i idx) (push r pre))
    (values (nreverse idx) (nreverse pre))))

(defun handle-lottery-subset-attest (node event params)
  "A recovery voter (DEP-06 Phase 4): sign a revealer-subset claim only past the
   reveal deadline, only for exactly the reveals we hold, only for that subset's
   winner, and only a claim paying the winner's declared target."
  (let ((id (w:event-ledger-id event)))
    (unless (find-record node id) (return-from handle-lottery-subset-attest nil))
    (handler-case
        (multiple-value-bind (conf lottery) (current-lottery node id)   ; a re-arm round's, else round 1's
          (unless (and conf lottery) (fail "no pending lottery on chain"))
          (unless (member (up:x-only (node-pubkey node)) (lot:lottery-recovery-voters lottery) :test #'equalp)
            (fail "not a recovery voter"))
          (need-dispute-read node id :age *dispute-read-age*)   ; the reveals we hold are what we attest
          (unless (reveal-deadline-passed-p node conf) (fail "reveal deadline not reached (~a blocks)" lot:+reveal-csv+))
          (multiple-value-bind (idx pre) (revealed-indices node id lottery)
            (let* ((asked (mapcar (lambda (h) (let ((x (let ((k (hex->bytes h))) (if (= (length k) 33) (up:x-only k) k))))
                                                (or (position x (lot:lottery-participants lottery) :key #'lot:participant-pubkey :test #'equalp)
                                                    (fail "~a is not a participant" (subseq h 0 8)))))
                                  (coerce (w:jget params "subset") 'list)))
                   (asked (sort (copy-list asked) #'<)))
              (unless (equal asked idx) (fail "subset ~a is not the reveals we hold ~a" asked idx))
              (when (= (length idx) (length (lot:lottery-participants lottery))) (fail "everyone revealed: the full-set leaf needs no attestation"))
              (let ((winner (nth (lot:subset-winner idx pre) (lot:lottery-participants lottery))))
                (let* ((proposed (btx:parse-tx (bw:make-reader (hex->bytes (w:jget params "unsigned_tx")))))
                       (in0 (first (btx:tx-inputs proposed)))
                       (target (lot:participant-target winner))
                       (spk (multiple-value-bind (witver program)
                                (cl-consensus.encoding:segwit-decode target (rs:hrp-for (intern (string-upcase (node-network node)) :keyword)))
                              (cat (octets (if (zerop witver) 0 (+ #x50 witver)) (length program)) program))))
                  (unless (and (equalp (btx:txin-prev-hash in0) (btx:tx-txid conf)) (= (btx:txin-prev-index in0) 0))
                    (fail "the claim does not spend the lottery output"))
                  (unless (and (= 1 (length (btx:tx-outputs proposed))) (equalp (btx:txout-script (first (btx:tx-outputs proposed))) spk))
                    (fail "the claim does not pay the winner's target"))
                  (let* ((leaf (nth (lot:subset-leaf-index lottery idx) (lot:lottery-leaves lottery)))
                         (amounts (coerce (w:jget params "prevout_amounts") 'list)) (spks (coerce (w:jget params "prevout_spks") 'list))
                         (prevouts (coerce (loop for a in amounts for k in spks collect (cons a (hex->bytes k))) 'vector)))
                    (unless (and prevouts (equalp (cdr (aref prevouts 0)) (lot:lottery-spk lottery)))
                      (fail "prevout 0 is not the lottery output"))
                    (let ((sighash (rot:tier-sighash proposed 0 prevouts leaf)))
                      (unless (equalp sighash (hex->bytes (w:jget params "sighash"))) (fail "sighash mismatch"))
                      (log! node "attested lottery subset ~a of ~a for ~a" idx (subseq id 0 8)
                            (subseq (bytes->hex (lot:participant-pubkey winner)) 0 8))
                      (respond node event t :result (w:json-object "signer" (node-pubkey-hex node)
                                                                   "signature" (bytes->hex (schnorr:schnorr-sign (node-priv node) sighash (random-aux))))))))))))
      (error (e) (log! node "refused lottery_subset_attest: ~a" e) (respond node event nil :error (princ-to-string e))))))

(defun note-dispute (node id-hex fmt &rest args)
  "Log a dispute's state only when it changes: a stuck dispute is retried every
   pass and would otherwise fill the log."
  (let ((line (apply #'format nil fmt args)))
    (unless (or (drive-replaced-p node) (equal line (gethash id-hex (node-dispute-notes node))))
      (setf (gethash id-hex (node-dispute-notes node)) line)
      (log! node "dispute ~a: ~a" (subseq id-hex 0 8) line))))

(defun expiry-reason-p (reason)
  "A DisputeEnter for a lapsed quorum, in either spelling we ever wrote."
  (and (stringp reason) (string= (substitute #\_ #\- reason) "quorum_expired")))

(defparameter *punitive-dispute-reasons*
  '("uncredited_onchain_payment" "uncredited_lightning_payment" "stale_cosignature" "dispute_dereliction"
    "non_conforming_update" "winner_collateral_deviation" "equivocation" "non_conforming_cosignature"
    "unauthorized_vault_spend" "unhonoured_obligation")
  "DisputeEnter reasons that name a freezing ground: the DEP-06 proof types, snake_case.")

(defun dispute-ground-expiry-p (reason has-anchor cites-proof enter-height governing-expiry)
  "DEP-05 \"The ground of a dispute\": whether a DisputeEnter is a quorum_expired dispute.  Its
   reason decides when it names a ground; a generic one (auto_dispute, fraud: records written
   before reasons named grounds) is read from the record: an expiry anchor, or no fraud proof
   cited and entered past the quorum_expiry governing at its fork point.  Vector
   inspect/vectors/dispute_ground.json, shared with deposits-rust."
  (let ((r (and (stringp reason) (substitute #\_ #\- reason))))
    (cond ((equal r "quorum_expired") t)
          ((member r *punitive-dispute-reasons* :test #'equal) nil)
          (t (or (and has-anchor t)
                 (and (not cites-proof) governing-expiry (> enter-height governing-expiry) t))))))

(defun dispute-enter-expiry-p (update op governing-expiry)
  "The DisputeEnter UPDATE (decoded OP) judged by its ground, GOVERNING-EXPIRY the base's."
  (dispute-ground-expiry-p (op:field op :reason) (op:field op :anchor-block-height) (op:field op :fraud-proof-hash)
                           (up:update-block-height update) governing-expiry))

(defun confiscation-depth (node tx)
  "Confirmations of TX's output 0 (0 while unconfirmed, or with no chain source)."
  (let ((info (and (node-chain-fn node) (ignore-errors (funcall (node-chain-fn node) (btx:tx-txid tx) 0)))))
    (or (and info (getf info :confirmations)) 0)))

(defun fork-lottery (node id-hex)
  "(values confiscation lottery :pending) for ID-HEX while its lottery output is
   unspent, or NIL.  Found once by rebuilding (CONFISCATED-LOTTERY), then kept on
   our forks so a pass costs a UTXO lookup.  A kept transaction that is not on
   chain is not evidence of anything (a signer keeps every proposal it signs, and
   the one that confirmed may be another proposer's), so it is dropped and the
   chain asked again."
  (flet ((forget () (dolist (f (forks-of node id-hex)) (setf (record-confiscation f) nil (record-lottery f) nil))))
    (let ((f (find-if (lambda (f) (and (record-confiscation f) (record-lottery f))) (forks-of node id-hex))))
      (when f
        (let ((tx (record-confiscation f)) (l (record-lottery f)))
          (cond ((not (node-chain-fn node)) (return-from fork-lottery (values tx l :pending)))
                ((let ((info (funcall (node-chain-fn node) (btx:tx-txid tx) 0)))
                   ;; gettxout counts the mempool: a broadcast rung is :pending (the ladder bumps
                   ;; it), but only a confirmed one is noted and saved as THE confiscation.  A
                   ;; competing proposal over another cut can still confirm in its place (signet
                   ;; soak, 2026-11-08: B, C, H and L each logged an "on chain" confiscation that
                   ;; never confirmed).
                   (when info
                     (when (>= (or (getf info :confirmations) 0) 1)
                       (note-confiscation node id-hex (btx:tx-txid tx))
                       (save-confirmed-lottery node id-hex tx l))
                     t))
                 (return-from fork-lottery (values tx l :pending)))
                (t (forget)))))
      (multiple-value-bind (tx l state) (confiscated-lottery node id-hex)
        (when tx
          (when (and state (>= (confiscation-depth node tx) 1))   ; confirmed, not merely broadcast
            (note-confiscation node id-hex (btx:tx-txid tx)) (save-confirmed-lottery node id-hex tx l))
          (dolist (f (forks-of node id-hex)) (setf (record-confiscation f) tx (record-lottery f) l)))
        (values tx l state)))))

(defun expiry-dispute-ended-p (last-valid-seq latest-quorum-begin-seq confiscation-confirmed
                              &key on-spend (rotation-confirmed t))
  "DEP-05 §\"When a quorum_expired dispute ends\": a QuorumBegin after the dispute's fork point
   (re-establishment) ends it, unless its confiscation already confirmed.  ON-SPEND (the
   :expiry-ends-on-spend rule of strict-lottery-v8, judged at the fork point): only once that
   re-establishment's spend of the vault confirmed (REESTABLISHMENT-CONFIRMED-P); recorded but
   unspent, the dispute stands and the race goes on.  Vector: expiry_dispute_ends.json."
  (and (not confiscation-confirmed) (integerp last-valid-seq) (> latest-quorum-begin-seq last-valid-seq)
       (or (not on-spend) rotation-confirmed)))

(defun quorum-begin-spend-confirmed-p (node qu)
  "The vault spend of QuorumBegin update QU is confirmed: some rung of its ladder has a
   confirmation (getrawtransaction, so a rung whose new vault a later rotation spent still counts).
   A QuorumBegin with no rotation rungs funds a fresh vault, checked on chain when cosigned: T.
   Without a way to ask the chain, T (the reading before the rule)."
  (let* ((o (op:decode-operation (up:update-message qu)))
         (rungs (and (op:field o :rotation-rungs) (fr:rotation-rungs o))))
    (or (null rungs) (null (node-tx-confs-fn node))
        (some (lambda (txid) (rung-confirmed-p node txid)) rungs))))

(defvar *confirmed-rungs* (make-hash-table :test #'equalp :synchronized t) "Rung txids seen confirmed ACQUISITION-MIN-CONFS deep: not asked of again.")
(defvar *unconfirmed-rungs* (make-hash-table :test #'equalp :synchronized t) "Rung txid -> when last seen unconfirmed: asked again after 60 s.")

(defun rung-confirmed-p (node txid)
  (or (gethash txid *confirmed-rungs*)
      (let ((seen (gethash txid *unconfirmed-rungs*)))
        (unless (and seen (< (- (get-universal-time) seen) 60))
          (let ((c (ignore-errors (funcall (node-tx-confs-fn node) txid))))
            ;; DEP-05/06 judge "confirmed" in our best chain as it is now: one confirmation answers,
            ;; and only a settled one is remembered, so a reorganisation takes the answer back.
            (cond ((and c (>= c (acquisition-min-confs node)))
                   (remhash txid *unconfirmed-rungs*) (setf (gethash txid *confirmed-rungs*) t))
                  ((and c (plusp c)) (remhash txid *unconfirmed-rungs*) t)
                  (t (setf (gethash txid *unconfirmed-rungs*) (get-universal-time)) nil)))))))

(defun reestablishing-quorum-begin (node rec last-valid-seq &key (on-spend t))
  "The newest QuorumBegin of REC after LAST-VALID-SEQ (a re-establishment of the quorum after
   the fork point), with its vault spend confirmed when ON-SPEND (strict-lottery-v8): what a
   yield-evidence-v9 stand-down names (its content hash, DEP-06 \"What a yield must say\")."
  (loop for u in (record-updates-of rec :quorum-begin)        ; newest first
        while (> (up:update-seq u) (or last-valid-seq -1))
        when (or (not on-spend) (quorum-begin-spend-confirmed-p node u))
          return u))

(defun reestablishment-confirmed-p (node rec last-valid-seq)
  "Some QuorumBegin of REC after LAST-VALID-SEQ has its vault spend confirmed (strict-lottery-v8,
   :expiry-ends-on-spend)."
  (loop for u in (record-updates-of rec :quorum-begin)        ; newest first
        while (> (up:update-seq u) (or last-valid-seq -1))
          thereis (quorum-begin-spend-confirmed-p node u)))

(defun expiry-dispute-outcome (armed reestablished confiscation-confirmed)
  "DEP-06 §Race, a post-expiry rotation (ruled 2026-11-14): (values yield release-pledge) for our
   quorum_expired dispute.  A re-establishment after its fork point ends it whether or not we
   armed: we yield and our pledge (arm or none) lapses with no lottery, unless the confiscation
   confirmed first, when the chain has decided and the dispute runs on.  ARMED never changes the
   answer; it is in the signature because the reference once yielded only armed disputes.
   Vector: post_expiry_rotation.json."
  (declare (ignore armed))
  (let ((end (and reestablished (not confiscation-confirmed))))
    (values end end)))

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

(defun arm-on-expiry-dispute-p (anchor-height governing-expiry last-valid-seq latest-quorum-begin-seq
                                &key on-spend (rotation-confirmed t))
  "DEP-05: a quorum_expired DisputeEnter is armed on only while its ground stands: its anchor is
   past the expiry of the QuorumBegin governing at its fork point, and no QuorumBegin since has
   re-established the quorum (under ON-SPEND, none whose spend of the vault confirmed)."
  (and (integerp anchor-height) (integerp governing-expiry) (> anchor-height governing-expiry)
       (not (expiry-dispute-ended-p last-valid-seq latest-quorum-begin-seq nil
                                    :on-spend on-spend :rotation-confirmed rotation-confirmed))))

(defvar *drive-threads-lock* (bt:make-lock "drive-threads"))
(defvar *drive-last* (make-hash-table :test #'equalp)
  "(node pubkey . fork id) -> universal time its last drive started (DRIVE-DISPUTE stamps it).")

(defvar *drive-steps* nil
  "Inside a drive: an alist step -> (ms . calls) of its timed steps (DSTEP), NIL outside one.")
(defparameter *drive-log-ms* 1000
  "A dispute drive taking at least this long logs its duration and the steps it spent it in
   (DRIVE-TIMED).  The numbers the throughput work schedules by: a node with ~60 live disputes
   left one undriven 897 s with every slot busy (regtest 1119-111730, cld364).")
(defparameter *watch-log-ms* 120000 "A watch pass at least this long logs its step breakdown.")
(defvar *watch-stats* (make-hash-table :test #'equalp :synchronized t)
  "node pubkey -> plist: :passes, :last-ms / :last-steps (the last whole pass), :max-ms / :max-steps
   (the longest), :totals (step -> (ms . calls)), and :current (step . start-time) while a pass runs.
   regtest 1119-214607: cld364's once-a-minute pass took 7-15 minutes, so its vault watch saw a
   theft 407 s late and a dispute waited a whole pass between drives; nothing said where it went.")

(defvar *drive-stats* (make-hash-table :test #'equalp)
  "(node pubkey . step) -> (total-ms . calls) over the process's life, :drive the whole drive.")
(defvar *drive-stats-lock* (bt:make-lock "drive-stats"))

(defun ms-since (t0)
  (round (* 1000 (- (get-internal-real-time) t0)) internal-time-units-per-second))

(defmacro dstep (name &body body)
  "Time BODY as drive step NAME into *DRIVE-STEPS* (a no-op outside a drive)."
  (let ((t0 (gensym "T0")))
    `(let ((,t0 (get-internal-real-time)))
       (when *drive-current* (setf (cddr *drive-current*) ,name))   ; :drive-stats :inflight shows it
       (unwind-protect (progn ,@body)
         (when *drive-steps*
           (let ((cell (or (assoc ,name (cdr *drive-steps*))
                           (car (push (list* ,name 0 0) (cdr *drive-steps*))))))
             (incf (second cell) (ms-since ,t0))
             (incf (cddr cell))))))))

(defun drive-step-summary (steps)
  "STEPS as \"name ms[xN] ...\", slowest first; steps under 5 ms left out."
  (format nil "~{~a~^ ~}"
          (loop for (name ms . n) in (sort (copy-list steps) #'> :key #'second)
                when (>= ms 5) collect (format nil "~(~a~) ~ams~:[~;x~a~]" name ms (> n 1) n))))

(defvar *drive-current* nil "Inside a drive: this thread's (id start-time . current step), listed in *DRIVE-INFLIGHT-STEPS*.")
(defvar *drive-serial* 0)
(defvar *drive-inflight-steps* (make-hash-table :test #'equalp :synchronized t)
  "(node pubkey . drive serial) -> (thread fork-id start-universal-time . step): what every running
   drive is doing now.  Keyed by a serial, not the thread: EQUALP hashes a thread by its slots, and
   one that finished hashed elsewhere, so its entry could not be removed.
   regtest 1119-194245: cld364's slots were all busy for 12 minutes and finished no drive, and
   nothing could say where they were.")

(defun drive-inflight (node)
  "Every drive of NODE running now: (fork-id8 seconds step thread-name), longest first."
  (let ((pk (node-pubkey node)) (now (get-universal-time)))
    (sort (loop for k being the hash-keys of *drive-inflight-steps* using (hash-value tv)
                for thread = (car tv) for v = (cdr tv)
                when (equalp (car k) pk)
                  collect (list (subseq (first v) 0 8) (- now (second v)) (cddr v) (bt:thread-name thread)))
          #'> :key #'second)))

(defparameter *drive-stall-seconds* 120 "A drive in flight this long has its thread's backtrace logged, once.")
(defvar *drive-stall-dumped* (make-hash-table :test #'equalp :synchronized t)
  "*DRIVE-INFLIGHT-STEPS* keys whose backtrace was logged.")

(defun log-stalled-drives (node)
  "Every drive of NODE in flight over *DRIVE-STALL-SECONDS*: log, once per drive, where its thread
   is (its fork, step, and a backtrace taken inside it by INTERRUPT-THREAD), so a stall names the
   lock or call it waits on (regtest 1119-194245: three slots busy 12 minutes, no drive finished)."
  (let ((pk (node-pubkey node)) (now (get-universal-time)))
    (loop for k being the hash-keys of *drive-inflight-steps* using (hash-value tv)
          for thread = (car tv) for v = (cdr tv)
          when (and (equalp (car k) pk) (> (- now (second v)) *drive-stall-seconds*)
                    (not (gethash k *drive-stall-dumped*)))
            do (setf (gethash k *drive-stall-dumped*) t)
               (let ((id (subseq (first v) 0 8)) (secs (- now (second v))) (step (cddr v)))
                 (ignore-errors
                  (sb-thread:interrupt-thread
                   thread
                   (lambda ()
                     (ignore-errors
                      (log! node "dispute ~a: drive in flight ~a s, in step ~a, on ~a; backtrace: ~{~a~^ | ~}" id secs step
                            (bt:thread-name thread)
                            (uiop:split-string (string-trim '(#\Newline)
                                                            (with-output-to-string (s) (let ((*print-length* 10) (*print-level* 4))
                                                                                         (sb-debug:print-backtrace :stream s :count 40))))
                                               :separator '(#\Newline)))))))))))

(defun drive-timed (node fork thunk)
  "Run THUNK (a drive of FORK) timing it and its DSTEPs; log a slow one with its breakdown and
   the note it left, and add both into *DRIVE-STATS* (the :drive-stats control request)."
  (let* ((*drive-steps* (list :steps)) (t0 (get-internal-real-time)) (id (record-id-hex fork)) (*driving-fork* fork)
         (*drive-current* (list* id (get-universal-time) :start))
         (key (cons (node-pubkey node) (bt:with-lock-held (*drive-stats-lock*) (incf *drive-serial*)))))
    (setf (gethash key *drive-inflight-steps*) (cons (bt:current-thread) *drive-current*))
    (unwind-protect (funcall thunk)
      (remhash key *drive-inflight-steps*) (remhash key *drive-stall-dumped*)
      (let ((ms (ms-since t0)) (pk (node-pubkey node)))
        (bt:with-lock-held (*drive-stats-lock*)
          (loop for (name sms . n) in (cons (list* :drive ms 1) (cdr *drive-steps*))
                for cell = (or (gethash (cons pk name) *drive-stats*) (setf (gethash (cons pk name) *drive-stats*) (cons 0 0)))
                do (incf (car cell) sms) (incf (cdr cell) n)))
        (when (>= ms *drive-log-ms*)
          (log! node "dispute ~a: drive took ~a ms [~a] -> ~a" (subseq id 0 8) ms
                (drive-step-summary (cdr *drive-steps*)) (gethash id (node-dispute-notes node))))))))

(defun drive-stats (node)
  "This node's drive totals: a list of (step total-ms calls mean-ms), slowest total first."
  (let ((pk (node-pubkey node)))
    (bt:with-lock-held (*drive-stats-lock*)
      (sort (loop for (k . (ms . n)) in (alexandria:hash-table-alist *drive-stats*)
                  when (equalp (car k) pk) collect (list (cdr k) ms n (if (plusp n) (round ms n) 0)))
            #'> :key #'second))))

(defun drive-dispute (node fork)
  "Drive FORK one step (%DRIVE-DISPUTE), timed (DRIVE-TIMED)."
  (drive-timed node fork (lambda () (%drive-dispute node fork))))

(defun lost-to-acquire (node fork our-round)
  "Another participant's binding acquire (OTHERS-BINDING-ACQUIRES: (acquirer round claim-txid))
   of round OUR-ROUND or later whose claim is not ours (its output 0 does not pay our key): what a
   loser's yield names as lost_to (DEP-06 \"What a yield must say\", reason 1), or NIL."
  (let ((mine (lot:key-path-spk (up:x-only (node-pubkey node)))))
    (find-if (lambda (a)
               (and (>= (second a) our-round)
                    (let ((tx (and (node-tx-fn node) (ignore-errors (funcall (node-tx-fn node) (third a))))))
                      (and tx (plusp (length (btx:tx-outputs tx)))
                           (not (equalp (btx:txout-script (elt (btx:tx-outputs tx) 0)) mine))))))
             (others-binding-acquires node fork))))

(defun %drive-dispute (node fork)
  (bt:with-lock-held (*drive-threads-lock*)   ; DRIVE-SCHEDULE: least recently driven first
    (setf (gethash (cons (node-pubkey node) (record-id-hex fork)) *drive-last*) (get-universal-time)))
  (let* ((id (record-id-hex fork)) (base (find-record node id)) (h (height node)))
    (multiple-value-bind (enter enter-op) (fork-op fork :dispute-enter)
      (unless (and base enter)
        (return-from %drive-dispute
          (note-dispute node id "not driven: ~:[no replica of the ledger~;no DisputeEnter of ours on the fork~]" base)))
      (flet ((conclude (reason fmt &rest args)
               (unless (dstep :yield (yield-once node fork :reason reason))
                 (return-from %drive-dispute (note-dispute node id "yield held (YIELD-ONCE)")))
               (release-pledges node id)
               (return-from %drive-dispute (apply #'note-dispute node id fmt args))))
        ;; DEP-03 "When a pledge is live": another participant's binding acquire for our arm's round
        ;; or a later one ended the lottery; yield as its loser, once (YIELD-ONCE adopts a yield of
        ;; ours already published and never signs a second).  Without it a dispute won by someone
        ;; else held our pledge for good (regtest 1121-next4c: 12 of deposits-rust ref6's forks).
        (multiple-value-bind (au ao) (fork-op fork :dispute-armed)
          (declare (ignore au))
          (when (and ao (eq (lg:ledger-dispute-state (record-ledger fork)) :armed))
            (let ((won (lost-to-acquire node fork (or (op:field ao :rearm-round) 1))))
              (when won
                (conclude (list :lost-to (third won)) "lost to ~a's binding acquire (claim ~a, round ~a); yielded"
                          (subseq (bytes->hex (first won)) 0 16) (txid-hex (third won)) (second won))))))
        (when (find-if (lambda (r) (> (getf r :round) 1)) (rearm-rounds node id))
          (return-from %drive-dispute (note-dispute node id "in a re-arm round (DRIVE-REARM)")))
        ;; Our arm is for a LATER round: DRIVE-REARM reveals and claims it against that round's
        ;; output.  The passes below judge ROUND 1's lottery, in which a member that armed only a
        ;; later round is no participant: it revealed its round-2 preimage into round 1, "lost" and
        ;; yielded, Tombstoning its fork for the round it armed in (regtest rearm-rust 2026-11-21:
        ;; deposits-rust ref7 on c8b9b7b1, round-2 arm at seq 26, yield at 27, round 2 then won with
        ;; no acquire possible).  This is noted before round 2's output exists, so REARM-ROUNDS above
        ;; does not see it yet.
        (let ((ao (nth-value 1 (fork-op fork :dispute-armed))))
          (when (and ao (> (or (op:field ao :rearm-round) 1) 1))
            (return-from %drive-dispute
              (note-dispute node id "armed round ~a (DRIVE-REARM)" (op:field ao :rearm-round)))))
        (when (or (fork-op fork :dispute-acquire) (fork-op fork :dispute-yield))
          (when (and (loop for v being the hash-values of (node-pledges node) thereis (equal v id))
                     (not (rearm-rounds node id)))
            (release-pledges node id))
          (return-from %drive-dispute (note-dispute node id "concluded")))
        (multiple-value-bind (conf lottery lstate) (dstep :fork-lottery (fork-lottery node id))
          ;; DEP-05 §"When a quorum_expired dispute ends": a QuorumBegin after the dispute's
          ;; fork point answers its ground, unless its confiscation already confirmed.  Judged
          ;; from the ledger, not the tip: the re-established quorum may itself have expired
          ;; since, and that is a new ground for a new dispute (signet soak, 2026-10-27: members
          ;; kept disputes from before their operators re-established and never opened new
          ;; ones).  A dispute opened on a stale replica, its quorum live now, ends too.
          (let ((expiry (lg:ledger-quorum-expiry (record-ledger base)))
                (confirmed (or (assoc (node-pubkey node) (reveals-of node id) :test #'equalp)
                               (and conf (node-chain-fn node) (dstep :chain-conf (funcall (node-chain-fn node) (btx:tx-txid conf) 0))))))
            ;; strict-lottery-v8 (:expiry-ends-on-spend, judged at the fork point, never by the
            ;; QuorumBegin under judgement): only a re-establishment whose spend of the vault
            ;; confirmed ends it; recorded but unspent, the race goes on (regtest 2026-11-15:
            ;; the reference yielded its armed stake while its own confiscation sat in the
            ;; mempool, and that confiscation then won).
            ;; yield-evidence-v9: the yield names the re-establishing QuorumBegin (DEP-06 "What a
            ;; yield must say", reason 2), so only that answers it: never the tip-based arm below
            ;; (the re-established quorum's expiry ahead of the tip), which names nothing.
            (when (and (dispute-enter-expiry-p enter enter-op expiry) (not confirmed))
              (let* ((lvs (op:field enter-op :last-valid-sequence))
                     (on-spend (lg:ruleset-rule-p (lg:ledger-active-ruleset (record-ledger fork)) :expiry-ends-on-spend))
                     (qb (dstep :reestablished (reestablishing-quorum-begin node base lvs :on-spend on-spend)))
                     (reason (and qb (list :reestablished (up:content-hash qb)))))
                (when (if (fork-yield-evidence-p fork)
                          qb
                          (let ((spent (or (not on-spend) qb)))
                            (or (expiry-dispute-ended-p lvs (latest-quorum-begin-seq base) nil
                                                        :on-spend on-spend :rotation-confirmed spent)
                                (and expiry (<= h (+ expiry *expiry-grace-blocks*)) spent))))
                  (conclude reason "quorum re-established (expiry ~a); yielded" expiry)))))
          (let ((reserves-spent (dstep :reserves-spent
                                (multiple-value-bind (r txid vout sats operator collateral feerate status skipped)
                                    (disputed-reserves node base)
                                  (declare (ignore r sats operator collateral feerate))
                                  ;; A QuorumBegin whose rungs never confirmed named a vault that never
                                  ;; existed: never "spent".  And no confiscation either, of any vault,
                                  ;; until P1 is ruled (CONFISCATION-HELD-P): the dispute stays open, not
                                  ;; concluded, re-judged every pass, and goes on once a rung confirms.
                                  (when (eq status :never-confirmed)
                                    (return-from %drive-dispute
                                      (note-dispute node id "~a" (hold-reason skipped txid vout))))
                                  (and (node-chain-fn node) (null (funcall (node-chain-fn node) txid vout)))))))
            (cond
              ;; Nothing left to confiscate (a stranded rotation spent it): arming
              ;; would only tie up a pledge.
              ((and reserves-spent (null conf) (dstep :lottery-spent (lottery-output-spent-p node id)))
               ;; A confiscation we know confirmed, and its lottery output is spent: claimed (a
               ;; re-arm spend is DRIVE-REARM's, above).  Not being able to rebuild the lottery
               ;; proves nothing (751e6951's fellows concluded on that, and it stranded).
               ;;   Literal means CONFIRMED: gettxout drops an output spent in the mempool, while
               ;; FOLLOW-REARM-SPEND reads blocks.  A voter that had just signed the re-arm spend
               ;; took it for a claim in the pass before it confirmed, yielded, and so never
               ;; revealed round 2 (regtest, 2026-11-10: cld193 on 3151f272).
               (let ((r1 (find 1 (rearm-rounds node id) :key (lambda (r) (getf r :round)))))
                 (cond ((and r1 (dstep :follow-rearm (follow-rearm-spend node id r1)))
                        (note-dispute node id "lottery round 1 spent into round 2's lottery"))
                       ((and r1 (not (lottery-spend-confirmed-p node r1)))
                        (note-dispute node id "lottery output spent in the mempool; judging it once it confirms"))
                       ;; yield-evidence-v9: a spent output names no winner; the yield waits for the
                       ;; winner's binding acquire (lost_to, above), and our pledge stays held until it.
                       ((fork-yield-evidence-p fork)
                        (note-dispute node id "lottery claimed; awaiting the winner's binding acquire to name (yield-evidence-v9)"))
                       (t (conclude nil "lottery claimed by its winner; yielded")))))
              ((and reserves-spent (null conf))
               (note-dispute node id "reserves spent, but not by a confiscation we can rebuild"))
              ;; ADVERSARY :hold-arm — a member that disputes but does not arm (yet): without its
              ;; arm it signs no confiscation (red team: regtest rotation-post-expiry, whose
              ;; rotation-wins arm needs the vault to stay unconfiscated while it re-establishes).
              ((and (null (fork-op fork :dispute-armed)) (getf (node-adversary node) :hold-arm))
               (note-dispute node id "disputed; holding our arm (:hold-arm)"))
              ((and (null conf) (let ((again (dstep :enter-again (enter-again node base fork))))
                                  (and again (not (eq again fork)))))
               (note-dispute node id "our entry was outrun; entered again at the dispute's fork point"))
              ((null (fork-op fork :dispute-armed))
               (let ((p (dstep :pledge (pledge-collateral node id))))
                 (if p
                     (progn (dstep :arm (arm-dispute node fork :replacement p))
                            (note-dispute node id "armed, pledging ~a:~a (~a sats)" (txid-hex (first p)) (second p) (third p)))
                     (note-dispute node id "waiting for collateral (~a sats)" (required-replacement-sats base)))))
              ;; DEP-03: our pledge stopped passing the eligibility cut (spent, or never
              ;; confirmed), so we would be excluded from the lottery.  Re-arm with a
              ;; fresh one; the latest arm counts and moves E, reopening the window, up
              ;; to +max-arms+ arms in all.
              ((and (null conf) (not (eq lstate :pending)) (not (getf (node-adversary node) :spend-pledge))
                    (< (count (node-pubkey node) (%all-arms node id) :key #'first :test #'equalp) +max-arms+)
                    (let ((ours (find (node-pubkey node) (armers-of node id) :key #'first :test #'equalp)))
                      (and ours (fourth ours)
                           (or (and (dstep :custody-check (pledge-custody-rearm-p node (fourth ours) (not reserves-spent)))
                                    (progn (log! node "our declared pledge ~a on ~a is a lottery claim's output 0 (a ledger's custody); re-arming with a fresh one"
                                                 (outpoint-key (first (fourth ours)) (second (fourth ours))) (subseq id 0 8))
                                           t))
                               (and (node-pledge-fn node)
                                    (dstep :pledge-check (handler-case (pledge-failure (node-pledge-fn node) (fourth ours) (height node) 0 nil)
                                                            (chain-unread () nil))))))))
               (unless (drive-replaced-p node)
                 (remhash (outpoint-key (first (fourth (find (node-pubkey node) (armers-of node id) :key #'first :test #'equalp)))
                                        (second (fourth (find (node-pubkey node) (armers-of node id) :key #'first :test #'equalp))))
                          (node-pledges node)))
               (let ((p (dstep :pledge (pledge-collateral node id))))
                 (if p
                     (progn (dstep :arm (arm-dispute node fork :replacement p))
                            (note-dispute node id "re-armed: our pledge no longer counted; now pledging ~a:~a" (txid-hex (first p)) (second p)))
                     (note-dispute node id "our pledge no longer counts; waiting for collateral to re-arm"))))
              ((eq lstate :pending)
               ;; DEP-03 §Confiscation ladder: until a rung confirms, push the one the schedule names.
               (let ((i (dstep :bump (bump-confiscation node id conf))))
                 (when (and i (plusp i)) (note-dispute node id "confiscation unconfirmed; broadcast rung ~a" i)))
               (cond ((< (dstep :conf-depth (confiscation-depth node conf)) +reveal-depth+)
                      ;; DEP-06 Phase 3: reveal once a rung confirms, and deep enough that a reorg
                      ;; cannot swap in a competing confiscation over another cut of the arms.  A
                      ;; preimage published while the rung sat in the mempool let any proposer grind
                      ;; the cut against it (signet soak, 2026-11-08: four confiscations "revealed"
                      ;; that never confirmed).  deposits-rust reveals at 3 confirmations.
                      (note-dispute node id "confiscation ~a broadcast (~a confirmations); revealing at ~a"
                                    (txid-hex (btx:tx-txid conf)) (confiscation-depth node conf) +reveal-depth+))
                     ((not (assoc (node-pubkey node) (reveals-of node id) :test #'equalp))
                      ;; ADVERSARY :withhold-reveal — an armer that never publishes its
                      ;; preimage: the lottery cannot be claimed, custody waits (red team:
                      ;; the last revealer holds the funds hostage; DEP-06 §Phase 4).
                      (if (getf (node-adversary node) :withhold-reveal)
                          (note-dispute node id "ADVERSARY: confiscation ~a on chain; withholding our reveal" (txid-hex (btx:tx-txid conf)))
                          (progn (dstep :reveal (publish-reveal node id))
                                 (note-dispute node id "confiscation ~a on chain; revealed" (txid-hex (btx:tx-txid conf))))))
                     ((and (< (length (revealed-indices node id lottery)) (length (lot:lottery-participants lottery)))
                           (not (reveal-deadline-passed-p node conf)))
                      (note-dispute node id "~a of ~a revealed; the reveal deadline is ~a blocks after the confiscation"
                                    (length (revealed-indices node id lottery)) (length (lot:lottery-participants lottery)) lot:+reveal-csv+))
                     (t (handler-case (let ((outcome (dstep :claim (claim-or-yield node id :confiscation-txid (btx:tx-txid conf)))))
                                        ;; not while awaiting the winner's claim (yield-evidence-v9)
                                        (when (member outcome '(:won :yielded)) (release-pledges node id))
                                        (note-dispute node id "lottery: ~(~a~)" outcome))
                          (error (e) (note-dispute node id "waiting to claim: ~a" e))))))
              ;; Our assembled confiscation fell out of the mempool: push the rung the schedule
              ;; names again rather than gathering signatures anew.
              ((let ((i (dstep :bump (bump-confiscation node id))))
                 (when i (note-dispute node id "confiscation not in the mempool; rebroadcast rung ~a" i) t)))
              (t
               (let* ((closes (dstep :arm-closes (dispute-arm-closes node base)))
                      (armers (sort (mapcar #'first (armers-of node id)) #'bytes<))
                      (q (dispute-lottery-n base (dispute-last-valid-seq node id))) (k (length armers)))
                 (cond ((< k 1) (note-dispute node id "armed; waiting for an armer"))
                       ((< h closes) (note-dispute node id "armed; arm window closes at ~a" closes))
                       ((or (equalp (first armers) (node-pubkey node)) (>= h (+ closes *proposer-grace-blocks*)))
                        (handler-case
                            (let ((tx (dstep :confiscate (confiscate node id :respectful (expiry-reason-p (op:field enter-op :reason))))))
                              (note-dispute node id "proposed confiscation ~a~@[ with ~a of ~a armed~]" (txid-hex (btx:tx-txid tx))
                                            (and (< k q) k) q))
                          (error (e) (note-dispute node id "confiscation not yet: ~a" e))))
                       (t (note-dispute node id "armed; another armer proposes first"))))))))))))

(defun drive-lock (node fork)
  "FORK's DRIVE-LOCK: a fork is never driven twice at once, and a long pass over old forks never
   blocks entering, or arming a new one (the FORK-LOCK, above)."
  (declare (ignore node))
  (record-drive-lock fork))

(defparameter *max-drive-threads* 3
  "Forks one node drives at once in the watch.  Unbounded, every fork of every node ran
   bitcoin-cli together (load 139, members missing their cosign windows).")
(defvar *drive-threads* (make-hash-table :test #'equalp)
  "node pubkey -> live forks being driven; (:dormant . pubkey) -> dormant ones")

(defun dormant-dispute-p (node fork)
  "A fork the last pass found finished or stuck on a vault already spent: driven after the
   live ones."
  (let ((note (gethash (record-id-hex fork) (node-dispute-notes node))))
    (and note (or (string= note "concluded")
                  (search "reserves spent, but not by a confiscation" note)
                  (search "yielded" note)))))

(defvar *drive-inflight* (make-hash-table :test #'equalp)
  "(node pubkey . fork id) -> the fork a watch thread is driving: one that replaced it is not in flight.")
(defvar *drive-waiting* (make-hash-table :test #'equalp)
  "(node pubkey . fork id) -> (since . warned): a live fork the watch skipped for want of a slot.")
(defparameter *drive-starved-warn-seconds* 600
  "A live fork left undriven this long is logged once (a deadline can pass unseen).")

(defun drive-schedule (forks live-free dormant-free)
  "The forks a watch pass starts: FORKS is a list of (id dormant last inflight), LAST the
   universal time of the fork's last drive or NIL.  A fork already being driven takes no
   slot.  Live forks before dormant ones, each the least recently driven first (never driven
   before all), LIVE-FREE live and DORMANT-FREE dormant slots.  In hash order instead, the
   forks at the head of the table re-took every freed slot while the ones behind them were
   never driven: a pool node with eight live forks (three re-proposing a confiscation, 20 s
   of signature timeout a pass) left its rescue dispute undriven 28 minutes after the
   rotation it had to yield to confirmed (regtest rotation-post-expiry, 2026-11-19)."
  (let ((candidates (stable-sort (remove-if #'fourth forks)
                                 (lambda (a b)
                                   (let ((da (second a)) (db (second b)))
                                     (if (eq (not da) (not db))
                                         (< (or (third a) 0) (or (third b) 0))
                                         (not da)))))))
    (loop for c in candidates
          when (if (second c) (plusp dormant-free) (plusp live-free))
            collect (first c)
            and do (if (second c) (decf dormant-free) (decf live-free)))))

(defvar *drive-queues* (make-hash-table :test #'equalp)
  "node pubkey -> live forks (id . record) waiting for a drive slot, in DRIVE-SCHEDULE
   order; (:dormant . pubkey) -> dormant ones.  Each watch pass replaces both.")
(defvar *drive-lock-wait* 2
  "Seconds a drive slot waits for a fork's lock.  The re-arm pass holds it for a moment, and a slot that
   skipped the fork at once left a live dispute undriven until the next watch pass; a drive that holds
   it runs long, and the slot goes on to the next fork.")
(defvar *drive-missed* (make-hash-table :test #'equalp)
  "(node pubkey . fork id) -> the fork whose drive gave way to a re-arm pass that kept its lock longer
   than *DRIVE-LOCK-WAIT* (a chain walk, a slow node): the pass has it driven when it lets go.")
(defvar *drive-fn* 'drive-dispute "What a drive slot runs on a fork (tests time it).")

(defun in-rearm-round-p (node id)
  "Round 2 or later: DRIVE-REARM drives it, and DRIVE-DISPUTE would only say so."
  (find-if (lambda (r) (> (getf r :round) 1)) (rearm-rounds node id)))

(defun take-drive-lock (node fork)
  "FORK's DRIVE-LOCK for a drive of it, as TRY-FORK-LOCK; NIL when another keeps it, and the fork is
   then in *DRIVE-MISSED*.  Tried again once it is there: a re-arm pass looks there after it lets go
   (DRIVE-MISSED), so one of the two sees the other."
  (let ((lock (drive-lock node fork)) (key (cons (node-pubkey node) (record-id-hex fork))))
    (or (try-fork-lock lock :wait *drive-lock-wait*)
        ;; given up and no longer in flight in one step: queued again, it is not taken for running
        (let* ((ours (bt:with-lock-held (*drive-threads-lock*)
                       (setf (gethash key *drive-missed*) fork)
                       (when (eq (gethash key *drive-inflight*) fork) (remhash key *drive-inflight*))))
               (taken (try-fork-lock lock)))
          (when taken
            (bt:with-lock-held (*drive-threads-lock*)
              (remhash key *drive-missed*)
              (when ours (setf (gethash key *drive-inflight*) fork))))
          taken))))

(defun drive-missed (node fork)
  "Our re-arm pass let go of FORK: drive it, if a drive gave way to us meanwhile."
  (let* ((pk (node-pubkey node)) (key (cons pk (record-id-hex fork))))
    (when (bt:with-lock-held (*drive-threads-lock*)
            (when (eq (gethash key *drive-missed*) fork)
              (remhash key *drive-missed*)
              (push (cons (record-id-hex fork) fork) (gethash pk *drive-queues*))
              ;; with every slot taken, the first to end a drive takes it
              (when (< (gethash pk *drive-threads* 0) *max-drive-threads*)
                (incf (gethash pk *drive-threads* 0)))))
      (bt:make-thread (lambda () (drive-worker node pk pk)) :name "drive-dispute"))))

(defun drive-worker (node pk key)
  "One drive slot: drive the forks queued under KEY, one after another, until none is left.
   Runs with KEY's slot already counted in *DRIVE-THREADS*; gives it back on exit."
  (unwind-protect
       (loop
         (destructuring-bind (&optional id . rec)
             (bt:with-lock-held (*drive-threads-lock*)
               (loop for e = (pop (gethash key *drive-queues*))
                     while e
                     unless (eq (gethash (cons pk (car e)) *drive-inflight*) (cdr e))
                       do (setf (gethash (cons pk (car e)) *drive-inflight*) (cdr e))
                          (remhash (cons pk (car e)) *drive-waiting*)
                          (return e)))
           (unless id (return))
           (let ((lock (drive-lock node rec)))
             (unwind-protect
                  ;; The slot takes the fork's lock itself (a mutex is released by its owner);
                  ;; a fork DRIVE-DISPUTE-NOW goes on holding is skipped (*DRIVE-LOCK-WAIT*).
                  (let ((taken (take-drive-lock node rec)))
                    (when taken
                      (unwind-protect (handler-case (funcall *drive-fn* node rec)
                                        (error (e) (let ((*driving-fork* rec)) (note-dispute node id "error: ~a" e))))
                        (release-fork-lock lock taken))))
               (bt:with-lock-held (*drive-threads-lock*)
                 (when (eq (gethash (cons pk id) *drive-inflight*) rec)
                   (remhash (cons pk id) *drive-inflight*)))))))
    (bt:with-lock-held (*drive-threads-lock*)
      (decf (gethash key *drive-threads*)))))

(defun drive-load (node)
  "(values owned live waiting): the forks we own, those a watch pass queues for a live slot (not
   dormant, not in a re-arm round), and of those the ones no slot has started since the pass."
  (let ((owned 0) (live 0) (pk (node-pubkey node)))
    (loop for r being the hash-values of (node-ledgers node)
          when (and (record-fork-p r) (record-owned-p r))
            do (incf owned)
               (unless (or (dormant-dispute-p node r) (in-rearm-round-p node (record-id-hex r))) (incf live)))
    (values owned live (bt:with-lock-held (*drive-threads-lock*) (length (gethash pk *drive-queues*))))))

(defun drive-disputes (node &key parallel (rearms t))
  "Drive every dispute fork we own.  PARALLEL (the once-a-minute watch): *MAX-DRIVE-THREADS*
   slots for live forks and one for dormant ones, each slot draining a queue in
   DRIVE-SCHEDULE order (live first, least recently driven first) and taking the next fork
   the moment its drive ends.  A fork whose drive is still running is not queued, and one in
   a re-arm round is DRIVE-REARM's.
     Started once per pass, the slots capped the watch at three drives A MINUTE however short
   the drives were: cld364, holding ~60 live forks (most of them a millisecond to drive),
   drove each one every ~20 minutes, and left a rescue dispute undriven 897 s after the
   rotation it had to yield to confirmed (regtest 1119-111730, rotation-post-expiry,
   rearm-yield and rearm-rust).  Driven in turn instead, a pass over old forks (a fruitless
   confiscation rebuild took minutes each) held a live dispute back 16 minutes, past the
   time its members had to reveal (check-obligations, regtest 2026-10-14)."
  (let ((forks (loop for r being the hash-values of (node-ledgers node)
                     when (and (record-fork-p r) (record-owned-p r)) collect r))
        (pk (node-pubkey node)))
    (when parallel (ignore-errors (log-stalled-drives node)))
    (if (not parallel)
        (dolist (rec forks)
          (bt:with-recursive-lock-held ((drive-lock node rec))
            (handler-case (drive-dispute node rec)
              (error (e) (note-dispute node (record-id-hex rec) "error: ~a" e)))))
        ;; Dormant forks share one slot, so live disputes always have the rest: three slow
        ;; dormant drives once held every slot while a live dispute's members never got to
        ;; reveal (check-obligations, regtest 2026-10-14).
        (let* ((by-id (make-hash-table :test #'equal)) (now (get-universal-time)) (dk (cons :dormant pk)) spawn)
          (bt:with-lock-held (*drive-threads-lock*)
            (let* ((rows (loop for r in forks
                               for id = (record-id-hex r) for k = (cons pk id)
                               do (setf (gethash id by-id) r)
                               unless (in-rearm-round-p node id)
                                 collect (list id (dormant-dispute-p node r) (gethash k *drive-last*) (eq (gethash k *drive-inflight*) r))))
                   (order (drive-schedule rows most-positive-fixnum most-positive-fixnum)))
              (flet ((queue (dormant)
                       (loop for id in order
                             when (eq dormant (and (second (assoc id rows :test #'equal)) t))
                               collect (cons id (gethash id by-id)))))
                (setf (gethash pk *drive-queues*) (queue nil)
                      (gethash dk *drive-queues*) (queue t)))
              ;; A live fork left undriven this long is logged once per wait (a deadline can pass
              ;; unseen).  Measured from its last drive, or from when the watch first saw it.
              (dolist (row rows)
                (let ((k (cons pk (first row))))
                  (unless (or (second row) (fourth row))
                    (let ((w (or (gethash k *drive-waiting*) (setf (gethash k *drive-waiting*) (cons (or (third row) now) nil)))))
                      (when (and (not (cdr w)) (> (- now (car w)) *drive-starved-warn-seconds*))
                        (setf (cdr w) t)
                        ;; Forks are queued once per watch pass, so a long pass leaves the slots
                        ;; idle and a fork waiting a whole pass (regtest 1119-214607): say which.
                        (log! node "dispute ~a: not driven for ~a s (~a of ~a live drive slots running, ~a queued; forks are queued once per watch pass, the last took ~a s)"
                              (subseq (first row) 0 8) (- now (car w))
                              (gethash pk *drive-threads* 0) *max-drive-threads* (length (gethash pk *drive-queues*))
                              (let ((l (getf (gethash pk *watch-stats*) :last-ms))) (if l (round l 1000) "?"))))))))
              (loop for (key cap) in (list (list pk *max-drive-threads*) (list dk 1))
                    for n = (min (- cap (gethash key *drive-threads* 0)) (length (gethash key *drive-queues*)))
                    do (loop repeat (max n 0)
                             do (incf (gethash key *drive-threads* 0)) (push key spawn)))))
          (dolist (key spawn)
            (let ((key key))
              (bt:make-thread (lambda () (drive-worker node pk key)) :name "drive-dispute")))))
    (when rearms (drive-rearms node))))

(defvar *drive-dispute-async* nil
  "Drive a newly entered dispute on its own thread (the daemon sets it; tests drive inline).")

(defvar *drive-dispute-on-enter* t
  "Drive a dispute the moment we enter it (tests that stage arming by hand bind it to NIL).")

(defun drive-dispute-now (node fork)
  "Arm a dispute as soon as we enter it, as the reference does, rather than at the next
   once-a-minute pass: the arm window can close first, leaving us out of the lottery.  Only
   when no pass is driving this ledger (never two arms at once, never blocking the relay
   handler)."
  (let ((lock (drive-lock node fork)))
    (flet ((drive ()
             (let ((taken (if *drive-dispute-async* (take-drive-lock node fork) (try-fork-lock lock))))
               (when taken
                 (unwind-protect (handler-case (drive-dispute node fork)
                                   (error (e) (let ((*driving-fork* fork)) (note-dispute node (record-id-hex fork) "error: ~a" e))))
                   (release-fork-lock lock taken))))))
      (when *drive-dispute-on-enter*
        (if *drive-dispute-async*
            ;; Off the caller's thread: entering is the worker handling a fraud proof, and a
            ;; drive can walk the chain for minutes (a confiscation rebuild).  On the worker it
            ;; held every request behind it: an operator's deposit_open timed out (regtest
            ;; 2026-10-14).  The thread takes the lock itself (a mutex is released by its owner).
            (bt:make-thread #'drive :name "drive-dispute-now")
            (drive))))))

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
      (wstep :missed (lambda () (read-missed node)))
      (wstep :manifests (lambda () (mend-manifests node)))
      (wstep :parked-proofs (lambda () (rejudge-parked-proofs node)))
      (wstep :accusations (lambda () (drive-accusations node)))
      ;; before the expiry judgement: a replica missing what we cosigned is not current
      (wstep :cosigned-gaps (lambda () (chase-cosigned-gaps node)))
      (wstep :dispute-expired (lambda () (dispute-expired-quorums node)))
      (wstep :drive-disputes (lambda () (drive-disputes node :parallel t :rearms nil)))
      (wstep :drive-rearms (lambda () (drive-rearms node)))
      (wstep :dereliction (lambda () (drive-dereliction node)))
      ;; The vault watch is not a step: VAULT-WATCH-PASS runs it on its own thread.
      (wstep :migration-watch (lambda () (drive-migration-watch node)))
      (wstep :obligation-watch (lambda () (drive-obligation-watch node)))
      (wstep :offer-watch (lambda () (drive-offer-watch node)))
      (wstep :acquisition (lambda () (drive-acquisition-rotations node)))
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

(defvar *vault-watch-locks* (make-hash-table :test #'equalp :synchronized t))

(defun vault-watch-pass (node)
  "One timed DRIVE-VAULT-WATCH, never two at once for a node (its thread and the :vault-watch
   control command).  It has its own thread, not a step of WATCH-PASS: regtest 1120-063204 (40cb3c4)
   had cld364's first pass after a restart spend 20 minutes in DRIVE-REARMS before the vault
   watch's turn, and a theft went unreported for the 300 s it had (the re-arm follow cache is in
   memory, so a restart pays the whole first scan again).  A theft proof must not wait on that."
  (let* ((pk (node-pubkey node))
         (lock (sb-ext:with-locked-hash-table (*vault-watch-locks*)
                 (or (gethash pk *vault-watch-locks*)
                     (setf (gethash pk *vault-watch-locks*) (bt:make-lock "vault-watch")))))
         (t0 (get-internal-real-time)))
    (bt:with-lock-held (lock)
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
  "Start the expiry watch (WATCH-PASS every INTERVAL s) and the vault watch (VAULT-WATCH-PASS every
   VAULT-INTERVAL s) on threads of their own; return (values expiry-thread vault-thread)."
  (let ((vault (bt:make-thread (lambda () (loop (sleep vault-interval)
                                                (handler-case (progn (vault-watch-pass node) (verdict-reached node "the vault watch"))
                                                  (error (e) (await-verdict node "the vault watch" e)))))
                               :name "cld-vault-watch")))
    (values (bt:make-thread (lambda () (loop (sleep interval) (watch-pass node)))
                            :name "cld-expiry")
            vault)))

(defun start-invoice-poller (node &key (interval 3))
  (bt:make-thread (lambda () (loop (sleep interval)
                                   (ignore-errors (credit-paid-invoices node))
                                   (ignore-errors (settle-pending-payments node))))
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
   that it is authentic."
  (let* ((op (op:decode-operation (up:update-message update)))
         (type (op:operation-type op)) (by (up:update-operator-id update))
         (normal (eq (lg:ledger-dispute-state ledger) :normal)))
    (or (unless (cond ((eq type :ledger-open) (equalp by (op:field op :operator-id)))
                      ((and (eq type :dispute-enter) (or normal (not (equalp after by))))
                       (member by (lg:ledger-disputing-quorum ledger) :key #'lg:member-pubkey :test #'equalp))
                      ((not normal) (or (null after) (equalp after by)))
                      (t (equalp by (lg:ledger-operator-key ledger))))
          "not by who may write it")
        (unless (or (not normal) (eq type :dispute-enter))
          (multiple-value-bind (required signers tier operator-alone allowed)
              (lg:cosign-requirement ledger op (up:update-block-height update))
            (declare (ignore tier operator-alone))
            (cond ((not allowed) "no threshold cosigns it")
                  ((plusp required)
                   (multiple-value-bind (ok why)
                       (up:verify-cosignatures update :quorum (mapcar #'lg:member-pubkey signers) :threshold required)
                     (unless ok why)))))))))

(defun chain-continues-p (parent child genesis-operator)
  "CHILD may be linked after PARENT (NIL: as the genesis, by GENESIS-OPERATOR): operator continuity."
  (flet ((op-of (u) (ignore-errors (op:decode-operation (up:update-message u)))))
    (cond ((null parent) (equalp (up:update-operator-id child) genesis-operator))
          ((equalp (up:update-operator-id child) (up:update-operator-id parent)) t)
          ((let ((o (op-of child))) (and o (eq (op:operation-type o) :dispute-enter))) t)
          (t (let ((o (op-of parent)))
               (and o (eq (op:operation-type o) :dispute-acquire)
                    (equalp (op:field o :new-custodian) (up:update-operator-id child))))))))

(defun best-chain (updates banned genesis-operator)
  "The chain from genesis over UPDATES less those whose chain hash is in BANNED (a hash table): at
   a fork the branch that carries a DisputeAcquire, else the deeper."
  (let ((by-prev (make-hash-table :test #'equalp)) (zero (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))
    (dolist (u updates)
      (unless (gethash (up:chain-hash u) banned) (push u (gethash (up:update-prev-hash u) by-prev))))
    (maphash (lambda (k v) (setf (gethash k by-prev) (reverse v))) by-prev)
    (labels ((children (parent)
               (remove-if-not (lambda (c) (chain-continues-p parent c genesis-operator))
                              (gethash (if parent (up:chain-hash parent) zero) by-prev)))
             (acquire-p (u) (let ((o (ignore-errors (op:decode-operation (up:update-message u)))))
                              (and o (eq (op:operation-type o) :dispute-acquire))))
             (reach (child)             ; (values has-acquire depth) down its first children
               (loop with acq = (acquire-p child) with depth = 1
                     for cur = child then next for next = (first (children cur))
                     while next do (when (acquire-p next) (setf acq t)) (incf depth)
                     finally (return (values acq depth)))))
      (loop with chain = '()
            for kids = (children (first chain))
            while kids
            do (push (if (null (rest kids))
                         (first kids)
                         (let (best best-acq (best-depth 0))
                           (dolist (c kids best)
                             (multiple-value-bind (acq depth) (reach c)
                               (when (or (null best) (and acq (not best-acq)) (and (eq (and acq t) (and best-acq t)) (> depth best-depth)))
                                 (setf best c best-acq acq best-depth depth))))))
                     chain)
            finally (return (nreverse chain))))))

(defparameter +chain-max-exclusions+ 64)

(defun parity-copies (updates)
  "chain hash -> the updates of UPDATES that share it, where more than one distinct update does.
   The parity byte of an update's operator key and of its cosigners' keys is in no hash and under
   no signature: a copy with one flipped has the update's content hash and chain hash and
   verifies, but names a key nobody seated.  Whoever keeps, bans or deduplicates by hash lets the
   copy stand in for the update (found by review 2026-12-16; inspect/reader-poison-test.lisp)."
  (let ((groups (make-hash-table :test #'equalp)) (seen (make-hash-table :test #'equalp)))
    (dolist (u updates)
      (let ((k (up:encode-update u)))
        (unless (gethash k seen) (setf (gethash k seen) t) (push u (gethash (up:chain-hash u) groups)))))
    (maphash (lambda (h us) (if (rest us) (setf (gethash h groups) (reverse us)) (remhash h groups))) groups)
    groups))

(defun verified-ledger (updates id-hex &key (authentic #'up:authentic-p))
  "The ledger ID-HEX as UPDATES prove it: (values ledger chain), the fold and the updates of the
   best valid chain from the LedgerOpen that derives the id; or (values NIL NIL why).  AUTHENTIC
   judges each update's signatures (a reader that has checked some before passes its memory)."
  (let* ((id (hex->bytes id-hex))
         (mine (remove-if-not (lambda (u) (and (equalp (up:update-ledger-id u) id) (funcall authentic u))) updates))
         (open (find-if (lambda (u) (fr:update-opens-ledger-p u id)) mine))
         (banned (make-hash-table :test #'equalp))
         (copies (parity-copies mine)))
    (unless open
      (return-from verified-ledger
        (values nil nil (format nil "no LedgerOpen that derives this ledger's id among the ~a authentic updates read" (length mine)))))
    (loop for excluded from 0
          do (let ((ledger (lg:make-ledger)) (taken '()) (bad nil))
               (dolist (u (best-chain mine banned (up:update-operator-id open)))
                 ;; Where the state refuses U's signers, a copy of U with other parity bytes is
                 ;; asked in its place (PARITY-COPIES): the refusal that stands is of them all.
                 (let* ((after (and taken (up:update-operator-id (first taken))))
                        (u (if (ignore-errors (null (chain-may-follow ledger after u)))
                               u
                               (or (find-if (lambda (c) (ignore-errors (null (chain-may-follow ledger after c))))
                                            (gethash (up:chain-hash u) copies))
                                   u)))
                        (why (handler-case
                                (or (chain-may-follow ledger after u)
                                    (up:header-violation (first taken) u (lg:signed-header-applies-p ledger u))
                                    (cf:violation ledger (op:decode-operation (up:update-message u)) (up:update-block-height u))
                                    (progn (lg:apply-update ledger u) nil))
                              (error (e) (princ-to-string e)))))
                   (when why (setf bad u) (return))
                   (push u taken)))
               (cond ((null bad) (return (values ledger (nreverse taken))))
                     ((>= excluded +chain-max-exclusions+)
                      ;; what came before the next refusal; folded afresh, BAD may have half applied
                      (let ((chain (nreverse taken)))
                        (return (values (lg:replay chain) chain))))
                     (t (setf (gethash (up:chain-hash bad) banned) t)))))))

(defstruct (wallet (:constructor %make-wallet)) priv pubkey keypair bus (pending (make-hash-table :test #'equal)) (nonce 0)
  ;; ledger id -> (:verified ledger chain responder-keys) or (:unverified why): WALLET-LEDGER
  (ledgers (make-hash-table :test #'equal))
  ;; chain hashes of updates whose signatures this wallet has checked
  (checked (make-hash-table :test #'equalp))
  ;; ledger id -> (newest-created-at . updates): what it has read under the ledger's tag
  (read (make-hash-table :test #'equal)))

(defun make-wallet (&key priv bus)
  (let* ((priv (w:even-y-privkey priv))     ; a pooled copy this wallet owns
         (wal (gossamer:own (%make-wallet :priv priv :pubkey (up:compressed-pubkey priv) :keypair (w:nostr-keypair priv) :bus bus) priv)))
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

(defun wallet-ledger (wal ledger-id-hex &key refresh)
  "What WAL knows of a ledger, read off its relays and verified (VERIFIED-LEDGER):
   (values ledger chain responders), or (values NIL NIL NIL why) when its chain cannot be built.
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

(defun %wallet-ledger (wal ledger-id-hex refresh)
  "One read for WALLET-LEDGER; fifth value :CUT when the relays did not finish it."
  (let ((known (gethash ledger-id-hex (wallet-ledgers wal))) (cut nil) (now (- (get-universal-time) 2208988800)))
    (when (or refresh (null known))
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
            (verified-ledger updates ledger-id-hex
                             :authentic (lambda (u) (let ((h (up:encode-update u)))
                                                      (or (gethash h checked)
                                                          (and (up:authentic-p u) (setf (gethash h checked) t))))))
          (setf known
                (if ledger
                    (let* ((operator (lg:ledger-operator-key ledger)) (x (bytes->hex (up:x-only operator)))
                           (ads (bus:bus-fetch (wallet-bus wal)
                                               (flt:make-filter :kinds (list w:+kind-advertisement+) :authors (list x)
                                                                :tags (list (cons "d" (list ledger-id-hex))))))
                           (ad (first (sort (remove-if-not (lambda (e) (string= (ev:event-pubkey e) x)) ads)
                                            #'> :key #'ev:event-created-at)))
                           (delegate (let ((d (and ad (ignore-errors (w:jget (w:parse-json (ev:event-content ad)) "delegate_pubkey")))))
                                       (and (stringp d) (= (length d) 66) (subseq d 2)))))
                      (list :verified ledger chain (remove-duplicates (remove nil (list x delegate)) :test #'string=)))
                    (list :unverified why)))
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

(defun wallet-request (wal ledger-id-hex action params &key (timeout *cosign-timeout*) extra-tags)
  "Send a request; return (values success result error request-hash unverified-p).  The answer
   that counts is the ledger's operator's (WALLET-LEDGER), or, for a request addressed to an
   agent (a p tag), that agent's.  A request that moves value is not sent about a ledger whose
   chain could not be verified; a question (+WALLET-QUESTIONS+) is, and UNVERIFIED-P says that
   whoever answered is not known to be its operator."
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
                                        nil t)))))))
         (event (w:request-event (wallet-keypair wal) ledger-id-hex action params :extra-tags extra-tags))
         (wt (make-waiter :want 1 :from from :about (and (not addressee) ledger-id-hex))))
    (setf (gethash (ev:event-id event) (wallet-pending wal)) wt)
    (bus:bus-publish (wallet-bus wal) event)
    (loop with deadline = (+ (get-internal-real-time) (* timeout internal-time-units-per-second))
          with reread = nil
          do (bt:with-lock-held ((waiter-lock wt))
               (loop until (or (waiter-responses wt) (and (waiter-held wt) (not reread)) (> (get-internal-real-time) deadline))
                     do (bt:condition-wait (waiter-cv wt) (waiter-lock wt) :timeout 0.2)))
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
      (cond (r (values (w:jget r "success") (w:jget r "result") (w:jget r "error") h (eq from :anyone)))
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

(defun wallet-descriptor (wal) (format nil "pk(~a)" (bytes->hex (wallet-pubkey wal))))

(defun wallet-open-deposit (wal ledger-id-hex &key descriptor)
  (multiple-value-bind (ok res err) (wallet-request wal ledger-id-hex "deposit_open" (w:json-object "descriptor" (or descriptor (wallet-descriptor wal))))
    (unless ok (fail "deposit_open: ~a" err))
    (hex->bytes (w:jget res "deposit_id"))))

(defun wallet-balance (wal ledger-id-hex deposit-id)
  (multiple-value-bind (ok res err) (wallet-request wal ledger-id-hex "balance_query" (w:json-object "deposit_id" (bytes->hex deposit-id)))
    (unless ok (fail "balance_query: ~a" err))
    (values (w:jget res "balance_msats") (w:jget res "locked_msats"))))

(defun wallet-transfer (wal ledger-id-hex from to amount-msats &key (fee 0) preimage (timeout-blocks 144) (height 0))
  "Lock AMOUNT from deposit FROM to deposit TO behind sha256(PREIMAGE).  Returns (values transfer-id preimage)."
  (let* ((preimage (or preimage (random-aux)))
         (transfer-nonce (random-aux))
         (transfer-id (sha256 (cat transfer-nonce from to)))
         (o (list :type :transfer-lock :transfer-nonce transfer-nonce :source-deposit-id from :destination-deposit-id to
                  :amount amount-msats :fee fee :completion-script (format nil "sha256(~a)" (bytes->hex (sha256 preimage)))
                  :timeout-height (+ height timeout-blocks) :transfer-id transfer-id
                  :nonce (incf (wallet-nonce wal)) :expiry (+ height 144) :witness '())))
    (setf (getf o :witness) (d17:sign-operation o (wallet-priv wal)))
    (multiple-value-bind (ok res err)
        ;; Both shapes: our operator takes the encoded operation; the reference
        ;; operator wants the fields (and a 64-byte "signature" for the witness).
        (wallet-request wal ledger-id-hex "transfer_lock"
                        (w:json-object "operation" (base64-encode (op:encode-operation o))
                                       "transfer_nonce" (bytes->hex transfer-nonce)
                                       "source_deposit_id" (bytes->hex from) "destination_deposit_id" (bytes->hex to)
                                       "amount" amount-msats "fee" fee
                                       "completion_script" (getf o :completion-script) "timeout_height" (getf o :timeout-height)
                                       "transfer_id" (bytes->hex transfer-id)
                                       "op_nonce" (getf o :nonce) "op_expiry" (getf o :expiry)
                                       "signature" (bytes->hex (first (getf o :witness)))))
      (declare (ignore res))
      (unless ok (fail "transfer_lock: ~a" err))
      (values transfer-id preimage))))

(defun address->spk (address)
  "The scriptPubKey of a segwit ADDRESS (any network: the hrp is read off the address)."
  (let ((hrp (subseq address 0 (position #\1 address :from-end t))))
    (multiple-value-bind (witver program) (cl-consensus.encoding:segwit-decode address hrp)
      (cat (octets (if (zerop witver) 0 (+ #x50 witver)) (length program)) program))))

(defun wallet-exit (wal ledger-id-hex deposit-id amount-msats address &key expires-at (height 0))
  "DEP-20 §3: request an exit of AMOUNT-MSATS from DEPOSIT-ID to ADDRESS at the next rotation.
   Returns the request id (the ExitRequest update's chain_hash, hex)."
  (let ((o (append (list :type :exit-request :deposit-id deposit-id :amount amount-msats
                         :exit-address (address->spk address))
                   (when expires-at (list :expires-at-height expires-at))
                   (list :nonce (incf (wallet-nonce wal)) :expiry (+ height 144) :witness '()))))
    (setf (getf o :witness) (d17:sign-operation o (wallet-priv wal)))
    (multiple-value-bind (ok res err)
        (wallet-request wal ledger-id-hex "exit_request" (w:json-object "operation" (base64-encode (op:encode-operation o))))
      (unless ok (fail "exit_request: ~a" err))
      (w:jget res "exit_request_id"))))

(defun wallet-make-offer (wal ledger-id-hex max-sats &key (min-sats 1) (blocks-valid 144))
  "DEP-10: ask LEDGER-ID-HEX's operator for a cosigned funding offer crediting our pk() deposit.
   Returns the response object (funding_address, deadline_block, offer_id, cosign...)."
  (multiple-value-bind (ok res err)
      ;; An offer waits on the operator's own cosign round with its quorum (DEP-10): give it
      ;; that round plus slack, not one cosign timeout (a reference operator took 14 s).
      (wallet-request wal ledger-id-hex "make_offer"
                      (w:json-object "descriptor" (wallet-descriptor wal) "max_sats" max-sats
                                     "min_sats" min-sats "blocks_valid" blocks-valid)
                      :timeout (* 4 *cosign-timeout*))
    (unless ok (fail "make_offer: ~a" err))
    (let ((offer (if (stringp res) (w:parse-json res) res)))
      (wallet-check-offer wal ledger-id-hex offer :min-sats min-sats :max-sats max-sats)
      offer)))

(defun wallet-check-offer (wal ledger-id-hex offer &key min-sats max-sats)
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
        (unless (equalp (bytes "deposit_id" 16) (op:deposit-id (wallet-descriptor wal))) (refuse "it is for another deposit"))
        (when (or (and min-sats (> (w:jget offer "min_sats") min-sats)) (and max-sats (< (w:jget offer "max_sats") max-sats)))
          (refuse (format nil "it credits ~a to ~a sats, not what was asked" (w:jget offer "min_sats") (w:jget offer "max_sats"))))
        (when (<= (w:jget offer "deadline_block") (reduce #'max chain :key #'up:update-block-height :initial-value 0))
          (refuse "its deadline has passed"))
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

(defun wallet-migrate (wal from-ledger-hex deposit-id amount-msats to-ledger-hex &key (height 0) (blocks-valid 288))
  "DEP-20 §10: move AMOUNT-MSATS from DEPOSIT-ID on FROM-LEDGER-HEX to our deposit on
   TO-LEDGER-HEX: a cosigned offer there, then an exit here paying its address that is released
   if not settled 6 blocks before the offer's deadline.  Returns (values request-id offer)."
  (let* ((sats (floor amount-msats 1000))
         (offer (wallet-make-offer wal to-ledger-hex sats :min-sats 1 :blocks-valid blocks-valid))   ; the output is sats less its own cost
         (address (or (w:jget offer "funding_address") (fail "offer without funding_address")))
         (deadline (or (w:jget offer "deadline_block") (fail "offer without deadline_block"))))
    (when (<= (- deadline 6) height) (fail "offer deadline ~a leaves no room to settle" deadline))
    (values (wallet-exit wal from-ledger-hex deposit-id amount-msats address :expires-at (- deadline 6) :height height)
            offer)))

(defun wallet-exit-cancel (wal ledger-id-hex deposit-id request-id &key (height 0))
  (let ((o (list :type :exit-cancel :deposit-id deposit-id :exit-request-id request-id
                 :nonce (incf (wallet-nonce wal)) :expiry (+ height 144) :witness '())))
    (setf (getf o :witness) (d17:sign-operation o (wallet-priv wal)))
    (multiple-value-bind (ok res err)
        (wallet-request wal ledger-id-hex "exit_cancel" (w:json-object "operation" (base64-encode (op:encode-operation o))))
      (declare (ignore res))
      (unless ok (fail "exit_cancel: ~a" err))
      t)))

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
  "InvoiceLock signed by us; the operator pays and settles.  Returns (values ok preimage error)."
  (let* ((hash (ln:invoice-payment-hash bolt11))
         (o (list :type :invoice-lock :deposit-id deposit-id :amount amount-msat :payment-id hash :sequence-number 0
                  :nonce (incf (wallet-nonce wal)) :expiry (+ height 144) :fee fee :witness '())))
    (setf (getf o :witness) (d17:sign-operation o (wallet-priv wal)))
    (multiple-value-bind (ok res err)
        (wallet-request wal ledger-id-hex "pay_invoice"
                        (w:json-object "descriptor" (wallet-descriptor wal) "invoice" bolt11 "payment_hash" (bytes->hex hash)
                                       "amount_msats" amount-msat "fee_msats" fee "nonce" (op:field o :nonce) "expiry" (op:field o :expiry)
                                       "witness" (w:json-object "stack" (coerce (mapcar #'bytes->hex (op:field o :witness)) 'vector)))
                        :timeout 40)
      (values ok (and ok (hex->bytes (w:jget res "preimage"))) err))))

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

(defun wallet-lock-to (wal ledger-id-hex from to amount-msats hash &key (fee 0) (timeout-blocks 144) (height 0) point)
  "A TransferLock behind an externally chosen sha256 HASH, or a POINT (33 bytes)
   for a PTLC leg.  Returns the transfer id."
  (let* ((transfer-nonce (random-aux))
         (transfer-id (sha256 (cat transfer-nonce from to)))
         (o (list :type :transfer-lock :transfer-nonce transfer-nonce :source-deposit-id from :destination-deposit-id to
                  :amount amount-msats :fee fee
                  :completion-script (if point (format nil "pointlock(~a)" (bytes->hex point)) (format nil "sha256(~a)" (bytes->hex hash)))
                  :timeout-height (+ height timeout-blocks) :transfer-id transfer-id
                  :nonce (incf (wallet-nonce wal)) :expiry (+ height 144) :witness '())))
    (setf (getf o :witness) (d17:sign-operation o (wallet-priv wal)))
    (multiple-value-bind (ok res err)
        (wallet-request wal ledger-id-hex "transfer_lock" (w:json-object "operation" (base64-encode (op:encode-operation o))))
      (declare (ignore res))
      (unless ok (fail "transfer_lock: ~a" err))
      transfer-id)))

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
    (when ledger
      (loop for tid being the hash-keys of (lg:ledger-pending-transfers ledger) using (hash-value p)
            when (and (equalp (getf p :destination) to-deposit) (string= (getf p :completion-script) script))
              return (list :transfer-id tid :amount (getf p :amount) :timeout-height (getf p :timeout-height) :source (getf p :source))))))

;;; Wallet: receive over Lightning

(defun wallet-make-invoice (wal ledger-id-hex deposit-id amount-msat &key description operator-pubkey)
  "Ask the operator for an invoice; verify the attestation signatures it and a
   cosigner put on (ledger, payment hash, deposit, amount).  Returns
   (values bolt11 payment-hash attestation)."
  (multiple-value-bind (ok res err)
      (wallet-request wal ledger-id-hex "make_invoice"
                      (w:json-object "amount_msats" amount-msat "deposit_id" (bytes->hex deposit-id) "description" description))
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
;;; Disputes (DEP-06): forks, arming, confiscation, reveal, claim

(defun fork-key (id-hex operator33) (format nil "~a:fork:~a" id-hex (subseq (bytes->hex operator33) 0 16)))
(defun find-fork (node id-hex operator33) (gethash (fork-key id-hex operator33) (node-ledgers node)))
(defun forks-of (node id-hex)
  (loop for rec being the hash-values of (node-ledgers node)
        when (and (record-fork-p rec) (string= (record-fork-of rec) id-hex)) collect rec))

(defun latest-quorum-begin-seq (rec)
  "The sequence of REC's latest QuorumBegin, or 0."
  (let ((u (record-latest rec :quorum-begin))) (if u (up:update-seq u) 0)))

(defun punitive-fork-carries-p (fork-lvs latest-quorum-begin-seq &optional new-lvs)
  "Whether our punitive fork entered at FORK-LVS carries a punitive dispute (DEP-06 §Enter): any while no
   QuorumBegin in effect is later than it, and after that one from a NEW-LVS below that QuorumBegin too.
   Vector: expiry_dispute_ends.json, its punitive_fork_reuse cases."
  (or (>= fork-lvs latest-quorum-begin-seq) (and new-lvs (< new-lvs latest-quorum-begin-seq))))

(defun fork-live-p (node fork)
  "FORK still speaks for its ledger's current dispute: it has custody (ACQUIRE-BINDS-P: the
   base chain is dead; one that does not bind is absent), or it is unconcluded and its DisputeEnter is at or after the base's
   latest QuorumBegin.  A yielded fork, or one from before a later QuorumBegin, is history:
   it must not stop us detecting, disputing or acting on what happens on the ledger now."
  (let ((base (find-record node (record-fork-of fork))))
    (multiple-value-bind (enter eo) (fork-op fork :dispute-enter)
      (cond ((acquire-binds-p node fork) t)
            ((fork-op fork :dispute-yield) nil)
            ((null enter) t)
            ((null base) t)
            (t (let ((lvs (or (op:field eo :last-valid-sequence) -1)) (qb (latest-quorum-begin-seq base)))
                 (cond ((punitive-fork-carries-p lvs qb) t)
                       ((not (expiry-reason-p (op:field eo :reason))) nil)
                       ;; strict-lottery-v8 (:expiry-ends-on-spend, judged at the fork point): a later
                       ;; QuorumBegin answers an expiry dispute only once its spend of the vault confirmed.
                       (t (let ((on-spend (lg:ruleset-rule-p (lg:ledger-active-ruleset (record-ledger fork)) :expiry-ends-on-spend)))
                            (expiry-fork-live-p lvs qb on-spend
                                                (and on-spend (reestablishment-confirmed-p node base lvs))))))))))))

(defun expiry-fork-live-p (last-valid-seq latest-quorum-begin-seq on-spend rotation-confirmed)
  "An unconcluded fork on a quorum_expired DisputeEnter at LAST-VALID-SEQ still speaks for its
   ledger: no QuorumBegin since has answered its ground (EXPIRY-DISPUTE-ENDED-P, ignoring
   confiscation; under ON-SPEND only a re-establishment whose spend confirmed answers it).  An
   answered one is history and stands in for no later dispute: DEP-05 \"A member MUST NOT let a
   live dispute on an earlier ground stand in for it\" (signet soak, 2026-11-22: deposits-rust
   ref4's fork of 0aeebcc5 at 359090, re-established at 359228..436154, carried the dispute of
   that quorum's own expiry).  Vector: expiry_dispute_ends.json, its fork_reuse cases."
  (not (expiry-dispute-ended-p last-valid-seq latest-quorum-begin-seq nil
                               :on-spend on-spend :rotation-confirmed rotation-confirmed)))

(defun fork-reuse-p (live unarmed-expiry punitive)
  "Whether a new dispute of ours is carried by our existing fork: it is LIVE (FORK-LIVE-P), and a
   PUNITIVE dispute is never carried by an UNARMED-EXPIRY fork (UNARMED-EXPIRY-FORK-P).  Vector:
   expiry_dispute_ends.json, its fork_reuse cases."
  (and live (not (and punitive unarmed-expiry))))

(defun live-fork (node id-hex operator33)
  "OPERATOR33's fork of ID-HEX when it is live (fork-live-p), else NIL."
  (let ((f (find-fork node id-hex operator33))) (and f (fork-live-p node f) f)))

(defun unarmed-expiry-fork-p (fork)
  "FORK entered on a lapsed quorum (quorum_expired) and has neither armed, yielded nor acquired.
   Its DisputeEnter does not act on any fraud proof (FR::ACTED-ON-P counts a non-expiry
   DisputeEnter or a DisputeArmed), so it must never stand in for a punitive dispute."
  (multiple-value-bind (u o) (fork-op fork :dispute-enter)
    (and u (expiry-reason-p (op:field o :reason))
         (not (fork-op fork :dispute-armed)) (not (fork-op fork :dispute-yield))
         (not (fork-op fork :dispute-acquire)))))

(defun blocking-fork (node id-hex punitive)
  "Our live fork of ID-HEX that already answers a new proof, else NIL.  For a PUNITIVE proof an
   un-armed expiry fork does not: deposits-rust ref7 (signet, 2026-11-20) let its un-armed
   quorum_expired fork of 5effb9e8 absorb a self-detected Equivocation, signed no punitive
   DisputeEnter, and was proved derelict.  Here the same fork made HANDLE-OPERATOR-FRAUD skip the
   proof outright."
  (let ((f (live-fork node id-hex (node-pubkey node))))
    (and f (fork-reuse-p t (unarmed-expiry-fork-p f) punitive) f)))

(defun retire-fork (node fork &key superseded)
  "Drop a fork that is no longer live so a new dispute can open in its place; a confiscation it knew
   is kept if it confirmed (a fork holds every proposal it signs; note-confiscation persists it).  SUPERSEDED: it is dropped because a
   later DisputeEnter of its disputant replaces it (DEP-03 \"The dispute\", latest counts), which
   is not retiring it for its pledges (DEP-03 \"When a pledge is live\", ruled 2026-11-24): a fork
   of ours keeps whatever it still holds (NOTE-SUPERSEDED), and its dispute's reservation stays."
  (let ((txid (and (record-confiscation fork) (btx:tx-txid (record-confiscation fork)))))
    (when (and txid (or (eq (tx-standing node txid) :confirmed)
                        (plusp (or (getf (and (node-chain-fn node) (ignore-errors (funcall (node-chain-fn node) txid 0))) :confirmations) 0))))
      (note-confiscation node (record-fork-of fork) txid)))
  (let* ((ours (equalp (record-fork-operator fork) (node-pubkey node)))
         (kept (and ours superseded (note-superseded node fork))))
    (remhash (fork-key (record-fork-of fork) (record-fork-operator fork)) (node-ledgers node))
    ;; DEP-03 "When a pledge is live": retiring our fork ends its dispute's hold on our pledges.
    ;; (Not while a re-arm round is under way: a yield ends a round, not the dispute, as in DRIVE-DISPUTE.)
    ;; Superseded, only when it held nothing any more (KEPT: what it still holds).
    (when (and ours (not kept) (not (rearm-rounds node (record-fork-of fork))))
      (release-pledges node (record-fork-of fork))))
  (log! node "fork of ~a by ~a ~a" (subseq (record-fork-of fork) 0 8) (subseq (bytes->hex (record-fork-operator fork)) 0 8)
        (if superseded "superseded by its disputant's later DisputeEnter (its pledges stay held)"
            "retired (concluded or superseded by a later QuorumBegin)")))

;;; DEP-03 "When a pledge is live" (ruled 2026-11-24): superseding never ends a pledge.  A fork of
;;; ours that a later DisputeEnter of ours supersedes leaves this table holding what it still held:
;;; its pledges, each until its own valid yield (a void one's evidence confirming), or a binding
;;; claim of its round or a later one (OTHERS-BINDING-ACQUIRES' rule).  One key holds one fork per
;;; ledger here, so the superseded fork itself is gone; what judges its pledges is kept, and saved.
;;; Vector inspect/vectors/enter_after_yield.txt (its pledge cases).

(defun superseded-entry (id-hex events &key enter-seq vault yield-txid)
  "What a superseded fork of ID-HEX still holds, from its EVENTS (FORK-PLEDGE-EVENTS): a plist
   (:id :pledges ((key . round) ...) :enter-seq :vault :yield-txid), or NIL when it holds nothing.
   YIELD-TXID: the transaction its void yield names (its pledges end once that confirms)."
  (let ((pledges (nth-value 3 (fork-pledges-held events)))
        (void (position :void-yield events :key #'first :from-end t)))
    (and pledges (list :id id-hex :pledges pledges :enter-seq enter-seq :vault vault
                       ;; a void yield after its last arm: once its evidence confirms, it ends them
                       :yield-txid (and void (> void (or (position :arm events :key #'first :from-end t) -1))
                                        yield-txid)))))

(defun superseded-pledges-held (entry &key others yield-seen)
  "ENTRY's pledges still held: none once its void yield's evidence is seen (YIELD-SEEN), and
   none of a round at or below the latest OTHERS (rounds closed by binding claims)."
  (unless (and yield-seen (getf entry :yield-txid))
    (let ((over (and others (reduce #'max others))))
      (loop for (k . r) in (getf entry :pledges) unless (and over (<= r over)) collect k))))

(defun note-superseded (node fork)
  "Keep what our FORK, being superseded, still holds (SUPERSEDED-ENTRY), and save it."
  (let* ((enter (fork-op fork :dispute-enter))
         (q (and enter (record-latest fork :quorum-begin :below (up:update-seq enter))))
         (y (nth-value 1 (fork-op fork :dispute-yield)))
         (e (superseded-entry (record-fork-of fork) (fork-pledge-events node fork)
                              :enter-seq (and enter (up:update-seq enter))
                              :vault (and q (first (fr:rotation-rungs (op:update-op q))))
                              :yield-txid (and y (or (op:field y :lost-to) (op:field y :excluded-by))))))
    (when e
      (push e (node-superseded node))
      (save-superseded node))
    e))

(defun superseded-holds (node &key except)
  "The coins our superseded forks still hold (SUPERSEDED-PLEDGES-HELD); entries holding nothing
   any more are dropped.  EXCEPT: a ledger id whose superseded forks are left out of the answer."
  (let ((held '()) (keep '()))
    (dolist (e (node-superseded node))
      (let ((h (superseded-pledges-held
                e :others (mapcar #'second (%others-binding-acquires node (getf e :id) (getf e :enter-seq) (getf e :vault) nil))
                  :yield-seen (and (getf e :yield-txid) (yield-evidence-seen-p node (list :type :dispute-yield :lost-to (getf e :yield-txid)))))))
        (when h (push e keep) (unless (equal (getf e :id) except) (setf held (append held h))))))
    (unless (= (length keep) (length (node-superseded node)))
      (setf (node-superseded node) (nreverse keep))
      (save-superseded node))
    held))

(defun save-superseded (node)
  (when (node-data-dir node)
    (ensure-directories-exist (node-data-dir node))
    (with-open-file (out (merge-pathnames "superseded.sexp" (node-data-dir node)) :direction :output :if-exists :supersede)
      (with-standard-io-syntax
        (prin1 (mapcar (lambda (e) (list (getf e :id) (getf e :pledges) (getf e :enter-seq)
                                         (and (getf e :vault) (bytes->hex (getf e :vault)))
                                         (and (getf e :yield-txid) (bytes->hex (getf e :yield-txid)))))
                       (node-superseded node))
               out)))))

(defun load-superseded (node)
  (let ((f (and (node-data-dir node) (probe-file (merge-pathnames "superseded.sexp" (node-data-dir node))))))
    (when f
      (with-open-file (in f)
        (setf (node-superseded node)
              (loop for (id pledges seq vault ytx) in (with-standard-io-syntax (let ((*read-eval* nil)) (read in nil '())))
                    collect (list :id id :pledges pledges :enter-seq seq :vault (and vault (hex->bytes vault))
                                  :yield-txid (and ytx (hex->bytes ytx)))))))))

(defun fork-summaries (node)
  "Every dispute fork we hold: ledger, its operator (the disputant), state, and whether it is
   live (fork-live-p) — a non-live fork no longer suppresses detection on its ledger."
  (loop for f being the hash-values of (node-ledgers node)
        when (record-fork-p f)
          collect (list :ledger (record-fork-of f) :by (bytes->hex (record-fork-operator f))
                        :state (cond ((fork-op f :dispute-acquire) :acquired) ((fork-op f :dispute-yield) :yielded)
                                     ((fork-op f :dispute-armed) :armed) (t :entered))
                        :live (and (fork-live-p node f) t))))

(defun disputing-members (node rec)
  "Pubkeys of REC's current quorum members that have disputed it since the quorum
   began: a fork whose DisputeEnter (other than for a lapsed quorum) is at or after
   the latest QuorumBegin, whether still open, armed, yielded or acquired."
  (let* ((qb-seq (or (let ((u (record-latest rec :quorum-begin))) (and u (up:update-seq u)))
                     0))
         (members (mapcar #'lg:member-pubkey (lg:ledger-quorum-members (record-ledger rec)))))
    (loop with expiry = (lg:ledger-quorum-expiry (record-ledger rec))
          for f in (forks-of node (record-id-hex rec))
          for (u o) = (multiple-value-list (fork-op f :dispute-enter))
          when (and o (member (record-fork-operator f) members :test #'equalp)
                    (>= (or (op:field o :last-valid-sequence) -1) qb-seq)
                    ;; respectful: the operator re-establishes.  Any other dispute counts in
                    ;; every state: a loser yields only once the vault is confiscated.
                    (not (dispute-enter-expiry-p u o expiry)))
            collect (record-fork-operator f) into keys
          finally (return (remove-duplicates keys :test #'equalp)))))

(defun acquire-binds-p (node fork)
  "FORK's DisputeAcquire moves custody: as published under an earlier ruleset, and under
   strict-lottery-v8 (the base ledger's ruleset) only once its claim confirmed (DEP-06 §Phase 4).
   An acquire after its author's own yield (DEP-06 \"A claim after the claimant's own yield\",
   the advantage rule) moves custody only by the binding judgment, under every ruleset."
  (multiple-value-bind (u o) (fork-op fork :dispute-acquire)
    (declare (ignore o))
    (and u
         (let ((base (find-record node (record-id-hex fork))))
           (or (and (not (and base (lg:ruleset-rule-p (lg:ledger-active-ruleset (record-ledger base)) :acquire-on-confirm)))
                    (zerop (fork-acquire-min-round fork u)))
               (acquire-confirmed-p node fork))))))

(defun acquire-min-round (events)
  "DEP-06 \"A claim after the claimant's own yield\": EVENTS are the acquirer's own dispute
   operations on its fork before the acquire, oldest first, as (:arm ROUND), (:yield) or anything
   else.  When a yield follows its latest arm, the acquire must bind that arm's round or a later
   one: that round.  Otherwise 0 (no bound).  Vector: claim_after_yield.json (min_round)."
  (let ((arm 0) (yielded nil))
    (dolist (e events)
      (case (first e)
        (:arm (setf arm (or (second e) 1) yielded nil))
        (:yield (setf yielded t))
        (:acquire (setf yielded nil))))
    (if yielded arm 0)))

(defun fork-acquire-min-round (fork u)
  "ACQUIRE-MIN-ROUND of the DisputeAcquire U on FORK, from U's author's arms and yields before it."
  (let ((me (up:update-operator-id u)))
    (acquire-min-round
     (loop for x in (sort (remove-if-not (lambda (x) (and (equalp (up:update-operator-id x) me) (< (up:update-seq x) (up:update-seq u))))
                                         (append (copy-list (fork-own-updates fork :dispute-armed))
                                                 (copy-list (fork-own-updates fork :dispute-yield))
                                                 (copy-list (fork-own-updates fork :dispute-acquire))))
                          #'< :key #'up:update-seq)
           for o = (op:update-op x)
           collect (case (op:operation-type o)
                     (:dispute-armed (list :arm (or (op:field o :rearm-round) 1)))
                     (:dispute-yield (list :yield))
                     (t (list :acquire)))))))

(defun acquired-fork (node id-hex)
  "The fork of ID-HEX's ledger whose DisputeAcquire took custody, if any (ACQUIRE-BINDS-P)."
  (find-if (lambda (f) (acquire-binds-p node f)) (forks-of node id-hex)))

(defun ledger-chain-record (node id-hex)
  "The record holding ID-HEX's ledger as it now runs: the acquired fork after a custody change
   (cl keeps the winner's chain as its fork), else the replica."
  (or (acquired-fork node id-hex) (find-record node id-hex)))

(defun custody-moved-to (node rec)
  "The key a DisputeAcquire on any fork of REC's ledger gave custody to, when it is
   not ours: the ledger's operator from then on (DEP-06)."
  (loop for f in (forks-of node (record-id-hex rec))
        for o = (nth-value 1 (fork-op f :dispute-acquire))
        when (and o (not (equalp (op:field o :new-custodian) (node-pubkey node)))
                  (acquire-binds-p node f))
          return (op:field o :new-custodian)))

;;; DEP-06 "An acquire binds once its claim confirms" (strict-lottery-v8): a DisputeAcquire binds iff
;;; its claim_txid is confirmed AND its input 0 spends the dispute's current lottery outpoint.
;;; Confirmation alone bound a606a4ca's acquire naming 21910507, a confirmed claim of 70b0abb3's
;;; round-2 output 46a66b12:0 (same script, same value; regtest rearm-rust 1120-090836), and lets
;;; any armer name any confirmed transaction.  Shared vector inspect/vectors/acquire_binding.json.

(defparameter +rearm-tier-csvs+ '(144 1008 4032 8064)
  "The recovery tiers' CSVs: a re-arm spend's one input carries one (DEP-06 Phase 4 step 4); a
   claim's input 0 carries #xfffffffd or the reveal CSV (DEP-03).")
(defparameter +acquire-max-rounds+ 8 "Rounds followed back from a claim.")

(defun rearm-shaped-p (tx)
  "One input, one output, the input's nSequence a recovery tier's CSV."
  (and (= 1 (length (btx:tx-inputs tx))) (= 1 (length (btx:tx-outputs tx)))
       (member (btx:txin-sequence (elt (btx:tx-inputs tx) 0)) +rearm-tier-csvs+)
       t))

(defun judge-acquire (tx-fn vaults claim)
  "Whether the acquire naming CLAIM (txid, wire bytes) binds for the dispute that confiscated the
   vault VAULTS names: (txid vout) for every rung of its QuorumBegin's fee ladder (DEP-03), any of
   which may have confirmed.  TX-FN: txid -> (values tx confirmed-p), or NIL when unknown.
   :BINDS, :UNCONFIRMED (asked again later), :NOT-A-CLAIM (a re-arm spend), :NOT-THIS-LOTTERY.
   Second value: the round a binding claim closes (1 when it spends the confiscation's output 0,
   one more per re-arm spend followed back), else 0."
  (multiple-value-bind (ctx confirmed) (funcall tx-fn claim)
    (cond ((not (and ctx confirmed)) :unconfirmed)
          ((rearm-shaped-p ctx) :not-a-claim)
          ((zerop (length (btx:tx-inputs ctx))) :not-this-lottery)
          (t (let ((in (elt (btx:tx-inputs ctx) 0)))
               (loop with txid = (btx:txin-prev-hash in) and vout = (btx:txin-prev-index in)
                     for round from 1 to (1+ +acquire-max-rounds+)
                     do (unless (zerop vout) (return :not-this-lottery))
                        (multiple-value-bind (tx conf) (funcall tx-fn txid)
                          (unless tx (return :unconfirmed))
                          (when (some (lambda (i) (member (list (btx:txin-prev-hash i) (btx:txin-prev-index i))
                                                          vaults :test #'equalp))
                                      (coerce (btx:tx-inputs tx) 'list))
                            (return (values :binds round)))
                          (unless (and conf (rearm-shaped-p tx)) (return :not-this-lottery))
                          (let ((i (elt (btx:tx-inputs tx) 0)))
                            (setf txid (btx:txin-prev-hash i) vout (btx:txin-prev-index i))))
                     finally (return :not-this-lottery)))))))

(defun judge-own-acquire (tx-fn vaults claim author custodian)
  "JUDGE-ACQUIRE for the DisputeAcquire AUTHOR signed, naming CUSTODIAN (33-byte keys): it binds only
   when the claim is the author's own.  Who claimed is read from the claim's witness
   (LOT:CLAIM-CLAIMANT), never from a target or a collateral an arm declared: those are public, and a
   later arm can declare the winner's.  :NOT-A-CLAIM when the lottery was spent through no claim leaf;
   :OTHERS-CLAIM when another participant claimed it.  A transaction given without its witness is
   :UNCONFIRMED: no verdict."
  (multiple-value-bind (v round) (judge-acquire tx-fn vaults claim)
    (if (not (eq v :binds))
        v
        (let* ((tx (funcall tx-fn claim)) (witness (first (coerce (btx:tx-witnesses tx) 'list)))
               (claimant (and witness (lot:claim-claimant witness))))
          (cond ((null witness) :unconfirmed)
                ((null claimant) :not-a-claim)
                ((not (and (equalp claimant (up:x-only author)) (equalp author custodian))) :others-claim)
                (t (values :binds round)))))))

;;; DEP-06 "What a yield must say" (yield-evidence-v9, ruled 2026-11-23): a DisputeYield names why
;;; its round ended, and a judge checks it from public state.  Shared vector
;;; inspect/vectors/yield_evidence.json (deposits-rust deposits-node judge_yield).

(defun lottery-tx-round (tx-fn vaults txid)
  "The round of the lottery the transaction TXID created for the dispute of VAULTS: 1 when it
   spends a vault, one more for each confirmed re-arm spend walked back (each spending output 0 of
   the previous).  (values :binds round), or :unconfirmed (a transaction unknown) or
   :not-this-lottery."
  (loop with cur = txid
        for round from 1 to (1+ +acquire-max-rounds+)
        do (multiple-value-bind (tx conf) (funcall tx-fn cur)
             (unless tx (return :unconfirmed))
             (when (some (lambda (i) (member (list (btx:txin-prev-hash i) (btx:txin-prev-index i)) vaults :test #'equalp))
                         (coerce (btx:tx-inputs tx) 'list))
               (return (values :binds round)))
             (unless (and conf (rearm-shaped-p tx)) (return :not-this-lottery))
             (let ((i (elt (btx:tx-inputs tx) 0)))
               (unless (zerop (btx:txin-prev-index i)) (return :not-this-lottery))
               (setf cur (btx:txin-prev-hash i))))
        finally (return :not-this-lottery)))

(defun judge-yield (&key ruleset reasons yield-height (arm-round 1) yielder targets pledges vaults tx-fn
                      dispute-reason last-valid-sequence quorum-begins participants ledger-id fork-enter-seq enters)
  "The verdict on a DisputeYield: (values VERDICT WHY), VERDICT :valid, :invalid or :pending (no
   verdict yet: asked again).  RULESET: the fork's (the fork point's).  REASONS: a plist of the
   yield's :lost-to / :reestablished / :excluded-by.  YIELD-HEIGHT: its signed block_height.
   ARM-ROUND: the yielder's latest arm's round before it.  YIELDER: its x-only key; TARGETS: the
   scriptPubKeys of the target_reserves it declared; PLEDGES: the collateral outpoints (txid vout) it
   declared.  VAULTS: the dispute's vault outpoints (JUDGE-ACQUIRE).  TX-FN: txid -> (values tx
   height-or-NIL), NIL when unknown.  DISPUTE-REASON / LAST-VALID-SEQUENCE: the fork's DisputeEnter.
   QUORUM-BEGINS: the operator chain's QuorumBegins as (content-hash seq spend-confirmed-p).
   PARTICIPANTS: the x-only keys of the lottery an :excluded-by names, as the judge rebuilt it.
   :SUPERSEDED-BY (ruled 2026-11-24): LEDGER-ID is the fork's ledger, FORK-ENTER-SEQ the sequence
   of the yielded fork's own DisputeEnter, ENTERS the DisputeEnters the judge holds, each a plist
   (:hash :by x-only :ledger :seq :punitive :on-ledger); ARM-ROUND 0 is a fork that never armed."
  (unless (lg:ruleset-rule-p ruleset :yield-evidence) (return-from judge-yield (values :valid :legacy)))
  (let ((named (loop for k in '(:lost-to :reestablished :excluded-by :superseded-by) when (getf reasons k) collect k)))
    (unless (= 1 (length named)) (return-from judge-yield (values :invalid :no-reason)))
    (let ((hash (getf reasons (first named)))
          (conf-fn (lambda (txid) (multiple-value-bind (tx height) (funcall tx-fn txid)
                                    (and tx (values tx (and height t)))))))
      (flet ((seen (txid)
               ;; the named transaction: confirmed, and at or below the yield's height
               (multiple-value-bind (tx height) (funcall tx-fn txid)
                 (cond ((not (and tx height)) (return-from judge-yield (values :pending :unconfirmed)))
                       ((> height yield-height) (return-from judge-yield (values :invalid :early)))
                       (t tx)))))
        (ecase (first named)
          (:lost-to
           (let ((tx (seen hash)))
             (multiple-value-bind (v round) (judge-acquire conf-fn vaults hash)
               (case v
                 (:unconfirmed (values :pending :unconfirmed))
                 ((:not-a-claim :not-this-lottery) (values :invalid v))
                 (t (cond ((< round arm-round) (values :invalid :earlier-round))
                          ((or (and (plusp (length (btx:tx-outputs tx)))
                                    (member (btx:txout-script (elt (btx:tx-outputs tx) 0)) targets :test #'equalp))
                               (and (> (length (btx:tx-inputs tx)) 1)
                                    (let ((i (elt (btx:tx-inputs tx) 1)))
                                      (member (list (btx:txin-prev-hash i) (btx:txin-prev-index i)) pledges :test #'equalp))))
                           (values :invalid :own-claim))
                          (t (values :valid :valid))))))))
          (:reestablished
           (let ((q (find hash quorum-begins :key #'first :test #'equalp)))
             (cond ((not (expiry-reason-p dispute-reason)) (values :invalid :not-expiry))
                   ((null q) (values :pending :unknown-quorum-begin))
                   ((<= (second q) (or last-valid-sequence -1)) (values :invalid :not-after-fork-point))
                   ((not (third q)) (values :pending :rotation-unconfirmed))
                   (t (values :valid :valid)))))
          (:superseded-by
           ;; DEP-06, reason 4: a fork that never armed, superseded by its disputant's own later
           ;; DisputeEnter of the same ledger that is on the ledger.
           (let ((e (find hash enters :key (lambda (e) (getf e :hash)) :test #'equalp)))
             (cond ((plusp arm-round) (values :invalid :armed))
                   ((null e) (values :pending :unknown-dispute-enter))
                   ((not (equalp (getf e :by) yielder)) (values :invalid :other-disputant))
                   ((not (equalp (getf e :ledger) ledger-id)) (values :invalid :other-ledger))
                   ((not (if (getf e :punitive) (>= (getf e :seq) fork-enter-seq) (> (getf e :seq) fork-enter-seq)))
                    (values :invalid :not-later))
                   ((not (getf e :on-ledger)) (values :invalid :not-on-ledger))
                   (t (values :valid :valid)))))
          (:excluded-by
           (seen hash)
           (multiple-value-bind (v round) (lottery-tx-round conf-fn vaults hash)
             (case v
               (:unconfirmed (values :pending :unconfirmed))
               (:not-this-lottery (values :invalid :not-this-lottery))
               (t (cond ((< round arm-round) (values :invalid :earlier-round))
                        ((member yielder participants :test #'equalp) (values :invalid :in-lottery))
                        (t (values :valid :valid))))))))))))

(defun fork-acquire-vaults (fork u)
  "The vault the DisputeAcquire U on FORK is judged against: every rung's vault outpoint of the
   latest QuorumBegin before it not authored by the acquirer (it rotates only after acquiring)."
  (let ((q (record-latest fork :quorum-begin :below (up:update-seq u)
                          :test (lambda (q) (not (equalp (up:update-operator-id q) (up:update-operator-id u)))))))
    (and q (let ((o (op:update-op q)))
             (mapcar (lambda (r) (list r (op:field o :new-outpoint-vout))) (fr:rotation-rungs o))))))

(defvar *acquire-verdicts* (make-hash-table :test #'equalp :synchronized t)
  "ACQUIRE-KEY -> a final verdict: never re-read.")
(defvar *acquire-rounds* (make-hash-table :test #'equalp :synchronized t)
  "ACQUIRE-KEY -> the round a binding claim closes (JUDGE-ACQUIRE's second value).")
(defvar *unconfirmed-claims* (make-hash-table :test #'equalp :synchronized t)
  "ACQUIRE-KEY -> when we last judged it :UNCONFIRMED: asked again after a minute,
   not on every co-sign check (a phantom acquire's claim never confirms, and every check paid a
   getrawtransaction, which waits on the txindex).")

(defun acquire-key (fork u)
  "What the verdict on the DisputeAcquire U of FORK is remembered by: its claim, its dispute's vault
   (rung 0), who signed it and whom it names.  Two participants can name one claim, and it is only
   one's.  NIL without a claim or a vault."
  (let* ((o (op:update-op u)) (txid (op:field o :claim-txid)) (vaults (and txid (fork-acquire-vaults fork u))))
    (and vaults (list txid (first (first vaults)) (up:update-operator-id u) (op:field o :new-custodian)))))

(defun acquire-round (fork)
  "The round FORK's binding DisputeAcquire closes, once judged (*ACQUIRE-ROUNDS*), else NIL."
  (let* ((u (fork-op fork :dispute-acquire)) (key (and u (acquire-key fork u))))
    (and key (gethash key *acquire-rounds*))))

(defun acquire-confirmed-p (node fork)
  "%ACQUIRE-CLAIM-BINDS-P, and for an acquire after its author's own yield (DEP-06 \"A claim after
   the claimant's own yield\") only when the claim binds the yielded arm's round or a later one
   (FORK-ACQUIRE-MIN-ROUND), which only the chain judgment can tell."
  (multiple-value-bind (u o) (fork-op fork :dispute-acquire)
    (and o (%acquire-claim-binds-p node fork)
         (let ((min (fork-acquire-min-round fork u)))
           (or (zerop min)
               (and (node-tx-fn node) (>= (or (acquire-round fork) 0) min)))))))

(defun %acquire-claim-binds-p (node fork)
  "FORK carries a DisputeAcquire that binds: its claim_txid confirmed AND spending its dispute's
   lottery outpoint by the acquire's own author (JUDGE-OWN-ACQUIRE).  With no TX-FN, the confirmation alone (TX-CONFS-FN); with
   neither, T: the acquire as published, the reading before the rule.  The round it closes is
   kept (ACQUIRE-ROUND)."
  (multiple-value-bind (u o) (fork-op fork :dispute-acquire)
    (and o
         (let ((txid (op:field o :claim-txid)))
           (cond
             ((node-tx-fn node)
              (let* ((vaults (and txid (fork-acquire-vaults fork u)))
                     (key (acquire-key fork u)))
                (when key
                  (let ((v (gethash key *acquire-verdicts*)))
                    (if v
                        (eq v :binds)
                        (let ((seen (gethash key *unconfirmed-claims*)))
                          (unless (and seen (< (- (get-universal-time) seen) 60))
                            (let ((v (or (ignore-errors
                                          (multiple-value-bind (v round)
                                              (judge-own-acquire (lambda (t1)
                                                                   (multiple-value-bind (tx confs) (funcall (node-tx-fn node) t1)
                                                                     (and tx (values tx (and confs (plusp confs))))))
                                                                 vaults txid (up:update-operator-id u) (op:field o :new-custodian))
                                            (when (eq v :binds) (setf (gethash key *acquire-rounds*) round))
                                            v))
                                         :unconfirmed)))
                              (if (eq v :unconfirmed)
                                  (progn (setf (gethash key *unconfirmed-claims*) (get-universal-time)) nil)
                                  (progn (remhash key *unconfirmed-claims*)
                                         (unless (eq v :binds)
                                           (log! node "DisputeAcquire on ~a: claim ~a does not bind (~(~a~))"
                                                 (subseq (record-id-hex fork) 0 8) (txid-hex txid) v))
                                         (setf (gethash key *acquire-verdicts*) v)
                                         (eq v :binds)))))))))))
             ((node-tx-confs-fn node)
              (let ((c (and txid (ignore-errors (funcall (node-tx-confs-fn node) txid)))))
                (and c (plusp c))))
             (t t))))))

(defun check-fork-custody (node rec)
  "A member extends a fork past its DisputeAcquire only once that binds (DEP-06: one that does not is
   absent): a lottery's loser that named the winner's claim seated a quorum of the winner's own members."
  (when (and (record-fork-p rec) (fork-op rec :dispute-acquire) (not (acquire-binds-p node rec)))
    (fail "not yet: the DisputeAcquire on this fork of ~a does not bind here (its claim unconfirmed, or not its author's)"
          (subseq (record-id-hex rec) 0 8))))

(defun cosign-refusal (own members qb-seq disputes &key ruleset)
  "DEP-05 \"Deposed operator\": a reason string when member OWN of MEMBERS must refuse to
   co-sign the operator's chain, else NIL.  DISPUTES are plists (:by :last-valid :reason
   :acquired :acquire-confirmed), one per fork of the ledger.  Under RULESET strict-lottery-v8
   (the ledger's latest QuorumBegin's; ruled 2026-11-10) a rotation does not end a fraud dispute
   (a non-expiry dispute counts whatever its :last-valid), and an acquire moves custody only once
   its claim is confirmed.  Pinned by inspect/vectors/cosign_refusal.json, shared with
   deposits-rust."
  (let ((v8-rotation (lg:ruleset-rule-p ruleset :fraud-survives-rotation))
        (v8-acquire (lg:ruleset-rule-p ruleset :acquire-on-confirm)))
  (when (some (lambda (d) (and (getf d :acquired) (or (not v8-acquire) (getf d :acquire-confirmed)))) disputes)
    (return-from cosign-refusal "custody moved by DisputeAcquire"))
  (let ((freezing (remove-duplicates
                   (loop for d in disputes
                         when (and (or v8-rotation (>= (getf d :last-valid) qb-seq))
                                   (not (expiry-reason-p (getf d :reason)))
                                   (member (getf d :by) members :test #'equalp))
                           collect (getf d :by))
                   :test #'equalp)))
    (cond ((member own freezing :test #'equalp) "we disputed it; not extending the operator's chain")
          ((> (* 2 (length freezing)) (length members))
           (format nil "~a of ~a members disputed it" (length freezing) (length members)))))))

(defun settled-by-custody-change-p (rec enter)
  "The dispute opened by ENTER, a DisputeEnter, is of a chain that ended at a custody change REC has
   been through: it forked below REC's latest DisputeAcquire, or off an update REC does not hold at
   that sequence (the deposed operator's later ones)."
  (let ((acquired (record-latest rec :dispute-acquire)) (seq (1- (up:update-seq enter))))
    (and acquired
         (or (< seq (up:update-seq acquired))
             (let ((parent (record-update-at rec seq)))
               (and parent (not (equalp (up:chain-hash parent) (up:update-prev-hash enter)))))))))

(defun check-not-deposed (node rec)
  "A member refuses to extend REC's base chain once its operator is deposed (DEP-05):
   custody moved by a DisputeAcquire, or we, or a majority of the quorum, disputed it
   at or after the latest QuorumBegin other than for expiry (under strict-lottery-v8: whenever,
   and an acquire only once its claim confirmed; see COSIGN-REFUSAL).  A dispute from before the
   chain's latest DisputeAcquire was of the operator custody was taken from, and that settled it:
   the members that deposed a cheat otherwise cosigned nothing for its successor, ever."
  (let* ((qb-seq (or (let ((u (record-latest rec :quorum-begin))) (and u (up:update-seq u)))
                     0))
         (expiry (lg:ledger-quorum-expiry (record-ledger rec)))
         (disputes (loop for f in (forks-of node (record-id-hex rec))
                         for (u o) = (multiple-value-list (fork-op f :dispute-enter))
                         when (and o (not (settled-by-custody-change-p rec u)))
                           collect (list :by (record-fork-operator f)
                                         :last-valid (or (op:field o :last-valid-sequence) -1)
                                         ;; by its ground: a legacy generic label on an expiry
                                         ;; dispute stops freezing co-signing (DEP-05)
                                         :reason (if (dispute-enter-expiry-p u o expiry) "quorum_expired" (op:field o :reason))
                                         :acquired (and (fork-op f :dispute-acquire) t)
                                         :acquire-confirmed (acquire-confirmed-p node f))))
         (why (cosign-refusal (node-pubkey node)
                              (mapcar #'lg:member-pubkey (lg:ledger-quorum-members (record-ledger rec)))
                              qb-seq disputes :ruleset (lg:ledger-active-ruleset (record-ledger rec)))))
    (when why (fail "ledger disputed: ~a" why))))

(defun make-fork (node rec last-valid-seq operator33 &key (insert t))
  "A fork of REC's ledger from LAST-VALID-SEQ, operated by OPERATOR33: the
   truncated history replayed, quorum cleared (the reference does the same,
   so fork operations need no cosignatures).  INSERT NIL: not yet entered in our table."
  ;; The base's history is shared from the fork point (not copied), and its state comes from the
  ;; nearest checkpoint: replaying the whole chain per fork was seconds of CPU and a second copy
  ;; of every update list in memory (signet soak, 2026-10-28: 7 forks of a 190k-update ledger).
  (let* ((ledger (ledger-at rec last-valid-seq :pin t)))   ; a fork point: kept as a rung (it never changes)
    (setf (lg:ledger-quorum-at-fork ledger) (lg:ledger-quorum-members ledger)
          (lg:ledger-quorum-members ledger) '() (lg:ledger-next-quorum-members ledger) '())
    (let ((fork (make-view rec last-valid-seq :fork-p t :fork-operator operator33
                                              :owned-p (equalp operator33 (node-pubkey node)) :ledger ledger)))
    (when insert (setf (gethash (fork-key (record-id-hex rec) operator33) (node-ledgers node)) fork))
    fork)))

(defvar *received-broadcast* nil
  "The broadcast JSON text of the fraud proof being handled, so a DisputeEnter it grounds carries
   it exactly as received (DEP-02 TLV 345), embedding and causal chain included.")

(defun dispute-grounds-json (fraud-proof-hash fraud-proof)
  "DEP-03 §Grounded arms: the broadcast a punitive DisputeEnter carries as its grounds: the one being
   handled when its proof has FRAUD-PROOF-HASH, else FRAUD-PROOF (a proof we built) as we publish it."
  (or (and *received-broadcast* fraud-proof-hash
           (ignore-errors (equalp (fr:proof-hash (fr:json->broadcast (w:parse-json *received-broadcast*))) fraud-proof-hash))
           *received-broadcast*)
      (and fraud-proof (w:json (fr:broadcast->json fraud-proof)))))

(defun self-dispute-refusal (us accused33 operator33)
  "Why US must not dispute a ledger whose current operator is OPERATOR33 on a proof accusing
   ACCUSED33, or NIL when it may.  DEP-06 §Enter: the accused operator never signs a DisputeEnter
   on its own ledger.  Its key already signs the ledger's chain, so a fork it opened would put a
   second update under that key at the fork's first sequence: an equivocation proof against
   itself (signet soak, 2026-11-19: deposits-rust ref4 forked its own 5effb9e8 at 432509 on a
   QuorumExpired proof against it, then signed the main chain's 432510).  Vector
   self_dispute.json."
  (cond ((and accused33 (equalp accused33 us)) "the proof accuses us")
        ((and operator33 (equalp operator33 us)) "we operate the ledger")))

(defun enter-lock (node id-hex)
  "FORK-LOCK of ID-HEX, held across ENTER-DISPUTE: never by a running drive (above), so entering
   waits only for what signs on our fork."
  (fork-lock node id-hex))

(defun enter-dispute (node rec last-valid-seq &rest args &key reason anchor-block-hash anchor-block-height fraud-proof-hash fraud-proof)
  "We are a quorum member of REC's ledger and have grounds: fork it and publish DisputeEnter.  A
   punitive one carries its proof (FRAUD-PROOF, or the broadcast being handled) as TLV 345, so an
   arm on our fork has grounds a cosigner can judge from the fork alone (DEP-03 §Grounded arms).
   One caller at a time per ledger (ENTER-LOCK): a non-conforming update reaches it from the
   replica lane (REPORT-NON-CONFORMING) while the proof another member broadcast for the same
   update reaches it from the main worker (HANDLE-OPERATOR-FRAUD).  Unserialised, both found no
   fork, both made one and committed the same DisputeEnter on it; the table kept one, the drive
   armed the other, and the next pass armed the table's again at the same sequence with a later
   block: two different seq-N arms of ours on the relays, peers keeping the first, and every
   later update of our fork (a round-2 re-arm) chained to the one they never accepted and held
   aside (regtest 1211-002456, rearm: cld364 and cld1389, seq 10 at 71623 then 71624; neither
   voter's round-2 lottery held the other's arm, each refused the other's re-arm spend)."
  (declare (ignore reason anchor-block-hash anchor-block-height fraud-proof-hash fraud-proof))
  (let ((fault (chain-fault node))) (when fault (chain-unread "~a" fault)))
  (bt:with-recursive-lock-held ((enter-lock node (record-id-hex rec)))
    (apply #'%enter-dispute node rec last-valid-seq args)))

(defun punitive-fork-carries (rec fork new-lvs)
  "FORK, ours of REC's ledger and perhaps history, when it carries a punitive dispute from NEW-LVS all the
   same (DEP-06 §Enter): it entered at that fork point, or both lie below the QuorumBegin in effect; and no
   custody change lies between.  It must have entered on a proof it carries: one that did not is entered
   again when we have one (DEP-03 §Grounded arms)."
  (multiple-value-bind (u o) (and fork (fork-op fork :dispute-enter))
    (when (and u (not (expiry-reason-p (op:field o :reason))) (op:field o :fraud-proof) (not (fork-op fork :dispute-acquire)))
      (let ((lvs (op:field o :last-valid-sequence)) (qb (latest-quorum-begin-seq rec))
            (acquired (record-latest rec :dispute-acquire :below (1+ new-lvs))))
        (and (or (null acquired) (<= (up:update-seq acquired) lvs))
             (or (= lvs new-lvs) (and (< lvs qb) (punitive-fork-carries-p lvs qb new-lvs)))
             fork)))))

(defun unseated-custodian-p (rec seq)
  "At SEQ the ledger of REC's chain was held by a custodian that had begun no quorum: its latest
   DisputeAcquire up to there has no QuorumBegin after it (deposits-rust forks_past_custody_change)."
  (let ((acquired (record-latest rec :dispute-acquire :below (1+ seq))))
    (and acquired
         (let ((begun (record-latest rec :quorum-begin :below (1+ seq))))
           (or (null begun) (< (up:update-seq begun) (up:update-seq acquired)))))))

(defun %enter-dispute (node rec last-valid-seq &key (reason "fraud") anchor-block-hash anchor-block-height fraud-proof-hash fraud-proof)
  "ENTER-DISPUTE, under its lock."
  ;; Nothing left to dispute: the vault was confiscated, and that confiscation is the dispute's
  ;; end (its lottery, and any re-arm round, are what remain).  A restart forgot this: its forks
  ;; had yielded, so the ledger looked undisputed and expired, and the node opened a second
  ;; dispute on the dead vault (signet soak 2026-11-07, 751e6951).
  ;; Not so of a custodian yet to begin a quorum: the vault confiscated was its predecessor's, and what
  ;; the custodian is proven to have done is disputed all the same (DEP-06 proof 11, §Phase 4).
  (when (and (reserves-confiscated-p node rec) (not (unseated-custodian-p rec last-valid-seq)))
    (note-dispute node (record-id-hex rec) "not disputing (~a): its vault was confiscated" reason)
    (return-from %enter-dispute nil))
  ;; Nor is there a vault to take when something else spent it in a block (a theft, a rotation we do not
  ;; hold): the dispute is over before it starts (DEP-03 "When the set is final"; deposits-rust
  ;; dispute_vault_spent).  Unless that spend is what is disputed.
  (when (and (not (equal reason "unauthorized_vault_spend")) (not (unseated-custodian-p rec last-valid-seq)))
    (multiple-value-bind (r txid vout) (ignore-errors (disputed-reserves node rec))
      (when (and r txid (ignore-errors (output-spent-p node txid vout nil)))
        (note-dispute node (record-id-hex rec) "not disputing (~a): its vault ~a:~a is spent" reason (subseq (txid-hex txid) 0 16) vout)
        (return-from %enter-dispute nil))))
  ;; Whoever asks (our sweep, a QuorumExpired proof anyone can broadcast): an expiry dispute needs a
  ;; quorum of the operator's own that lapsed, and a custodian yet to begin one has none (DEP-06 §Phase 4).
  (when (and (expiry-reason-p reason) (not (lg:ledger-expiry-ground-p (record-ledger rec))))
    (note-dispute node (record-id-hex rec) "not disputing (~a): its custodian has begun no quorum to lapse" reason)
    (return-from %enter-dispute nil))
  ;; DEP-06 §Enter, whatever the caller: never a fork of a ledger we operate (its current operator
  ;; key is ours) or on a proof against us.  Every caller already asks (not record-owned-p) and
  ;; quorum membership of its own replica; this is the one place they meet.
  (let ((why (self-dispute-refusal (node-pubkey node) (and fraud-proof (ignore-errors (hex->bytes (getf fraud-proof :accused))))
                                   (let ((l (record-ledger rec))) (and l (lg:ledger-operator-key l))))))
    (when why
      (note-dispute node (record-id-hex rec) "not disputing (~a): ~a; an operator never disputes its own ledger"
                    reason why)
      (return-from %enter-dispute nil)))
  (let ((stale (find-fork node (record-id-hex rec) (node-pubkey node))))
    ;; The same proof again (anyone can send one), after a later QuorumBegin made our fork history: it
    ;; signed another DisputeEnter and another arm at the same sequence for every copy (signet
    ;; 5effb9e8, 2026-11-20: 7 to 9 entries by each of four members).
    (when (and (null anchor-block-height) (not (expiry-reason-p reason)) (punitive-fork-carries rec stale last-valid-seq))
      (note-dispute node (record-id-hex rec) "not entering again at ~a (~a): our fork from ~a carries it"
                    last-valid-seq reason (dispute-fork-point-of stale))
      (return-from %enter-dispute stale))
    ;; re-entry: our later DisputeEnter supersedes it, which ends none of its pledges
    (when (and stale (not (fork-live-p node stale))) (retire-fork node stale :superseded t)))
  ;; A punitive dispute is never absorbed by an un-armed expiry fork (BLOCKING-FORK), and one key
  ;; holds one fork per ledger here, so the expiry dispute stands down for it: yielded (DEP-05
  ;; §"When a quorum_expired dispute ends" and DEP-06 §Race have an un-armed disputant yield) and
  ;; retired, and the punitive one forks at its own base.  Whatever the expiry dispute could take,
  ;; the punitive one takes too.
  (let ((expiry (find-fork node (record-id-hex rec) (node-pubkey node))))
    (when (and expiry (null anchor-block-height) (not (expiry-reason-p reason))
               (unarmed-expiry-fork-p expiry))
      ;; The punitive DisputeEnter is signed first, on a fork view not yet in our table (one key,
      ;; one fork per ledger here), so the yield can name it (superseded_by); then the expiry fork
      ;; yields and is retired, and the punitive one takes its place.
      (let* ((view (make-fork node rec last-valid-seq (node-pubkey node) :insert nil))
             (enter (new-update node view (punitive-enter-op last-valid-seq reason anchor-block-hash anchor-block-height
                                                             fraud-proof-hash fraud-proof))))
        (stand-down-for-punitive node expiry enter)
        (note-dispute node (record-id-hex rec) "un-armed expiry dispute yielded for a punitive one (~a)" reason)
        (retire-fork node expiry :superseded t)
        (setf (gethash (fork-key (record-id-hex rec) (node-pubkey node)) (node-ledgers node)) view)
        (commit-update node view enter)
        (drive-dispute-now node view)
        (return-from %enter-dispute view))))
  ;; One DisputeEnter per dispute: a live fork that already entered keeps the grounds it entered
  ;; on (a second, groundless one would be its latest and lose them, DEP-03 §Grounded arms).
  (let ((live (find-fork node (record-id-hex rec) (node-pubkey node))))
    (when (and live (>= (if *entering-again* (fork-starts-at live) (dispute-fork-point-of live)) last-valid-seq)
               (multiple-value-bind (u o) (fork-op live :dispute-enter)
                 (and u (or (null (dispute-grounds-json fraud-proof-hash fraud-proof))
                            (op:field o :fraud-proof)
                            (expiry-reason-p (op:field o :reason))))))
      (return-from %enter-dispute live)))
  ;; One from a later sequence forks from there: appended to the fork we hold, it would name an update
  ;; it does not chain to, which counts for nothing (DEP-03 §"Where a dispute starts").
  (let ((live (find-fork node (record-id-hex rec) (node-pubkey node))))
    (when (and live (fork-op live :dispute-enter) (> last-valid-seq (if *entering-again* (fork-starts-at live) (dispute-fork-point-of live))))
      (retire-fork node live :superseded t)))
  (let ((fork (or (find-fork node (record-id-hex rec) (node-pubkey node))
                  (make-fork node rec last-valid-seq (node-pubkey node)))))
    (commit-update node fork (new-update node fork (punitive-enter-op last-valid-seq reason anchor-block-hash anchor-block-height
                                                                      fraud-proof-hash fraud-proof)))
    (drive-dispute-now node fork)
    fork))

(defun entry-outrun (node id-hex)
  "The READING our own entry in ID-HEX's dispute cannot win under, the dispute forking past it or
   beside it on a chain its quorum stands behind, or NIL."
  (let* ((us (node-pubkey node)) (fork (find-fork node id-hex us)) (ours (and fork (dispute-fork-point-of fork))))
    (when (and fork (fork-op fork :dispute-enter)
               (some (lambda (f) (and (not (eq f fork)) (>= (dispute-fork-point-of f) ours))) (forks-of node id-hex)))
      (let ((r (nth-value 1 (dispute-in-force node id-hex))))
        (and r (reading-supported-p r) (not (find us (reading-updates r) :key #'up:update-operator-id :test #'equalp)) r)))))

(defun enter-again (node rec fork)
  "DEP-03 §\"Where a dispute starts\": our FORK owes less than the ledger does at the dispute's fork
   point, so it cannot win (also by an entry appended to it that names that fork point).  Once we hold the chain up to there, enter again from it on the grounds
   we entered on, and arm.  The new fork, or NIL."
  (let ((r (entry-outrun node (record-id-hex rec))))
    (when (and r (> (reading-seq r) (fork-starts-at fork)))
      (let ((*entering-again* t) (held (and (<= (reading-seq r) (lg:ledger-sequence (record-ledger rec))) (record-update-at rec (reading-seq r)))))
        (if (not (and held (equalp (up:chain-hash held) (reading-hash r))))
            (progn (log! node "dispute on ~a forks from ~a, past our entry at ~a; waiting for the chain up to there"
                         (subseq (record-id-hex rec) 0 8) (reading-seq r) (dispute-fork-point-of fork))
                   nil)
            (multiple-value-bind (u o) (fork-op fork :dispute-enter)
              (declare (ignore u))
              (log! node "dispute on ~a forks from ~a, past our entry at ~a; entering again there"
                    (subseq (record-id-hex rec) 0 8) (reading-seq r) (dispute-fork-point-of fork))
              (let ((*received-broadcast* (let ((p (op:field o :fraud-proof))) (if (stringp p) p (and p (map 'string #'code-char p))))))
                (enter-dispute node rec (reading-seq r) :reason (op:field o :reason) :fraud-proof-hash (op:field o :fraud-proof-hash)
                                                        :anchor-block-hash (op:field o :anchor-block-hash)
                                                        :anchor-block-height (op:field o :anchor-block-height)))))))))

(defparameter *outrun-waits* 2
  "How many times one member waits in one dispute to enter again.  Each finished update that its
   operator can hold back needs a cosigner that holds the one before it, so while colluders are
   short of the threshold the honest members together are at most one behind: a member is outrun
   once by the furthest of them and once by the update held back.  Further ones are no reason to
   wait, or an operator releasing them one by one would stall the dispute for as long as it liked.")

(defun outrun-until (seen fork height window)
  "(values until seen): the height until which a member whose entry FORK leaves behind does not sign,
   SEEN the forks it waited for already as (fork . height first seen), in which FORK is noted; NIL
   once it has waited *OUTRUN-WAITS* times."
  (let ((e (assoc fork seen :test #'equalp)))
    (cond (e (values (+ (cdr e) window) seen))
          ((>= (length seen) *outrun-waits*) (values nil seen))
          (t (values (+ height window) (append seen (list (cons fork height))))))))

(defun save-outrun (node)
  (when (node-data-dir node)
    (ensure-directories-exist (node-data-dir node))
    (with-open-file (out (merge-pathnames "outrun-waits.sexp" (node-data-dir node)) :direction :output :if-exists :supersede)
      (with-standard-io-syntax
        (prin1 (loop for k being the hash-keys of (node-outrun node) using (hash-value v) collect (cons k v)) out)))))

(defun load-outrun (node)
  (let ((f (and (node-data-dir node) (probe-file (merge-pathnames "outrun-waits.sexp" (node-data-dir node))))))
    (when f
      (with-open-file (in f)
        (dolist (e (with-standard-io-syntax (let ((*read-eval* nil)) (read in nil '()))))
          (setf (gethash (car e) (node-outrun node)) (cdr e)))))))

(defun outrun-hold (node id-hex reading)
  "Why we do not sign yet, or NIL: READING (the dispute in force, over every entry, armed or not)
   leaves our own entry behind, and dispute_arm_blocks have not passed since we first saw that, the time to enter again.  By what we saw, not by any entry's
   date, which its signer chooses: an operator that held a finished update back until the arm window
   closed, with one member to enter there, would otherwise win alone by our own signatures.
   OUTRUN-UNTIL bounds it, and a restart neither ends nor renews it (SAVE-OUTRUN)."
  (when (and reading (reading-supported-p reading) (find-fork node id-hex (node-pubkey node))
             (not (find (node-pubkey node) (reading-updates reading) :key #'up:update-operator-id :test #'equalp)))
    (let* ((h (height node))
           (key (format nil "~a:~a" id-hex (bytes->hex (reading-governing reading))))
           (before (gethash key (node-outrun node)))
           (named (loop for m in (lg:ledger-quorum-members (record-ledger (find-record node id-hex)))
                        for b = (lg::member-dispute-arm-blocks m) when (and b (plusp b)) collect b)))
      (multiple-value-bind (until seen) (outrun-until before (bytes->hex (reading-hash reading)) h
                                                      (if named (reduce #'max named) *default-dispute-arm-blocks*))
        (unless (= (length seen) (length before))
          (setf (gethash key (node-outrun node)) seen)
          (save-outrun node))
        (when (and until (< h until))
          (format nil "the dispute forks from ~a now, past our entry; not signing before ~a, so that we can enter again"
                  (reading-seq reading) until))))))

(defun punitive-enter-op (last-valid-seq reason anchor-block-hash anchor-block-height fraud-proof-hash fraud-proof)
  "The DisputeEnter operation ENTER-DISPUTE publishes."
  (%strip-nil-fields
   (list :type :dispute-enter :last-valid-sequence last-valid-seq :reason reason
         :anchor-block-hash anchor-block-hash :anchor-block-height anchor-block-height
         :fraud-proof-hash fraud-proof-hash
         :fraud-proof (dispute-grounds-json fraud-proof-hash fraud-proof))))

(defun dispute-lottery-n (rec &optional fork-point)
  "N disputants = the DEP-06 recovery voters."
  (length (recovery-voters rec fork-point)))

(defvar *recovery-voters-memo* (make-hash-table :test #'eq :weakness :key :synchronized t)
  "record -> ((fork-point . tip-seq) . voters): the walk decodes the whole chain (~180k updates on
   a soaked ledger) and every lottery and confiscation decision asks for it.")

(defun recovery-voters (rec &optional fork-point)
  "DEP-06 recovery voters: x-only keys, other than the original operator's (the author of
   sequence 0), of the members of the latest QuorumBegin the original operator authored at a
   sequence <= FORK-POINT (the dispute's lowest last_valid_sequence; NIL = every sequence)."
  (let* ((tip (let ((u (tip rec))) (and u (up:update-seq u))))
         (k (cons fork-point tip))
         (hit (gethash rec *recovery-voters-memo*)))
    (if (and hit tip (equal (car hit) k))
        (cdr hit)
        (let ((v (%recovery-voters rec fork-point)))
          (when tip (setf (gethash rec *recovery-voters-memo*) (cons k v)))
          v))))

(defun %recovery-voters (rec fork-point)
  ;; The custodian in force when the vault's quorum began, not the key LedgerOpen names (DEP-06
  ;; §Phase 4 "The acquirer's rotation").  NIL between a DisputeAcquire and the custodian's first
  ;; QuorumBegin: the confiscation spent the vault the earlier ones name.
  (let* ((below (if fork-point (1+ fork-point) most-positive-fixnum))
         (acq (record-latest rec :dispute-acquire :below below))
         (operator (chain-operator-at rec below))
         (qb (and operator
                  (record-latest rec :quorum-begin :below below
                                 :test (lambda (u) (and (equalp (up:update-operator-id u) operator)
                                                        (or (null acq) (> (up:update-seq u) (up:update-seq acq))))))))
         (members (and qb (op:field (op:update-op qb) :quorum-members))))
    (remove-duplicates (mapcar #'up:x-only (remove operator members :test #'equalp)) :test #'equalp)))

(defun our-target-address (node)
  (cl-consensus.encoding:segwit-encode (rs:hrp-for (intern (string-upcase (node-network node)) :keyword)) 1
                                       (subseq (lot:key-path-spk (up:x-only (node-pubkey node))) 2)))

(defun fork-identity (fork)
  "The dispute FORK is: (values last-valid-sequence fork-point-hash) from our own DisputeEnter on
   it, the hash being that update's previous_hash, the chain hash of the update at the fork point.
   Read from the fork's own updates, so a restarted node has it before its base is loaded.  With
   no DisputeEnter, the fork point and zeros."
  (multiple-value-bind (u o) (fork-op fork :dispute-enter)
    (if u
        (values (or (op:field o :last-valid-sequence) (record-fork-seq fork)) (up:update-prev-hash u))
        (values (or (record-fork-seq fork) 0) (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))))

(defun lottery-seed (node fork &optional (round 1))
  "Our lottery seed for the dispute FORK is, derived from the node key so a restarted node
   recovers the preimage it committed to.  DEP-06: fresh per dispute and per round.  It binds the
   fork's identity (FORK-IDENTITY); the v1 seed bound only the ledger, so every dispute of one
   ledger reused one preimage, and a preimage revealed in one dispute was known before the next
   one's arms closed."
  (multiple-value-bind (lvs point) (fork-identity fork)
    (fork-lottery-seed (node-priv node) (record-id-hex fork) lvs point round)))

(defun fork-lottery-seed (priv id-hex lvs point round)
  "sha256(\"deposits/cl/lottery-seed/v2\" || PRIV || ledger id || LVS (8 BE) || POINT || ROUND (4 BE))."
  (let ((out (make-array 32 :element-type '(unsigned-byte 8))))
    (natrium:with-sha256 (c)
      (natrium:sha256-update c (ascii->bytes "deposits/cl/lottery-seed/v2"))
      (natrium:sha256-update c priv)          ; streamed: never concatenated
      (natrium:sha256-update c (hex->bytes id-hex))
      (natrium:sha256-update c (int->be lvs 8))
      (natrium:sha256-update c point)
      (natrium:sha256-update c (int->be round 4))
      (natrium:sha256-final-into c out))
    out))

(defun lottery-seed-v1 (node id-hex &optional (round 1))
  "The seed builds before the fork-bound LOTTERY-SEED armed with: only to recover, after a restart,
   the preimage of a fork armed by such a build.  Never used to arm."
  (let ((out (make-array 32 :element-type '(unsigned-byte 8))))
    (natrium:with-sha256 (c)
      (natrium:sha256-update c (ascii->bytes "deposits/cl/lottery-seed/v1"))
      (natrium:sha256-update c (node-priv node))
      (natrium:sha256-update c (hex->bytes id-hex))
      (when (> round 1) (natrium:sha256-update c (ascii->bytes (format nil "/rearm-round/~d" round))))
      (natrium:sha256-final-into c out))
    out))

(defparameter *pledge-height-wait-seconds* 15)

(defun await-pledge-height (node replacement)
  "An arm commits to (height node) as its armed block, and the DEP-03 cut excludes a
   pledge confirmed after the highest such height.  The node's height is cached, so an
   arm right after its pledge's block could name a height before it and exclude itself
   (with every armer doing so, nobody is a participant).  Wait until our height reaches
   the pledge's confirmation; refuse rather than arm with a pledge the cut would drop."
  (let ((pledge-fn (node-pledge-fn node)))
    (when pledge-fn
      (destructuring-bind (txid vout sats) replacement
        (declare (ignore sats))
        (let ((created (getf (funcall pledge-fn txid vout (1+ (height node))) :created))
              (deadline (+ (get-universal-time) *pledge-height-wait-seconds*)))
          (unless created (fail "pledge ~a:~a is not confirmed" (txid-hex txid) vout))
          (loop until (>= (height node) created)
                do (when (> (get-universal-time) deadline)
                     (fail "pledge confirmed at ~a, our chain height is still ~a" created (height node)))
                   (sleep 0.5)))))))

(defun record-obligations (node fork)
  "DEP-06: if the disputed ledger had an unresolved DormancyAccept at the fork point and its source
   consumed the notice, append an ObligationRecord (the source's notice and QuorumBegin) to FORK."
  (let* ((id (record-id-hex fork)) (base (find-record node id)) (lvs (dispute-last-valid-seq node id))
         (l (and base lvs (ledger-at base lvs)))
         (a (and l (lg:ledger-dormancy-accept l))))
    (when (and a (not (getf a :resolved)) (getf a :source))
      (multiple-value-bind (nu qu) (migration-source-updates node a (bytes->hex (getf a :source)))
        (when qu
          (commit-update node fork (new-update node fork (list :type :obligation-record
                                                               :source-notice-update (up:encode-update nu)
                                                               :source-qb-update (up:encode-update qu))))
          (log! node "recorded the dangling migration of ~a on our fork" (subseq id 0 8)))))
    ;; DEP-06: every proven-uncredited payment we verified against this ledger, and any the
    ;; relays hold (one broadcast after we entered the dispute, or while we were down)
    (when base
      (dolist (e (ignore-errors (bus:bus-fetch (node-bus node) (flt:make-filter :kinds (list w:+kind-fraud-proof+)
                                                                                :tags (list (cons "d" (list (subseq id 0 16))))))))
        (ignore-errors (note-obligation-proof node base (fr:json->broadcast (w:parse-json (ev:event-content e)))))))
    (dolist (json (gethash id (node-obligation-proofs node)))
      (handler-case
          (progn (commit-update node fork (new-update node fork (list :type :obligation-record :uncredited-proof (ascii->bytes json))))
                 (log! node "recorded an uncredited payment of ~a on our fork" (subseq id 0 8)))
        (error (e) (log! node "uncredited payment not recorded on ~a: ~a" (subseq id 0 8) e))))))

(defun phantom-acquire (node rec)
  "Red team (DEP-06 §Phase 4, strict-lottery-v8: an acquire binds once its claim confirms): enter
   and arm a dispute on REC's ledger if we have none, then append a DisputeAcquire to our fork for
   a claim that never reaches the chain (a random claim_txid).  Members must not read custody as
   moved (signet soak, 2026-11-07: cld7's phantom acquire on 751e6951).  Returns the claim txid."
  (let* ((id (record-id-hex rec))
         (fork (or (find-fork node id (node-pubkey node))
                   (progn (enter-dispute node rec (lg:ledger-sequence (record-ledger rec)) :reason "equivocation")
                          (find-fork node id (node-pubkey node)))
                   (fail "no fork of ~a after DisputeEnter" (subseq id 0 8))))
         (claim (let ((b (make-array 32 :element-type '(unsigned-byte 8))))
                  (dotimes (i 32 b) (setf (aref b i) (random 256))))))
    (unless (fork-op fork :dispute-armed) (arm-dispute node fork))
    (commit-update node fork (new-update node fork (list :type :dispute-acquire :new-custodian (node-pubkey node)
                                                         :claim-txid claim :new-reserves-address "")))
    claim))

(defun hold-entered-payment (node fork)
  "The uncredited payment our own DisputeEnter on FORK carries, kept to be recorded before we arm (a
   restart forgets it).  While our chain cannot show it we do not arm: a fork armed without the
   record never pays the debt it was entered for."
  (let* ((u (record-latest fork :dispute-enter)) (json (and u (op:field (op:update-op u) :fraud-proof)))
         (proof (and json (ignore-errors (fr:json->broadcast (w:parse-json json)))))
         (base (find-record node (record-id-hex fork))))
    (when (and proof base (offer-proof-p proof))
      (multiple-value-bind (kept unknown) (note-obligation-proof node base proof)
        (when (and unknown (not kept)) (fail "not arming yet: the payment we dispute over is not readable on our chain"))))))

(defun arm-dispute (node fork &key seed replacement (round 1))
  "Commit to our lottery preimage on our fork.  REPLACEMENT is (txid vout sats) or NIL.  ROUND > 1:
   an arm for that re-arm round (DEP-06 Phase 4), with its own preimage."
  (let ((held (confiscation-held-p node (record-id-hex fork)))) (when held (fail "~a" held)))
  (let ((preimage (lot:derive-preimage (or seed (lottery-seed node fork round)))))
    (when replacement (await-pledge-height node replacement))
    (hold-entered-payment node fork)
    (signing-on-fork (node fork)
      ;; DEP-06 §Confiscation obligations: record a dangling migration before arming.
      (handler-case (record-obligations node fork)
        (error (e) (log! node "obligation record on ~a: ~a" (subseq (record-id-hex fork) 0 8) e)))
      (setf (record-preimage fork) preimage)
      (commit-update node fork (new-update node fork (%strip-nil-fields
                                                      (list :type :dispute-armed :armed-block (height node)
                                                            :commitment-hash (lot:commitment-of preimage)
                                                            :target-reserves (our-target-address node)
                                                            :replacement-collateral-txid (first replacement)
                                                            :replacement-collateral-vout (second replacement)
                                                            :replacement-collateral-amount (third replacement)
                                                            :rearm-round (and (> round 1) round))))))
    ;; ADVERSARY :spend-pledge — arm, then spend the pledged coin back to ourselves.
    ;; Under the old rule every cosigner then refused the confiscation: one armer
    ;; vetoed the dispute.  DEP-03 now excludes it instead (redteam/attack-veto-pledge.sh).
    (when (and replacement (getf (node-adversary node) :spend-pledge))
      (handler-case
          (let ((txid (consolidate-utxos node (list (list :txid (first replacement) :vout (second replacement) :sats (third replacement))))))
            (log! node "adversary: spent our pledge ~a:~a in ~a" (txid-hex (first replacement)) (second replacement) (txid-hex txid)))
        (error (e) (log! node "adversary: could not spend our pledge: ~a" e))))
    preimage))

(defun backdated-rearm (node id-hex height &key replacement)
  "Testing only (redteam/check-backdated-arm.sh; docs/ADVERSARIAL.md §Rule inverters, unruled): a
   round-1 re-arm on our fork of ID-HEX signed at block HEIGHT (clamped, as every update, to our
   fork's last height), published now.  The same preimage, so the same commitment, as the fold
   requires of a same-round re-arm; REPLACEMENT (txid vout sats) is the pledge it declares, else a
   fresh one.  The update it published."
  (let* ((fork (or (find-fork node id-hex (node-pubkey node)) (fail "no fork of ~a" (subseq id-hex 0 8))))
         (preimage (or (record-preimage fork) (lot:derive-preimage (lottery-seed node fork 1))))
         (p (or replacement (pledge-collateral node id-hex) (fail "no collateral to pledge"))))
    (setf (record-preimage fork) preimage)
    (let ((u (new-update node fork (%strip-nil-fields
                                    (list :type :dispute-armed :armed-block height
                                          :commitment-hash (lot:commitment-of preimage)
                                          :target-reserves (our-target-address node)
                                          :replacement-collateral-txid (first p)
                                          :replacement-collateral-vout (second p)
                                          :replacement-collateral-amount (third p)))
                         :height height)))
      (commit-update node fork u)
      (log! node "ADVERSARY: backdated round-1 re-arm of ~a at height ~a (tip ~a), pledge ~a:~a"
            (subseq id-hex 0 8) (up:update-block-height u) (height node) (txid-hex (first p)) (second p))
      u)))

(defun arm-sibling (node id-hex &key height replacement)
  "Testing only (redteam/check-arm-equivocate.sh; docs/ADVERSARIAL.md §Arm equivocation, unruled):
   a SECOND DisputeArmed at the sequence of our fork's latest arm of ID-HEX, a sibling of it (same
   sequence, same previous_hash, same round and commitment) that differs in what the cut reads:
   its signed HEIGHT (default the arm's own) and its declared pledge REPLACEMENT (txid vout sats;
   default the arm's own).  Signed and published, never applied: our own fork keeps the first.
   Fails when the fork's tip is not that arm (a sibling of anything later would chain elsewhere).
   The update it published."
  (let* ((fork (or (find-fork node id-hex (node-pubkey node)) (fail "no fork of ~a" (subseq id-hex 0 8))))
         (arm (or (fork-op fork :dispute-armed) (fail "no arm on our fork of ~a" (subseq id-hex 0 8))))
         (o (op:update-op arm)))
    (unless (eq arm (tip fork))
      (fail "our fork of ~a has moved past its latest arm (seq ~a, tip ~a)" (subseq id-hex 0 8)
            (up:update-seq arm) (up:update-seq (tip fork))))
    (let* ((h (or height (up:update-block-height arm)))
           (p (or replacement (list (op:field o :replacement-collateral-txid) (op:field o :replacement-collateral-vout)
                                    (op:field o :replacement-collateral-amount))))
           (sib (%strip-nil-fields
                 (list :type :dispute-armed :armed-block h
                       :commitment-hash (op:field o :commitment-hash)
                       :target-reserves (op:field o :target-reserves)
                       :replacement-collateral-txid (first p)
                       :replacement-collateral-vout (second p)
                       :replacement-collateral-amount (third p)
                       :rearm-round (op:field o :rearm-round))))
           (u (up:make-signed-update :operator-id (node-pubkey node) :ledger-id (hex->bytes id-hex)
                                     :seq (up:update-seq arm) :prev-hash (up:update-prev-hash arm)
                                     :message (op:encode-operation sib) :block-height h
                                     :block-hash (if (= h (up:update-block-height arm)) (up:update-block-hash arm) (block-hash-at node h)))))
      (when (equalp (up:content-hash u) (up:content-hash arm))
        (fail "the sibling would equal the arm: give a different :height or :pledge"))
      (up:sign-operator u (node-priv node))
      (bus:bus-publish (node-bus node) (w:update-event (node-keypair node) u))
      (log! node "ADVERSARY: arm sibling on ~a at seq ~a (round ~a): height ~a (arm's ~a), pledge ~a:~a (arm's ~a:~a)"
            (subseq id-hex 0 8) (up:update-seq u) (or (op:field o :rearm-round) 1) h (up:update-block-height arm)
            (and (first p) (txid-hex (first p))) (second p)
            (and (op:field o :replacement-collateral-txid) (txid-hex (op:field o :replacement-collateral-txid)))
            (op:field o :replacement-collateral-vout))
      u)))

;;; DEP-03 §"The dispute": which DisputeEnters are this dispute.  A disputant may hold an older
;;; DisputeEnter on a vault the ledger has since rotated away (a dispute gone dormant, or one
;;; entered on a proof that did not verify); it is no part of the current one.  Q is the operator's
;;; latest QuorumBegin at or below the highest last_valid_sequence any DisputeEnter names (the vault
;;; being confiscated); a disputant counts only through its latest DisputeEnter at or above Q, and
;;; only its updates past that fork point.  The builder, the cosigner, the watch and the verifier all
;;; judge through this (DISPUTE-FORKS on a node's records, DISPUTE-SCOPE on a list of updates), so
;;; they cannot disagree on the fork point, the arms, the shape or the obligations.  (Signet soak,
;;; 2026-11-02: a stale DisputeEnter moved the watch's fork point, its anchor missed the
;;; confiscation, and its challenge lapsed into contagion against three honest members.)
;;; Mirrors deposits-rust's rotation_order::dispute_scope; vector inspect/vectors/dispute_scope.txt.

(defun dispute-scope-q (base-rec top-lvs)
  "The sequence of BASE-REC's latest QuorumBegin at or below TOP-LVS, or 0.  Between a DisputeAcquire
   and the custodian's first QuorumBegin, the acquire's: the disputes before it are over."
  (if (and base-rec top-lvs)
      (loop for type in '(:quorum-begin :dispute-acquire)
            for u = (record-latest base-rec type :below (1+ top-lvs))
            maximize (if u (up:update-seq u) 0))
      0))

(defun fork-enters (node id-hex fork)
  "FORK's own DisputeEnters that may count in ID-HEX's dispute, newest first: all of them, and
   once the confiscation has confirmed in block C (CONFISCATION-HEIGHT) those signed at or below C.
   DEP-03 §When the set is final: a DisputeEnter above C takes no part, as an arm above C does
   not; it names no fork point, its grounds convict nobody and it admits its author to no later
   round (regtest 12bc96d2, 2026-11-21: a contagion proof re-sent after the confiscation at 23996
   was entered on at 34763, and its proof convicted c30c1b29, the only armer of round 2)."
  (let ((c (confiscation-height node id-hex)))
    (remove-if-not (lambda (u) (and (equalp (up:update-operator-id u) (record-fork-operator fork))
                                    (or (null c) (<= (up:update-block-height u) c))))
                   (fork-own-updates fork :dispute-enter))))

(defun dispute-top (node id-hex)
  "The highest last_valid_sequence of any DisputeEnter that may count in ID-HEX's dispute (every
   fork's FORK-ENTERS, not only each one's latest), or NIL with none."
  (let ((top nil))
    (dolist (f (forks-of node id-hex) top)
      (dolist (u (fork-enters node id-hex f))
        (let ((l (op:field (op:update-op u) :last-valid-sequence)))
          (when (and l (or (null top) (> l top))) (setf top l)))))))

(defun dispute-enter-of (node id-hex fork)
  "FORK's DisputeEnter that counts in ID-HEX's dispute, (values update op) or NIL: its latest among
   FORK-ENTERS at or above Q (DEP-03 §\"The dispute\": each disputant counts through its latest
   DisputeEnter at or above Q).  With none at or above Q, its latest, which DISPUTE-FORKS then
   finds stale.  A repeat entry (one in time, a later one at another fork point) is in the dispute
   through the one the rule counts: a later entry below Q does not take the fork out, and one
   above C takes no part at all.  Mirrors deposits-rust's rotation_order::dispute_scope_final;
   vector rearm_round_agree.json, late_enter."
  (let* ((es (fork-enters node id-hex fork))
         ;; only a repeat entry needs Q
         (q (and (cdr es) (dispute-scope-q (let ((r (find-record node id-hex))) (and r (not (record-fork-p r)) r))
                                           (dispute-top node id-hex))))
         (u (or (and q (find-if (lambda (u) (>= (or (op:field (op:update-op u) :last-valid-sequence) -1) q)) es))
                (first es))))
    (and u (values u (op:update-op u)))))

(defun dispute-forks (node id-hex)
  "The forks of ID-HEX that are its current dispute (see above), each through DISPUTE-ENTER-OF.
   A view built under the reading before this rule (DISPUTE-VIEW :every-enter) takes every fork."
  (when (gethash :every-enter (node-dispute-notes node)) (return-from dispute-forks (forks-of node id-hex)))
  (let* ((forks (forks-of node id-hex))
         (lvs-of (mapcar (lambda (f) (multiple-value-bind (u o) (dispute-enter-of node id-hex f)
                                       (and u (op:field o :last-valid-sequence))))
                         forks))
         (top (dispute-top node id-hex)))
    (if (null top)
        (if (confiscation-height node id-hex)
            (loop for f in forks for l in lvs-of when l collect f)
            forks)
        (let ((q (dispute-scope-q (let ((r (find-record node id-hex))) (and r (not (record-fork-p r)) r)) top)))
          (loop for f in forks for l in lvs-of when (and l (>= l q)) collect f)))))

(defun rearm-fork-out-of-dispute (node id-hex fork)
  "Why FORK may not arm a later re-arm round of ID-HEX (DEP-06 Phase 4 step 2), or NIL.  A
   disputant takes part only through a DisputeEnter at or above Q (DEP-03 §\"The dispute\"); a
   fork whose latest DisputeEnter is below it (an old dispute of a vault since rotated, even one
   it yielded) is no part of the current dispute, so an arm on it counts in no round, against no
   bound and in no manifest.  Vector rearm_round_agree.json (in_dispute / out_of_dispute)."
  (cond ((null fork) "we hold no fork")
        ((member fork (dispute-forks node id-hex)) nil)
        (t (let ((r (find-record node id-hex)))
             (format nil "our fork entered at ~a, below the dispute's QuorumBegin ~a (DEP-03 \"The dispute\")"
                     (dispute-fork-point node id-hex fork)
                     (dispute-scope-q (and r (not (record-fork-p r)) r)
                                      (loop for f in (forks-of node id-hex) maximize (dispute-fork-point node id-hex f))))))))

(defvar *entering-again* nil "ENTER-AGAIN is entering: our live fork is judged by where it starts, not what it names.")
(defun fork-starts-at (fork)
  "The sequence FORK starts from: what its ledger owes is what was owed there.  The one its
   DisputeEnter names, unless that was appended to the fork (as we did until 2026-12-16)."
  (if (record-fork-base fork) (min (record-fork-seq fork) (dispute-fork-point-of fork)) (dispute-fork-point-of fork)))

(defun dispute-fork-point-of (fork)
  "The last_valid_sequence of FORK's latest DisputeEnter, -1 with none.  Our own next DisputeEnter
   is judged against this (ENTER-DISPUTE); what FORK takes part in is DISPUTE-FORK-POINT's."
  (multiple-value-bind (u o) (fork-op fork :dispute-enter)
    (if u (op:field o :last-valid-sequence) -1)))

(defun dispute-fork-point (node id-hex fork)
  "The last_valid_sequence of FORK's DisputeEnter that counts in ID-HEX's dispute (DISPUTE-ENTER-OF:
   once the confiscation confirmed in block C, its latest at or below C), -1 with none.  Its updates
   at or below it belong to an earlier dispute (DEP-03 §\"The dispute\").  A fork that entered in
   time and again above C (a repeat entry naming a later fork point) is in the dispute through the
   first: the later one must not drop the updates between the two.  Vector rearm_round_agree.json,
   late_enter (repeat_enter)."
  (multiple-value-bind (u o) (dispute-enter-of node id-hex fork)
    (if u (op:field o :last-valid-sequence) -1)))

(defun dispute-fork-updates (node id-hex fork type)
  "FORK's own updates of TYPE in ID-HEX's current dispute: after its counted DisputeEnter's fork
   point (DISPUTE-FORK-POINT)."
  (let ((lvs (dispute-fork-point node id-hex fork)))
    (remove-if-not (lambda (u) (> (up:update-seq u) lvs)) (fork-own-updates fork type))))

(defparameter +custody-ops+ '(:quorum-begin :dispute-enter :dispute-armed :dispute-acquire :dispute-yield :obligation-record)
  "The operations a judge reads a dispute and its custodians from.")
(defun %op-type (u)
  "The type of U's operation, NIL if it can't be told.  Anyone signs an update under a ledger's id, and the
   type is its first bytes: of +CUSTODY-OPS+, whose fields the judges go on to read, one that does not
   decode is of no type.  A stranger's stopped every judge, and a confiscation nobody could judge was one
   nobody answered for, its honest signers convicted when the challenge lapsed.  As deposits-rust's
   custody.rs, which decodes first."
  (let ((type (ignore-errors (op:update-type u))))
    (if (and (member type +custody-ops+) (not (ignore-errors (op:update-op u)))) nil type)))

(defun fork-from (updates enter)
  "The updates on the fork ENTER opens: its author's non-DisputeEnter updates in UPDATES chained
   from it (each previous_hash the CHAIN-HASH of one already on it), in sequence order: one pass,
   since a chain only climbs."
  (let* ((by (up:update-operator-id enter))
         ;; copied: REMOVE-IF-NOT may share UPDATES' tail, and SORT is destructive
         (mine (sort (copy-list (remove-if-not (lambda (u) (and (equalp (up:update-operator-id u) by) (not (eq u enter))
                                                                (> (up:update-seq u) (up:update-seq enter))))
                                               updates))
                     #'< :key #'up:update-seq))
         (hashes (make-hash-table :test #'equalp))
         (out '()))
    (setf (gethash (up:chain-hash enter) hashes) t)
    (dolist (u mine (nreverse out))
      (when (and (gethash (up:update-prev-hash u) hashes) (not (eq (%op-type u) :dispute-enter)))
        (setf (gethash (up:chain-hash u) hashes) t)
        (push u out)))))

(defun reentry-yield-verdict (updates enter yield &key chain)
  "DEP-06 \"What a yield must say\": the verdict a yield builder's own judge gives YIELD, the
   DisputeYield it would sign on the fork ENTER opens (YIELD-SELF-CHECK): :VALID (sign),
   :INVALID (never signed) or :PENDING (wait).  No other member reads a yield (\"A yield binds
   only its author\", ruled 2026-11-24).  CHAIN: txid -> the height of the block confirming it, or NIL while unconfirmed;
   NIL itself = no chain view, the chain reasons as published.  No reason: valid (before
   yield-evidence-v9; the v9 fold refuses one); more than one: invalid.  :SUPERSEDED-BY is judged
   from UPDATES alone: invalid if the fork armed before the yield; pending until the named
   DisputeEnter is held; invalid if another disputant's or ledger's, or not later (a punitive one
   at or after the fork's own entry, any other strictly after); pending until the operator's
   update it forks from is held; invalid if it does not chain onto it.  :LOST-TO / :EXCLUDED-BY:
   pending until the transaction confirms, invalid if above the yield's height.  :REESTABLISHED:
   an expiry dispute, and a QuorumBegin of the operator's after the fork point, pending until
   held and its rotation confirmed.  Mirrors deposits-rust's rotation_order::reentry_yield_verdict."
  (let* ((eo (op:update-op enter)) (yo (op:update-op yield))
         (lvs (or (op:field eo :last-valid-sequence) -1))
         (named (loop for k in '(:lost-to :reestablished :excluded-by :superseded-by) when (op:field yo k) collect k))
         ;; The operator this fork disputes, and its chain; a later custodian's QuorumBegin answers
         ;; nothing of an earlier one's.
         (custody (custody-of (updates-as-of-enter updates enter)))
         (now (custody-of updates)))
    (cond ((null named) :valid)
          ((rest named) :invalid)
          (t (let ((v (op:field yo (first named))))
               (flet ((conf (txid) (if chain (list (funcall chain txid)) nil)))
                 (ecase (first named)
                   ((:lost-to :excluded-by)
                    (let ((c (conf v)))
                      (cond ((null c) :valid)
                            ((null (first c)) :pending)
                            ((> (first c) (up:update-block-height yield)) :invalid)
                            (t :valid))))
                   (:reestablished
                    (let ((q (find-if (lambda (u) (and (equalp (up:content-hash u) v)
                                                       (eq (%op-type u) :quorum-begin)
                                                       (custody-on-chain-p custody u)
                                                       (>= (up:update-seq u) (custody-start custody))))
                                      updates)))
                      (cond ((not (expiry-reason-p (op:field eo :reason))) :invalid)
                            ((null q) :pending)
                            ((<= (up:update-seq q) lvs) :invalid)
                            ((let ((c (conf (op:field (op:update-op q) :new-outpoint-txid)))) (and c (null (first c)))) :pending)
                            (t :valid))))
                   (:superseded-by
                    (let ((n (find-if (lambda (u) (and (equalp (up:content-hash u) v) (eq (%op-type u) :dispute-enter))) updates)))
                      (cond ((some (lambda (u) (and (< (up:update-seq u) (up:update-seq yield)) (eq (%op-type u) :dispute-armed)))
                                   (fork-from updates enter))
                             :invalid)
                            ((null n) :pending)
                            ((not (equalp (up:update-operator-id n) (up:update-operator-id yield))) :invalid)
                            ((not (equalp (up:update-ledger-id n) (up:update-ledger-id enter))) :invalid)
                            ((not (if (expiry-reason-p (op:field (op:update-op n) :reason))
                                      (> (up:update-seq n) (up:update-seq enter))
                                      (>= (up:update-seq n) (up:update-seq enter))))
                             :invalid)
                            (t (let* ((nl (op:field (op:update-op n) :last-valid-sequence))
                                      (base (find-if (lambda (u) (and (eql (up:update-seq u) nl) (custody-on-chain-p now u)))
                                                     updates)))
                                 (cond ((null base) :pending)
                                       ((not (equalp (up:chain-hash base) (up:update-prev-hash n))) :invalid)
                                       (t :valid))))))))))))))

(defun %governing-seq (custody updates seq)
  "The sequence of the QuorumBegin governing at SEQ, or NIL."
  (let ((qb (custody-quorum-begin-at custody updates seq))) (and qb (up:update-seq qb))))

(defun dispute-scope (updates &key of)
  "UPDATES (a disputed ledger's, every operator's) reduced to its current dispute (see above), a
   function of the SET of UPDATES: each disputant takes part through its counted DisputeEnter
   (COUNTED-ENTRY: canonical order, latest counts, an acquired fork never superseded) and the
   updates on the chain it is on, from that chain's first entry (CHAIN-ROOT, CHAIN-FROM), past its
   fork point; superseding ends no pledge
   (DEP-03 \"When a pledge is live\").  A ledger that has changed hands is every custodian's part of
   its chain (CUSTODY-OF), and only a dispute of the latest counts.  As deposits-rust's
   rotation_order::dispute_scope.  Vectors inspect/vectors/enter_after_yield.txt, second_dispute.json.
   OF, a QuorumBegin's sequence: the dispute of that one, of the entries it governs and no others
   (an entry naming a later sequence does not move it to another; NAMED-DISPUTE)."
  (let* ((updates (cosigned-updates updates)) (custody (custody-of updates))
         (enters (and custody
                      (remove-if-not (lambda (u) (and (eq (%op-type u) :dispute-enter)
                                                      (custody-disputant-p custody u)
                                                      (>= (%enter-lvs u) (custody-start custody))
                                                      (or (null of) (eql of (%governing-seq custody updates (%enter-lvs u))))))
                                     updates))))
    (if (null enters)
        (if (custody-changed-p custody)
            (remove-if-not (lambda (u) (custody-on-chain-p custody u)) updates)
            updates)
        (let* ((top (reduce #'max enters :key (lambda (u) (op:field (op:update-op u) :last-valid-sequence))))
               ;; between an acquire and the custodian's QuorumBegin there is none: the acquire stands for it
               (q (let ((qb (custody-quorum-begin-at custody updates top))) (if qb (up:update-seq qb) (custody-start custody))))
               (by (make-hash-table :test #'equalp))
               (keep (make-hash-table :test #'eq)))
          (dolist (e enters)
            (when (>= (op:field (op:update-op e) :last-valid-sequence) q)
              (push e (gethash (up:update-operator-id e) by))))
          (loop for es being the hash-values of by
                for cur = (counted-entry es (lambda (e) (fork-acquired-p updates e)))
                for lvs = (op:field (op:update-op cur) :last-valid-sequence)
                do (dolist (u updates)
                     (when (and (equalp (up:update-operator-id u) (up:update-operator-id cur))
                                (equalp (up:content-hash u) (up:content-hash cur)))
                       (setf (gethash u keep) t)))
                   ;; the chain CUR is on, from its first entry (a continuation shares its fork's)
                   (let ((mine (remove-if-not (lambda (u) (equalp (up:update-operator-id u) (up:update-operator-id cur))) updates)))
                     (dolist (u (chain-from mine (chain-root mine cur)))
                       (when (and (> (up:update-seq u) lvs) (not (eq (%op-type u) :dispute-enter)))
                         (setf (gethash u keep) t)))))
          (remove-if-not (lambda (u) (or (gethash u keep) (custody-on-chain-p custody u))) updates)))))

;;; DEP-03 §Arm manifests (2026-12-16): the dispute a manifest names.  Each of its arms chains
;;; by previous_hash to one DisputeEnter of its author's.  With a manifest, those entries and no
;;; others give the dispute's fork point, and so its governing QuorumBegin, its anchor, its
;;; obligations and the chain that is replayed.  An entry signed later, whatever height and
;;; sequence its author gives it, moves nothing.  Mirrors deposits-rust's manifest_scope; vectors
;;; inspect/vectors/confiscation_entries.txt, confiscation_newcomer.txt.

(defun back-from (updates arm)
  "Back from ARM by previous_hash through its author's UPDATES, as far as they go: the arm first."
  (let ((out (list arm)))
    (dolist (u (sort (remove-if-not (lambda (u) (and (equalp (up:update-operator-id u) (up:update-operator-id arm))
                                                     (< (up:update-seq u) (up:update-seq arm))))
                                    updates)
                     #'> :key #'up:update-seq)
               (nreverse out))
      (when (and (< (up:update-seq u) (up:update-seq (first out))) (equalp (up:chain-hash u) (up:update-prev-hash (first out))))
        (push u out)))))

(defun named-arm (updates named)
  "The DisputeArmed NAMED, (armer seq &optional operator-digest), names among UPDATES, or NIL.
   Without a digest: the one the dispute's counted entries give, else the lowest digest's."
  (destructuring-bind (armer seq &optional digest) named
    (let ((at (remove-if-not (lambda (u) (and (= (up:update-seq u) seq) (equalp (up:update-operator-id u) armer)
                                              (eq (%op-type u) :dispute-armed)
                                              (or (null digest) (equalp digest (up:operator-digest u)))))
                             updates)))
      (if (null (cdr at))
          (first at)
          (let ((counted (mapcar #'up:chain-hash (remove armer (dispute-scope updates) :key #'up:update-operator-id :test-not #'equalp)))
                (at (sort (copy-list at) #'bytes< :key #'up:operator-digest)))
            (or (find-if (lambda (u) (member (up:chain-hash u) counted :test #'equalp)) at) (first at)))))))

(defun arm-chain (updates arm)
  "ARM's own chain, from its DisputeEnter through it, past the entry's fork point: (values chain
   lvs), the entry first, or NIL when the chain held reaches none.  The four-arm bound counts its
   arms, so an arm signed beside it, at any sequence, cannot push it out."
  (let* ((back (back-from updates arm)) (e (find :dispute-enter back :key #'%op-type)))
    (when e
      (let ((lvs (%enter-lvs e)))
        (values (reverse (remove-if-not (lambda (u) (or (eq u e) (and (> (up:update-seq u) lvs) (not (eq (%op-type u) :dispute-enter))))) back))
                lvs)))))

(defun named-dispute (updates manifest &key closes)
  "UPDATES (a ledger's, every signer's) reduced to the dispute MANIFEST names, as of the block
   CLOSES the spend confirmed in: (values named counted).  NAMED: the ledger's own chain and each
   named arm's (ARM-CHAIN).  COUNTED: the dispute of the same QuorumBegin as every entry gives it
   (DISPUTE-SCOPE), what the shape and the accused are read from: a manifest chooses its arms,
   never whose proofs count.  Signals when it names an arm not held, or one whose chain reaches no
   entry, or arms whose entries fall under different QuorumBegins."
  (let* ((updates (cosigned-updates updates :tip closes)) (custody (or (custody-of updates) (fail "no LedgerOpen for this ledger"))) (named '()) (q nil))
    (when (null manifest) (fail "empty manifest"))
    (dolist (m manifest)
      (let ((arm (named-arm updates m)) (label (format nil "~a/~a" (%armer-label (first m)) (second m))))
        (unless (and arm (custody-disputant-p custody arm)) (fail "no arm ~a" label))
        (multiple-value-bind (chain lvs) (arm-chain updates arm)
          (unless chain (fail "the arm ~a reaches no DisputeEnter of its author's" label))
          (when (and closes (> (up:update-block-height (first chain)) closes))
            (fail "the entry of arm ~a is signed at ~a, above the spend's block" label (up:update-block-height (first chain))))
          (let ((g (and (>= lvs (custody-start custody)) (%governing-seq custody updates lvs))))
            (unless g (fail "no QuorumBegin governs the entry of arm ~a" label))
            (unless (eql g (or q (setf q g))) (fail "the named arms' entries fall under different QuorumBegins")))
          (dolist (u chain) (pushnew u named :key #'up:chain-hash :test #'equalp)))))
    (values (append (remove-if-not (lambda (u) (custody-on-chain-p custody u)) updates) (nreverse named))
            (dispute-scope (without-enters-above updates closes) :of q))))

;;; DEP-03 §"Where a dispute starts" (2026-12-16): the fork point is the highest sequence a counted
;;; DisputeEnter names on a chain its quorum stands behind: every update on it since its governing
;;; QuorumBegin conforms and carries its cosignatures.  The lowest one named decided before, so one
;;; member naming an old sequence, or an operator signing an uncosigned sibling of an old update,
;;; took every deposit cosigned since out of the ledger.  Mirrors deposits-rust's fork_support;
;;; vector inspect/vectors/fork_support.json.

(defstruct reading
  "One reading of a dispute: what a confiscation is built or judged from.  UPDATES: the ledger's
   chain up to the fork point, where it ends, and the forks of the disputants that may win.
   COUNTED: the dispute as every entry gives it, which the shape and the accused are read from.
   SEQ, HASH: the fork point and the chain hash of the update there.  SUPPORTED-P: its quorum stands
   behind it; NIL for the reading before the rule, which only excuses (DEP-18).  GOVERNING: the chain
   hash of the QuorumBegin that governs a supported one."
  updates counted seq hash supported-p governing)

(defvar *stands-through* (make-hash-table :test #'equalp :synchronized t)
  "(chain hash . governing seq) -> how far that chain stands.  A chain hash covers the cosignatures
   and everything before it, so the answer never changes.")

(defun stands-through (chain hash governing &key held tip)
  "The last sequence up to which every update of CHAIN (a vector by sequence, its tip hashing to
   HASH) from the QuorumBegin at GOVERNING on conforms and is cosigned (COSIGNED-ON-P, as of TIP);
   below GOVERNING when that one does not.  HELD, our replica when it holds this chain: the state to
   start from."
  (let* ((early (and tip (loop for seq from governing below (length chain) thereis (> (up:update-block-height (aref chain seq)) tip))))
         ;; a chain hash fixes everything before it, so only an update dated past the tip can change this
         (key (list* hash governing (and early tip)))
         (quorum (and (plusp governing)      ; a new custodian's first QuorumBegin follows none
                      (let ((u (find-if (lambda (u) (member (%op-type u) '(:quorum-begin :dispute-acquire))) chain :end governing :from-end t)))
                        (and u (eq (%op-type u) :quorum-begin) u)))))
    (or (gethash key *stands-through*)
        (let ((good (1- governing)))
          (handler-case
              (let ((ledger (if (and held (plusp governing)) (ledger-at held (1- governing)) (lg:make-ledger))))
                (loop for seq from (if (and held (plusp governing)) governing 0) below (length chain)
                      for u = (aref chain seq)
                      do (when (>= seq governing)
                           (let ((op (op:decode-operation (up:update-message u))))
                             (when (or (up:header-violation (and (plusp seq) (aref chain (1- seq))) u
                                                            (lg:signed-header-applies-p ledger u))
                                       (and (plusp seq)
                                            (or (not (cosigned-on-p u quorum tip))
                                                (cf:violation ledger op (up:update-block-height u)))))
                               (return))))
                         (lg:apply-update ledger u)
                         (when (>= seq governing)
                           (when (eq (%op-type u) :quorum-begin) (setf quorum u))
                           (setf good seq))))
            (error () nil))
          (when (> (hash-table-count *stands-through*) 256) (clrhash *stands-through*))
          (setf (gethash key *stands-through*) good)))))

(defun %updates-by-seq (custody updates)
  (let ((at (make-hash-table)))
    (dolist (u updates at) (when (custody-on-chain-p custody u) (push u (gethash (up:update-seq u) at))))))

(defun branch-to (custody at seq hash &key held tip)
  "The ledger's chain ending at the update HASH names at SEQ, (values vector governing good), back by
   hash links to sequence 0 through AT (%UPDATES-BY-SEQ); NIL without it or a governing QuorumBegin."
  (let* ((top (find hash (gethash seq at) :test #'equalp :key #'up:chain-hash))
         (ours (and top held (<= seq (lg:ledger-sequence (record-ledger held))) (record-update-at held seq)))
         (held (and ours (equalp (up:chain-hash ours) hash) held))
         (chain (when top
                  (let ((v (make-array (1+ seq))) (u top))
                    (loop (setf (aref v (up:update-seq u)) u)
                          (when (zerop (up:update-seq u)) (return v))
                          (let ((s (1- (up:update-seq u))) (prev (up:update-prev-hash u)))
                            (setf u (or (if held
                                            (record-update-at held s)
                                            (find prev (gethash s at) :test #'equalp :key #'up:chain-hash))
                                        (return nil))))))))
         (qb (and chain (custody-quorum-begin-at custody (coerce chain 'list) seq :tip tip))))
    (when qb (values chain (up:update-seq qb) (stands-through chain hash (up:update-seq qb) :held held :tip tip)))))

(defun value-moving-p (u)
  "U moves somebody's money: anything but seating, unseating or beginning a quorum (DEP-05)."
  (let ((op (ignore-errors (op:update-op u)))) (not (and op (lg:establishment-p op)))))

(defun fork-roots (custody updates)
  "A function of a disputant's update: the operator's update its fork starts from, by hash links back
   through the disputant's own, or NIL.  What its ledger owes is what was owed there.  For an entry
   that opens its fork that is the update it names; one appended to the fork (as both implementations
   did until 2026-12-16) may name a later sequence."
  (let ((by-hash (make-hash-table :test #'equalp)))
    (dolist (u updates) (setf (gethash (up:chain-hash u) by-hash) u))
    (lambda (u)
      (loop with who = (up:update-operator-id u)
            for p = (gethash (up:update-prev-hash u) by-hash) then (gethash (up:update-prev-hash p) by-hash)
            while p
            when (custody-on-chain-p custody p) return p
            while (equalp (up:update-operator-id p) who)))))

(defun supported-forks (custody updates entered &key held tip)
  "The highest sequence an entry of ENTERED names on each branch its quorum stands behind, highest
   first, then by chain hash: a list of (chain seq hash governing), CHAIN a list ending there.
   Seated members' entries name it, others' only when no member has entered."
  (let* ((at (%updates-by-seq custody updates)) (branches '()) (forks '())
         (entries (sort (loop with root-of = (fork-roots custody updates)
                             for u in entered for lvs = (%enter-lvs u)
                             for root = (and lvs (custody-disputant-p custody u) (funcall root-of u))
                             when (and root (>= lvs (custody-start custody)) (<= (up:update-seq root) lvs))
                               ;; an appended entry gives the sequence and not which update: any there, past its root
                               append (loop for c in (if (< (up:update-seq root) lvs) (gethash lvs at) (list root))
                                            collect (list lvs (up:chain-hash c) (up:update-operator-id u) root)))
                       (lambda (a b) (or (> (first a) (first b)) (and (= (first a) (first b)) (bytes< (second a) (second b))))))))
    (loop for (lvs hash who root) in entries
          for b = (or (find-if (lambda (b) (and (< lvs (length (first b))) (equalp (up:chain-hash (aref (first b) lvs)) hash))) branches)
                      (multiple-value-bind (chain governing good) (branch-to custody at lvs hash :held held :tip tip)
                        (when chain (let ((b (list chain governing good))) (push b branches) b))))
          ;; below the branch's governing QuorumBegin the entry is an older quorum's
          when (and b (<= (second b) lvs (third b))
                    (equalp (up:chain-hash (aref (first b) (up:update-seq root))) (up:chain-hash root)))
            do (push (list (and (member who (op:field (op:update-op (aref (first b) (second b))) :quorum-members) :test #'equalp) t)
                           b lvs hash)
                     forks))
    (let ((seated (and (find-if #'first forks) t)) (taken '()))
      (loop for (s b lvs hash) in (reverse forks)
            when (and (eq s seated) (not (member b taken :test #'eq)))
              collect (progn (push b taken) (list (coerce (subseq (first b) 0 (1+ lvs)) 'list) lvs hash (second b)))))))

(defun entries-under (updates)
  "A function of one of UPDATES: the DisputeEnter it was made under, the one its hash links lead back
   to.  Where a link is missing, its author's one entry; with two, NIL, for it could be the superseded
   one's."
  (let ((by-hash (make-hash-table :test #'equalp)) (entered (make-hash-table :test #'equalp)))
    (dolist (u updates)
      (setf (gethash (up:chain-hash u) by-hash) u)
      (when (%enter-lvs u) (pushnew u (gethash (up:update-operator-id u) entered) :test #'equalp :key #'up:chain-hash)))
    (lambda (u)
      (let ((by (up:update-operator-id u)))
        (loop until (%enter-lvs u)
              do (let ((p (gethash (up:update-prev-hash u) by-hash)))
                   (if (and p (equalp (up:update-operator-id p) by))
                       (setf u p)
                       (let ((es (gethash by entered))) (return (and es (null (rest es)) (first es))))))
              finally (return u))))))

(defun %without-enters-above (custody updates closes)
  (if closes
      (remove-if (lambda (u) (and (eq (%op-type u) :dispute-enter) (> (up:update-block-height u) closes) (not (custody-on-chain-p custody u)))) updates)
      updates))

(defun dispute-readings (updates &key manifest closes held (tip closes))
  "The READINGs of the dispute UPDATES (a ledger's, every signer's) hold, as of the block CLOSES its
   confiscation confirmed in: the rule's first, then, where entries chain to more than one branch
   their quorums stand behind, each other branch's.  With MANIFEST, the dispute its arms name
   (NAMED-DISPUTE).  Last, unsupported, the reading before the rule: the lowest sequence a counted
   entry names.  A builder and a voter take the first; a judge excuses by any."
  (let* ((updates (cosigned-updates updates :tip tip))     ; with it, a QuorumBegin its quorum passed by
         (custody (or (custody-of updates) (fail "no LedgerOpen for this ledger")))
         (timely (%without-enters-above custody updates closes)) (named nil) (counted nil) (out '()))
    (if manifest
        (multiple-value-setq (named counted) (named-dispute updates manifest :closes closes))
        (setf named (dispute-scope timely) counted named))
    ;; Every entry that may count, not only the old scope's: an entry naming a later sequence
    ;; nobody stands behind must not move the dispute to another QuorumBegin.
    (loop for (chain seq hash governing) in (supported-forks custody updates (if manifest named timely) :held held :tip tip)
          do (flet ((on-branch (from) (append chain (remove-if (lambda (u) (custody-on-chain-p custody u)) from))))
               (let* ((all (dispute-scope (on-branch timely) :of governing))
                      (mine (if manifest (on-branch named) all))
                      (by-seq (coerce chain 'vector))
                      ;; an entry wins only where its author's fork owes what the ledger owes there
                      (moved (or (position-if #'value-moving-p by-seq :from-end t) 0))
                      (entries (loop with root-of = (fork-roots custody updates)
                                     for u in mine for lvs = (%enter-lvs u)
                                     for root = (and lvs (custody-disputant-p custody u) (funcall root-of u))
                                     when (and root (<= (up:update-seq root) seq)
                                               (equalp (up:chain-hash (aref by-seq (up:update-seq root))) (up:chain-hash root)))
                                       collect (list u lvs (up:update-seq root))))
                      (winning (loop for (u lvs from) in entries when (and (<= lvs seq) (<= moved from)) collect u)))
                 ;; none: the entry that named it has been superseded
                 (when (find seq entries :key #'second)
                   (let ((under (entries-under mine)))
                     (push (make-reading :updates (remove-if-not (lambda (u)
                                                                   (or (custody-on-chain-p custody u)
                                                                       (member (funcall under u) winning :test #'eq)))
                                                                 mine)
                                         :counted all :seq seq :hash hash :supported-p t
                                         :governing (up:chain-hash (aref by-seq governing)))
                           out))))))
    (let ((low (lowest-reading custody named counted))) (when low (push low out)))
    (nreverse out)))

(defun lowest-reading (custody named counted)
  "The reading before the rule: the fork point is the lowest sequence a seated counted entry names.
   Its chain runs on, for an entry naming a later one is judged on the update there; its view is
   marked so (READING-VIEW), and DISPUTE-LAST-VALID-SEQ then reads the lowest."
  (let* ((enters (remove-if-not (lambda (u) (and (%enter-lvs u) (custody-disputant-p custody u) (>= (%enter-lvs u) (custody-start custody)))) named))
         (deciding (or (remove-if-not (lambda (u) (custody-seated-p custody named u (%enter-lvs u))) enters) enters))
         (seq (and deciding (reduce #'min deciding :key #'%enter-lvs)))
         (at (and seq (find-if (lambda (u) (and (custody-on-chain-p custody u) (= (up:update-seq u) seq))) named))))
    (when at
      (make-reading :updates named
                    :counted counted :seq seq :hash (up:chain-hash at)))))

(defun named-below-own-promise (updates reading &key held tip)
  "Why nobody may build from READING's fork point: an update past it on its own chain that moves
   value, that the quorum stands behind, and that one of those who named this fork point cosigned
   itself.  It promised that deposit, and may not enter below it.  NIL when there is none."
  (let* ((custody (custody-of updates)) (at (%updates-by-seq custody updates))
         (seq (reading-seq reading))
         (who (loop for u in (reading-updates reading)
                    when (and (eql (%enter-lvs u) seq) (custody-disputant-p custody u)) collect (up:update-operator-id u)))
         (past (sort (remove-if-not (lambda (u) (and (custody-on-chain-p custody u) (> (up:update-seq u) seq)
                                                     (some (lambda (c) (member (up:cosig-pubkey c) who :test #'equalp)) (up:update-cosignatures u))
                                                     (value-moving-p u)))
                                    updates)
                     #'< :key #'up:update-seq)))
    (dolist (u past)
      (multiple-value-bind (chain governing good) (branch-to custody at (up:update-seq u) (up:chain-hash u) :held held :tip tip)
        (declare (ignore governing))
        (when (and chain (>= good (up:update-seq u)) (equalp (up:chain-hash (aref chain seq)) (reading-hash reading)))
          (return (format nil "who entered at ~a cosigned the update at ~a, which its quorum stands behind" seq (up:update-seq u))))))))

(defun reading-view (node id-hex reading &key closes every-enter (counted t))
  "DISPUTE-VIEW of READING, its :READING note READING.  With COUNTED its :COUNTED note is the view of
   every entry's, which the shape and the accused are read from too."
  (let ((view (dispute-view node id-hex (reading-updates reading) :confiscated-at closes :every-enter every-enter)))
    (setf (gethash :reading (node-dispute-notes view)) reading)
    (when counted
      (let ((all (dispute-view node id-hex (reading-counted reading) :confiscated-at closes)))
        (setf (gethash :reading (node-dispute-notes all)) reading
              (gethash :counted (node-dispute-notes view)) all)))
    view))

(defun %held-chain (node id-hex)
  (let ((r (find-record node id-hex))) (and r (not (record-fork-p r)) r)))

(defun named-views (node id-hex updates manifest &key closes)
  "The views (READING-VIEW) of each reading of the dispute MANIFEST names among UPDATES, the rule's
   first."
  (mapcar (lambda (r) (reading-view node id-hex r :closes closes))
          (dispute-readings (judged-updates updates) :manifest manifest :closes closes :tip (or closes (height node)) :held (%held-chain node id-hex))))

(defun named-view (node id-hex updates manifest &key closes)
  "The view a builder or a voter reads the dispute MANIFEST names from: the first of NAMED-VIEWS."
  (or (first (named-views node id-hex updates manifest :closes closes)) (fail "the manifest's arms name no dispute")))

(defun dispute-closes (node id-hex)
  "The block a builder or a voter reads ID-HEX's dispute as of: our tip, until its confiscation has
   confirmed.  A judge counts nothing dated above the spend's block, and that block is never below the
   tip we build at: an arm dated ahead of the chain, taken into the lottery, left the honest signers with a
   spend no judge rebuilds, and convicted them (found 2026-12-17)."
  (or (confiscation-height node id-hex) (height node)))

(defparameter *entries-ahead* 6
  "How far above our tip a DisputeEnter may be dated for us to wait for it: as far as a cosigner lets any
   update be dated (DEP-02).  Beyond it an entry is not waited for, or one could hold us up for good.")

(defun entry-ahead (node id-hex)
  "Why nobody builds or signs ID-HEX's confiscation yet, or NIL.  The block a spend confirms in lies above
   our tip, and a judge counts every entry dated up to it: while an entry dated within *ENTRIES-AHEAD*
   blocks would move the fork point, the shape or who is accused, the spend we would build now is not the one
   a judge rebuilds.  It ends: once the chain reaches that entry both readings have it, and only so many can
   change anything."
  (let* ((updates (judged-updates (dispute-updates-held node id-hex))) (tip (height node)) (to (+ tip *entries-ahead*)))
    (when (some (lambda (u) (and (< tip (up:update-block-height u) (1+ to)) (eq (%op-type u) :dispute-enter))) updates)
      (flet ((read-at (closes)
               (let ((r (first (dispute-readings updates :closes closes :held (%held-chain node id-hex)))))
                 (and r (let ((view (reading-view node id-hex r :closes closes)))
                          (list (reading-seq r) (reading-hash r)
                                (handler-case (view-respectful-p view id-hex) (error () :unknown))
                                (handler-case (sort (copy-list (dispute-accused-keys view id-hex)) #'bytes<) (error () :unknown))))))))
        (unless (equalp (read-at tip) (read-at to))
          (format nil "not yet: an entry dated within ~a blocks above ~a changes the dispute" *entries-ahead* tip))))))

(defun dispute-in-force (node id-hex)
  "(values view reading): the dispute as the rule reads it among what we hold, the fork point, the
   entries that may win and the arms under them, as of DISPUTE-CLOSES; NODE itself while no entry is
   counted."
  (let* ((updates (judged-updates (dispute-updates-held node id-hex))) (closes (dispute-closes node id-hex))
         (r (first (dispute-readings updates :closes closes :held (%held-chain node id-hex)))))
    (if r
        (let ((view (reading-view node id-hex r :closes closes)))
          (setf (node-adversary view) (node-adversary node))
          (values view r))
        (values node nil))))

(defun counted-view (node)
  "The view of every entry beside a view of a manifest's (NAMED-VIEW), or NIL."
  (gethash :counted (node-dispute-notes node)))

(defun node-chain-view (node)
  "NODE's chain view for REENTRY-YIELD-VERDICT: txid -> the height of the block confirming it,
   NIL while unconfirmed (or unknown); NIL with no TX-FN or TX-CONFS-FN (as published)."
  (let ((tx-fn (node-tx-fn node)) (confs-fn (node-tx-confs-fn node)))
    (when (or tx-fn confs-fn)
      (lambda (txid)
        (let ((c (ignore-errors (if tx-fn (nth-value 1 (funcall tx-fn txid)) (funcall confs-fn txid))))
              (tip (funcall (node-height-fn node))))
          (and c tip (plusp c) (1+ (- tip c))))))))

(defun armers-of (node id-hex &key until (round 1))
  "Each armer's latest DisputeArmed (highest sequence) on any fork of the ledger:
   (pubkey33 commitment target collateral arm-height seq), ARM-HEIGHT being the
   update's signed-header block height.  A member may re-arm to add the replacement
   collateral its first arm lacked (DEP-03; the reference does after losing a
   scantxoutset race); counting every arm listed it twice.  UNTIL: the block the
   confiscation confirmed in; arms above it do not count (DEP-03)."
  (let ((arms (make-hash-table :test #'equalp)))
    (dolist (a (%all-arms node id-hex))
      (unless (and until (> (fifth a) until)) (push a (gethash (first a) arms))))
    ;; Only the first +max-arms+ arms (by sequence) count, so a griefer cannot keep moving E.  The
    ;; bound spans every re-arm round (DEP-06 Phase 4); ROUND picks that round's latest counted arm.
    (loop for list being the hash-values of arms
          for a = (round-arm-of list round)
          when a collect a)))

(defun round-arm-of (arms round)
  "Of ONE armer's ARMS (%ALL-ARMS entries: sixth the sequence, seventh the round), the arm that
   counts for ROUND: the latest by sequence among its first +MAX-ARMS+ (by sequence, every round
   counted against the bound), of ROUND; NIL if none.  Its declaration is what a claim of ROUND's
   lottery spends as input 1 (DEP-03 §Claim transaction: a re-arm replaces the declaration, and a
   later round's arm declares a pledge afresh), never an earlier round's: regtest 1209 (rearm,
   cld364), b18ea614's round-2 claim spent its round-1 pledge 5cdf9f09:0, released by its yield
   and since pledged to c9009227, whose own claim then failed bad-txns-inputs-missingorspent.
   Pure; vector claim_collateral.json, shared with deposits-rust (rearm.rs, round_arm_of)."
  (let* ((counted (subseq (sort (copy-list arms) #'< :key #'sixth) 0 (min +max-arms+ (length arms))))
         (mine (remove-if-not (lambda (a) (eql (seventh a) round)) counted)))
    (car (last mine))))

(defun pick-round-arms (arms round opens closes)
  "DEP-06 Phase 4 step 2: of ARMS (%all-arms entries), each armer's arm for re-arm round ROUND in
   the window (OPENS, CLOSES]: the latest (by sequence) of its first +max-arms+ arms that is of
   ROUND and whose signed block_height lies inside the window.  Arms outside the window, or of
   other rounds, still count against the bound but never displace an in-window arm: taking the
   latest counted arm and filtering it by the window after let a later same-round arm signed past
   the close withdraw its armer from a closed window, or empty the cut (2026-11-15).  Pure;
   vector rearm_window_arms.json."
  (let ((by (make-hash-table :test #'equalp)))
    (dolist (a arms) (push a (gethash (first a) by)))
    (loop for list being the hash-values of by
          for counted = (subseq (sort (copy-list list) #'< :key #'sixth) 0 (min +max-arms+ (length list)))
          for inside = (remove-if-not (lambda (a) (and (eql (seventh a) round) (< opens (fifth a)) (<= (fifth a) closes))) counted)
          when inside collect (car (last inside)))))

(defun inverted-round-arms (arms round opens closes)
  "ADVERSARY :invert-arm-selection (testing only, a rule inverter): the rule PICK-ROUND-ARMS
   replaced, each armer's latest counted arm of ROUND, then kept only if inside (OPENS, CLOSES]."
  (let ((by (make-hash-table :test #'equalp)))
    (dolist (a arms) (push a (gethash (first a) by)))
    (loop for list being the hash-values of by
          for counted = (subseq (sort (copy-list list) #'< :key #'sixth) 0 (min +max-arms+ (length list)))
          for mine = (car (last (remove-if-not (lambda (a) (eql (seventh a) round)) counted)))
          when (and mine (< opens (fifth mine)) (<= (fifth mine) closes)) collect mine)))

;;; DEP-06 §Arm manifests (strict-lottery-v8; ruled 2026-11-15, option A).  A fork's DisputeArmed is
;;; self-signed, so an armer can publish an arm dated into a window after that window's spend was
;;; signed or confirmed.  Judges therefore never re-derive "each armer's latest arm" for a spend that
;;; exists: the spend's signers publish the arms they used, and the spend is honest iff that set of
;;; arms is valid and rebuilds it byte for byte.

(defun %armer-label (armer) (if (stringp armer) armer (bytes->hex (subseq armer 0 (min 4 (length armer))))))

(defun manifest-arms (arms manifest round opens closes)
  "The arms MANIFEST names, as ARMS entries (%ALL-ARMS shape: first the armer, fifth the signed
   height, sixth the sequence, seventh the round), or (values NIL reason) when the manifest is not
   a valid arm set for ROUND's window (OPENS, CLOSES] (round 1: OPENS -1, CLOSES the confiscation
   block).  MANIFEST is a list of (armer seq &optional operator-digest).  Valid: every entry names an arm we hold, no armer
   twice, each arm among its armer's first +MAX-ARMS+ (by sequence, every round), of ROUND, and
   signed inside the window.  Omitting an armer is not a fault (signing policy)."
  (let ((by (make-hash-table :test #'equalp)) (out '()) (seen '()))
    (dolist (a arms) (push a (gethash (first a) by)))
    (when (null manifest) (return-from manifest-arms (values nil "empty manifest")))
    (dolist (m manifest (values (sort out (lambda (x y) (if (stringp x) (string< x y) (bytes< x y))) :key #'first) nil))
      (destructuring-bind (armer seq &optional digest) m
        (when (member armer seen :test #'equalp)
          (return-from manifest-arms (values nil (format nil "armer ~a named twice" (%armer-label armer)))))
        (push armer seen)
        (let* ((counted (let ((l (sort (copy-list (gethash armer by)) #'< :key #'sixth)))
                          (subseq l 0 (min +max-arms+ (length l)))))
               (a (find-if (lambda (a) (and (eql seq (sixth a)) (or (null digest) (equalp digest (eighth a))))) (gethash armer by))))
          (cond ((null a) (return-from manifest-arms (values nil (format nil "no arm ~a/~a" (%armer-label armer) seq))))
                ((not (member a counted)) (return-from manifest-arms (values nil (format nil "arm ~a/~a is past the ~a-arm bound" (%armer-label armer) seq +max-arms+))))
                ((not (eql (seventh a) round)) (return-from manifest-arms (values nil (format nil "arm ~a/~a is of round ~a" (%armer-label armer) seq (seventh a)))))
                ((not (and (< opens (fifth a)) (<= (fifth a) closes)))
                 (return-from manifest-arms (values nil (format nil "arm ~a/~a signed at ~a, outside (~a, ~a]" (%armer-label armer) seq (fifth a) opens closes))))
                (t (push a out))))))))

(defun round-arms (node arms round opens closes)
  (if (and node (getf (node-adversary node) :invert-arm-selection))
      (inverted-round-arms arms round opens closes)
      (pick-round-arms arms round opens closes)))

(defun %all-arms (node id-hex)
  "Every DisputeArmed on every fork of the ledger, newest first within each fork, as (armer
   commitment target pledge signed-height sequence round operator-digest)."
  (loop for fork in (dispute-forks node id-hex)
        ;; A fork's arms are its operator's own updates; the prefix it inherited from the base
        ;; (~180k updates on a soaked ledger) is the base operator's, and decoding it on every
        ;; lottery and confiscation decision saturated the node (signet soak, 2026-10-27).
        for lvs = (multiple-value-bind (u o) (dispute-enter-of node id-hex fork)
                    (if u (op:field o :last-valid-sequence) -1))
        append (loop for u in (if (record-fork-base fork) (gethash :dispute-armed (record-index fork)) (record-updates-of fork :dispute-armed))
                     for o = (and (equalp (up:update-operator-id u) (record-fork-operator fork))
                                  (> (up:update-seq u) lvs)   ; an arm of an earlier dispute on this fork does not count
                                  (op:update-op u))
                     when o collect (%arm-row u o))))

(defun %arm-row (u o)
  "The DisputeArmed U, O its operation, as a %ALL-ARMS entry."
  (list (up:update-operator-id u) (op:field o :commitment-hash) (op:field o :target-reserves)
        (and (op:field o :replacement-collateral-txid)
             (list (op:field o :replacement-collateral-txid) (op:field o :replacement-collateral-vout)
                   (op:field o :replacement-collateral-amount)))
        (up:update-block-height u) (up:update-seq u)
        (or (op:field o :rearm-round) 1)
        (up:operator-digest u)))

(defun chain-arms (updates manifest)
  "The arms MANIFEST's named arms' own chains hold (ARM-CHAIN), %ALL-ARMS entries: what MANIFEST-ARMS
   checks it against among every signer's UPDATES.  An arm not held, or on no entry, has none."
  (loop for m in manifest for arm = (named-arm updates m)
        append (loop for u in (and arm (arm-chain updates arm))
                     when (eq (%op-type u) :dispute-armed) collect (%arm-row u (op:update-op u)))))

(defun manifest-armers (node id-hex manifest round opens closes)
  "MANIFEST-ARMS of MANIFEST over our forks of ID-HEX, else over every update the relay holds of it:
   an entry its armer signed since may have moved our fork of it off the chain the arm is on."
  (or (values (manifest-arms (%all-arms node id-hex) manifest round opens closes))
      (let ((updates (ignore-errors (judged-updates (ledger-updates-from-relays node id-hex)))))
        (and updates (values (ignore-errors (manifest-arms (chain-arms updates manifest) manifest round opens closes)))))))

;;; DEP-03 §"Replacement collateral declaration": who is in the lottery is a
;;; deterministic function of the ledger and the confirmed chain.  E is the highest
;;; signed-header height among the armers' latest arms; a pledge counts if it is
;;; large enough, confirmed by E, unspent through E and holds what it declares.  A
;;; failing armer is excluded and never stalls the dispute: one armer pledging a
;;; spent coin used to make every cosigner refuse, forever.

(defparameter *claim-fee-floor-sats* 5000
  "DEP-03 claim_fee_floor when the governing QuorumBegin records no reference feerate.")

(defun dispute-last-valid-seq (node id-hex)
  "The dispute's fork point (DEP-03 §\"Where a dispute starts\"): the highest last_valid_sequence a
   fork of the current dispute (DISPUTE-FORKS) names on the chain we hold, which holds no update its
   quorum does not stand behind; a reading's view ends its chain there (DISPUTE-READINGS).  With no
   entry on our chain, the lowest named."
  ;; A seated member's entry names it (a member of the QuorumBegin governing the sequence its
  ;; entry names).  Anyone can sign a DisputeEnter, and a judge's view holds a fork for each: a
  ;; stranger's naming a lower sequence moved the fork point, and an honest confiscation no
  ;; longer rebuilt.  Others' entries name it only when no member has entered.
  (let ((base (let ((r (find-record node id-hex))) (and r (not (record-fork-p r)) r))) (seated '()) (all '()) (low '()) (low-seated '())
        (before (let ((r (gethash :reading (node-dispute-notes node)))) (and r (not (reading-supported-p r))))))
    (dolist (f (dispute-forks node id-hex))
      (multiple-value-bind (u o) (dispute-enter-of node id-hex f)
        (when u
          (let* ((lvs (op:field o :last-valid-sequence))
                 (qb (and base (record-latest base :quorum-begin :below (1+ lvs))))
                 (qo (and qb (ignore-errors (op:update-op qb))))
                 (ours (and base (<= lvs (lg:ledger-sequence (record-ledger base))) (record-update-at base lvs))))
            (push lvs low)
            (when (and before qo (member (up:update-operator-id u) (op:field qo :quorum-members) :test #'equalp)) (push lvs low-seated))
            (when (and ours (equalp (up:chain-hash ours) (up:update-prev-hash u)))
              (push lvs all)
              (when (and qo (member (up:update-operator-id u) (op:field qo :quorum-members) :test #'equalp))
                (push lvs seated)))))))
    (cond (before (and low (reduce #'min (or low-seated low))))
          (seated (reduce #'max seated)) (all (reduce #'max all)) (low (reduce #'min low)))))

(defun fork-point-anchor (update)
  "DEP-03 §On-Chain State Anchor: a confiscation's anchor from the update at the dispute's fork
   point, tagged_hash(\"deposits/fork-point\", cosign_data): its signatures are left out, so every
   variant of the update (one cosignature set or another) gives the same anchor."
  (tagged-hash "deposits/fork-point" (up::cosign-data update)))

(defun dispute-anchor (node id-hex)
  "A confiscation's anchor (FORK-POINT-ANCHOR) from the update at the dispute's fork point (the
   dispute's DISPUTE-LAST-VALID-SEQ), as any fork or our replica holds it."
  (let ((lvs (dispute-last-valid-seq node id-hex)))
    (unless lvs (fail "no fork point for ~a's confiscation anchor" (subseq id-hex 0 8)))
    (let ((u (or (loop for r in (cons (find-record node id-hex) (dispute-forks node id-hex))
                       thereis (and r (record-update-at r lvs)))
                 (fail "no update at ~a's fork point ~a" (subseq id-hex 0 8) lvs))))
      (fork-point-anchor u))))

(defun eligibility-floor-sats (node id-hex)
  "obligations x collateral/reserves at the fork point, + the claim fee floor, in the
   reference's integer arithmetic (floor the product, then round msat up to sats)."
  (let* ((base (or (find-record node id-hex) (fail "unknown ledger")))
         (lvs (dispute-last-valid-seq node id-hex))
         (l (if lvs
                (ledger-at base lvs)
                (record-ledger base)))
         (reserves (lg:ledger-reserves-amount l)))
    (unless (plusp reserves) (fail "QuorumBegin reserves were zero"))
    (+ (ceiling (floor (* (lg:total-obligations l) (lg:ledger-collateral-amount l)) reserves) 1000)
       *claim-fee-floor-sats*)))

(defvar *pledge-verdicts* (make-hash-table :test #'equal) "(txid vout amount E) -> NIL or a reason, once E is buried.")
(defvar *pledge-verdicts-lock* (bt:make-lock "pledge-verdicts"))

(defun pledge-failure (pledge-fn coll snapshot floor-sats tip)
  "Why the pledge COLL = (txid vout sats) fails the cut at SNAPSHOT, or NIL.  PLEDGE-FN
   is a node's pledge-fn; without one only the declaration is checked.  Signals CHAIN-UNREAD where
   PLEDGE-FN does: an honest armer was dropped, and for good (the verdict is kept), by one call
   that bitcoind did not answer (found 2026-12-16)."
  (destructuring-bind (txid vout sats) coll
    (when (< sats floor-sats) (return-from pledge-failure (format nil "declared ~a sats, below the floor ~a" sats floor-sats)))
    (unless pledge-fn (return-from pledge-failure nil))
    (let ((key (list (bytes->hex txid) vout sats snapshot)))
      (multiple-value-bind (hit found) (bt:with-lock-held (*pledge-verdicts-lock*) (gethash key *pledge-verdicts*))
        (when found (return-from pledge-failure hit)))
      (let* ((facts (funcall pledge-fn txid vout (1+ snapshot)))
             (created (getf facts :created)) (value (getf facts :value-sats)) (spend (getf facts :spend))
             (verdict (cond ((null facts) "pledge transaction not found")
                            ((null value) "pledge output does not exist")
                            ((null created) "pledge is unconfirmed")
                            ((> created snapshot) (format nil "pledge confirmed at ~a, after the snapshot ~a" created snapshot))
                            ((< value sats) (format nil "pledge holds ~a sats, less than the ~a declared" value sats))
                            ((eq spend :unspent) nil)
                            ((and (consp spend) (> (second spend) snapshot)) nil)
                            (t (format nil "pledge spent, unconfirmed or unknown at the snapshot ~a" snapshot)))))
        (when (and tip (>= tip (+ snapshot 6)))
          (bt:with-lock-held (*pledge-verdicts-lock*) (setf (gethash key *pledge-verdicts*) verdict)))
        verdict))))

(defun split-armers (armers floor-sats pledge-fn &key tip confiscated-at)
  "The DEP-03 cut over ARMERS (armers-of entries): (values participants excluded snapshot),
   participants sorted by key, EXCLUDED ((entry . reason) ...).  Once the confiscation has
   confirmed in block CONFISCATED-AT, an arm above it does not count (DEP-03 \"When the set
   is final\"): it neither moves E nor joins."
  (let* ((armers (sort (remove-if (lambda (a) (and confiscated-at (> (fifth a) confiscated-at))) (copy-list armers))   ; REMOVE may share its tail, and SORT relinks it
                       #'bytes< :key #'first))
         (snapshot (reduce #'max armers :key #'fifth :initial-value 0))
         (in '()) (out '()))
    (dolist (a armers)
      (let ((why (if (fourth a) (pledge-failure pledge-fn (fourth a) snapshot floor-sats tip) "declared no replacement collateral")))
        (if why (push (cons a why) out) (push a in))))
    (values (nreverse in) (nreverse out) snapshot)))

;;; DEP-03 §Grounded arms (grounded-arms-v7): an arm counts only if its
;;; fork's DisputeEnter has grounds, an expiry ground or a proven one carried on the fork as
;;; fraud_proof (TLV 345).  The winner's fork becomes the ledger's history, so we never sign a
;;; lottery that could make a DisputeEnter without grounds canonical.  Motive is never examined:
;;; a member may arm on another's grounds by citing them.  Mirrors deposits-rust's
;;; armers::grounds_verdict; vector inspect/vectors/grounded_arms.txt.

(defun chain-outputs (node) (or (node-output-in-block node) #'fr:no-chain-view))

(defun verify-proof-here (node proof &rest args)
  "FR:VERIFY-PROOF of PROOF on NODE's own view of the chain; ARGS its :HISTORY and the rest."
  (apply #'fr:verify-proof proof
         ;; no chain view: trust our own tip for an anchor
         :height-of-block (or (node-height-of-block node) (lambda (h) (declare (ignore h)) (height node)))
         :output-in-block (chain-outputs node)
         :source-chains (source-chains-fn node)
         (if (and (eq (getf proof :type) :unhonoured-obligation) (not (getf args :records)))
             (list* :records (held-obligation-records node (getf proof :ledger-id)) args)
             args)))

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
  (let* ((id (getf proof :ledger-id))
         (hob (or (node-height-of-block node) (lambda (h) (declare (ignore h)) (height node)))))
    (handler-case
        (case (getf proof :type)
          (:unauthorized-vault-spend (vault-spend-proof-verdict node proof))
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
                   (:unhonoured-obligation
                    (verify-proof-here node proof :history (reverse (record-history (ledger-chain-record node id)))))
                   (:dispute-dereliction
                    (let ((original (getf (getf proof :evidence) :original-proof)))
                      (if original
                          (fr:verify-dispute-dereliction proof (reverse (record-history rec)) hob :output-in-block (chain-outputs node) :source-chains (source-chains-fn node)
                                                         :defrauded-updates (updates-of-ledger node (getf original :ledger-id)))
                          (values nil "no original proof"))))
                   (t (verify-proof-here node proof :history (reverse (record-history rec))
                                             :prefix-ledger-fn (prefix-ledger-fn rec))))))))
      (error (e) (values nil (format nil "not judged yet: ~a" e) :unknown)))))

(defun grounds-class (enter-op enter-height governing-expiry fork-point-operator)
  "DEP-03 §Grounded arms from the DisputeEnter alone: :EXPIRY (grounded), :UNGROUNDED, or a proof to
   verify (the decoded broadcast proof).  Second value: why.  Pure, for the shared vector."
  (let ((reason (op:field enter-op :reason))
        (hash (op:field enter-op :fraud-proof-hash))
        (body (op:field enter-op :fraud-proof)))
    (cond ((dispute-ground-expiry-p reason (op:field enter-op :anchor-block-height) hash enter-height governing-expiry)
           (if (and governing-expiry (> enter-height governing-expiry))
               (values :expiry "a quorum_expired dispute entered past the quorum_expiry")
               (values :ungrounded (format nil "a quorum_expired dispute entered at ~a, not past the quorum_expiry ~a" enter-height governing-expiry))))
          ((null body) (values :ungrounded "a punitive DisputeEnter that carries no fraud_proof"))
          (t (let ((proof (ignore-errors (fr:json->broadcast (w:parse-json body)))))
               (cond ((null proof) (values :ungrounded "its fraud_proof does not parse"))
                     ((not (and hash (equalp (fr:proof-hash proof) hash)))
                      (values :ungrounded "its fraud_proof does not hash to its fraud_proof_hash"))
                     ((not (and fork-point-operator (stringp (getf proof :accused))
                                (string-equal (getf proof :accused) (bytes->hex fork-point-operator))))
                      (values :ungrounded "its proof does not accuse the operator at its fork point"))
                     (t (values proof "a proof to verify"))))))))

(defvar *supposed-grounds* '() "((entry chain-hash . verdict) ...): what ARM-GROUNDS answers of entries we cannot judge (REBUILD-VERDICT).")

(defun reads-account (node id-hex key member-p)
  "On whose allowance the ground of KEY's entry in ID-HEX's dispute has a judge read other ledgers: (values
   account sharers).  A seated member's is its own.  Arming is open to anyone (DEP-03 \"Participation is
   open\"), so one that is not seated has one when an arm of its declares a pledge worth the floor and on
   our chain, as the cut asks (PLEDGE-FAILURE, at the arm's own height): the coin's, SHARERS the keys that
   name it.  Else NIL: nothing is read.  (Only for members, cl left a non-member's arm out of the lottery
   it was in: regtest 935a73e4 and eleven others, 2026-12-16.)"
  (if member-p
      (values (list id-hex key) 1)
      (let* ((floor-sats (eligibility-floor-sats node id-hex)) (arms (%all-arms node id-hex))
             (coin (loop for (by nil nil pledge height) in arms
                         when (and pledge (equalp by key) (not (pledge-failure (node-pledge-fn node) pledge height floor-sats (height node))))
                           return (list (first pledge) (second pledge)))))
        (when coin
          (values (list id-hex coin)
                  (length (remove-duplicates (loop for (by nil nil pledge) in arms when (and pledge (equalp (list (first pledge) (second pledge)) coin)) collect by)
                                             :test #'equalp)))))))

(defparameter *lapsed-ground-seconds* 60 "How long a verdict on an entry's lapsed proof stands before it is judged again.")
(defun arm-grounds (node id-hex fork)
  "(values verdict why) for FORK's DisputeEnter (DISPUTE-ENTER-OF), VERDICT :GROUNDED, :UNGROUNDED
   or :UNKNOWN."
  (multiple-value-bind (u o) (dispute-enter-of node id-hex fork)
    (unless u (return-from arm-grounds (values :ungrounded "no DisputeEnter on its fork")))
    ;; Judged by the node the view belongs to when it holds the ledger, else by the view itself,
    ;; whose base record is the chain the relay gave (a judge that never followed the ledger).
    (let* ((judge (if (and (node-parent node) (find-record (node-parent node) id-hex)) (node-parent node) node))
           (key (up:chain-hash u))
           (hit (gethash key (node-grounds-verdicts judge))))
      (when (and hit (or (null (cddr hit)) (< (get-universal-time) (cddr hit)))) (return-from arm-grounds (values (car hit) (cadr hit))))
      (let* ((base (find-record node id-hex))
             (lvs (op:field o :last-valid-sequence))
             (l (and base (ignore-errors (ledger-at base lvs))))
             (pt (and base (record-update-at base lvs))))
        (multiple-value-bind (class why)
            (grounds-class o (up:update-block-height u) (and l (lg:ledger-quorum-expiry l)) (and pt (up:update-operator-id pt)))
          (multiple-value-bind (verdict why)
              (case class
                (:expiry (values :grounded why))
                (:ungrounded (values :ungrounded why))
                (t (multiple-value-bind (ok vwhy unknown)
                       (multiple-value-bind (account sharers)
                           (and (not (node-bus judge))
                                (reads-account node id-hex (up:update-operator-id u)
                                               (and l (member (up:x-only (up:update-operator-id u)) (lg:ledger-quorum-members l)
                                                              :key (lambda (m) (up:x-only (lg:member-pubkey m))) :test #'equalp))))
                         (call-with-view-reads judge key account (or sharers 1) (lambda () (let ((fr:*answers-through* lvs)) (with-whole-reads (verify-received-proof judge class))))))
                     (cond (ok (values :grounded "its proof verifies"))
                           (unknown (values :unknown vwhy))
                           (t (values :ungrounded (format nil "its proof does not verify: ~a" vwhy)))))))
            (if (eq verdict :unknown)
                (values (or (cdr (assoc key *supposed-grounds* :test #'equalp)) :unknown) why)
                ;; A lapsed challenge is rebutted by an answer however late, so it grounds an entry only as
                ;; long as it has none.  Kept for good, the accusation outlived the answer in our own cut.
                (progn (setf (gethash key (node-grounds-verdicts judge))
                             (list* verdict why (and (lapsed-ground-p o) (+ (get-universal-time) *lapsed-ground-seconds*))))
                       (values verdict why)))))))))

(defun lapsed-ground-p (o)
  "Whether the DisputeEnter O carries a vault spend's proof in its lapsed form."
  (let ((proof (ignore-errors (fr:json->broadcast (w:parse-json (op:field o :fraud-proof))))))
    (and proof (getf (getf proof :evidence) :challenge-update) t)))

(defun cut-by-grounds (ruleset entries)
  "DEP-03 §Grounded arms over ENTRIES ((item verdict why) ...), VERDICT :GROUNDED, :UNGROUNDED or
   :UNKNOWN: (values kept excluded), EXCLUDED ((item . reason) ...).  Every item is kept under a
   RULESET without grounded arms; under one with them, an :UNKNOWN verdict stops the cut.  Pure,
   for the shared vector."
  (if (not (lg:ruleset-rule-p ruleset :grounded-arms))
      (values (mapcar #'first entries) '())
      (let ((kept '()) (out '()))
        (loop for (item verdict why) in entries
              do (case verdict
                   (:grounded (push item kept))
                   (:ungrounded (push (cons item (format nil "no grounds: ~a" why)) out))
                   (t (fail "grounds not judged yet: ~a" why))))
        (values (nreverse kept) (nreverse out)))))

(defun shape-by-grounds (ruleset entries)
  "DEP-06 §Respectful vs punitive over ENTRIES ((reason verdict) ...): :RESPECTFUL iff every counted
   DisputeEnter is for a lapsed quorum, and at least one counts.  Under grounded arms only the
   :GROUNDED ones count (an :UNKNOWN stops it); otherwise every one.  Pure, for the shared vector."
  (let ((reasons (if (lg:ruleset-rule-p ruleset :grounded-arms)
                     (loop for (reason verdict) in entries
                           when (eq verdict :unknown) do (fail "grounds not judged yet")
                           when (eq verdict :grounded) collect reason)
                     (mapcar #'first entries))))
    (if (and reasons (every #'expiry-reason-p reasons)) :respectful :punitive)))

(defun ruleset-at-fork-point (node id-hex)
  "The ruleset in force at the dispute's fork point (its ledger state there)."
  (let ((base (find-record node id-hex)) (lvs (dispute-last-valid-seq node id-hex)))
    (and base lvs (lg:ledger-active-ruleset (ledger-at base lvs)))))

(defun grounded-armers (node id-hex armers)
  "ARMERS (armers-of entries) with grounds, under a ruleset with grounded arms: (values kept
   excluded), EXCLUDED ((entry . reason) ...).  An arm whose grounds cannot be judged yet stops
   the cut: we neither build, cosign nor judge on a guess."
  (let ((ruleset (ruleset-at-fork-point node id-hex)))
    (if (not (lg:ruleset-rule-p ruleset :grounded-arms))
        (values armers '())
        (cut-by-grounds ruleset
                        (mapcar (lambda (a)
                                  (let ((fork (find-fork node id-hex (first a))))
                                    (multiple-value-bind (verdict why) (if fork (arm-grounds node id-hex fork) (values :ungrounded "no fork"))
                                      ;; anybody can enter on a proof nobody can judge: it stops no cut
                                      (when (and fork (eq verdict :unknown) (not (member fork (member-forks node id-hex)))) (setf verdict :ungrounded))
                                      (list a verdict (if (eq verdict :unknown)
                                                          (format nil "armer ~a: ~a" (subseq (bytes->hex (first a)) 0 8) why)
                                                          why)))))
                                armers)))))

(defun disputed-members (node id-hex)
  "The keys the QuorumBegin of the disputed vault seats, as it lists them, and whether there is one."
  (let* ((base (find-record node id-hex)) (lvs (dispute-last-valid-seq node id-hex))
         (qb (and base lvs (record-latest base :quorum-begin :below (1+ lvs)))))
    (if qb (values (op:field (op:update-op qb) :quorum-members) t) (values nil nil))))

(defun member-forks (node id-hex)
  "The DISPUTE-FORKS whose entries count: under the strict lottery, only the disputed quorum's members'.
   A stranger's, its proof one nobody can judge yet, stopped every shape."
  (let ((forks (dispute-forks node id-hex)))
    (if (lg:ruleset-rule-p (ruleset-at-fork-point node id-hex) :strict-lottery)
        (multiple-value-bind (members held) (disputed-members node id-hex)
          ;; with no QuorumBegin at the fork point nobody is seated, and there is no vault
          (if held (remove-if-not (lambda (f) (member (record-fork-operator f) members :test #'equalp)) forks) forks))
        forks)))

(defun dispute-accused-keys (node id-hex)
  "DEP-03 §Lottery: the x-only keys the dispute's own grounds convict: the operator at the fork
   point, and every key the proof each counted DisputeEnter carries (TLV 345) convicts
   (FR:PROOF-ACCUSED-KEYS).  Under grounded arms only grounded DisputeEnters count.  Only this
   dispute's grounds: a key convicted on another ledger is not excluded here."
  (let* ((ruleset (ruleset-at-fork-point node id-hex))
         (base (find-record node id-hex))
         (lvs (dispute-last-valid-seq node id-hex))
         (pt (and base lvs (record-update-at base lvs)))
         (keys (and pt (list (up:x-only (up:update-operator-id pt))))))
    ;; The current dispute's DisputeEnters only (DEP-03 §The accused never win: "each DisputeEnter
    ;; counted in the current dispute"), as deposits-rust's dispute_accused_keys reads them.
    (dolist (view (remove nil (list node (counted-view node))) (remove-duplicates keys :test #'equalp))
      (dolist (fork (member-forks view id-hex))
        (multiple-value-bind (u o) (dispute-enter-of view id-hex fork)
          (when (and u (op:field o :fraud-proof)
                     (or (not (lg:ruleset-rule-p ruleset :grounded-arms))
                         (eq (ignore-errors (arm-grounds view id-hex fork)) :grounded)))
            (let ((proof (ignore-errors (fr:json->broadcast (w:parse-json (op:field o :fraud-proof))))))
              (when proof (setf keys (append (fr:proof-accused-keys proof) keys))))))))))

(defun lottery-voters (node id-hex)
  "DEP-06 §Lottery: the lottery's recovery voters and threshold, (values voters threshold).  The
   members of the governing QuorumBegin other than the operator; under strict-lottery-v8
   (provisional, docs/REVIEW.md) also without Accused(grounds), the threshold the strict majority
   of what remains (0 when nothing remains: then the lottery has only its full-set leaf).
   ADVERSARY :lottery-include-accused keeps the accused here too (the pre-v8 lottery)."
  (let* ((base (find-record node id-hex))
         (all (recovery-voters base (dispute-last-valid-seq node id-hex)))
         (strict (and (lg:ruleset-rule-p (ruleset-at-fork-point node id-hex) :strict-lottery)
                      (not (getf (node-adversary node) :lottery-include-accused)))))
    (lot:strict-voters all (and strict (dispute-accused-keys node id-hex)))))

(defun accused-cut (armers accused)
  "ARMERS (armers-of entries) without the ACCUSED x-only keys: (values kept excluded).  Pure."
  (let ((kept '()) (out '()))
    (dolist (a armers (values (nreverse kept) (nreverse out)))
      (if (member (up:x-only (first a)) accused :test #'equalp)
          (push (cons a "accused by the dispute's own grounds") out)
          (push a kept)))))

(defun lottery-armers (node id-hex)
  "The lottery's participants: (values participants excluded snapshot floor).  Once the
   confiscation has confirmed, the arms above its block do not count (DEP-03)."
  (let ((floor-sats (eligibility-floor-sats node id-hex))
        (c (confiscation-height node id-hex)))
    (multiple-value-bind (in out snapshot)
        (multiple-value-bind (grounded ungrounded) (grounded-armers node id-hex (armers-of node id-hex :until c))
          ;; DEP-03 §Lottery: a key the dispute's grounds convict never wins.  Dropped before the cut,
          ;; so the lottery is the cut of a subset of the arms, which every judge already accepts.
          ;; ADVERSARY :lottery-include-accused — a builder that keeps the accused in its lottery (the
          ;; reading every judge accepted before strict-lottery-v8; red team: a guilty majority that
          ;; confiscates into a lottery of its own).
          (multiple-value-bind (grounded accused) (if (getf (node-adversary node) :lottery-include-accused)
                                                      (values grounded '())
                                                      (accused-cut grounded (dispute-accused-keys node id-hex)))
            (multiple-value-bind (in out snapshot)
                (split-armers grounded floor-sats (node-pledge-fn node) :tip (height node) :confiscated-at c)
              (values in (append ungrounded accused out) snapshot))))
      (dolist (x out)
        (log! node "armer ~a excluded from ~a's lottery: ~a" (subseq (bytes->hex (first (car x))) 0 8) (subseq id-hex 0 8) (cdr x)))
      ;; Comparable with the reference's "lottery participants of" line: the set and E.
      (let ((line (format nil "lottery participants of ~a at snapshot ~a: [~{~a~^ ~}]; excluded: [~{~a~^ ~}]"
                          (subseq id-hex 0 16) snapshot
                          (sort (mapcar (lambda (a) (subseq (bytes->hex (first a)) 0 16)) in) #'string<)
                          (sort (mapcar (lambda (x) (subseq (bytes->hex (first (car x))) 0 16)) out) #'string<))))
        (unless (equal line (gethash (cons :participants id-hex) (node-dispute-notes node)))
          (setf (gethash (cons :participants id-hex) (node-dispute-notes node)) line)
          (log! node "~a" line)))
      (values in out snapshot floor-sats))))

(defun collateral-floor-sats (base &key (claim-fee *claim-fee-floor-sats*))
  "DEP-06: obligations x the ledger's collateral ratio, plus the claim fee."
  (let* ((l (record-ledger base))
         (obligations (floor (lg:total-obligations l) 1000))
         (ratio (if (plusp (lg:ledger-reserves-amount l)) (/ (lg:ledger-collateral-amount l) (lg:ledger-reserves-amount l)) 0)))
    (+ (ceiling (* obligations ratio)) claim-fee)))

(defun disputed-reserves (node rec)
  "The vault that holds REC's reserves on chain (LIVE-VAULT-QUORUM-BEGIN): (values reserves-struct
   txid vout sats operator33 collateral-msats feerate status skipped), FEERATE its QuorumBegin's
   reference_feerate_sat_vb (2 when none): what its confiscation pays (DEP-03).  STATUS and
   SKIPPED as LIVE-VAULT-QUORUM-BEGIN's.  What the dispute and confiscation code asks; the
   rotation code asks NAMED-RESERVES."
  (let ((memo *disputed-reserves-memo*))
    (if memo
        (values-list (cdr (or (assoc rec (car memo) :test #'eq)
                              (car (push (cons rec (multiple-value-list (%disputed-reserves node rec))) (car memo))))))
        (%disputed-reserves node rec))))

(defun chain-operator-at (rec seq)
  "Who operated REC's ledger just before SEQ: the custodian of its latest DisputeAcquire below SEQ,
   else the key its LedgerOpen names.  A vault's script holds the operator that began its quorum,
   which after a custody change is not the one that opened the ledger."
  (let ((acq (record-latest rec :dispute-acquire :below seq)) (open (record-latest rec :ledger-open)))
    (cond (acq (op:field (op:update-op acq) :new-custodian))
          (open (op:field (op:update-op open) :operator-id)))))

(defun named-reserves (node rec)
  "DISPUTED-RESERVES of the latest QuorumBegin, whether or not its rotation ever confirmed: the vault
   the ledger NAMES.  The rotation and DormancyAccept checks ask this (a rotation is built and
   judged from the vault its predecessor names, by both implementations; which vault a ledger names
   when a rotating QuorumBegin's rungs never confirm is open, P1 in docs/REPLICA-GAPS.md)."
  (%disputed-reserves node rec :resolve nil))

(defparameter *vault-walk-max* 4
  "QuorumBegins LIVE-VAULT-QUORUM-BEGIN looks back over for an unspent vault.")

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
              existed is not spent (signet B, H, J, D: \"reserves spent, but not by a confiscation we
              can rebuild\", with the real vault unspent);
   :SPENT     no vault among the newest *VAULT-WALK-MAX* is unspent: QBU is the latest, its vault
              spent (a rotation, a confiscation, or theft)."
  (let ((qbs (record-updates-of rec :quorum-begin))    ; newest first
        (acq (record-latest rec :dispute-acquire)))
    ;; Never past a custody change: its confiscation spent the vault of every QuorumBegin before it,
    ;; and the custodian's first QuorumBegin is recorded over a vault already confirmed.
    (when (and acq qbs (> (up:update-seq (first qbs)) (up:update-seq acq)))
      (setf qbs (remove-if (lambda (u) (< (up:update-seq u) (up:update-seq acq))) qbs)))
    (cond ((null qbs) (values nil nil nil))
          ((null (node-chain-fn node)) (values (first qbs) :named nil))
          (t (loop for qbu in qbs for i from 0 below *vault-walk-max*
                   for o = (op:update-op qbu)
                   when (vault-unspent-p node (vault-rung node o) (op:field o :new-outpoint-vout))
                     return (values qbu (if (zerop i) :named :never-confirmed) (subseq qbs 0 i))
                   finally (return (values (first qbs) :spent nil)))))))

(defun hold-reason (skipped txid vout)
  (format nil "holding: the rungs of QuorumBegin~p ~{~a~^, ~} never confirmed (vault ~a:~a still unspent); waiting for the recorded rotation to complete, P1 open"
          (length skipped) (mapcar #'up:update-seq skipped) (txid-hex txid) vout))

(defun confiscation-held-p (node id-hex)
  "C3 hold (docs/REPLICA-GAPS.md): while the governing QuorumBegin's rungs never confirmed
   (LIVE-VAULT-QUORUM-BEGIN :NEVER-CONFIRMED) we arm, propose, sign and broadcast no confiscation
   of ID-HEX.  Confiscating the vault that exists would pay the ledger at its fork point (which
   counts exits and dormancy outputs settled only in the rungs that never existed), with armers
   and voters of another quorum than its script's, and race the operator completing the recorded
   rotation; confiscating the vault the ledger names spends an outpoint that never existed.
   Which is right is P1.  And while our chain view is not to be trusted (CHAIN-FAULT).  A string
   saying why, or NIL."
  (let ((fault (chain-fault node))) (when fault (return-from confiscation-held-p (format nil "holding: ~a" fault))))
  (let ((rec (find-record node id-hex)))
    (when (and rec (not (record-fork-p rec)) (node-chain-fn node))
      (multiple-value-bind (r txid vout sats operator collateral feerate status skipped)
          (handler-case (disputed-reserves node rec)
            (chain-unread (c) (return-from confiscation-held-p (format nil "holding: ~a" (detail c))))
            (error () nil))
        (declare (ignore r sats operator collateral feerate))
        (and (eq status :never-confirmed) (hold-reason skipped txid vout))))))

(defun %disputed-reserves (node rec &key (resolve t))
  (let* ((latest (record-latest rec :quorum-begin)))
    (unless latest (fail "no QuorumBegin"))
    (multiple-value-bind (qbu status skipped) (if resolve (live-vault-quorum-begin node rec) (values latest :named nil))
     (let ((qb (op:update-op qbu)) (operator (chain-operator-at rec (up:update-seq qbu))))
      (multiple-value-bind (txid sats) (vault-rung node qb)
      (values (rs:build-reserves :operator operator :members (op:field qb :quorum-members)
                                 :ledger-hash (op:field qb :ledger-hash) :quorum-expiry (op:field qb :quorum-expiry)
                                 :ruleset (or (op:field qb :protocol-version) "cltv-offset-v2")
                                 :network (intern (string-upcase (node-network node)) :keyword))
              txid (op:field qb :new-outpoint-vout) sats operator (op:field qb :collateral-amount)
              (let ((f (op:field qb :reference-feerate))) (if (and f (plusp f)) f lot:+confiscation-default-feerate+))
              status skipped))))))

(defvar *vault-rungs* (make-hash-table :test #'equalp :synchronized t)
  "rung-0 txid -> (txid sats): which rung of a fee ladder confirmed (DEP-03), once seen confirmed.")

(defvar *judged-spend* nil
  "(TX . PREVOUTS) while a spend is judged: PREVOUTS ((sats . spk)...) in TX's input order, from our
   own chain read or committed by TX's own signatures (BIP341 sighashes commit every input amount).")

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
   seen the bumped rung confirm (cld4, Nov 8 soak) rebuilt G's confiscation 6076 sats off, challenged
   it, and its lapse convicted the three members that signed it."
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
                          (when (>= (or (getf info :confirmations) 0) (acquisition-min-confs node))
                            (setf (gethash (first rungs) *vault-rungs*) (list txid sats)))
                          (return (values txid sats)))
                   ;; None is unspent.  The vault was the rung that confirmed, if our chain view
                   ;; can still say which (a vault spent before it was settled was never remembered).
                   finally (return
                             (loop for txid in rungs for i from 0
                                   do (multiple-value-bind (tx confs) (and (node-tx-fn node) (ignore-errors (funcall (node-tx-fn node) txid)))
                                        (when (and tx (plusp (or confs 0)) (< vout (length (btx:tx-outputs tx))))
                                          (let ((sats (if (zerop i) recorded (btx:txout-value (elt (btx:tx-outputs tx) vout)))))
                                            (when (>= confs (acquisition-min-confs node))
                                              (setf (gethash (first rungs) *vault-rungs*) (list txid sats)))
                                            (return (values txid sats)))))
                                   finally (return (values (first rungs) recorded)))))))))

(defun confiscation-tier (reserves h)
  "The reserves tier a confiscation signs at height H: the lowest threshold whose
   CLTV has passed, never the operator's tie-breaker tier.  DEP-06 §Phase 2: a
   strict majority at Tier 0, a minority from quorum_expiry + 720, one member
   from + 4032.  Always signing Tier 0 meant a quorum short of a majority of
   armers could not confiscate even after the minority leaf opened."
  (let ((best 0))
    (loop for tier in (rs:reserves-tiers reserves) for i from 0
          when (and (not (rs:tier-tie-breaker-p tier)) (<= (rs:tier-locktime tier) h)
                    (< (rs:tier-threshold tier) (rs:tier-threshold (nth best (rs:reserves-tiers reserves)))))
            do (setf best i))
    best))

(defun outpoint-at-snapshot (node txid vout snapshot)
  "An output confirmed by SNAPSHOT and unspent through it: its sats, else NIL (pledge-fn facts)."
  (let ((facts (and (node-pledge-fn node) (funcall (node-pledge-fn node) txid vout (1+ snapshot)))))
    (and facts (getf facts :value-sats) (getf facts :created) (<= (getf facts :created) snapshot)
         (let ((spend (getf facts :spend))) (or (eq spend :unspent) (and (consp spend) (> (second spend) snapshot))))
         (getf facts :value-sats))))

(defun confirmed-output-spk (node txid vout)
  "The script of output TXID:VOUT in whichever block of our chain holds it, or NIL with none.  Signals
   while our chain cannot say: a confiscation built without it would differ from the others'."
  (multiple-value-bind (answer a spk) (funcall (chain-outputs node) txid vout nil)
    (ecase answer (:paid spk) ((:absent :no-block) nil) (:unread (chain-unread "~a:~a was not read: ~a" (txid-hex txid) vout a)))))

(defun recorded-migration-fault (node accept notice qu qb)
  "FR:MIGRATION-FAULT on our own view of the chain; signals while it cannot say.  Never a reason to leave
   the record out: the others' confiscation would differ."
  (handler-case (values (fr:migration-fault accept (up:update-ledger-id qu) notice qu qb (chain-outputs node)))
    (fr:no-verdict (c) (chain-unread "~a" c))))

(defvar *obligations-memo* (make-hash-table :test #'equalp))
(defvar *obligations-memo-lock* (bt:make-lock "obligations-memo"))

(defun confiscation-obligations (node id-hex participants snapshot)
  "Memoized for a minute per (ID-HEX, SNAPSHOT, PARTICIPANTS): a rebuild tries every shape
   and tier over the same set, and each computation can walk the chain."
  (let ((key (list (node-pubkey node) id-hex snapshot (mapcar #'first participants) (height node))))
    (multiple-value-bind (hit found) (bt:with-lock-held (*obligations-memo-lock*) (gethash key *obligations-memo*))
      (if found
          (values-list hit)
          (let ((v (multiple-value-list (%confiscation-obligations node id-hex participants snapshot))))
            (bt:with-lock-held (*obligations-memo-lock*)
              (when (> (hash-table-count *obligations-memo*) 4096) (clrhash *obligations-memo*))
              (setf (gethash key *obligations-memo*) v))
            (values-list v))))))

(defvar *fork-point-memo* (make-hash-table :test #'equal :synchronized t)
  "(id-hex seq hash) -> the ledger replayed to a dispute's fork point.  It never changes, and a
   replay of a soaked ledger (~180k updates) took seconds on every confiscation_sign request.")

(defun fork-point-ledger (base id-hex lvs)
  (let* ((at (record-update-at base lvs))
         (key (list id-hex lvs (and at (bytes->hex (up:content-hash at))))))
    (or (gethash key *fork-point-memo*)
        (let ((l (ledger-at base lvs)))
          (when (> (hash-table-count *fork-point-memo*) 256) (clrhash *fork-point-memo*))
          (setf (gethash key *fork-point-memo*) l)))))

(defun %confiscation-obligations (node id-hex participants snapshot)
  "DEP-06 §Confiscation obligations: (values swept splice-outs residue-sats) for the confiscation of
   ID-HEX.  SWEPT ((txid vout sats) ...) ascending; SPLICE-OUTS ((spk . sats) ...) ascending by
   deposit id; RESIDUE-SATS the owed entries no splice-out pays.  From the ledger at the fork
   point and the ObligationRecords on PARTICIPANTS' forks below their DisputeArmed."
  (let* ((base (or (find-record node id-hex) (fail "unknown ledger")))
         (lvs (dispute-last-valid-seq node id-hex))
         (l (if lvs (fork-point-ledger base id-hex lvs) (record-ledger base)))
         (a (lg:ledger-dormancy-accept l))
         (vault (ignore-errors (fr::offer-address-spk (lg:ledger-reserves-key l))))
         (swept '()) (outs '()) (residue 0))
    (when a
      ;; a credited migration output not yet spliced backs the ledger's own deposits.  Only what pays
      ;; the vault's script can be spent beside it: any other input would leave a confiscation nobody can sign.
      (when (and (getf a :outpoint) (equalp (confirmed-output-spk node (car (getf a :outpoint)) (cdr (getf a :outpoint))) vault))
        (let ((sats (outpoint-at-snapshot node (car (getf a :outpoint)) (cdr (getf a :outpoint)) snapshot)))
          (when sats (push (list (car (getf a :outpoint)) (cdr (getf a :outpoint)) sats) swept))))
      ;; dangling: recorded on a participant's fork, unresolved at the fork point.  A record is one
      ;; member's word, and anyone can sign its evidence: it counts as the accept and our chain bear it
      ;; out (FR:MIGRATION-FAULT), and one that fails is passed over.
      (when (and (not (getf a :resolved)) vault (equalp (getf a :spk) vault))
        (let ((seen '()))
          (dolist (p participants)
            (let ((fork (find-fork node id-hex (first p))))
              (dolist (u (and fork (reverse (dispute-fork-updates node id-hex fork :obligation-record))))
                (let ((o (ignore-errors (op:update-op u))))
                  (when (and o (< (up:update-seq u) (sixth p)))
                    (multiple-value-bind (notice qb qu to-us)
                        (ignore-errors (lg:migration-evidence l (op:field o :source-notice-update) (op:field o :source-qb-update)))
                      (when (and qb to-us
                                 (not (member (cons (op:field qb :new-outpoint-txid) (op:field qb :migration-vout)) seen :test #'equalp))
                                 (not (recorded-migration-fault node a notice qu qb)))
                        (let* ((txid (op:field qb :new-outpoint-txid)) (vout (op:field qb :migration-vout))
                               (sats (outpoint-at-snapshot node txid vout snapshot)))
                          (when sats
                            (push (cons txid vout) seen)
                            (push (list txid vout sats) swept)
                            (dolist (e (op:field qb :migration-manifest))
                              (multiple-value-bind (spk v) (lg:owed-spk-sats e)
                                (if spk
                                    (push (list* (getf e :deposit-id) spk v) outs)
                                    (incf residue (floor (getf e :amount) 1000)))))))))))))))))
    ;; DEP-06: proven-uncredited offer payments recorded on the participants' forks are owed too
    ;; (paid from the vault: the payment itself sits at the operator's offer address).
    (let ((hist nil) (paid '()))
      (dolist (p participants)
        (let ((fork (find-fork node id-hex (first p))))
          (dolist (u (and fork (reverse (dispute-fork-updates node id-hex fork :obligation-record))))
            (let ((o (ignore-errors (op:update-op u))))
              (when (and o (op:field o :uncredited-proof)
                         (< (up:update-seq u) (sixth p)))
                (unless hist (setf hist (reverse (record-history base))))   ; only when a proof needs judging
                (let* ((proof (ignore-errors (fr:json->proof (w:parse-json (bytes->ascii (op:field o :uncredited-proof))))))
                       (txid (and proof (ignore-errors (hex->bytes (fr::e proof :txid)))))
                       (vout (and proof (fr::e proof :vout))))
                  (when (and txid (not (member (cons txid vout) paid :test #'equalp))
                             (offer-proof-p proof) (string-equal (getf proof :ledger-id) id-hex)
                             (not (fr::onchain-credited-p hist (or lvs most-positive-fixnum) txid vout)))
                    (multiple-value-bind (paid-sats why unknown) (verify-proof-here node proof :history hist)
                      ;; A payment we cannot read yet is no reason to build a confiscation without
                      ;; it: the others' would differ.
                      (when unknown (fail "an obligation's payment: ~a" why))
                      (when paid-sats
                        (push (cons txid vout) paid)
                        (let ((e (fr::payment-entry proof paid-sats)))
                          (multiple-value-bind (spk v) (lg:owed-spk-sats e)
                            (if spk
                                (push (list* (getf e :deposit-id) spk v) outs)
                                (incf residue (floor (getf e :amount) 1000)))))))))))))))
    (values (sort swept (lambda (x y) (or (bytes< (first x) (first y))
                                          (and (equalp (first x) (first y)) (< (second x) (second y))))))
            ;; by deposit id; one deposit's own by value (its descriptor gives them one script)
            (mapcar #'cdr (sort outs (lambda (x y) (or (bytes< (first x) (first y))
                                                       (and (equalp (first x) (first y)) (< (cddr x) (cddr y)))))))
            residue)))

(defun build-confiscation (node id-hex &key respectful fee tier-index armers snapshot)
  "The confiscation transaction for a disputed ledger, from public state only,
   so every cosigner rebuilds the same one.  It spends the reserves through
   TIER-INDEX (default: the tier open at our height), its nLockTime that tier's
   CLTV.  Its lottery is over ARMERS, by default the DEP-03 eligibility cut
   (lottery-armers).  Returns (values tx lottery prevouts reserves tier-index rungs): TX is rung 0
   of RUNGS, the fee ladder (DEP-03 §Confiscation ladder)."
  (let* ((base (let ((r (or (find-record node id-hex) (fail "unknown ledger"))))
                 ;; what its last QuorumBegin names is the vault the dispute before already spent
                 (if (custody-acquired-p r) (fail "~a's custodian has seated no quorum: there is no vault to confiscate" (subseq id-hex 0 8)) r)))
         (armers (sort (copy-list (or armers (lottery-armers node id-hex))) #'bytes< :key #'first))
         (lvs (dispute-last-valid-seq node id-hex))
         (voters (recovery-voters base lvs))   ; the vault's members, for the fee
         (participants (loop for (pk c target) in armers collect (lot:make-participant :pubkey (up:x-only pk) :commitment c :target target)))
         (lottery (progn (when (null participants) (fail "no armer is a lottery participant"))
                         (multiple-value-bind (lvoters threshold) (lottery-voters node id-hex)
                           (lot:build-lottery participants lvoters threshold :network (intern (string-upcase (node-network node)) :keyword))))))
    (multiple-value-bind (reserves txid vout sats operator collateral-msats feerate) (disputed-reserves node base)
      (multiple-value-bind (swept splice-outs residue)
          (confiscation-obligations node id-hex armers (or snapshot (nth-value 2 (lottery-armers node id-hex))))
        (let* ((tier-index (or tier-index (confiscation-tier reserves (height node))))
               (rungs (lot:confiscation-ladder :vault (list txid vout sats) :swept swept :lottery-spk (lot:lottery-spk lottery)
                                               :anchor (dispute-anchor node id-hex)
                                               :voters (1+ (length voters)) :locktime (rs:tier-locktime (nth tier-index (rs:reserves-tiers reserves)))
                                               :respectful respectful :fee fee
                                               ;; DEP-06: the state at the dispute's fork point, never the
                                               ;; replica's tip (vector confiscation_respectful_spread.txt)
                                               :obligations-sats (floor (lg:total-obligations (if lvs (fork-point-ledger base id-hex lvs) (record-ledger base))) 1000)
                                               :residue-sats residue :splice-outs splice-outs :operator-pubkey33 operator
                                               :collateral-msats collateral-msats :feerate feerate))
               (tx (first rungs)))
          (values tx lottery (coerce (cons (cons sats (rs:reserves-spk reserves))
                                           (loop for (nil nil ss) in swept collect (cons ss (rs:reserves-spk reserves))))
                                     'vector)
                  reserves tier-index rungs))))))

(defun unsigned-tx-hex (tx)
  "An unsigned transaction as we send it to other signers: the legacy form.
   BIP-144 serializes a transaction without witness data without the segwit
   marker and flag; rust-bitcoin refuses the marker with empty witnesses, which
   is how we used to send confiscation_sign and lottery_recovery_sign requests.
   Neither the txid nor any sighash depends on the form."
  (bytes->hex (btx:serialize-tx tx :witness nil)))

(defun confiscation-sighash (tx prevouts reserves &optional (tier-index 0))
  (rot:tier-sighash tx 0 prevouts (nth tier-index (rs:reserves-leaves reserves))))

(defvar *confiscation-ladders* (make-hash-table :test #'equalp :synchronized t)
  "(node pubkey . ledger id) -> (rungs h-c): the assembled rungs of a confiscation we proposed and
   the height we first broadcast it, which its schedule counts from (DEP-03 §Confiscation ladder).")

(defun ladder-rung-due (n h-c height)
  "DEP-03: the rung a holder broadcasts while none has confirmed, min(n - 1, (tip - h_c) / 6)."
  (max 0 (min (1- n) (floor (- height h-c) 6))))

(defun bump-confiscation (node id-hex &optional landed)
  "Broadcast the rung of our assembled confiscation of ID-HEX that the schedule names (a BIP-125
   replacement of the one below), while no rung has confirmed.  Returns the rung index, or NIL.
   LANDED is the confiscation on chain (FORK-LOTTERY's), ours or another disputant's.  In a block,
   it has spent the vault and nothing is sent; with the confirmations a QuorumBegin's spend is asked
   for, our ladder is let go; a reorganisation that takes it out before that lets ours in again."
  (let ((key (cons (node-pubkey node) id-hex)))
    (destructuring-bind (&optional rungs h-c) (gethash key *confiscation-ladders*)
      (let ((deep (if (and rungs landed) (confiscation-depth node landed) 0)))
        (cond ((plusp deep)
               (when (>= deep (acquisition-min-confs node)) (remhash key *confiscation-ladders*))
               nil)
              ((and rungs (node-chain-fn node) (not (confiscation-held-p node id-hex))
                    (notany (lambda (r) (let ((info (funcall (node-chain-fn node) (btx:tx-txid r) 0)))
                                          (and info (plusp (or (getf info :confirmations) 0)))))
                            rungs))
               (let ((i (ladder-rung-due (length rungs) h-c (height node))))
                 (broadcast node (nth i rungs))
                 i)))))))

(defun confiscate (node id-hex &key respectful fee)
  "Build the confiscation's fee ladder, gather the recovery quorum's signatures on every rung over
   the relay (confiscation_sign), assemble each rung that reaches the tier's threshold, and
   broadcast the one the schedule names (DEP-03 §Confiscation ladder).  Returns (values tx
   lottery), TX rung 0."
  (let ((held (confiscation-held-p node id-hex))) (when held (fail "~a" held)))
  (need-dispute-read node id-hex :proposing t)   ; who entered and armed while we were not listening is in the lottery too
  (multiple-value-bind (view manifest) (dispute-to-confiscate node id-hex)
   (multiple-value-bind (tx lottery prevouts reserves tier-index rungs) (build-confiscation view id-hex :respectful respectful :fee fee)
    (setf fee (- (reduce #'+ prevouts :key #'car) (reduce #'+ (btx:tx-outputs tx) :key #'btx:txout-value)))
    (let* ((leaf (nth tier-index (rs:reserves-leaves reserves)))
           ;; per rung, one sighash per input (input 0 the vault, then the swept outputs, same tier)
           (hashes (mapcar (lambda (r) (loop for i below (length prevouts) collect (rot:tier-sighash r i prevouts leaf))) rungs))
           (tier (nth tier-index (rs:reserves-tiers reserves)))
           (keys (rs:tier-keys tier))
           ;; signer x-only -> per rung, a list of per-input signatures (NIL for a rung it did not sign)
           (sigs (list (cons (up:x-only (node-pubkey node))
                             (mapcar (lambda (hs) (mapcar (lambda (h) (schnorr:schnorr-sign (node-priv node) h (random-aux))) hs)) hashes))))
           (responses (send-request node id-hex "confiscation_sign"
                                    ;; The reference's field names: sighash, unsigned_tx, last_valid_sequence;
                                    ;; unsigned_rungs / rung_signatures for the ladder.
                                    (w:json-object "sighash" (bytes->hex (first (first hashes))) "respectful" (and respectful t) "fee_sats" fee
                                                   "tier_index" tier-index
                                                   "sweep_sighashes" (and (rest (first hashes)) (coerce (mapcar #'bytes->hex (rest (first hashes))) 'vector))
                                                   "unsigned_tx" (unsigned-tx-hex tx)
                                                   "unsigned_rungs" (coerce (mapcar #'unsigned-tx-hex rungs) 'vector)
                                                   ;; DEP-03 §Arm manifests: the arm set it was built from, for the voter to check
                                                   "arms" (w:manifest-json manifest)
                                                   "last_valid_sequence" (dispute-last-valid-seq view id-hex))
                                    :want (1- (rs:tier-threshold tier)) :timeout 20 :successes-only t)))
      (dolist (r responses)
        (let ((res (w:jget r "result")))
          (unless (w:jget r "success") (log! node "confiscation_sign refused: ~a" (w:jget r "error")))
          (when (and (w:jget r "success") res)
            (let* ((pk (up:x-only (hex->bytes (w:jget res "signer"))))
                   (hexes (lambda (v) (mapcar #'hex->bytes (coerce (or v #()) 'list))))
                   ;; per rung: input 0's signature then the swept inputs'.  A signer that predates
                   ;; the ladder answers rung 0 alone (signature, sweep_signatures).
                   (per-rung (let ((r0s (funcall hexes (w:jget res "rung_signatures")))
                                   (rss (coerce (or (w:jget res "rung_sweep_signatures") #()) 'list)))
                               (if r0s
                                   (loop for s0 in r0s for i from 0
                                         collect (cons s0 (funcall hexes (nth i rss))))
                                   (list (cons (hex->bytes (w:jget res "signature")) (funcall hexes (w:jget res "sweep_signatures")))))))
                   (verified (loop for ss in per-rung for hs in hashes
                                   collect (and (= (length ss) (length hs))
                                                (every (lambda (h s) (schnorr:schnorr-verify pk h s)) hs ss)
                                                ss))))
              (when (and (member pk keys :test #'equalp) (not (assoc pk sigs :test #'equalp)) (first verified))
                (push (cons pk verified) sigs))))))
      ;; Assemble the longest prefix of rungs that reach the threshold.
      (let ((assembled
              (loop for r in rungs for i from 0
                    for signers = (remove-if-not (lambda (e) (nth i (cdr e))) sigs)
                    while (>= (length signers) (rs:tier-threshold tier))
                    collect (let ((signed r))
                              (dotimes (in (length prevouts) signed)
                                (setf signed (rot:attach-tier-witness signed in reserves tier-index
                                                                      (mapcar (lambda (k) (let ((e (assoc k signers :test #'equalp)))
                                                                                            (and e (nth in (nth i (cdr e))))))
                                                                              keys))))))))
        (unless assembled
          (fail "only ~a of ~a confiscation signatures" (count-if (lambda (e) (first (cdr e))) sigs) (rs:tier-threshold tier)))
        (dolist (signed assembled)
          (dotimes (i (length prevouts))
            (unless (rot:verify-spend signed i prevouts) (fail "assembled confiscation input ~a does not verify" i))))
        ;; DEP-03 §Arm manifests: before anyone can broadcast it.
        (handler-case (dolist (signed assembled) (publish-arm-manifest node id-hex signed lottery :arms manifest))
          (error (e) (log! node "arm manifest of ~a: ~a" (subseq id-hex 0 8) e)))
        ;; DEP-03: the schedule counts from our first broadcast of this confiscation (a re-proposal
        ;; of the same ladder keeps the first one's count).
        (let* ((key (cons (node-pubkey node) id-hex))
               (prior (gethash key *confiscation-ladders*))
               (h-c (if (and prior (equalp (btx:tx-txid (first (first prior))) (btx:tx-txid (first assembled))))
                        (second prior)
                        (height node))))
          (setf (gethash key *confiscation-ladders*) (list assembled h-c))
          (broadcast node (nth (ladder-rung-due (length assembled) h-c (height node)) assembled)))
        ;; Every rung is a confiscation we hold: whichever confirms is found by its output 0.
        (dolist (signed assembled)
          (unless (find (btx:tx-txid signed) (gethash id-hex (node-signed-confiscations node)) :key (lambda (e) (btx:tx-txid (car e))) :test #'equalp)
            (push (cons signed lottery) (gethash id-hex (node-signed-confiscations node)))))
        (dolist (fork (forks-of node id-hex)) (setf (record-lottery fork) lottery (record-confiscation fork) (first assembled)))
        (values (first assembled) lottery))))))

(defun broadcast (node tx)
  (push tx (node-broadcasts node))
  (when (node-broadcast-fn node)
    (handler-case (funcall (node-broadcast-fn node) (btx:serialize-tx tx))
      (error (c) (log! node "broadcast of ~a failed: ~a" (bytes->hex (reverse (btx:tx-txid tx))) c) nil))))

;;; ---------------------------------------------------------------------------
;;; Red team: unauthorised vault spend (DEP-06 type 7, the gap docs/MISSING.md
;;; opens with).  A colluding majority of a ledger's quorum spends the reserves
;;; outpoint at Tier 0 to an address of theirs — no dispute, no rotation, no
;;; confiscation: nothing in either implementation watches for it.  This is the
;;; theft the contagion simulation models, made concrete on the devnet.

(defun build-vault-theft (node id-hex destination-address &key (tier-index 0) anchor)
  "The theft transaction: the reserves outpoint spent through TIER-INDEX (default
   Tier 0, the majority leaf, open at any height) to DESTINATION-ADDRESS.  Built
   from public state only, like build-confiscation, so every colluder rebuilds
   the same one.  Returns (values tx prevouts reserves tier-index)."
  (let* ((base (or (find-record node id-hex) (fail "unknown ledger")))
         (network (intern (string-upcase (node-network node)) :keyword)))
    (multiple-value-bind (reserves txid vout sats) (disputed-reserves node base)
      (let* ((tier (nth tier-index (rs:reserves-tiers reserves)))
             (locktime (rs:tier-locktime tier))
             (spk (multiple-value-bind (witver program)
                      (cl-consensus.encoding:segwit-decode destination-address (rs:hrp-for network))
                    (cat (octets (if (zerop witver) 0 (+ #x50 witver)) (length program)) program)))
             (prevouts (vector (cons sats (rs:reserves-spk reserves))))
             (tx (rot:build-spend :prev-txid txid :prev-vout vout :reserves-amount sats
                                  :destination-spk spk :fee-rate 1 :locktime locktime))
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
        (values tx prevouts reserves tier-index)))))

(defun vault-spend (node id-hex destination-address &key (tier-index 0) (broadcast-p t) anchor)
  "Spend a ledger's vault outside any recorded rotation or dispute: build the
   tier-0 theft, sign with our key, collect the rest of the threshold's
   signatures from our co-conspirators over the relay (theft_sign), assemble,
   and broadcast.  Returns (values tx sig-count)."
  (multiple-value-bind (tx prevouts reserves tier-index) (build-vault-theft node id-hex destination-address :tier-index tier-index :anchor anchor)
    (let* ((sighash (rot:tier-sighash tx 0 prevouts (nth tier-index (rs:reserves-leaves reserves))))
           (tier (nth tier-index (rs:reserves-tiers reserves)))
           (keys (rs:tier-keys tier))
           (ours (schnorr:schnorr-sign (node-priv node) sighash (random-aux)))
           (sigs (list (cons (up:x-only (node-pubkey node)) ours)))
           (responses (send-request node id-hex "theft_sign"
                                    (w:json-object "sighash" (bytes->hex sighash) "tier_index" tier-index
                                                   "anchor" (and anchor (bytes->hex anchor))
                                                   "unsigned_tx" (unsigned-tx-hex tx))
                                    :want (1- (rs:tier-threshold tier)) :timeout 90 :successes-only t)))
      (log! node "vault-spend: ~a of ~a theft_sign responses in time"
            (count-if (lambda (r) (w:jget r "success")) responses) (rs:tier-threshold tier))
      (dolist (r responses)
        (let ((res (w:jget r "result")))
          (when (and (w:jget r "success") res)
            (let ((pk (up:x-only (hex->bytes (w:jget res "signer")))) (sig (hex->bytes (w:jget res "signature"))))
              (when (and (member pk keys :test #'equalp) (schnorr:schnorr-verify pk sighash sig)
                         (not (assoc pk sigs :test #'equalp)))
                (push (cons pk sig) sigs))))))
      (when (< (length sigs) (rs:tier-threshold tier))
        (fail "only ~a of ~a theft signatures" (length sigs) (rs:tier-threshold tier)))
      (let* ((ordered (mapcar (lambda (k) (cdr (assoc k sigs :test #'equalp))) keys))
             (signed (rot:attach-tier-witness tx 0 reserves tier-index ordered)))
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
               (tier-index (or (w:jget params "tier_index") 0))
               (destination (arg-theft-destination node proposed)))
          (multiple-value-bind (tx prevouts reserves tier-index)
              (build-vault-theft node id destination :tier-index tier-index
                                                     :anchor (let ((a (w:jget params "anchor"))) (and a (hex->bytes a))))
            (declare (ignore tx))
            (let ((expected (rot:tier-sighash proposed 0 prevouts (nth tier-index (rs:reserves-leaves reserves)))))
              (unless (equalp expected (hex->bytes (w:jget params "sighash")))
                (fail "sighash is not for the theft we expect"))
              (log! node "ADVERSARY: signing vault theft of ~a proposed by ~a" (subseq id 0 8) (subseq (ev:event-pubkey event) 0 8))
              (respond node event t :result (w:json-object "signer" (node-pubkey-hex node)
                                                           "signature" (bytes->hex (schnorr:schnorr-sign (node-priv node) expected (random-aux))))))))
      (error (e) (log! node "refused theft_sign: ~a" e) (respond node event nil :error (princ-to-string e))))))

;;; A reference operator rotates its vault itself (deposits-rust auto_rotation): it
;;; spends the current vault at a tier, 1-in/1-out, into the reserves of the next
;;; quorum, and asks the members for the tier's script-path signature with
;;; `rotation_sign` {sighash, unsigned_tx, tier_index, ledger_hash, new_quorum_expiry}.
;;; A member rebuilds both ends from the replica it holds and signs only that.

(defun parse-splice-param (node param)
  "\"txidhex:vout\" (rotation_sign) -> (txid vout sats spk), looked up on our chain (DEP-20 §4)."
  (when param
    (let* ((colon (position #\: param)) (txid (hex->bytes (subseq param 0 colon))) (vout (parse-integer param :start (1+ colon))))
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
    (handler-case
        (let* ((qu (up:decode-update (base64-decode (or (w:jget params "quorum_begin") (fail "no quorum_begin")))))
               (o (op:decode-operation (up:update-message qu)))
               (proposed (mapcar (lambda (h) (btx:parse-tx (bw:make-reader (hex->bytes h))))
                                 (coerce (or (w:jget params "unsigned_rungs") (fail "no unsigned_rungs")) 'list)))
               (tier-index (or (w:jget params "tier_index") 0)))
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
            (check-not-deposed node view)
            ;; Member policy (REVIEW 11): an opt-out covers the rungs too, judged against the spent
            ;; vault's quorum (the replica before the QuorumBegin), never the new one: else our
            ;; signature could still carry a rotation we declined over its threshold.
            (let ((old-expiry (lg:ledger-quorum-expiry (record-ledger view))))
              (unless (rung-sign-policy-allows-p (up:update-block-height qu) old-expiry *cosign-post-expiry-establishment*)
                (fail "member policy: we do not sign the rungs of a rotation past quorum_expiry ~a" old-expiry)))
            (multiple-value-bind (cur) (named-reserves node view)
              (unless (member (node-pubkey node) (rs:reserves-members cur) :test #'equalp) (fail "not a member of the spent vault"))
              (unless (eql tier-index (rung-tier-index cur (btx:tx-locktime (first proposed)) (up:update-block-height qu)))
                (fail "tier_index is not the rungs' tier"))
              ;; DEP-06: this QuorumBegin is the only answer to a challenge of these rungs.  Final
              ;; under DEP-05 is not enough when the spent tier's floor is higher (past expiry the
              ;; lifecycle requirement drops; the vault's tier does not): signet C, 2026-11-16, was
              ;; signed by five over a QuorumBegin no judge accepts, and they were all proved.
              (multiple-value-bind (keys need) (fr:answer-cosign-need cur tier-index)
                (let ((have (fr:tier-cosignatures qu keys)))
                  ;; ADVERSARY :sign-below-floor — a member that signs the rungs anyway (red team:
                  ;; redteam/check-rotation-recorded-threshold.sh needs such a spend on chain to
                  ;; judge; DEP-05 still forbids it).
                  (when (and (< have need) (not (getf (node-adversary node) :sign-below-floor)))
                    (fail "the QuorumBegin carries ~a of the ~a cosignatures by the spent vault's tier that answer its rungs (DEP-06): signing would be a spend no judge can answer"
                          have need)))))
            (multiple-value-bind (ours prevouts cur splice)
                ;; recorded: how deep its splice-in had to be was asked before it was cosigned
                (let ((*deposit-depth* 1)) (expected-ladder node view o (up:update-block-height qu) (up:update-prev-hash qu) tier-index))
              (unless (and ours (= (length ours) (length proposed))
                           (every (lambda (a b) (equalp (btx:serialize-tx a :witness nil) (btx:serialize-tx b :witness nil))) ours proposed)
                           (equal (mapcar #'bytes->hex (mapcar #'btx:tx-txid ours)) (mapcar #'bytes->hex (fr:rotation-rungs o))))
                (fail "the rungs are not the ladder the QuorumBegin names"))
              (when (and (node-chain-fn node) (null (funcall (node-chain-fn node) (btx:txin-prev-hash (first (btx:tx-inputs (first ours))))
                                                             (btx:txin-prev-index (first (btx:tx-inputs (first ours)))))))
                (fail "vault outpoint is spent or unknown"))
              (dolist (tx ours) (check-relayable tx))
              (let ((leaf (nth tier-index (rs:reserves-leaves cur)))
                    (vault-splice (and splice (equalp (fourth splice) (rs:reserves-spk cur)))))
                (log! node "signing the ~a rungs of ~a's rotation (QuorumBegin seq ~a) at tier ~a"
                      (length ours) (subseq id 0 8) (up:update-seq qu) tier-index)
                (respond node event t
                         :result (w:json-object
                                  "signer" (node-pubkey-hex node)
                                  "signatures" (coerce (mapcar (lambda (tx) (bytes->hex (schnorr:schnorr-sign (node-priv node) (rot:tier-sighash tx 0 prevouts leaf) (random-aux)))) ours) 'vector)
                                  ;; DEP-03: a vault-script splice-in is signed through the same tier
                                  "splice_signatures" (and vault-splice
                                                           (coerce (mapcar (lambda (tx) (bytes->hex (schnorr:schnorr-sign (node-priv node) (rot:tier-sighash tx 1 prevouts leaf) (random-aux)))) ours) 'vector))))))))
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

(defun grounded-shape-respectful (node id-hex)
  "Under grounded arms (DEP-03 §Grounded arms): :RESPECTFUL or :PUNITIVE from the grounded
   DisputeEnters of the current dispute alone, so a DisputeEnter without grounds cannot turn a
   respectful confiscation punitive; NIL when the ruleset has no grounded arms.  Signals when a
   ground cannot be judged yet."
  (let ((ruleset (ruleset-at-fork-point node id-hex)))
    (when (lg:ruleset-rule-p ruleset :grounded-arms)
      (shape-by-grounds ruleset
                        (loop for view in (remove nil (list node (counted-view node)))
                              append (loop for f in (member-forks view id-hex)
                                           for (u o) = (multiple-value-list (dispute-enter-of view id-hex f))
                                           when u collect (list (op:field o :reason) (arm-grounds view id-hex f))))))))

(defun dispute-respectful-p (node id-hex)
  "Whether our dispute of ID-HEX is for a lapsed quorum (a respectful confiscation, DEP-06),
   from our own fork's DisputeEnter: never from a proposer.  Under grounded arms, from the
   grounded DisputeEnters (GROUNDED-SHAPE-RESPECTFUL)."
  (let ((g (grounded-shape-respectful node id-hex)))
    (when g (return-from dispute-respectful-p (eq g :respectful))))
  (let ((fork (find-fork node id-hex (node-pubkey node))))
    (and fork (multiple-value-bind (enter enter-op) (dispute-enter-of node id-hex fork)
                (and enter (expiry-reason-p (op:field enter-op :reason)))))))

(defun unsigned-bytes (tx) (btx:serialize-tx tx :witness nil))

(defun confiscation-match (node id-hex tx &key (respectful (dispute-respectful-p node id-hex)))
  "TX is a confiscation of ID-HEX as the pinned builder makes it (DEP-03): every byte of our
   own rebuild at TX's tier, the shape our dispute's reason dictates, and the rule's fee.  The
   lottery output may pay a lottery over another subset of the armers (a proposer that saw a
   different set of late arms, DEP-03); nothing else may differ.  Returns :ours (our cut),
   :subset, or NIL; second value the lottery it pays."
  (let* ((reserves (ignore-errors (disputed-reserves node (find-record node id-hex))))
         (ti (and reserves (position (btx:tx-locktime tx) (rs:reserves-tiers reserves) :key #'rs:tier-locktime))))
    (when (and ti (not (rs:tier-tie-breaker-p (nth ti (rs:reserves-tiers reserves)))) (btx:tx-outputs tx))
      (let ((ours (ignore-errors (multiple-value-list
                                  (build-confiscation node id-hex :respectful respectful :tier-index ti)))))
        (when ours
          (destructuring-bind (built lottery prevouts reserves tier rungs &rest _) ours
            (declare (ignore built prevouts reserves tier _))
            ;; DEP-03 §Confiscation ladder: any rung of the rebuild
            (cond ((find (unsigned-bytes tx) rungs :key #'unsigned-bytes :test #'equalp) (values :ours lottery))
                  (t (let* ((l (ignore-errors (lottery-paid-by node id-hex (btx:txout-script (first (btx:tx-outputs tx))))))
                            ;; DEP-03 §Grounded arms: a lottery over an arm without grounds is no subset of the cut
                            (grounded (and l (ignore-errors (mapcar (lambda (a) (up:x-only (first a)))
                                                                    (grounded-armers node id-hex (armers-of node id-hex)))))))
                       (when (and l (every (lambda (p) (member (lot:participant-pubkey p) grounded :test #'equalp))
                                           (lot:lottery-participants l))
                                  ;; DEP-03 §The accused never win (strict-lottery-v8)
                                  (let ((rs (ruleset-at-fork-point node id-hex)))
                                    (lg:lottery-admissible-p rs (mapcar #'lot:participant-pubkey (lot:lottery-participants l))
                                                             (and (lg:ruleset-rule-p rs :strict-lottery) (dispute-accused-keys node id-hex)))))
                         (loop for built in rungs
                               for swapped = (btx:make-tx :version (btx:tx-version built) :locktime (btx:tx-locktime built) :segwit-p t
                                                          :inputs (btx:tx-inputs built)
                                                          :outputs (cons (btx:make-txout :value (btx:txout-value (first (btx:tx-outputs built)))
                                                                                         :script (lot:lottery-spk l))
                                                                         (rest (btx:tx-outputs built)))
                                                          :witnesses (list nil))
                               when (equalp (unsigned-bytes swapped) (unsigned-bytes tx))
                                 do (return (values :subset l)))))))))))))

;;; DEP-06 "Authorised confiscation": a vault spend is a confiscation iff it is byte-identical to
;;; the one the rules build from public state (the ledger's history, the public DisputeArmed
;;; events, the eligibility cut as of the spend's block, the obligations, the fee rule), its
;;; lottery over a set the cut yields for some subset of the arms.  Never "one we know of": a
;;; member that missed the dispute rebuilds it from the relay like anyone else.

(defun judged-updates (updates)
  "UPDATES without those whose signatures do not verify.  A judge reads nothing else, whoever
   handed it the set (a relay read, a peer's challenge answers, a caller yet to be written): an
   update naming an honest key as its signer under a junk signature convicted that key's owner."
  (if (every #'authentic-memo-p updates) updates (remove-if-not #'authentic-memo-p updates)))

(defun dispute-view (node id-hex updates &key confiscated-at every-enter)
  "A scratch node holding ID-HEX's ledger and its dispute forks as UPDATES (the relay's, every
   operator's) give them: its own chain (every custodian's part of it, CUSTODY-OF), and for each
   member that entered a dispute of the operator in force, the base to its DisputeEnter's fork point then its own updates.  It shares NODE's
   chain functions, so the eligibility cut and obligations are judged on the same chain.
   Linear in UPDATES: the chain is walked by a sequence table (a search of every operator update
   per link was quadratic, 38% of a soaked node's CPU), and when our own replica holds the same
   chain its state is taken from a checkpoint instead of replayed."
  (let* ((updates (judged-updates updates))
         (sorted (sort (copy-list updates) #'< :key #'up:update-seq))
         (open (or (find-if (lambda (u) (and (zerop (up:update-seq u)) (fr:update-opens-ledger-p u (hex->bytes id-hex)))) sorted)
                   (fail "no LedgerOpen for ~a" (subseq id-hex 0 8))))
         (custody (custody-of updates))
         (chain-updates (remove-if-not (lambda (u) (custody-on-chain-p custody u)) sorted))
         (by-operator (make-hash-table :test #'equalp))   ; disputant -> its updates, ascending
         (base nil))
    ;; Past a custody change, a disputant's updates of an earlier dispute (below the acquire, or
    ;; chained from a DisputeEnter below it) are no part of this one; DISPUTE-SCOPE has dropped them.
    (dolist (u (reverse sorted))
      (when (and (custody-disputant-p custody u) (or (not (custody-changed-p custody)) (> (up:update-seq u) (custody-start custody))))
        (push u (gethash (up:update-operator-id u) by-operator))))
    ;; The operator's chain by its hash links, from LedgerOpen until it forks (an equivocation):
    ;; every dispute forks before its fault, so that prefix is the one the forks share.
    (let ((at-seq (make-hash-table)) (chain (list open))
          (ours (let ((r (find-record node id-hex))) (and r (not (record-fork-p r)) r))))
      (dolist (u chain-updates) (push u (gethash (up:update-seq u) at-seq)))
      (loop for tip = (first chain)
            ;; TIP's chain hash, without hashing when our replica holds the same update (the
            ;; operator's signature commits to its content): our next update's previous_hash
            for link = (let* ((mine (and ours (record-update-at ours (up:update-seq tip))))
                              (after (and mine (equalp (up:update-operator-sig mine) (up:update-operator-sig tip))
                                          (record-update-at ours (1+ (up:update-seq tip))))))
                         (if after (up:update-prev-hash after) (up:chain-hash tip)))
            for next = (remove-duplicates (remove-if-not (lambda (u) (equalp (up:update-prev-hash u) link))
                                                         (gethash (1+ (up:update-seq tip)) at-seq))
                                          :test #'equalp :key #'up:chain-hash)
            while (= (length next) 1)
            do (push (first next) chain))
      ;; DEP-06 §Authorised confiscation: the base ends at the dispute's last fork point.  An
      ;; operator chain that carries on past it carries the fault itself (a colluding majority's
      ;; invalid credit), and replaying that refused (OVER-OBLIGATION), so the rebuild silently
      ;; failed and a judge challenged an honest rung (soak, 6056fb38 rung 1, Nov 4).
      ;; A seated member's entry names the fork point; a stranger's, only when no member entered.
      (let* ((entries (loop for op being the hash-keys of by-operator using (hash-value mine)
                            for e = (find :dispute-enter mine :key #'%op-type)
                            when (and op e) collect e))
             (lvs-of (lambda (e) (op:field (op:update-op e) :last-valid-sequence)))
             (deciding (or (remove-if-not (lambda (e) (custody-seated-p custody updates e (funcall lvs-of e))) entries) entries)))
        (when deciding
          (let* ((last-fork (reduce #'max deciding :key lvs-of))
                 ;; The chain is the one the dispute forked from: back by hash links from the
                 ;; update the entries at the last fork point chain to.  Walking forward from the
                 ;; LedgerOpen stopped at the first sequence with two updates, so the accused
                 ;; voided an honest confiscation after the fact by signing a second update below
                 ;; the fork point (vector confiscation_sibling.txt).  With no entry naming a
                 ;; chain update, or entries naming different ones, the forward walk stands.
                 (named (remove-duplicates
                         (loop for e in deciding
                               for at = (and (= (funcall lvs-of e) last-fork)
                                             (find (up:update-prev-hash e) (gethash last-fork at-seq) :test #'equalp :key #'up:chain-hash))
                               when at collect at)
                         :test #'equalp :key #'up:chain-hash))
                 (back (and (= (length named) 1)
                            (loop with tip = (first named) with out = (list (first named))
                                  until (zerop (up:update-seq tip))
                                  do (let ((prev (find (up:update-prev-hash tip) (gethash (1- (up:update-seq tip)) at-seq)
                                                       :test #'equalp :key #'up:chain-hash)))
                                       (unless prev (return nil))
                                       (setf tip prev) (push prev out))
                                  finally (return (and (equalp (up:chain-hash tip) (up:chain-hash open)) (reverse out)))))))
            ;; DEP-06 §Authorised confiscation: the base ends at the dispute's last fork point.  An
            ;; operator chain that carries on past it carries the fault itself (a colluding majority's
            ;; invalid credit), and replaying that refused (OVER-OBLIGATION), so the rebuild silently
            ;; failed and a judge challenged an honest rung (soak, 6056fb38 rung 1, Nov 4).
            (setf chain (or back (member-if (lambda (u) (<= (up:update-seq u) last-fork)) chain) (last chain))))))
      (setf base chain))                                  ; newest first
    (let* ((s (%make-node :pubkey (let ((k (make-array 33 :element-type '(unsigned-byte 8))))
                                    (setf (aref k 0) 2) (loop for i from 1 below 33 do (setf (aref k i) (random 256))) k)
                          :network (node-network node) :height-fn (node-height-fn node) :chain-fn (node-chain-fn node)
                          :pledge-fn (node-pledge-fn node) :spender-fn (node-spender-fn node) :feerate-fn (node-feerate-fn node)
                          :tx-confs-fn (node-tx-confs-fn node) :tx-fn (node-tx-fn node) :tx-height-fn (node-tx-height-fn node)
                          :height-of-block (node-height-of-block node) :output-in-block (node-output-in-block node) :block-hash-fn (node-block-hash-fn node)
                          :parent node))
           (top (first base))
           (ours (find-record node id-hex))
           (same (and ours (not (record-fork-p ours))
                      (let ((u (record-update-at ours (up:update-seq top))))
                        (and u (equalp (up:chain-hash u) (up:chain-hash top))))))
           (brec (if same
                     (make-view ours (up:update-seq top))   ; the same chain: shared, state from a checkpoint
                     (index-record (make-record :id-hex id-hex :ledger (lg:replay (reverse base)) :history base)))))
      (setf (gethash id-hex (node-ledgers s)) brec)
      (loop for op being the hash-keys of by-operator using (hash-value mine)
              do (let ((enter (find :dispute-enter mine :key #'%op-type)))
                   (when enter
                     (let* ((lvs (op:field (op:update-op enter) :last-valid-sequence))
                            ;; A member whose node was behind entered below the sequence it named: its fork
                            ;; starts where its entry chains to.  Counting only what is past the
                            ;; sequence named lost the entry, and its arm with it, where deposits-rust
                            ;; counts both (regtest b19e890e: the confiscation it built, 2026-12-16).
                            (from (min lvs (up:update-seq top) (1- (up:update-seq enter))))
                            (fork (make-view brec from :fork-p t :fork-operator op :ledger (lg:make-ledger))))
                       (dolist (u mine)                     ; ascending
                         (when (or (eq u enter) (> (up:update-seq u) lvs)) (record-push fork u)))
                       (setf (gethash (fork-key id-hex op) (node-ledgers s)) fork)))))
      (when confiscated-at (setf (gethash id-hex (node-confiscation-heights s)) confiscated-at))
      (when every-enter (setf (gethash :every-enter (node-dispute-notes s)) t))
      s)))

(defun view-respectful-p (view id-hex)
  "DEP-06: a confiscation is respectful iff every DisputeEnter of the dispute is for a lapsed
   quorum; any punitive ground makes it punitive.  Under grounded arms, every grounded one."
  (let ((g (grounded-shape-respectful view id-hex)))
    (when g (return-from view-respectful-p (eq g :respectful))))
  (let ((reasons (loop for v in (remove nil (list view (counted-view view)))
                       append (loop for f in (member-forks v id-hex)
                                    for (u o) = (multiple-value-list (dispute-enter-of v id-hex f))
                                    when u collect (op:field o :reason)))))
    (and reasons (every #'expiry-reason-p reasons))))

(defun rebuild-matches-p (view id-hex tx &key manifest)
  "TX is byte for byte a confiscation VIEW builds: at TX's tier (a confiscation tier, never the
   tie-breaker), in the dispute's shape, its lottery over the cut of some subset of the arms
   counted as of the confiscation's block, with that subset's snapshot for the obligations (as a
   proposer that saw only those arms builds it).  MANIFEST (DEP-06 §Arm manifests, a list of
   (pubkey33 seq &optional digest)), VIEW the NAMED-VIEW of it: exactly the arms it names, valid as of the confiscation's block, and no other
   set.  Mirrors deposits-rust's rebuild_matching."
  (let* ((reserves (disputed-reserves view (find-record view id-hex)))
         (tiers (rs:reserves-tiers reserves))
         (ti (position (btx:tx-locktime tx) tiers :key #'rs:tier-locktime))
         (c (confiscation-height view id-hex))
         (named (and manifest (manifest-arms (%all-arms view id-hex) manifest 1 -1 (or c most-positive-fixnum))))
         (all (sort (copy-list (grounded-armers view id-hex (if manifest named (armers-of view id-hex :until c))))
                    #'bytes< :key #'first))
         (floor-sats (eligibility-floor-sats view id-hex))
         (respectful (view-respectful-p view id-hex))
         ;; DEP-03 §The accused never win, under strict-lottery-v8 (the fork point's ruleset, as
         ;; grounded arms): a lottery with a key the dispute's grounds convict is no confiscation.
         ;; Earlier rulesets still accept it (the cut of a subset of the arms).
         (ruleset (ruleset-at-fork-point view id-hex))
         (accused (and (lg:ruleset-rule-p ruleset :strict-lottery) (dispute-accused-keys view id-hex)))
         (want (unsigned-bytes tx))
         (tried '()))
    (when (and ti (not (rs:tier-tie-breaker-p (nth ti tiers))) all
               (if manifest (= (length all) (length manifest)) (<= (length all) 8)))
      (loop for mask from (1- (ash 1 (length all))) downto (if manifest (1- (ash 1 (length all))) 1)
            for arms = (loop for a in all for i from 0 when (logbitp i mask) collect a)
            thereis (multiple-value-bind (in out snapshot) (split-armers arms floor-sats (node-pledge-fn view) :tip (height view))
                      (declare (ignore out))
                      (let ((key (mapcar #'first in)))
                        (when (and in (not (member key tried :test #'equalp))
                                   (lg:lottery-admissible-p ruleset (mapcar (lambda (a) (up:x-only (first a))) in) accused))
                          (push key tried)
                          (let ((rungs (handler-case (nth-value 5 (build-confiscation view id-hex :tier-index ti :respectful respectful
                                                                                                  :armers in :snapshot snapshot))
                                         (chain-unread (c) (error c))
                                         (error () nil))))
                            ;; DEP-06: byte-identical to any rung of the ladder (DEP-03 §Confiscation ladder)
                            (find want rungs :key #'unsigned-bytes :test #'equalp)))))))))

(defun some-verdict (judge views)
  "T when JUDGE says T of some of VIEWS, else :UNKNOWN when it says that of one, else NIL."
  (let ((unknown nil))
    (dolist (v views unknown)
      (case (funcall judge v) ((nil)) (:unknown (setf unknown :unknown)) (t (return t))))))

(defun read-confiscation-p (node id-hex tx updates closes)
  "Some reading of the dispute UPDATES hold (DISPUTE-READINGS) as of the block CLOSES rebuilds TX: as REBUILD-VERDICT."
  (some-verdict (lambda (r)
                  (let ((view (ignore-errors (reading-view node id-hex r :closes closes :counted nil))))
                    (and view (forks-of view id-hex) (rebuild-verdict view id-hex tx))))
                (ignore-errors (dispute-readings updates :closes closes :tip (or closes (height node)) :held (%held-chain node id-hex)))))

(defvar *rebuilt-confiscations* (make-hash-table :test #'equalp) "spend txid -> verdict, once judged")
(defvar *rebuilt-confiscations-lock* (bt:make-lock "rebuilt-confiscations"))

(defvar *rebuilt-misses* (make-hash-table :test #'equalp :synchronized t)
  "txid -> (update-count dispute-update-count universal-time): a rebuild that did not match, what
   it was built from, and when.")
(defparameter *rebuilt-miss-seconds* 60
  "A rebuild that missed is not tried again (nor the ledger fetched from the relay again) for this long.")

(defun unjudged-entries (view id-hex)
  "The members' DisputeEnters VIEW counts whose grounds cannot be judged yet, ((chain-hash punitive-p
   accused-keys) ...)."
  (when (lg:ruleset-rule-p (ruleset-at-fork-point view id-hex) :grounded-arms)
    (remove-duplicates (loop for v in (remove nil (list view (counted-view view)))
                             append (loop for f in (member-forks v id-hex)
                                          for (u o) = (multiple-value-list (dispute-enter-of v id-hex f))
                                          when (and u (eq (arm-grounds v id-hex f) :unknown))
                                            collect (list (up:chain-hash u) (not (expiry-reason-p (op:field o :reason)))
                                                          (fr:proof-accused-keys (fr:json->broadcast (w:parse-json (op:field o :fraud-proof)))))))
                       :key #'first :test #'equalp)))

(defun unjudged-strangers (view id-hex)
  "((chain-hash . key) ...) of the DisputeEnters, by keys that are no members, whose grounds cannot be judged
   yet.  They give no shape and accuse nobody, but honest signers may have drawn among their arms."
  (let ((members (member-forks view id-hex)))
    (loop for f in (dispute-forks view id-hex)
          for u = (and (not (member f members)) (dispute-enter-of view id-hex f))
          when (and u (eq (arm-grounds view id-hex f) :unknown)) collect (cons (up:chain-hash u) (up:update-operator-id u)))))

(defun supposed-outcomes (entries members barred)
  "What ENTRIES (UNJUDGED-ENTRIES) can come to, as lists of (chain-hash . verdict), one for each outcome
   that differs: the shape, and which of MEMBERS (x-only) they accuse.  Never one per way of judging
   them, which grows with the entries signed: at most 2 x 2^members, 256 for the largest quorum.  In
   each, every entry that adds nothing to the outcome is good, so every arm that can count does.  One
   that accuses a key of BARRED (whom the lottery draws among) is bad in all.  Pure."
  (let* ((mask (lambda (e) (loop for m in members for i from 0 when (member m (third e) :test #'equalp) sum (ash 1 i))))
         (open (loop for e in entries unless (intersection barred (third e) :test #'equalp) collect (list (first e) (if (second e) 1 0) (funcall mask e))))
         (outcomes (list (cons 0 0))))
    (loop for (nil p a) in open
          do (dolist (o outcomes) (pushnew (cons (logior p (car o)) (logior a (cdr o))) outcomes :test #'equal)))
    (setf outcomes (sort outcomes (lambda (x y) (or (< (car x) (car y)) (and (= (car x) (car y)) (< (cdr x) (cdr y)))))))
    (loop for (shape . accused) in outcomes
          collect (loop for (key) in entries for e = (find key open :key #'first :test #'equalp)
                        collect (cons key (if (and e (<= (second e) shape) (zerop (logandc2 (third e) accused))) :grounded :ungrounded))))))

(defun read-rebuild (view id-hex tx manifest)
  "REBUILD-MATCHES-P: T, NIL, or :UNKNOWN where the chain did not answer."
  (handler-case (and (rebuild-matches-p view id-hex tx :manifest manifest) t)
    (chain-unread () :unknown)
    (error () nil)))

(defvar *judged-outcomes* (make-hash-table :test #'equalp :synchronized t)
  "(spend manifest height forks unjudged-grounds) -> what trying every outcome of those grounds came to.
   Up to 256 rebuilds, which every asker did again.  Past six deep a spend's height changes nothing.")

(defun try-outcomes (view id-hex tx manifest entries strangers)
  "Whether some outcome of ENTRIES, with every ground of STRANGERS good, rebuilds TX: :UNKNOWN or NIL, and
   whether the chain did not answer in one."
  (let* ((strict (lg:ruleset-rule-p (ruleset-at-fork-point view id-hex) :strict-lottery))
         (members (and strict (mapcar #'up:x-only (disputed-members view id-hex))))
         (armers (and strict (mapcar (lambda (a) (up:x-only (first a))) (or manifest (armers-of view id-hex))))))
    (loop for barred in (remove-duplicates (if manifest (list armers) (list '() (set-difference armers members :test #'equalp))) :test #'equal)
          do (dolist (outcome (supposed-outcomes entries members barred))
               (let ((read (let ((*supposed-grounds* (append strangers outcome))) (read-rebuild view id-hex tx manifest))))
                 (when read (return-from try-outcomes (values :unknown (eq read :unknown)))))))))

(defvar *outcome-jobs* '() "((evidence . thunk) ...), the one being judged first.  Under *OUTCOME-JOBS-LOCK*, as *OUTCOME-JUDGE*.")
(defvar *outcome-jobs-lock* (bt:make-lock "outcome-jobs"))
(defvar *outcome-judge* nil "The thread at work on *OUTCOME-JOBS*, or NIL: it ends when none is left.")

(defun judge-outcomes (evidence thunk)
  "Have THUNK (TRY-OUTCOMES' values) answer for EVIDENCE in *JUDGED-OUTCOMES*, on a thread of its own:
   up to 256 rebuilds belong neither in the vault watch nor on the worker, and until they are done no
   verdict is a true answer.  Past 64 waiting, or after a failure, the next who asks starts it again."
  (bt:with-lock-held (*outcome-jobs-lock*)
    (unless (or (assoc evidence *outcome-jobs* :test #'equalp) (>= (length *outcome-jobs*) 64))
      (setf *outcome-jobs* (append *outcome-jobs* (list (cons evidence thunk))))
      (unless *outcome-judge*
        (setf *outcome-judge* (bt:make-thread #'outcome-judge :name "cld-outcomes"))))))

(defun outcome-judge ()
  (loop for job = (bt:with-lock-held (*outcome-jobs-lock*)
                    (or (first *outcome-jobs*) (setf *outcome-judge* nil)))
        while job
        do (unwind-protect
                (ignore-errors
                 (multiple-value-bind (verdict unread) (funcall (cdr job))
                   (unless unread   ; what the chain did not say is asked again
                     (when (> (hash-table-count *judged-outcomes*) 4096) (clrhash *judged-outcomes*))
                     (setf (gethash (car job) *judged-outcomes*) verdict))))
             (bt:with-lock-held (*outcome-jobs-lock*) (setf *outcome-jobs* (remove job *outcome-jobs*))))))

(defvar *asking* :watch
  "Who asks REBUILT-CONFISCATION-P: the vault watch before its challenge lapsed, :LAPSE at the lapse, or
   :PROOF for a proof received.  Each is answered on what was published when it first asked.")
(defvar *open-questions* (make-hash-table :test #'equalp :synchronized t)
  "(asker txid) -> (last-asked updates manifests): the questions without a verdict while the outcomes of their
   grounds are tried, and what was published when they were first asked.  One not asked for ten minutes was
   given up, and whoever asks it next asks anew.")
(defvar *outcomes-tried* t "Whether REBUILD-VERDICT has outcomes tried that are not.")
(defvar *outcomes-pending* nil "Set by REBUILD-VERDICT when its answer waits for outcomes to be tried.")

(defun rebuild-verdict (view id-hex tx &key manifest)
  "READ-REBUILD, and :UNKNOWN too when it turns on grounds we cannot judge yet: TX is the confiscation
   if they turn out one way and not the other (DEP-03 §Grounded arms: a judge of a confiscation then
   reaches no verdict).  A spend no way of judging them rebuilds is NIL, once JUDGE-OUTCOMES has tried
   them, whatever was entered: no number of entries keeps a theft from being proven."
  (or (read-rebuild view id-hex tx manifest)
      (let ((entries (ignore-errors (unjudged-entries view id-hex)))
            (strangers (ignore-errors (unjudged-strangers view id-hex))))
        ;; Without a manifest no dispute of more than eight arms is rebuilt (DEP-03 §Arm manifests), so
        ;; past eight strangers' there is nothing to try.
        (when (and (or entries strangers)
                   (or manifest
                       (<= (count-if (lambda (a) (find (first a) strangers :key #'cdr :test #'equalp))
                                     (ignore-errors (armers-of view id-hex :until (confiscation-height view id-hex))))
                           8)))
          (setf strangers (mapcar (lambda (k) (cons (car k) :grounded)) strangers))
          (let* ((c (confiscation-height view id-hex)) (h (height view))
                 (evidence (list (btx:tx-txid tx) manifest (if c (min h (+ c 6)) h)
                                 (sort (mapcar (lambda (f) (up:chain-hash (tip f))) (forks-of view id-hex)) #'bytes<)
                                 (mapcar #'first entries) (mapcar #'first strangers))))
            (multiple-value-bind (known found) (gethash evidence *judged-outcomes*)
              (when found (return-from rebuild-verdict known)))
            (setf *outcomes-pending* t)
            (when *outcomes-tried*
              (judge-outcomes evidence (let ((spend *judged-spend*))
                                         (lambda () (let ((*judged-spend* spend)) (try-outcomes view id-hex tx manifest entries strangers))))))
            :unknown)))))

(define-condition ground-not-judged (error) ()
  (:report "no verdict: whether the spend is the confiscation turns on a ground not judged yet"))

(defun without-enters-above (updates closes)
  "UPDATES without the DisputeEnters signed above CLOSES, the block the dispute's confiscation confirmed in
   (all of them when NIL).  DEP-03 §When the set is final: such an entry takes no part, and its author takes
   part through its latest one at or below the block.  As deposits-rust's without_enters_above."
  (if closes
      (remove-if (lambda (u) (and (eq (%op-type u) :dispute-enter) (> (up:update-block-height u) closes))) updates)
      updates))

(defun rebuilds-p (node id-hex tx updates spend-height)
  "TX rebuilds from UPDATES, as UPDATES-OF-SPENT-VAULT leaves them, with no manifest (T, NIL or
   :UNKNOWN, as REBUILD-VERDICT).
   Each reading of the current dispute (DISPUTE-READINGS).  A confiscation built before DEP-03 \"The
   dispute\", over every DisputeEnter a disputant ever made, is excused too: that reading only ever
   excuses more, never convicts more, so it holds under every ruleset (DEP-18).
   Neither counts an entry signed above the spend's block: one a member signed 15 blocks after, at the
   sequence of the entry its arm stands on, took that entry's place and the arm with it, and the honest
   confiscation was not excused (regtest c5d4449f; vector confiscation_entered_after.txt)."
  (let* ((updates (without-enters-above updates spend-height)) (latest (read-confiscation-p node id-hex tx updates spend-height)))
    (if (eq latest t)
        t
        ;; no confiscation of a ledger that had changed hands was built under that reading
        (or (and (/= (length (dispute-scope updates)) (length updates)) (not (custody-changed-p (custody-of updates)))
                 (let* ((every (lowest-reading (custody-of updates) updates updates))
                        (view (and every (ignore-errors (reading-view node id-hex every :closes spend-height :every-enter t :counted nil)))))
                   (and view (forks-of view id-hex) (rebuild-verdict view id-hex tx))))
            latest))))

(defun rebuilt-confiscation-p (node id-hex tx &key spend-height updates updates-fn)
  "DEP-06: TX (a spend of ID-HEX's vault, confirmed at SPEND-HEIGHT) is the confiscation the
   rules build from public state.  UPDATES (or what UPDATES-FN returns, called only when needed)
   default to the relay's.  A match is cached by txid; a miss is remembered for
   *REBUILT-MISS-SECONDS* and then rebuilt again (arms the relay had not delivered, pledges not
   yet confirmed).  Second value :UNKNOWN when that turns on grounds we cannot judge yet."
  (let ((txid (btx:tx-txid tx)))
    (multiple-value-bind (hit found) (bt:with-lock-held (*rebuilt-confiscations-lock*) (gethash txid *rebuilt-confiscations*))
      (when found (return-from rebuilt-confiscation-p hit)))
    (let ((miss (gethash txid *rebuilt-misses*)))
      (when (and miss (< (- (get-universal-time) (third miss)) *rebuilt-miss-seconds*))
        (return-from rebuilt-confiscation-p (values nil (fourth miss)))))
    (let* ((updates (judged-updates (or updates (and updates-fn (funcall updates-fn)) (ledger-updates-from-relays node id-hex))))
           ;; A spend is judged against the operator whose vault it spends, as its dispute saw the
           ;; ledger, whatever custody change has followed (DEP-06 §Phase 4).
           (updates (updates-of-spent-vault (settled-updates updates (acquire-judge node)) tx (or spend-height (height node))))
           (disputes (count-if (lambda (u) (member (ignore-errors (op:update-type u)) '(:dispute-enter :dispute-armed :obligation-record)))
                               updates))
           (miss (gethash txid *rebuilt-misses*)))
      ;; A miss over the same updates is not final either: the rebuild also reads the chain
      ;; (pledge confirmations, the confiscation's block), so it is tried again once
      ;; *REBUILT-MISS-SECONDS* have passed (above).  Refreshing the miss here instead, on an
      ;; unchanged update count, never retried it: a judge holding the answer let its challenge
      ;; lapse into false proofs (regtest confiscation-answer, 2026-11-04).
      (declare (ignorable miss disputes))
      (labels ((judge (updates manifests *outcomes-tried*)   ; (values T/NIL/:unknown pending)
                 (let* ((*outcomes-pending* nil)
                        (named (manifest-confiscation-p node id-hex tx updates spend-height manifests))
                        (read (or (and (not (eq named t)) (rebuilds-p node id-hex tx updates spend-height)) named)))
                   (values read (and (eq read :unknown) *outcomes-pending*)))))
        ;; Trying what unjudged grounds can come to takes longer than it takes to publish another entry, so
        ;; it is tried on what was published when *ASKING* first asked: judged afresh each time, one message
        ;; a minute would have kept a theft without a verdict for good.  What came since can still excuse it.
        (let* ((question (list *asking* txid)) (now (get-universal-time))
               (open (let ((q (gethash question *open-questions*))) (and q (< (- now (first q)) 600) q)))
               (manifests (arm-manifests-of node id-hex 1 :refresh t :updates updates)))
          (multiple-value-bind (read pending) (judge updates manifests (null open))
            (let ((late (and open (eq read :unknown))))
              (when late (multiple-value-setq (read pending) (judge (second open) (third open) t)))
              (cond ((not pending) (remhash question *open-questions*))
                    (open (setf (first open) now))
                    (t (when (>= (hash-table-count *open-questions*) 64)
                         ;; the one longest not asked makes way
                         (let ((oldest nil))
                           (maphash (lambda (k q) (when (or (null oldest) (< (first q) (cdr oldest))) (setf oldest (cons k (first q))))) *open-questions*)
                           (remhash (car oldest) *open-questions*)))
                       (setf (gethash question *open-questions*) (list now updates manifests))))
              ;; Only a match is final; a miss may be a relay that has not delivered every arm yet.
              (cond ((eq read t)
                     (bt:with-lock-held (*rebuilt-confiscations-lock*) (setf (gethash txid *rebuilt-confiscations*) t))
                     (remhash txid *rebuilt-misses*))
                    ;; one judged on what was published earlier is not the next asker's
                    ((not late) (setf (gethash txid *rebuilt-misses*) (list (length updates) disputes (get-universal-time) read))))
              (values (eq read t) (and (not (eq read t)) read)))))))))

(defun manifest-confiscation-p (node id-hex tx updates spend-height manifests)
  "DEP-03 §Arm manifests: some of MANIFESTS, the published arm sets for ID-HEX's round 1, is valid as of the
   confiscation's block and rebuilds TX byte for byte in the dispute its own arms chain to among
   UPDATES, every signer's (NAMED-DISPUTE).  Never the latest arm or the latest entry of each
   armer: one signed into the window after the spend (fork updates are not cosigned) cannot unmake
   it.  Under every ruleset: this reading only ever excuses more (DEP-18).
   :UNKNOWN as REBUILD-VERDICT."
  (let ((unknown nil))
    (dolist (m manifests unknown)
      (case (some-verdict (lambda (view) (rebuild-verdict view id-hex tx :manifest m))
                          (ignore-errors (named-views node id-hex updates m :closes spend-height)))
        ((nil))
        (:unknown (setf unknown :unknown))
        (t (log! node "~a's spend ~a rebuilds from its arm manifest (~a arms)" (subseq id-hex 0 8)
                 (subseq (bytes->hex (reverse (btx:tx-txid tx))) 0 16) (length m))
           (return t))))))

;;; Who builds and who signs read the same dispute the judge will: the one the arms chain to.

(defun dispute-updates-held (node id-hex)
  "Every update we hold of ID-HEX, its chain and each fork's own, its custody settled on our chain view as
   a judge's is (SETTLED-UPDATES): a member that signs an acquisition whose claim never landed, and a
   QuorumBegin past it, took the ledger in every other member's reading, and none of them could confiscate."
  (settled-updates (append (record-history (find-record node id-hex))
                           (loop for f in (forks-of node id-hex) append (fork-own-segment f)))
                   (acquire-judge node)))

(defvar *named-views* (make-hash-table :test #'equalp :synchronized t)
  "(node pubkey id-hex manifest) -> (stamp . view): a proposer builds, and a voter checks, the same one every pass.")

(defun manifest-view (node id-hex manifest)
  "The NAMED-VIEW of MANIFEST among what we hold of ID-HEX, else among what the relays do (an arm on
   a chain our fork of its author is not on)."
  (let* ((key (list (node-pubkey node) id-hex manifest))
         (closes (dispute-closes node id-hex))
         (stamp (list (first (rebuild-miss-stamp node id-hex)) closes
                      ;; an entry may wait for an update we did not hold
                      (let ((r (%held-chain node id-hex))) (and r (lg:ledger-sequence (record-ledger r))))))
         (held (gethash key *named-views*)))
    (if (and held (equalp (car held) stamp))
        (cdr held)
        (let ((view (or (ignore-errors (named-view node id-hex (dispute-updates-held node id-hex) manifest :closes closes))
                        (named-view node id-hex (updates-of-held-vault (settled-updates (ledger-updates-from-relays node id-hex) (acquire-judge node)) (find-record node id-hex) (height node)) manifest :closes closes))))
          (setf (node-adversary view) (node-adversary node))
          (when (> (hash-table-count *named-views*) 16) (clrhash *named-views*))
          (setf (gethash key *named-views*) (cons stamp view))
          view))))

(defun cut-manifest (node id-hex)
  "The manifest of the cut we take of ID-HEX's armers (LOTTERY-ARMERS)."
  (sort (mapcar (lambda (a) (list (first a) (sixth a) (eighth a))) (lottery-armers node id-hex)) #'bytes< :key #'first))

(defun proposed-cut (node view id-hex)
  "CUT-MANIFEST of VIEW without who floods NODE's reads (FLOODER-P): builder and voters stop at different points
   of a flood, so neither counts its arm.  Its entry still gives the dispute its shape."
  (remove-if (lambda (a) (flooder-p node id-hex (first a))) (cut-manifest view id-hex)))

(defun dispute-to-confiscate (node id-hex)
  "The dispute we would confiscate now, (values view manifest): the arms our cut takes, in the
   dispute they chain to.  The cut is taken again there, since what a pledge must cover is read at
   its fork point, until it keeps every arm it names."
  (let ((why (entry-ahead node id-hex))) (when why (fail "~a" why)))
  (let ((manifest (proposed-cut node (dispute-in-force node id-hex) id-hex)) (updates (dispute-updates-held node id-hex)))
    (loop (unless manifest (fail "no armer is a lottery participant"))
          (let* ((view (manifest-view node id-hex manifest)) (cut (cut-manifest view id-hex))
                 (why (named-below-own-promise updates (gethash :reading (node-dispute-notes view)) :held (%held-chain node id-hex) :tip (height node))))
            (when why (fail "not confiscating: ~a" why))
            (when (equalp cut manifest) (return (values view manifest)))
            (setf manifest cut)))))

(defun dispute-proposed (node id-hex manifest)
  "What a voter signs a confiscation from: the view of the dispute the proposer's MANIFEST names,
   never our own view of the entries.  Signals unless every arm it names is one we hold and take,
   and every participant of our own cut is in it (leaving out an armer we count is refused).
   Refused too when it forks from anywhere but the highest entry we hold whose chain the quorum
   stands behind, or below a deposit that one who named it cosigned."
  (let ((why (entry-ahead node id-hex))) (when why (fail "~a" why)))
  (let* ((view (manifest-view node id-hex manifest)) (reading (gethash :reading (node-dispute-notes view))))
    (multiple-value-bind (ours rule) (dispute-in-force node id-hex)
      (when (and rule (reading-supported-p rule)
                 (not (and (= (reading-seq rule) (reading-seq reading)) (equalp (reading-hash rule) (reading-hash reading)))))
        (fail "the proposal forks from ~a; an entry we hold names ~a, on a chain its quorum stands behind"
              (reading-seq reading) (reading-seq rule)))
      (let ((why (outrun-hold node id-hex rule))) (when why (fail "~a" why)))
      (let ((why (named-below-own-promise (dispute-updates-held node id-hex) reading :held (%held-chain node id-hex) :tip (height node))))
        (when why (fail "~a" why)))
    (unless (= (length (cut-manifest view id-hex)) (length manifest))
      (fail "the proposal names ~a arms; ~a are participants" (length manifest) (length (cut-manifest view id-hex))))
    (dolist (a (proposed-cut node ours id-hex) view)
      (unless (find (first a) manifest :key #'first :test #'equalp)
        (fail "the proposal leaves out the armer ~a" (subseq (bytes->hex (first a)) 0 8)))))))

(defun handle-confiscation-sign (node event params)
  "A recovery-quorum member: rebuild the confiscation from public state and sign
   only a transaction byte-identical to that rebuild (FINDINGS D2: never a sighash
   the proposer computed over a transaction of its choosing)."
  (let ((id (w:event-ledger-id event)))
    (unless (find-fork node id (node-pubkey node))
      (log! node "confiscation_sign for ~a from ~a: we hold no fork, not answering" (subseq id 0 8) (subseq (ev:event-pubkey event) 0 8))
      (return-from handle-confiscation-sign nil))   ; not a disputant: not ours to answer
    (handler-case
        (let* ((proposed (progn
                           ;; ADVERSARY :hold-arm — holding our arm, we sign no confiscation either.
                           (when (getf (node-adversary node) :hold-arm) (fail "holding our arm (:hold-arm)"))
                           (let ((held (confiscation-held-p node id))) (when held (fail "~a" held)))
                           (need-dispute-read node id :age *dispute-read-age*)   ; an arm we never received is one we refuse
                           (btx:parse-tx (bw:make-reader (hex->bytes (or (w:jget params "unsigned_tx") (w:jget params "tx_hex") (fail "no unsigned_tx")))))))
               ;; DEP-03: the fee is the rule's and the shape our own dispute's reason, never the proposer's.
               (fee nil)
               ;; DEP-03 §Arm manifests: the dispute is the one the proposer's arms name, as any judge
               ;; will read it.  A proposer from before the manifest sends none: our own view of it.
               (manifest (w:manifest-arms-of (w:jget params "arms")))
               (view (if (w:jget params "arms")
                         (dispute-proposed node id (or manifest (fail "malformed arms")))
                         (progn (let ((why (entry-ahead node id))) (when why (fail "~a" why)))
                                (values (dispute-in-force node id)))))
               (respectful (if manifest (view-respectful-p view id) (dispute-respectful-p node id)))
               (match (confiscation-match view id proposed :respectful respectful))
               ;; DEP-03 §Confiscation ladder: every rung, rung 0 first (a proposer that predates the
               ;; ladder sends rung 0 alone, as unsigned_tx)
               (proposed-rungs (mapcar (lambda (h) (btx:parse-tx (bw:make-reader (hex->bytes h))))
                                       (coerce (or (w:jget params "unsigned_rungs") #()) 'list))))
          (let ((r (w:jget params "respectful")))
            (when (and r (not (eq r :false)) (not respectful)) (fail "a respectful confiscation of a punitive dispute")))
          ;; A proposal over another subset of the armers is a real confiscation (it may land, and
          ;; we must recognise it), but not ours to sign until our views of late arms converge.
          (when match
            (dolist (r (cons proposed proposed-rungs))
              (unless (find (btx:tx-txid r) (gethash id (node-seen-confiscations node)) :key #'btx:tx-txid :test #'equalp)
                (push r (gethash id (node-seen-confiscations node))))))
          (multiple-value-bind (tx lottery prevouts reserves tier-index rungs)
              ;; The proposer names its tier (the reference's `tier_index`; else the
              ;; one whose CLTV is the proposed nLockTime).  It must be open at our height.
              (let* ((reserves (disputed-reserves node (or (find-record node id) (fail "unknown ledger"))))
                     (tiers (rs:reserves-tiers reserves))
                     (ti (or (w:jget params "tier_index")
                             (position (btx:tx-locktime proposed) tiers :key #'rs:tier-locktime)
                             (fail "no tier has CLTV ~a" (btx:tx-locktime proposed)))))
                (unless (and (integerp ti) (< -1 ti (length tiers))) (fail "tier_index ~a out of range" ti))
                (when (rs:tier-tie-breaker-p (nth ti tiers)) (fail "the operator's tier is not a confiscation tier"))
                (when (> (rs:tier-locktime (nth ti tiers)) (height node))
                  (fail "tier ~a opens at ~a, we are at ~a" ti (rs:tier-locktime (nth ti tiers)) (height node)))
                (build-confiscation view id :respectful respectful :fee fee :tier-index ti))
            (unless (and (equalp (btx:tx-txid tx) (btx:tx-txid proposed)) (equalp (unsigned-bytes tx) (unsigned-bytes proposed)))
              (fail "~a confiscation is not the one we rebuild (ours: sats ~a, base seq ~a, outputs ~a)"
                    (if (eq match :subset) "a subset-lottery" "the proposed")
                    (car (aref prevouts 0)) (lg:ledger-sequence (record-ledger (find-record node id)))
                    (mapcar (lambda (o) (cons (btx:txout-value o) (subseq (bytes->hex (btx:txout-script o)) 0 12))) (btx:tx-outputs tx))))
            (when proposed-rungs
              (unless (= (length proposed-rungs) (length rungs))
                (fail "the proposal has ~a rungs; our ladder has ~a" (length proposed-rungs) (length rungs)))
              (loop for p in proposed-rungs for r in rungs for i from 0
                    unless (equalp (unsigned-bytes p) (unsigned-bytes r))
                      do (fail "rung ~a is not our rebuild's" i)))
            (let ((expected (confiscation-sighash tx prevouts reserves tier-index))
                  (leaf (nth tier-index (rs:reserves-leaves reserves))))
              (unless (equalp expected (hex->bytes (w:jget params "sighash")))
                (fail "the proposer's sighash is not our rebuild's"))
              ;; Its txid does not depend on the witness: keep it, the claim spends it.  Keep every
              ;; one we sign, too: a proposal from another proposer may be the one that lands.
              (dolist (fork (forks-of node id)) (setf (record-lottery fork) lottery (record-confiscation fork) proposed))
              (dolist (r (if proposed-rungs rungs (list proposed)))
                (unless (find (btx:tx-txid r) (gethash id (node-signed-confiscations node))
                              :key (lambda (e) (btx:tx-txid (car e))) :test #'equalp)
                  (push (cons r lottery) (gethash id (node-signed-confiscations node)))))
              (log! node "signed confiscation of ~a proposed by ~a (fee ~a sats)" (subseq id 0 8) (subseq (ev:event-pubkey event) 0 8)
                    (- (reduce #'+ prevouts :key #'car) (reduce #'+ (btx:tx-outputs tx) :key #'btx:txout-value)))
              (handler-case (dolist (r (if proposed-rungs rungs (list proposed))) (publish-arm-manifest node id r lottery :arms manifest))
                (error (e) (log! node "arm manifest of ~a: ~a" (subseq id 0 8) e)))
              (respond node event t :result (w:json-object "signer" (node-pubkey-hex node)
                                                           "signature" (bytes->hex (schnorr:schnorr-sign (node-priv node) expected (random-aux)))
                                                           ;; DEP-06: one signature per swept migration output
                                                           "sweep_signatures"
                                                           (coerce (loop for i from 1 below (length prevouts)
                                                                         collect (bytes->hex (schnorr:schnorr-sign
                                                                                              (node-priv node)
                                                                                              (rot:tier-sighash tx i prevouts (nth tier-index (rs:reserves-leaves reserves)))
                                                                                              (random-aux))))
                                                                   'vector)
                                                           ;; DEP-03 §Confiscation ladder: per rung, input 0 and the swept inputs
                                                           "rung_signatures"
                                                           (and proposed-rungs
                                                                (coerce (loop for r in rungs
                                                                              collect (bytes->hex (schnorr:schnorr-sign (node-priv node) (rot:tier-sighash r 0 prevouts leaf) (random-aux))))
                                                                        'vector))
                                                           "rung_sweep_signatures"
                                                           (and proposed-rungs (> (length prevouts) 1)
                                                                (coerce (loop for r in rungs
                                                                              collect (coerce (loop for i from 1 below (length prevouts)
                                                                                                    collect (bytes->hex (schnorr:schnorr-sign (node-priv node) (rot:tier-sighash r i prevouts leaf) (random-aux))))
                                                                                              'vector))
                                                                        'vector)))))))
      (error (e) (log! node "refused confiscation_sign: ~a" e) (respond node event nil :error (princ-to-string e))))))

(defun publish-reveal (node id-hex)
  "Our preimage, both ways it travels: the durable Kind 9106 event, and the
   reference daemon's lottery_reveal request (which it fetches from the relay
   and matches to a participant by commitment hash; no reply expected)."
  (let* ((fork (or (find-fork node id-hex (node-pubkey node)) (fail "no fork")))
         (preimage (or (record-preimage fork) (fail "not armed")))
         (sig (schnorr:schnorr-sign (node-priv node) (w:reveal-message id-hex preimage) (random-aux))))
    (note-reveal node id-hex (node-pubkey node) preimage)
    (bus:bus-publish (node-bus node) (w:request-event (node-keypair node) id-hex "lottery_reveal"
                                                      (w:json-object "ledger_id" id-hex "preimage" (bytes->hex preimage))))
    (bus:bus-publish (node-bus node) (w:reveal-event (node-keypair node) (node-pubkey-hex node) id-hex preimage sig))))

(defun handle-lottery-reveal-request (node event params)
  "The reference's reveal: {ledger_id, preimage}, authored by the node's Nostr
   key (not the participant's key), so the participant is the armer whose
   commitment the preimage opens."
  (let* ((id (or (w:jget params "ledger_id") (w:event-ledger-id event)))
         (preimage (hex->bytes (or (w:jget params "preimage") (return-from handle-lottery-reveal-request nil))))
         (armer (and (find-record node id)
                     (find (lot:commitment-of preimage) (%all-arms node id) :key #'second :test #'equalp))))
    (when armer
      (log! node "lottery reveal for ~a from ~a opens ~a's commitment" (subseq id 0 8) (subseq (ev:event-pubkey event) 0 8) (subseq (bytes->hex (first armer)) 0 8))
      (note-reveal node id (first armer) preimage))))

(defun note-reveal (node id-hex member33 preimage)
  (let ((alist (gethash id-hex (node-reveals node))))
    ;; A member reveals once per re-arm round (DEP-06 Phase 4): keep each preimage it opens.
    (unless (find-if (lambda (r) (and (equalp (car r) member33) (equalp (cdr r) preimage))) alist)
      (setf (gethash id-hex (node-reveals node)) (cons (cons member33 preimage) alist))
      (save-reveals node id-hex))))

(defun reveals-file-name (id-hex) (format nil "reveals_~a.json" (subseq id-hex 0 16)))

(defun save-reveals (node id-hex)
  (when (node-data-dir node)
    (ensure-directories-exist (node-data-dir node))
    (with-open-file (out (merge-pathnames (reveals-file-name id-hex) (node-data-dir node)) :direction :output :if-exists :supersede)
      (format out "[~{~a~^,~%~}]~%"
              (mapcar (lambda (r) (format nil "[~s,~s]" (bytes->hex (car r)) (bytes->hex (cdr r)))) (reverse (gethash id-hex (node-reveals node))))))))

(defun load-reveals (node id-hex path)
  (let* ((text (uiop:read-file-string path))
         (strings (loop with pos = 0
                        for start = (position #\" text :start pos) while start
                        collect (let ((end (position #\" text :start (1+ start)))) (setf pos (1+ end)) (subseq text (1+ start) end)))))
    (loop for (m pre) on strings by #'cddr do (note-reveal node id-hex (hex->bytes m) (hex->bytes pre)))))

(defun handle-reveal (node event)
  (let* ((j (w:parse-json (ev:event-content event)))
         (id (w:jget j "ledger_id")) (member (hex->bytes (w:jget j "member_pubkey")))
         (preimage (hex->bytes (w:jget j "preimage_hex"))) (sig (hex->bytes (w:jget j "signature"))))
    (when (and (find-record node id)
               (schnorr:schnorr-verify (up:x-only member) (w:reveal-message id preimage) sig)
               ;; The preimage must open the SIGNER's commitment.  Any armer's would do
               ;; before: a member waited for the others' reveals and published, as its
               ;; own, whichever copy made it the winner, never opening its own.
               (find-if (lambda (a) (and (equalp (first a) member) (equalp (second a) (lot:commitment-of preimage))))
                        (%all-arms node id)))
      (note-reveal node id member preimage))))

(defun reveals-of (node id-hex) (gethash id-hex (node-reveals node)))

(defun claim-or-yield (node id-hex &key confiscation-txid (fee lot:+claim-fee-floor+) ((:lottery lottery-key)) lottery-tx (round 1))
  "The drawn winner claims the lottery output and takes custody (DisputeAcquire);
   everyone else yields.  Every participant revealed: the full-set leaf.  Past the
   reveal deadline with some missing: the leaf of the revealers we hold, with the
   recovery voters' attestation.  ROUND: the re-arm round whose lottery LOTTERY-TX's output 0
   is (1 for the confiscation's); the claim spends that round's declared collateral
   (ROUND-ARM-OF).  Returns (values :won-or-:yielded claim-tx)."
  (let* ((fork (or (find-fork node id-hex (node-pubkey node)) (fail "no fork")))
         (lottery (or lottery-key (record-lottery fork)
                      ;; After a restart: rebuild from public state (the unsigned tx has the claim's
                      ;; txid).  Its nLockTime is its tier's CLTV, so take the tier whose rebuild is
                      ;; the one on chain; without a chain view, the tier open now.
                      (destructuring-bind (tx l &rest rest)
                          (or (rebuild-confiscation-on-chain node id-hex)
                              ;; A fresh build is a guess at a confiscation that hasn't happened;
                              ;; once the vault is spent, only the one on chain has a lottery to
                              ;; claim (a guessed one "won" off chain, 751e6951).
                              (and (reserves-confiscated-p node (find-record node id-hex))
                                   (fail "no confiscation on chain that we can rebuild"))
                              (multiple-value-list (build-confiscation node id-hex)))
                        (declare (ignore rest))
                        (setf (record-lottery fork) l (record-confiscation fork) tx)
                        l)))
         (participants (lot:lottery-participants lottery))
         (k (length participants))
         ;; CONF: the transaction whose output 0 is the lottery output (a re-arm round's
         ;; recovery spend, DEP-06 Phase 4, or the confiscation)
         (conf (or lottery-tx (record-confiscation fork))))
    (multiple-value-bind (idx preimages) (revealed-indices node id-hex lottery)
      (let ((full (= (length idx) k)))
        (cond ((= k 1) (setf idx '(0) preimages (list nil) full t))
              (full)
              ((null idx) (fail "nobody revealed"))
              ((not (and conf (reveal-deadline-passed-p node conf))) (fail "missing a reveal before the deadline")))
        (let* ((winner (if (= k 1) 0 (lot:subset-winner idx preimages)))
               (winner-pk (lot:participant-pubkey (nth winner participants))))
          ;; ADVERSARY :yield-win — the drawn winner yields its own custody instead of claiming
          ;; (round 1 only; signet soak 2026-11-04, ledger 30ea46ac): every fork yields, the
          ;; output stays unspent, and the re-arm round (DEP-06 Phase 4) must recover it.
          (unless (and (equalp winner-pk (up:x-only (node-pubkey node)))
                       (not (and (getf (node-adversary node) :yield-win) (null lottery-tx))))
            ;; DEP-06 "What a yield must say" (yield-evidence-v9): a lottery we armed for and are not
            ;; in is reason 3 (excluded_by, the transaction that created it); a draw we merely
            ;; computed as lost is no reason yet: wait for the winner's claim to bind (lost_to,
            ;; %DRIVE-DISPUTE), our pledge held meanwhile.  The :yield-win adversary (a drawn winner
            ;; yielding) has no reason at all, so under v9 it only withholds its claim.
            (let* ((in-lottery (member (up:x-only (node-pubkey node)) (mapcar #'lot:participant-pubkey participants) :test #'equalp))
                   (won (and in-lottery (fork-yield-evidence-p fork)
                             (lost-to-acquire node fork (or (op:field (or (nth-value 1 (fork-op fork :dispute-armed)) '(:type :dispute-armed)) :rearm-round) 1))))
                   (reason (cond ((not in-lottery) (and conf (list :excluded-by (btx:tx-txid conf))))
                                 (won (list :lost-to (third won))))))
              (when (and (fork-yield-evidence-p fork) (null reason))
                (return-from claim-or-yield (values :awaiting-claim nil)))
              (unless (yield-once node fork :reason reason) (fail "yield held (YIELD-ONCE)")))
            (return-from claim-or-yield (values :yielded nil)))
          ;; DEP-06 "A claim after the claimant's own yield": the fold takes such an acquire, but a
          ;; node SHOULD never make one.  Our fork yielded this arm's round: broadcast no claim
          ;; (regtest c8b9b7b1, 2026-11-21: deposits-rust ref7's).
          (when (eq (lg:ledger-dispute-state (record-ledger fork)) :tombstoned)
            (fail "our fork yielded this round; not claiming"))
          (let* ((txid (or confiscation-txid (and conf (btx:tx-txid conf)) (fail "no confiscation tx")))
                 (claim-txid (if lottery-tx (btx:tx-txid lottery-tx) txid))   ; the output we spend
                 (amount (btx:txout-value (first (btx:tx-outputs conf))))
                 (target (lot:participant-target (nth winner participants)))
                 (spk (multiple-value-bind (witver program)
                          (cl-consensus.encoding:segwit-decode target (rs:hrp-for (intern (string-upcase (node-network node)) :keyword)))
                        (cat (octets (if (zerop witver) 0 (+ #x50 witver)) (length program)) program)))
                 ;; Our declared replacement collateral (a key-path P2TR of our key) comes along as
                 ;; input 1: the one our arm of THIS lottery's round declared (ROUND-ARM-OF), not
                 ;; round 1's.  Round 1's pledge may have been freed by our yield and pledged
                 ;; elsewhere since (regtest 1209, b18ea614 / c9009227).
                 (coll (fourth (find (node-pubkey node) (armers-of node id-hex :round round) :key #'first :test #'equalp)))
                 ;; DEP-03 §Claim transaction (multi-input): input 1 MUST be the declared collateral,
                 ;; any other coin is a WinnerCollateralDeviation; one that is a lottery claim's
                 ;; output 0 is a ledger's custody, so the claim is refused (CLAIM-COLLATERAL-REFUSAL).
                 (refusal (and coll (claim-collateral-refusal node coll)))
                 (coll-spk (if refusal
                               (progn (log! node "REFUSING to claim the lottery of ~a: ~a" (subseq id-hex 0 8) refusal)
                                      (fail "claim refused: ~a" refusal))
                               (and coll (lot:key-path-spk (up:x-only (node-pubkey node))))))
                 ;; DEP-03: the shared claim shape (deposits-core build_lottery_claim_tx).
                 (tx (btx:parse-tx (bw:make-reader
                                    (btx:serialize-tx (lot:claim-tx claim-txid 0 amount coll spk :fee fee :subset (not full))))))
                 (prevouts (coerce (append (list (cons amount (lot:lottery-spk lottery))) (and coll (list (cons (third coll) coll-spk)))) 'vector))
                 (leaf (if full (first (lot:lottery-leaves lottery))
                           (nth (lot:subset-leaf-index lottery idx) (lot:lottery-leaves lottery))))
                 (sighash (rot:tier-sighash tx 0 prevouts leaf))
                 (sig (schnorr:schnorr-sign (node-priv node) sighash (random-aux)))
                 (w0 (if full
                         (lot:claim-witness lottery sig preimages)
                         (lot:subset-witness lottery idx sig preimages (subset-attestations node id-hex lottery idx tx prevouts sighash))))
                 (witnesses (append (list w0) (and coll (list (list (key-path-signature node tx 1 prevouts))))))
                 (signed (btx:parse-tx (bw:make-reader
                                        (btx:serialize-tx (btx:make-tx :version 2 :locktime 0 :segwit-p t :inputs (btx:tx-inputs tx) :outputs (btx:tx-outputs tx)
                                                                       :witnesses witnesses))))))
            (dotimes (i (length (btx:tx-inputs signed)))
              (unless (rot:verify-spend signed i prevouts) (fail "claim input ~a does not verify" i)))
            ;; Custody is the claim on chain, not our belief in it: a claim the network refuses
            ;; takes nothing, so no DisputeAcquire for it.
            (when (and (node-broadcast-fn node) (null (broadcast node signed)))
              (fail "claim ~a refused by the network" (txid-hex (btx:tx-txid signed))))
            (unless (node-broadcast-fn node) (broadcast node signed))
            (signing-on-fork (node fork)
              (commit-update node fork (new-update node fork (list :type :dispute-acquire :new-custodian (node-pubkey node)
                                                                   :claim-txid (btx:tx-txid signed) :new-reserves-address target
                                                                   ;; DEP-06: the confiscation whose residue we now owe
                                                                   :confiscation-txid txid))))
            ;; DEP-06 §Residue: what the confiscation left unpaid is credited once this ledger has a
            ;; quorum again (DRIVE-RESIDUE, acquire.lisp), driven from what is recorded.
            (values :won signed)))))))

(defun subset-attestations (node id-hex lottery idx tx prevouts sighash)
  "The recovery voters' signatures on a revealer-subset claim, parallel to the
   sorted voters (NIL where absent): ours if we are a voter, then
   lottery_subset_attest until the threshold is met."
  (let* ((voters (lot::sorted-keys (lot:lottery-recovery-voters lottery)))
         (threshold (lot:lottery-recovery-threshold lottery))
         (me (progn (need-dispute-read node id-hex :proposing t) (up:x-only (node-pubkey node))))
         (sigs (and (member me voters :test #'equalp) (list (cons me (schnorr:schnorr-sign (node-priv node) sighash (random-aux)))))))
    (when (< (length sigs) threshold)
      (dolist (r (send-request node id-hex "lottery_subset_attest"
                               (w:json-object "unsigned_tx" (unsigned-tx-hex tx) "sighash" (bytes->hex sighash)
                                              "subset" (mapcar (lambda (i) (bytes->hex (lot:participant-pubkey (nth i (lot:lottery-participants lottery))))) idx)
                                              "prevout_amounts" (map 'list #'car prevouts)
                                              "prevout_spks" (map 'list (lambda (p) (bytes->hex (cdr p))) prevouts))
                               :want (- threshold (length sigs)) :timeout 30 :successes-only t))
        (let ((res (w:jget r "result")))
          (when (and (w:jget r "success") res)
            (let ((pk (up:x-only (hex->bytes (w:jget res "signer")))) (sig (hex->bytes (w:jget res "signature"))))
              (when (and (member pk voters :test #'equalp) (schnorr:schnorr-verify pk sighash sig) (not (assoc pk sigs :test #'equalp)))
                (push (cons pk sig) sigs)))))))
    (when (< (length sigs) threshold) (fail "only ~a of ~a subset attestations" (length sigs) threshold))
    (mapcar (lambda (v) (cdr (assoc v sigs :test #'equalp))) voters)))

;;; DEP-06 Phase 4: the re-arm round (strict-lottery-v8, provisional; docs/REVIEW.md).  A lottery
;;; output nobody claims (nobody revealed by its deadline, or revealers but no claim by the time
;;; its CSV-144 recovery leaf opens) is spent by its recovery voters into the lottery of a fresh
;;; arm round over the same dispute; reveals and the claim then run against that output.  Every
;;; honest voter rebuilds the spend byte for byte from public state: the round's arms (DisputeArmed
;;; with rearm_round r, inside the round's window), its cut, and the lottery output being spent.

(defun rearm-rounds (node id-hex) (gethash id-hex (node-rearms node)))

(defun rearms-file-name (id-hex) (format nil "rearms_~a.json" (subseq id-hex 0 16)))

(defun save-rearms (node id-hex)
  (when (node-data-dir node)
    (ensure-directories-exist (node-data-dir node))
    (with-open-file (out (merge-pathnames (rearms-file-name id-hex) (node-data-dir node)) :direction :output :if-exists :supersede)
      (format out "[~{~a~^,~%~}]~%"
              (mapcar (lambda (r) (format nil "[~d,~d,~d,~d,~s]" (getf r :round) (or (getf r :height) 0)
                                          (or (getf r :opens) 0) (or (getf r :closes) 0)
                                          (bytes->hex (btx:serialize-tx (getf r :tx)))))
                      (reverse (rearm-rounds node id-hex)))))))

(defun load-rearms (node id-hex path)
  (let ((j (w:parse-json (uiop:read-file-string path))))
    (setf (gethash id-hex (node-rearms node))
          (reverse (loop for e in (coerce j 'list)
                         for v = (coerce e 'list)
                         collect (list :round (first v) :height (and (plusp (second v)) (second v))
                                       :opens (third v) :closes (fourth v)
                                       :tx (btx:parse-tx (bw:make-reader (hex->bytes (fifth v))))))))))

(defun correct-rearm-heights (node &key (log-fn (lambda (fmt &rest args) (apply #'log! node fmt args))))
  "Each recorded round's lottery-output height (h_L, DEP-06) read again from its block
   (TX-HEIGHT-FN) and corrected where it differs: a height recorded before OUTPUT-BLOCK-HEIGHT was
   our cached tip minus a confirmation count, two blocks early on regtest cld364 (65989 for a
   confiscation in 65991).  Only :HEIGHT moves.  A later round's recorded window (:OPENS, :CLOSES)
   is kept: it is the window that round's lottery, already built and confirmed, was taken from.
   Without a TX-HEIGHT-FN, or when the chain cannot name the block, nothing changes.  Returns the
   number corrected."
  (let ((n 0))
    (when (node-tx-height-fn node)
      (loop for id being the hash-keys of (node-rearms node) using (hash-value rounds)
            do (let ((changed nil))
                 (dolist (r rounds)
                   (let ((was (getf r :height)) (tx (getf r :tx)))
                     (when (and was tx)
                       (let ((b (ignore-errors (funcall (node-tx-height-fn node) (btx:tx-txid tx)))))
                         (when (and (integerp b) (/= b was))
                           (funcall log-fn "dispute ~a: round ~a's lottery output confirmed in block ~a, not ~a as recorded; corrected"
                                    (subseq id 0 8) (getf r :round) b was)
                           (setf (getf r :height) b changed t)
                           (incf n))))))
                 (when changed (ignore-errors (save-rearms node id))))))
    n))

(defun note-rearm-round (node id-hex round tx height &key lottery opens closes)
  "Remember round ROUND's lottery output TX (confirmed at HEIGHT, NIL while unconfirmed), its
   LOTTERY when known, and the window (OPENS, CLOSES] its arms were taken from (round > 1)."
  (let* ((old (find round (rearm-rounds node id-hex) :key (lambda (r) (getf r :round))))
         (rounds (remove round (rearm-rounds node id-hex) :key (lambda (r) (getf r :round)))))
    (setf (gethash id-hex (node-rearms node))
          (cons (list :round round :tx tx :height (or height (getf old :height)) :lottery (or lottery (getf old :lottery))
                      :opens (or opens (getf old :opens)) :closes (or closes (getf old :closes)))
                rounds))
    (save-rearms node id-hex)
    (log! node "dispute ~a: re-arm round ~a's lottery output is ~a~@[ (block ~a)~]" (subseq id-hex 0 8) round
          (txid-hex (btx:tx-txid tx)) height)))

(defun rearm-window (node id-hex lottery-height revealed-p)
  "(values opens closes) for the round after a lottery output confirmed at LOTTERY-HEIGHT: it
   opens at the reveal deadline when nobody revealed, else when the CSV-144 recovery leaf opens
   (provisional), and takes arms through the dispute's arm window."
  (let* ((opens (+ lottery-height (if revealed-p 144 lot:+reveal-csv+)))
         (base (find-record node id-hex))
         (window (let ((named (and base (loop for m in (lg:ledger-quorum-members (record-ledger base))
                                               for b = (lg::member-dispute-arm-blocks m) when (and b (plusp b)) collect b))))
                   (if named (reduce #'max named) *default-dispute-arm-blocks*))))
    (values opens (+ opens window))))

(defun rearm-armers (node id-hex round opens closes)
  "Round ROUND's participants: the arms for that round signed inside (OPENS, CLOSES], through the
   same grounds, accused exclusion and eligibility cut as round 1.  (values participants excluded)."
  (let* ((arms (round-arms node (%all-arms node id-hex) round opens closes))
         (floor-sats (eligibility-floor-sats node id-hex)))
    (multiple-value-bind (grounded ungrounded) (grounded-armers node id-hex arms)
      (multiple-value-bind (grounded accused) (accused-cut grounded (dispute-accused-keys node id-hex))
        (multiple-value-bind (in out) (split-armers grounded floor-sats (node-pledge-fn node) :tip (height node) :confiscated-at closes)
          (values in (append ungrounded accused out)))))))

(defun rearm-round-window-of (node id-hex round opens closes &optional (tip (height node)))
  "Round ROUND's window as of TIP (DEP-06 Phase 4 step 3, recurring windows): OPENS/CLOSES is the
   round's scheduled window (j = 0), which fixes o and w; the round takes the first closed window
   whose cut is non-empty.  (values j opens closes), or NIL."
  ;; The round's arms are read once; the cut (grounds, accused, pledges) runs only for a window
  ;; that holds one.  A lottery stranded for weeks has dozens of closed windows, and this runs on
  ;; every pass (regtest, 2026-11-07: the full cut per window starved a busy node's dispute loop).
  (let ((arms (%all-arms node id-hex)))
    (lot:rearm-round-window opens (- closes opens) tip
                            (lambda (o c) (and (round-arms node arms round o c)
                                               (rearm-armers node id-hex round o c))))))

(defun rearm-lottery (node id-hex round opens closes &optional (tip (height node)))
  "Round ROUND's lottery (the same recovery voters and threshold as round 1), built over the cut
   of its window: the first window, from the scheduled one (OPENS, CLOSES] on, that has closed by
   TIP with a non-empty cut (DEP-06 Phase 4 step 3: the one reopening, then windows recurring
   every k blocks).  (values lottery wopens wcloses), or NIL while no window has."
  (multiple-value-bind (j wo wc) (rearm-round-window-of node id-hex round opens closes tip)
    (when j
      (let ((in (rearm-armers node id-hex round wo wc)))
        (multiple-value-bind (voters threshold) (lottery-voters node id-hex)
          (values (lot:build-lottery (loop for (pk c target) in (sort (copy-list in) #'bytes< :key #'first)
                                           collect (lot:make-participant :pubkey (up:x-only pk) :commitment c :target target))
                                     voters threshold :network (intern (string-upcase (node-network node)) :keyword))
                  wo wc))))))

(defun manifest-round-lottery (node id-hex round opens closes spend-height spk)
  "DEP-03 §Arm manifests (DEP-06 Phase 4 step 5): ROUND's lottery from a published arm manifest
   valid in one of the round's windows (scheduled (OPENS, CLOSES], then its reopening and the
   recurring ones) that closed by SPEND-HEIGHT, whose lottery pays SPK; NIL if none does."
  (let ((manifests (arm-manifests-of node id-hex round :refresh t)))
   (when manifests
    (let ((w (- closes opens)))
    (multiple-value-bind (voters threshold) (ignore-errors (lottery-voters node id-hex))
     (when voters
      (loop for m in manifests
            thereis (loop for j from 0
                          for (wo wc) = (multiple-value-list (lot:rearm-window-nth opens w j))
                          while (<= wc spend-height)
                          thereis (let ((named (manifest-armers node id-hex m round wo wc)))
                                    (and named
                                         (let ((l (ignore-errors
                                                   (lot:build-lottery (loop for (pk c target) in named
                                                                            collect (lot:make-participant :pubkey (up:x-only pk) :commitment c :target target))
                                                                      voters threshold :network (intern (string-upcase (node-network node)) :keyword)))))
                                           (and l (equalp (lot:lottery-spk l) spk) l))))))))))))

(defun lottery-output-height (node tx)
  "The block TX (a lottery output's transaction) confirmed in, while its output 0 is unspent
   (OUTPUT-BLOCK-HEIGHT: never our cached tip minus a fresh confirmation count)."
  (let ((info (and (node-chain-fn node) (funcall (node-chain-fn node) (btx:tx-txid tx) 0))))
    (and info (output-block-height node info))))

(defun current-lottery (node id-hex)
  "(values tx lottery round height) of ID-HEX's newest lottery output that is unspent: a re-arm
   round's (its lottery rebuilt from that round's arms and window), else round 1's (FORK-LOTTERY),
   or NIL."
  (let ((r (first (rearm-rounds node id-hex))))
    (when (and r (> (getf r :round) 1))
      (let ((tx (getf r :tx)) (round (getf r :round)))
        (when (and (node-chain-fn node) (funcall (node-chain-fn node) (btx:tx-txid tx) 0))
          (let ((l (or (getf r :lottery)
                       (and (getf r :height) (getf r :opens)
                            (manifest-round-lottery node id-hex round (getf r :opens) (getf r :closes) (getf r :height)
                                                    (btx:txout-script (first (btx:tx-outputs tx)))))
                       (rearm-lottery node id-hex round (getf r :opens) (getf r :closes))))
                (h (or (getf r :height) (lottery-output-height node tx))))
            (when (and l (equalp (lot:lottery-spk l) (btx:txout-script (first (btx:tx-outputs tx)))))
              (when (and h (not (getf r :height))) (note-rearm-round node id-hex round tx h))
              (setf (getf (first (gethash id-hex (node-rearms node))) :lottery) l)
              (return-from current-lottery (values tx l round h)))))
        (return-from current-lottery nil))))
  (multiple-value-bind (tx l) (fork-lottery node id-hex)
    (when tx (values tx l 1 (or (confiscation-height node id-hex) (lottery-output-height node tx))))))

(defun rearm-open-tiers (lottery height now)
  "The recovery tiers of LOTTERY (output confirmed at HEIGHT) whose CSV has passed at NOW, tier 0
   (the highest threshold) first."
  (let ((age (1+ (- now height))))
    (loop for (csv . nil) in (lot::recovery-specs (lot:lottery-recovery-threshold lottery)) for i from 0
          when (>= age csv) collect i)))

(defvar *rearm-spend-memo* (make-hash-table :test #'equalp :synchronized t)
  "(node-pubkey id txid round tier tip) -> (spend next tier prevouts): REARM-SPEND-FOR's result for one
   block.  A voter's lottery_rearm_sign handler rebuilt the spend from scratch for every request
   (grounds, pledges, the cut), behind slow dispute work on the same worker, and answered after the
   proposer had stopped waiting (signet soak, 2026-11-11).  The voter has usually just built the same
   spend as a proposer, at the same tip.")

(defun rearm-spend-for (node id-hex tx lottery round height &key tier)
  "REARM-SPEND-FOR*, remembered for the current block."
  (let* ((key (list (node-pubkey node) id-hex (btx:tx-txid tx) round tier (height node)))
         (hit (gethash key *rearm-spend-memo*)))
    (if hit
        (values-list hit)
        (let ((r (multiple-value-list (rearm-spend-for* node id-hex tx lottery round height :tier tier))))
          (when (> (hash-table-count *rearm-spend-memo*) 512) (clrhash *rearm-spend-memo*))
          (setf (gethash key *rearm-spend-memo*) r)
          (values-list r)))))

(defun rearm-spend-for* (node id-hex tx lottery round height &key tier)
  "The recovery spend of the lottery output of TX (LOTTERY, round ROUND, confirmed at HEIGHT) into
   round ROUND+1's lottery, through TIER (default the first open: tier 0) when it is open now:
   (values spend next-lottery tier prevouts), or NIL while the next round cannot be built (window
   open, empty cut, TIER not open)."
  (multiple-value-bind (idx) (revealed-indices node id-hex lottery)
    (multiple-value-bind (opens closes) (rearm-window node id-hex height (and idx t))
      ;; No window has closed with a non-empty cut yet (the scheduled one, its reopening, or a
      ;; recurring one): nothing is due.
      (let* ((next (or (rearm-lottery node id-hex (1+ round) opens closes) (return-from rearm-spend-for* nil)))
             (open (rearm-open-tiers lottery height (height node)))
             (tier (if tier (and (member tier open) tier) (first open)))
             (sats (btx:txout-value (first (btx:tx-outputs tx))))
             (feerate (nth-value 6 (disputed-reserves node (find-record node id-hex)))))
        (unless (and tier (plusp (lot:lottery-recovery-threshold lottery))) (return-from rearm-spend-for* nil))
        (let ((spend (lot:rearm-spend lottery (btx:tx-txid tx) 0 sats tier (lot:lottery-spk next) :feerate (or feerate 2))))
          (values spend next tier (vector (cons sats (lot:lottery-spk lottery)))))))))

(defvar *rearm-sign-timeout* 30 "Seconds a proposer waits for lottery_rearm_sign answers in one pass.")

(defun keep-rearm-signature (node sighash-hex response &key late)
  "Keep a lottery_rearm_sign RESPONSE's signature under SIGHASH-HEX when it verifies.  The voter set
   is checked when the signatures are used (REARM-SIGNATURES), so only the signature is checked here."
  (let ((res (and response (w:jget response "success") (w:jget response "result"))))
    (when res
      (let* ((pk (ignore-errors (up:x-only (hex->bytes (w:jget res "signer")))))
             (sig (ignore-errors (hex->bytes (w:jget res "signature"))))
             (sighash (hex->bytes sighash-hex))
             (table (node-rearm-sigs node)))
        (when (and pk sig (ignore-errors (schnorr:schnorr-verify pk sighash sig)))
          (sb-ext:with-locked-hash-table (table)
            (unless (assoc pk (gethash sighash-hex table) :test #'equalp)
              (push (cons pk sig) (gethash sighash-hex table))
              (when late
                (log! node "late re-arm signature kept (~a held)" (length (gethash sighash-hex table)))))))))))

(defun rearm-signatures (node id-hex lottery spend tier prevouts)
  "The recovery voters' signatures on SPEND through TIER, parallel to the sorted voters (NIL where
   absent): ours if we are a voter, those kept from earlier passes (late answers included), then
   lottery_rearm_sign until the tier's threshold is met."
  (let* ((voters (lot::sorted-keys (lot:lottery-recovery-voters lottery)))
         (th (cdr (nth tier (lot::recovery-specs (lot:lottery-recovery-threshold lottery)))))
         (leaf (nth (lot::recovery-leaf-index lottery tier) (lot:lottery-leaves lottery)))
         (sighash (rot:tier-sighash spend 0 prevouts leaf))
         (sh (bytes->hex sighash))
         (me (progn (need-dispute-read node id-hex :proposing t) (up:x-only (node-pubkey node)))))
    (flet ((held ()
             ;; Kept signatures that are a voter's and verify against this very sighash.
             (remove-if-not (lambda (c) (and (member (car c) voters :test #'equalp)
                                             (schnorr:schnorr-verify (car c) sighash (cdr c))))
                            (gethash sh (node-rearm-sigs node)))))
      (when (> (hash-table-count (node-rearm-late-requests node)) 4096) (clrhash (node-rearm-late-requests node)))
      (when (> (hash-table-count (node-rearm-sigs node)) 1024) (clrhash (node-rearm-sigs node)))
      (when (and (member me voters :test #'equalp) (not (assoc me (held) :test #'equalp)))
        (sb-ext:with-locked-hash-table ((node-rearm-sigs node))
          (push (cons me (schnorr:schnorr-sign (node-priv node) sighash (random-aux))) (gethash sh (node-rearm-sigs node)))))
      (let ((have (length (held))))
        (when (< have th)
          (dolist (r (send-request node id-hex "lottery_rearm_sign"
                                   (w:json-object "unsigned_tx" (unsigned-tx-hex spend) "tier" tier "sighash" sh)
                                   :want (- th have) :timeout *rearm-sign-timeout* :successes-only t
                                   :on-publish (lambda (eid) (setf (gethash eid (node-rearm-late-requests node)) sh))))
            (keep-rearm-signature node sh r))))
      (let ((sigs (held)))
        (when (< (length sigs) th) (fail "only ~a of ~a re-arm signatures" (length sigs) th))
        ;; A threshold-1 leaf names only the lowest sorted voter: keep that voter's signature only.
        (if (= th 1)
            (let ((low (first voters))) (list (cdr (assoc low sigs :test #'equalp))))
            ;; Exactly TH signatures, the lowest sorted voters' that we hold: the spend's fee was
            ;; sized for a TH-signature witness, and kept answers can exceed it.
            (let ((n 0))
              (mapcar (lambda (v) (let ((sig (cdr (assoc v sigs :test #'equalp))))
                                    (when (and sig (< n th)) (incf n) sig)))
                      voters)))))))

(defun handle-lottery-rearm-sign (node event params)
  "A recovery voter (DEP-06 Phase 4): sign a re-arm recovery spend only if it is byte for byte the
   one we rebuild from public state, through a tier whose CSV has elapsed."
  (let ((id (w:event-ledger-id event)))
    (unless (find-record node id) (return-from handle-lottery-rearm-sign nil))
    ;; ADVERSARY :slow-rearm-sign SECONDS — testing only: answer after SECONDS, as a voter whose
    ;; worker is behind slow dispute work (signet soak 2026-11-11; redteam/check-rearm-slow.sh).
    (let ((d (getf (node-adversary node) :slow-rearm-sign))) (when (and (realp d) (plusp d)) (sleep d)))
    (handler-case
        (multiple-value-bind (tx lottery round height) (current-lottery node id)
          (unless (and tx lottery height) (fail "no unclaimed lottery output on chain"))
          (unless (member (up:x-only (node-pubkey node)) (lot:lottery-recovery-voters lottery) :test #'equalp)
            (fail "not a recovery voter"))
          (need-dispute-read node id :age *dispute-read-age*)   ; the arms we hold are its next lottery
          ;; The tier the proposer asks for, when it is open: it falls through the tiers until its
          ;; signers reach one's threshold (DEP-06 Phase 4, "or a later tier if fewer sign").
          (multiple-value-bind (ours next tier prevouts)
              (rearm-spend-for node id tx lottery round height :tier (let ((tr (w:jget params "tier"))) (and (integerp tr) tr)))
            (unless ours (fail "no re-arm spend is due for ~a's round ~a at tier ~a" (subseq id 0 8) round (w:jget params "tier")))
            (let ((asked (btx:parse-tx (bw:make-reader (hex->bytes (w:jget params "unsigned_tx"))))))
              (unless (and (eql tier (w:jget params "tier"))
                           (equalp (btx:serialize-tx asked :witness nil) (btx:serialize-tx ours :witness nil)))
                (fail "the re-arm spend is not the one we rebuild (tier ~a)" tier))
              (let* ((leaf (nth (lot::recovery-leaf-index lottery tier) (lot:lottery-leaves lottery)))
                     (sighash (rot:tier-sighash ours 0 prevouts leaf)))
                (log! node "signed the re-arm spend of ~a's round-~a lottery (tier ~a)" (subseq id 0 8) round tier)
                (handler-case (publish-arm-manifest node id ours next :round (1+ round)
                                                    :window (rearm-manifest-window node id round height (and (revealed-indices node id lottery) t)))
                  (error (e) (log! node "arm manifest of ~a: ~a" (subseq id 0 8) e)))
                (respond node event t :result (w:json-object "signer" (node-pubkey-hex node)
                                                             "signature" (bytes->hex (schnorr:schnorr-sign (node-priv node) sighash (random-aux)))))))))
      (error (e) (log! node "refused lottery_rearm_sign: ~a" e) (respond node event nil :error (princ-to-string e))))))

(defun lottery-spend-confirmed-p (node r)
  "The output of round R's lottery tx is spent in a block (not merely in the mempool).  Without a
   block reader or R's height, T: the gettxout-only reading."
  (let ((tx (getf r :tx)) (height (getf r :height)))
    (or (not (and (node-spender-fn node) height))
        (and (ignore-errors (funcall (node-spender-fn node) height (height node) (list (cons (btx:tx-txid tx) 0)))) t))))

(defparameter +rearm-concluded-depth+ +reveal-depth+
  "Confirmations a spend of a round's lottery output needs before the round is concluded and no
   longer followed: the depth the node treats as safe from a reorganisation (+REVEAL-DEPTH+), or the
   node's MIN-CONFS if that is deeper.")

(defvar *rearm-follow* (make-hash-table :test #'equalp :synchronized t)
  "(node pubkey, ledger id, round) -> plist :scanned-to H :hash B (the block hash at H when it was
   scanned) :spend-height S (a spend of the output seen, not yet deep enough) :concluded T.
   regtest 1120-055242: FOLLOW-REARM-SPEND rescanned every block from the round's lottery height to
   the tip, a getblock with prevouts apiece, on every watch pass, for every fork whose output a
   claim had spent (a claim registers no next round, so nothing remembered it): cld364's 94 rounds
   summed to 867,503 blocks a pass, and one pass spent 1112 s and more in DRIVE-REARMS.")

(defun rearm-follow-key (node id-hex round tx)
  "(node pubkey, ledger, round, the round's lottery txid): the lottery outpoint is in the key, so
   a round re-registered over a different output (a reorganised re-arm) starts its own scan."
  (list (node-pubkey node) id-hex round (txid-hex (btx:tx-txid tx))))

(defun rearm-follow-file (node) (and (node-data-dir node) (merge-pathnames "rearm-follow.sexp" (node-data-dir node))))

(defvar *rearm-follow-save-lock* (bt:make-lock "rearm-follow-save"))

(defun save-rearm-follow (node)
  "Persist NODE's re-arm follow state (write beside, rename), so a restart resumes each scan where
   it stopped instead of rescanning every claimed fork from its lottery height.  A stale entry is
   safe: the block hash at scanned-to is checked before it is used (REARM-FOLLOW-FROM)."
  (let ((f (rearm-follow-file node)) (pk (node-pubkey node)))
    (when f
      (bt:with-lock-held (*rearm-follow-save-lock*)
        (ensure-directories-exist f)
        (let ((tmp (make-pathname :type "tmp" :defaults f))
              (entries (sb-ext:with-locked-hash-table (*rearm-follow*)
                         (loop for k being the hash-keys of *rearm-follow* using (hash-value v)
                               when (equalp (first k) pk)
                                 collect (cons (rest k)
                                               (let ((h (getf v :hash)))
                                                 (if (vectorp h) (list* :hash (bytes->hex h) (alexandria:remove-from-plist v :hash)) v)))))))
          (with-open-file (out tmp :direction :output :if-exists :supersede)
            (with-standard-io-syntax (let ((*print-readably* nil)) (prin1 entries out))))
          (uiop:rename-file-overwriting-target tmp f))))))

(defun load-rearm-follow (node)
  (let ((f (rearm-follow-file node)) (pk (node-pubkey node)))
    (when (and f (probe-file f))
      (dolist (e (ignore-errors (with-open-file (in f) (with-standard-io-syntax (read in)))))
        (ignore-errors
         (let* ((v (cdr e)) (h (getf v :hash)))
           (setf (gethash (cons pk (car e)) *rearm-follow*)
                 (if (stringp h) (list* :hash (hex->bytes h) (alexandria:remove-from-plist v :hash)) v))))))))

(defun rearm-follow-from (node key lottery-height)
  "Where FOLLOW-REARM-SPEND scans from for KEY: :CONCLUDED once a spend of the output is buried
   +REARM-CONCLUDED-DEPTH+ deep; else the height of a spend seen but not yet that deep; else the
   block after the last one scanned, if its hash is unchanged; else LOTTERY-HEIGHT (first scan,
   a restart, or a reorganisation under what was scanned)."
  (let ((e (gethash key *rearm-follow*)))
    (cond ((null e) lottery-height)
          ((getf e :concluded) :concluded)
          ((getf e :spend-height) (max lottery-height (getf e :spend-height)))
          ((and (getf e :scanned-to) (getf e :hash) (node-block-hash-fn node)
                (equalp (ignore-errors (funcall (node-block-hash-fn node) (getf e :scanned-to))) (getf e :hash)))
           (max lottery-height (1+ (getf e :scanned-to))))
          (t (remhash key *rearm-follow*) lottery-height))))

(defun rearm-follow-note (node key tip spend)
  "%REARM-FOLLOW-NOTE, persisted when it changed anything."
  (let ((before (gethash key *rearm-follow*)))
    (%rearm-follow-note node key tip spend)
    (unless (equalp before (gethash key *rearm-follow*)) (ignore-errors (save-rearm-follow node)))))

(defun %rearm-follow-note (node key tip spend)
  "Record a FOLLOW-REARM-SPEND scan up to TIP that found SPEND (or NIL).  Only a spend that is not
   a re-arm spend (one input, one output: a claim) concludes the round, and only once it is
   +REARM-CONCLUDED-DEPTH+ deep; a re-arm spend is followed again every pass until the next round
   is registered (its arms or manifest may still be on their way), but scanned from its own height."
  (let* ((stx (and spend (let ((x (getf spend :tx))) (if (stringp x) (ignore-errors (btx:parse-tx (bw:make-reader (hex->bytes x)))) x))))
         (rearm-shape (and stx (= 1 (length (btx:tx-inputs stx))) (= 1 (length (btx:tx-outputs stx)))))
         (sh (and spend (getf spend :height)))
         (prior (gethash key *rearm-follow*)))
    (cond ((and sh (not rearm-shape) (>= (1+ (- tip sh)) (max +rearm-concluded-depth+ (or (node-min-confs node) 1))))
           (setf (gethash key *rearm-follow*) (list :concluded t)))
          (sh (setf (gethash key *rearm-follow*) (list :spend-height sh)))
          ;; A spend we had seen is gone from where it was (reorganised out): start over.
          ((getf prior :spend-height) (remhash key *rearm-follow*))
          ((node-block-hash-fn node)
           (let ((hash (ignore-errors (funcall (node-block-hash-fn node) tip))))
             (if hash
                 (setf (gethash key *rearm-follow*) (list :scanned-to tip :hash hash))
                 (remhash key *rearm-follow*))))
          (t (remhash key *rearm-follow*)))))

(defun follow-rearm-spend (node id-hex r)
  "If the lottery output of round R (a NOTE-REARM-ROUND plist with its lottery and height) was
   spent into the next round's lottery, register that round.  Returns the spend or NIL."
  (let* ((tx (getf r :tx)) (round (getf r :round)) (height (getf r :height))
         (key (and tx (rearm-follow-key node id-hex round tx)))
         ;; A concluded round needs nothing below, not even its lottery rebuilt (LOTTERY-PAID-BY
         ;; tries subsets of the armers, and a restart would pay that for every claimed fork).
         (concluded (and key (getf (gethash key *rearm-follow*) :concluded)))
         ;; LOAD-REARMS keeps no lottery: after a restart, rebuild the one whose output TX pays.
         (spk (btx:txout-script (first (btx:tx-outputs tx))))
         (l (or (getf r :lottery)
                (let ((x (if concluded nil (if (= round 1)
                             (lottery-paid-by node id-hex spk)
                             (and (getf r :opens) (getf r :closes) (rearm-lottery node id-hex round (getf r :opens) (getf r :closes)))))))
                  (and x (equalp (lot:lottery-spk x) spk) x)))))
    (when concluded (return-from follow-rearm-spend nil))
    (when (and (node-spender-fn node) height l)
      (let* ((tip (height node))
             (from (rearm-follow-from node key height)))
        (when (eq from :concluded) (return-from follow-rearm-spend nil))
      (let ((spend (find-if (lambda (s) (equalp (getf s :txid) (btx:tx-txid tx)))
                            ;; Outpoints are (txid . vout), and a spend's :tx is its hex.  This
                            ;; once passed (txid 0) and read :tx as parsed, so a voter that did
                            ;; not broadcast the spend itself never followed it into the next
                            ;; round (regtest, 2026-11-07: cld28 on 75395b59 and 7c4d6b2a).
                            ;; blocks not read are not blocks without the spend: nothing is noted of them
                            (handler-case (funcall (node-spender-fn node) from tip (list (cons (btx:tx-txid tx) 0)))
                              (error () (return-from follow-rearm-spend nil))))))
        (rearm-follow-note node key tip spend)
        (when spend
          (let ((stx (let ((x (getf spend :tx)))
                       (if (stringp x) (ignore-errors (btx:parse-tx (bw:make-reader (hex->bytes x)))) x))))
            (when (and stx (= 1 (length (btx:tx-inputs stx))) (= 1 (length (btx:tx-outputs stx))))
              (multiple-value-bind (opens closes) (rearm-window node id-hex height (and (revealed-indices node id-hex l) t))
                ;; DEP-03 §Arm manifests: the confirmed spend's output, its set named by a published
                ;; manifest; re-deriving the window's cut is the fallback.
                (let ((next (or (and (getf spend :height)
                                     (manifest-round-lottery node id-hex (1+ round) opens closes (getf spend :height)
                                                             (btx:txout-script (first (btx:tx-outputs stx)))))
                                (rearm-lottery node id-hex (1+ round) opens closes (or (getf spend :height) (height node))))))
                  (when (and next (equalp (lot:lottery-spk next) (btx:txout-script (first (btx:tx-outputs stx)))))
                    (note-rearm-round node id-hex (1+ round) stx (getf spend :height) :lottery next :opens opens :closes closes)
                    stx)))))))))))

(defvar *rearm-backoff* (make-hash-table :test #'equal :synchronized t)
  "Ledger id -> (next-height . gap): a re-arm spend whose signatures fell short is retried after
   GAP blocks, doubling to +REARM-BACKOFF-MAX+.")
(defparameter +rearm-backoff-max+ 12)

(defvar *late-rearmed* (make-hash-table :test #'equal :synchronized t)
  "ADVERSARY :late-rearm: the disputes we already late-armed (testing only).")

(defun rearm-manifest-window (node id-hex round height revealed)
  "The window (opens . closes) whose cut round ROUND+1's lottery is built over, or NIL."
  (multiple-value-bind (opens closes) (rearm-window node id-hex height revealed)
    (multiple-value-bind (j wo wc) (rearm-round-window-of node id-hex (1+ round) opens closes)
      (and j (cons wo wc)))))

(defun late-rearm-pledge (node id-hex)
  "ADVERSARY :late-rearm: a fresh coin, else the collateral our latest arm declared (a re-arm may
   repeat it)."
  (or (pledge-collateral node id-hex)
      (let ((mine (remove-if-not (lambda (a) (equalp (first a) (node-pubkey node))) (%all-arms node id-hex))))
        (fourth (first (sort (copy-list mine) #'> :key #'sixth))))))

(defun drive-rearm (node id-hex)
  "%DRIVE-REARM under the DRIVE-LOCK of our fork of ID-HEX; skipped (NIL) this pass while another
   thread holds it."
  (let* ((fork (find-fork node id-hex (node-pubkey node)))
         (lock (and fork (drive-lock node fork))) (taken (and lock (try-fork-lock lock))))
    (when taken
      (unwind-protect (let ((*driving-fork* fork)) (%drive-rearm node id-hex fork))
        (release-fork-lock lock taken)
        (drive-missed node fork)))))

(defun %drive-rearm (node id-hex &optional (fork (find-fork node id-hex (node-pubkey node))))
  "One pass of the re-arm round for ID-HEX (DEP-06 Phase 4, strict-lottery-v8): follow a spent
   lottery output into the next round; arm a round that has opened; past its window, as a voter,
   build and sign the recovery spend; in a later round, reveal and claim against its output."
  (unless (lg:ruleset-rule-p (ruleset-at-fork-point node id-hex) :strict-lottery) (return-from %drive-rearm nil))
  (progn
    ;; A DisputeAcquire ends our part only when it is literal: the confiscation's lottery output is
    ;; spent.  One for a claim that never landed (751e6951's restart, before claims had to be
    ;; accepted first) took nothing, and must not keep us out of the round that recovers it.
    (unless (and fork (fork-op fork :dispute-enter)
                 (not (and (fork-op fork :dispute-acquire) (or (not (node-chain-fn node)) (lottery-output-spent-p node id-hex)))))
      (return-from %drive-rearm nil))
    (multiple-value-bind (tx lottery round height) (current-lottery node id-hex)
      (unless tx
        ;; The newest output we know of is gone: follow it (a claim ends the dispute; a re-arm
        ;; spend opens the next round).
        (let ((r (first (rearm-rounds node id-hex))))
          (when r (follow-rearm-spend node id-hex r)))
        (return-from %drive-rearm nil))
      (unless height (return-from %drive-rearm (note-dispute node id-hex "lottery round ~a: its output is not confirmed yet" round)))
      (when (and (= round 1) (not (rearm-rounds node id-hex)))
        (note-rearm-round node id-hex 1 tx height :lottery lottery))
      (let* ((h (height node)) (idx (revealed-indices node id-hex lottery))
             (me (node-pubkey node))
             (participant (member (up:x-only me) (mapcar #'lot:participant-pubkey (lot:lottery-participants lottery)) :test #'equalp)))
        (multiple-value-bind (opens closes) (rearm-window node id-hex height (and idx t))
          ;; A later round: reveal, then claim or yield (once per round: only while armed).
          ;; ADVERSARY :late-rearm, the spend already confirmed (it landed before a pass of ours
          ;; past the close): the same late same-round arm, now after the spend.  Followers name the
          ;; round's set from its manifest, so it changes nothing (DEP-03 §Arm manifests).
          (when (and (> round 1) participant (getf (node-adversary node) :late-rearm) (not (gethash id-hex *late-rearmed*)))
            (let ((p (late-rearm-pledge node id-hex)))
              (when p
                (arm-dispute node fork :replacement p :round round)
                (setf (gethash id-hex *late-rearmed*) t)
                (note-dispute node id-hex "ADVERSARY: late re-arm of round ~a at ~a, after its window closed" round h))))
          (when (and (> round 1) participant (eq (lg:ledger-dispute-state (record-ledger fork)) :armed))
            (let ((pre (record-preimage fork)))
              (when (and pre (not (find-if (lambda (r) (and (equalp (car r) me) (equalp (cdr r) pre))) (reveals-of node id-hex))))
                (publish-reveal node id-hex)
                (note-dispute node id-hex "re-arm round ~a's lottery on chain; revealed" round)))
            (when (or (= (length (revealed-indices node id-hex lottery)) (length (lot:lottery-participants lottery)))
                      (>= (1+ (- h height)) lot:+reveal-csv+))
              (handler-case
                  (note-dispute node id-hex "re-arm round ~a: ~(~a~)" round
                                (claim-or-yield node id-hex :lottery lottery :lottery-tx tx :round round
                                                            :confiscation-txid (let ((r1 (find 1 (rearm-rounds node id-hex) :key (lambda (r) (getf r :round)))))
                                                                                 (and r1 (btx:tx-txid (getf r1 :tx))))))
                (error (e) (note-dispute node id-hex "re-arm round ~a: claim not yet: ~a" round e)))
              (return-from %drive-rearm nil)))
          (multiple-value-bind (wj wo wc) (lot:rearm-open-window opens (- closes opens) h)
          (let ((due (rearm-round-window-of node id-hex (1+ round) opens closes)))
          (cond
            ;; A window of the next round is open (the scheduled one, its reopening, or a recurring
            ;; one) and no earlier window has a non-empty cut: arm it, unless we already armed
            ;; inside this window.
            ((and wj (not due))
             ;; ADVERSARY :hold-rearm-until H — testing only: arm no re-arm round before block H, as
             ;; a member that was down through the scheduled windows (redteam/check-rearm-late.sh).
             (unless (or (let ((u (getf (node-adversary node) :hold-rearm-until))) (and u (< h u)))
                         ;; A fork outside the current dispute takes no part in any round: its arms
                         ;; are no arms, so the two tests below could never see one of ours and it
                         ;; re-armed on every pass of every window (regtest 2026-11-20/21, cld364:
                         ;; EYAAAAAA on 8082521c, 17 round-2 arms on 34651658).
                         (let ((why (rearm-fork-out-of-dispute node id-hex fork)))
                           (when why
                             (note-dispute node id-hex "lottery round ~a unclaimed; not arming round ~a: ~a" round (1+ round) why)
                             t))
                         (find me (pick-round-arms (%all-arms node id-hex) (1+ round) wo wc) :key #'first :test #'equalp)
                         (>= (count me (%all-arms node id-hex) :key #'first :test #'equalp) +max-arms+))
               (let ((p (pledge-collateral node id-hex :round (1+ round))))
                 (if p
                     (progn (arm-dispute node fork :replacement p :round (1+ round))
                            (note-dispute node id-hex "lottery round ~a unclaimed; armed round ~a" round (1+ round)))
                     (note-dispute node id-hex "lottery round ~a unclaimed; waiting for collateral to arm round ~a" round (1+ round))))))
            ;; A window has closed with a non-empty cut: as a recovery voter, spend the output into
            ;; the next round.
            ;; ADVERSARY :late-rearm — testing only: once round (1+ ROUND)'s window has closed with our
            ;; arm in its cut, publish another arm of that round, signed past the close, as an armer
            ;; trying to withdraw (redteam/check-rearm-invert.sh).  The cut keeps the in-window arm.
            ((and due (getf (node-adversary node) :late-rearm)
                  (not (gethash id-hex *late-rearmed*))
                  (destructuring-bind (&optional dj dwo dwc) (multiple-value-list (rearm-round-window-of node id-hex (1+ round) opens closes))
                    (and dj (find me (pick-round-arms (%all-arms node id-hex) (1+ round) dwo dwc) :key #'first :test #'equalp))))
             (let ((p (late-rearm-pledge node id-hex)))
               (if (null p)
                   (note-dispute node id-hex "ADVERSARY: late re-arm of round ~a: no collateral to declare" (1+ round))
                 (progn
                 (arm-dispute node fork :replacement p :round (1+ round))
                 (setf (gethash id-hex *late-rearmed*) t)
                 (note-dispute node id-hex "ADVERSARY: late re-arm of round ~a at ~a, after its window closed"
                               (1+ round) h)))))
            ;; ADVERSARY :invert-arm-selection — testing only: the inverter proposes only once its rule
            ;; gives a cut the honest one does not (a late arm), so it is the differing spend that is
            ;; refused (redteam/check-rearm-invert.sh).
            ((and due (getf (node-adversary node) :invert-arm-selection)
                  (destructuring-bind (&optional dj dwo dwc) (multiple-value-list (rearm-round-window-of node id-hex (1+ round) opens closes))
                    (and dj (let ((all (%all-arms node id-hex)))
                              ;; By (armer, sequence): sequences alone repeat across forks.
                              (flet ((ids (l) (mapcar (lambda (a) (list (first a) (sixth a))) l)))
                                (null (set-exclusive-or (ids (pick-round-arms all (1+ round) dwo dwc))
                                                        (ids (inverted-round-arms all (1+ round) dwo dwc))
                                                        :test #'equalp)))))))
             (let* ((all (%all-arms node id-hex))
                    (w (multiple-value-list (rearm-round-window-of node id-hex (1+ round) opens closes))))
               (note-dispute node id-hex "ADVERSARY: inverter waits for a late arm in round ~a (window ~a..~a; ~a arms of the round: ~{~a~^ ~})"
                             (1+ round) (second w) (third w) (count (1+ round) all :key #'seventh)
                             (loop for a in all when (eql (seventh a) (1+ round))
                                   collect (format nil "~a/~a@~a" (subseq (bytes->hex (first a)) 2 8) (sixth a) (fifth a))))))
            ;; ADVERSARY :rearm-sign-only — testing only: a voter that answers lottery_rearm_sign but
            ;; never proposes, so another implementation's proposer is the one whose spend lands
            ;; (redteam/check-rearm-rust.sh).
            ((and due (getf (node-adversary node) :rearm-sign-only))
             (note-dispute node id-hex "ADVERSARY: sign-only voter; not proposing round ~a's spend" (1+ round)))
            ((and due
                  (member (up:x-only me) (lot:lottery-recovery-voters lottery) :test #'equalp))
             ;; DEP-06 Phase 4: "through the CSV-144 recovery leaf (or a later tier if fewer sign)".
             ;; Each open tier in turn: a quorum whose other voters never sign (deposits-rust runs
             ;; no re-arm round) re-arms at the tier its signers reach.  Only ever asking tier 0
             ;; left E's round-1 lottery at "3 of 4 re-arm signatures" for 3000 blocks (signet
             ;; soak, 2026-11-08..10).
             (let ((last-error nil) (backoff (gethash id-hex *rearm-backoff*)))
               ;; Every tier's lottery_rearm_sign waits out its 30 s on silent voters, and the
               ;; passes over a node's disputes are serial: back off by blocks, or one stuck
               ;; ledger stalls the rest (regtest, 2026-11-10: 5d50d654 delayed 3151f272's claim).
               (when (and backoff (< h (car backoff)))
                 (return-from %drive-rearm
                   (note-dispute node id-hex "lottery round ~a unclaimed; re-arm signing backed off until block ~a" round (car backoff))))
               (dolist (tier-try (rearm-open-tiers lottery height h)
                                 (when last-error
                                   (let ((gap (min +rearm-backoff-max+ (if backoff (* 2 (cdr backoff)) 1))))
                                     (setf (gethash id-hex *rearm-backoff*) (cons (+ h gap) gap)))
                                   (note-dispute node id-hex "lottery round ~a unclaimed; re-arm spend not yet: ~a" round last-error)))
                 (multiple-value-bind (spend next tier prevouts) (rearm-spend-for node id-hex tx lottery round height :tier tier-try)
                   (when spend
                     (handler-case
                         (let* ((sigs (rearm-signatures node id-hex lottery spend tier prevouts))
                                (w0 (lot:recovery-witness lottery tier sigs))
                                (signed (btx:parse-tx (bw:make-reader
                                                       (btx:serialize-tx (btx:make-tx :version 2 :locktime 0 :segwit-p t
                                                                                      :inputs (btx:tx-inputs spend) :outputs (btx:tx-outputs spend)
                                                                                      :witnesses (list w0)))))))
                           (unless (rot:verify-spend signed 0 prevouts) (fail "the re-arm spend does not verify"))
                           (handler-case (publish-arm-manifest node id-hex signed next :round (1+ round)
                                                               :window (rearm-manifest-window node id-hex round height (and idx t)))
                             (error (e) (log! node "arm manifest of ~a: ~a" (subseq id-hex 0 8) e)))
                           (broadcast node signed)
                           (note-rearm-round node id-hex (1+ round) signed nil :lottery next :opens opens :closes closes)
                           (note-dispute node id-hex "lottery round ~a unclaimed; spent into round ~a's lottery (tier ~a)" round (1+ round) tier)
                           (remhash id-hex *rearm-backoff*)
                           (return))
                       (error (e) (setf last-error (format nil "tier ~a: ~a" tier e))))))))
             )
            ((and (> h closes) (not due))
             (note-dispute node id-hex "lottery round ~a unclaimed; round ~a's next arm window opens after block ~a"
                           round (1+ round) (lot:rearm-next-window opens (- closes opens) h)))))))))))

(defun drive-rearms (node)
  "DRIVE-REARM for every dispute we hold a fork in (a yielded one included: a yield ends a round,
   not the dispute)."
  (let ((ids (remove-duplicates (loop for r being the hash-values of (node-ledgers node)
                                      when (and (record-fork-p r) (record-owned-p r)) collect (record-id-hex r))
                                :test #'equal)))
    (dolist (id ids)
      (handler-case (drive-rearm node id)
        (error (e) (note-dispute node id "re-arm: ~a" e))))))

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

(defun expired-quorum-p (node rec h grace)
  "REC is a ledger we cosign whose quorum_expiry is more than GRACE blocks behind H."
  (let ((ledger (record-ledger rec)))
    (and (not (record-owned-p rec)) (not (record-fork-p rec))
         (lg:ledger-quorum-expiry ledger) (> h (+ (lg:ledger-quorum-expiry ledger) grace))
         ;; never the expiry a custodian inherited and has not replaced (DEP-06 §Phase 4)
         (lg:ledger-expiry-ground-p ledger)
         (member (node-pubkey node) (lg:ledger-quorum-members ledger) :key #'lg:member-pubkey :test #'equalp)
         (not (live-fork node (record-id-hex rec) (node-pubkey node))))))

(defun expiry-disputed-p (node rec)
  "We already disputed REC's current quorum for expiry and that dispute concluded (yielded: its
   lottery claimed by the winner, or the quorum re-established).  The same expiry is not grounds
   for another: DEP-05 asks for a new DisputeEnter only for a later expiry, which only a later
   QuorumBegin can bring.  Re-disputing every minute had a member append a DisputeEnter and a
   DisputeYield to a dead chain each pass (signet soak, 2026-10-28, ledger G)."
  (let ((f (find-fork node (record-id-hex rec) (node-pubkey node))))
    (and f (fork-op f :dispute-yield)
         (multiple-value-bind (enter eo) (fork-op f :dispute-enter)
           (and enter (expiry-reason-p (op:field eo :reason))
                (>= (or (op:field eo :last-valid-sequence) -1) (latest-quorum-begin-seq rec)))))))

(defvar *expiry-proof-clock* #'get-universal-time
  "Seconds now, for the QuorumExpired republication backoff (tests drive a fake one).")
(defparameter *expiry-proof-backoff* '(600 . 21600)
  "A published QuorumExpired proof is republished after (CAR) seconds, the wait doubling up to (CDR).")
(defparameter *expiry-proof-relay-check* 600
  "Between republications, how often to ask the relays whether they still hold our proof.")

(defun expiry-proof-held-p (node id-hex expiry)
  "The relays hold a QuorumExpired proof of ours for ID-HEX at quorum_expiry EXPIRY.  NIL also when
   they cannot be read (then the backoff alone decides)."
  (let ((me (k:public-hex (node-keypair node))))
    (some (lambda (e)
            (and (string= (ev:event-pubkey e) me)
                 (let ((p (ignore-errors (fr:json->broadcast (w:parse-json (ev:event-content e))))))
                   (and p (eq (getf p :type) :quorum-expired) (equal (getf p :ledger-id) id-hex)
                        (eql (getf (getf p :evidence) :quorum-expiry) expiry)))))
          (ignore-errors (bus:bus-fetch (node-bus node)
                                        (flt:make-filter :kinds (list w:+kind-fraud-proof+)
                                                         :tags (list (cons "d" (list (subseq id-hex 0 16))))))))))

(defun publish-expiry-proof-p (node id-hex expiry)
  "Whether to (re)publish our QuorumExpired proof of ID-HEX at EXPIRY now, and note it if so.
   Once on first sight; then at the backoff (10 min doubling to 6 h); between those, at most every
   *EXPIRY-PROOF-RELAY-CHECK* s, when the relays no longer hold it (so a relay that lost it gets it
   back).  Signet cld7 (ea90aca) re-broadcast four identical proofs every ~72 s pass, 43 per ledger
   per hour, because nothing remembered the last one."
  (let* ((key (cons id-hex expiry)) (now (funcall *expiry-proof-clock*))
         (e (gethash key (node-expiry-proofs node))))
    (flet ((publish (interval)
             (setf (gethash key (node-expiry-proofs node))
                   (list :next (+ now interval) :interval interval :checked now))
             t))
      (cond ((null e) (publish (car *expiry-proof-backoff*)))
            ((>= now (getf e :next))
             (publish (min (cdr *expiry-proof-backoff*) (* 2 (getf e :interval)))))
            ((< (- now (getf e :checked)) *expiry-proof-relay-check*) nil)
            ((progn (setf (getf (gethash key (node-expiry-proofs node)) :checked) now)
                    (expiry-proof-held-p node id-hex expiry))
             nil)
            (t (log! node "quorum expired on ~a: our proof is no longer on the relays; republishing" (subseq id-hex 0 8))
               (setf (getf (gethash key (node-expiry-proofs node)) :checked) now)
               t)))))

(defun check-expired-quorums (node &key anchor-block-hash (grace 0) skip height)
  "For every ledger we cosign whose quorum_expiry is more than GRACE blocks behind
   the chain tip (and whose id is not in SKIP), publish a QuorumExpired proof and
   open a dispute fork.  Returns the ledger ids disputed.  HEIGHT, when given, is the tip
   ANCHOR-BLOCK-HASH names (read with it, one bitcoind call); else the node's cached height,
   which may be up to *HEIGHT-TTL-SECONDS* old: the control command read a fresh block hash
   and a cached height, so a block mined just before it was not yet past expiry and nothing
   disputed (regtest 1213-104406, drive-load extra 2: expiry 85699, tip 85700, answer NIL).  The proof is published once per
   (ledger, quorum_expiry) and again only on backoff or when the relays lost it
   (PUBLISH-EXPIRY-PROOF-P); none at all once the vault is confiscated, which ends the dispute
   an expiry would open (ENTER-DISPUTE refuses one then)."
  (let ((h (or height (height node))) (disputed '()))
    (loop for rec being the hash-values of (node-ledgers node)
          for ledger = (record-ledger rec)
          when (and (expired-quorum-p node rec h grace) (not (member (record-id-hex rec) skip :test #'equal))
                    (not (expiry-disputed-p node rec))
                    (not (reserves-confiscated-p node rec)))
            do (let ((proof (fr:make-quorum-expired-proof (lg:ledger-operator-key ledger) (hex->bytes (record-id-hex rec))
                                                          (or anchor-block-hash (make-array 32 :element-type '(unsigned-byte 8)))
                                                          (lg:ledger-quorum-expiry ledger))))
                 (when (publish-expiry-proof-p node (record-id-hex rec) (lg:ledger-quorum-expiry ledger))
                   (broadcast-fraud node proof))
                 (unless (live-fork node (record-id-hex rec) (node-pubkey node))
                   (enter-dispute node rec (lg:ledger-sequence ledger) :reason "quorum_expired"
                                  :anchor-block-hash anchor-block-hash :anchor-block-height h))
                 (push (record-id-hex rec) disputed)))
    disputed))

;;; ---------------------------------------------------------------------------
;;; Collateral wallet: the node key's own P2TR (our-target-address) holds the
;;; UTXOs a disputant pledges as replacement collateral (DEP-06 Phase 1).
;;; Discovery goes through UTXOS-FN (bitcoind scantxoutset: no bitcoind wallet);
;;; a pledge is a whole UTXO declared at its full value, because the winner's
;;; claim signs that input for exactly the declared amount; pledges persist in
;;; the data dir so a restart never pledges one UTXO to two disputes.

(defparameter *reference-claim-fee-sats* 5000
  "The reference cosigner's claim_fee_estimate: its floor is the stricter of the two.")

(defun required-replacement-sats (base)
  "What a pledge on BASE must cover to pass every cosigner: our floor and the
   reference's (obligations x collateral/reserves, rounded up, + 5000 sats)."
  (let* ((l (record-ledger base))
         (reserves (lg:ledger-reserves-amount l))
         (theirs (if (plusp reserves)
                     (+ (ceiling (* (lg:total-obligations l) (lg:ledger-collateral-amount l)) (* reserves 1000))
                        *reference-claim-fee-sats*)
                     0)))
    (max theirs (collateral-floor-sats base))))

(defun outpoint-key (txid vout) (format nil "~a:~a" (txid-hex txid) vout))

(defun save-pledges (node)
  (when (node-data-dir node)
    (with-open-file (out (merge-pathnames "pledges.sexp" (node-data-dir node)) :direction :output :if-exists :supersede)
      (with-standard-io-syntax
        (prin1 (loop for k being the hash-keys of (node-pledges node) using (hash-value v) collect (cons k v)) out)))))

(defun load-pledges (node)
  (let ((f (and (node-data-dir node) (probe-file (merge-pathnames "pledges.sexp" (node-data-dir node))))))
    (when f
      (with-open-file (in f)
        (dolist (p (with-standard-io-syntax (let ((*read-eval* nil)) (read in nil '()))))
          (setf (gethash (car p) (node-pledges node)) (cdr p)))))))

(defun release-pledges (node id-hex)
  (bt:with-recursive-lock-held ((fork-lock node id-hex))
    (unless (drive-replaced-p node) (%release-pledges node id-hex))))

(defun %release-pledges (node id-hex)
  (loop for k being the hash-keys of (node-pledges node) using (hash-value v)
        when (equal v id-hex) do (remhash k (node-pledges node)))
  (save-pledges node))

(defun our-utxos (node)
  "Our P2TR's UTXOs, each a plist :txid (wire order) :vout :sats :confirmations."
  (and (node-utxos-fn node) (funcall (node-utxos-fn node) (our-target-address node))))

(defun consolidate-utxos (node utxos &key (sat-per-vb 2))
  "Key-path spend of UTXOS into one output back to us.  Returns (values txid vout sats)."
  (let* ((spk (lot:key-path-spk (up:x-only (node-pubkey node))))
         (total (reduce #'+ utxos :key (lambda (u) (getf u :sats))))
         (fee (* sat-per-vb (+ 11 (* 58 (length utxos)) 43)))
         (inputs (loop for u in utxos collect (btx:make-txin :prev-hash (getf u :txid) :prev-index (getf u :vout) :script (octets) :sequence rot:+sequence-rbf+)))
         (unsigned (btx:parse-tx (bw:make-reader
                                  (btx:serialize-tx (btx:make-tx :version 2 :locktime 0 :segwit-p t :inputs inputs
                                                                 :outputs (list (btx:make-txout :value (- total fee) :script spk))
                                                                 :witnesses (make-list (length inputs) :initial-element nil))))))
         (prevouts (coerce (loop for u in utxos collect (cons (getf u :sats) spk)) 'vector))
         (signed (btx:parse-tx (bw:make-reader
                                (btx:serialize-tx (btx:make-tx :version 2 :locktime 0 :segwit-p t :inputs (btx:tx-inputs unsigned)
                                                               :outputs (btx:tx-outputs unsigned)
                                                               :witnesses (loop for i below (length inputs)
                                                                                collect (list (key-path-signature node unsigned i prevouts)))))))))
    (dotimes (i (length inputs))
      (unless (rot:verify-spend signed i prevouts) (fail "consolidation input ~a does not verify" i)))
    (broadcast node signed)
    (values (btx:tx-txid signed) 0 (- total fee))))

(defun pick-pledge (utxos need min-confs own taken &key (reserve 0) elsewhere)
  "The coin to pledge as replacement collateral (DEP-03 §Replacement collateral declaration), from
   UTXOS (plists :key \"txid:vout\" :sats :confirmations): OWN (this dispute's earlier pledge) while it
   is unspent and no live arm of ours in ANOTHER dispute pledges it (ELSEWHERE, a list of keys); else
   the smallest confirmed coin (at least MIN-CONFS, at least 1) covering NEED that no other live arm
   of ours pledges (TAKEN, a list of keys), ties to the smaller key; else NIL.  A coin pledged to two
   disputes is spent by whichever claim lands first and strands the other (regtest rearm-rust,
   2026-11-19, deposits-rust).  ELSEWHERE: a yield frees its pledge (DEP-03 §\"When a pledge is
   live\"), another dispute may pledge it, and keeping it as OWN in a later round's arm then pledges
   one coin twice (regtest 1209, cld364: b18ea614's round-1 coin, re-pledged to c9009227).  Vector:
   pledge_pick.json.  RESERVE (local policy, a re-arm's *REARM-PLEDGE-RESERVE*): a new coin only
   while more than RESERVE free coins cover NEED; OWN is kept regardless."
  (or (and own (not (member own elsewhere :test #'equal))
           (find own utxos :key (lambda (u) (getf u :key)) :test #'equal))
      (let ((free (remove-if (lambda (u) (or (< (getf u :confirmations) (max 1 min-confs))
                                             (member (getf u :key) taken :test #'equal)
                                             (< (getf u :sats) need)))
                             (copy-list utxos))))
        (and (> (length free) reserve)
             (first (sort free
                          (lambda (a b) (or (< (getf a :sats) (getf b :sats))
                                            (and (= (getf a :sats) (getf b :sats)) (string< (getf a :key) (getf b :key)))))))))))

;;; DEP-03 §Replacement collateral declaration: a coin pledged in a LIVE dispute is not pledged in
;;; another.  What a fork of ours still holds, from its own dispute operations.

(defun fork-pledges-held (events &key retired others)
  "EVENTS are a fork's own dispute operations, oldest first: (:enter), (:arm KEY-OR-NIL [ROUND]),
   (:yield), (:acquire CLAIM-KEY BINDS).  (values PLEDGES CUSTODY ENDED): a pledge is held from its
   arm until a later yield (or the tombstone a lost lottery leaves), a binding acquire (the winner's
   claim confirmed: it spent the pledge or left it free), a binding acquire by ANOTHER participant
   of the dispute for the arm's round or a later one (OTHERS: the rounds those claims close, by
   JUDGE-ACQUIRE; the round is over whether or not we yielded to it -- regtest 1121-next4c, 12 of
   deposits-rust ref6's 25 holding forks), or retirement (RETIRED); a binding claim's output 0 is
   custody while that acquire stands; ENDED is true when the dispute has ended for us.  Fourth
   value: the held pledges with their rounds, ((key . round) ...).
   Regtest 1120-next4 (deposits-rust ref6): counting every pledge ever declared left a long-lived
   node with 31 coins and none it could pledge.  Vector: pledge_pick.json (its forks cases)."
  (if retired
      (values nil nil t)
      (let ((pledges '()) (custody nil) (ended nil) (last-round 0))
        (dolist (e events)
          (ecase (first e)
            (:enter (setf ended nil))
            (:arm (when (second e) (push (cons (second e) (or (third e) 1)) pledges))
             (setf custody nil ended nil last-round (or (third e) 1)))
            (:yield (setf pledges '() custody nil ended t))
            (:void-yield)                ; a yield whose evidence is not seen: absent (DEP-06)
            (:acquire (if (third e)
                          (setf pledges '() custody (second e) ended t)
                          (setf custody nil)))))
        (let ((over (and others (reduce #'max others))))
          (when over
            (setf pledges (remove-if (lambda (p) (<= (cdr p) over)) pledges))
            (when (and (plusp last-round) (<= last-round over)) (setf ended t))))
        (let ((ps (nreverse pledges))) (values (mapcar #'car ps) custody ended ps)))))

(defun others-binding-acquires (node fork)
  "The binding DisputeAcquires by OTHER participants of the dispute our FORK is in: on the other
   forks of its ledger we hold, after our DisputeEnter, not naming us, judged (ACQUIRE-CONFIRMED-P)
   against the same vault as ours (the latest QuorumBegin before our DisputeEnter).  A list of
   (acquirer round claim-txid)."
  (let* ((enter (fork-op fork :dispute-enter))
         (q (and enter (record-latest fork :quorum-begin :below (up:update-seq enter))))
         (ours (and q (first (fr:rotation-rungs (op:update-op q))))))
    (%others-binding-acquires node (record-id-hex fork) (and enter (up:update-seq enter)) ours fork)))

(defun %others-binding-acquires (node id-hex enter-seq vault except)
  "OTHERS-BINDING-ACQUIRES for a dispute of ID-HEX entered at ENTER-SEQ on VAULT (its rung-0
   txid), over our forks of it but EXCEPT (also a superseded fork's, NOTE-SUPERSEDED)."
  (let ((us (node-pubkey node)))
    (when (and vault enter-seq)
      (loop for f in (forks-of node id-hex)
            for (u o) = (multiple-value-list (fork-op f :dispute-acquire))
            when (and o (not (eq f except))
                      (not (equalp (up:update-operator-id u) us))
                      (not (equalp (op:field o :new-custodian) us))
                      (> (up:update-seq u) enter-seq)
                      (equalp (first (first (fork-acquire-vaults f u))) vault)
                      (acquire-confirmed-p node f))
              collect (list (up:update-operator-id u) (or (acquire-round f) 1) (op:field o :claim-txid))))))

(defun yield-evidence-seen-p (node yield-op)
  "DEP-06 \"What a yield must say\": whether the transaction a DisputeYield names (:LOST-TO or
   :EXCLUDED-BY) is confirmed, so the yield counts.  A yield naming none (an earlier ruleset's, or
   :REESTABLISHED, checked when it was signed) counts as before; with no chain view, as
   published.  Only the confirmation is asked here: the full judgment is JUDGE-YIELD."
  (let ((txid (or (op:field yield-op :lost-to) (op:field yield-op :excluded-by))))
    (cond ((null txid) t)
          ((node-tx-fn node)
           (let ((c (nth-value 1 (ignore-errors (funcall (node-tx-fn node) txid)))))
             (and c (plusp c))))
          ((node-tx-confs-fn node)
           (let ((c (ignore-errors (funcall (node-tx-confs-fn node) txid)))) (and c (plusp c))))
          (t t))))

(defun fork-pledge-events (node fork)
  "FORK's own dispute operations as FORK-PLEDGES-HELD reads them, oldest first; its latest
   acquire binds by ACQUIRE-CONFIRMED-P."
  (let* ((us (loop for type in '(:dispute-enter :dispute-armed :dispute-yield :dispute-acquire)
                   append (remove-if-not (lambda (u) (equalp (up:update-operator-id u) (record-fork-operator fork)))
                                         (fork-own-updates fork type))))
         (us (sort (copy-list us) #'< :key #'up:update-seq))
         (last-acquire (find :dispute-acquire (reverse us) :key #'%op-type)))
    (loop for u in us
          for o = (op:update-op u)
          collect (ecase (op:operation-type o)
                    (:dispute-enter (list :enter))
                    (:dispute-armed (list :arm (and (op:field o :replacement-collateral-txid)
                                                    (outpoint-key (op:field o :replacement-collateral-txid)
                                                                  (op:field o :replacement-collateral-vout)))
                                          (or (op:field o :rearm-round) 1)))
                    ;; DEP-06 "An invalid yield is void": one naming a transaction not confirmed
                    ;; (YIELD-EVIDENCE-SEEN-P) frees no pledge; read as absent until it is.
                    (:dispute-yield (if (yield-evidence-seen-p node o) (list :yield) (list :void-yield)))
                    (:dispute-acquire (list :acquire (and (op:field o :claim-txid) (outpoint-key (op:field o :claim-txid) 0))
                                            (and (eq u last-acquire) (acquire-confirmed-p node fork) t)))))))

(defvar *rearm-pledge-reserve*
  (let ((v (ignore-errors (parse-integer (or (uiop:getenv "CLD_REARM_PLEDGE_RESERVE") "")))))
    (if (and v (>= v 0)) v 2))
  "Local policy, not DEP-03 (CLD_REARM_PLEDGE_RESERVE, default 2): a re-arm round (>= 2) of an old
   dispute pledges a new coin only while MORE than this many free coins cover its need, so the last
   ones stay for new disputes' round-1 arms, which may take them (not arming a new dispute is what
   dereliction is judged on).  Regtest 1121-next4c: deposits-rust ref6's re-arm passes spent 10 of
   the 14 coins the pledge-liveness fix freed.")

(defun claim-output-p (tx vout)
  "Whether output VOUT of TX is a lottery claim's output 0: a ledger's custody until it is spent
   (rotated into the ledger's vault), whatever our records say.  From TX alone: its input 0 spends
   output 0 of its prevout through a taproot SCRIPT path (the witness ends in a control block,
   33+32k bytes, leaf version #xc0) with nSequence #xfffffffd (a full claim) or the reveal CSV (a
   subset claim), and the coin is its ONE output (a confiscation spends the vault the same way
   with more outputs; a re-arm spend carries a tier CSV).  Regtest 1121-next4c (deposits-rust
   ref6): a claim of ad87b48b's lottery, recorded on another ledger's fork, was pledged on
   9e23c858; 14 of ref6's 31 coins were claim outputs and 7 were pledged.  Vector
   custody_coin.json."
  (let* ((ins (btx:tx-inputs tx))
         (in (and (plusp (length ins)) (elt ins 0)))
         (w (first (btx:tx-witnesses tx)))
         (cb (car (last w))))
    (and in (= vout 0) (= 1 (length (btx:tx-outputs tx)))
         (zerop (btx:txin-prev-index in))
         (>= (length w) 2) cb (>= (length cb) 33) (zerop (mod (- (length cb) 33) 32))
         (= (logand (aref cb 0) #xfe) #xc0)
         (member (btx:txin-sequence in) (list #xfffffffd lot:+reveal-csv+))
         t)))

(defvar *custody-coins* (make-hash-table :test #'equal :synchronized t)
  "\"txid:vout\" -> T when the coin is a claim's output 0 (CLAIM-OUTPUT-P), NIL when not: a
   transaction never changes.")

(defun claim-collateral-refusal (node coll)
  "Why a claim may not spend COLL (txid vout sats), our declared collateral, as its input 1, else
   NIL: it is a lottery claim's output 0 (CLAIM-OUTPUT-P), a ledger's custody, and the claim may
   spend no other coin instead (DEP-03 §Claim transaction); or its funding transaction cannot be
   read this pass.  With no TX-FN (a test node), NIL."
  (when (node-tx-fn node)
    (let ((tx (ignore-errors (funcall (node-tx-fn node) (first coll))))
          (key (outpoint-key (first coll) (second coll))))
      (cond ((null tx) (format nil "the funding transaction of our collateral ~a is unreadable; not claiming this pass" key))
            ((claim-output-p tx (second coll))
             (format nil "our declared collateral ~a is a lottery claim's output 0, a ledger's custody; a claim must spend the declared pledge and nothing else, so it is not built (re-arm with a fresh pledge, or arm the next round)" key))))))

(defun pledge-custody-rearm-p (node coll vault-unspent)
  "Our latest arm's declared pledge COLL must be replaced by a same-round re-arm (DEP-03
   §Eligibility snapshot: a re-arm replaces the declaration; its latest arm counts): it is a
   lottery claim's output 0, and VAULT-UNSPENT (no confiscation has fixed the set yet)."
  (and vault-unspent coll (node-tx-fn node)
       (let ((tx (ignore-errors (funcall (node-tx-fn node) (first coll)))))
         (and tx (claim-output-p tx (second coll)) t))))

(defun without-custody-coins (node utxos)
  "UTXOS (plists :txid :vout ...) without the coins that are a lottery claim's output 0, asked of
   NODE-TX-FN once per coin.  A coin whose funding transaction cannot be read this pass is left
   out too (pledging a ledger's custody loses depositors' funds; skipping a coin costs a retry);
   with no TX-FN (a test node) every coin is ordinary."
  (if (null (node-tx-fn node))
      utxos
      (remove-if
       (lambda (u)
         (let* ((key (outpoint-key (getf u :txid) (getf u :vout)))
                (verdict (multiple-value-bind (v found) (gethash key *custody-coins*)
                           (if found
                               v
                               (let ((tx (ignore-errors (funcall (node-tx-fn node) (getf u :txid)))))
                                 (if tx
                                     (setf (gethash key *custody-coins*) (claim-output-p tx (getf u :vout)))
                                     :unreadable))))))
           (case verdict
             (:unreadable (log! node "pledge: ~a left out this pass, its funding transaction is unreadable" key) t)
             ((nil) nil)
             (t (log! node "pledge: ~a (~a sats) is a lottery claim's output 0, a ledger's custody; never pledged"
                      key (getf u :sats))
                t))))
       utxos)))

(defun pledge-collateral (node id-hex &key (round 1))
  "A confirmed UTXO of ours, pledged to ID-HEX, covering its required replacement
   collateral: (txid vout sats), or NIL.  When no single UTXO is large enough but
   together they are, consolidate them (the result is pledgeable once confirmed)
   and return NIL for now; a pledge already made for ID-HEX is returned again.
   ROUND >= 2 (a re-arm round) leaves *REARM-PLEDGE-RESERVE* coins free (logged when it skips)."
  (let* ((mine (loop for k being the hash-keys of (node-pledges node) using (hash-value v) when (equal v id-hex) collect k))
         (utxos (without-custody-coins node (our-utxos node)))
         (unspent (lambda (k) (find k utxos :key (lambda (u) (outpoint-key (getf u :txid) (getf u :vout))) :test #'equal))))
    (when (and mine (not (funcall unspent (first mine))))
      (remhash (first mine) (node-pledges node))           ; spent or gone: pledge afresh
      (setf mine nil))
    (let* ((need (required-replacement-sats (or (find-record node id-hex) (fail "unknown ledger"))))
           ;; What our forks still hold (FORK-PLEDGES-HELD): the pledges of disputes that have
           ;; not ended for us, declared on the fork whether recorded in NODE-PLEDGES or not (an
           ;; arm made by hand, or before pledges were kept), and the custody of a binding claim of
           ;; ours (output 0 pays our own address, as our coins do, but it is a ledger's custody
           ;; until rotated: 1120-090836).  A yielded, tombstoned, acquired or retired dispute holds
           ;; nothing (regtest 1120-next4).
           (held (loop for r being the hash-values of (node-ledgers node)
                       when (and (record-fork-p r) (record-owned-p r))
                         collect (cons (record-fork-of r)
                                       (multiple-value-list
                                        (fork-pledges-held (fork-pledge-events node r)
                                                           :others (mapcar #'second (others-binding-acquires node r)))))))
           (declared (loop for h in held append (second h)))
           (custody (loop for h in held when (third h) collect (third h)))
           ;; A NODE-PLEDGES reservation is held until its dispute ends for us: released when our
           ;; fork concludes or is retired (RELEASE-PLEDGES), and not counted once our fork of it
           ;; has ended, even if the release was missed.  One with no fork yet is held.
           (reserved-by (loop for k being the hash-keys of (node-pledges node) using (hash-value v)
                              for h = (find v held :key #'first :test #'equal)
                              unless (and h (fourth h)) collect (cons k v)))
           (reserved (mapcar #'car reserved-by))
           (keyed (loop for u in utxos collect (list* :key (outpoint-key (getf u :txid) (getf u :vout)) u)))
           ;; and what our superseded forks still hold: superseding ends no pledge (ruled 2026-11-24)
           (superseded (superseded-holds node))
           (taken (append declared custody reserved superseded))
           ;; What a live arm of ours in ANOTHER dispute holds: our own earlier pledge is not kept
           ;; when it is there (PICK-PLEDGE, DEP-03: one coin, one live DisputeArmed).
           (elsewhere (append (loop for h in held unless (equal (first h) id-hex) append (second h))
                              custody
                              (loop for (k . v) in reserved-by unless (equal v id-hex) collect k)
                              (superseded-holds node :except id-hex)))
           ;; OWN, this dispute's earlier pledge, kept while unspent (DEP-03: an armer re-arming the
           ;; same dispute keeps its earlier pledge): our reservation; in a later round, else the
           ;; pledge our fork last declared, which a yield released but which is still ours to
           ;; declare again unless another dispute has taken it since (deposits-rust's own).
           (own (or (first mine)
                    (and (>= round 2)
                         (let ((fork (find-fork node id-hex (node-pubkey node))))
                           (and fork (loop for e in (reverse (fork-pledge-events node fork))
                                           when (and (eq (first e) :arm) (second e)) return (second e)))))))
           (free (remove-if (lambda (u) (or (< (getf u :confirmations) (max 1 (node-min-confs node)))
                                            (member (getf u :key) taken :test #'equal)))
                            keyed))
           (reserve (if (>= round 2) *rearm-pledge-reserve* 0))
           (pick (pick-pledge keyed need (node-min-confs node) own taken :reserve reserve :elsewhere elsewhere)))
      (when (and own (first mine) (not (equal (and pick (getf pick :key)) own)))
        (log! node "pledge for ~a: our reservation ~a is held by another live dispute of ours; pledging afresh"
              (subseq id-hex 0 8) own)
        (remhash own (node-pledges node)))
      (when (and (null pick) (plusp reserve) (pick-pledge keyed need (node-min-confs node) own taken :elsewhere elsewhere))
        (log! node "re-arm round ~a of ~a skipped for the reserve: ~a free coin~:p cover ~a sats, and a re-arm leaves the last ~a for new disputes (CLD_REARM_PLEDGE_RESERVE)"
              round (subseq id-hex 0 8)
              (count-if (lambda (u) (>= (getf u :sats) need)) free) need reserve)
        (return-from pledge-collateral nil))
      (cond (pick
             (let ((u pick))
               (setf (gethash (outpoint-key (getf u :txid) (getf u :vout)) (node-pledges node)) id-hex)
               (save-pledges node)
               (list (getf u :txid) (getf u :vout) (getf u :sats))))
            ((and (rest free) (>= (reduce #'+ free :key (lambda (u) (getf u :sats))) (+ need 1000)))
             (multiple-value-bind (txid vout sats) (consolidate-utxos node free)
               (log! node "collateral for ~a: consolidated ~a UTXOs into ~a:~a (~a sats), pledgeable once confirmed"
                     (subseq id-hex 0 8) (length free) (txid-hex txid) vout sats))
             nil)
            (t (log! node "collateral for ~a: need ~a sats at ~a, have ~a unpledged"
                     (subseq id-hex 0 8) need (our-target-address node) (reduce #'+ free :key (lambda (u) (getf u :sats))))
               nil)))))

;;; Key-path Taproot spend of our own P2TR (replacement collateral inputs).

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
    (multiple-value-bind (spk parity) (lot:p2tr-spk xonly root)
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
  (sb-thread:with-recursive-lock ((record-apply-lock rec))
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
               (> (up:update-seq update) (lg:ledger-sequence ledger))
               (not (blocking-fork node id t)))
      (log! node "NON-CONFORMING cosigned update on ~a at seq ~a: ~a" (subseq id 0 8) (up:update-seq update) condition)
      (let ((proof (fr:make-non-conforming-update-proof (up:update-operator-id update) (up:update-ledger-id update) update)))
        ;; A proof is what every verifier will judge, so judge it first as they will: from a
        ;; replay of the history, not from the replica that refused the update.  A replica can be
        ;; wrong (an update applied twice); a replay that accepts the update means the fault is
        ;; ours.  Repair the replica and accuse no one.
        (multiple-value-bind (ok why) (ignore-errors (fr:verify-proof proof :history (reverse (record-history rec))
                                                                             :prefix-ledger-fn (prefix-ledger-fn rec)))
          (unless ok
            (log! node "NOT REPORTED: our replica of ~a refused seq ~a (~a) but a replay of its history accepts it (~a): repairing the replica"
                  (subseq id 0 8) (up:update-seq update) condition why)
            (repair-replica node rec)
            (return-from report-non-conforming nil)))
        (broadcast-fraud node proof)
        (broadcast-cosigner-contagion node rec update)
        (when (and (member (node-pubkey node) (lg:ledger-quorum-members ledger) :key #'lg:member-pubkey :test #'equalp)
                   (not (blocking-fork node id t)))   ; the proof may have looped back and forked us already
          ;; DEP-19 §6: our DisputeEnter cites the proof; watch co-members who ignore it.
          (watch-derelicts node id proof
                           (enter-dispute node rec (lg:ledger-sequence ledger) :reason "non_conforming_update"
                                                                                :fraud-proof-hash (fr:proof-hash proof) :fraud-proof proof)))))))

;;; Contagion (DEP-19 §5-6).  A cosigner of a non-conforming update is slashable on
;;; every ledger it operates, by that ledger's own quorum.  Without it, signing a
;;; theft cost a colluder nothing (docs/TRUST-MODEL.md §2a: the difference between
;;; ~5% and ~30% collusion tolerated at Q = 7).

(defun ledgers-operated-by (node pubkey33 &key strict)
  "Ledger ids PUBKEY33 operates: its advertisements (Kind 39100, tag o) and our
   replicas of ledgers it operates.  Second value: NIL if the relay fetch failed (so the
   list may be incomplete); STRICT callers retry later instead of treating it as final."
  (declare (ignore strict))
  (let ((ids '()) (ok t))
    (dolist (e (handler-case (bus:bus-fetch (node-bus node)
                                            (flt:make-filter :kinds (list w:+kind-advertisement+)
                                                             :tags (list (cons "o" (list (bytes->hex pubkey33))))))
                 (error () (setf ok nil) '())))
      (let ((d (ev:first-tag-value e "d"))) (when (and d (= (length d) 64)) (pushnew d ids :test #'string=))))
    (loop for rec being the hash-values of (node-ledgers node)
          when (and (not (record-fork-p rec)) (equalp (lg:ledger-operator-key (record-ledger rec)) pubkey33))
            do (pushnew (record-id-hex rec) ids :test #'string=))
    (values ids ok)))

(defun governing-quorum-begin-seq (rec seq)
  (let ((qb (record-latest rec :quorum-begin :below (1+ seq))))   ; the latest at or before SEQ
    (and qb (up:update-seq qb))))

(defun contagion-target-p (node target)
  "Whether a contagion proof is still worth sending against ledger TARGET: not when we hold it and
   its vault is already confiscated (RESERVES-CONFISCATED-P, the test ENTER-DISPUTE refuses on).
   That dispute is over; a DisputeEnter on the proof now would take no part in it (DEP-03 §When the
   set is final), and one by a member that does not know that convicts a later round's armer.  On
   regtest (2026-11-21) our restart re-sent the proof against 12bc96d2, 10 767 blocks after its
   confiscation; deposits-rust ref6 entered on it and cut c30c1b29's round-2 arm."
  (let ((r (find-record node target)))
    (not (and r (not (record-fork-p r)) (reserves-confiscated-p node r)))))

(defun broadcast-cosigner-contagion (node rec update)
  "Everyone who signed the non-conforming UPDATE on REC, against every other ledger
   they operate: each cosigner, and the operator (DEP-19 §5; operator contagion
   puts the operator's whole collateral at stake, not just this ledger's).  Not against a ledger
   whose vault is already confiscated (CONTAGION-TARGET-P)."
  (let ((qb (governing-quorum-begin-seq rec (up:update-seq update))))
    (when qb
      (dolist (signer (cons (up:update-operator-id update) (mapcar #'up:cosig-pubkey (remove-if-not (lambda (c) (up:verify-cosignature update c)) (up:update-cosignatures update)))))
        (dolist (target (remove-if-not (lambda (id) (contagion-target-p node id))
                                       (remove (record-id-hex rec) (ledgers-operated-by node signer) :test #'string=)))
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
         (targets (loop for rec being the hash-values of (node-ledgers node)
                        when (and (not (record-owned-p rec)) (not (record-fork-p rec))
                                  ;; the fault ledger itself is judged by its own proof, from before the fault
                                  (not (string= (record-id-hex rec) (getf (getf proof :evidence) :fault-ledger-id)))
                                  (equalp (lg:ledger-operator-key (record-ledger rec)) accused)
                                  (member (node-pubkey node) (lg:ledger-quorum-members (record-ledger rec)) :key #'lg:member-pubkey :test #'equalp)
                                  (not (blocking-fork node (record-id-hex rec) t)))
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
                (enter-dispute node rec (lg:ledger-sequence (record-ledger rec)) :reason "non_conforming_cosignature" :fraud-proof-hash (fr:proof-hash proof) :fraud-proof proof))))))))

(defun updates-of-ledger (node id-hex)
  "Every update we hold of ID-HEX — its own chain and each fork of it — or, holding none,
   what the relays have."
  (let ((rec (find-record node id-hex)))
    (if (and rec (not (record-fork-p rec)))
        ;; A fork shares its base's history up to its fork point: add only its own updates.
        (append (record-history rec)
                (loop for f in (forks-of node id-hex)
                      append (fork-own-segment f)))
        (ledger-updates-from-relays node id-hex))))

(defun watch-derelicts (node id-hex proof fork)
  "DEP-19 §6: we disputed ID-HEX on PROOF with FORK's DisputeEnter, which cites the proof and
   anchors it.  Watch the co-members who do not."
  (let ((enter (and fork (first (fork-own-updates fork :dispute-enter)))))
    (when enter
      (setf (gethash id-hex (node-derelict-watch node)) (list :proof proof :disclosure enter)))))

(defun governing-quorum-begin (rec seq)
  "REC's latest QuorumBegin at or before SEQ."
  (record-latest rec :quorum-begin :below (1+ seq)))

(defun report-derelict-members (node rec watch)
  "DEP-19 §6 / DEP-11.  We disputed REC on (getf WATCH :proof) with the DisputeEnter (getf WATCH
   :disclosure).  A co-member that cosigned REC at or after that disclosure and then kept operating
   a ledger it runs past its own dispute_response_blocks, without disputing REC, is derelict.  It is
   slashed on the ledgers it OPERATES (which have a quorum), found as contagion finds them
   (advertisements + our replicas), not on the quorumless member-ledger it cited when joining."
  (let* ((id (record-id-hex rec)) (proof (getf watch :proof)) (disc (getf watch :disclosure))
         (anchor (up:update-block-height disc))
         (lvs (op:field (op:decode-operation (up:update-message disc)) :last-valid-sequence))
         (qb (governing-quorum-begin rec lvs))
         (all nil)
         ;; what a member did in a dispute the ledger has left behind is no answer to this one
         (since (let ((a (record-latest rec :dispute-acquire :below (1+ lvs)))) (if a (up:update-seq a) -1)))
         ;; Who acted is read from the disputes alone, not from every transfer on the chain.
         (acts (append (loop for type in '(:dispute-enter :dispute-armed) append (record-updates-of rec type))
                       (loop for f in (forks-of node id)
                             append (loop for type in '(:dispute-enter :dispute-armed) append (fork-own-updates f type))))))
    (when qb
      (dolist (mk (op:field (op:decode-operation (up:update-message qb)) :quorum-members))
        (let* ((vis (and (not (equalp mk (node-pubkey node)))
                         ;; the earliest at or above ANCHOR: heights never fall along the chain, so walk
                         ;; back from the tip only as far as ANCHOR
                         (let ((hit nil))
                           (do-history (u rec)
                             (unless (>= (up:update-block-height u) anchor) (return))
                             (when (find mk (up:update-cosignatures u) :key #'up:cosig-pubkey :test #'equalp)
                               (setf hit u)))
                           hit)))
               (required (and vis (fr::member-response-blocks (reverse (record-updates-of rec :quorum-add-member)) mk (up:update-seq qb)))))
          (when (and vis (notany (lambda (u) (and (> (up:update-seq u) since) (fr::acted-on-p u mk (hex->bytes id)))) acts))
            (dolist (target (ledgers-operated-by node mk))
              (let* ((mrec (find-record node target))
                     (key (format nil "~a:~a:~a" target (bytes->hex mk) id))
                     (newest (and mrec (not (record-fork-p mrec))
                                  (do-history (u mrec) (when (equalp (up:update-operator-id u) mk) (return u))))))
                (when (and newest
                           (not (gethash key (node-reported-derelict node)))
                           (equalp (lg:ledger-operator-key (record-ledger mrec)) mk)   ; it operates target, we hold it
                           (>= (up:update-block-height newest) (+ (up:update-block-height vis) required)))
                  (let ((d (fr:make-dispute-dereliction-proof mk (hex->bytes target) proof disc qb vis newest)))
                    (multiple-value-bind (ok why)
                        (fr:verify-dispute-dereliction d (reverse (record-history mrec))
                                                       (or (node-height-of-block node) (lambda (h) (declare (ignore h)) (height node)))
                                                       :output-in-block (chain-outputs node) :source-chains (source-chains-fn node)
                                                       :defrauded-updates (or all (setf all (updates-of-ledger node id))))
                      (if (not ok)
                          (log! node "not reporting ~a on ~a: our own dereliction proof does not verify: ~a"
                                (subseq (bytes->hex mk) 0 8) (subseq target 0 8) why)
                          (progn
                            (log! node "DERELICTION: ~a kept operating ~a ~a blocks past seeing ~a's fraud without disputing it"
                                  (subseq (bytes->hex mk) 0 8) (subseq target 0 8)
                                  (- (up:update-block-height newest) (up:update-block-height vis)) (subseq id 0 8))
                            (broadcast-fraud node d)
                            ;; marked only once published: a failed publish is retried on the next pass
                            (setf (gethash key (node-reported-derelict node)) t))))))))))))))

(defun node-derelict-watch-keys (node) (loop for k being the hash-keys of (node-derelict-watch node) collect k))

(defun drive-dereliction (node)
  "DEP-19 §6: for each ledger we disputed on a fraud proof, report co-members that stayed
   active past dispute_response_blocks without disputing it."
  (loop for id being the hash-keys of (node-derelict-watch node) using (hash-value w)
        for rec = (find-record node id)
        when (and rec (listp w) (getf w :disclosure)) do (ignore-errors (report-derelict-members node rec w))))

;;; Unauthorised vault spend (DEP-06).  A reserves outpoint is spent by its
;;; QuorumBegin's rotation, a recorded exit, or a confiscation.  Anything else that
;;; clears a tier's threshold is a theft by exactly the keys that signed it, and
;;; every one of them is slashable on every ledger it operates (contagion).

(defun note-confiscation (node id-hex txid)
  "Remember that TXID, a confiscation of ledger ID-HEX, confirmed (see known-confiscations)."
  (unless (member txid (gethash id-hex (node-known-confiscations node)) :test #'equalp)
    (push txid (gethash id-hex (node-known-confiscations node)))
    (when (node-data-dir node)
      (ignore-errors
       (with-open-file (out (merge-pathnames "confiscations.txt" (node-data-dir node))
                            :direction :output :if-exists :append :if-does-not-exist :create)
         (format out "~a ~a~%" id-hex (txid-hex txid)))))))

(defun load-known-confiscations (node)
  (let ((f (and (node-data-dir node) (probe-file (merge-pathnames "confiscations.txt" (node-data-dir node))))))
    (when f
      (with-open-file (in f)
        (loop for line = (read-line in nil) while line
              do (let ((sp (position #\Space line)))
                   (when sp (pushnew (reverse (hex->bytes (subseq line (1+ sp))))
                                     (gethash (subseq line 0 sp) (node-known-confiscations node)) :test #'equalp))))))))

;;; The lottery of a confirmed confiscation, kept across restarts.  Everything in it is public
;;; (the participants' keys, commitments and targets; the recovery voters), but rebuilding it
;;; after a restart means recomputing the eligibility cut from forks that may since have yielded,
;;; been retired, or re-armed, and that rebuild missed (signet soak 2026-11-07, 751e6951: cld7
;;; "won" a lottery off chain, its fellows concluded, and the output never re-armed).  A loaded
;;; lottery is used only when its script is literally output 0 of the confiscation it was saved
;;; with, so a stale or corrupt file can never stand in for the real one.

(defun confirmed-lottery-path (node id-hex)
  (and (node-data-dir node) (merge-pathnames (format nil "lottery_~a.sexp" (subseq id-hex 0 16)) (node-data-dir node))))

(defun save-confirmed-lottery (node id-hex tx lottery)
  (let ((path (confirmed-lottery-path node id-hex)))
    (when (and path tx lottery (not (probe-file path)))
      (ignore-errors
       (with-open-file (out path :direction :output :if-exists :supersede :if-does-not-exist :create)
         (with-standard-io-syntax
           (let ((*print-readably* nil))
             (prin1 (list :id id-hex :tx (bytes->hex (btx:serialize-tx tx))
                          :participants (loop for p in (lot:lottery-participants lottery)
                                              collect (list (bytes->hex (lot:participant-pubkey p))
                                                            (bytes->hex (lot:participant-commitment p))
                                                            (lot:participant-target p)))
                          :voters (mapcar #'bytes->hex (lot:lottery-recovery-voters lottery))
                          :threshold (lot:lottery-recovery-threshold lottery)
                          :network (string (intern (string-upcase (node-network node)) :keyword)))
                    out))))))))

(defun read-confirmed-lottery (path)
  "PATH's (id tx lottery) when its lottery's script is output 0 of its tx, or NIL."
  (ignore-errors
   (let* ((plist (with-open-file (in path) (with-standard-io-syntax (let ((*read-eval* nil)) (read in)))))
          (tx (btx:parse-tx (bw:make-reader (hex->bytes (getf plist :tx)))))
          (l (lot:build-lottery (loop for (pk c target) in (getf plist :participants)
                                      collect (lot:make-participant :pubkey (hex->bytes pk) :commitment (hex->bytes c) :target target))
                                (mapcar #'hex->bytes (getf plist :voters))
                                (getf plist :threshold)
                                :network (intern (getf plist :network) :keyword))))
     (and (equalp (lot:lottery-spk l) (btx:txout-script (first (btx:tx-outputs tx))))
          (list (getf plist :id) tx l)))))

(defun load-confirmed-lotteries (node)
  "Every saved confirmed lottery back among the confiscations we signed (CONFISCATED-LOTTERY
   reads those first), so a restart neither rebuilds nor loses it."
  (when (node-data-dir node)
    (dolist (f (directory (merge-pathnames "lottery_*.sexp" (node-data-dir node))))
      (destructuring-bind (&optional id tx l) (read-confirmed-lottery f)
        (when (and id tx l)
          (unless (find (btx:tx-txid tx) (gethash id (node-signed-confiscations node)) :key (lambda (e) (btx:tx-txid (car e))) :test #'equalp)
            (push (cons tx l) (gethash id (node-signed-confiscations node))))
          (note-confiscation node id (btx:tx-txid tx)))))))

(defun reserves-confiscated-p (node rec)
  "REC's reserves are spent and we know a confirmed confiscation of its ledger: no vault is left
   to dispute.  A later custodian's reserves are a new outpoint, unspent, so this is NIL for them."
  (and rec (node-chain-fn node)
       (current-confiscations node (record-id-hex rec))
       (multiple-value-bind (r txid vout) (ignore-errors (disputed-reserves node rec))
         (and r txid (not (funcall (node-chain-fn node) txid vout))))))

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
    (append history relay (gethash id-hex (node-spend-answers node)))))

(defun spend-answered-p (node id-hex tx gseq reserves tier-index &key spend-height prevouts)
  "DEP-06 §Spend challenge: TX's spend of ID-HEX's vault (under the QuorumBegin at GSEQ, its
   witness at TIER-INDEX of RESERVES) has an answer we can find: the QuorumBegin that is the child
   of its anchor and names it (FR:ROTATION-ANSWER), or the confiscation the rules rebuild from
   public state.  NIL for an unanchored spend.  Signals when we cannot read the relay, and
   GROUND-NOT-JUDGED when that turns on a ground we cannot judge yet."
  (let ((anchor (rot:anchor-of tx))
        (*judged-spend* (if prevouts (cons tx (coerce prevouts 'list)) *judged-spend*)))
    (when anchor
      (let ((updates (spend-answer-updates node id-hex gseq anchor)))
        (or (let ((ans (fr:rotation-answer updates anchor (btx:tx-txid tx) reserves tier-index)))
              (when ans
                (multiple-value-bind (keys need) (fr:answer-cosign-need reserves tier-index)
                  (when (< (fr:tier-cosignatures ans keys) need)
                    (log! node "vault spend ~a of ~a: answered by rotation seq ~a at the ledger's recorded threshold, below the tier floor (~a of ~a; strict-lottery-v8)"
                          (subseq (txid-hex (btx:tx-txid tx)) 0 16) (subseq id-hex 0 8) (up:update-seq ans)
                          (fr:tier-cosignatures ans keys) need))))
              ans)
            ;; A rung of a confiscation we signed: we checked it byte for byte against our own rebuild
            ;; before signing (HANDLE-CONFISCATION-SIGN), so we never challenge it.  A rebuild from the
            ;; relay later can miss (arms it has not delivered, a cut it judges otherwise): Nov 4 soak,
            ;; a member challenged rung 1 of a confiscation it had signed, and the challenge lapsed.
            (find (btx:tx-txid tx) (gethash id-hex (node-signed-confiscations node))
                  :key (lambda (e) (btx:tx-txid (car e))) :test #'equalp)
            (multiple-value-bind (ok unknown)
             (rebuilt-confiscation-p node id-hex tx :spend-height spend-height
                                                   :updates-fn (lambda ()
                                                                 ;; Our own base chain too: an answer carries
                                                                 ;; only the dispute's updates, and a judge whose
                                                                 ;; relay lacks the ledger rebuilt from them alone,
                                                                 ;; with no LedgerOpen, and could never accept it
                                                                 ;; (regtest confiscation-answer, 2026-11-04).
                                                                 (distinct-updates
                                                                  (append (unless (relay-blind-p node id-hex)
                                                                            (ledger-updates-from-relays node id-hex))
                                                                          (let ((r (find-record node id-hex)))
                                                                            (and r (not (record-fork-p r)) (record-history r)))
                                                                          updates))))
              (when unknown (error 'ground-not-judged))
              ok))))))

(defun distinct-updates (updates)
  "UPDATES without repeats (by chain hash), first occurrence kept."
  (let ((seen (make-hash-table :test #'equalp)))
    (remove-if-not (lambda (u) (let ((k (up:chain-hash u))) (unless (gethash k seen) (setf (gethash k seen) t))))
                   updates)))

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
         (custody (and updates (custody-of updates)))
         (out '()))
    (flet ((party (k) (pushnew (bytes->hex (up:x-only k)) out :test #'string=)))
      (dolist (u (append (and custody (remove-if-not (lambda (u) (custody-on-chain-p custody u)) updates))
                         (and base (append (record-updates-of base :quorum-begin) (record-updates-of base :dispute-acquire)
                                           (remove nil (list (record-update-at base 0))))))
                 out)
        (party (up:update-operator-id u))
        (when (eq (%op-type u) :quorum-begin)
          (mapc #'party (op:field (op:update-op u) :quorum-members)))))))

(defun keep-newest (list owner cap others parties)
  "Of LIST, newest first, the first CAP of each of PARTIES and the first OTHERS of everyone else
   together.  OWNER is an entry's key (x-only hex).  One bound for all let any key push an honest
   member's out."
  (let ((n (make-hash-table :test #'equal)))
    (remove-if (lambda (e)
                 (let ((who (find (funcall owner e) parties :test #'equal)))
                   (> (incf (gethash who n 0)) (if who cap others))))
               list)))

(defun refresh-spend-answers (node id-hex &optional (parties (ledger-parties node id-hex)))
  "Read the answers (Kind 9112) the relays hold to challenges of ID-HEX's spends into our store, so
   a judgement sees every answer published, not only those our subscription delivered.  A relay
   returns its newest few hundred, so each of PARTIES is asked for by name: a stranger's flood hid
   an honest signer's."
  (flet ((take (limit &rest author)
           (dolist (e (ignore-errors (relay-read node id-hex
                                                    (flt:make-filter :kinds (list w:+kind-challenge-answer+) :authors author :limit limit
                                                                     :tags (list (cons "d" (list (subseq id-hex 0 16))))))))
             ;; a fetch, unlike a subscription, hands over what the relay said unchecked
             (when (ev:valid-event-p e) (handle-challenge-answer node e parties)))))
    (take *answers-of-others*)
    (dolist (p parties) (take *answers-per-member* p))))

(defun answers-readable-p (node id-hex gseq)
  "DEP-06 §Spend challenge: whether we can read the places answers to a challenge of ID-HEX's spend
   go: the relays (they hold the spent ledger at its governing QuorumBegin GSEQ) and our own store.
   A judge that cannot reaches no verdict on a lapse."
  (and (not (relay-blind-p node id-hex))
       (ledger-updates-from-relays node id-hex :from gseq :to gseq)
       t))

(defun authorised-spend-p (node rec tx &key spend-height)
  "DEP-06 §Spend challenge: TX's spend of one of REC's vaults is answered (a rotation naming it,
   or the confiscation the rules rebuild from public state).  The tier is read from TX's witness
   leaf (0 when unsigned)."
  (loop for u in (record-updates-of rec :quorum-begin)
        thereis (and (multiple-value-bind (reserves rungs vout) (fr:spent-vault (spent-vault-updates rec) (up:update-seq u))
                       (let ((i (and reserves (position-if (lambda (in) (and (member (btx:txin-prev-hash in) rungs :test #'equalp)
                                                                             (= (btx:txin-prev-index in) vout)))
                                                           (btx:tx-inputs tx)))))
                         (when i
                           (let* ((stack (nth i (btx:tx-witnesses tx)))
                                  (tier (or (and (>= (length stack) 3) (position (nth (- (length stack) 2) stack) (rs:reserves-leaves reserves) :test #'equalp)) 0)))
                             (spend-answered-p node (record-id-hex rec) tx (up:update-seq u) reserves tier :spend-height spend-height))))))))

(defun open-spend-challenge (node e)
  "Record the challenge of owed entry E's anchored spend on our own ledger (QuorumChallenge,
   cosigned as any update) and publish it (Kind 9111).  Returns the challenge update, or NIL when
   we hold no ledger of our own to record it on."
  (let ((own (and (node-member-ledger-hex node) (find-record node (node-member-ledger-hex node)))))
    (when (and own (record-owned-p own))
      (let* ((tx (btx:parse-tx (bw:make-reader (hex->bytes (getf e :tx)))))
             (u (append-operation node own (list :type :quorum-challenge
                                                 :challenged-ledger-id (hex->bytes (getf e :id))
                                                 :challenged-txid (btx:tx-txid tx)
                                                 :challenged-anchor (rot:anchor-of tx)))))
        (bus:bus-publish (node-bus node) (w:spend-challenge-event (node-keypair node) (getf e :id) (bytes->hex (btx:tx-txid tx))
                                                                  (bytes->hex (rot:anchor-of tx)) (base64-encode (up:encode-update u))))
        u))))

(defun handle-spend-challenge (node event)
  "Kind 9111: a challenge of a spend of a vault we follow.  If we hold its answer (the rotation's
   QuorumBegin, or the confiscation's dispute on our fork), publish it (Kind 9112): anyone may
   answer, not only the accused."
  (ignore-errors
   (let* ((c (w:parse-json (ev:event-content event)))
          (id (w:jget c "challenged_ledger_id"))
          (txid (hex->bytes (w:jget c "txid"))) (anchor (hex->bytes (w:jget c "anchor")))
          (rec (find-record node id)))
     (send-kept-manifests node id :txid-hex (bytes->hex txid))
     (when (and rec (not (record-fork-p rec)))
       (let ((answer (find-if (lambda (u) (let ((o (ignore-errors (op:update-op u))))
                                            (and o (equalp (up:update-prev-hash u) anchor)
                                                 (member txid (fr:rotation-rungs o) :test #'equalp))))
                              (record-updates-of rec :quorum-begin)))
             (fork (or (find-if (lambda (f) (or (and (record-confiscation f) (equalp (btx:tx-txid (record-confiscation f)) txid))
                                                ;; DEP-03 §Confiscation ladder: a rung of one we signed
                                                (find txid (gethash id (node-signed-confiscations node)) :key (lambda (e) (btx:tx-txid (car e))) :test #'equalp)))
                                (forks-of node id))
                       ;; Any holder answers (DEP-06), signer or not: a rung of our own rebuild at any tier.
                       (and (forks-of node id) (rebuilt-rung-p node id txid) (first (forks-of node id))))))
         ;; DEP-03 §Arm manifests: answering is permissionless.  Any node that holds a manifest
         ;; of the ledger's round 1 (its own, or one it heard) publishes it; the judge checks it
         ;; from public state, whoever sent it.
         (relay-arm-manifests node id txid anchor)
         (cond (answer
                (log! node "answering the challenge of ~a's spend ~a: its rotation's QuorumBegin (seq ~a)"
                      (subseq id 0 8) (subseq (bytes->hex txid) 0 16) (up:update-seq answer))
                (bus:bus-publish (node-bus node) (w:challenge-answer-event (node-keypair node) id (bytes->hex txid) (bytes->hex anchor)
                                                                           (list (base64-encode (up:encode-update answer))))))
               (fork
                (log! node "answering the challenge of ~a's spend ~a: its confiscation's dispute" (subseq id 0 8) (subseq (bytes->hex txid) 0 16))
                ;; Every disputant's updates we hold, not only our own fork's: a judge that missed
                ;; some arms rebuilds the same lottery from them.
                (bus:bus-publish (node-bus node) (w:challenge-answer-event (node-keypair node) id (bytes->hex txid) (bytes->hex anchor)
                                                                           (remove-duplicates
                                                                            (loop for f in (forks-of node id)
                                                                                  append (mapcar (lambda (u) (base64-encode (up:encode-update u)))
                                                                                                 (remove-if (lambda (u) (equalp (up:update-operator-id u)
                                                                                                                                (lg:ledger-operator-key (record-ledger rec))))
                                                                                                            (fork-own-segment f))))
                                                                            :test #'string=))))))))))

(defun relay-arm-manifests (node id-hex txid anchor)
  "Publish, as Challenge Answers to the challenge of TXID, the round-1 arm manifests of ID-HEX we
   hold that rebuild it, each arm named by its digest (DEP-03 §Arm manifests: permissionless).
   Only those: whatever a stranger published went out under our key, and pushed our own out of our
   bound.  The number published."
  (let* ((tx (or (car (find txid (gethash id-hex (node-signed-confiscations node)) :key (lambda (e) (btx:tx-txid (car e))) :test #'equalp))
                 (find txid (gethash id-hex (node-seen-confiscations node)) :key #'btx:tx-txid :test #'equalp)
                 (and (node-tx-fn node) (ignore-errors (values (funcall (node-tx-fn node) txid))))))
         (updates (and tx (settled-updates (append (dispute-updates-held node id-hex) (ignore-errors (ledger-updates-from-relays node id-hex)))
                                          (acquire-judge node))))
         (mine (loop for (nil x arms by) in (gethash id-hex (node-arm-manifests node))
                     when (and (equal by (node-author node)) (equal x (bytes->hex txid))) collect arms))
         (n 0))
    (when tx
      (dolist (m (arm-manifests-of node id-hex 1 :refresh t) n)   ; after a restart we hold none
        (let ((named (loop for a in m for u = (named-arm updates a) when u collect (list (first a) (second a) (up:operator-digest u)))))
          (when (and (= (length named) (length m)) (not (member named mine :test #'equalp))
                     (some (lambda (view) (ignore-errors (rebuild-matches-p view id-hex tx :manifest named)))
                           (ignore-errors (named-views node id-hex updates named :closes (confiscation-height node id-hex)))))
            (push named mine) (incf n)
            (note-arm-manifest node id-hex 1 (bytes->hex txid) named (node-author node) (list* (node-author node) (ledger-parties node id-hex updates)))
            (bus:bus-publish (node-bus node)
                             (w:challenge-answer-event (node-keypair node) id-hex (bytes->hex txid) (bytes->hex anchor) '()
                                                       :round 1 :arms named))
            (log! node "answering the challenge of ~a's spend ~a: an arm manifest (~a arms)" (subseq id-hex 0 8)
                  (subseq (bytes->hex txid) 0 16) (length named))))))))

(defun rebuilt-rung-p (node id-hex txid)
  "TXID is a rung of the confiscation of ID-HEX we rebuild from what we hold, at any confiscation tier."
  (let ((reserves (ignore-errors (disputed-reserves node (find-record node id-hex)))))
    (and reserves
         (loop for tier in (rs:reserves-tiers reserves) for ti from 0
               thereis (and (not (rs:tier-tie-breaker-p tier))
                            (let ((rungs (ignore-errors (nth-value 5 (build-confiscation node id-hex :tier-index ti :respectful (dispute-respectful-p node id-hex))))))
                              (find txid rungs :key #'btx:tx-txid :test #'equalp)))))))

(defun handle-challenge-answer (node event &optional parties)
  "Kind 9112: keep the updates answering a challenge, for every later judgement of that ledger's
   spends, and the arm manifest it carries (DEP-03 §Arm manifests), within the bounds of KEEP-NEWEST:
   a manifest by who published it, an update by who signed it.  PARTIES (LEDGER-PARTIES) adds to
   those our replica names."
  (ignore-errors
   (let* ((c (w:parse-json (ev:event-content event)))
          (id (w:jget c "challenged_ledger_id"))
          (parties (and (stringp id) (union parties (ledger-parties node id) :test #'string=)))
          (arms (w:manifest-arms-of (w:jget c "arms"))))
     (when (and arms (stringp id))
       (note-arm-manifest node id (or (w:jget c "round") 1) (w:jget c "txid") arms (string-downcase (ev:event-pubkey event)) parties))
     (let* ((c c) (id id)
          (updates (loop for b in (coerce (or (w:jget c "updates") #()) 'list)
                         for u = (ignore-errors (up:decode-update (base64-decode b)))
                         when (and u (equalp (up:update-ledger-id u) (hex->bytes id)) (authentic-memo-p u)) collect u)))
     (when updates
       (let ((have (gethash id (node-spend-answers node))))
         (dolist (u updates)
           (unless (member (up:chain-hash u) have :key #'up:chain-hash :test #'equalp) (push u have)))
         (setf (gethash id (node-spend-answers node))
               (keep-newest have (lambda (u) (bytes->hex (up:x-only (up:update-operator-id u)))) 64 64 parties))))))))

(defun note-arm-manifest (node id-hex round txid-hex arms by parties)
  "Keep an arm manifest BY (x-only hex) published, newest first, within its bound (KEEP-NEWEST)."
  (let* ((e (list round txid-hex (sort (copy-list arms) #'bytes< :key #'first) by))
         (have (gethash id-hex (node-arm-manifests node))))
    (unless (member e have :test #'equalp)
      (setf (gethash id-hex (node-arm-manifests node))
            (keep-newest (cons e have) #'fourth *answers-per-member* *answers-of-others* parties)))))

(defun arm-manifests-of (node id-hex round &key refresh updates)
  "The distinct arm sets published for ID-HEX's ROUND (REFRESH: read the relays' answers first, by
   the parties UPDATES, or our replica, name)."
  (when refresh (ignore-errors (refresh-spend-answers node id-hex (ledger-parties node id-hex updates))))
  (remove-duplicates (loop for (r nil arms) in (gethash id-hex (node-arm-manifests node)) when (eql r round) collect arms)
                     :test #'equalp))

(defun lottery-manifest (node id-hex lottery &key (round 1) until window)
  "The arm set LOTTERY was built from: per participant, the arm (pubkey33 seq digest) whose key and
   commitment it carries, among each armer's counted arms of ROUND signed at or below UNTIL, or
   inside WINDOW (opens . closes) for a re-arm round."
  (let ((arms (remove-if (lambda (a) (or (not (eql (seventh a) round)) (and until (> (fifth a) until))
                                         (and window (not (and (< (car window) (fifth a)) (<= (fifth a) (cdr window)))))))
                         (let ((by (make-hash-table :test #'equalp)))
                           (dolist (a (%all-arms node id-hex)) (push a (gethash (first a) by)))
                           (loop for l being the hash-values of by
                                 append (let ((s (sort (copy-list l) #'< :key #'sixth))) (subseq s 0 (min +max-arms+ (length s)))))))))
    (loop for p in (lot:lottery-participants lottery)
          for a = (car (last (sort (remove-if-not (lambda (a) (and (equalp (up:x-only (first a)) (lot:participant-pubkey p))
                                                                  (equalp (second a) (lot:participant-commitment p))
                                                                  (equal (third a) (lot:participant-target p))))
                                                  (copy-list arms))
                                   #'< :key #'sixth)))
          unless a do (return nil)
          collect (list (first a) (sixth a) (eighth a)))))

(defun publish-arm-manifest (node id-hex tx lottery &key (round 1) until window arms)
  "DEP-06 §Arm manifests: publish the arm set LOTTERY (in TX, a confiscation or a re-arm spend into
   ROUND, its arms in WINDOW) was built from, as a Challenge Answer (Kind 9112), once per txid;
   ARMS, that set when the caller holds it.  Each arm is named by its operator digest."
  ;; TX may be unsigned (no witnesses): its txid from its witness-free bytes.
  (let ((txid (bytes->hex (btx:tx-txid (btx:parse-tx (bw:make-reader (btx:serialize-tx tx :witness nil)))))))
    ;; once, by us: another's for the same txid, whatever it names, is not ours
    (unless (find-if (lambda (e) (and (equal (second e) txid) (equal (fourth e) (node-author node)))) (gethash id-hex (node-arm-manifests node)))
      (let ((arms (or arms (lottery-manifest node id-hex lottery :round round :until until :window window))))
        (if (null arms)
            (log! node "arm manifest of ~a's ~a: no arm set for its lottery" (subseq id-hex 0 8) (subseq txid 0 16))
            (progn
              (note-arm-manifest node id-hex round txid arms (node-author node) (list* (node-author node) (ledger-parties node id-hex)))
              (let ((event (w:challenge-answer-event (node-keypair node) id-hex txid (bytes->hex (or (ignore-errors (rot:anchor-of tx)) #()))
                                                     '() :round round
                                                     :arms arms)))
                (keep-manifest node id-hex round txid event)
                (bus:bus-publish (node-bus node) event))
              (log! node "published the arm manifest of ~a's ~a (round ~a): ~{~a~^ ~}" (subseq id-hex 0 8) (subseq txid 0 16) round
                    (mapcar (lambda (a) (format nil "~a/~a" (subseq (bytes->hex (first a)) 0 8) (second a))) arms))))))))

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
            (plist (list :scanned (node-vault-scanned node)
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
          (setf (node-vault-scanned node) (getf plist :scanned))
          (dolist (e (getf plist :spends)) (setf (gethash (car e) (node-reported-vault-spend node)) (cdr e))))))))

(defun vault-watch-targets (node)
  "((rec qb-seq txid vout) ...): for every base ledger we hold, the vaults of its latest two
   QuorumBegins."
  (let ((out '()))
    (loop for rec being the hash-values of (node-ledgers node)
          unless (record-fork-p rec)
            do (ignore-errors
                (let ((qbs (mapcar #'up:update-seq (record-updates-of rec :quorum-begin))))
                  (dolist (seq (subseq qbs 0 (min 2 (length qbs))))
                    ;; DEP-03 §Fee ladder: output 0 of every rung (only one can confirm)
                    (multiple-value-bind (reserves rungs vout) (fr:spent-vault (spent-vault-updates rec) seq)
                      (when reserves (dolist (txid rungs) (push (list rec seq txid vout) out))))))))
    out))

(defparameter *vault-unread-blocks* 288
  "How far back the vault watch waits for a block its chain does not give: what a pruned node keeps.")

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

(defun drive-vault-watch (node)
  "Scan the blocks that are now GRACE deep for spends of any vault outpoint we replicate.
   A spend its ledger's history does not account for becomes an owed theft record (keyed by
   ledger and spending txid, persisted) BEFORE the scan height moves past it; each pass then
   (re)publishes an UnauthorizedVaultSpend against each signer on each ledger that signer
   operates, until every target found has its proof and the publish window has passed.  A spend
   we could not judge holds the scan height below its block, so the next pass retries it."
  (when (node-spender-fn node)
    (let* ((to (- (height node) *vault-spend-grace-blocks*))
           (from (or (and (node-vault-scanned node) (1+ (node-vault-scanned node))) (max 0 (- to *vault-scan-depth*))))
           (watched (make-hash-table :test #'equalp)) (outpoints '()) (hold nil) (dirty nil))
      (when (>= to from)
        ;; The current vault, and the one before it: a QuorumBegin is recorded before its
        ;; rotation confirms (DEP-03), so the old vault stays watched until it is spent by
        ;; that rotation (authorised) or by anything else (theft under the old quorum).
        (loop for (rec seq txid vout) in (vault-watch-targets node)
              do (push (cons rec seq) (gethash (cons txid vout) watched))
                 (pushnew (cons txid vout) outpoints :test #'equalp))
        (dolist (spend (multiple-value-bind (spends unread blind) (spends-in-blocks node from to outpoints (height node))
                         ;; what was found above a block not read is owed all the same
                         (when blind
                           (log! node "VAULT WATCH BLIND: block ~a cannot be read and is ~a below the tip; a theft in it goes unseen"
                                 blind (- (height node) blind)))
                         (if unread
                             (progn (await-verdict node "the spends of our vaults" (format nil "block ~a is not read" unread)) (setf hold unread))
                             (verdict-reached node "the spends of our vaults"))
                         spends))
          (dolist (w (gethash (cons (getf spend :txid) (getf spend :vout)) watched))
            (destructuring-bind (rec . qb-seq) w
            (handler-case (when (note-vault-spend node rec spend qb-seq) (setf dirty t))
              (error (e)
                (log! node "vault watch on ~a: ~a (retrying)" (subseq (record-id-hex rec) 0 8) e)
                (let ((h (getf spend :height))) (when h (setf hold (min (or hold h) h)))))))))
        (setf (node-vault-scanned node) (if hold (min to (1- hold)) to))
        (setf dirty t))
      (when (publish-owed-vault-spends node) (setf dirty t))
      (when dirty (ignore-errors (save-vault-watch node))))))

(defun drive-obligation-watch (node)
  "DEP-06 §Confiscation obligations: for each ledger we hold whose custody changed after a
   confiscation, for each obligation it owed — a migration dangling at the acquire, or a payment
   recorded on its history's forks (ObligationRecord) — once the new operator signs an update its
   service_response_blocks past the acquire without crediting the residue, broadcast
   UnhonouredObligation against it (once each)."
  (loop for base being the hash-values of (node-ledgers node)
        ;; the ledger's chain after a custody change: a replica that followed it, or the fork
        ;; that acquired it (we keep the winner's chain as its fork)
        for rec = (and (not (record-fork-p base)) (or (ledger-chain-record node (record-id-hex base)) base))
        for l = (and rec (record-ledger rec))
        when (and l (lg:ledger-confiscation-txid l))
          do (handler-case
                 (let* ((history nil)   ; the whole chain, built only when a candidate needs a proof
                        (au (record-latest rec :dispute-acquire))
                        (conf (and au (ignore-errors (residue-confiscation node rec au))))
                        (a (lg:accept-taken-over l))
                        (candidates '()))
                   (when (and au conf)
                     (when (and a (not (getf a :resolved)) (getf a :source))
                       (multiple-value-bind (nu qu) (migration-source-updates node a (bytes->hex (getf a :source)))
                         (when qu (push (list (format nil "obligation:~a:migration" (record-id-hex rec)) :notice-update nu :qb-update qu) candidates))))
                     (dolist (json (obligation-records node rec au))
                       (push (list (format nil "obligation:~a:~a" (record-id-hex rec) (bytes->hex (sha256 (ascii->bytes json))))
                                   :uncredited-proof json :records (obligation-records node rec au))
                             candidates))
                     (dolist (c candidates)
                       (destructuring-bind (key &rest args) c
                         (unless (or (gethash key (node-migrations-watched node))
                                     (eq (gethash key (node-watch-memo node)) (tip rec)))   ; nothing new since a pass found nothing
                           (unless history (setf history (record-chain rec)))
                           (let ((proof (apply #'fr:unhonoured-obligation-proof history au conf args)))
                             (unless proof (setf (gethash key (node-watch-memo node)) (tip rec)))
                             (when proof
                               (multiple-value-bind (ok why)
                                   (verify-proof-here node proof :history history)
                                 (if ok
                                     (progn (setf (gethash key (node-migrations-watched node)) :done)
                                            (log! node "UNHONOURED OBLIGATION: ~a's new operator left an obligation's residue uncredited; proof broadcast"
                                                  (subseq (record-id-hex rec) 0 8))
                                            (broadcast-fraud node proof)
                                            (ignore-errors (dispute-new-operator node rec proof)))
                                     (log! node "unhonoured-obligation proof on ~a does not verify: ~a" (subseq (record-id-hex rec) 0 8) why))))))))))
               (error (e) (log! node "obligation watch on ~a: ~a" (subseq (record-id-hex rec) 0 8) e)))))

(defun drive-migration-watch (node)
  "DEP-20 §8.3: for each ledger we hold whose latest rotation migrated deposits, note the block
   the migration output confirmed in (while it is still unspent), and once the receiver has signed
   an update its own service_response_blocks later without crediting every migrated entry,
   broadcast the UncreditedOnchainPayment proof against it."
  (loop for rec being the hash-values of (node-ledgers node)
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
                                        (if ok
                                            (progn (log! node "UNCREDITED MIGRATION: ~a has not credited ~a's migration; proof broadcast"
                                                         (subseq rid 0 8) (subseq (record-id-hex rec) 0 8))
                                                   (setf (gethash key (node-migrations-watched node)) :done)
                                                   (broadcast-fraud node (fr:with-source-chain proof (record-chain rec))))
                                            (log! node "uncredited-migration proof against ~a does not verify: ~a" (subseq rid 0 8) why))))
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
   Answered (a rotation or confiscation names it): nothing.  Unanchored: an owed theft, proven at
   once.  Anchored and unanswered: an owed challenge, never a proof until it lapses.  T when newly
   recorded; signals (the scan retries) when we cannot read the relay."
  (let* ((id (record-id-hex rec))
         (tx (btx:parse-tx (bw:make-reader (hex->bytes (getf spend :tx)))))
         (key (vault-spend-key id (btx:tx-txid tx))))
    (unless (gethash key (node-reported-vault-spend node))
      (let* ((qb (or qb-seq (governing-quorum-begin-seq rec (lg:ledger-sequence (record-ledger rec)))))
             (probe (fr:make-unauthorized-vault-spend-proof (node-pubkey node) (hex->bytes id) (hex->bytes id) qb tx
                                                           (getf spend :prevouts) (getf spend :block-hash))))
        (multiple-value-bind (reserves rungs vvout operator ruleset) (fr:spent-vault (spent-vault-updates rec) qb)
          (declare (ignore operator))
          (multiple-value-bind (signers idx tier-index)
              (fr:vault-spend-signers tx (fr::parse-prevouts (getf (getf probe :evidence) :prevouts)) reserves rungs vvout)
            (declare (ignore idx))
            ;; DEP-18: a vault created under a ruleset without vault-spend proofs is never
            ;; proven against and opens no challenge (dormant: it can only excuse).
            (unless (lg:ruleset-rule-p ruleset :vault-spend-proofs) (setf signers nil))
            (when signers
              (let ((anchor (rot:anchor-of tx)))
                (cond ((handler-case (spend-answered-p node id tx qb reserves tier-index :spend-height (getf spend :height)
                                                                     :prevouts (getf spend :prevouts))
                         ;; challenged all the same: the challenge convicts nobody, and is owed an answer
                         (ground-not-judged () nil))
                       (log! node "vault watch: ~a's spend ~a is answered by its anchor (~a)" (subseq id 0 8)
                             (subseq (txid-hex (btx:tx-txid tx)) 0 16) (if (rot:anchor-of tx) "a rotation or confiscation" "-"))
                       nil)
                      (t
                       (if anchor
                           (log! node "VAULT SPEND CHALLENGED: ~a's reserves were spent by ~a, anchored at ~a, and nothing we hold answers it; challenging (~a signers)"
                                 (subseq id 0 8) (subseq (txid-hex (btx:tx-txid tx)) 0 16) (subseq (bytes->hex anchor) 0 16) (length signers))
                           (log! node "VAULT SPEND: ~a's reserves were spent by ~a, which carries no anchor: theft on its face; ~a signers"
                                 (subseq id 0 8) (subseq (txid-hex (btx:tx-txid tx)) 0 16) (length signers)))
                       (setf (gethash key (node-reported-vault-spend node))
                             (list :id id :qb qb :tx (getf spend :tx) :height (getf spend :height)
                                   :block-hash (bytes->hex (getf spend :block-hash))
                                   :prevouts (getf (getf probe :evidence) :prevouts)
                                   :form (if anchor :challenge :unanchored) :tier tier-index
                                   :signers (mapcar #'bytes->hex signers) :published '()))
                       t))))))))))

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
               (end (+ (max (up:update-block-height cu) (or (getf e :height) 0)) w))
               (hash (and (>= (height node) end) (node-block-hash-fn node) (funcall (node-block-hash-fn node) end))))
          (values (and hash cu) hash opened)))))

(defun publish-owed-vault-spends (node)
  "Publish every owed theft proof not yet published; T if anything changed.  An owed challenge
   is re-judged each pass: answered, it is done; lapsed, its proofs go out in the lapsed form."
  (let ((changed nil) (h (height node)))
    (loop for key being the hash-keys of (node-reported-vault-spend node) using (hash-value e)
          when (and (listp e) (not (getf e :done)))
            do (handler-case
                   (if (and (node-height-of-block node) (getf e :block-hash)
                            (null (funcall (node-height-of-block node) (hex->bytes (getf e :block-hash)))))
                       ;; DEP-06: its block was reorganised out.  Not a fault, and not proof: forget
                       ;; it and rescan from below it, so the spend is judged again where it confirms.
                       (progn (remhash key (node-reported-vault-spend node))
                              (when (getf e :height)
                                (setf (node-vault-scanned node) (min (or (node-vault-scanned node) 0) (1- (getf e :height)))))
                              (log! node "vault spend ~a: its block was reorganised out; re-checking" (subseq key 0 8))
                              (setf changed t))
                   (let* ((tx (btx:parse-tx (bw:make-reader (hex->bytes (getf e :tx)))))
                          (prevouts (coerce (fr::parse-prevouts (getf e :prevouts)) 'list))
                          (bh (hex->bytes (getf e :block-hash))) (complete t)
                          (lapse nil) (cu nil))
                     ;; an entry kept before forms existed is judged by its anchor
                     (unless (getf e :form) (setf (getf e :form) (if (rot:anchor-of tx) :challenge :unanchored)))
                     (when (eq (getf e :form) :challenge)
                       (multiple-value-bind (c l opened) (lapsed-challenge node e)
                         (setf cu c lapse l)
                         (when opened (setf (getf e :challenge) opened changed t)))
                       ;; DEP-06 "Verify before publishing": a lapse is judged afresh, never from a
                       ;; cached miss of the confiscation rebuild, and over every answer the relays
                       ;; hold now (re-read, not only what our subscription delivered).
                       (when lapse
                         (remhash (btx:tx-txid tx) *rebuilt-misses*)
                         (refresh-spend-answers node (getf e :id)))
                       (multiple-value-bind (reserves) (fr:spent-vault (let ((r (find-record node (getf e :id)))) (if r (spent-vault-updates r) '())) (getf e :qb))
                         (when (and reserves (handler-case (let ((*asking* (if lapse :lapse :watch)))
                                                             (spend-answered-p node (getf e :id) tx (getf e :qb) reserves (getf e :tier)
                                                                             :spend-height (getf e :height)
                                                                             :prevouts (ignore-errors (fr::parse-prevouts (getf e :prevouts)))))
                                               ;; it may be the confiscation: no lapse until we can say
                                               (ground-not-judged (c) (await-verdict node (format nil "vault spend ~a" key) c) (setf lapse nil))
                                               ;; nor while judging it fails: that was "not answered"
                                               (error (c) (await-verdict node (format nil "vault spend ~a" key) c) (setf lapse nil) nil)))
                           (log! node "the challenge of ~a's spend ~a is answered; nothing to prove" (subseq (getf e :id) 0 8)
                                 (subseq (txid-hex (btx:tx-txid tx)) 0 16))
                           (setf (getf e :done) t (getf e :answered) t lapse nil changed t)))
                       ;; DEP-06: a lapse asserts that no answer exists, which only a judge that reads
                       ;; where answers go can say.  One that cannot reaches no verdict and judges again
                       ;; later; the entry stays owed (regtest confiscation-answer, 2026-11-04: a judge
                       ;; blind to the relay proved an honest lottery participant).
                       (when (and lapse (not (answers-readable-p node (getf e :id) (getf e :qb))))
                         (unless (getf e :unreadable-logged)
                           (log! node "the challenge of ~a's spend ~a has lapsed, but we cannot read where its answers go: no verdict"
                                 (subseq (getf e :id) 0 8) (subseq (txid-hex (btx:tx-txid tx)) 0 16))
                           (setf (getf e :unreadable-logged) t changed t))
                         (setf lapse nil)))
                     (when (and (chain-fault node) (or lapse (eq (getf e :form) :unanchored)))
                       (await-verdict node (format nil "vault spend ~a" key) (chain-fault node))
                       (setf lapse nil complete nil))
                     (when (or lapse (getf e :answered)) (verdict-reached node (format nil "vault spend ~a" key)))
                     (when (or (and (eq (getf e :form) :unanchored) (not (chain-fault node))) lapse)
                       (dolist (xh (getf e :signers))
                         (let ((x (hex->bytes xh)))
                          ;; Never a proof against our own key: we know our own signatures were not a
                          ;; theft, so a judgement that says so is our judge's error (signet soak,
                          ;; 2026-11-19: C's operator proved itself and its four co-signers over an
                          ;; honest rescue it had broadcast).  Said loudly; the others are judged on.
                          (if (equalp x (up:x-only (node-pubkey node)))
                              (unless (member "self" (getf e :published) :test #'string=)
                                (log! node "VAULT SPEND JUDGEMENT DISAGREES WITH OUR OWN CONDUCT: ~a's spend ~a is one we signed; no proof against ourselves"
                                      (subseq (getf e :id) 0 8) (subseq (txid-hex (btx:tx-txid tx)) 0 16))
                                (push "self" (getf e :published)) (setf changed t))
                           ;; x-only key; the operated ledgers are advertised under the full key, either parity
                           (dolist (full (list (cat (octets 2) x) (cat (octets 3) x)))
                             (multiple-value-bind (targets ok) (ledgers-operated-by node full :strict t)
                               (unless ok (setf complete nil))
                               (dolist (target targets)
                                 (let ((pk (format nil "~a:~a" (bytes->hex full) target)))
                                   (unless (member pk (getf e :published) :test #'string=)
                                     (log! node "vault spend: ~a signed it; ~a proof against its ledger ~a" (subseq xh 0 8)
                                           (if lapse "lapsed-challenge" "unanchored") (subseq target 0 8))
                                     (broadcast-fraud node (fr:make-unauthorized-vault-spend-proof
                                                            full (hex->bytes target) (hex->bytes (getf e :id)) (getf e :qb) tx prevouts bh
                                                            :challenge-update cu :lapse-block-hash lapse))
                                     (push pk (getf e :published))
                                     (setf changed t))))))))))
                     (when (and complete (or (eq (getf e :form) :unanchored) lapse)
                                (> h (+ (or (getf e :height) 0) *vault-spend-publish-blocks*)))
                       (setf (getf e :done) t changed t))
                     (setf (gethash key (node-reported-vault-spend node)) e)))
                 (error (err) (log! node "vault spend ~a: publishing failed (~a); retrying" (subseq key 0 8) err))))
    changed))

(defparameter *vault-spend-verdict-ttl* 600
  "Seconds a spend's verdict is reused: long enough to absorb one theft's proof storm, short
   enough that a QuorumBegin or confiscation learned later changes the answer.")

(defun %vault-spend-proof-verdict (node proof)
  "Whether the UnauthorizedVaultSpend PROOF verifies as a received proof does: (values ok why),
   third value :UNKNOWN when it cannot be judged yet.  Cached per proof for a while."
  (let* ((ev (getf proof :evidence)) (spent-id (getf ev :spent-ledger-id)))
    ;; The blocks are part of what is judged: a verdict on one block's claim is none on another's
    ;; (a copy naming a wrong block must not answer for the proof that names the right one).
    (let* ((key (list (getf proof :accused) spent-id (getf ev :spend-tx-hex) (getf ev :governing-quorumbegin-seq)
                            (getf ev :challenge-update)
                            (bytes->hex (getf ev :spend-block-hash))
                            (and (getf ev :lapse-block-hash) (bytes->hex (getf ev :lapse-block-hash)))))
                 (lapsed (getf ev :challenge-update))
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
                       (tx (ignore-errors (btx:parse-tx (bw:make-reader (hex->bytes (getf ev :spend-tx-hex))))))
                       (gseq (getf ev :governing-quorumbegin-seq)))
                  (when lapsed (refresh-spend-answers node spent-id))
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
                           ;; proof names: the cut of a confiscation is as of the spend's block.
                           :answered-fn (lambda (txid anchor reserves tier-index spend-height)
                                          (declare (ignore txid anchor))
                                          (let ((*asking* :proof)) (spend-answered-p node spent-id tx gseq reserves tier-index :spend-height spend-height
                                                            :prevouts (ignore-errors (fr::parse-prevouts (getf ev :prevouts))))))
                           :answers-readable (or (not lapsed) (answers-readable-p node spent-id gseq))
                           :output-in-block (chain-outputs node))
                        (error (e) (return-from %vault-spend-proof-verdict
                                     (values nil (format nil "not judged yet: ~a" e) :unknown))))
                    (if unknown
                        (values nil why :unknown)
                        (progn (unless *cut-read* (setf (gethash key (node-vault-spend-verdicts node)) (list (get-universal-time) ok why)))
                               (values ok why)))))))))

(defun vault-spend-proof-verdict (node proof) (with-whole-reads (%vault-spend-proof-verdict node proof)))

(defun handle-vault-spend-fraud (node proof)
  "An UnauthorizedVaultSpend against a ledger the accused operates: if we cosign it, verify
   and dispute (the accused signed a theft of someone's vault)."
  (let* ((ev (getf proof :evidence))
         (accused (hex->bytes (getf proof :accused)))
         (spent-id (getf ev :spent-ledger-id))
         (targets (loop for rec being the hash-values of (node-ledgers node)
                        when (and (not (record-owned-p rec)) (not (record-fork-p rec))
                                  (not (string= (record-id-hex rec) spent-id))
                                  (equalp (lg:ledger-operator-key (record-ledger rec)) accused)
                                  (member (node-pubkey node) (lg:ledger-quorum-members (record-ledger rec)) :key #'lg:member-pubkey :test #'equalp)
                                  (not (blocking-fork node (record-id-hex rec) t)))
                          collect rec)))
    (when targets
      (multiple-value-bind (ok why unknown) (vault-spend-proof-verdict node proof)
          (unless unknown (settle-parked-proof node proof))
          (if (not ok)
              (unless (judge-later-p node proof why unknown)
                (log! node "vault-spend proof against ~a rejected: ~a" (subseq (getf proof :accused) 0 8) why))
              (dolist (rec targets)
                (log! node "contagion: ~a signed an unauthorised spend of ~a's vault; disputing its ledger ~a"
                      (subseq (getf proof :accused) 0 8) (subseq spent-id 0 8) (subseq (record-id-hex rec) 0 8))
                (enter-dispute node rec (lg:ledger-sequence (record-ledger rec)) :reason "unauthorized_vault_spend" :fraud-proof-hash (fr:proof-hash proof) :fraud-proof proof)))))))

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
    (t (handle-operator-fraud node proof))))

;;; ---------------------------------------------------------------------------
;;; Proofs we cannot judge YET.  Regtest 1120-075609 (2026-11-20T08:02:51Z): the reference
;;; member ref7, 3 s behind ledger 7341c3d1 at seq 4, got four NonConformingUpdate proofs whose
;;; fault is at seq 9, refused each for good ("follows an update that is not in this ledger's
;;; history"), caught up milliseconds later and never judged them again: no fork, no arm.  This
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

(defun settle-parked-proof (node proof)
  "PROOF reached a verdict: it waits for nothing."
  (let* ((id (getf proof :ledger-id)) (set (gethash id (node-parked-proofs node))))
    (verdict-reached node (parked-name proof))
    (when set
      (let* ((hash (fr:proof-hash proof)) (keep (remove hash set :key (lambda (p) (getf p :hash)) :test #'equalp)))
        (if keep (setf (gethash id (node-parked-proofs node)) keep) (remhash id (node-parked-proofs node)))))))

(defun park-proof (node proof needs &key (now (get-universal-time)) on-chain)
  "Park PROOF under its accused ledger, ON-CHAIN when it waits for our chain view and not for an
   update.  Returns :parked, :already-parked, :parked-displacing
   (the set was full and PROOF reaches less far than the one it displaced) or :full."
  (let* ((id (getf proof :ledger-id)) (hash (fr:proof-hash proof))
         (set (remove-if (lambda (p) (>= (- now (getf p :at)) *parked-proof-ttl*))
                         (gethash id (node-parked-proofs node))))
         (entry (list :hash hash :proof proof :content *received-broadcast* :needs needs :at now :on-chain on-chain :judged now
                      :tips (proof-need-tips node needs))))
    (flet ((done (set outcome) (setf (gethash id (node-parked-proofs node)) set) outcome))
      (cond ((find hash set :key (lambda (p) (getf p :hash)) :test #'equalp) (done set :already-parked))
            ((< (length set) *parked-proofs-per-ledger*) (done (cons entry set) :parked))
            (t (let ((worst (reduce (lambda (a b) (if (>= (proof-shortfall node (getf a :needs))
                                                          (proof-shortfall node (getf b :needs)))
                                                      a b))
                                    set)))
                 (if (> (proof-shortfall node (getf worst :needs)) (proof-shortfall node needs))
                     (done (cons entry (remove worst set)) :parked-displacing)
                     (done set :full))))))))

(defun relay-blind-p (node id-hex)
  "FAULT :blind-relay (a ledger id prefix, redteam): true when NODE must read none of ID-HEX's updates
   on the relays, only its replica and published answers (redteam/check-rotation-lag.sh,
   check-confiscation-answer.sh).  Every relay read of a ledger's updates asks this."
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
              ;; regtest 1120-112248: a catch-up that ignored the switch let confiscation-answer's
              ;; blind judge read the dispute it is there to miss.
              ((relay-blind-p node (car n))
               (log! node "not catching up ~a for a parked proof: blind to it on the relays" (subseq (car n) 0 8)))
              (t (kick-proof-catch-up node (car n) (cdr n)))))
      t)))

(defun kick-proof-catch-up (node id seq)
  "Catch our replica of ID up to SEQ on a thread of its own (one per ledger at a time), then have
   the parked proofs judged again: on the main worker when the node runs one, else on that thread.
   Returns the thread, or NIL when one is already running for ID, or when we are blind to ID on the
   relays (RELAY-BLIND-P)."
  (let ((running (gethash id (node-proof-catch-ups node))))
    (unless (or (and running (bt:thread-alive-p running)) (relay-blind-p node id))
      ;; Under the table's lock: a thread that finished before it was entered left its entry for good.
      (sb-ext:with-locked-hash-table ((node-proof-catch-ups node))
        (setf (gethash id (node-proof-catch-ups node))
              (bt:make-thread
               (lambda ()
                 (unwind-protect
                      (let ((r (find-record node id)))
                        (when r (ignore-errors (catch-up-to node r seq)))
                        (if (node-worker node)
                            (enqueue node (lambda () (rejudge-parked-proofs node)))
                            (ignore-errors (rejudge-parked-proofs node))))
                   (remhash id (node-proof-catch-ups node))))
               :name "cld-proof-catch-up"))))))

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
                          (if (and (getf p :on-chain) (chain-fault node))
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

;;; An uncredited migration can still be answered (docs/RULINGS.md 16): by a MigrationCredit at any time.  A
;;; member that could judge such a proof waits the accused's own service_response_blocks from then before it
;;; enters, and looks again.  Without it a source that paid a migration and kept its QuorumBegin to itself
;;; until the deadline had passed convicted a receiver that could not have credited it.

(defun accusations-file (node) (and (node-data-dir node) (merge-pathnames "accusations.sexp" (node-data-dir node))))

(defun accusations (node)
  "Proof hash hex -> (:until HEIGHT :proof JSON :content BROADCAST :mine BOOLEAN), loaded from disk once."
  (or (node-accusations node)
      (let* ((f (accusations-file node)) (h (make-hash-table :test #'equal :synchronized t)))
        (dolist (a (and f (probe-file f) (ignore-errors (with-open-file (in f) (with-standard-io-syntax (let ((*read-eval* nil)) (read in)))))))
          (setf (gethash (car a) h) (cdr a)))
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
  (let ((key (bytes->hex (fr:proof-hash proof))) (h (accusations node)))
    (or (gethash key h)
        (prog1 (setf (gethash key h) (list :until (+ (height node) (fr:answer-window proof (reverse (record-history rec)))) :mine mine
                                           :proof (w:json (fr:proof->json proof)) :content *received-broadcast*))
          (save-accusations node)))))

(defun forget-accusation (node proof)
  (when (remhash (bytes->hex (fr:proof-hash proof)) (accusations node)) (save-accusations node)))

(defun answer-accusation (node rec proof)
  "We are accused of not crediting a migration.  Credit it, if we can: our members look for a credit until
   their window closes.  What the proof carries of the source's ledger is published first, for them and
   us to read: a source that kept it from the relays is how an honest receiver came to be accused."
  (let* ((a (note-accusation node rec proof :mine t)) (qu (up:decode-update (hex->bytes (fr::e proof :source-qb-update)))))
    (unless (getf a :published)
      (setf (gethash (bytes->hex (fr:proof-hash proof)) (accusations node)) (list* :published t a))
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
   is answered, once a block."
  (let ((h (accusations node)) (tip (height node)))
    (loop for k in (loop for k being the hash-keys of h collect k)
          for a = (gethash k h)
          for proof = (and a (fr:json->proof (w:parse-json (getf a :proof))))
          for rec = (and proof (find-record node (getf proof :ledger-id)))
          do (cond ((null a))
                   ((or (null rec) (> tip (+ (getf a :until) 144))) (remhash k h) (save-accusations node))   ; acted on, or nothing of ours
                   ((getf a :mine) (unless (eql (getf a :tried) tip)
                                     (setf (gethash k h) (list* :tried tip (alexandria:remove-from-plist a :tried)))
                                     (answer-accusation node rec proof)))
                   ((>= tip (getf a :until)) (let ((*received-broadcast* (getf a :content))) (ignore-errors (dispatch-fraud node proof))))))))

(defun offer-proof-p (proof)
  (and (eq (getf proof :type) :uncredited-onchain-payment) (not (fr::e proof :source-qb-update))))

(defun note-obligation-proof (node rec proof)
  "DEP-06: an offer-evidence proof against REC that verifies is owed at confiscation; keep it
   to record on our fork before arming.  True when kept; second value true when our chain cannot
   say yet."
  (when (and (offer-proof-p proof) (string-equal (getf proof :ledger-id) (record-id-hex rec)))
    (multiple-value-bind (ok why unknown) (verify-proof-here node proof :history (reverse (record-history rec)))
      (declare (ignore why))
      (when ok (pushnew (w:json (fr:proof->json proof)) (gethash (record-id-hex rec) (node-obligation-proofs node)) :test #'string=))
      (values (and ok t) (and unknown t)))))

(defun dispute-new-operator (node chain proof)
  "A verified UnhonouredObligation (DEP-06) against the operator CHAIN's ledger has had since a
   custody change: as a member of that chain's quorum, dispute it from its tip, as the reference
   disputes any proven fraud of a ledger's current operator.  CHAIN is the replica, or (cl keeps
   the winner's chain as its fork) the acquired fork.  Returns our new fork, or NIL."
  (let* ((id (record-id-hex chain)) (l (record-ledger chain))
         (accused (hex->bytes (getf proof :accused))) (us (node-pubkey node))
         ;; DEP-06: judged by the quorum the dispute forked from.  A fork folded by an earlier build
         ;; carries none (its DisputeAcquire cleared quorum-at-fork), so every member found itself
         ;; outside it and no one disputed (regtest 2026-10-14); the base replica holds it.
         (base (find-record node id))
         (members (or (lg:ledger-disputing-quorum l) (and base (lg:ledger-disputing-quorum (record-ledger base))))))
    (cond ((equalp accused us) nil)
          ((not (equalp accused (lg:ledger-operator-key l)))
           (log! node "unhonoured-obligation proof on ~a names ~a, not its operator" (subseq id 0 8) (subseq (bytes->hex accused) 0 8)) nil)
          ((not (member us members :key #'lg:member-pubkey :test #'equalp))
           (log! node "unhonoured-obligation proof on ~a: not a member of its quorum; not disputing" (subseq id 0 8)) nil)
          ;; already disputing it: our fork holds the custody change
          ((let ((own (find-fork node id us)))
             (and own (not (eq own chain))
                  (record-updates-of own :dispute-acquire)))
           nil)
          (t
           (log! node "UNHONOURED OBLIGATION on ~a verified: disputing its new operator ~a from seq ~a"
                 (subseq id 0 8) (subseq (bytes->hex accused) 0 8) (lg:ledger-sequence l))
           ;; Our fork from the dispute that moved custody is history now.
           (let ((own (find-fork node id us)))
             (when (and own (not (eq own chain)))
               (retire-fork node own :superseded t)))
           (enter-dispute node chain (lg:ledger-sequence l) :reason "unhonoured_obligation"
                                                            :fraud-proof-hash (fr:proof-hash proof) :fraud-proof proof)))))

(defun handle-operator-fraud (node proof)
  (let* ((proof proof)
         (id (getf proof :ledger-id))
         (rec (find-record node id)))
    ;; DEP-06 UnhonouredObligation accuses the new operator: judged on the chain after the
    ;; custody change, never by disputing the old operator's chain.
    (when (and rec (eq (getf proof :type) :unhonoured-obligation))
      (let ((chain (ledger-chain-record node id)))
        (multiple-value-bind (ok why unknown) (verify-proof-here node proof :history (reverse (record-history chain)))
          (unless unknown (settle-parked-proof node proof))
          (if ok
              (dispute-new-operator node chain proof)
              (unless (judge-later-p node proof why unknown)
                (log! node "unhonoured-obligation proof on ~a rejected: ~a" (subseq id 0 8) why)))))
      (return-from handle-operator-fraud nil))
    ;; DEP-06 §Enter: a proof against us, or on a ledger we operate, is never ours to act on
    ;; (UnhonouredObligation, above, is judged on the chain after a custody change and asks
    ;; (equalp accused us) itself).
    (when (and rec (self-dispute-refusal (node-pubkey node) (ignore-errors (hex->bytes (getf proof :accused)))
                                         (let ((l (record-ledger rec))) (and l (lg:ledger-operator-key l)))))
      (when (and (record-owned-p rec) (not (record-fork-p rec)) (fr:migration-proof-p proof) (verify-proof-here node proof :history (reverse (record-history rec))))
        (answer-accusation node rec proof))
      (return-from handle-operator-fraud nil))
    ;; Already disputing (another proof came first): an offer proof is still owed at confiscation.
    (when (and rec (not (record-owned-p rec)) (offer-proof-p proof) (live-fork node id (node-pubkey node)))
      (ignore-errors (note-obligation-proof node rec proof)))
    ;; DEP-06 Entering a dispute: a type that needs an embedding is entered only on a verified one.
    ;; We verify none (and have no lightning verifier), so we decline every such proof.
    (when (and rec (fr:requires-embedding-p (getf proof :type)))
      (log! node "fraud proof ~a on ~a: needs an embedding we do not verify; not disputing"
            (getf proof :type) (subseq id 0 8))
      (return-from handle-operator-fraud nil))
    (when (and rec (not (record-owned-p rec))
               (member (node-pubkey node) (lg:ledger-quorum-members (record-ledger rec)) :key #'lg:member-pubkey :test #'equalp)
               (not (blocking-fork node id (not (eq (getf proof :type) :quorum-expired)))))
      (multiple-value-bind (ok why unknown)
          (let ((hob (or (node-height-of-block node)
                         ;; no chain view: trust our own tip for the anchor
                         (lambda (hash) (declare (ignore hash)) (height node)))))
            (if (eq (getf proof :type) :dispute-dereliction)
                (let ((original (getf (getf proof :evidence) :original-proof)))
                  (if original
                      (fr:verify-dispute-dereliction proof (reverse (record-history rec)) hob :output-in-block (chain-outputs node) :source-chains (source-chains-fn node)
                                                     :defrauded-updates (updates-of-ledger node (getf original :ledger-id)))
                      (values nil "no original proof")))
                (verify-proof-here node proof :history (reverse (record-history rec)) :prefix-ledger-fn (prefix-ledger-fn rec))))
        (unless unknown (settle-parked-proof node proof))
        (when (and ok (eq (getf proof :type) :uncredited-onchain-payment) (not (fr::e proof :source-qb-update)))
          ;; DEP-06: a proven-uncredited payment is owed at confiscation: keep it to record before arming
          (pushnew (w:json (fr:proof->json proof)) (gethash id (node-obligation-proofs node)) :test #'string=))
        (when (fr:migration-proof-p proof)
          (cond ((and ok (< (height node) (getf (note-accusation node rec proof) :until)))
                 (log! node "an uncredited migration on ~a, verified: the accused has until ~a to credit it" (subseq id 0 8)
                       (getf (note-accusation node rec proof) :until))
                 (return-from handle-operator-fraud nil))
                ((not unknown) (forget-accusation node proof))))
        (if ok
            ;; our replica holds no update its quorum did not cosign (%ACCEPT-UPDATE)
            (let ((last-valid (fr:dispute-fork-point proof (lg:ledger-sequence (record-ledger rec)) :cosigned t)))
              (log! node "fraud proof ~a on ~a verified: disputing from seq ~a" (getf proof :type) (subseq id 0 8) last-valid)
              (let ((fork (enter-dispute node rec last-valid
                                         ;; snake_case, as the reference writes and matches it
                                         ;; ("quorum_expired", dispute.rs); "quorum-expired" made our
                                         ;; expiry disputes unrecognisable, to it and to our own driver.
                                         :reason (substitute #\_ #\- (string-downcase (symbol-name (getf proof :type))))
                                         :fraud-proof-hash (fr:proof-hash proof) :fraud-proof proof)))
                (unless (member (getf proof :type) '(:dispute-dereliction :quorum-expired))
                  (watch-derelicts node id proof fork))))
            (unless (judge-later-p node proof why unknown)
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
              (when *durable* (fsync-stream out)))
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
                     ((= v -2))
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
  "Rebuild a record from a saved (or fixture) file, validating as we go.  A
   fork file (ledger_<id>_fork_<op>.json) becomes a fork record of its base,
   which must already be loaded."
  (let* (;; One entry per line, streamed: slurping an 84 MB file into a Lisp
         ;; string (4 bytes a character, then a SUBSEQ copy) blew a 1 GB heap
         ;; at startup.  A node killed mid-append leaves a truncated last entry:
         ;; keep what decodes, drop the tail, catch-up refills it from the relay.
         (clean t)   ; NIL if we stopped before the end: the file must be REWRITTEN, never appended to
         (fork-p (search "_fork_" (file-namestring path)))
         ;; A base ledger with a bounded history: its older entries are read for their index only
         ;; (LOAD-COLD-BASE), when its checkpoint lets the rest stay on disk.
         (lazy (and (not fork-p) *history-retain* (node-data-dir node) (not *verify-on-load*)))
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
         (inherited-in-file nil)
         (rec (if fork-p
                  (let* ((base (or (find-record node id-hex) (fail "fork file before its base ledger")))
                         ;; Current files start at the fork's first own update; older ones repeat the
                         ;; base's history from genesis first.
                         (divergence (if (plusp (up:update-seq first))
                                         0
                                         (or (position-if (lambda (u) (not (equalp (up:update-operator-id u) (lg:ledger-operator-key (record-ledger base))))) updates)
                                             (fail "fork file with no fork updates"))))
                         (operator (up:update-operator-id (nth divergence updates))))
                    (setf inherited-in-file divergence)
                    (make-fork node base (1- (up:update-seq (nth divergence updates))) operator))
                  (make-record :id-hex id-hex :ledger (lg:make-ledger) :owned-p owned-p))))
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
    (unless fork-p (discover-ladder rec (node-data-dir node)))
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
    (unless (or fork-p cold-ckpt *verify-on-load* (null (node-data-dir node)))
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
      (when (> (up:update-seq u) (lg:ledger-sequence (record-ledger rec)))   ; a fork file's inherited prefix: skipped
        (handler-case
            (cond ((and (record-owned-p rec) (not fork-p))
                   (lg:apply-update-atomically (record-ledger rec) u) (record-push rec u))
                  (*verify-on-load* (accept-update node rec u))
                  (t (when (and fork-p (not (equalp (up:update-operator-id u) (record-fork-operator rec))))
                       (fail "fork update not signed by the fork's operator"))
                     (lg:apply-update-atomically (record-ledger rec) u) (record-push rec u)))
          (error (e)
            (log! node "~a: entry at seq ~a does not apply (~a); keeping ~a entries"
                  (file-namestring path) (up:update-seq u) e (record-count rec))
            (setf clean nil) (return))))))
    (unless fork-p (setf (gethash (record-id-hex rec) (node-ledgers node)) rec))
    (when (and clean (not fork-p)) (ignore-errors (persist-checkpoint node rec)))
    ;; A damaged file is rewritten whole on the next save; so is a fork file in the old format,
    ;; which repeated its base's whole history before the fork's own updates.
    (setf (record-persisted rec) (if (and clean (or (not fork-p) (null inherited-in-file) (zerop inherited-in-file)))
                                     (- (record-count rec) (record-file-base rec))
                                     0))
    ;; where each persisted entry's line is (an entry that did not apply ends the file's use)
    (setf (record-line-offsets rec) (and (plusp (record-persisted rec)) (= (record-persisted rec) (length entries))
                                         (entries-offsets entries)))
    ;; Custody may have moved since the LedgerOpen: the ledger is its current operator's.
    (unless fork-p
      (setf owned-p (and (lg:ledger-operator-key (record-ledger rec))
                         (or (equalp (lg:ledger-operator-key (record-ledger rec)) (node-pubkey node))
                             (and owned-p (null (record-latest rec :dispute-acquire)))))
            (record-owned-p rec) owned-p))
    (unless fork-p (compact-record rec path :force t))
    (unless clean (log! node "~a: damaged after seq ~a; will rewrite, catch-up refills the rest" (file-namestring path) (lg:ledger-sequence (record-ledger rec))))
    (when (and clean fork-p inherited-in-file (plusp inherited-in-file))
      (save-record node rec)
      (log! node "~a: rewritten with the fork's own ~a updates (was ~a with its base's history)"
            (file-namestring path) (record-persisted rec) (+ inherited-in-file (record-persisted rec))))
    (when (and owned-p (not fork-p) (null (node-member-ledger-hex node)))
      (setf (node-member-ledger-hex node) (record-id-hex rec)))
    ;; Our own fork, armed before the restart: the preimage is re-derivable.
    (when (and fork-p (record-owned-p rec))
      (let ((armed (first (fork-own-updates rec :dispute-armed))))   ; the latest arm
        (when armed
          (let* ((aop (op:decode-operation (up:update-message armed)))
                 (round (or (op:field aop :rearm-round) 1))
                 (preimage (find (op:field aop :commitment-hash)
                                 (list (lot:derive-preimage (lottery-seed node rec round))
                                       ;; armed by a build before the fork-bound seed
                                       (lot:derive-preimage (lottery-seed-v1 node id-hex round)))
                                 :key #'lot:commitment-of :test #'equalp)))
            (if preimage
                (setf (record-preimage rec) preimage)
                (log! node "fork ~a: armed with a preimage we cannot re-derive" (subseq id-hex 0 8)))))))
    rec))

(defun load-data-dir (node &rest args)
  "Reload everything we knew: our ledgers, the ones we cosign, forks, reveals.
   Then release the worker lanes (see make-node)."
  (unwind-protect (apply #'%load-data-dir node args)
    (setf (node-loading node) nil)))

(defun %load-data-dir (node &key (log-fn (lambda (fmt &rest args) (apply #'log! node fmt args))))
  (load-known-confiscations node)
  (load-confirmed-lotteries node)
  (load-vault-watch node)
  (load-kept-manifests node)
  (load-rearm-follow node)
  (let* ((dir (node-data-dir node))
         (log-lock (bt:make-lock "load-log"))
         (files (directory (merge-pathnames "ledger_*.json" dir))))
    (flet ((load-one (f)
             (handler-case
                 (let* ((first (with-open-file (in f) (read-line in)))
                        (u (up:decode-update (base64-decode (string-trim '(#\[ #\] #\" #\, #\Space #\Return) first))))   ; one update: ["…"]
                        (owned (equalp (up:update-operator-id u) (node-pubkey node)))
                        (fork-op (let ((i (search "_fork_" (file-namestring f)))) (and i (subseq (file-namestring f) (+ i 6) (+ i 22)))))
                        (rec (load-record node f :owned-p owned)))
                   (bt:with-lock-held (log-lock)
                     (funcall log-fn "loaded ~a (~a)" (file-namestring f)
                              (cond ((and fork-op (record-owned-p rec)) "our fork") (fork-op "their fork") (owned "ours") (t "replica")))))
               (error (e) (bt:with-lock-held (log-lock) (funcall log-fn "could not load ~a: ~a" f e))))))
      ;; Bases, then forks (a fork is built from its base), each set in parallel:
      ;; the files are independent and a restart waited on them one at a time.
      (dolist (set (list (remove-if (lambda (f) (search "_fork_" (file-namestring f))) files)
                         (remove-if-not (lambda (f) (search "_fork_" (file-namestring f))) files)))
        (mapc #'bt:join-thread
              (mapcar (lambda (f) (bt:make-thread (lambda () (load-one f)) :name "cld-load")) set))))
    (dolist (f (directory (merge-pathnames "reveals_*.json" dir)))
      (let* ((prefix (subseq (pathname-name f) 8))
             (id (loop for k being the hash-keys of (node-ledgers node) when (and (>= (length k) 16) (string= prefix (subseq k 0 16))) return k)))
        (if id
            (handler-case (load-reveals node id f) (error (e) (funcall log-fn "could not load ~a: ~a" f e)))
            (funcall log-fn "reveals file ~a for a ledger we do not hold" (file-namestring f)))))
    (dolist (f (directory (merge-pathnames "rearms_*.json" dir)))
      (let* ((prefix (subseq (pathname-name f) 7))
             (id (loop for k being the hash-keys of (node-ledgers node) when (and (>= (length k) 16) (string= prefix (subseq k 0 16))) return k)))
        (when id (handler-case (load-rearms node id f) (error (e) (funcall log-fn "could not load ~a: ~a" f e))))))
    (handler-case (correct-rearm-heights node :log-fn log-fn) (error (e) (funcall log-fn "could not check re-arm heights: ~a" e)))
    (handler-case (load-offers node) (error (e) (funcall log-fn "could not load offers: ~a" e)))
    (handler-case (load-invoices node) (error (e) (funcall log-fn "could not load invoices: ~a" e)))
    (handler-case (load-pledges node) (error (e) (funcall log-fn "could not load pledges: ~a" e)))
    (handler-case (load-outrun node) (error (e) (funcall log-fn "could not load the waits of outrun entries: ~a" e)))
    (handler-case (load-superseded node) (error (e) (funcall log-fn "could not load superseded forks: ~a" e)))
    (handler-case (load-rebuild-misses node) (error (e) (funcall log-fn "could not load rebuild misses: ~a" e)))
    (handler-case (load-side-forks node) (error (e) (funcall log-fn "could not load side forks: ~a" e)))
    ;; killed between a promoted base's rename and the removal of its fork's file, or before it
    (handler-case (promote-all node) (error (e) (funcall log-fn "could not settle acquired forks: ~a" e)))
    (loop for rec being the hash-values of (node-ledgers node) do (drain-checkpoint-events node rec))
    (publish-pending node)
    (when *fill-ladder-after-load* (start-ladder-fill node))
    node))

(defun start-ladder-fill (node)
  "One background thread: each base record's missing rungs, largest ledger first."
  (let ((recs (sort (loop for r being the hash-values of (node-ledgers node)
                          when (and (ladder-base-p r) (record-ladder-dir r)) collect r)
                    #'> :key #'record-count)))
    (when recs
      (bt:make-thread (lambda ()
                        (dolist (r recs)
                          (let ((n (handler-case (fill-ladder r) (error () 0))))
                            (when (plusp n) (log! node "ladder: wrote ~a rungs of ~a" n (subseq (record-id-hex r) 0 8))))))
                      :name "cld-ladder-fill"))))
