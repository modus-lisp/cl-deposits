;;;; src/ledger.lisp — the ledger state machine (DEP-05 accounting).
;;;;
;;;; What a cosigner replicates and what a wallet audits: fold the operations of
;;;; a chain, in order, into balances.  APPLY-OPERATION mirrors the reference
;;;; implementation's apply semantics field for field; APPLY-UPDATE adds the
;;;; chain checks around it (sequence, prev_hash continuity) and advances the tip.
;;;;
;;;; Deliberately NOT here yet: conformance checking (who may sign what, when),
;;;; which is a separate layer over this pure fold.

(defpackage #:cl-deposits.ledger
  (:use #:cl #:cl-deposits.util)
  (:local-nicknames (#:op #:cl-deposits.operation) (#:up #:cl-deposits.update)
                    (#:tr #:cl-consensus.taproot-script) (#:d16 #:cl-deposits.dep16))
  (:export #:ledger #:make-ledger #:ledger-error
           #:ledger-id #:ledger-genesis-block #:ledger-operator-key #:ledger-reserves-key
           #:ledger-reserves-amount #:ledger-collateral-amount #:ledger-quorum-state
           #:ledger-quorum-members #:ledger-next-quorum-members #:ledger-quorum-expiry #:ledger-max-op-expiry-blocks
           #:ledger-deposits #:ledger-pending-transfers #:ledger-open-invoice-locks
           #:ledger-pending-withdrawals #:ledger-credited-payments #:ledger-fees-accumulated
           #:ledger-sequence #:ledger-chain-tip #:ledger-joined-quorums
           #:ledger-active-ruleset #:ledger-pending-exits #:ledger-vault-current-p #:due-exits #:+exit-cutoff-margin+
           #:exit-dust-msats #:completion-satisfied-p #:fees-due #:spk-type #:dust-floor-sats #:standard-output-p #:*update-seq* #:ledger-reference-feerate #:rotation-feerate #:exit-cost
           #:ledger-dormancy-notice #:dormancy-spin-outs #:dormancy-amount-msats #:deposit-last-signed-activity
           #:pk-key-path-spk #:dormancy-cost #:dormancy-migration #:ledger-dormancy-accept #:dormancy-offer-entries #:segwit-address-spk
           #:migration-evidence #:offer-cosign-digest #:offer-digest #:signed-offer-cosign-digest #:apply-update-atomically #:restore-ledger
           #:consumed-notice-id #:accept-outstanding-p
           #:deposit #:deposit-id #:deposit-descriptor #:deposit-balance #:deposit-locked-balance
           #:deposit-fees #:deposit-last-fee-assessment #:deposit-transfer-fees #:transfer-fee-due #:deposit-available-balance #:deposit-seen-nonces #:deposit-nonces #:nonce-live-p #:nonce-set-live-count #:nonce-set-pairs #:nonce-set-count
           #:deposit-opened-at-block #:deposit-last-activity-block #:deposit-last-received-block #:*block-height*
           #:collateral-floor-bps #:collateral-meets-floor-p #:quorum-expiry-ceiling #:planned-quorum-expiry #:+min-collateral-bps-floor+ #:quorum-member #:member-pubkey #:member-ledger-id #:member-membership-until #:member-dispute-response-blocks
           #:apply-operation #:apply-update #:total-obligations #:find-deposit
           #:majority-threshold #:+valid-quorum-sizes+ #:+rulesets+ #:+supported-rulesets+ #:+current-ruleset+ #:ruleset-rule-p #:seat-consenting #:signed-header-applies-p #:born-expired-p #:collateral-below-floor-p #:+ruleset-rules+ #:reserves-family #:seat-verdict #:upgrade-verdict #:planned-ruleset #:proposed-ruleset #:member-declaration #:member-supported-rulesets #:cosign-requirement #:establishment-p #:replay #:copy-ledger #:encode-state #:decode-state #:state-digest
           #:speculate #:fill-balance-commitments #:commitment-targets
           ;; DEP-23
           #:one-vault-p #:+one-vault-shapes+ #:one-vault-shape-p #:keys-left #:ledger-quorum-standbys #:ledger-vacant
           #:ledger-seated #:ledger-drawn #:ledger-last-height #:vault-keys #:vault-key-members #:record-p #:removal-case #:vault-signed-p #:staging-completes-p #:seat-lapse #:staged-full-p
           #:member-role #:member-succession-max #:member-added-height #:*removal-amounts* #:*removal-proof-checker*
           #:ledger-vault-rung-fees #:rotation-rung-fees
           #:+inactivity-blocks+ #:+key-notice-blocks+ #:new-vault-keys
           #:key-notice-blocks #:succession-blocks #:inactivity-blocks #:dispute-response-blocks))
(in-package #:cl-deposits.ledger)

(define-condition ledger-error (error)
  ((kind :initarg :kind :reader ledger-error-kind)
   (detail :initarg :detail :initform nil :reader detail))
  (:report (lambda (c s) (format s "ledger: ~a~@[ (~a)~]" (ledger-error-kind c) (detail c)))))

(defun fail (kind &optional detail) (error 'ledger-error :kind kind :detail detail))

;; DEP-18 §the registry.  One ruleset: DEP-23's one multisig vault, removal, succession by draw.
;; A ruleset's rules are frozen once registered: a change is a new name.
(defparameter +rulesets+ '("one-vault-v10"))
(defparameter +supported-rulesets+ '("one-vault-v10"))
(defparameter +current-ruleset+ "one-vault-v10"
  "What a new ledger's LedgerOpen names, and what a QuorumBegin names.")

(defparameter +ruleset-rules+
  '(("one-vault-v10" :signed-header :born-expired :collateral-floor :vault-spend-proofs :missing-balance-commitment
     :transfer-fee-paid :one-vault))
  "DEP-18: the gated rules each ruleset adds to the intrinsic ones.")

(defun ruleset-rule-p (ruleset rule)
  "Does RULESET (a name, or NIL for none) enforce the gated RULE?  NIL is dormant: a ledger
   with no active ruleset yet, or a QuorumBegin that names none, is never judged by a gated rule."
  (and ruleset (member rule (cdr (assoc ruleset +ruleset-rules+ :test #'string=))) t))

(defun reserves-family (ruleset)
  (when (ruleset-rule-p ruleset :one-vault) "one-vault-v1"))

(defun one-vault-p (ledger)
  "Is LEDGER's active ruleset one of DEP-23's?"
  (declare (notinline ledger-active-ruleset))   ; its DEFSTRUCT is below
  (ruleset-rule-p (ledger-active-ruleset ledger) :one-vault))

(defparameter +one-vault-shapes+ '((3 . 2) (5 . 4) (7 . 4)) "DEP-23 §2: (members . standbys) a QuorumBegin may seat.")
(defun one-vault-shape-p (members standbys) (and (member (cons members standbys) +one-vault-shapes+ :test #'equal) t))
(defconstant +inactivity-blocks+ 144 "DEP-11 inactivity_blocks (default).")
(defconstant +key-notice-blocks+ 144 "DEP-23 §1.")

(defun key-notice-blocks (ruleset)
  "DEP-23 §1 key_notice_blocks under RULESET."
  (declare (ignore ruleset))
  +key-notice-blocks+)
(defun succession-blocks (ruleset)
  "DEP-23 §1 succession_blocks under RULESET."
  (declare (ignore ruleset))
  144)
(defun inactivity-blocks (ruleset)
  "DEP-11 inactivity_blocks under RULESET."
  (declare (ignore ruleset))
  +inactivity-blocks+)
(defun dispute-response-blocks (ruleset)
  "DEP-11's dispute_response_blocks under RULESET, for a member that declared none."
  (declare (ignore ruleset))
  144)

(defun keys-left (members standbys removed)
  "DEP-23 §5: removed keys leave, and each member seat they empty is filled by the first standby
   left, in STANDBYS order.  Returns (values members standbys)."
  (flet ((gone (k) (member k removed :test #'equalp)))
    (let ((spare (remove-if #'gone standbys)))
      (values (loop for m in members
                    if (gone m) append (when spare (list (pop spare)))
                    else collect m)
              spare))))

(defun removal-case (ledger reason)
  "Which of DEP-23 §6's cases a QuorumRemoval with vacate_reason REASON is on LEDGER.  A seated
   winner has brought no collateral yet (§8.5): its removal for fraud splits no stake, and the
   amounts are those of a ledger already vacant."
  (cond ((eql reason 1) (if (ledger-seated ledger) :vacant :fraud))
        (reason :absent)
        ((and (ledger-operator-key ledger) (not (ledger-seated ledger))) :stays)
        (t :vacant)))

(defvar *removal-amounts* nil
  "Set by the onevault package: (lambda (ledger case uncredited-msats recipients splice-msats splice-outpoint short-sats))
   returning (values credits reserves-msats collateral-msats rung-fees) for a QuorumRemoval of LEDGER's vault
   (DEP-23 §6), or signalling when the amounts do not allow it.  SHORT-SATS is what the vault holds below its
   books (the confirmed rung's extra fee, DEP-03 §Fee ladder); RUNG-FEES what each rung of the removal's own
   move pays above its rung 0 out of the vault it makes.")
(defvar *removal-proof-checker* nil
  "Set by the fraud package: (lambda (ledger proofs-json accused-keys operator-accused-p uncredited))
   signalling unless PROOFS-JSON holds a valid proof against each of ACCUSED-KEYS, one against the
   operator if OPERATOR-ACCUSED-P, and one of type 1 or 2 for each of UNCREDITED (DEP-23 §5).")

(defun born-expired-p (ruleset quorum-expiry block-height)
  "DEP-05 born expired, a rule of anchor-ladder-v5: under RULESET (the one the QuorumBegin names),
   is a quorum_expiry at or below the QuorumBegin's block_height?"
  (and (ruleset-rule-p ruleset :born-expired) quorum-expiry (plusp block-height) (<= quorum-expiry block-height)))

(defun collateral-below-floor-p (ruleset reserves collateral floor-bps)
  "DEP-05 collateral floor, a rule of anchor-ladder-v5 (judged under the ruleset the QuorumBegin names)."
  (and (ruleset-rule-p ruleset :collateral-floor) (not (collateral-meets-floor-p reserves collateral floor-bps))))

(defun signed-header-applies-p (ledger update)
  "DEP-18: does the signed-header rule judge UPDATE?  Under LEDGER's active ruleset before it;
   a LedgerOpen (sequence 0) under the ruleset it names itself."
  (declare (notinline ledger-active-ruleset))   ; its DEFSTRUCT is below
  (ruleset-rule-p (if (zerop (up:update-seq update))
                      (ignore-errors (op:field (op:update-op update) :protocol-version))
                      (ledger-active-ruleset ledger))
                  :signed-header))

(defun member-supported-rulesets (m)
  "The rulesets M declared in its signed QuorumMemberResponse (TLV 7: length-prefixed names);
   NIL without one."
  (declare (notinline member-member-response))
  (let ((blob (member-member-response m)))
    (when blob
      (let ((v (cdr (assoc 7 (ignore-errors (cl-deposits.tlv:decode blob))))) (out '()))
        (when v
          (loop with i = 0 while (< i (length v))
                do (let ((n (aref v i)))
                     (push (map 'string #'code-char (subseq v (1+ i) (min (length v) (+ 1 i n)))) out)
                     (incf i (1+ n)))))
        (nreverse out)))))

(defun every-declares-p (ruleset declarations)
  "DEP-18: did every member, by its list of declared ruleset names, declare RULESET?"
  (every (lambda (d) (member ruleset d :test #'string=)) declarations))

(defun seat-verdict (ruleset declarations)
  "DEP-18 (consensus): a QuorumBegin naming RULESET that seats members with DECLARATIONS.
   :ok, :unknown (not in the registry) or :unsupported (a member did not declare it).
   Rulesets are named, not ordered: nothing here compares names."
  (cond ((not (member ruleset +rulesets+ :test #'equal)) :unknown)
        ((not (every-declares-p ruleset declarations)) :unsupported)
        (t :ok)))

(defun upgrade-verdict (from to declarations)
  "DEP-18 (consensus): a QuorumUpgrade from FROM (NIL for none) to TO, with the current quorum's
   DECLARATIONS.  :ok, :unknown, :family (a different reserves-cascade family, which only a
   QuorumBegin may cross) or :unsupported."
  (cond ((not (member to +rulesets+ :test #'equal)) :unknown)
        ((not (equal (reserves-family to) (reserves-family from))) :family)
        ((not (every-declares-p to declarations)) :unsupported)
        (t :ok)))

(defun proposed-ruleset (current declaration)
  "DEP-18 §operator policy: the ruleset a consent request proposes to one member.  A proposal is
   not the QuorumBegin's choice (that is PLANNED-RULESET over every member's fresh declaration).
   The operator proposes only what the member is known to support: the policy target when its
   last signed DECLARATION (a list of names, NIL if none is known) lists it, otherwise the
   ledger's CURRENT ruleset, else +CURRENT-RULESET+."
  (let ((target (and declaration (planned-ruleset current (list declaration)))))
    (cond ((and target (member target declaration :test #'equal)) target)
          (current current)
          (t +current-ruleset+))))

(defun member-declaration (ledger pubkey)
  "The rulesets PUBKEY last declared to LEDGER (a staged member's response, else a seated one's);
   NIL when none is known."
  (declare (notinline ledger-next-quorum-members ledger-quorum-members))
  (let ((m (or (find pubkey (ledger-next-quorum-members ledger) :key #'member-pubkey :test #'equalp)
               (find pubkey (ledger-quorum-members ledger) :key #'member-pubkey :test #'equalp))))
    (and m (member-supported-rulesets m))))

(defun planned-ruleset (current declarations)
  "DEP-18 §operator policy, not consensus: the ruleset an operator names at its next QuorumBegin.
   +CURRENT-RULESET+ when every member declares it; else the current ruleset, else
   +CURRENT-RULESET+ (the only one registered)."
  (cond ((every-declares-p +current-ruleset+ declarations) +current-ruleset+)
        (current current)
        (t +current-ruleset+)))

(defparameter +valid-quorum-sizes+ '(3 5 7)
  "DEP-03 §Pre-release policy cap: odd for clean majorities, >= 3 for redundancy, <= 7.")

(defun seat-consenting (current staged &key (test #'equalp))
  "DEP-11 §Rotating without a silent member (ruled 2026-11-10): the members an operator seats from
   STAGED (the consenting members, in consent order): those in CURRENT first, then newcomers, each
   in consent order, cut to the largest valid quorum size (3, 5, 7).  NIL with fewer than three.
   Operator policy, not a validity rule.  Shared with deposits-rust's seat_consenting; vector
   rotation_seat.json."
  (let* ((order (append (remove-if-not (lambda (m) (member m current :test test)) staged)
                        (remove-if (lambda (m) (member m current :test test)) staged)))
         (size (loop for q in (reverse +valid-quorum-sizes+) when (<= q (length order)) return q)))
    (and size (subseq order 0 size))))

(defun default-transfer-fees ()
  "DEP-07 §Transfer Fees: the schedule of a deposit whose DepositOpen names none, fixed_msats 2,
   rate_bps 20.  cl took it as zero while the reference took this, so a TransferFail charged the
   fixed portion on one replica and not the other; the signet soak's first balance commitments
   from a cl operator were 2 msat off at every Rust member (2026-10-30)."
  (op:make-transfer-fees :fixed-msats 2 :rate-bps 20))

(defun transfer-fee-due (deposit amount)
  "DEP-07 §Transfer Fees: what DEPOSIT's schedule asks for a transfer of AMOUNT msat out of it, fixed_msats
   plus rate_bps of the amount rounded down; by the default schedule when DEPOSIT is NIL.  The least fee
   an operator takes a TransferLock at: whether a lock's fee is enough is its operator's policy, and no
   rule of the ledger (a replica checks only that a TransferComplete collects no more than the lock
   declared)."
  (let ((f (if deposit (deposit-transfer-fees deposit) (default-transfer-fees))))
    (+ (op:transfer-fees-fixed-msats f) (floor (* amount (op:transfer-fees-rate-bps f)) 10000))))

;;; DEP-17 §nonce and expiry: a deposit's accepted (nonce . expiry) pairs.  A persistent set, so
;;; that COPY-LEDGER (every speculative apply) shares it instead of copying it, with O(log n)
;;; lookup, insert and removal: two treaps over the same entries, one keyed by (nonce, expiry) for
;;; the replay lookup and one by (expiry, nonce) for dropping expired entries.  Never mutated: an
;;; insert or a prune returns a new set.  The signet soak's ref4 held 68,672 entries in one deposit
;;; as a list that every cosign copied and scanned (2026-12-08).  Mirrors deposits-rust's
;;; SeenNonces.

(defstruct (tnode (:constructor tnode (key prio left right))) key prio left right)

(declaim (inline %prio))
(defun %prio (key)
  "A deterministic priority for KEY: the shape is canonical for the set, whatever the insertion order."
  (let ((x (logand (logxor key (ash key -31) (ash key -67)) #xFFFFFFFFFFFFFFFF)))
    (setf x (logand (* (logxor x (ash x -33)) #xFF51AFD7ED558CCD) #xFFFFFFFFFFFFFFFF))
    (logxor x (ash x -29))))

(defun %t-member (n key)
  (loop while n
        do (cond ((< key (tnode-key n)) (setf n (tnode-left n)))
                 ((> key (tnode-key n)) (setf n (tnode-right n)))
                 (t (return t)))))

(defun %t-insert (n key prio)
  (cond ((null n) (tnode key prio nil nil))
        ((< key (tnode-key n))
         (let ((l (%t-insert (tnode-left n) key prio)))
           (if (> (tnode-prio l) (tnode-prio n))
               (tnode (tnode-key l) (tnode-prio l) (tnode-left l) (tnode (tnode-key n) (tnode-prio n) (tnode-right l) (tnode-right n)))
               (tnode (tnode-key n) (tnode-prio n) l (tnode-right n)))))
        ((> key (tnode-key n))
         (let ((r (%t-insert (tnode-right n) key prio)))
           (if (> (tnode-prio r) (tnode-prio n))
               (tnode (tnode-key r) (tnode-prio r) (tnode (tnode-key n) (tnode-prio n) (tnode-left n) (tnode-left r)) (tnode-right r))
               (tnode (tnode-key n) (tnode-prio n) (tnode-left n) r))))
        (t n)))

(defun %t-merge (a b)
  "A treap of A's keys then B's (every key of A below every key of B)."
  (cond ((null a) b) ((null b) a)
        ((> (tnode-prio a) (tnode-prio b))
         (tnode (tnode-key a) (tnode-prio a) (tnode-left a) (%t-merge (tnode-right a) b)))
        (t (tnode (tnode-key b) (tnode-prio b) (%t-merge a (tnode-left b)) (tnode-right b)))))

(defun %t-delete (n key)
  (cond ((null n) nil)
        ((< key (tnode-key n)) (tnode (tnode-key n) (tnode-prio n) (%t-delete (tnode-left n) key) (tnode-right n)))
        ((> key (tnode-key n)) (tnode (tnode-key n) (tnode-prio n) (tnode-left n) (%t-delete (tnode-right n) key)))
        (t (%t-merge (tnode-left n) (tnode-right n)))))

(defun %t-count-range (n lo hi)
  "How many keys of N lie in [LO, HI]."
  (cond ((null n) 0)
        ((< (tnode-key n) lo) (%t-count-range (tnode-right n) lo hi))
        ((> (tnode-key n) hi) (%t-count-range (tnode-left n) lo hi))
        (t (+ 1 (%t-count-range (tnode-left n) lo hi) (%t-count-range (tnode-right n) lo hi)))))

(defun %t-any-in-range-p (n lo hi)
  (loop while n
        do (cond ((< (tnode-key n) lo) (setf n (tnode-right n)))
                 ((> (tnode-key n) hi) (setf n (tnode-left n)))
                 (t (return t)))))

(defun %t-min (n) (when n (loop while (tnode-left n) do (setf n (tnode-left n))) (tnode-key n)))

(defun %t-keys (n)
  "N's keys, ascending."
  (let ((acc '()) (stack '()))
    (loop (cond (n (push n stack) (setf n (tnode-right n)))
                (stack (let ((top (pop stack))) (push (tnode-key top) acc) (setf n (tnode-left top))))
                (t (return acc))))))

(defstruct (nonce-set (:constructor %nonce-set (by-nonce by-expiry count)))
  by-nonce by-expiry (count 0))

(defvar +empty-nonce-set+ (%nonce-set nil nil 0))

(declaim (inline %nk %ek))
(defun %nk (nonce expiry) (logior (ash nonce 32) expiry))
(defun %ek (expiry nonce) (logior (ash expiry 64) nonce))

(defun nonce-set-insert (set nonce expiry)
  "SET with (NONCE . EXPIRY) recorded."
  (let ((k (%nk nonce expiry)))
    (if (%t-member (nonce-set-by-nonce set) k)
        set
        (let ((e (%ek expiry nonce)))
          (%nonce-set (%t-insert (nonce-set-by-nonce set) k (%prio k))
                      (%t-insert (nonce-set-by-expiry set) e (%prio e))
                      (1+ (nonce-set-count set)))))))

(defun nonce-set-live-count (set nonce height)
  "How many entries carry NONCE with an expiry at or above HEIGHT."
  (%t-count-range (nonce-set-by-nonce set) (%nk nonce height) (%nk nonce #xFFFFFFFF)))

(defun nonce-live-p (set nonce height)
  "Does an entry carry NONCE with an expiry at or above HEIGHT (DEP-17 §nonce and expiry)?"
  (%t-any-in-range-p (nonce-set-by-nonce set) (%nk nonce height) (%nk nonce #xFFFFFFFF)))

(defun nonce-set-prune (set height)
  "SET without the entries whose expiry is below HEIGHT."
  (let ((bn (nonce-set-by-nonce set)) (be (nonce-set-by-expiry set)) (c (nonce-set-count set)) (k nil))
    (loop while (and (setf k (%t-min be)) (< (ash k -64) height))
          do (setf be (%t-delete be k)
                   bn (%t-delete bn (%nk (ldb (byte 64 0) k) (ash k -64))))
             (decf c))
    (if (= c (nonce-set-count set)) set (%nonce-set bn be c))))

(defun nonce-set-pairs (set)
  "SET's entries as (nonce . expiry), ascending by (nonce, expiry)."
  (mapcar (lambda (k) (cons (ash k -32) (ldb (byte 32 0) k))) (%t-keys (nonce-set-by-nonce set))))

(defun nonce-set-from-pairs (pairs)
  "A set of PAIRS, (nonce . expiry) each; a pair without both is not an entry."
  (let ((s +empty-nonce-set+))
    (dolist (p pairs s)
      (when (and (consp p) (integerp (car p)) (integerp (cdr p)))
        (setf s (nonce-set-insert s (car p) (cdr p)))))))

(defstruct deposit
  id descriptor (balance 0) (locked-balance 0)
  (fees (op:make-fees)) (transfer-fees (default-transfer-fees))
  (receive-requires-sig nil) fee-change-after-blocks fee-change-notice-blocks fee-change-limit-bps
  (opened-at-block 0) pending-fee-change (last-fee-assessment 0)
  (last-activity-block 0) (last-received-block 0)
  (last-signed-activity 0)                     ; DEP-20 §8: latest depositor-signed op's height
  (seen-nonces +empty-nonce-set+))

(defun deposit-nonces (d)
  "D's seen nonces as a NONCE-SET (a checkpoint written before 2026-12-08 held a list)."
  (let ((s (deposit-seen-nonces d)))
    (if (nonce-set-p s) s (setf (deposit-seen-nonces d) (nonce-set-from-pairs s)))))

(defun note-nonce (d nonce expiry)
  "Record a depositor-signed operation's (NONCE . EXPIRY) on deposit D."
  (when (and (integerp nonce) (integerp expiry))
    (setf (deposit-seen-nonces d) (nonce-set-insert (deposit-nonces d) nonce expiry))))

(defun deposit-available-balance (d) (max 0 (- (deposit-balance d) (deposit-locked-balance d))))

(defstruct (quorum-member (:conc-name member-))
  pubkey (ledger-id "") min-fee-bps min-fee-fixed max-fee-period membership-until min-collateral-bps
  dispute-response-blocks service-response-blocks max-transfer-timeout-blocks
  max-descriptor-bytes compensation-bps compensation-deposit-id compensation-frequency-blocks
  dormancy-blocks dormancy-notice-blocks
  member-response
  role succession-max added-height)       ; DEP-23: 0 member / 1 standby; succession_max_msats; its QuorumAddMember's height

(defstruct (ledger (:constructor %make-ledger) (:copier nil))   ; COPY-LEDGER is the deep copy below
  id (genesis-block 0) operator-key (reserves-key "")
  (reserves-amount 0) (collateral-amount 0)
  (quorum-state :pre-quorum) (quorum-members '()) (next-quorum-members '()) quorum-expiry
  (max-op-expiry-blocks nil)                    ; DEP-05 §Operation expiry window: the active QuorumBegin's, or NIL
  (active-ruleset nil)
  (deposits (make-hash-table :test #'equalp))
  (pending-transfers (make-hash-table :test #'equalp))
  (open-invoice-locks (make-hash-table :test #'equalp))
  (pending-withdrawals (make-hash-table :test #'equalp))
  (credited-payments (make-hash-table :test #'equalp))
  (fees-accumulated 0)
  (sequence -1)                     ; sequence of the last applied update; -1 = empty
  (chain-tip (make-array 32 :element-type '(unsigned-byte 8)))
  (joined-quorums '())
  ;; DEP-20 §3: request id (chain_hash of the ExitRequest update) -> plist
  (pending-exits (make-hash-table :test #'equalp))
  (vault-current-p nil)             ; a QuorumBegin vault the next QuorumBegin rotates
  (reference-feerate nil)           ; the governing QuorumBegin's reference_feerate_sat_vb (DEP-03)
  (dormancy-blocks 26280) (dormancy-notice-blocks 2016)   ; DEP-20 §8, from the promoted members
  (dormancy-notice nil)             ; outstanding DormancyNotice: (:height h :rotation-height r [:manifest :receiver :spk :total :premium])
  (dormancy-accept nil)             ; receiver: our DormancyAccept (:hash :spk :total :expires :premium-deposit :resolved :outpoint :source)
  ;; DEP-17 §nonce and expiry: a closed deposit's live nonces, by id, for when it is opened again
  (closed-nonces (make-hash-table :test #'equalp))
  ;; DEP-23
  (quorum-standbys '())             ; the standbys, in the order they fill member seats
  (vacant nil)                      ; (:seq s :height h) of the QuorumRemoval that removed the operator; NIL when one is seated
  (seated nil)                      ; (:key k :height h) of an OperatorSeat whose first rotation is not yet recorded
  (drawn '())                       ; keys that took the seat during this vacancy
  ;; DEP-03 §Fee ladder: sats each rung of the move that made the vault pays above its rung 0, rung
  ;; order (the first is 0).  The vault holds its books less one of these: the confirmed rung's.
  (vault-rung-fees '(0))
  (last-height 0))                  ; the block_height of the last update applied

(defun make-ledger () (%make-ledger))

(defun find-deposit (ledger id)
  (or (gethash id (ledger-deposits ledger)) (fail :deposit-not-found (bytes->hex id))))

(defun total-obligations (ledger)
  (loop for d being the hash-values of (ledger-deposits ledger) sum (deposit-balance d)))

(defun majority-threshold (n) (1+ (floor n 2)))

(defun %credit (d amount) (incf (deposit-balance d) amount))
(defun %lock (d amount)
  (when (< (deposit-available-balance d) amount)
    (fail :insufficient-balance (format nil "available ~a, need ~a" (deposit-available-balance d) amount)))
  (incf (deposit-locked-balance d) amount))
(defun %unlock (d amount) (setf (deposit-locked-balance d) (max 0 (- (deposit-locked-balance d) amount))))
(defun %fulfill (d amount)
  (%unlock d amount)
  (setf (deposit-balance d) (max 0 (- (deposit-balance d) amount))))
(defun %charge-fixed (ledger d &optional declared)
  "On a failed lock the deposit pays its fixed transfer fee, capped at what it has available: what
   its other locks reserve is promised to their recipients (DEP-07 §Fee on Failure).  DECLARED, the
   fee a transfer's sender signed, caps it too."
  (let ((charged (min (op:transfer-fees-fixed-msats (deposit-transfer-fees d)) (deposit-available-balance d)
                      (or declared most-positive-fixnum))))
    (decf (deposit-balance d) charged)
    (incf (ledger-fees-accumulated ledger) charged)))
(defvar *block-height* 0 "The block height of the update being applied (for descriptor snapshots).")

(defun deposit-in-flight-p (ledger id)
  "Some open lock draws on deposit ID or will pay it: a transfer either way, an invoice, a
   withdrawal or an exit (DEP-08: DepositClose needs none)."
  (flet ((names (table &rest keys)
           (loop for p being the hash-values of table
                 thereis (some (lambda (k) (equalp (getf p k) id)) keys))))
    (or (names (ledger-pending-transfers ledger) :source :destination)
        (names (ledger-open-invoice-locks ledger) :deposit-id)
        (names (ledger-pending-withdrawals ledger) :deposit-id)
        (names (ledger-pending-exits ledger) :deposit-id))))

(defun %free-lock-id (table id kind)
  "A lock's id names no open lock: a second under one id would replace the record of the first,
   whose money nothing could then settle or release."
  (when (gethash id table) (fail :lock-exists (format nil "~(~a~) ~a is still open" kind (bytes->hex id)))))

(defun %keep-nonces (ledger d)
  "Deposit D closes.  The signatures it accepted stay spent until they expire (DEP-17 §nonce and expiry),
   or closing and reopening it would let the operator play one again."
  (let ((live (if (plusp *block-height*) (nonce-set-prune (deposit-nonces d) *block-height*) (deposit-nonces d))))
    (when (nonce-set-pairs live) (setf (gethash (deposit-id d) (ledger-closed-nonces ledger)) live))))
(defun %recall-nonces (ledger d)
  "Deposit D opens under an id that may have been open before."
  (let ((kept (gethash (deposit-id d) (ledger-closed-nonces ledger))))
    (when kept (setf (deposit-seen-nonces d) kept) (remhash (deposit-id d) (ledger-closed-nonces ledger)))))

(defun fee-change-refusal (d new-fees effective height)
  "NIL, or why deposit D's schedule may not change to NEW-FEES from block EFFECTIVE in an update at
   HEIGHT (DEP-07 §FeeChange).  A deposit that negotiated no change keeps the schedule it opened with."
  (let ((after (deposit-fee-change-after-blocks d)) (notice (deposit-fee-change-notice-blocks d))
        (limit (deposit-fee-change-limit-bps d)) (fees (deposit-fees d)))
    (flet ((beyond (old new) (> (* 10000 (abs (- new old))) (* limit old))))
      (cond ((not (and after notice limit)) "the deposit negotiated no fee change")
            ((< height (+ (deposit-opened-at-block d) after)) (format nil "before block ~a" (+ (deposit-opened-at-block d) after)))
            ((< effective (+ height notice)) (format nil "effective ~a gives less than ~a blocks' notice" effective notice))
            ((or (beyond (op:fees-annualized-bps fees) (op:fees-annualized-bps new-fees))
                 (beyond (op:fees-annualized-msats fees) (op:fees-annualized-msats new-fees)))
             (format nil "more than ~a bps of the current fees" limit))))))
(defvar *update-seq* 0 "The sequence of the update being applied.")
(defvar *update-operator* nil "The operator_id of the update being applied (NIL: an operation applied bare).")

(defparameter +exit-cutoff-margin+ 144 "DEP-20 §3 exit_cutoff_margin_blocks (DEP-11 default).")
(defparameter exit-dust-msats 330000 "DEP-20 §3: requests below 330 sats are carried, not settled.")

(defun rotation-feerate (ledger)
  "DEP-03: the governing QuorumBegin's reference feerate, or 2 sat/vB when none is recorded."
  (or (ledger-reference-feerate ledger) 2))

(defun spk-type (spk)
  "DEP-20 §3 Exit addresses: the standard output types an exit, spin-out or migration may pay —
   :p2pkh :p2sh :p2wpkh :p2wsh :p2tr — or NIL for anything else (bare scripts, other witness
   versions, OP_RETURN, malformed lengths), which would not relay."
  (let ((n (length spk)))
    (cond ((and (= n 25) (= (aref spk 0) #x76) (= (aref spk 1) #xa9) (= (aref spk 2) 20) (= (aref spk 23) #x88) (= (aref spk 24) #xac)) :p2pkh)
          ((and (= n 23) (= (aref spk 0) #xa9) (= (aref spk 1) 20) (= (aref spk 22) #x87)) :p2sh)
          ((and (= n 22) (= (aref spk 0) 0) (= (aref spk 1) 20)) :p2wpkh)
          ((and (= n 34) (= (aref spk 0) 0) (= (aref spk 1) 32)) :p2wsh)
          ((and (= n 34) (= (aref spk 0) #x51) (= (aref spk 1) 32)) :p2tr))))

(defun dust-floor-sats (spk)
  "DEP-20 §3: the smallest output to SPK that relays — Bitcoin Core's dust threshold at the
   3 sat/vB dust relay feerate: P2PKH 546, P2SH 540, P2WPKH 294, P2WSH 330, P2TR 330.  NIL if
   SPK is not a standard exit type."
  (case (spk-type spk) (:p2pkh 546) (:p2sh 540) (:p2wpkh 294) ((:p2wsh :p2tr) 330)))

(defun standard-output-p (spk sats)
  "SPK is a standard exit type and SATS clears its dust floor."
  (let ((f (dust-floor-sats spk))) (and f (>= sats f))))

(defun exit-cost (address feerate)
  "DEP-20 §3: an exit output's own marginal cost, feerate x (9 + len(spk)) sats."
  (* feerate (+ 9 (length address))))

(defun dormancy-amount-msats (ledger)
  "DEP-20 §8: 10 x 34 vB x the governing feerate, in msat."
  (* 10 34 (rotation-feerate ledger) 1000))

(defun pk-key-path-spk (descriptor)
  "DEP-20 §8: a pk(K) deposit's address, the key-path P2TR with K's x-only key internal; else NIL."
  (let ((start (search "pk(" descriptor)))
    (when (and start (= start 0) (= (length descriptor) 70) (char= (char descriptor 69) #\)))
      (let ((k (ignore-errors (hex->bytes (subseq descriptor 3 69)))))
        (and k (= (length k) 33) (member (aref k 0) '(2 3))
             (values (tr::taproot-output-spk-from-root (subseq k 1 33) (make-array 0 :element-type '(unsigned-byte 8)))))))))

(defun quorum-backed-accept-p (accept qb-update receiver)
  "DEP-20 §8.3 (L4): QB-UPDATE is a QuorumBegin signed by RECEIVER on the accept's ledger at a lower
   sequence, cosigned by a strict majority of its quorum_members, and ACCEPT carries valid
   cosignatures from a strict majority of those members.  (values ok reason)."
  (let* ((qb (ignore-errors (op:decode-operation (up:update-message qb-update))))
         (members (and qb (op:field qb :quorum-members))))
    (flet ((majority-of (u)
             (let ((seen '()))
               (dolist (c (up:update-cosignatures u))
                 (when (and (member (up:cosig-pubkey c) members :test #'equalp)
                            (not (member (up:cosig-pubkey c) seen :test #'equalp))
                            (up:verify-cosignature u c))
                   (push (up:cosig-pubkey c) seen)))
               (>= (length seen) (majority-threshold (length members))))))
      (cond ((not (and qb (eq (op:operation-type qb) :quorum-begin) members))
             (values nil "receiver_quorum_begin is not a QuorumBegin"))
            ((not (and (equalp (up:update-operator-id qb-update) receiver) (up:verify-operator-signature qb-update)))
             (values nil "receiver_quorum_begin is not signed by the receiver"))
            ((not (and (equalp (up:update-ledger-id qb-update) (up:update-ledger-id accept))
                       (< (up:update-seq qb-update) (up:update-seq accept))))
             (values nil "receiver_quorum_begin is not an earlier update of the accept's ledger"))
            ((not (majority-of qb-update)) (values nil "receiver_quorum_begin lacks its quorum's majority"))
            ((not (majority-of accept)) (values nil "the accept lacks a majority of the receiver's quorum"))
            (t (values t nil))))))

(defun dormancy-cost (ledger) "An addressable spin-out's output cost, sats." (* (rotation-feerate ledger) (+ 9 34)))

(defun dormancy-spin-outs (ledger cutoff)
  "DEP-20 §8.2: if a rotating QuorumBegin with exit_cutoff_height CUTOFF consumes the outstanding notice, the
   addressable bucket deposits at or above the floor, ascending deposit id, as
   ((deposit-id balance spk) ...); else NIL."
  (let ((n (ledger-dormancy-notice ledger)))
    (when (and n (ledger-vault-current-p ledger) (>= cutoff (getf n :rotation-height)))
      (let ((bound (- (getf n :height) (ledger-dormancy-blocks ledger))) (floor-msat (dormancy-amount-msats ledger))
            (pending (let ((h (make-hash-table :test #'equalp)))
                       (maphash (lambda (k e) (declare (ignore k)) (setf (gethash (getf e :deposit-id) h) t)) (ledger-pending-exits ledger))
                       h))
            (out '()))
        (maphash (lambda (id d)
                   (let ((spk (pk-key-path-spk (deposit-descriptor d))))
                     (when (and spk (plusp (deposit-balance d)) (zerop (deposit-locked-balance d))
                                (not (gethash id pending))
                                (<= (deposit-last-signed-activity d) bound)
                                (>= (deposit-balance d) floor-msat))
                       (push (list id (deposit-balance d) spk) out))))
                 (ledger-deposits ledger))
        (sort out #'bytes< :key #'first)))))

(defun dormancy-offer-entries (ledger height)
  "DEP-20 §8.3: the dormant deposits a spin-out would not pay at HEIGHT (no key-path address, or
   below the floor), ascending deposit id, as manifest entries."
  (let ((bound (- height (ledger-dormancy-blocks ledger))) (floor-msat (dormancy-amount-msats ledger))
        (pending (let ((h (make-hash-table :test #'equalp)))
                   (maphash (lambda (k e) (declare (ignore k)) (setf (gethash (getf e :deposit-id) h) t)) (ledger-pending-exits ledger))
                   h))
        (out '()))
    (maphash (lambda (id d)
               (when (and (plusp (deposit-balance d)) (zerop (deposit-locked-balance d)) (not (gethash id pending))
                          (<= (deposit-last-signed-activity d) bound)
                          (or (null (pk-key-path-spk (deposit-descriptor d))) (< (deposit-balance d) floor-msat)))
                 (push (list :deposit-id id :amount (deposit-balance d) :fees (deposit-fees d) :descriptor (deposit-descriptor d)) out)))
             (ledger-deposits ledger))
    (sort out #'bytes< :key (lambda (e) (getf e :deposit-id)))))


(defun offer-digest (ledger-id-hex offer-id deposit-id address deadline min-sats max-sats)
  "DEP-10 offer digest, what the operator signs: ledger_id the hex text, the offer's id (32 bytes) and
   deposit_id (16 bytes), len(address) one byte, deadline LE32, the range it credits LE64 each."
  (let ((tag (sha256 (ascii->bytes "deposits/offer/v2"))))
    (sha256 (cat tag tag (ascii->bytes ledger-id-hex) offer-id deposit-id (octets (length address)) (ascii->bytes address)
                 (int->le deadline 4) (int->le min-sats 8) (int->le max-sats 8)))))

(defun signed-offer-cosign-digest (offer-digest operator33 operator-signature member-ledger-hash)
  "DEP-10, what a member signs: the operator's statement (OFFER-DIGEST), its x-only key and its
   signature, so both signatures name one set of terms."
  (let ((tag (sha256 (ascii->bytes "deposits/offer_cosign/v2"))))
    (sha256 (cat tag tag offer-digest (up:x-only operator33) operator-signature member-ledger-hash))))

(defun offer-cosign-digest (ledger-id-hex offer-id deposit-id operator33 address deadline member-ledger-hash)
  "What a member signed before operators signed their offers (2026-12): ledger_id the hex text, the
   offer's deposit_id (16 bytes), len(address) one byte, deadline LE32.  Read in recorded evidence only."
  (let ((tag (sha256 (ascii->bytes "deposits/offer_cosign"))))
    (sha256 (cat tag tag (ascii->bytes ledger-id-hex) offer-id deposit-id (up:x-only operator33)
                 (octets (length address)) (ascii->bytes address) (int->le deadline 4) member-ledger-hash))))

(defun segwit-address-spk (address)
  "The scriptPubKey of a segwit ADDRESS (any network: the hrp is read off the address)."
  (let ((hrp (subseq address 0 (position #\1 address :from-end t))))
    (multiple-value-bind (witver program) (cl-consensus.encoding:segwit-decode address hrp)
      (cat (octets (if (zerop witver) 0 (+ #x50 witver)) (length program)) program))))

(defun consumed-notice-id (ledger cutoff)
  "DEP-20 §8.3: the id (SHA256 of its operation encoding) of the notice a rotating QuorumBegin
   with CUTOFF consumes, or NIL."
  (let ((n (ledger-dormancy-notice ledger)))
    (and n (ledger-vault-current-p ledger) (>= cutoff (getf n :rotation-height)) (getf n :id))))

(defconstant +accept-grace-blocks+ 6 "DEP-20 §8.3: an accept stays outstanding to expires_at_height + 6.")

(defun accept-outstanding-p (ledger height)
  "DEP-20 §8.3 receiver: an accept not yet resolved, below expires_at_height + 6 at HEIGHT."
  (let ((a (ledger-dormancy-accept ledger)))
    (and a (not (getf a :resolved)) (< height (+ (getf a :expires) +accept-grace-blocks+)))))

(defun %reserves-bind-p (ledger)
  "Whether DEP-05 §Obligation Limits is judged on LEDGER.  A ledger that has begun a quorum is
   always held to it, whatever reserves it declared.  One that has not, and declared none, is not:
   nothing is bonded and no one cosigns it.  (The spec does not yet say; the reference's
   conformance check holds even that ledger to it.)"
  (not (and (eq (ledger-quorum-state ledger) :pre-quorum) (zerop (ledger-reserves-amount ledger)))))

(defun %check-obligation-room (ledger amount)
  "DEP-05 §Obligation Limits: refuse what would push total obligations above reserves."
  (when (and (%reserves-bind-p ledger)
             (> (+ (total-obligations ledger) amount) (ledger-reserves-amount ledger)))
    (fail :over-obligation (format nil "credit ~a would take obligations ~a over reserves ~a"
                                   amount (total-obligations ledger) (ledger-reserves-amount ledger)))))

(defun %check-credit-room (ledger amount)
  "A credit of AMOUNT, whichever way the value came in (on chain or by invoice): within reserves,
   and leaving an outstanding DormancyAccept its total (DEP-20 §8.3: an accepted total counts
   against the receiver's capacity)."
  (%check-obligation-room ledger (+ amount (if (accept-outstanding-p ledger *block-height*)
                                               (getf (ledger-dormancy-accept ledger) :total) 0))))

(defun %check-obligations-covered (ledger what)
  "After an operation that sets the reserves (a QuorumBegin): the invariant itself."
  (when (and (%reserves-bind-p ledger) (> (total-obligations ledger) (ledger-reserves-amount ledger)))
    (fail :over-obligation (format nil "~a leaves obligations ~a over reserves ~a"
                                   what (total-obligations ledger) (ledger-reserves-amount ledger)))))

(defun migration-evidence (ledger notice-bytes qb-bytes)
  "DEP-20 §8.3 / DEP-06: a source's signed DormancyNotice carrying an accept of LEDGER (or its id) and the
   source QuorumBegin that consumed it (same operator and ledger, later, naming the notice).
   (values notice qb qb-update to-us), TO-US when QB migrates to the accept's signer; or a
   ledger error."
  (multiple-value-bind (nu notice qu qb)
      (handler-case (let* ((nu (up:decode-update notice-bytes)) (qu (up:decode-update qb-bytes)))
                      (values nu (op:decode-operation (up:update-message nu)) qu (op:decode-operation (up:update-message qu))))
        (error () (fail :migration-evidence "the source updates do not decode")))
    (let ((acc (and (eq (op:operation-type notice) :dormancy-notice) (op:field notice :dormancy-accept)
                    (ignore-errors (up:decode-update (op:field notice :dormancy-accept))))))
      (unless (and acc (up:verify-operator-signature nu) (equalp (up:update-ledger-id acc) (if (ledger-p ledger) (ledger-id ledger) ledger)))
        (fail :migration-evidence "the notice does not carry this ledger's accept"))
      (unless (and (eq (op:operation-type qb) :quorum-begin) (up:verify-operator-signature qu)
                   (equalp (up:update-operator-id qu) (up:update-operator-id nu))
                   (equalp (up:update-ledger-id qu) (up:update-ledger-id nu))
                   (> (up:update-seq qu) (up:update-seq nu))
                   (equalp (op:field qb :consumed-notice) (sha256 (up:update-message nu))))
        (fail :migration-evidence "the QuorumBegin did not consume that notice"))
      (values notice qb qu (and (op:field qb :migration-manifest)
                                (equalp (op:field qb :migration-receiver) (up:update-operator-id acc)))))))

(defun %open-migrated-deposit (ledger e)
  "DEP-20 §8.3: a migrated deposit opened on the receiver with its descriptor and fee schedule."
  (let ((d (make-deposit :id (getf e :deposit-id) :descriptor (getf e :descriptor) :opened-at-block *block-height*
                         :last-fee-assessment *block-height* :last-activity-block *block-height*
                         :last-signed-activity *block-height*)))
    (%recall-nonces ledger d)
    (when (getf e :fees) (setf (deposit-fees d) (getf e :fees)))
    (setf (gethash (getf e :deposit-id) (ledger-deposits ledger)) d)))

(defun dormancy-migration (ledger cutoff nspins &optional (height *block-height*))
  "DEP-20 §8.3: at a rotating QuorumBegin with exit_cutoff_height CUTOFF that consumes a notice
   naming a receiver, the migrated deposits (manifest-shaped plists, ascending id, capped by the
   accept's total) and the output: (values entries spk sats).  NIL if no migration."
  (declare (ignore nspins))
  (let ((n (ledger-dormancy-notice ledger)))
    (when (and n (getf n :receiver) (ledger-vault-current-p ledger) (>= cutoff (getf n :rotation-height))
               ;; nothing migrates at or past the accept's expiry
               (< height (getf n :expires)))
      (let* ((bound (- (getf n :height) (ledger-dormancy-blocks ledger)))
             (spun (mapcar #'first (dormancy-spin-outs ledger cutoff)))
             (offered (mapcar (lambda (e) (getf e :deposit-id)) (getf n :manifest)))
             (pending (let ((h (make-hash-table :test #'equalp)))
                        (maphash (lambda (k e) (declare (ignore k)) (setf (gethash (getf e :deposit-id) h) t)) (ledger-pending-exits ledger))
                        h))
             (cands '()) (total 0) (premium (or (getf n :premium) 0)) (out '()))
        (maphash (lambda (id d)
                   (when (and (plusp (deposit-balance d)) (zerop (deposit-locked-balance d)) (not (gethash id pending))
                              (<= (deposit-last-signed-activity d) bound)
                              (not (member id spun :test #'equalp)) (member id offered :test #'equalp))
                     (push d cands)))
                 (ledger-deposits ledger))
        (dolist (d (sort cands #'bytes< :key #'deposit-id))
          (when (<= (+ total (deposit-balance d) premium) (getf n :total))
            (incf total (deposit-balance d))
            (push (list :deposit-id (deposit-id d) :amount (deposit-balance d) :fees (deposit-fees d)
                        :descriptor (deposit-descriptor d))
                  out)))
        ;; Below its dust floor the output would not relay: nothing migrates.
        (when (and out (standard-output-p (getf n :spk) (floor (+ total premium) 1000)))
          (values (nreverse out) (getf n :spk) (floor (+ total premium) 1000)))))))

(defun due-exits (ledger height cutoff)
  "DEP-20 §3 due set: pending requests appended at block_height <= CUTOFF whose output clears the
   dust floor of its address type (dust-floor-sats) after its own cost, unexpired, in append
   order, as a list of (id . plist)."
  (declare (ignore height))
  (let ((due '()) (f (rotation-feerate ledger)))
    (maphash (lambda (id e)
               (when (and (<= (getf e :block-height) cutoff)
                          (standard-output-p (getf e :exit-address)
                                             (- (floor (getf e :amount) 1000) (exit-cost (getf e :exit-address) f)))
                          (or (null (getf e :expires-at)) (> (getf e :expires-at) cutoff)))
                 (push (cons id e) due)))
             (ledger-pending-exits ledger))
    (sort due #'< :key (lambda (c) (getf (cdr c) :seq)))))

(defun rotation-rung-fees (ledger o height)
  "DEP-03 §Fee ladder: sats each rung of the rotation the QuorumBegin O records at HEIGHT pays above its
   rung 0, rung order, from LEDGER as it stood before O: (2^i - 1) x fee_0, fee_0 the governing feerate
   times rotation_vsize over the outputs this rotation pays.  (0) for a QuorumBegin that names one rung
   or rotates no vault of DEP-23.  The splice term is the vault's own script's for a credited migration
   output (DEP-20 §8.3), a key's otherwise."
  (let ((n (floor (length (or (op:field o :rotation-rungs) #())) 32)))
    (if (or (< n 2) (not (ledger-vault-current-p ledger)) (not (one-vault-p ledger)))
        (list 0)
        (let* ((cutoff (or (op:field o :exit-cutoff-height) (- height +exit-cutoff-margin+)))
               (voters (length (vault-keys ledger)))
               (sp (op:field o :splice-in-outpoint))
               (accepted (getf (ledger-dormancy-accept ledger) :outpoint))
               (vsize (+ 46 (* 30 voters)
                         (+ 9 34)                                     ; the new vault
                         (loop for (nil . e) in (due-exits ledger height cutoff) sum (+ 9 (length (getf e :exit-address))))
                         (loop for (nil nil spk) in (dormancy-spin-outs ledger cutoff) sum (+ 9 (length spk)))
                         (+ 9 34)                                     ; the anchor
                         (cond ((null sp) 0)
                               ((and accepted (= (length sp) 36) (equalp (subseq sp 0 32) (car accepted))
                                     (= (be->int sp :start 32) (cdr accepted)))
                                (+ 41 (* 30 voters)))
                               (t 68))))
               (fee0 (* (rotation-feerate ledger) vsize)))
          (loop for i below (min n 4) collect (* (1- (expt 2 i)) fee0))))))

(defun %release-expired-exits (ledger height)
  (let ((gone '()))
    (maphash (lambda (id e) (when (and (getf e :expires-at) (<= (getf e :expires-at) height)) (push (cons id e) gone)))
             (ledger-pending-exits ledger))
    (loop for (id . e) in gone
          do (let ((d (gethash (getf e :deposit-id) (ledger-deposits ledger))))
               (when d (%unlock d (getf e :amount))))
             (remhash id (ledger-pending-exits ledger)))))

(defun %settle-exits (ledger o)
  "DEP-20 §3 settlement on a QuorumBegin: EXIT-OUTPUTS must be exactly the due set (rotating
   QuorumBegins only); each entry's deposit is debited and its request removed."
  (let* ((entries (op:field o :exit-outputs))
         (h *block-height*)
         (cutoff (or (op:field o :exit-cutoff-height) (- h +exit-cutoff-margin+))))
    (unless (ledger-vault-current-p ledger)
      (when entries (fail :exit-outputs "a QuorumBegin with no current vault settles no exits"))
      (return-from %settle-exits))
    (unless (<= (- h +exit-cutoff-margin+) cutoff h)
      (fail :exit-cutoff (format nil "cutoff ~a outside [~a, ~a]" cutoff (- h +exit-cutoff-margin+) h)))
    (let ((due (due-exits ledger h cutoff)))
      (unless (= (length due) (length entries))
        (fail :exit-outputs (format nil "~a due exits, ~a settled" (length due) (length entries))))
      (loop for (id . e) in due for (dep amount vout) in entries for i from 1
            do (unless (and (equalp dep (getf e :deposit-id)) (= amount (getf e :amount)) (= vout i))
                 (fail :exit-outputs (format nil "entry ~a does not match due request ~a" i (bytes->hex id))))
               (let ((d (find-deposit ledger dep)))
                 (%unlock d amount)
                 (setf (deposit-balance d) (max 0 (- (deposit-balance d) amount))))
               (remhash id (ledger-pending-exits ledger))))))

(defun %touch (ledger o)
  "Record activity heights on the deposits an operation moves."
  (dolist (name '(:deposit-id :source-deposit-id))
    (let ((d (and (op:field o name) (gethash (op:field o name) (ledger-deposits ledger)))))
      (when d (setf (deposit-last-activity-block d) *block-height*))))
  (when (member (op:operation-type o) '(:invoice-credit :onchain-credit))
    (let ((d (gethash (op:field o :deposit-id) (ledger-deposits ledger))))
      (when d (setf (deposit-last-received-block d) *block-height*))))
  ;; DEP-20 §8 signed activity: depositor-signed operations only.
  (let ((spender (case (op:operation-type o)
                   ((:invoice-lock :onchain-lock :deposit-key-rotate :exit-request :exit-cancel) (op:field o :deposit-id))
                   (:transfer-lock (op:field o :source-deposit-id)))))
    (when spender
      (let ((d (gethash spender (ledger-deposits ledger))))
        (when d
          (setf (deposit-last-signed-activity d) *block-height*)
          ;; DEP-17 §nonce and expiry: drop the entries no later operation can meet, judged at this
          ;; update's height, which every later update's is at or above under the signed-header
          ;; rulesets (DEP-02 §Block height and hash).  Before them a height may fall, so nothing is
          ;; dropped.  Mirrors deposits-rust's note_signed_activity.
          (when (and (integerp *block-height*) (plusp *block-height*)
                     (ruleset-rule-p (ledger-active-ruleset ledger) :signed-header))
            (setf (deposit-seen-nonces d) (nonce-set-prune (deposit-nonces d) *block-height*))))))))

(defun completion-satisfied-p (script witness &key (transfer-id (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)) (height 0))
  "DEP-09 §Enforcement: WITNESS (a stack) satisfies a transfer's completion SCRIPT, any DEP-16 descriptor.
   What a signature in it signs is the release of TRANSFER-ID.  Only sha256(H) and pointlock(P) were known
   here, found by their text, so a lock under pk(K) or multi(...) could never be completed (2026-12-17)."
  (d16:authorizes-p script
                    (d16:make-operation :deposit-id transfer-id :op-type "transfer_release"
                                        :args `(("transfer_id" . (:bytes ,transfer-id))) :nonce 0 :expiry #xffffffff)
                    ;; DEP-09: of the ledger's state a completion script may read only the height
                    (d16:make-snapshot :height height :balance :release :blocks-since-activity :release :blocks-since-open :release
                                       :blocks-since-received :release :rolling :release :cumulative :release)
                    witness))

(defun fees-due (d height)
  "DEP-07: the custody fee deposit D owes at HEIGHT — one frequency_blocks period at most, none
   before the window has elapsed: annualized_msats·b/52560 + balance·annualized_bps·b/525600000,
   each floored, b = min(height − last_fee_assessment, frequency_blocks)."
  (let* ((fees (deposit-fees d)) (freq (op:fees-frequency-blocks fees))
         (elapsed (- height (deposit-last-fee-assessment d))))
    (if (or (<= elapsed 0) (< elapsed freq))
        0
        (let ((b (min elapsed freq)))
          (+ (floor (* (op:fees-annualized-msats fees) b) 52560)
             (floor (* (deposit-balance d) (op:fees-annualized-bps fees) b) (* 52560 10000)))))))

;;; DEP-02 §Balance Commitments.  The operator declares, on every balance-touching operation, the
;;; (balance, locked_balance) its deposit(s) hold after the update; cosigners recompute and compare.
;;; A declaration present must be right under every ruleset; one missing is MissingBalanceCommitment
;;; under a ruleset that has that rule (DEP-18).

(defvar *check-balance-commitments* t "Bound to NIL while the operator computes the declarations.")

(defun commitment-targets (ledger o)
  "The deposits O must declare, as ((deposit-id balance-field locked-field) ...), judged on LEDGER
   before O (DEP-02 §Semantics; a transfer's source and destination come from its pending lock)."
  (flet ((f (name) (op:field o name))
         (one (id) (list (list id :balance-after :locked-after))))
    (case (op:operation-type o)
      ((:deposit-open :deposit-close :fee-collect :invoice-credit :invoice-lock :invoice-fail :invoice-fulfill
        :onchain-credit :onchain-lock :onchain-fail :onchain-fulfill)
       (one (f :deposit-id)))
      (:transfer-lock (one (f :source-deposit-id)))
      (:transfer-fail (let ((p (gethash (f :transfer-id) (ledger-pending-transfers ledger))))
                        (when p (one (getf p :source)))))
      (:transfer-complete (let ((p (gethash (f :transfer-id) (ledger-pending-transfers ledger))))
                            (when p (list (list (getf p :source) :balance-after :locked-after)
                                          (list (getf p :destination) :dest-balance-after :dest-locked-after))))))))

(defun deposit-pair (ledger id)
  "(values balance locked) of deposit ID in LEDGER; (0 0) for one that is gone (a close)."
  (let ((d (gethash id (ledger-deposits ledger))))
    (if d (values (deposit-balance d) (deposit-locked-balance d)) (values 0 0))))

(defun check-balance-commitments (ledger o targets required)
  "LEDGER is the state after O.  Signal BALANCE-COMMITMENT-MISMATCH for a declaration that is not it,
   and MISSING-BALANCE-COMMITMENT for none when REQUIRED."
  (loop for (id bk lk) in targets
        do (let ((b (op:field o bk)) (l (op:field o lk)))
             (multiple-value-bind (bal lock) (deposit-pair ledger id)
               (cond ((and (null b) (null l))
                      (when required
                        (fail :missing-balance-commitment
                              (format nil "~a: no balance commitment for deposit ~a" (op:operation-type o) (bytes->hex id)))))
                     ((not (and (eql b bal) (eql l lock)))
                      (fail :balance-commitment-mismatch
                            (format nil "~a: deposit ~a declared (~a, ~a), holds (~a, ~a)"
                                    (op:operation-type o) (bytes->hex id) b l bal lock))))))))

(defun staged-full-p (staged winner)
  "DEP-23 §8.4: STAGED (member records) is a quorum of one of §2's shapes without WINNER's key."
  (let ((standbys (count 1 staged :key #'member-role)))
    (and (one-vault-shape-p (- (length staged) standbys) standbys)
         (not (member winner staged :key #'member-pubkey :test #'equalp)))))

(defun seat-lapse (ledger height)
  "DEP-23 §8.1, §8.5: why an update LEDGER's seated winner signs at HEIGHT comes after it was passed
   over, or NIL.  At D + s or later it needs its staging of a full quorum from updates signed below
   D + s; at D + 2s + w or later nothing of its is taken: its rotation was due below that."
  (let ((seated (ledger-seated ledger)))
    (when seated
      (let* ((d (getf seated :height)) (r (ledger-active-ruleset ledger))
             (s (succession-blocks r)) (w (key-notice-blocks r)))
        (cond ((>= height (+ d (* 2 s) w))
               (format nil "the drawn operator was passed over at ~a: no rotation of its was recorded below it" (+ d (* 2 s) w)))
              ((and (>= height (+ d s)) (not (getf seated :staged)))
               (format nil "the drawn operator was passed over at ~a: it had staged no full quorum below it" (+ d s))))))))

(defun %note-staging (ledger)
  "The seated winner's staging as the updates signed below D + s leave it (SEAT-LAPSE reads it)."
  (let ((seated (ledger-seated ledger)))
    (when (and seated (< *block-height* (+ (getf seated :height) (succession-blocks (ledger-active-ruleset ledger)))))
      (let ((full (staged-full-p (ledger-next-quorum-members ledger) (getf seated :key))))
        ;; a fresh list: a copied ledger shares the old one
        (setf (ledger-seated ledger)
              (list* :key (getf seated :key) :height (getf seated :height) (and full (list :staged t))))))))

(defun %one-vault-gate (ledger o)
  "DEP-23: which operations a ledger takes.  The removal and the seat exist only under a one-vault
   ruleset.  A vacant ledger takes only those two;
   one whose drawn operator has not yet rotated takes them and the establishment operations."
  (let ((type (op:operation-type o)))
    (if (one-vault-p ledger)
        (cond ((and (ledger-vacant ledger) (not (member type '(:quorum-removal :operator-seat))))
               (fail :ledger-vacant (format nil "a vacant ledger does not take ~(~a~)" type)))
              ((and (ledger-seated ledger)
                    (not (member type '(:quorum-removal :operator-seat :quorum-add-member :quorum-remove-member :quorum-begin))))
               (fail :awaiting-first-rotation (format nil "the drawn operator has not rotated: no ~(~a~) yet" type)))
              ;; §8.1, §8.5: what a passed-over winner signs is no update of this ledger
              ((and (ledger-seated ledger) (member type '(:quorum-add-member :quorum-remove-member :quorum-begin)))
               (let ((why (seat-lapse ledger *block-height*))) (when why (fail :passed-over why)))))
        (when (member type '(:quorum-removal :operator-seat))
          (fail :one-vault-only (format nil "~(~a~) exists only under a one-vault ruleset" type))))))

(defun apply-operation (ledger o)
  "Fold one operation into LEDGER, or signal LEDGER-ERROR leaving it untouched
   in the ways that matter (callers replaying a chain treat any error as fatal)."
  (let ((targets (and *check-balance-commitments* (commitment-targets ledger o)))
        (required (ruleset-rule-p (ledger-active-ruleset ledger) :missing-balance-commitment)))
    (%one-vault-gate ledger o)
    (prog1 (%apply-operation ledger o)
      ;; DEP-05 §Co-Signer Obligations 3: the running total of obligations does not exceed reserves,
      ;; here after a QuorumBegin set them.  A TransferComplete is not held to it (ruled 2026-12-16): it
      ;; raises nothing, and judged here it only kept a ledger already over from paying the recipient of
      ;; a lock it had cosigned.  Nor is a MigrationCredit: it draws on its accept's reservation and is
      ;; backed by the migration output it records (DEP-20 §8.3).
      (when (eq (op:operation-type o) :quorum-begin) (%check-obligations-covered ledger "QuorumBegin"))
      (when (member (op:operation-type o) '(:quorum-add-member :quorum-remove-member)) (%note-staging ledger))
      (%touch ledger o)
      (when targets (check-balance-commitments ledger o targets required)))))

(defun speculate (ledger o height seq)
  "A copy of LEDGER after O as the update at HEIGHT and SEQ would leave it: the exit requests that
   expired by HEIGHT released first (DEP-20 §3), as APPLY-UPDATE does."
  (let ((l (copy-ledger ledger)) (*block-height* height) (*update-seq* seq))
    (unless (eq (op:operation-type o) :quorum-begin) (%release-expired-exits l height))
    (apply-operation l o)
    l))

(defun op-with (o name value)
  "O with field NAME set to VALUE."
  (let ((o (copy-list o)))
    (if (member name (cddr o))
        (progn (setf (getf (cddr o) name) value) o)
        (append o (list name value)))))

(defun fill-balance-commitments (ledger o height seq)
  "The operator's half of DEP-02 §Balance Commitments: O with the post-update (balance, locked)
   of each deposit it touches declared.  Correct under every ruleset, so always emitted.  An O
   that would not apply is returned as it is; the caller's own check reports why."
  (let ((targets (commitment-targets ledger o)))
    (when (eq (op:operation-type o) :batch)
      ;; DEP-02: inside a Batch each inner operation declares the state right after it.
      (return-from fill-balance-commitments
        (handler-case
            (let ((l (copy-ledger ledger)) (*block-height* height) (*update-seq* seq) (filled '()))
              (%release-expired-exits l height)
              (dolist (inner (op:field o :ops))
                (let ((inner (fill-balance-commitments l inner height seq)))
                  (push inner filled)
                  (apply-operation l inner)))
              (op-with o :ops (nreverse filled)))
          (ledger-error () o))))
    (if (null targets)
        o
        (let ((next (handler-case (let ((*check-balance-commitments* nil)) (speculate ledger o height seq))
                      (ledger-error () nil))))
          (if (null next)
              o
              (loop for (id bk lk) in targets
                    do (multiple-value-bind (b l) (deposit-pair next id)
                         (setf o (op-with (op-with o bk b) lk l)))
                    finally (return o)))))))

(defun %apply-operation (ledger o)
  (flet ((f (name) (op:field o name)))
    (ecase (op:operation-type o)
      (:ledger-open
       ;; DEP-18: a LedgerOpen may name the ruleset in force before its first QuorumBegin.
       (when (and (f :protocol-version) (not (member (f :protocol-version) +rulesets+ :test #'equal)))
         (fail :unknown-ruleset (format nil "LedgerOpen protocol_version ~s is not a known ruleset" (f :protocol-version))))
       (setf (ledger-active-ruleset ledger) (f :protocol-version))
       (setf (ledger-operator-key ledger) (f :operator-id)
             (ledger-reserves-key ledger) (f :reserves-id)
             (ledger-genesis-block ledger) (f :genesis-block)
             (ledger-id ledger) (op:compute-ledger-id (f :operator-id) (f :reserves-id) (f :genesis-block))
             (ledger-reserves-amount ledger) (f :reserves-amount)
             (ledger-collateral-amount ledger) (f :collateral-amount)))
      (:quorum-begin
       (let* ((declared (f :quorum-members))
              (rung-fees '(0))
              (staged-before (ledger-next-quorum-members ledger))
              ;; DEP-23: standbys are seated too, and held to the same declarations and floors
              (promoted (remove-if-not (lambda (m) (member (member-pubkey m) (append declared (f :quorum-standbys)) :test #'equalp))
                                       (ledger-next-quorum-members ledger))))
         (when (ruleset-rule-p (f :protocol-version) :one-vault)
           (let* ((standbys (f :quorum-standbys)) (keys (append declared standbys))
                  (staged (ledger-next-quorum-members ledger)))
             (flet ((staged-as (k role) (let ((m (find k staged :key #'member-pubkey :test #'equalp)))
                                          (and m (eql (or (member-role m) 0) role)))))
               (unless (one-vault-shape-p (length declared) (length standbys))
                 (fail :quorum-size-invalid (format nil "~a members and ~a standbys is not a shape of DEP-23" (length declared) (length standbys))))
               (unless (and (every (lambda (k) (staged-as k 0)) declared) (every (lambda (k) (staged-as k 1)) standbys))
                 (fail :quorum-not-staged "a QuorumBegin seats only keys staged in the role it gives them"))
               (unless (= (length keys) (length (remove-duplicates keys :test #'equalp :key (lambda (k) (subseq k 1)))))
                 (fail :quorum-key-repeated "two keys of a vault share an x-only key"))
               (when (member *update-operator* keys :test #'equalp)
                 (fail :operator-holds-vault-key "the operator's key is not among its vault's"))
               ;; §2: quorum_member_ledger_ids runs parallel to the members and then the standbys,
               ;; each key's the ledger it was staged with (DEP-06 reads a key's declared ledger here)
               (let ((ids (f :quorum-member-ledger-ids)))
                 (when ids
                   (unless (and (= (length ids) (length keys))
                                (every (lambda (k id) (equalp id (member-ledger-id (find k staged :key #'member-pubkey :test #'equalp)))) keys ids))
                     (fail :member-ledger-ids "quorum_member_ledger_ids is not the staged ledger of each member, then each standby"))))
               ;; §4: notice for each key the current vault does not have
               (when (ledger-vault-current-p ledger)
                 (let ((cutoff (or (f :exit-cutoff-height) (- *block-height* +exit-cutoff-margin+))))
                   (dolist (k (new-vault-keys ledger o))
                     (let ((m (find k staged :key #'member-pubkey :test #'equalp)))
                       (unless (and (member-added-height m)
                                    (<= (+ (member-added-height m) (key-notice-blocks (f :protocol-version))) cutoff))
                         (fail :key-notice (format nil "a new key was staged at ~a, less than ~a blocks before the exit cutoff ~a"
                                                   (member-added-height m) (key-notice-blocks (f :protocol-version)) cutoff))))))))))
         ;; DEP-03 pre-release size policy, enforced by every validator.
         (unless (member (length declared) +valid-quorum-sizes+)
           (fail :quorum-size-invalid (format nil "Q=~a not in ~a" (length declared) +valid-quorum-sizes+)))
         (unless (member (f :protocol-version) +rulesets+ :test #'equal)
           (fail :unknown-ruleset (format nil "QuorumBegin protocol_version ~s is not a known ruleset" (f :protocol-version))))
         ;; DEP-18: every member seated declared the ruleset this QuorumBegin names.
         (when (eq (seat-verdict (f :protocol-version) (mapcar #'member-supported-rulesets promoted)) :unsupported)
           (fail :ruleset-unsupported-by-member
                 (format nil "QuorumBegin names ~a, which a seated member did not declare" (f :protocol-version))))
         ;; DEP-05 §Obligation Limits: a first quorum takes on nothing the vault does not cover (credits
         ;; before it are held only to what the LedgerOpen declared).  A rotation's reserves fall only by
         ;; its exits (DEP-20 §3).
         (when (and (eq (ledger-quorum-state ledger) :pre-quorum) (> (total-obligations ledger) (f :amount)))
           (fail :reserves-below-obligations (format nil "reserves ~a, owed ~a" (f :amount) (total-obligations ledger))))
         ;; DEP-05 "Collateral floor": collateral is at least the strictest member's share of
         ;; the vault, never below 20%.  Collateral is a floor, not a cap on credits.
         ;; DEP-05 "Quorum expiry": the operator may shorten a member's commitment, never extend it.
         (let ((ceiling (quorum-expiry-ceiling promoted)))
           (when (and ceiling (f :quorum-expiry) (> (f :quorum-expiry) ceiling))
             (fail :quorum-expiry-exceeds-commitment
                   (format nil "quorum_expiry ~a exceeds the shortest member commitment ~a" (f :quorum-expiry) ceiling))))
         ;; DEP-05 "Born expired": a quorum past expiry from its first update buys nothing.
         ;; Gated (DEP-18): judged under the ruleset this QuorumBegin names.
         (when (born-expired-p (f :protocol-version) (f :quorum-expiry) *block-height*)
           (fail :quorum-expiry-not-after-block
                 (format nil "quorum_expiry ~a is not after the QuorumBegin's block_height ~a" (f :quorum-expiry) *block-height*)))
         (let ((floor (collateral-floor-bps promoted)))
           (when (collateral-below-floor-p (f :protocol-version) (f :amount) (f :collateral-amount) floor)
             (fail :collateral-below-floor
                   (format nil "collateral ~a is below ~a bps of the vault (reserves ~a)" (f :collateral-amount) floor (f :amount)))))
         (let* ((cutoff (or (op:field o :exit-cutoff-height) (- *block-height* +exit-cutoff-margin+)))
                (spins (dormancy-spin-outs ledger cutoff))
                (nexits (length (op:field o :exit-outputs))))
           ;; read before the exits are settled: the fee is over the outputs this rotation pays
           (setf rung-fees (rotation-rung-fees ledger o *block-height*))
           (%settle-exits ledger o)
           (let ((entries (op:field o :dormancy-outputs)))
             (unless (and (= (length spins) (length entries))
                          (loop for (id bal) in spins for (eid eamt vout) in entries for j from 1
                                always (and (equalp id eid) (= bal eamt) (= vout (+ nexits j)))))
               (fail :dormancy-outputs (format nil "~a spin-outs due, ~a recorded or mismatched" (length spins) (length entries))))
             (loop for (id) in spins do (setf (deposit-balance (find-deposit ledger id)) 0))
             ;; DEP-20 §8.3 source: the migration must be exactly the rule's.
             (multiple-value-bind (mentries) (dormancy-migration ledger cutoff (length spins))
               (let ((rec (op:field o :migration-manifest)))
                 (unless (and (= (length mentries) (length rec))
                              (loop for m in mentries for r in rec
                                    always (and (equalp (getf m :deposit-id) (getf r :deposit-id)) (= (getf m :amount) (getf r :amount))))
                              (or (null mentries)
                                  (and (equalp (op:field o :migration-receiver) (getf (ledger-dormancy-notice ledger) :receiver))
                                       (eql (op:field o :migration-vout) (+ 1 nexits (length spins))))))
                   (fail :migration-manifest (format nil "~a deposits migrate, ~a recorded or mismatched" (length mentries) (length rec))))
                 (dolist (m mentries) (setf (deposit-balance (find-deposit ledger (getf m :deposit-id))) 0))))
             ;; DEP-20 §8.3 source: a QuorumBegin consuming a notice names it.
             (let ((cid (consumed-notice-id ledger cutoff)))
               (unless (equalp cid (op:field o :consumed-notice))
                 (fail :consumed-notice (if cid "a QuorumBegin consuming a notice must record consumed_notice"
                                            "consumed_notice names no notice this QuorumBegin consumes"))))
             ;; DEP-20 §8.3 receiver: no rotation while an accept is outstanding.
             (when (and (ledger-vault-current-p ledger) (accept-outstanding-p ledger *block-height*))
               (fail :migration-freeze "a receiver may not rotate while its DormancyAccept is outstanding"))
             ;; DEP-20 §8.3 receiver: a credited migration must be spliced in at this rotation.
             (let ((a (ledger-dormancy-accept ledger)))
               (when (and a (getf a :outpoint) (ledger-vault-current-p ledger))
                 (let ((sp (op:field o :splice-in-outpoint)))
                   (unless (and sp (equalp (subseq sp 0 32) (car (getf a :outpoint))) (= (be->int sp :start 32) (cdr (getf a :outpoint))))
                     (fail :migration-splice "a credited migration output must be spliced in at this rotation"))
                   (setf (ledger-dormancy-accept ledger) nil))))
             (when (and (ledger-dormancy-notice ledger) (ledger-vault-current-p ledger)
                        (>= cutoff (getf (ledger-dormancy-notice ledger) :rotation-height)))
               (setf (ledger-dormancy-notice ledger) nil))))
         (%release-expired-exits ledger *block-height*)   ; after settlement (DEP-20 §3 Expiry)
         (setf (ledger-reference-feerate ledger) (f :reference-feerate)
               ;; DEP-20 §8: the largest declared value applies; the default only when none is declared.
               (ledger-dormancy-blocks ledger) (let ((v (remove nil (mapcar #'member-dormancy-blocks promoted))))
                                                 (if v (reduce #'max v) 26280))
               (ledger-dormancy-notice-blocks ledger) (let ((v (remove nil (mapcar #'member-dormancy-notice-blocks promoted))))
                                                        (if v (reduce #'max v) 2016)))
         (setf (ledger-next-quorum-members ledger) '()
               (ledger-vault-current-p ledger) t
               (ledger-reserves-key ledger) (f :reserves-id)
               (ledger-reserves-amount ledger) (f :amount)
               (ledger-collateral-amount ledger) (f :collateral-amount)
               (ledger-vault-rung-fees ledger) rung-fees
               (ledger-quorum-expiry ledger) (f :quorum-expiry)
               (ledger-max-op-expiry-blocks ledger) (f :max-op-expiry-blocks)
               (ledger-active-ruleset ledger) (f :protocol-version)
               (ledger-quorum-members ledger) promoted
               (ledger-quorum-state ledger) :active)
         (when (ruleset-rule-p (f :protocol-version) :one-vault)
           ;; members in the order the record lists them, then its standbys; the succession is over
           (flet ((records (keys) (mapcar (lambda (k) (find k staged-before :key #'member-pubkey :test #'equalp)) keys)))
             (setf (ledger-quorum-members ledger) (records declared)
                   (ledger-quorum-standbys ledger) (records (f :quorum-standbys))
                   (ledger-seated ledger) nil (ledger-drawn ledger) '() (ledger-vacant ledger) nil)))))
      (:deposit-open
       (let ((id (f :deposit-id)))
         (when (gethash id (ledger-deposits ledger)) (fail :deposit-exists))
         (let ((d (make-deposit :id id :descriptor (f :descriptor) :opened-at-block *block-height*
                                :last-fee-assessment (if (zerop *block-height*) (ledger-genesis-block ledger) *block-height*)
                                :last-activity-block *block-height* :last-signed-activity *block-height*)))
           (%recall-nonces ledger d)
           (when (f :fees) (setf (deposit-fees d) (f :fees)))
           (when (f :transfer-fees) (setf (deposit-transfer-fees d) (f :transfer-fees)))
           (setf (deposit-receive-requires-sig d) (f :receive-requires-sig)
                 (deposit-fee-change-after-blocks d) (f :fee-change-after-blocks)
                 (deposit-fee-change-notice-blocks d) (f :fee-change-notice-blocks)
                 (deposit-fee-change-limit-bps d) (f :fee-change-limit-bps))
           (setf (gethash id (ledger-deposits ledger)) d))))
      (:deposit-close
       (let ((d (find-deposit ledger (f :deposit-id))))
         (when (plusp (deposit-balance d)) (fail :non-zero-balance (deposit-balance d)))
         (when (deposit-in-flight-p ledger (f :deposit-id)) (fail :deposit-in-flight (bytes->hex (f :deposit-id))))
         (%keep-nonces ledger d)
         (remhash (f :deposit-id) (ledger-deposits ledger))))
      (:fee-change
       (let ((d (gethash (f :deposit-id) (ledger-deposits ledger))))
         (when d
           (let ((why (fee-change-refusal d (f :new-fees) (f :effective-block) *block-height*)))
             (when why (fail :fee-change why))))
         (when d (setf (deposit-pending-fee-change d) (cons (f :new-fees) (f :effective-block))))))
      (:deposit-key-rotate
       (let ((d (gethash (f :deposit-id) (ledger-deposits ledger))))
         (when d
           (setf (deposit-descriptor d) (f :new-descriptor))
           (note-nonce d (f :nonce) (f :expiry)))))
      (:invoice-credit
       (when (gethash (f :payment-hash) (ledger-credited-payments ledger))
         (fail :duplicate-credit (bytes->hex (f :payment-hash))))
       (let ((d (find-deposit ledger (f :deposit-id))))
         ;; DEP-05 §Obligation Limits, as for an OnchainCredit.  Until 2026-12 this arm checked
         ;; nothing: a cl member cosigned, and a cl replica took, an invoice credit the reference
         ;; refuses and convicts on (InsufficientReserves).
         (%check-credit-room ledger (f :amount))
         (%credit d (f :amount))
         (setf (gethash (f :payment-hash) (ledger-credited-payments ledger)) t)))
      (:invoice-lock
       (let* ((d (find-deposit ledger (f :deposit-id))) (fee (or (f :fee) 0)))
         (%free-lock-id (ledger-open-invoice-locks ledger) (f :payment-id) :payment)
         (%lock d (+ (f :amount) fee))
         (note-nonce d (f :nonce) (f :expiry))
         (setf (gethash (f :payment-id) (ledger-open-invoice-locks ledger))
               (list :deposit-id (f :deposit-id) :amount (f :amount) :fee fee
                     :lock-sequence (f :sequence-number) :timeout-height (f :timeout-height)
                     :witness (f :witness)))))
      (:invoice-fail
       (let* ((lock (gethash (f :payment-id) (ledger-open-invoice-locks ledger)))
              (d (find-deposit ledger (f :deposit-id))))
         ;; FINDINGS L6: an operator-only op, so checked here by every member and replica.
         (unless (and lock (equalp (getf lock :deposit-id) (f :deposit-id)))
           (fail :invoice-fail "names no open invoice lock of this deposit"))
         (%unlock d (+ (or (getf lock :amount) 0) (or (getf lock :fee) 0)))
         (%charge-fixed ledger d)
         (remhash (f :payment-id) (ledger-open-invoice-locks ledger))))
      (:invoice-fulfill
       (let* ((lock (gethash (f :payment-id) (ledger-open-invoice-locks ledger)))
              (fee (or (getf lock :fee) 0))
              (d (find-deposit ledger (f :deposit-id))))
         (unless (and lock (equalp (getf lock :deposit-id) (f :deposit-id)))
           (fail :invoice-fulfill "names no open invoice lock of this deposit"))
         (unless (eql (f :amount) (getf lock :amount))
           (fail :invoice-fulfill (format nil "amount ~a is not the lock's ~a" (f :amount) (getf lock :amount))))
         (unless (and (f :preimage) (equalp (sha256 (f :preimage)) (f :payment-id)))
           (fail :invoice-fulfill "preimage does not open the payment hash"))
         (%fulfill d (+ (f :amount) fee))
         (remhash (f :payment-id) (ledger-open-invoice-locks ledger))
         (incf (ledger-fees-accumulated ledger) fee)))
      (:onchain-credit
       ;; DEP-05 §Obligation Limits: total obligations (the sum of balances) must
       ;; not exceed the reserves amount.  Unchecked until the red team read this
       ;; arm (docs/REDTEAM.md #1): a cl cosigner would sign an operator crediting
       ;; itself any amount.  Collateral is not a cap (DEP-05).
       ;; An outstanding DormancyAccept reserves its total (DEP-20 §8.3).
       (%check-credit-room ledger (f :amount))
       (%credit (find-deposit ledger (f :deposit-id)) (f :amount)))
      (:onchain-lock
       (let ((d (find-deposit ledger (f :deposit-id))))
         (%free-lock-id (ledger-pending-withdrawals ledger) (f :withdrawal-id) :withdrawal)
         (%lock d (+ (f :amount) (f :fee-sats)))
         (note-nonce d (f :nonce) (f :expiry))
         (setf (gethash (f :withdrawal-id) (ledger-pending-withdrawals ledger))
               (list :deposit-id (f :deposit-id) :amount (f :amount) :fee-sats (f :fee-sats)
                     :destination-address (f :destination-address)))))
      (:onchain-fail
       (find-deposit ledger (f :deposit-id))
       (let ((p (gethash (f :withdrawal-id) (ledger-pending-withdrawals ledger))))
         (remhash (f :withdrawal-id) (ledger-pending-withdrawals ledger))
         (when p
           (let ((d (gethash (getf p :deposit-id) (ledger-deposits ledger))))
             (when d
               (%unlock d (+ (getf p :amount) (getf p :fee-sats)))
               (%charge-fixed ledger d))))))
      (:onchain-fulfill
       (find-deposit ledger (f :deposit-id))
       (let ((p (gethash (f :withdrawal-id) (ledger-pending-withdrawals ledger))))
         (remhash (f :withdrawal-id) (ledger-pending-withdrawals ledger))
         (when p
           (let ((d (gethash (getf p :deposit-id) (ledger-deposits ledger))))
             (when d (%fulfill d (+ (getf p :amount) (getf p :fee-sats))))))))
      (:fee-collect
       (let ((d (gethash (f :deposit-id) (ledger-deposits ledger))))
         (when d
           ;; DEP-07: the collection's height is no later than the update's, or periods that have not
           ;; passed are billed; and it takes only what no lock reserves, booking what it takes.
           (when (and (plusp *block-height*) (> (f :block-height) *block-height*))
             (fail :fee-collect (format nil "height ~a is past the update's ~a" (f :block-height) *block-height*)))
           (when (> (f :amount) (deposit-available-balance d))
             (fail :fee-collect (format nil "~a exceeds the available ~a" (f :amount) (deposit-available-balance d))))
           (let ((pending (deposit-pending-fee-change d)))
             (when (and pending (>= (f :block-height) (cdr pending)))
               (setf (deposit-fees d) (car pending) (deposit-pending-fee-change d) nil)))
           (setf (deposit-balance d) (- (deposit-balance d) (f :amount))
                 (deposit-last-fee-assessment d) (f :block-height))
           (incf (ledger-fees-accumulated ledger) (f :amount)))))
      (:quorum-add-member
       (let ((m (make-quorum-member :pubkey (f :quorum-member) :ledger-id (f :member-ledger-id)
                             :min-fee-bps (f :min-fee-bps) :min-fee-fixed (f :min-fee-fixed)
                             :max-fee-period (f :max-fee-period) :membership-until (f :membership-until)
                             :dispute-response-blocks (f :dispute-response-blocks)
                             :service-response-blocks (f :service-response-blocks)
                             :max-transfer-timeout-blocks (f :max-transfer-timeout-blocks)
                             :max-descriptor-bytes (f :max-descriptor-bytes)
                             :compensation-bps (f :compensation-bps)
                             :compensation-deposit-id (f :compensation-deposit-id)
                             :compensation-frequency-blocks (f :compensation-frequency-blocks)
                             :min-collateral-bps (f :min-collateral-bps)
                             :dormancy-blocks (f :dormancy-blocks) :dormancy-notice-blocks (f :dormancy-notice-blocks)
                             :member-response (f :member-response)
                             :role (f :role) :succession-max (f :succession-max) :added-height *block-height*)))
         (setf (ledger-next-quorum-members ledger)
               (append (remove (f :quorum-member) (ledger-next-quorum-members ledger)
                               :key #'member-pubkey :test #'equalp)
                       (list m)))))
      (:quorum-remove-member
       (setf (ledger-next-quorum-members ledger)
             (remove (f :quorum-member) (ledger-next-quorum-members ledger) :key #'member-pubkey :test #'equalp)))
      (:quorum-removal
       ;; DEP-23 §5.  The fold checks what the ledger alone can: who records it, which keys leave and
       ;; which are left, the reason and its heights, and the amounts.  The proofs go to the fraud
       ;; package's checker; that the move is the one §6 builds is the signer's check (the node's).
       (let* ((removed (f :removed-keys)) (reason (f :vacate-reason))
              (members (mapcar #'member-pubkey (ledger-quorum-members ledger)))
              (standbys (mapcar #'member-pubkey (ledger-quorum-standbys ledger)))
              (keys (append members standbys))
              ;; §5, §8.5: a winner seated and not yet rotated; PASSED once its round has ended (§8.1)
              (seated (ledger-seated ledger))
              (passed (and seated (seat-lapse ledger *block-height*)))
              (winner-leaves (and seated (member (getf seated :key) removed :test #'equalp))))
         (unless (ledger-vault-current-p ledger) (fail :no-vault "a QuorumRemoval moves a vault"))
         (unless (and (member *update-operator* keys :test #'equalp) (not (member *update-operator* removed :test #'equalp)))
           (fail :removal-recorder "a QuorumRemoval is recorded by a vault key it does not remove"))
         (unless (and (subsetp removed keys :test #'equalp) (= (length removed) (length (remove-duplicates removed :test #'equalp))))
           (fail :removed-keys "removed_keys names each of the vault's keys at most once, and no other"))
         (cond ((null reason)
                (unless removed (fail :removal-empty "a QuorumRemoval removes a key or the operator"))
                ;; §5: a seated winner convicted before it is passed over is the operator, and leaves as one
                (when (and winner-leaves (not passed))
                  (fail :seated-winner "a seated winner's key leaves by a removal for fraud (vacate_reason 1)")))
               ((not (<= 1 reason 4)) (fail :vacate-reason (format nil "~a" reason)))
               ((or (ledger-vacant ledger) (null (ledger-operator-key ledger))) (fail :ledger-vacant "there is no operator to remove"))
               ;; §7: passed over, it is the operator no longer; its key leaves as any key does
               ((and (eql reason 1) passed) (fail :ledger-vacant "the seated winner was passed over: there is no operator to remove"))
               ((and (eql reason 1) seated (not winner-leaves))
                (fail :seated-winner "a removal of a seated winner for fraud removes its key")))
         (case reason
           (2 (unless (and (eql (f :vacate-height) (ledger-last-height ledger))
                           (>= *block-height* (+ (ledger-last-height ledger) (inactivity-blocks (ledger-active-ruleset ledger)))))
                (fail :not-inactive (format nil "last update at ~a, removal at ~a" (ledger-last-height ledger) *block-height*))))
           (3 (unless (and (ledger-quorum-expiry ledger) (eql (f :vacate-height) (ledger-quorum-expiry ledger))
                           (>= *block-height* (ledger-quorum-expiry ledger)))
                (fail :not-expired (format nil "quorum_expiry ~a, removal at ~a" (ledger-quorum-expiry ledger) *block-height*))))
           (4 (fail :unsupported "a wind-down is not implemented, so nothing resigns")))
         (when (and (f :uncredited) (not (eql reason 1))) (fail :uncredited "only a removal for fraud credits payments"))
         (when (and (f :uncredited) seated) (fail :uncredited "a seated winner has brought no stake to credit a payment from"))
         (let ((uncredited (let ((b (f :uncredited)))
                             (unless (zerop (mod (length b) 24)) (fail :uncredited "entries are 24 bytes"))
                             (loop for i from 0 below (length b) by 24
                                   collect (cons (subseq b i (+ i 16)) (be->int b :start (+ i 16) :end (+ i 24)))))))
           (when (or removed (eql reason 1))
             (unless (f :removal-proofs) (fail :removal-proofs "a removed key, and an operator removed for fraud, need a proof"))
             (when *removal-proof-checker*
               ;; a seated winner's key is among REMOVED: the proof that convicts the key is the one against it
               (funcall *removal-proof-checker* ledger (f :removal-proofs) removed (and (eql reason 1) (not seated)) uncredited)))
           (multiple-value-bind (members* standbys*) (keys-left members standbys removed)
             (unless (and (equalp (f :quorum-members) members*) (equalp (f :quorum-standbys) standbys*))
               (fail :keys-left "quorum_members and quorum_standbys are the keys left, standbys filling emptied seats"))
             (let ((ids (f :quorum-member-ledger-ids))
                   (seated (append (ledger-quorum-members ledger) (ledger-quorum-standbys ledger))))
               (when ids
                 (unless (and (= (length ids) (+ (length members*) (length standbys*)))
                              (every (lambda (k id) (equalp id (member-ledger-id (find k seated :key #'member-pubkey :test #'equalp))))
                                     (append members* standbys*) ids))
                   (fail :member-ledger-ids "quorum_member_ledger_ids is not the ledger of each key left, members then standbys"))))
             ;; §5, DEP-20 §4: a splice-in is an outpoint and its value, together
             (let ((sp (f :splice-in-outpoint)) (x (f :splice-in-amount)))
               (when (or sp x)
                 (unless (and sp x (= (length sp) 36) (plusp x) (zerop (mod x 1000)))
                   (fail :removal-splice "splice_in_outpoint is txid || vout, and splice_in_amount_msats its value"))))
             (unless *removal-amounts* (fail :unsupported "no removal amounts"))
             ;; §6: V is what the vault holds, its books less the extra fee of the rung that made it
             ;; (DEP-03 §Fee ladder).  The fold reads no chain: the rung is the lowest whose amounts
             ;; are the ones recorded.  Refused as rung 0 refuses it when none is.
             (multiple-value-bind (credits reserves collateral rung-fees)
                 (let ((refusal nil))
                   (dolist (short (or (ledger-vault-rung-fees ledger) '(0))
                                  (if (typep refusal 'ledger-error) (error refusal) (fail :removal-amounts refusal)))
                     (handler-case
                         (multiple-value-bind (credits reserves collateral rung-fees)
                             (funcall *removal-amounts* ledger (removal-case ledger reason)
                                      (mapcar #'cdr uncredited) (- (length keys) (length removed)) (or (f :splice-in-amount) 0)
                                      (f :splice-in-outpoint) short)
                           (when (and (= (f :amount) reserves) (= (f :collateral-amount) collateral))
                             (return (values credits reserves collateral rung-fees)))
                           (unless refusal
                             (setf refusal (format nil "reserves ~a and collateral ~a recorded, ~a and ~a due"
                                                   (f :amount) (f :collateral-amount) reserves collateral))))
                       (ledger-error (e) (unless refusal (setf refusal e)))
                       ;; §6: the amounts do not allow the move (it needs a splice-in it does not name)
                       (error (e) (unless refusal (setf refusal (princ-to-string e)))))))
               (loop for (id) in uncredited for c in credits
                     do (%credit (or (find-deposit ledger id) (fail :uncredited "an uncredited payment names no deposit of this ledger")) c))
               (let ((all (vault-key-members ledger)))
                 (flet ((records (ks) (mapcar (lambda (k) (let ((m (copy-structure (find k all :key #'member-pubkey :test #'equalp)))) m)) ks)))
                   (let ((ms (records members*)) (ss (records standbys*)))
                     (dolist (m ms) (setf (member-role m) 0))
                     (setf (ledger-quorum-members ledger) ms (ledger-quorum-standbys ledger) ss))))
               (setf (ledger-reserves-key ledger) (f :reserves-id)
                     (ledger-reserves-amount ledger) reserves
                     (ledger-collateral-amount ledger) collateral
                     (ledger-vault-rung-fees ledger) (or rung-fees '(0)))
               (when reason
                 (setf (ledger-operator-key ledger) nil
                       (ledger-vacant ledger) (list :seq *update-seq* :height *block-height*)
                       (ledger-seated ledger) nil (ledger-drawn ledger) '()
                       (ledger-next-quorum-members ledger) '())))))))
      (:operator-seat
       ;; DEP-23 §8.4.  That the recorder is the draw's winner over the deciding block is the signer's
       ;; check, on its own chain; the fold takes a vault key, during a vacancy or over a seat not yet
       ;; rotated (a winner passed over).
       (unless (or (ledger-vacant ledger) (ledger-seated ledger)) (fail :not-vacant "the ledger has an operator"))
       (unless (member *update-operator* (vault-keys ledger) :test #'equalp)
         (fail :seat-not-a-vault-key "the seat goes to a key of the vault"))
       ;; §8.1: a round whose seat is not recorded below D + s has ended
       (let ((d (f :deciding-block-height)))
         (when (and (integerp d) (>= *block-height* (+ d (succession-blocks (ledger-active-ruleset ledger)))))
           (fail :passed-over (format nil "an OperatorSeat for the round decided at ~a, signed at ~a: that round had ended" d *block-height*))))
       (setf (ledger-operator-key ledger) *update-operator*
             (ledger-seated ledger) (list :key *update-operator* :height (f :deciding-block-height))
             (ledger-vacant ledger) nil
             (ledger-next-quorum-members ledger) '())
       (pushnew *update-operator* (ledger-drawn ledger) :test #'equalp))
      (:quorum-upgrade
       ;; DEP-18: a known ruleset, in the current one's reserves family, that every member declared.
       (let ((v (upgrade-verdict (ledger-active-ruleset ledger) (f :new-protocol-version)
                                 (mapcar #'member-supported-rulesets (ledger-quorum-members ledger)))))
         (unless (eq v :ok)
           (fail (ecase v (:unknown :unknown-ruleset) (:family :ruleset-family-mismatch)
                   (:unsupported :ruleset-unsupported-by-member))
                 (format nil "QuorumUpgrade from ~a to ~a: ~(~a~)" (ledger-active-ruleset ledger) (f :new-protocol-version) v))))
       (setf (ledger-active-ruleset ledger) (f :new-protocol-version)))
      (:quorum-join
       (let ((existing (find-if (lambda (j) (and (equalp (getf j :operator-id) (f :operator-id))
                                                 (string= (getf j :ledger-id) (f :ledger-id))))
                                (ledger-joined-quorums ledger))))
         (if existing
             (setf (getf existing :membership-expires) (f :membership-expires))
             (push (list :operator-id (f :operator-id) :ledger-id (f :ledger-id)
                         :membership-expires (f :membership-expires)
                         :joined-at-sequence (1+ (ledger-sequence ledger)))
                   (ledger-joined-quorums ledger)))))
      (:ledger-close nil)
      (:dispute-enter nil)   ; DEP-23 §5: a member's signed statement of its grounds; no fork, no state
      (:dormancy-notice
       (when (ledger-dormancy-notice ledger) (fail :dormancy-notice "a notice is already outstanding"))
       (unless (>= (f :rotation-height) (+ *block-height* (ledger-dormancy-notice-blocks ledger)))
         (fail :dormancy-notice (format nil "rotation_height ~a is less than ~a blocks ahead" (f :rotation-height)
                                        (ledger-dormancy-notice-blocks ledger))))
       (setf (ledger-dormancy-notice ledger)
             (append (list :height *block-height* :rotation-height (f :rotation-height))
                     (when (f :migration-receiver)
                       ;; DEP-20 §8.3: the receiver's signed accept, verified without its ledger.
                       (let* ((u (handler-case (up:decode-update (f :dormancy-accept))
                                   (error () (fail :dormancy-notice "dormancy_accept does not decode"))))
                              (a (op:decode-operation (up:update-message u))))
                         (unless (and (eq (op:operation-type a) :dormancy-accept)
                                      (equalp (up:update-operator-id u) (f :migration-receiver))
                                      (up:verify-operator-signature u))
                           (fail :dormancy-notice "dormancy_accept is not the receiver's signed DormancyAccept"))
                         (unless (and (f :migration-manifest)
                                      (equalp (sha256 (op:encode-manifest (f :migration-manifest))) (f :manifest-hash))
                                      (equalp (op:field a :manifest-hash) (f :manifest-hash)))
                           (fail :dormancy-notice "manifest, its hash and the accept disagree"))
                         (unless (> (op:field a :expires-at-height) (f :rotation-height))
                           (fail :dormancy-notice "the accept expires before the rotation"))
                         (unless (zerop (mod (or (f :premium) 0) 1000))
                           (fail :dormancy-notice "premium_msats must be whole satoshis"))
                         ;; L4: an update of an existing, quorum-backed receiver ledger, paying its own key.
                         (multiple-value-bind (ok why)
                             (if (f :receiver-quorum-begin)
                                 (handler-case (quorum-backed-accept-p u (up:decode-update (f :receiver-quorum-begin)) (f :migration-receiver))
                                   (error () (values nil "receiver_quorum_begin does not decode")))
                                 (values nil "the notice carries no receiver_quorum_begin"))
                           (unless ok (fail :dormancy-notice why)))
                         (unless (equalp (op:field a :exit-address)
                                         (ignore-errors
                                          (segwit-address-spk (op:field (op:decode-operation (up:update-message (up:decode-update (f :receiver-quorum-begin))))
                                                                        :reserves-id))))
                           (fail :dormancy-notice "exit_address is not the receiver's current vault script"))
                         (list :receiver (f :migration-receiver) :manifest (f :migration-manifest)
                               :spk (op:field a :exit-address) :total (op:field a :accepted-total)
                               :premium (f :premium) :expires (op:field a :expires-at-height))))
                     ;; DEP-20 §8.3: the id a consuming QuorumBegin records.
                     (list :id (sha256 (op:encode-operation o))))))
      (:dormancy-accept
       (let ((a (ledger-dormancy-accept ledger)))
         (unless (spk-type (f :exit-address)) (fail :dormancy-accept "migration address is not a standard output script"))
         (when (and a (or (getf a :outpoint) (accept-outstanding-p ledger *block-height*)))
           (fail :dormancy-accept "another migration is outstanding"))
         (when (> (+ (total-obligations ledger) (f :accepted-total)) (ledger-reserves-amount ledger))
           (fail :dormancy-accept (format nil "obligations ~a + ~a exceed reserves ~a" (total-obligations ledger)
                                          (f :accepted-total) (ledger-reserves-amount ledger))))
         (setf (ledger-dormancy-accept ledger)
               (list :hash (f :manifest-hash) :spk (f :exit-address) :total (f :accepted-total)
                     :expires (f :expires-at-height) :premium-deposit (f :deposit-id) :resolved nil :outpoint nil
                     :source (f :source-ledger-id)))))
      (:migration-credit
       ;; DEP-20 §8.3: positive evidence — the source's signed notice and the QuorumBegin that consumed it.
       (let ((a (or (ledger-dormancy-accept ledger) (fail :migration-credit "no DormancyAccept to resolve"))))
         (when (getf a :resolved) (fail :migration-credit "the accept is already resolved"))
         (multiple-value-bind (notice qb qu to-us) (migration-evidence ledger (f :source-notice-update) (f :source-qb-update))
           (unless (equalp (op:field notice :manifest-hash) (getf a :hash))
             (fail :migration-credit "the notice does not carry this ledger's accept"))
           (if (and to-us (< (up:update-block-height qu) (getf a :expires)))
               (let* ((sum (reduce #'+ (op:field qb :migration-manifest) :key (lambda (e) (getf e :amount))))
                      (premium (or (op:field notice :premium) 0))
                      (entries (op:field qb :migration-manifest)))
                 (when (> (+ sum premium) (getf a :total)) (fail :migration-credit "the migration exceeds the accepted total"))
                 (dolist (e entries)
                   (unless (gethash (getf e :deposit-id) (ledger-deposits ledger))
                     (%open-migrated-deposit ledger e))
                   (%credit (find-deposit ledger (getf e :deposit-id)) (getf e :amount)))
                 (let ((pd (and (getf a :premium-deposit) (gethash (getf a :premium-deposit) (ledger-deposits ledger)))))
                   (when (and pd (plusp premium)) (%credit pd premium)))
                 (setf (getf (ledger-dormancy-accept ledger) :outpoint)
                       (cons (op:field qb :new-outpoint-txid) (op:field qb :migration-vout))
                       (getf (ledger-dormancy-accept ledger) :resolved) t))
               ;; consumed without migrating to us: the accept is resolved, nothing credited
               (setf (ledger-dormancy-accept ledger) nil)))))
      (:exit-request
       (unless (spk-type (f :exit-address)) (fail :exit-address "not a standard output script (DEP-20 §3)"))
       (let ((d (find-deposit ledger (f :deposit-id))))
         (unless (plusp (f :amount)) (fail :exit-amount "zero"))
         (%lock d (f :amount))
         (note-nonce d (f :nonce) (f :expiry))
         (setf (gethash (sha256 (op:encode-operation o)) (ledger-pending-exits ledger))
               (list :deposit-id (f :deposit-id) :amount (f :amount) :exit-address (f :exit-address)
                     :expires-at (f :expires-at-height) :block-height *block-height* :seq *update-seq*))))
      (:exit-cancel
       (let* ((d (find-deposit ledger (f :deposit-id)))
              (e (gethash (f :exit-request-id) (ledger-pending-exits ledger))))
         (unless (and e (equalp (getf e :deposit-id) (f :deposit-id)))
           (fail :exit-cancel "names no pending exit request of this deposit"))
         (note-nonce d (f :nonce) (f :expiry))
         (%unlock d (getf e :amount))
         (remhash (f :exit-request-id) (ledger-pending-exits ledger))))
      (:transfer-lock
       (let* ((d (find-deposit ledger (f :source-deposit-id)))
              (total (+ (f :amount) (f :fee))))
         (%free-lock-id (ledger-pending-transfers ledger) (f :transfer-id) :transfer)
         (find-deposit ledger (f :destination-deposit-id))   ; someone to pay
         (when (< (deposit-available-balance d) total)
           (fail :insufficient-balance (format nil "available ~a, need ~a" (deposit-available-balance d) total)))
         (incf (deposit-locked-balance d) total)
         (note-nonce d (f :nonce) (f :expiry))
         (setf (gethash (f :transfer-id) (ledger-pending-transfers ledger))
               (list :source (f :source-deposit-id) :destination (f :destination-deposit-id)
                     :amount (f :amount) :fee (f :fee) :completion-script (f :completion-script)
                     :timeout-height (f :timeout-height) :transfer-nonce (f :transfer-nonce)))))
      (:transfer-complete
       (let ((p (gethash (f :transfer-id) (ledger-pending-transfers ledger))))
         (unless p (fail :transfer-complete "no such pending transfer"))
         (unless (completion-satisfied-p (getf p :completion-script) (f :script-witness)
                                         :transfer-id (f :transfer-id) :height *block-height*)
           (fail :transfer-complete "script_witness does not satisfy the lock's completion script"))
         (remhash (f :transfer-id) (ledger-pending-transfers ledger))
         (when p
           ;; DEP-07 (:transfer-fee-paid): the operator collects up to the fee the sender
           ;; declared in its signed TransferLock, out of the sender's balance; the rest is released.
           ;; Before it the whole fee was booked and left in the sender's balance.
           (let* ((src (gethash (getf p :source) (ledger-deposits ledger)))
                  (dst (gethash (getf p :destination) (ledger-deposits ledger)))
                  (paid (ruleset-rule-p (ledger-active-ruleset ledger) :transfer-fee-paid))
                  (fee (or (f :fee) (getf p :fee))))
             (when (and (f :fee) (not paid)) (fail :transfer-complete "this ruleset has no collected fee"))
             (when (> fee (getf p :fee))
               (fail :transfer-complete (format nil "collects a fee of ~a, the sender declared ~a" fee (getf p :fee))))
             (when src
               (%unlock src (+ (getf p :amount) (getf p :fee)))
               (setf (deposit-balance src) (max 0 (- (deposit-balance src) (getf p :amount) (if paid fee 0)))))
             (when dst (%credit dst (getf p :amount)))
             (incf (ledger-fees-accumulated ledger) fee)))))
      (:transfer-fail
       (let ((p (gethash (f :transfer-id) (ledger-pending-transfers ledger))))
         (unless p (fail :transfer-fail "no such pending transfer"))
         (when (and (integerp (getf p :timeout-height)) (< *block-height* (getf p :timeout-height)))
           (fail :transfer-fail (format nil "block ~a is before the lock's timeout ~a" *block-height* (getf p :timeout-height))))
         (remhash (f :transfer-id) (ledger-pending-transfers ledger))
         (when p
           (let ((src (gethash (getf p :source) (ledger-deposits ledger))))
             (when src
               (%unlock src (+ (getf p :amount) (getf p :fee)))
               (%charge-fixed ledger src (when (ruleset-rule-p (ledger-active-ruleset ledger) :transfer-fee-paid)
                                           (getf p :fee))))))))
      (:delivery-embed nil)
      ;; DEP-06 §Spend challenge: a notice on the challenger's own ledger; no state.
      (:quorum-challenge nil)
      ;; DEP-02 §Batch: transactional.  Each inner operation is folded as if it stood alone (its
      ;; own balance commitments included) on a copy, which becomes the ledger only when all applied.
      (:batch
       (let ((why (op:batch-refusal (f :ops))))
         (when why (fail :batch-shape why)))
       (let ((scratch (copy-ledger ledger)))
         (dolist (inner (f :ops)) (apply-operation scratch inner))
         (dolist (slot (sb-mop:class-slots (find-class 'ledger)))
           (let ((name (sb-mop:slot-definition-name slot)))
             (setf (slot-value ledger name) (slot-value scratch name)))))))
    ledger))

(defun apply-update (ledger update &key (check-chain t) op)
  "Apply a signed update: it must be the next sequence and chain to our tip.  OP: part of its operation, for a
   reader that folds no balances (CUSTODY-OF-LEDGER)."
  (when check-chain
    (unless (= (up:update-seq update) (1+ (ledger-sequence ledger)))
      (fail :sequence (format nil "expected ~a, got ~a" (1+ (ledger-sequence ledger)) (up:update-seq update))))
    (unless (equalp (up:update-prev-hash update) (ledger-chain-tip ledger))
      (fail :chain-break (format nil "at sequence ~a" (up:update-seq update)))))
  (let ((*block-height* (up:update-block-height update))
        (*update-seq* (up:update-seq update))
        (*update-operator* (up:update-operator-id update)))
    (let ((o (or op (op:decode-operation (up:update-message update)))))
      (unless (eq (op:operation-type o) :quorum-begin) (%release-expired-exits ledger *block-height*))
      (apply-operation ledger o)))
  (setf (ledger-sequence ledger) (up:update-seq update)
        (ledger-chain-tip ledger) (up:chain-hash update)
        (ledger-last-height ledger) (max (ledger-last-height ledger) (up:update-block-height update)))
  ledger)

;;; ---------------------------------------------------------------------------
;;; DEP-05 §Lifecycle: how many cosignatures an operation needs at a height.

(defun establishment-p (op)
  (member (cl-deposits.operation:operation-type op) '(:quorum-add-member :quorum-remove-member :quorum-begin)))

(defconstant +min-collateral-bps-floor+ 2000 "DEP-05: no quorum lets collateral fall below 20% of the vault.")

(defun collateral-floor-bps (members)
  "The strictest member's min_collateral_bps, never below +min-collateral-bps-floor+."
  (reduce #'max (remove nil (mapcar #'member-min-collateral-bps members)) :initial-value +min-collateral-bps-floor+))

(defun collateral-meets-floor-p (reserves collateral floor-bps)
  (>= (* collateral 10000) (* floor-bps (+ reserves collateral))))

(defun quorum-expiry-ceiling (members)
  "DEP-05 \"Quorum expiry\": the latest quorum_expiry a QuorumBegin may carry, the shortest
   membership_until among the members it seats.  Members that declared none impose none;
   NIL when none did."
  (let ((c (remove nil (mapcar #'member-membership-until members))))
    (and c (reduce #'min c))))

(defun planned-quorum-expiry (members current-block window-blocks)
  "The quorum_expiry an operator proposes: its own window, shortened to the members' ceiling."
  (let ((own (+ current-block window-blocks)) (c (quorum-expiry-ceiling members)))
    (if c (min c own) own)))


(defun record-p (op)
  "DEP-23 §4: the records, which the vault's keys sign."
  (member (cl-deposits.operation:operation-type op) '(:quorum-begin :quorum-removal :operator-seat)))

(defun new-vault-keys (ledger op)
  "The keys a QuorumBegin OP seats that LEDGER's current vault does not have."
  (let ((have (vault-keys ledger)))
    (remove-if (lambda (k) (member k have :test #'equalp))
               (append (cl-deposits.operation:field op :quorum-members) (cl-deposits.operation:field op :quorum-standbys)))))

(defun staging-completes-p (ledger op)
  "DEP-23 §8.4: OP is a drawn operator's QuorumAddMember or QuorumRemoveMember, before its first
   rotation, that leaves a full quorum staged."
  (let ((seated (ledger-seated ledger)) (key (cl-deposits.operation:field op :quorum-member)))
    (and seated
         (member (cl-deposits.operation:operation-type op) '(:quorum-add-member :quorum-remove-member))
         (staged-full-p (append (remove key (ledger-next-quorum-members ledger) :key #'member-pubkey :test #'equalp)
                                (and (eq (cl-deposits.operation:operation-type op) :quorum-add-member)
                                     (list (make-quorum-member :pubkey key :role (cl-deposits.operation:field op :role)))))
                        (getf seated :key)))))

(defun vault-signed-p (ledger op)
  "DEP-23 §4, §8.4: OP is signed by the keys of LEDGER's vault, standbys included, and its recorder's
   own signature counts: a record, or the update that completes a drawn operator's staging."
  (and (or (record-p op) (staging-completes-p ledger op)) t))

(defun cosign-requirement (ledger op height)
  "DEP-23 §4: (values required-sigs signers allowed-p); SIGNERS are member records.  A record
   needs T signatures by the vault's keys, standbys included, at any height; a QuorumBegin that
   seats a key the vault does not have needs T + 1; a first QuorumBegin, T of the keys it seats.
   The update that completes a drawn operator's staging (§8.4) needs T of the vault's keys too.
   The recorder's own signature counts when its key is a vault key, which the caller sees to.
   Any other update is cosigned by a majority of the members, and after quorum_expiry only an
   establishment is (ALLOWED-P NIL otherwise)."
  (let* ((vault (vault-key-members ledger))
         (type (cl-deposits.operation:operation-type op)))
    (cond ((and vault (staging-completes-p ledger op))
           (values (majority-threshold (length vault)) vault t))
          ((record-p op)
           (if vault
               (values (+ (majority-threshold (length vault))
                          (if (and (eq type :quorum-begin) (new-vault-keys ledger op)) 1 0))
                       vault t)
               (let ((staged (ledger-next-quorum-members ledger)))
                 (values (if staged (majority-threshold (length staged)) 0) staged t))))
          ((null (ledger-quorum-members ledger)) (values 0 '() t))
          (t (let ((members (ledger-quorum-members ledger))
                   (expiry (ledger-quorum-expiry ledger)))
               (if (and expiry (>= height expiry) (not (establishment-p op)))
                   (values 0 members nil)
                   (values (majority-threshold (length members)) members t)))))))

(defun replay (updates)
  "A fresh ledger folded from UPDATES in order."
  (let ((l (make-ledger))) (dolist (u updates l) (apply-update l u))))

(defun deep-copy (x)
  "Structures, lists, hash tables and general vectors are copied; strings, byte
   vectors and atoms are shared (nothing mutates them)."
  (typecase x
    (nonce-set x)                                       ; persistent: shared, never mutated
    (cons (loop for tail = x then (cdr tail)
                collect (deep-copy (car tail)) into acc
                while (consp (cdr tail))
                finally (return (if (null (cdr tail)) acc (nconc acc (deep-copy (cdr tail)))))))
    (hash-table (let ((h (make-hash-table :test (hash-table-test x) :size (hash-table-count x))))
                  (maphash (lambda (k v) (setf (gethash k h) (deep-copy v))) x) h))
    (string x)
    ((array (unsigned-byte 8)) x)
    ((and vector (not simple-array)) (map 'vector #'deep-copy x))
    (simple-vector (map 'simple-vector #'deep-copy x))
    (structure-object (let ((c (copy-structure x)))
                        (dolist (slot (sb-mop:class-slots (class-of c)) c)
                          (let ((n (sb-mop:slot-definition-name slot)))
                            (setf (slot-value c n) (deep-copy (slot-value c n)))))))
    (t x)))

(defun encode-state (x)
  "A canonical text for X (a ledger or anything inside one): hash tables sorted by their
   encoded keys, so two ledgers in the same state encode to the same string whatever order
   they were built in.  DECODE-STATE reads it back.  Used to compare a ledger kept up to date
   update by update against one replayed from a checkpoint, and to persist checkpoints."
  (with-output-to-string (out) (%encode-state x out)))

(defun %encode-state (x out)
  (typecase x
    (null (write-string "()" out))                       ; read under the KEYWORD package, "NIL" would be :NIL
    ((eql t) (write-string "(:Y \"COMMON-LISP\" \"T\")" out))
    (keyword (prin1 x out))
    (symbol (format out "(:Y ~s ~s)" (package-name (symbol-package x)) (symbol-name x)))
    ((or integer ratio float) (prin1 x out))
    (string (prin1 (coerce x 'simple-string) out))
    ((array (unsigned-byte 8) (*)) (format out "(:B ~s)" (bytes->hex x)))
    (nonce-set (write-string "(:N" out)                 ; nonce expiry ..., ascending
               (dolist (p (nonce-set-pairs x)) (format out " ~d ~d" (car p) (cdr p)))
               (write-char #\) out))
    (cons (write-string "(:L" out)
          (loop for tail = x then (cdr tail)
                do (write-char #\Space out) (%encode-state (car tail) out)
                while (consp (cdr tail))
                finally (when (cdr tail) (write-string " :DOT " out) (%encode-state (cdr tail) out)))
          (write-char #\) out))
    (hash-table
     (format out "(:H ~s" (symbol-name (hash-table-test x)))
     (dolist (e (sort (loop for k being the hash-keys of x using (hash-value v)
                            collect (cons (encode-state k) (encode-state v)))
                      #'string< :key #'car))
       (format out " ~a ~a" (car e) (cdr e)))
     (write-char #\) out))
    (vector (write-string "(:V" out)
            (loop for e across x do (write-char #\Space out) (%encode-state e out))
            (write-char #\) out))
    (structure-object
     (let ((class (class-of x)))
       (format out "(:S ~s ~s" (package-name (symbol-package (class-name class))) (symbol-name (class-name class)))
       (dolist (slot (sb-mop:class-slots class))
         (let ((n (sb-mop:slot-definition-name slot)))
           (write-char #\Space out) (prin1 (symbol-name n) out)
           (write-char #\Space out) (%encode-state (slot-value x n) out)))
       (write-char #\) out)))
    (t (error "encode-state: cannot encode ~s" (type-of x)))))

(defun decode-state (string)
  "The value ENCODE-STATE encoded as STRING."
  (labels ((sym (pkg name) (or (find-symbol name (or (find-package pkg) (error "no package ~a" pkg)))
                               (error "no symbol ~a::~a" pkg name)))
           (dec (f)
             (if (atom f) f
                 (ecase (car f)
                   (:y (sym (second f) (third f)))
                   (:b (hex->bytes (second f)))
                   (:l (let ((items (cdr f)) (acc '()))
                         (loop while items
                               do (if (eq (car items) :dot)
                                      (return-from dec (let ((tail (dec (second items)))) (nreconc acc tail)))
                                      (push (dec (pop items)) acc)))
                         (nreverse acc)))
                   (:h (let ((h (make-hash-table :test (sym "COMMON-LISP" (second f)))))
                         (loop for (k v) on (cddr f) by #'cddr do (setf (gethash (dec k) h) (dec v)))
                         h))
                   (:v (coerce (mapcar #'dec (cdr f)) 'simple-vector))
                   (:n (nonce-set-from-pairs (loop for (n e) on (cdr f) by #'cddr collect (cons n e))))
                   (:s (let* ((class (find-class (sym (second f) (third f))))
                              ;; a ledger from its constructor: a checkpoint written before a slot
                              ;; existed (DISPUTANT, 2026-11-23) reads that slot's default
                              (o (if (eq (class-name class) 'ledger) (%make-ledger) (allocate-instance class))))
                         (loop for (n v) on (cdddr f) by #'cddr
                               do (setf (slot-value o (sym (second f) n)) (dec v)))
                         ;; a checkpoint written before 2026-12-08 holds a deposit's nonces as a list
                         (when (typep o 'deposit) (deposit-nonces o))
                         o))))))
    (with-standard-io-syntax
      (let ((*read-eval* nil) (*package* (find-package :keyword)))
        (dec (read-from-string string))))))

(defun state-digest (ledger)
  "SHA-256 of LEDGER's canonical encoding, hex."
  (bytes->hex (sha256 (sb-ext:string-to-octets (encode-state ledger) :external-format :utf-8))))

(defun copy-ledger (ledger)
  "A private copy to try an operation on.  Replaying the history from genesis
   was the old way and cost O(sequence) per operation and per cosign: at
   sequence 1400 the operator of a busy ledger spent its whole worker on it."
  (deep-copy ledger))

(defun restore-ledger (ledger from)
  "Make LEDGER's state FROM's, in place.  FROM is a COPY-LEDGER of it, not used again."
  (dolist (slot (sb-mop:class-slots (class-of ledger)) ledger)
    (let ((n (sb-mop:slot-definition-name slot)))
      (setf (slot-value ledger n) (slot-value from n)))))

(defun apply-update-atomically (ledger update)
  "APPLY-UPDATE, all or nothing: an update that is refused leaves LEDGER exactly as it was,
   whatever the operation and however far its fold got (a TransferLock refused for its balance
   commitment had already moved the funds to a pending transfer).  For a ledger that lives on
   after a refusal: a replica's, an operator's own.  A replay that discards its ledger on an
   error needs no copy and calls APPLY-UPDATE."
  (if (and (= (up:update-seq update) (1+ (ledger-sequence ledger)))
           (equalp (up:update-prev-hash update) (ledger-chain-tip ledger)))
      (let ((before (copy-ledger ledger)) (done nil))
        (unwind-protect (multiple-value-prog1 (apply-update ledger update) (setf done t))
          (unless done (restore-ledger ledger before))))
      (apply-update ledger update)))              ; refused for its place in the chain, before anything is folded


(defun vault-key-members (ledger)
  "DEP-23: the keys of LEDGER's vault, members then standbys, as member records."
  (append (ledger-quorum-members ledger) (ledger-quorum-standbys ledger)))

(defun vault-keys (ledger) (mapcar #'member-pubkey (vault-key-members ledger)))
