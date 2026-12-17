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
                    (#:tr #:cl-consensus.taproot-script))
  (:export #:ledger #:make-ledger #:ledger-error
           #:ledger-id #:ledger-genesis-block #:ledger-operator-key #:ledger-reserves-key
           #:ledger-reserves-amount #:ledger-collateral-amount #:ledger-quorum-state
           #:ledger-pending-rotations #:ledger-effective-qb-seq #:deposit-held #:rotation-pending-p #:quorum-begin-rung-txids #:settling-exit-ids #:*update-content-hash* #:rotation-confirm-verdict #:pending-rotation-rungs
           #:ledger-quorum-members #:ledger-next-quorum-members #:ledger-quorum-expiry #:ledger-max-op-expiry-blocks
           #:ledger-deposits #:ledger-pending-transfers #:ledger-open-invoice-locks
           #:ledger-pending-withdrawals #:ledger-credited-payments #:ledger-fees-accumulated
           #:ledger-sequence #:ledger-chain-tip #:ledger-joined-quorums #:ledger-dispute-state
           #:ledger-active-ruleset #:ledger-pending-exits #:ledger-vault-current-p #:due-exits #:+exit-cutoff-margin+
           #:exit-dust-msats #:completion-satisfied-p #:fees-due #:spk-type #:dust-floor-sats #:standard-output-p #:*update-seq* #:ledger-reference-feerate #:rotation-feerate #:exit-cost
           #:ledger-dormancy-notice #:dormancy-spin-outs #:dormancy-amount-msats #:deposit-last-signed-activity
           #:pk-key-path-spk #:dormancy-cost #:dormancy-migration #:ledger-dormancy-accept #:dormancy-offer-entries #:segwit-address-spk
           #:migration-evidence #:ledger-confiscation-txid #:ledger-quorum-at-fork #:ledger-disputing-quorum #:offer-cosign-digest #:*uncredited-proof-checker* #:unpaid-entries #:owed-spk-sats
           #:consumed-notice-id #:accept-outstanding-p
           #:deposit #:deposit-id #:deposit-descriptor #:deposit-balance #:deposit-locked-balance
           #:deposit-fees #:deposit-last-fee-assessment #:deposit-transfer-fees #:deposit-available-balance #:deposit-seen-nonces #:deposit-nonces #:nonce-live-p #:nonce-set-live-count #:nonce-set-pairs #:nonce-set-count
           #:deposit-opened-at-block #:deposit-last-activity-block #:deposit-last-received-block #:*block-height*
           #:collateral-floor-bps #:collateral-meets-floor-p #:quorum-expiry-ceiling #:planned-quorum-expiry #:quorum-expiry-ok-p #:+min-collateral-bps-floor+ #:quorum-member #:member-pubkey #:member-ledger-id #:member-membership-until #:member-dispute-response-blocks
           #:apply-operation #:apply-update #:total-obligations #:find-deposit
           #:majority-threshold #:+valid-quorum-sizes+ #:+rulesets+ #:+supported-rulesets+ #:+current-ruleset+ #:ruleset-rule-p #:seat-consenting #:lottery-admissible-p #:signed-header-applies-p #:born-expired-p #:collateral-below-floor-p #:+ruleset-rules+ #:reserves-family #:seat-verdict #:upgrade-verdict #:planned-ruleset #:proposed-ruleset #:member-declaration #:member-supported-rulesets #:cosign-requirement #:lifecycle-tier #:lifecycle-tier-at #:establishment-requirement #:establishment-p #:replay #:copy-ledger #:restore-ledger #:apply-update-atomically #:encode-state #:decode-state #:state-digest
           #:speculate #:fill-balance-commitments #:commitment-targets))
(in-package #:cl-deposits.ledger)

(define-condition ledger-error (error)
  ((kind :initarg :kind :reader ledger-error-kind)
   (detail :initarg :detail :initform nil :reader detail))
  (:report (lambda (c s) (format s "ledger: ~a~@[ (~a)~]" (ledger-error-kind c) (detail c)))))

(defun fail (kind &optional detail) (error 'ledger-error :kind kind :detail detail))

;; DEP-18 §the registry: append-only, all of the cltv-offset-v2 reserves cascade (tier-1
;; minority ceil(n/2) - 1).  fee-cap-v3's fee cap is intrinsic (DEP-07), so fee-cap-v3 adds
;; nothing; balance-commit-v4 adds MissingBalanceCommitment (DEP-02 §Balance Commitments), and
;; balance-anchor-v6 is anchor-ladder-v5's rules plus that one.  We enforce every rule of every
;; registered ruleset, so we declare them all.  A ruleset's rules are frozen once registered: a
;; change is a new name.
(defparameter +rulesets+ '("cltv-offset-v2" "fee-cap-v3" "balance-commit-v4" "anchor-ladder-v5" "balance-anchor-v6" "grounded-arms-v7" "strict-lottery-v8" "yield-evidence-v9" "confirmed-vault-v10"))
;; confirmed-vault-v10 is declared so that the rules it adds can be built and tested against a
;; ledger that names it; no policy names it (+current-ruleset+, PLANNED-RULESET and
;; PROPOSED-RULESET stop at yield-evidence-v9).  DEP-18 §confirmed-vault-v10: a release MUST NOT
;; declare it until it enforces all its rules.
(defparameter +supported-rulesets+ '("cltv-offset-v2" "fee-cap-v3" "balance-commit-v4" "anchor-ladder-v5" "balance-anchor-v6" "grounded-arms-v7" "strict-lottery-v8" "yield-evidence-v9" "confirmed-vault-v10"))
(defparameter +current-ruleset+ "yield-evidence-v9"
  "What a new ledger's LedgerOpen names, and what a quorum moves to when every member declares it.")

(defparameter +ruleset-rules+
  '(("balance-commit-v4" :missing-balance-commitment)
    ("anchor-ladder-v5" :signed-header :born-expired :collateral-floor :vault-spend-proofs)
    ("balance-anchor-v6" :signed-header :born-expired :collateral-floor :vault-spend-proofs :missing-balance-commitment)
    ("grounded-arms-v7" :signed-header :born-expired :collateral-floor :vault-spend-proofs :missing-balance-commitment
     :grounded-arms)
    ("strict-lottery-v8" :signed-header :born-expired :collateral-floor :vault-spend-proofs :missing-balance-commitment
     :grounded-arms :strict-lottery :fraud-survives-rotation :acquire-on-confirm
     :expiry-ends-on-spend :recorded-threshold-answer)
    ;; DEP-18 §yield-evidence-v9 (2026-11-23): strict-lottery-v8's rules plus evidence-carrying yields
    ;; (DEP-06 "What a yield must say"; vector yield_evidence.json).
    ("yield-evidence-v9" :signed-header :born-expired :collateral-floor :vault-spend-proofs :missing-balance-commitment
     :grounded-arms :strict-lottery :fraud-survives-rotation :acquire-on-confirm
     :expiry-ends-on-spend :recorded-threshold-answer :yield-evidence)
    ;; DEP-18 §confirmed-vault-v10 (draft, rulings of 2026-12-16): yield-evidence-v9's rules plus
    ;;   :ledger-bound-signatures  DEP-17: the operation preimage names the ledger (version 0x02);
    ;;   :canonical-arms           DEP-03/DEP-06: siblings on a fork count by lowest content hash,
    ;;                             and a fork author signing two is an Equivocation;
    ;;   :confirmed-rotation       DEP-05 §When a rotation takes effect: a rotating QuorumBegin
    ;;                             takes effect at its RotationConfirm, not when recorded;
    ;;   :yield-claim-witness      DEP-06: a yield's lost_to claim is judged by its witness;
    ;;   :one-pending-id           DEP-09 §Transfer ID: a second lock under a pending id does not conform.
    ("confirmed-vault-v10" :signed-header :born-expired :collateral-floor :vault-spend-proofs :missing-balance-commitment
     :grounded-arms :strict-lottery :fraud-survives-rotation :acquire-on-confirm
     :expiry-ends-on-spend :recorded-threshold-answer :yield-evidence
     :ledger-bound-signatures :canonical-arms :confirmed-rotation :yield-claim-witness :one-pending-id))
  "DEP-18: the gated rules each ruleset adds to the intrinsic ones.")

(defun ruleset-rule-p (ruleset rule)
  "Does RULESET (a name, or NIL for none) enforce the gated RULE?  NIL is dormant: a ledger
   with no active ruleset yet, or a QuorumBegin that names none, is never judged by a gated rule."
  (and ruleset (member rule (cdr (assoc ruleset +ruleset-rules+ :test #'string=))) t))

(defun lottery-admissible-p (ruleset participants accused)
  "DEP-06 §Authorised confiscation, the lottery's participant set: under a ruleset with the strict
   lottery (strict-lottery-v8, judged at the dispute's fork point), no participant (x-only key) may
   be in ACCUSED, the keys the dispute's own grounds convict with the operator at the fork point.
   Under any other, every set is admissible here (the subset-of-the-arms rule is the rebuild's).
   Shared with deposits-rust's lottery_admissible; vector: the judge cases of lottery_accused.txt."
  (or (not (ruleset-rule-p ruleset :strict-lottery))
      (notany (lambda (p) (member p accused :test #'equalp)) participants)))

(defun reserves-family (ruleset)
  (when (member ruleset +rulesets+ :test #'equal) "cltv-offset-v2"))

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
  (ruleset-rule-p (if (zerop (up:update-seq update))
                      (ignore-errors (op:field (op:update-op update) :protocol-version))
                      (ledger-active-ruleset ledger))
                  :signed-header))

(defun member-supported-rulesets (m)
  "The rulesets M declared in its signed QuorumMemberResponse (TLV 7: length-prefixed names);
   NIL without one."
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
   not the QuorumBegin's choice (that is PLANNED-RULESET over every member's fresh declaration),
   and a member may refuse a proposal it does not support, as releases before
   balance-anchor-v6 do.  So the operator proposes only what the member is known to support:
   the policy target for that member when its last signed DECLARATION (a list of names, NIL if
   none is known) lists it, otherwise the ledger's CURRENT ruleset, else cltv-offset-v2.  Without
   this, an upgraded operator proposed balance-anchor-v6 to members still on an older release,
   which refused, and its rotation failed for as long as the versions were mixed (signet soak,
   2026-10-30, ledgers G and I)."
  (let ((target (and declaration (planned-ruleset current (list declaration)))))
    (cond ((and target (member target declaration :test #'equal)) target)
          (current current)
          (t "cltv-offset-v2"))))

(defun member-declaration (ledger pubkey)
  "The rulesets PUBKEY last declared to LEDGER (a staged member's response, else a seated one's);
   NIL when none is known."
  (let ((m (or (find pubkey (ledger-next-quorum-members ledger) :key #'member-pubkey :test #'equalp)
               (find pubkey (ledger-quorum-members ledger) :key #'member-pubkey :test #'equalp))))
    (and m (member-supported-rulesets m))))

(defun planned-ruleset (current declarations)
  "DEP-18 §operator policy, not consensus: the ruleset an operator names at its next QuorumBegin.
   A ledger already on confirmed-vault-v10 (named explicitly; no policy moves to it) keeps it
   while every member declares it.  Otherwise
   yield-evidence-v9 (+current-ruleset+) when every member declares it, else strict-lottery-v8, else grounded-arms-v7, else balance-anchor-v6 when
   every member declares that; otherwise a balance-commit-v4 ledger keeps it (anchor-ladder-v5 lacks MissingBalanceCommitment), any other
   moves to anchor-ladder-v5 when every member declares it; else the current ruleset, else
   cltv-offset-v2."
  (cond ((and (equal current "confirmed-vault-v10") (every-declares-p current declarations)) current)
        ((every-declares-p +current-ruleset+ declarations) +current-ruleset+)
        ((every-declares-p "strict-lottery-v8" declarations) "strict-lottery-v8")
        ((every-declares-p "grounded-arms-v7" declarations) "grounded-arms-v7")
        ((every-declares-p "balance-anchor-v6" declarations) "balance-anchor-v6")
        ((equal current "balance-commit-v4") current)
        ((every-declares-p "anchor-ladder-v5" declarations) "anchor-ladder-v5")
        (current current)
        (t "cltv-offset-v2")))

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

(defun deposit-nonces (d)
  "D's seen nonces as a NONCE-SET (a checkpoint written before 2026-12-08 held a list)."
  (let ((s (deposit-seen-nonces d)))
    (if (nonce-set-p s) s (setf (deposit-seen-nonces d) (nonce-set-from-pairs s)))))

(defun note-nonce (d nonce expiry)
  "Record a depositor-signed operation's (NONCE . EXPIRY) on deposit D."
  (when (and (integerp nonce) (integerp expiry))
    (setf (deposit-seen-nonces d) (nonce-set-insert (deposit-nonces d) nonce expiry))))

(defstruct deposit
  id descriptor (balance 0) (locked-balance 0)
  (fees (op:make-fees)) (transfer-fees (default-transfer-fees))
  (receive-requires-sig nil) fee-change-after-blocks fee-change-notice-blocks fee-change-limit-bps
  (opened-at-block 0) pending-fee-change (last-fee-assessment 0)
  (last-activity-block 0) (last-received-block 0)
  (last-signed-activity 0)                     ; DEP-20 §8: latest depositor-signed op's height
  (seen-nonces +empty-nonce-set+)
  ;; DEP-05 §When a rotation takes effect (confirmed-vault-v10): what pending rotations pay this
  ;; deposit as a dormancy spin-out or migration, held out of its available balance (the largest
  ;; any one pays).  Not part of a balance commitment.
  (held 0))

(defun deposit-available-balance (d)
  (max 0 (- (deposit-balance d) (deposit-locked-balance d) (or (deposit-held d) 0))))

(defstruct (quorum-member (:conc-name member-))
  pubkey (ledger-id "") min-fee-bps min-fee-fixed max-fee-period membership-until min-collateral-bps
  dispute-response-blocks dispute-arm-blocks service-response-blocks max-transfer-timeout-blocks
  max-descriptor-bytes compensation-bps compensation-deposit-id compensation-frequency-blocks
  dormancy-blocks dormancy-notice-blocks
  member-response)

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
  (dispute-state :normal)
  (arm-round nil)      ; DEP-06 Phase 4: the latest DisputeArmed's rearm_round (NIL: none yet)
  ;; DEP-20 §3: request id (chain_hash of the ExitRequest update) -> plist
  (pending-exits (make-hash-table :test #'equalp))
  (vault-current-p nil)             ; a QuorumBegin vault the next QuorumBegin rotates
  (reference-feerate nil)           ; the governing QuorumBegin's reference_feerate_sat_vb (DEP-03)
  (dormancy-blocks 26280) (dormancy-notice-blocks 2016)   ; DEP-20 §8, from the promoted members
  (dormancy-notice nil)             ; outstanding DormancyNotice: (:height h :rotation-height r [:manifest :receiver :spk :total :premium])
  (dormancy-accept nil)             ; receiver: our DormancyAccept (:hash :spk :total :expires :premium-deposit :resolved :outpoint)
  (confiscation-txid nil)           ; DEP-06: the confiscation a custody change followed (DisputeAcquire)
  (quorum-at-fork '())              ; the quorum at the fork point (DisputeEnter), which a fork's records are judged by
  (arm-commitment nil)              ; the commitment_hash of this fork's DisputeArmed, which a re-arm must repeat (DEP-03)
  (disputant nil)                   ; the author of the fork's DisputeEnter (*UPDATE-OPERATOR*), NIL when unknown
  ;; DEP-05 §When a rotation takes effect (confirmed-vault-v10): rotating QuorumBegins recorded and
  ;; not yet in effect, newest first, each a plist (:hash :seq :op :promoted :exit-ids :holds :paid
  ;; :reserves), and the sequence of the QuorumBegin in effect (NIL: none yet)
  (pending-rotations '())
  (effective-qb-seq nil))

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
(defun %charge-fixed (ledger d)
  "On a failed lock the deposit pays its fixed transfer fee, capped at its balance."
  (let ((charged (min (op:transfer-fees-fixed-msats (deposit-transfer-fees d)) (deposit-balance d))))
    (decf (deposit-balance d) charged)
    (incf (ledger-fees-accumulated ledger) charged)))
(defvar *block-height* 0 "The block height of the update being applied (for descriptor snapshots).")
(defvar *update-seq* 0 "The sequence of the update being applied.")
(defvar *update-operator* nil "The operator_id of the update being applied (NIL: an operation applied bare).")
(defvar *update-content-hash* nil "The content hash of the update being applied (NIL: an operation applied bare).")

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

(defvar *uncredited-proof-checker* nil
  "Set by the fraud package: (lambda (ledger proof-json-bytes)) signalling unless the bytes are an
   UncreditedOnchainPayment with offer evidence against LEDGER whose descriptor hashes to its
   deposit_id and whose offer cosignature is by a member of LEDGER's quorum (DEP-06).")

(defun offer-cosign-digest (ledger-id-hex offer-id deposit-id operator33 address deadline member-ledger-hash)
  "DEP-10 offer cosign digest: ledger_id the hex text, the offer's deposit_id (16 bytes),
   len(address) one byte, deadline LE32."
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
  "After an operation that sets the reserves (QuorumBegin) or settles into a deposit
   (TransferComplete): the invariant itself."
  (when (and (%reserves-bind-p ledger) (> (total-obligations ledger) (ledger-reserves-amount ledger)))
    (fail :over-obligation (format nil "~a leaves obligations ~a over reserves ~a"
                                   what (total-obligations ledger) (ledger-reserves-amount ledger)))))

(defun migration-evidence (ledger notice-bytes qb-bytes)
  "DEP-20 §8.3 / DEP-06: a source's signed DormancyNotice carrying an accept of LEDGER and the
   source QuorumBegin that consumed it (same operator and ledger, later, naming the notice).
   (values notice qb qb-update to-us), TO-US when QB migrates to the accept's signer; or a
   ledger error."
  (multiple-value-bind (nu notice qu qb)
      (handler-case (let* ((nu (up:decode-update notice-bytes)) (qu (up:decode-update qb-bytes)))
                      (values nu (op:decode-operation (up:update-message nu)) qu (op:decode-operation (up:update-message qu))))
        (error () (fail :migration-evidence "the source updates do not decode")))
    (let ((acc (and (eq (op:operation-type notice) :dormancy-notice) (op:field notice :dormancy-accept)
                    (ignore-errors (up:decode-update (op:field notice :dormancy-accept))))))
      (unless (and acc (up:verify-operator-signature nu) (equalp (up:update-ledger-id acc) (ledger-id ledger)))
        (fail :migration-evidence "the notice does not carry this ledger's accept"))
      (unless (and (eq (op:operation-type qb) :quorum-begin) (up:verify-operator-signature qu)
                   (equalp (up:update-operator-id qu) (up:update-operator-id nu))
                   (equalp (up:update-ledger-id qu) (up:update-ledger-id nu))
                   (> (up:update-seq qu) (up:update-seq nu))
                   (equalp (op:field qb :consumed-notice) (sha256 (up:update-message nu))))
        (fail :migration-evidence "the QuorumBegin did not consume that notice"))
      (values notice qb qu (and (op:field qb :migration-manifest)
                                (equalp (op:field qb :migration-receiver) (up:update-operator-id acc)))))))

(defconstant +confiscation-feerate+ 2
  "The confiscation's feerate (both implementations build it at the DEP-03 default).")

(defun owed-spk-sats (e &optional (feerate +confiscation-feerate+))
  "DEP-06: the splice-out a confiscation pays an owed entry E — (values spk sats) when its
   descriptor is pk(K) and floor(amount/1000) - feerate x 43 is at least 330; else NIL (residue)."
  (let ((spk (pk-key-path-spk (getf e :descriptor))) (sats (- (floor (getf e :amount) 1000) (* feerate 43))))
    (when (and spk (>= sats 330)) (values spk sats))))

(defun unpaid-entries (ledger entries tx-bytes)
  "The ENTRIES no output of the confiscation TX-BYTES (whose txid the ledger recorded) paid."
  (let ((tx (handler-case (cl-consensus.tx:parse-tx (cl-consensus.wire:make-reader tx-bytes))
              (error () (fail :migration-credit "confiscation_tx does not decode")))))
    (unless (equalp (cl-consensus.tx:tx-txid tx) (ledger-confiscation-txid ledger))
      (fail :migration-credit "confiscation_tx is not the recorded confiscation"))
    (let ((outs (mapcar (lambda (o) (cons (cl-consensus.tx:txout-script o) (cl-consensus.tx:txout-value o))) (cl-consensus.tx:tx-outputs tx))))
      (remove-if (lambda (e) (multiple-value-bind (spk sats) (owed-spk-sats e)
                               (and spk (find-if (lambda (o) (and (equalp (car o) spk) (= (cdr o) sats))) outs))))
                 entries))))

(defun %open-migrated-deposit (ledger e)
  "DEP-20 §8.3: a migrated deposit opened on the receiver with its descriptor and fee schedule."
  (let ((d (make-deposit :id (getf e :deposit-id) :descriptor (getf e :descriptor) :opened-at-block *block-height*
                         :last-fee-assessment *block-height* :last-activity-block *block-height*
                         :last-signed-activity *block-height*)))
    (when (getf e :fees) (setf (deposit-fees d) (getf e :fees)))
    (setf (gethash (getf e :deposit-id) (ledger-deposits ledger)) d)))

(defun dormancy-migration (ledger cutoff nspins &optional (height *block-height*))
  "DEP-20 §8.3: at a rotating QuorumBegin with exit_cutoff_height CUTOFF that consumes a notice
   naming a receiver, the migrated deposits (manifest-shaped plists, ascending id, capped by the
   accept's total) and the output: (values entries spk sats).  NIL if no migration."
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
        (declare (ignore nspins))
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
  (let ((due '()) (f (rotation-feerate ledger)))
    (maphash (lambda (id e)
               (when (and (<= (getf e :block-height) cutoff)
                          (standard-output-p (getf e :exit-address)
                                             (- (floor (getf e :amount) 1000) (exit-cost (getf e :exit-address) f)))
                          (or (null (getf e :expires-at)) (> (getf e :expires-at) cutoff)))
                 (push (cons id e) due)))
             (ledger-pending-exits ledger))
    (sort due #'< :key (lambda (c) (getf (cdr c) :seq)))))

(defun %release-expired-exits (ledger height)
  (let ((gone '()) (settling (settling-exit-ids ledger)))
    (maphash (lambda (id e) (when (and (getf e :expires-at) (<= (getf e :expires-at) height)
                                       (not (member id settling :test #'equalp)))
                              (push (cons id e) gone)))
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

(defun completion-satisfied-p (script witness)
  "DEP-09: WITNESS (one element) satisfies a transfer's completion SCRIPT: sha256(H) by a
   preimage of H, pointlock(P) by a scalar s with s·G = P."
  (let ((arg (and (position #\( script) (position #\) script) (subseq script (1+ (position #\( script)) (position #\) script)))))
    (and witness (= 1 (length witness)) arg
         (cond ((search "sha256(" script) (equalp (sha256 (first witness)) (hex->bytes arg)))
               ((search "pointlock(" script)
                (let ((s (be->int (first witness))))
                  (and (= 32 (length (first witness))) (< 0 s secp256k1-fast:*secp256k1-n*)
                       (equalp (up:public-scalar-point s) (hex->bytes arg)))))
               (t nil)))))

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

(defun apply-operation (ledger o)
  "Fold one operation into LEDGER, or signal LEDGER-ERROR leaving it untouched
   in the ways that matter (callers replaying a chain treat any error as fatal)."
  (let ((targets (and *check-balance-commitments* (commitment-targets ledger o)))
        (required (ruleset-rule-p (ledger-active-ruleset ledger) :missing-balance-commitment))
        (recorded (and (eq (op:operation-type o) :quorum-begin) (rotation-pending-p ledger))))
    (prog1 (%apply-operation ledger o)
      ;; DEP-05 §Co-Signer Obligations 3: the running total of obligations does not exceed reserves,
      ;; here after a QuorumBegin set them, and after a TransferComplete (which raises nothing: it
      ;; only bites a ledger already over, as in the reference).  A MigrationCredit is not held to
      ;; it: it draws on its accept's reservation and is backed by the migration output it records
      ;; (DEP-20 §8.3).
      (case (op:operation-type o)
        ;; one recorded as pending sets no reserves yet: CHECK-PENDING-OBLIGATIONS holds it to its own
        (:quorum-begin (unless recorded (%check-obligations-covered ledger "QuorumBegin")))
        (:transfer-complete (%check-obligations-covered ledger "TransferComplete")))
      (check-pending-obligations ledger)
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

(defun %apply-quorum-begin (ledger o)
  "A QuorumBegin taking effect as it is appended (every QuorumBegin under a ruleset without
   :confirmed-rotation, and one that rotates no vault under any): validate, settle and seat.
   Returns the members it seats.  Under :confirmed-rotation a rotating one is recorded instead
   (%RECORD-ROTATION), which runs this on a copy to validate it."
  (flet ((f (name) (op:field o name)))
       (let* ((declared (f :quorum-members))
              (promoted (remove-if-not (lambda (m) (member (member-pubkey m) declared :test #'equalp))
                                       (ledger-next-quorum-members ledger))))
         ;; DEP-03 pre-release size policy, enforced by every validator.
         (unless (member (length declared) +valid-quorum-sizes+)
           (fail :quorum-size-invalid (format nil "Q=~a not in ~a" (length declared) +valid-quorum-sizes+)))
         (unless (member (f :protocol-version) +rulesets+ :test #'equal)
           (fail :unknown-ruleset (format nil "QuorumBegin protocol_version ~s is not a known ruleset" (f :protocol-version))))
         ;; DEP-18: every member seated declared the ruleset this QuorumBegin names.
         (when (eq (seat-verdict (f :protocol-version) (mapcar #'member-supported-rulesets promoted)) :unsupported)
           (fail :ruleset-unsupported-by-member
                 (format nil "QuorumBegin names ~a, which a seated member did not declare" (f :protocol-version))))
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
         (%seat-quorum ledger o promoted *update-seq*)
         promoted)))

(defun %seat-quorum (ledger o promoted seq)
  "The effect of QuorumBegin O (at SEQ) on who governs: its quorum PROMOTED, its expiry, amounts,
   ruleset, feerate and dormancy terms; the staged set emptied."
  (flet ((f (name) (op:field o name)))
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
          (ledger-quorum-expiry ledger) (f :quorum-expiry)
          (ledger-max-op-expiry-blocks ledger) (f :max-op-expiry-blocks)
          (ledger-active-ruleset ledger) (f :protocol-version)
          (ledger-quorum-members ledger) promoted
          (ledger-quorum-state ledger) :active (ledger-quorum-at-fork ledger) '()
          (ledger-effective-qb-seq ledger) seq)))

;;; DEP-05 §When a rotation takes effect (confirmed-vault-v10, ruled 2026-12-16).

(defun rotation-pending-p (ledger)
  "Is a QuorumBegin appended to LEDGER now recorded (pending) rather than in effect?  Under a
   ruleset with :confirmed-rotation (the ledger's, before the QuorumBegin), when it rotates a vault."
  (and (ruleset-rule-p (ledger-active-ruleset ledger) :confirmed-rotation) (ledger-vault-current-p ledger)))

(defun quorum-begin-rung-txids (o)
  "The txids of QuorumBegin O's rungs (DEP-03 §Fee ladder); one with no rotation_rungs names one,
   its new_outpoint_txid."
  (let ((r (op:field o :rotation-rungs)))
    (if (and r (plusp (length r)) (zerop (mod (length r) 32)))
        (loop for i from 0 below (length r) by 32 collect (subseq r i (+ i 32)))
        (list (op:field o :new-outpoint-txid)))))

(defun settling-exit-ids (ledger)
  "The exit requests a pending rotation settles: no cancel, no expiry release, while pending."
  (remove-duplicates (loop for p in (ledger-pending-rotations ledger) append (getf p :exit-ids)) :test #'equalp))

(defun %recompute-holds (ledger)
  "Each deposit's HELD: the largest amount any pending rotation pays it from its dormancy outputs
   and migration manifest."
  (loop for d being the hash-values of (ledger-deposits ledger) do (setf (deposit-held d) 0))
  (dolist (p (ledger-pending-rotations ledger))
    (loop for (id . amount) in (getf p :holds)
          do (let ((d (gethash id (ledger-deposits ledger))))
               (when d (setf (deposit-held d) (max (or (deposit-held d) 0) amount)))))))

(defun check-pending-obligations (ledger)
  "The obligation limit while a rotation is pending (a validity rule): for every pending rotation
   P, obligations - paid(P) <= reserves_amount(P)."
  (when (ledger-pending-rotations ledger)
    (let ((total (total-obligations ledger)))
      (dolist (p (ledger-pending-rotations ledger))
        (when (> (- total (getf p :paid)) (getf p :reserves))
          (fail :over-obligation
                (format nil "obligations ~a less the ~a pending rotation seq ~a pays exceed its reserves ~a"
                        total (getf p :paid) (getf p :seq) (getf p :reserves))))))))

(defun obligation-limit (ledger)
  "The most obligations a credit may reach (DEP-05 §Obligation Limits): the reserves in effect, and
   for every pending rotation its own with what it pays."
  (reduce #'min (mapcar (lambda (p) (+ (getf p :reserves) (getf p :paid))) (ledger-pending-rotations ledger))
          :initial-value (ledger-reserves-amount ledger)))

(defun rotation-confirm-verdict (ruleset pending o observed tip depth)
  "DEP-05 §When a rotation takes effect: whether a member cosigns RotationConfirm O.  RULESET is the
   ledger's active one; PENDING its pending rotations as ((content-hash . rung-txids) ...);
   OBSERVED what the member's chain shows for O's rung, (height . block-hash), or NIL when it has
   not seen it confirmed; TIP its chain tip; DEPTH the confirmations it requires of a vault.
   (values verdict reason), verdict :sign, :refuse or :retry (refused for now, retryable).
   Shared with deposits-rust; vector rotation_confirm_cosign.json."
  (flet ((f (name) (op:field o name)))
    (let ((p (find (f :confirmed-quorum-begin) pending :key #'car :test #'equalp)))
      (cond ((not (ruleset-rule-p ruleset :confirmed-rotation))
             (values :refuse "RotationConfirm exists only under a ruleset with confirmed rotations"))
            ((null p) (values :refuse "it names no pending rotation"))
            ((not (member (f :confirmed-rung-txid) (cdr p) :test #'equalp))
             (values :refuse "the rung is not one of the rotation's"))
            ((null observed) (values :retry "our chain has not seen the rung confirmed"))
            ((or (/= (car observed) (f :confirmed-block-height)) (not (equalp (cdr observed) (f :confirmed-block-hash))))
             (values :refuse "our chain holds the rung in another block"))
            ((< (1+ (- tip (car observed))) depth)
             (values :retry (format nil "~a of ~a confirmations" (max 0 (1+ (- tip (car observed)))) depth)))
            (t (values :sign nil))))))

(defun pending-rotation-rungs (ledger)
  "LEDGER's pending rotations as ROTATION-CONFIRM-VERDICT takes them: ((content-hash . rung-txids) ...)."
  (mapcar (lambda (p) (cons (getf p :hash) (quorum-begin-rung-txids (getf p :op)))) (ledger-pending-rotations ledger)))

(defun %record-rotation (ledger o)
  "Record rotating QuorumBegin O as pending: validated as it would apply (on a copy), its seated
   members and their records taken in, the staged set consumed, what it pays held."
  (let* ((trial (copy-ledger ledger))
         (promoted (%apply-quorum-begin trial o))
         (h *block-height*)
         (cutoff (or (op:field o :exit-cutoff-height) (- h +exit-cutoff-margin+)))
         (exits (due-exits ledger h cutoff))
         (holds (append (loop for (id amount) in (op:field o :dormancy-outputs) collect (cons id amount))
                        (loop for m in (op:field o :migration-manifest)
                              collect (cons (getf m :deposit-id) (getf m :amount)))))
         (paid (+ (loop for (nil . e) in exits sum (getf e :amount)) (loop for (nil . a) in holds sum a))))
    (when (> (total-obligations trial) (op:field o :amount))
      (fail :over-obligation (format nil "obligations after the rotation ~a exceed its reserves ~a"
                                     (total-obligations trial) (op:field o :amount))))
    (push (list :hash *update-content-hash* :seq *update-seq* :op o :promoted promoted
                :exit-ids (mapcar #'car exits) :holds holds :paid paid :reserves (op:field o :amount))
          (ledger-pending-rotations ledger))
    (setf (ledger-next-quorum-members ledger) '())
    (%recompute-holds ledger)))

(defun %confirm-rotation (ledger o)
  "RotationConfirm O: the pending rotation it names takes effect here; every other is void."
  (flet ((f (name) (op:field o name)))
    (unless (ruleset-rule-p (ledger-active-ruleset ledger) :confirmed-rotation)
      (fail :unknown-operation "RotationConfirm exists only under confirmed-vault-v10"))
    (let ((p (find (f :confirmed-quorum-begin) (ledger-pending-rotations ledger)
                   :key (lambda (p) (getf p :hash)) :test #'equalp)))
      (unless p (fail :rotation-confirm "names no pending rotation"))
      (let ((qo (getf p :op)))
        (unless (member (f :confirmed-rung-txid) (quorum-begin-rung-txids qo) :test #'equalp)
          (fail :rotation-confirm "the rung is not one of the rotation's"))
        (dolist (id (getf p :exit-ids))
          (let* ((e (gethash id (ledger-pending-exits ledger)))
                 (d (and e (find-deposit ledger (getf e :deposit-id)))))
            (unless e (fail :rotation-confirm (format nil "settling request ~a is gone" (bytes->hex id))))
            (%unlock d (getf e :amount))
            (setf (deposit-balance d) (max 0 (- (deposit-balance d) (getf e :amount))))
            (remhash id (ledger-pending-exits ledger))))
        (loop for (id . amount) in (getf p :holds)
              do (let ((d (find-deposit ledger id)))
                   (setf (deposit-balance d) (max 0 (- (deposit-balance d) amount)))))
        (when (op:field qo :consumed-notice) (setf (ledger-dormancy-notice ledger) nil))
        (let ((a (ledger-dormancy-accept ledger)))
          (when (and a (getf a :outpoint) (op:field qo :splice-in-outpoint))
            (setf (ledger-dormancy-accept ledger) nil)))
        (setf (ledger-pending-rotations ledger) '())
        (%recompute-holds ledger)
        (%seat-quorum ledger qo (getf p :promoted) (getf p :seq))
        (%release-expired-exits ledger *block-height*)))))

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
       (if (rotation-pending-p ledger) (%record-rotation ledger o) (%apply-quorum-begin ledger o)))
      (:rotation-confirm (%confirm-rotation ledger o))
      (:deposit-open
       (let ((id (f :deposit-id)))
         (when (gethash id (ledger-deposits ledger)) (fail :deposit-exists))
         (let ((d (make-deposit :id id :descriptor (f :descriptor) :opened-at-block *block-height*
                                :last-fee-assessment (if (zerop *block-height*) (ledger-genesis-block ledger) *block-height*)
                                :last-activity-block *block-height* :last-signed-activity *block-height*)))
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
         (remhash (f :deposit-id) (ledger-deposits ledger))))
      (:fee-change
       (let ((d (gethash (f :deposit-id) (ledger-deposits ledger))))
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
           (let ((pending (deposit-pending-fee-change d)))
             (when (and pending (>= (f :block-height) (cdr pending)))
               (setf (deposit-fees d) (car pending) (deposit-pending-fee-change d) nil)))
           (setf (deposit-balance d) (max 0 (- (deposit-balance d) (f :amount)))
                 (deposit-last-fee-assessment d) (f :block-height))
           (incf (ledger-fees-accumulated ledger) (f :amount)))))
      (:quorum-add-member
       (let ((m (make-quorum-member :pubkey (f :quorum-member) :ledger-id (f :member-ledger-id)
                             :min-fee-bps (f :min-fee-bps) :min-fee-fixed (f :min-fee-fixed)
                             :max-fee-period (f :max-fee-period) :membership-until (f :membership-until)
                             :dispute-response-blocks (f :dispute-response-blocks)
                             :dispute-arm-blocks (f :dispute-arm-blocks)
                             :service-response-blocks (f :service-response-blocks)
                             :max-transfer-timeout-blocks (f :max-transfer-timeout-blocks)
                             :max-descriptor-bytes (f :max-descriptor-bytes)
                             :compensation-bps (f :compensation-bps)
                             :compensation-deposit-id (f :compensation-deposit-id)
                             :compensation-frequency-blocks (f :compensation-frequency-blocks)
                             :min-collateral-bps (f :min-collateral-bps)
                             :dormancy-blocks (f :dormancy-blocks) :dormancy-notice-blocks (f :dormancy-notice-blocks)
                             :member-response (f :member-response))))
         (setf (ledger-next-quorum-members ledger)
               (append (remove (f :quorum-member) (ledger-next-quorum-members ledger)
                               :key #'member-pubkey :test #'equalp)
                       (list m)))))
      (:quorum-remove-member
       (setf (ledger-next-quorum-members ledger)
             (remove (f :quorum-member) (ledger-next-quorum-members ledger) :key #'member-pubkey :test #'equalp)))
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
      (:dispute-enter   ; a dispute of a custodian (its acquire left the state :normal) starts at round 1,
                      ;; whatever round the custodian won in
                      (when (eq (ledger-dispute-state ledger) :normal) (setf (ledger-arm-round ledger) nil))
                      (setf (ledger-dispute-state ledger) :disputed (ledger-disputant ledger) *update-operator*)
                      ;; a live fork cleared its quorum and set this already (MAKE-FORK); a replay sets it here
                      (when (ledger-quorum-members ledger)
                        (setf (ledger-quorum-at-fork ledger) (ledger-quorum-members ledger)))
                      ;; A fork has no active quorum and nothing staged (DEP-06 §Phase 4): what follows
                      ;; is cosigned by the set its operator stages.  The replay of a ledger whose
                      ;; custody moved (PROMOTE-FORK made the winner's fork its base) must fold as the
                      ;; live fork did, or it judges the winner's QuorumBegin by the old quorum.
                      (setf (ledger-quorum-members ledger) '() (ledger-next-quorum-members ledger) '()))
      (:dispute-armed
       ;; DEP-03 (vector dispute_rearm.json): a re-arm repeats the commitment and declares
       ;; collateral; a fresh pledge after a failed one is a valid re-arm.
       ;; DEP-06 Phase 4 (provisional): an arm for a later re-arm round (rearm_round above the
       ;; fork's last) starts that round afresh: a new commitment, from :disputed, :armed or
       ;; :tombstoned (a yield ends a round, not the dispute).  Within a round the rule above holds.
       (let ((round (or (f :rearm-round) 1)) (last (or (ledger-arm-round ledger) 1)))
         (cond ((> round last)
                ;; strict-lottery-v8 (:acquire-on-confirm, ruled 2026-11-10): an acquire binds only once
                ;; its claim confirms, and a claim that confirmed spent the lottery output, so no later
                ;; round could re-arm it.  A later round's arm on a fork that armed and then published
                ;; an acquire (back at :normal) therefore follows a claim that never landed, and is
                ;; valid.  Refused, cld7's phantom acquire kept 751e6951's round 2 from ever arming
                ;; (signet soak, 2026-11-11).
                (unless (or (member (ledger-dispute-state ledger) '(:disputed :armed :tombstoned))
                            (and (eq (ledger-dispute-state ledger) :normal) (ledger-arm-round ledger)
                                 (ruleset-rule-p (ledger-active-ruleset ledger) :acquire-on-confirm)))
                  (fail :dispute-armed-rearm (format nil "a round-~a arm needs a dispute (state ~(~a~))" round (ledger-dispute-state ledger))))
                (setf (ledger-dispute-state ledger) :rearming))
               ((< round last)
                (fail :dispute-armed-rearm (format nil "a round-~a arm after a round-~a arm" round last)))
               ;; No arm of the current round on a ledger in normal state: one never disputed, or a
               ;; fork whose DisputeAcquire stands (DEP-06 Phase 4 "takes none"; deposits-rust's
               ;; DisputeState::Normal refuses DisputeArmed).  Only a later round reopens an acquired
               ;; fork, under strict-lottery-v8 (above).
               ((eq (ledger-dispute-state ledger) :normal)
                (fail :dispute-armed-rearm "an arm needs a dispute (state normal)"))
               ;; a yielded fork takes no further arm of the same round (as deposits-rust: Tombstoned
               ;; allows nothing); only a later round reopens it
               ((eq (ledger-dispute-state ledger) :tombstoned)
                (fail :dispute-armed-rearm "a yielded fork takes an arm only for a later re-arm round")))
         (setf (ledger-arm-round ledger) round))
       (when (eq (ledger-dispute-state ledger) :rearming) (setf (ledger-dispute-state ledger) :disputed))
       (when (eq (ledger-dispute-state ledger) :armed)
         (unless (equalp (f :commitment-hash) (ledger-arm-commitment ledger))
           (fail :dispute-armed-commitment-changed "a re-arm must repeat the prior arm's commitment_hash"))
         (unless (f :replacement-collateral-txid)
           (fail :dispute-armed-no-upgrade "a re-arm must declare replacement collateral")))
       (setf (ledger-dispute-state ledger) :armed (ledger-arm-commitment ledger) (f :commitment-hash)))
      (:dispute-acquire
       ;; confirmed-vault-v10: custody moved, so the vault every pending rotation spent is gone.
       (when (ledger-pending-rotations ledger)
         (setf (ledger-pending-rotations ledger) '())
         (%recompute-holds ledger))
       ;; An acquire ends an armed round (as deposits-rust's DisputeState::Armed takes 55).  DEP-06 "A
       ;; claim after the claimant's own yield" (ruled 2026-11-23, the advantage rule): a yielded fork
       ;; that armed takes its OWN disputant's acquire too, structurally; whether it moves custody is
       ;; the binding judgment, with the round bound (ACQUIRE-MIN-ROUND).  Another participant's acquire
       ;; on it is refused.  regtest c8b9b7b1 (2026-11-21): ref7's round-2 claim confirmed after its
       ;; own stray yield, and no acquire was valid anywhere.  Vector claim_after_yield.json.
       (case (ledger-dispute-state ledger)
         (:armed)
         (:tombstoned
          (unless (and (ledger-arm-round ledger) (ledger-disputant ledger)
                       (equalp (f :new-custodian) (ledger-disputant ledger)))
            (fail :dispute-acquire (if (ledger-arm-round ledger)
                                       "on a yielded fork only its own disputant's acquire is taken"
                                       "a yielded fork that never armed takes no acquire"))))
         (t (fail :dispute-acquire (format nil "an acquire needs an armed fork (state ~(~a~))" (ledger-dispute-state ledger)))))
       (setf (ledger-confiscation-txid ledger) (f :confiscation-txid)
                              (ledger-operator-key ledger) (f :new-custodian)
                              (ledger-vault-current-p ledger) nil (ledger-dormancy-notice ledger) nil
                              (ledger-dispute-state ledger) :normal)
       ;; quorum-at-fork stays until the acquirer's QuorumBegin: the quorum the dispute ended is who
       ;; may dispute a custodian that has seated none yet (DEP-06 proof 11).
       ;; the acquirer is the ledger's operator now: a later dispute is a new one
       (setf (ledger-disputant ledger) nil))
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
                      ;; DEP-06: after a custody change only what the confiscation did not pay
                      (entries (if (ledger-confiscation-txid ledger)
                                   (let ((tx (or (f :confiscation-tx) (fail :migration-credit "after a custody change a MigrationCredit carries the confiscation"))))
                                     (unpaid-entries ledger (op:field qb :migration-manifest) tx))
                                   (op:field qb :migration-manifest))))
                 (when (> (+ sum premium) (getf a :total)) (fail :migration-credit "the migration exceeds the accepted total"))
                 (dolist (e entries)
                   (unless (gethash (getf e :deposit-id) (ledger-deposits ledger))
                     (%open-migrated-deposit ledger e))
                   (%credit (find-deposit ledger (getf e :deposit-id)) (getf e :amount)))
                 (let ((pd (and (getf a :premium-deposit) (gethash (getf a :premium-deposit) (ledger-deposits ledger)))))
                   (when (and pd (plusp premium) (not (ledger-confiscation-txid ledger))) (%credit pd premium)))
                 (setf (getf (ledger-dormancy-accept ledger) :outpoint)
                       (and (not (ledger-confiscation-txid ledger))   ; a confiscation swept it
                            (cons (op:field qb :new-outpoint-txid) (op:field qb :migration-vout)))
                       (getf (ledger-dormancy-accept ledger) :resolved) t))
               ;; consumed without migrating to us: the accept is resolved, nothing credited
               (setf (ledger-dormancy-accept ledger) nil)))))
      (:obligation-record
       ;; DEP-06 §Confiscation obligations: on a fork, before arming; evidence only, no state.
       (unless (eq (ledger-dispute-state ledger) :disputed)
         (fail :obligation-record "an obligation is recorded on a disputing fork before arming"))
       (cond ((f :uncredited-proof)
              (when (or (f :source-notice-update) (f :source-qb-update))
                (fail :obligation-record "one form: a migration or a payment"))
              (handler-case (funcall *uncredited-proof-checker* ledger (f :uncredited-proof))
                (ledger-error (c) (error c))
                (error (c) (fail :obligation-record (princ-to-string c)))))
             ((and (f :source-notice-update) (f :source-qb-update))
              (migration-evidence ledger (f :source-notice-update) (f :source-qb-update)))
             (t (fail :obligation-record "an ObligationRecord carries a migration or a payment"))))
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
         (when (member (f :exit-request-id) (settling-exit-ids ledger) :test #'equalp)
           (fail :exit-settling "the request is settling in a pending rotation (DEP-05 §When a rotation takes effect)"))
         (note-nonce d (f :nonce) (f :expiry))
         (%unlock d (getf e :amount))
         (remhash (f :exit-request-id) (ledger-pending-exits ledger))))
      ;; DEP-05 "When a quorum_expired dispute ends" / DEP-06 "Losers yield": a disputed (un-armed)
      ;; or armed fork yields; one never disputed, already yielded, or acquired does not.  It took a
      ;; yield in every state, where deposits-rust took one only when armed (vector
      ;; dispute_yield_states.json).
      (:dispute-yield
       (unless (member (ledger-dispute-state ledger) '(:disputed :armed))
         (fail :dispute-yield (format nil "a yield needs a disputed or armed fork (state ~(~a~))" (ledger-dispute-state ledger))))
       ;; yield-evidence-v9 (the fork point's ruleset): exactly one reason (DEP-06 "What a yield must
       ;; say").  Under an earlier ruleset a yield is taken as before, reason or none.
       (when (and (ruleset-rule-p (ledger-active-ruleset ledger) :yield-evidence)
                  (/= 1 (count-if #'f '(:lost-to :reestablished :excluded-by :superseded-by))))
         (fail :dispute-yield "under yield-evidence-v9 a yield carries exactly one reason"))
       (setf (ledger-dispute-state ledger) :tombstoned))
      (:transfer-lock
       (let* ((d (find-deposit ledger (f :source-deposit-id)))
              (total (+ (f :amount) (f :fee))))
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
         (unless (completion-satisfied-p (getf p :completion-script) (f :script-witness))
           (fail :transfer-complete "script_witness does not satisfy the lock's completion script"))
         (remhash (f :transfer-id) (ledger-pending-transfers ledger))
         (when p
           (let ((src (gethash (getf p :source) (ledger-deposits ledger)))
                 (dst (gethash (getf p :destination) (ledger-deposits ledger)))
                 (total (+ (getf p :amount) (getf p :fee))))
             (when src
               (%unlock src total)
               (setf (deposit-balance src) (max 0 (- (deposit-balance src) (getf p :amount)))))
             (when dst (%credit dst (getf p :amount)))
             (incf (ledger-fees-accumulated ledger) (getf p :fee))))))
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
               (%charge-fixed ledger src))))))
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

(defun apply-update (ledger update &key (check-chain t))
  "Apply a signed update: it must be the next sequence and chain to our tip."
  (when check-chain
    (unless (= (up:update-seq update) (1+ (ledger-sequence ledger)))
      (fail :sequence (format nil "expected ~a, got ~a" (1+ (ledger-sequence ledger)) (up:update-seq update))))
    (unless (equalp (up:update-prev-hash update) (ledger-chain-tip ledger))
      (fail :chain-break (format nil "at sequence ~a" (up:update-seq update)))))
  (let ((*block-height* (up:update-block-height update))
        (*update-seq* (up:update-seq update))
        (*update-operator* (up:update-operator-id update))
        (*update-content-hash* (up:content-hash update)))
    (let ((o (op:decode-operation (up:update-message update))))
      (unless (eq (op:operation-type o) :quorum-begin) (%release-expired-exits ledger *block-height*))
      (apply-operation ledger o)))
  (setf (ledger-sequence ledger) (up:update-seq update)
        (ledger-chain-tip ledger) (up:chain-hash update))
  ledger)

;;; ---------------------------------------------------------------------------
;;; DEP-05 §Lifecycle: how many cosignatures an operation needs at a height.

(defparameter +tier-1-offset+ 720)
(defparameter +tier-2-offset+ 4032)
(defparameter +tier-3-offset+ 8064)

(defun establishment-p (op)
  (member (cl-deposits.operation:operation-type op) '(:quorum-add-member :quorum-remove-member :quorum-begin :rotation-confirm)))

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

(defun quorum-expiry-ok-p (members expiry block-height)
  "DEP-05: EXPIRY is a valid quorum_expiry for a QuorumBegin seating MEMBERS at BLOCK-HEIGHT: within
   the shortest commitment, and after the block (a quorum is never born expired)."
  (let ((c (quorum-expiry-ceiling members)))
    (and (or (null c) (<= expiry c)) (> expiry block-height))))

(defun lifecycle-tier (ledger height)
  (lifecycle-tier-at (ledger-quorum-expiry ledger) height))

(defun lifecycle-tier-at (expiry height)
  "DEP-05 lifecycle tier at HEIGHT of a quorum whose quorum_expiry is EXPIRY (NIL: none)."
  (progn
    (cond ((null expiry) :tier0)
          ((< height expiry) :tier0)
          ((< height (+ expiry +tier-1-offset+)) :tier0-post-expiry)
          ((< height (+ expiry +tier-2-offset+)) :tier1)
          ((< height (+ expiry +tier-3-offset+)) :tier2)
          (t :tier3))))

(defun ledger-disputing-quorum (ledger)
  "The quorum that may dispute LEDGER: its active one, or, between a DisputeAcquire and its custodian's
   QuorumBegin, the one the dispute ended (DEP-06 §Phase 4; vector acquisition_quorum.json)."
  (or (ledger-quorum-members ledger) (ledger-quorum-at-fork ledger)))

(defun cosign-requirement (ledger op height)
  "(values required-sigs signers tier operator-alone-p allowed-p).  SIGNERS is the
   member list the signatures must come from: the active quorum, or for the
   first QuorumBegin the staged set."
  (let* ((active (ledger-quorum-members ledger))
         (staged (ledger-next-quorum-members ledger))
         (signers (cond (active active)
                        ((and staged (eq (cl-deposits.operation:operation-type op) :quorum-begin)) staged)
                        (t nil))))
    (when (null signers)
      (return-from cosign-requirement (values 0 '() :tier0 nil t)))
    (let ((tier (if (member (ledger-active-ruleset ledger) +rulesets+ :test #'string=)
                    (lifecycle-tier ledger height)
                    :tier0)))
      (cond ((eq tier :tier0) (values (majority-threshold (length signers)) signers tier nil t))
            ((not (establishment-p op)) (values 0 signers tier nil nil))
            (t (values (establishment-requirement (length signers) tier) signers tier (eq tier :tier3) t))))))

(defun establishment-requirement (n tier)
  "DEP-05: the cosignatures, of a quorum of N, an establishment (a QuorumBegin among them)
   needs in lifecycle TIER: a majority until tier 1, then the minority, then one, then none
   (the operator alone).  COSIGN-REQUIREMENT applies it; ROTATION-ANSWER re-derives it for a
   rotation recorded in the past (DEP-06, strict-lottery-v8 :recorded-threshold-answer)."
  (ecase tier
    ((:tier0 :tier0-post-expiry) (majority-threshold n))
    (:tier1 (max 1 (1- (ceiling n 2))))
    (:tier2 1)
    (:tier3 0)))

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
                              (o (case (class-name class)
                                   (ledger (%make-ledger))
                                   ;; HELD (2026-12-16) defaults to 0 in a checkpoint written before it
                                   (deposit (make-deposit))
                                   (t (allocate-instance class)))))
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
