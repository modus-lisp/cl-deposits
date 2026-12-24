;;;; src/fraud.lisp — DEP-06 fraud proofs.
;;;;
;;;;   proof_hash = tagged_hash("deposits/fraud_proof",
;;;;                            type_byte || accused_hex || ledger_id_hex || evidence)
;;;;
;;;; A proof is (:type :equivocation :accused "hex33" :ledger-id "hex32"
;;;; :evidence (...)).  Evidence fields follow the reference's names; hashes
;;;; that the reference carries as hex strings are hashed as their ASCII hex.

(defpackage #:cl-deposits.fraud
  (:use #:cl #:cl-deposits.util)
  (:local-nicknames (#:up #:cl-deposits.update) (#:op #:cl-deposits.operation) (#:lg #:cl-deposits.ledger)
                    (#:w #:cl-deposits.wire) (#:cf #:cl-deposits.conformance)
                    (#:rs #:cl-deposits.reserves) (#:rot #:cl-deposits.rotation)
                    (#:btx #:cl-consensus.tx) (#:bw #:cl-consensus.wire) (#:schnorr #:secp256k1-fast.schnorr))
  (:export #:proof-hash #:same-fault-key #:even-keyed-proof #:even-keyed-update #:evidence-bytes #:proof-discriminant #:respectful-p
           #:verify-equivocation #:equivocation-pair-p #:update-binds-to-ledger-p #:update-opens-ledger-p #:bound-hashes #:verify-quorum-expired #:verify-non-conforming-update #:verify-proof
           #:proof->json #:json->proof #:requires-embedding-p #:entry-permitted-p #:dispute-fork-point #:proof-history-needs #:unmet-history-needs #:proof-verdict #:broadcast->json #:json->broadcast #:make-equivocation-proof
           #:make-quorum-expired-proof #:make-non-conforming-update-proof #:uncredited-migration-proof #:lapsed-spend-p #:rests-on-silence #:dereliction-window #:migration-fault #:on-source-chain #:with-source-chain #:*answers-through* #:migration-proof-p #:answer-window #:latest-migration #:verify-censorship
           #:make-non-conforming-cosignature-proof #:verify-non-conforming-cosignature
           #:make-dispute-dereliction-proof #:verify-dispute-dereliction
           #:make-unauthorized-vault-spend-proof #:no-verdict #:no-chain-view #:verify-uncredited-lightning #:verify-unauthorized-vault-spend #:vault-spend-signers #:proof-accused-keys
           #:+date-tolerance+ #:lapse-excused #:may-sign-on-lapse #:spend-signers-of
           #:rotation-rungs #:rotation-answer #:recorded-threshold-met-p #:answer-cosign-need #:tier-cosignatures #:spend-window #:challenge-op #:spent-vault
           #:unhonoured-obligation-proof #:verify-unhonoured-obligation #:make-uncredited-offer-proof
           #:credit-terms #:governing-service-response-blocks #:address-deposit-depth))
(in-package #:cl-deposits.fraud)

(defparameter +types+
  '((:uncredited-onchain-payment . 1) (:uncredited-lightning-payment . 2) (:stale-cosignature . 3)
    (:dispute-dereliction . 4) (:non-conforming-update . 5) (:quorum-expired . 6)
    (:winner-collateral-deviation . 7) (:equivocation . 8) (:non-conforming-cosignature . 9)
    (:unauthorized-vault-spend . 10) (:unhonoured-obligation . 11)))

(defparameter +type-names+
  '((:uncredited-onchain-payment . "UncreditedOnchainPayment") (:uncredited-lightning-payment . "UncreditedLightningPayment")
    (:stale-cosignature . "StaleCosignature") (:dispute-dereliction . "DisputeDereliction")
    (:non-conforming-update . "NonConformingUpdate") (:quorum-expired . "QuorumExpired")
    (:winner-collateral-deviation . "WinnerCollateralDeviation") (:equivocation . "Equivocation")
    (:non-conforming-cosignature . "NonConformingCosignature")
    (:unauthorized-vault-spend . "UnauthorizedVaultSpend") (:unhonoured-obligation . "UnhonouredObligation")))

(defun proof-discriminant (type) (or (cdr (assoc type +types+)) (error "unknown proof type ~s" type)))
(defun respectful-p (proof) (eq (getf proof :type) :quorum-expired))
(defun e (proof key) (getf (getf proof :evidence) key))

(defun evidence-bytes (proof)
  (let ((ev (getf proof :evidence)))
    (flet ((s (k) (ascii->bytes (getf ev k))) (b (k) (getf ev k)))
      (ecase (getf proof :type)
        (:equivocation
         (let ((lo (getf ev :update-a-hex)) (hi (getf ev :update-b-hex)))
           (when (string> lo hi) (rotatef lo hi))
           (cat (int->le (getf ev :sequence) 8) (ascii->bytes lo) (ascii->bytes hi))))
        (:quorum-expired (cat (b :anchor-block-hash) (int->le (getf ev :quorum-expiry) 4)))
        (:non-conforming-update (cat (int->le (getf ev :fault-sequence) 8) (s :fault-update-hex)))
        (:non-conforming-cosignature
         (cat (s :fault-ledger-id) (int->le (getf ev :fault-sequence) 8) (int->le (getf ev :governing-quorumbegin-seq) 8) (s :fault-update-hex)))
        (:stale-cosignature (cat (s :stale-update-hash) (s :declared-member-hash) (s :member-later-hash)))
        (:uncredited-lightning-payment (cat (s :payment-hash) (b :deposit-id) (int->le (getf ev :amount-msat) 8) (s :preimage)))
        (:uncredited-onchain-payment
         (if (getf ev :source-qb-update)
             ;; DEP-20 §8.3 migration evidence (the reference's UncreditedMigration).
             (cat (s :source-notice-update) (s :source-qb-update) (s :proof-update) (b :confirmed-at-block-hash))
         (cat (s :offer-id)
              ;; DEP-10: the deposit the offer names, as hex text (JSON may have decoded it to bytes)
              (let ((d (getf ev :deposit-id))) (ascii->bytes (cond ((stringp d) d) (d (bytes->hex d)) (t ""))))
              (int->le (getf ev :deadline-block) 4) (s :txid) (int->le (getf ev :vout) 4)
              (int->le (getf ev :amount-sats) 8) (b :confirmed-at-block-hash)
              ;; DEP-10: the terms the operator signed; evidence recorded before it did has none
              (if (getf ev :min-sats) (int->le (getf ev :min-sats) 8) #())
              (if (getf ev :max-sats) (int->le (getf ev :max-sats) 8) #())
              (if (getf ev :operator-signature) (s :operator-signature) #()))))
        (:dispute-dereliction
         (cat (s :original-fraud-hash) (s :disclosure-update) (s :quorum-begin-update) (s :visibility-update)
              (s :member-ledger-id) (s :member-pubkey) (int->le (getf ev :member-active-sequence) 8)))
        (:unauthorized-vault-spend
         ;; DEP-06: the lapsed form appends the challenge and the block that ends its window.
         (cat (s :spent-ledger-id) (int->le (getf ev :governing-quorumbegin-seq) 8) (s :spend-tx-hex) (b :spend-block-hash)
              (if (getf ev :challenge-update) (cat (s :challenge-update) (b :lapse-block-hash)) (octets))))
        (:winner-collateral-deviation (cat (s :winner-armed-update-hex) (s :claim-txid) (b :claim-block-hash)))
        (:unhonoured-obligation
         (cat (s :source-notice-update) (s :source-qb-update) (ascii->bytes (or (getf ev :uncredited-proof) ""))
              (s :acquire-update) (s :confiscation-tx) (s :proof-update)))))))

(defun proof-hash (proof)
  (tagged-hash "deposits/fraud_proof" (octets (proof-discriminant (getf proof :type)))
               (ascii->bytes (getf proof :accused)) (ascii->bytes (getf proof :ledger-id)) (evidence-bytes proof)))

;;; One fault, whatever form its proof names keys in (DEP-02 "Keys are compared by x"; review 2026-12-23).  A proof
;;; that names its accused in the other parity form, or carries an update as a parity copy, proves the same fault
;;; against the same party; only its hash differs, for the hash is over the bytes.  SAME-FAULT-KEY is the hash of
;;; the proof with every such byte in one form: the accused in its even form, and every update the evidence carries
;;; with its header keys in their even forms (the operator key always; the cosigner keys, all of them, if that leaves
;;; the cosignatures in the order they are in, else none: CUSTODY's RESTORED-UPDATE with no form named), in a proof the
;;; evidence carries as well (a dereliction's original proof).  A proof carried as text (uncredited_proof) is
;;; left as it is: that text is on record byte for byte.  Whatever counts, stores or deduplicates proofs by fault
;;; goes by this key, and both programs compute the same one (vector accused_form.json).
(defun %even-key (k) (let ((c (copy-seq k))) (setf (aref c 0) 2) c))

(defun even-keyed-update (u)
  "U with its header keys in their even forms: the operator's, and the cosigners' where the cosignatures then
   sort as they do now.  A fresh update; U is not touched."
  (let* ((c (up:decode-update (up:encode-update u)))
         (cs (up:update-cosignatures c))
         (new (mapcar (lambda (x) (%even-key (up:cosig-pubkey x))) cs))
         (order (lambda (keys) (mapcar #'cdr (sort (loop for k in keys for i from 0 collect (cons k i)) #'bytes< :key #'car)))))
    (setf (up:update-operator-id c) (%even-key (up:update-operator-id c)))
    (when (equal (funcall order (mapcar #'up:cosig-pubkey cs)) (funcall order new))
      (loop for x in cs for k in new do (setf (up:cosig-pubkey x) k)))
    c))

(defun %even-update-hex (s)
  "S, when it is the hex of an encoded update, as the hex of that update with even header keys; else NIL."
  (and (stringp s) (> (length s) 100) (evenp (length s)) (every (lambda (ch) (digit-char-p ch 16)) s)
       (let* ((bytes (ignore-errors (hex->bytes s))) (u (and bytes (ignore-errors (up:decode-update bytes)))))
         (and u (equalp (ignore-errors (up:encode-update u)) bytes)
              (string-downcase (bytes->hex (up:encode-update (even-keyed-update u))))))))

(defun even-keyed-proof (proof)
  "PROOF with its accused in the even form and every update its evidence carries with even header keys."
  (labels ((value (v)
             (cond ((stringp v) (or (%even-update-hex v) v))
                   ((and (consp v) (keywordp (car v)) (getf v :evidence) (getf v :accused)) (even-keyed-proof v))
                   ((and (consp v) (every #'stringp v)) (mapcar #'value v))
                   (t v))))
    (let ((accused (getf proof :accused)))
      (list* :accused (if (and (stringp accused) (= (length accused) 66)) (format nil "02~a" (string-downcase (subseq accused 2))) accused)
             :evidence (loop for (k v) on (getf proof :evidence) by #'cddr append (list k (value v)))
             (loop for (k v) on proof by #'cddr unless (member k '(:accused :evidence)) append (list k v))))))

(defun same-fault-key (proof)
  "The 32 bytes two proofs share exactly when they prove one fault against one party (above)."
  (proof-hash (even-keyed-proof proof)))

;;; ---------------------------------------------------------------------------
;;; Constructing the proofs a node can produce from what it sees

(defun make-equivocation-proof (accused33 ledger-id32 update-a update-b)
  (list :type :equivocation :accused (bytes->hex accused33) :ledger-id (bytes->hex ledger-id32)
        :evidence (list :sequence (up:update-seq update-a)
                        :update-a-hex (bytes->hex (up:encode-update update-a))
                        :update-b-hex (bytes->hex (up:encode-update update-b)))))

(defun make-quorum-expired-proof (accused33 ledger-id32 anchor-block-hash32 quorum-expiry)
  (list :type :quorum-expired :accused (bytes->hex accused33) :ledger-id (bytes->hex ledger-id32)
        :evidence (list :anchor-block-hash anchor-block-hash32 :quorum-expiry quorum-expiry)))

(defun make-dispute-dereliction-proof (member33 member-ledger-id32 original-proof disclosure-update
                                       quorum-begin-update visibility-update member-active-update)
  "DEP-19 §6: MEMBER sat on the defrauded ledger's quorum (QUORUM-BEGIN-UPDATE), the fraud
   ORIGINAL-PROOF was disclosed on that ledger by DISCLOSURE-UPDATE (a co-member's DisputeEnter
   citing its hash, whose signed block is the anchor), MEMBER then cosigned VISIBILITY-UPDATE of
   that ledger at or after the anchor, and kept operating its own ledger (MEMBER-ACTIVE-UPDATE)
   past its own dispute_response_blocks from there without disputing.  Presented on the
   member's own ledger to slash it.  Every element is signed or on chain: no embedding."
  (list :type :dispute-dereliction :accused (bytes->hex member33) :ledger-id (bytes->hex member-ledger-id32)
        :evidence (list :original-proof original-proof
                        :original-fraud-hash (bytes->hex (proof-hash original-proof))
                        :disclosure-update (bytes->hex (up:encode-update disclosure-update))
                        :quorum-begin-update (bytes->hex (up:encode-update quorum-begin-update))
                        :visibility-update (bytes->hex (up:encode-update visibility-update))
                        :member-ledger-id (bytes->hex member-ledger-id32)
                        :member-active-sequence (up:update-seq member-active-update)
                        :member-pubkey (bytes->hex member33))))

(defun make-non-conforming-cosignature-proof (accused33 target-ledger-id32 fault-update governing-quorumbegin-seq)
  "Contagion (DEP-19 §5): ACCUSED cosigned FAULT-UPDATE, a non-conforming update on
   another ledger; presented against TARGET-LEDGER, one ACCUSED operates."
  (list :type :non-conforming-cosignature :accused (bytes->hex accused33) :ledger-id (bytes->hex target-ledger-id32)
        :evidence (list :fault-ledger-id (bytes->hex (up:update-ledger-id fault-update))
                        :fault-sequence (up:update-seq fault-update)
                        :governing-quorumbegin-seq governing-quorumbegin-seq
                        :fault-update-hex (bytes->hex (up:encode-update fault-update)))))

;; DEP-06 "unauthorised vault spend" (the spec's type 7; see the discriminant note in
;; docs/MISSING.md: 7 is WinnerCollateralDeviation in both implementations, so this is 10).
(defun make-unauthorized-vault-spend-proof (signer33 target-ledger-id32 spent-ledger-id32 governing-qb-seq spend-tx prevouts block-hash32
                                            &key challenge-update lapse-block-hash)
  "SIGNER33 signed SPEND-TX, which spent SPENT-LEDGER's reserves outpoint (output 0 of a rung of
   its QuorumBegin at GOVERNING-QB-SEQ).  Unanchored form: SPEND-TX carries no anchor.  Lapsed
   form: CHALLENGE-UPDATE (a signed QuorumChallenge of its anchor) went unanswered until the block
   LAPSE-BLOCK-HASH (DEP-06 §Spend challenge).  Presented against TARGET-LEDGER, a ledger SIGNER33
   operates.  PREVOUTS is the spend's (amount . spk) per input, which a script-path sighash commits to."
  (list :type :unauthorized-vault-spend :accused (bytes->hex signer33) :ledger-id (bytes->hex target-ledger-id32)
        :evidence (append (list :spent-ledger-id (bytes->hex spent-ledger-id32)
                                :governing-quorumbegin-seq governing-qb-seq
                                :spend-tx-hex (bytes->hex (btx:serialize-tx spend-tx))
                                :spend-block-hash block-hash32
                                :prevouts (mapcar (lambda (pv) (format nil "~a:~a" (car pv) (bytes->hex (cdr pv)))) (coerce prevouts 'list)))
                          (when challenge-update
                            (list :challenge-update (bytes->hex (up:encode-update challenge-update))
                                  :lapse-block-hash lapse-block-hash)))))

(defun make-non-conforming-update-proof (accused33 ledger-id32 fault-update)
  (list :type :non-conforming-update :accused (bytes->hex accused33) :ledger-id (bytes->hex ledger-id32)
        :evidence (list :fault-sequence (up:update-seq fault-update) :fault-update-hex (bytes->hex (up:encode-update fault-update)))))

;;; ---------------------------------------------------------------------------
;;; Verification.  Each returns (values ok reason).

;;; Binding an update to a ledger.  An update's ledger_id is covered by neither its
;;; content hash nor its operator signature (DEP-02 §Signing: the operator signs
;;; sequence, previous_hash, message and the cosignatures), and one key operates
;;; several ledgers: every cl node signs the ledger it operates and its own
;;; member ledger with its node key.  So an honest update of ledger X, relabelled
;;; Y, carries a valid signature on Y.  What binds it is what was signed: a seq-0
;;; LedgerOpen derives the ledger id, and a later update's previous_hash names
;;; the update it follows.  (The reference's bedabe0 and f581dba, fraud.rs.)

(defun same-x-p (a b)
  "Whether the 33-byte keys A and B are one party's (DEP-02 \"Keys are compared by x\"): as CUSTODY's SAME-PARTY-P,
   for the verifiers here, which are handed sets nobody need have restored."
  (and a b (= (length a) 33) (= (length b) 33) (equalp (up:x-only a) (up:x-only b))))

(defun update-opens-ledger-p (u ledger-id)
  "U is a seq-0 LedgerOpen, by its own signer, that derives LEDGER-ID."
  (and (zerop (up:update-seq u))
       (let ((o (ignore-errors (op:decode-operation (up:update-message u)))))
         (and o (eq (op:operation-type o) :ledger-open)
              (equalp (op:field o :operator-id) (up:update-operator-id u))
              (equalp (op:compute-ledger-id (op:field o :operator-id) (op:field o :reserves-id) (op:field o :genesis-block))
                      ledger-id)))))

(defun bound-hashes (history)
  "chain hash -> sequence, for every update in HISTORY (a ledger's own chain)."
  (let ((h (make-hash-table :test #'equalp)))
    (dolist (u history h) (setf (gethash (up:chain-hash u) h) (up:update-seq u)))))

(defun update-binds-to-ledger-p (u ledger-id bound)
  "U opens LEDGER-ID, or follows an update in BOUND (see BOUND-HASHES)."
  (if (zerop (up:update-seq u))
      (update-opens-ledger-p u ledger-id)
      (nth-value 1 (gethash (up:update-prev-hash u) bound))))

(defun operator-at (history seq &optional (prefix-ledger-fn #'lg:replay))
  "The key that operates the ledger at sequence SEQ: the fold of HISTORY's
   updates before SEQ (custody can change hands), or NIL when HISTORY does not
   reach SEQ.  For SEQ 0, whoever the genesis LedgerOpen names."
  (let ((prefix (sort (remove-if-not (lambda (u) (< (up:update-seq u) seq)) (copy-list history)) #'< :key #'up:update-seq)))
    (cond ((zerop seq) :genesis)
          ((/= (length prefix) seq) nil)
          (t (ignore-errors (lg:ledger-operator-key (funcall prefix-ledger-fn prefix)))))))

(defun accused-operates-p (accused-hex history seq &optional (prefix-ledger-fn #'lg:replay))
  "Only the ledger's operator's equivocation or non-conforming update is fraud on
   the ledger.  A quorum member can sign anything under the ledger's id, chained
   onto its tip; accusing itself, it froze an honest operator's ledger."
  (let ((key (operator-at history seq prefix-ledger-fn)))
    ;; by x: ACCUSED-HEX names a party (DEP-02 "Keys are compared by x"), in whichever form its maker wrote
    (or (eq key :genesis) (and key (same-x-p key (ignore-errors (hex->bytes accused-hex)))))))

(defun equivocation-pair-p (ours update)
  "OURS (an update we hold) and UPDATE are the operator double-signing one slot: same ledger,
   sequence and operator, different operator digests, and BOTH operator signatures verify.  Not
   different content hashes: those cover each cosignature's member_ledger_hash and the operator's
   signature does not, so anyone can alter one in a copy of an honest update.  An update whose
   signature fails is no one's, never one side of an equivocation (DEP-06, vector
   equivocation_detect.json): deposits-rust took a forged sibling under the operator's key for
   one, disputed an honest ledger and stopped cosigning it (regtest 1213-200635, invalid-branch).
   Binding to the ledger's chain is a separate test (UPDATE-BINDS-TO-LEDGER-P)."
  (and (equalp (up:update-ledger-id ours) (up:update-ledger-id update))
       (= (up:update-seq ours) (up:update-seq update))
       (same-x-p (up:update-operator-id ours) (up:update-operator-id update))
       (not (equalp (up:operator-digest ours) (up:operator-digest update)))
       (up:verify-operator-signature ours)
       (up:verify-operator-signature update)
       t))

(defun verify-equivocation (proof history &key (prefix-ledger-fn #'lg:replay))
  "Two updates, same ledger / sequence / operator, both validly signed, two statements
   (different operator digests: see EQUIVOCATION-PAIR-P), and both bound to the ledger through HISTORY (its chain): a pair of
   the operator's honest updates from two of its ledgers, one relabelled, is not
   an equivocation.  PREFIX-LEDGER-FN builds the ledger the operator is read from, as
   for VERIFY-NON-CONFORMING-UPDATE: a node passes its checkpointed one, so judging an
   equivocation at seq 432510 is not a replay of 432510 updates from genesis."
  (handler-case
      (let* ((a (up:decode-update (hex->bytes (e proof :update-a-hex))))
             (b (up:decode-update (hex->bytes (e proof :update-b-hex))))
             (bound (bound-hashes history)))
        (cond ((not (= (up:update-seq a) (up:update-seq b) (e proof :sequence))) (values nil "sequences differ"))
              ((not (equalp (up:update-ledger-id a) (up:update-ledger-id b))) (values nil "ledgers differ"))
              ((not (same-x-p (up:update-operator-id a) (up:update-operator-id b))) (values nil "operators differ"))
              ((not (signed-by-p a (getf proof :accused))) (values nil "accused is not the signer"))
              ((not (string= (bytes->hex (up:update-ledger-id a)) (getf proof :ledger-id))) (values nil "ledger id mismatch"))
              ((equalp (up:operator-digest a) (up:operator-digest b))
               (values nil "one operator digest: the operator signed one statement, not an equivocation"))
              ((not (and (up:verify-operator-signature a) (up:verify-operator-signature b))) (values nil "a signature does not verify"))
              ((not (accused-operates-p (getf proof :accused) history (up:update-seq a) prefix-ledger-fn))
               (values nil "the accused does not operate the ledger at that sequence"))
              ((not (update-binds-to-ledger-p a (up:update-ledger-id a) bound))
               (values nil "update_a follows no update of this ledger: nothing binds it here (ledger_id is unsigned)"))
              ((not (update-binds-to-ledger-p b (up:update-ledger-id a) bound))
               (values nil "update_b follows no update of this ledger: nothing binds it here (ledger_id is unsigned)"))
              (t (values t nil))))
    (error (c) (values nil (princ-to-string c)))))

(defun verify-quorum-expired (proof history height-of-block)
  "HEIGHT-OF-BLOCK maps a block hash to its confirmed height (or NIL)."
  (let* ((anchor (e proof :anchor-block-hash))
         (height (funcall height-of-block anchor))
         (claimed (e proof :quorum-expiry))
         (actual (loop for u in history
                       for o = (op:decode-operation (up:update-message u))
                       when (eq (op:operation-type o) :quorum-begin) collect (op:field o :quorum-expiry) into xs
                       finally (return (car (last xs))))))
    (cond ((null height) (values nil "anchor block not in our chain"))
          ((<= height claimed) (values nil "anchor not past quorum_expiry"))
          ((null actual) (values nil "ledger has no QuorumBegin"))
          ((/= claimed actual) (values nil "claimed expiry does not match the ledger's QuorumBegin"))
          (t (values t nil)))))

(defun verify-non-conforming-update (proof history &key (prefix-ledger-fn #'lg:replay))
  "HISTORY is the ledger's canonical chain.  The fault update must be signed by
   the accused and bound to this ledger (it opens it, or its previous_hash names
   one of its updates), and then either follow an update other than its
   predecessor (a rewind or a skip) or chain onto the predecessor and fail to
   apply.  A previous_hash that names nothing here is not proof: it may be an
   honest update of another ledger the same key operates, relabelled.
   PREFIX-LEDGER-FN builds the ledger after the fault's predecessor from the prefix of HISTORY
   (default: a replay from genesis; a node passes one that starts from its replayed checkpoints)."
  (handler-case
      (let* ((fault (up:decode-update (hex->bytes (e proof :fault-update-hex))))
             (seq (up:update-seq fault))
             (id (up:update-ledger-id fault))
             (bound (bound-hashes history))
             (prefix (sort (remove-if-not (lambda (u) (< (up:update-seq u) seq)) (copy-list history)) #'< :key #'up:update-seq))
             (prefix-ledger nil))
       (flet ((prefix-enforces-p (rule)
                (declare (ignore rule))
                (lg:signed-header-applies-p (or prefix-ledger (setf prefix-ledger (funcall prefix-ledger-fn prefix))) fault)))
        (cond ((not (signed-by-p fault (getf proof :accused)))
               (values nil "accused is not the signer"))
              ((not (string= (bytes->hex id) (getf proof :ledger-id))) (values nil "ledger id mismatch"))
              ((not (up:verify-operator-signature fault)) (values nil "fault update is not validly signed"))
              ;; Who operates is judged where the fault attaches: after the update it chains onto
              ;; (a skip claims a later sequence than any the verifier holds).
              ((not (accused-operates-p (getf proof :accused) history
                                        (let ((pred (and (plusp seq) (gethash (up:update-prev-hash fault) bound))))
                                          (if pred (1+ pred) seq))
                                        prefix-ledger-fn))
               (values nil "the accused does not operate the ledger at that sequence"))
              ((/= seq (e proof :fault-sequence)) (values nil "sequence mismatch"))
              ((not (update-binds-to-ledger-p fault id bound))
               (values nil "fault follows no update of this ledger: nothing binds it here (ledger_id is unsigned)"))
              ;; A skip or rewind (DEP-02 §Sequence) is proven by the update it chains onto alone;
              ;; a skip's verifier never holds the sequences it claims to have passed.
              ((and (plusp seq) (/= (gethash (up:update-prev-hash fault) bound) (1- seq)))
               (values t (format nil "fault at seq ~a follows seq ~a" seq (gethash (up:update-prev-hash fault) bound))))
              ((/= (length prefix) seq) (values nil "history does not reach the fault's predecessor"))
              ((up:header-violation (car (last prefix)) fault (prefix-enforces-p :signed-header))
               ;; DEP-02 §Block height and hash: a height below its predecessor's, or no block
               ;; (anchor-ladder-v5, judged under the ruleset in force before the fault).
               (values t (up:header-violation (car (last prefix)) fault t)))
              (t
               ;; It chains onto its predecessor, so it must break a rule: the fold's,
               ;; or the depositor's (authorization, nonce window, expiry).
               (let* ((l (funcall prefix-ledger-fn prefix))
                      (v (cf:violation l (op:decode-operation (up:update-message fault)) (up:update-block-height fault))))
                 (if v
                     ;; no verdict (DEP-16 §Errors): what we cannot evaluate, we convict nobody on
                     (values (not (cf:unjudged-p v)) v)
                     (handler-case (progn (lg:apply-update l fault) (values nil "fault update applies cleanly: conforming"))
                       (lg:ledger-error (c) (values t (princ-to-string c))))))))))
    (error (c) (values nil (princ-to-string c)))))

(defun verify-non-conforming-cosignature (proof fault-history &key (prefix-ledger-fn #'lg:replay))
  "FAULT-HISTORY is the fault ledger's chain before the fault.  The accused signed
   the fault update: as its operator (DEP-19 §5: the accused 'MUST appear on the
   update as operator_id or in cosignatures'; operator contagion), or with a valid
   cosignature as a member the governing QuorumBegin names.  And the fault breaks
   the rules, judged as a NonConformingUpdate of the fault ledger's operator
   (binding, operator, conformance and fold)."
  (handler-case
      (let* ((fault (up:decode-update (hex->bytes (e proof :fault-update-hex))))
             (accused (hex->bytes (getf proof :accused)))
             (seq (up:update-seq fault))
             (qb-seq (e proof :governing-quorumbegin-seq))
             (qb (find qb-seq fault-history :key #'up:update-seq))
             (qb-op (and qb (ignore-errors (op:decode-operation (up:update-message qb)))))
             (cosig (find accused (up:update-cosignatures fault) :key #'up:cosig-pubkey :test #'same-x-p))
             (operator-p (same-x-p accused (up:update-operator-id fault))))
        (cond ((not (string= (bytes->hex (up:update-ledger-id fault)) (e proof :fault-ledger-id))) (values nil "fault update is not on the named fault ledger"))
              ((/= seq (e proof :fault-sequence)) (values nil "fault sequence mismatch"))
              ;; The operator: its own signature is the evidence (checked by the
              ;; NonConformingUpdate judgement below).
              (operator-p (verify-non-conforming-update
                           (make-non-conforming-update-proof (up:update-operator-id fault) (up:update-ledger-id fault) fault)
                           fault-history :prefix-ledger-fn prefix-ledger-fn))
              ((null cosig) (values nil "the accused did not cosign the fault"))
              ((not (up:verify-cosignature fault cosig)) (values nil "the accused's cosignature does not verify"))
              ((not (and qb-op (eq (op:operation-type qb-op) :quorum-begin) (<= qb-seq seq)))
               (values nil "no governing QuorumBegin at that sequence"))
              ((not (member accused (op:field qb-op :quorum-members) :test #'same-x-p))
               (values nil "the governing QuorumBegin does not name the accused"))
              (t (verify-non-conforming-update
                  (make-non-conforming-update-proof (up:update-operator-id fault) (up:update-ledger-id fault) fault)
                  fault-history :prefix-ledger-fn prefix-ledger-fn))))
    (error (c) (values nil (princ-to-string c)))))

;;; DEP-19 §6 dereliction.  The proof binds to a real fraud (the original proof is carried and
;;; verified against the defrauded ledger), to a real disclosure (a co-member's signed DisputeEnter
;;; citing that proof's hash: its block is the anchor, not a free choice), to the accused's seat
;;; (the defrauded ledger's QuorumBegin), and to the accused having seen the ledger after the
;;; anchor (its own cosignature there).  The window is the accused's own recorded
;;; dispute_response_blocks; any carried value is ignored.  A DisputeEnter or DisputeArmed the
;;; accused signed on that ledger within the window rebuts it.

(defparameter +default-dispute-response-blocks+ 144 "DEP-11's default when a member declared none.")

;; docs/RULINGS.md 16.  An entry is judged on the chain it forked from: what is signed after it answers
;; nothing, or the accused and a majority could undo a dispute that was right when it was entered.
(defvar *answers-through* nil "The last sequence at which a MigrationCredit answers the proof being verified; NIL: any.")

(defun derelict-original-verifies-p (original chain height-of-block output-in-block source-chains)
  (if (member (getf original :type) '(:quorum-expired :dispute-dereliction))
      (values nil "the original proof is not a punitive fraud proof")
      (let ((*answers-through* nil)) (verify-proof original :history chain :height-of-block height-of-block :output-in-block output-in-block :source-chains source-chains))))

(defun signed-by-p (u accused-hex)
  "U's header key is the party ACCUSED-HEX names, by x: the header's parity byte is under no hash, so whoever
   hands U over (a relay, or a proof's maker) chooses it."
  (same-x-p (up:update-operator-id u) (ignore-errors (hex->bytes accused-hex))))

(defun acquired-ledger-p (updates operator33)
  "OPERATOR33 came to operate the ledger of UPDATES by a DisputeAcquire (DEP-06 §Phase 4): another opened it.
   Only the LedgerOpen that derives the ledger's id says who did: anybody signs an update at sequence 0."
  (some (lambda (u) (and (not (same-x-p (up:update-operator-id u) operator33))
                         (zerop (up:update-seq u))
                         ;; the LedgerOpen that derives the id, by its signer as a party: its copy is it
                         (let ((o (ignore-errors (op:decode-operation (up:update-message u)))))
                           (and o (eq (op:operation-type o) :ledger-open)
                                (same-x-p (op:field o :operator-id) (up:update-operator-id u))
                                (equalp (op:compute-ledger-id (op:field o :operator-id) (op:field o :reserves-id) (op:field o :genesis-block))
                                        (up:update-ledger-id u))))))
        updates))

(defun operator-chain (updates operator33 qb)
  "The defrauded ledger's own chain: updates its operator signed, one per sequence, in order.  One
   that acquired the ledger signed only the end of it: up to QB, its QuorumBegin, the chain is what
   QB's hash links reach, whoever signed it."
  (let ((by-seq (make-hash-table)) (reached -1))
    (when (acquired-ledger-p updates operator33)
      (let ((by-hash (make-hash-table :test #'equalp)))
        (dolist (u updates) (when (up:verify-operator-signature u) (setf (gethash (up:chain-hash u) by-hash) u)))
        (loop for u = (gethash (up:chain-hash qb) by-hash) then (gethash (up:update-prev-hash u) by-hash)
              for below = nil then seq
              for seq = (and u (up:update-seq u))
              while (and u (or (null below) (< seq below)))
              do (setf (gethash seq by-seq) u reached (max reached seq)))))
    (dolist (u updates) (when (and (same-x-p (up:update-operator-id u) operator33) (> (up:update-seq u) reached) (up:verify-operator-signature u))
                          (unless (gethash (up:update-seq u) by-seq) (setf (gethash (up:update-seq u) by-seq) u))))
    (sort (loop for u being the hash-values of by-seq collect u) #'< :key #'up:update-seq)))

(defun member-response-blocks (chain member33 qb-seq)
  "MEMBER's own dispute_response_blocks: from its latest QuorumAddMember at or before QB-SEQ."
  (let ((found nil))
    (dolist (u chain)
      (when (and (<= (up:update-seq u) qb-seq) (eq (ignore-errors (op:update-type u)) :quorum-add-member))
        (let ((o (ignore-errors (op:update-op u))))
          (when (and o (same-x-p (op:field o :quorum-member) member33))
            (setf found (op:field o :dispute-response-blocks))))))
    (or found +default-dispute-response-blocks+)))

(defun member-window (chain member33 qb-seq original)
  "The blocks MEMBER has to act on ORIGINAL, a fraud of the ledger of CHAIN under the QuorumBegin at QB-SEQ: its
   own, and the time whoever is shown such a proof leaves its accused to answer."
  (+ (member-response-blocks chain member33 qb-seq) (answer-window original chain)))

(defun dereliction-window (proof defrauded-updates)
  "DEP-19 §6: the blocks a judge of the dereliction PROOF, valid over DEFRAUDED-UPDATES, leaves the accused from
   when the judge published the fraud and the disclosure.  That the accused had seen them is what the accuser
   says: it cosigned an update dated after a height the accuser wrote."
  (let* ((original (e proof :original-proof)) (qb (up:decode-update (hex->bytes (e proof :quorum-begin-update))))
         (id (hex->bytes (getf original :ledger-id))))
    (member-window (operator-chain (remove-if-not (lambda (u) (equalp (up:update-ledger-id u) id)) defrauded-updates) (hex->bytes (getf original :accused)) qb)
                   (hex->bytes (getf proof :accused)) (up:update-seq qb) original)))

(defun acted-on-p (u member33 ledger-id)
  "U is MEMBER's own signed DisputeEnter (not an expiry) or DisputeArmed on LEDGER-ID.  MEMBER by x (DEP-02 \"Keys
   are compared by x\"): a parity copy of its entry is its entry, and whoever holds only the copy must not find it idle
   (review 2026-12-23: with the header key compared by 33 bytes, a member that disputed stood convicted of dereliction
   before any judge whose relay held the copy in place of the update)."
  (and (same-x-p (up:update-operator-id u) member33) (equalp (up:update-ledger-id u) ledger-id)
       (member (ignore-errors (op:update-type u)) '(:dispute-armed :dispute-enter))
       (up:verify-operator-signature u)
       (let ((o (ignore-errors (op:update-op u))))
         (and o (or (eq (op:operation-type o) :dispute-armed)
                    (and (eq (op:operation-type o) :dispute-enter)
                         (not (equal (substitute #\_ #\- (or (op:field o :reason) "")) "quorum_expired"))))))))

(defun verify-dispute-dereliction (proof member-history height-of-block &key defrauded-updates (output-in-block #'no-chain-view) (source-chains #'no-source-chain))
  "MEMBER-HISTORY is the accused member's own ledger (the one being slashed); DEFRAUDED-UPDATES
   every update the verifier holds of the defrauded ledger (its own chain and any forks).  Fails
   closed without them.  (values ok reason), third value :UNKNOWN when the original proof cannot be
   judged yet."
  (handler-case
      (let* ((original (or (e proof :original-proof) (error "no original proof")))
             (h (proof-hash original))
             (mk (hex->bytes (getf proof :accused)))
             (d-id (hex->bytes (getf original :ledger-id)))
             (accused-op (hex->bytes (getf original :accused)))
             (disc (up:decode-update (hex->bytes (e proof :disclosure-update))))
             (disc-op (op:decode-operation (up:update-message disc)))
             (qb (up:decode-update (hex->bytes (e proof :quorum-begin-update))))
             (qb-op (op:decode-operation (up:update-message qb)))
             (ledgers (remove-if-not (lambda (u) (equalp (up:update-ledger-id u) d-id)) defrauded-updates))
             (chain (operator-chain ledgers accused-op qb))
             ;; what the accused did in a dispute of an operator before this one is no answer
             (since (if (acquired-ledger-p ledgers accused-op) (up:update-seq qb) -1))
             (vis (up:decode-update (hex->bytes (e proof :visibility-update))))
             (active (find (e proof :member-active-sequence) member-history :key #'up:update-seq))
             (anchor (up:update-block-height disc)))
        (flet ((confirmed-at-p (u)
                 ;; DEP-02 §Block height and hash: an update is dated by its signed block_height
                 ;; alone; its hash is never resolved (a reorganised-out block is not a fault).
                 (declare (ignore u))
                 t))
          (cond
            ((not (string-equal (e proof :original-fraud-hash) (bytes->hex h)))
             (values nil "original_fraud_hash is not the carried proof's hash"))
            ((null chain) (values nil "we hold none of the defrauded ledger's updates"))
            ((multiple-value-bind (ok why unknown) (derelict-original-verifies-p original chain height-of-block output-in-block source-chains)
               (unless ok (return-from verify-dispute-dereliction
                            (values nil (format nil "the original proof does not verify: ~a" why) unknown)))
               nil))
            ((not (and (equalp (up:update-ledger-id disc) d-id) (up:verify-operator-signature disc)
                       (eq (op:operation-type disc-op) :dispute-enter) (equalp (op:field disc-op :fraud-proof-hash) h)))
             (values nil "the disclosure is not a signed DisputeEnter on the defrauded ledger citing the proof"))
            ((not (confirmed-at-p disc)) (values nil "the disclosure's block is not on our chain at its height"))
            ((not (and (equalp (up:update-ledger-id qb) d-id) (same-x-p (up:update-operator-id qb) accused-op)
                       (eq (op:operation-type qb-op) :quorum-begin)
                       (find-if (lambda (u) (and (equalp (up:chain-hash u) (up:chain-hash qb)) (equalp (up:operator-digest u) (up:operator-digest qb)))) chain)
                       (<= (up:update-seq qb) (op:field disc-op :last-valid-sequence))
                       (notany (lambda (u) (and (< (up:update-seq qb) (up:update-seq u) (1+ (op:field disc-op :last-valid-sequence)))
                                                (eq (ignore-errors (op:update-type u)) :quorum-begin)))
                               chain)))
             (values nil "the QuorumBegin is not the one governing the defrauded ledger at the fault"))
            ((not (member mk (op:field qb-op :quorum-members) :test #'same-x-p))
             (values nil "the accused held no seat on the defrauded ledger's quorum"))
            ((not (member (up:update-operator-id disc) (op:field qb-op :quorum-members) :test #'same-x-p))
             (values nil "the disclosure is not by a member of that quorum"))
            ;; by x: the disclosure is the accuser's to carry, and its header's parity byte is under no hash
            ((same-x-p (up:update-operator-id disc) mk) (values nil "the accused disclosed it: it acted"))
            ((not (and (equalp (up:update-ledger-id vis) d-id) (>= (up:update-block-height vis) anchor) (confirmed-at-p vis)
                       (find-if (lambda (c) (and (same-x-p (up:cosig-pubkey c) mk) (up:verify-cosignature vis c))) (up:update-cosignatures vis))))
             (values nil "no cosignature by the accused on the defrauded ledger at or after the anchor"))
            ((null active) (values nil "member-active update not in the member's history"))
            ((not (and (same-x-p (up:update-operator-id active) mk) (up:verify-operator-signature active) (confirmed-at-p active)))
             (values nil "member-active update not signed by the accused at a block on our chain"))
            (t (let* ((start (up:update-block-height vis))
                      (required (member-window chain mk (up:update-seq qb) original))
                      (deadline (+ start required)))
                 (cond ((< (up:update-block-height active) deadline)
                        (values nil (format nil "member-active block only ~a past visibility; its window is ~a"
                                            (- (up:update-block-height active) start) required)))
                       ((find-if (lambda (u) (and (acted-on-p u mk d-id) (> (up:update-seq u) since))) defrauded-updates)
                        (values nil "the accused disputed it"))
                       (t (values t nil))))))))
    (error (c) (values nil (princ-to-string c)))))

;;; Unauthorised vault spend.  Everything is checked from chain data and the spent
;;; ledger's own history: the signatures are the evidence, so no embedding.

(defun parse-prevouts (strings)
  (coerce (loop for str in (coerce strings 'list)
                collect (let ((c (position #\: str)))
                          (cons (parse-integer str :end c) (hex->bytes (subseq str (1+ c))))))
          'vector))

(defun rotation-rungs (o)
  "DEP-03 §Fee ladder: the txids of QuorumBegin O's rungs, rung 0 first; a QuorumBegin with no
   rotation_rungs names one, its new_outpoint_txid."
  (let ((r (op:field o :rotation-rungs)))
    (if (and r (plusp (length r)) (zerop (mod (length r) 32)))
        (loop for i from 0 below (length r) by 32 collect (subseq r i (+ i 32)))
        (list (op:field o :new-outpoint-txid)))))

(defun spent-vault (history governing-seq)
  "(values reserves rung-txids vout operator33 ruleset) for the QuorumBegin at GOVERNING-SEQ in
   HISTORY (the spent ledger's chain, any order), or NIL.  The vault is output VOUT of whichever
   rung confirmed (DEP-03 §Fee ladder); RULESET is the one that QuorumBegin names, which judges
   spends of its vault (DEP-18)."
  (let ((operator nil) (qb nil) (acquired -1) (prior nil))
    ;; One pass, decoding only the updates it needs (the type is cached on each update).
    (dolist (u history)
      (case (ignore-errors (op:update-type u))
        (:ledger-open (when (and (null operator) (zerop (up:update-seq u)))
                        (setf operator (op:field (op:update-op u) :operator-id))))
        ;; DEP-06 §Phase 4: after a custody change the vault is the custodian's, whose key its script holds.
        (:dispute-acquire (when (< acquired (up:update-seq u) governing-seq)
                            (setf acquired (up:update-seq u)
                                  operator (op:field (op:update-op u) :new-custodian))))
        (:quorum-begin (cond ((and (null qb) (eql (up:update-seq u) governing-seq)) (setf qb (op:update-op u)))
                             ;; the QuorumBegin a removal's vault takes its ruleset and expiry from
                             ((and (< (up:update-seq u) governing-seq) (or (null prior) (> (up:update-seq u) (up:update-seq prior))))
                              (setf prior u))))
        ;; DEP-23 §5: a QuorumRemoval makes a vault too, of the keys it leaves
        (:quorum-removal (when (and (null qb) (eql (up:update-seq u) governing-seq))
                           (setf qb (op:update-op u))))))
    (when (and qb operator)
      (let* ((terms (if (op:field qb :protocol-version) qb (and prior (op:update-op prior))))
             (ruleset (and terms (op:field terms :protocol-version))))
        (values (rs:build-reserves :operator operator :members (op:field qb :quorum-members) :standbys (op:field qb :quorum-standbys)
                                   :ledger-hash (op:field qb :ledger-hash) :quorum-expiry (and terms (op:field terms :quorum-expiry))
                                   :ruleset (or ruleset "cltv-offset-v2"))
                (rotation-rungs qb) (op:field qb :new-outpoint-vout) operator ruleset)))))

;;; DEP-06 §Spend challenge.  An anchored spend names, by its anchor H, the one place in the
;;; ledger that must answer for it: a rotation is the QuorumBegin whose previous_hash is H and
;;; whose rungs include the spend.  The search is over every update a judge holds of the ledger,
;;; any order, any fork; it either finds an answer (positive evidence) or finds nothing, and
;;; finding nothing proves nothing: the judge challenges instead.

(defun spend-window (history governing-seq)
  "DEP-06 §Spend challenge: w, the spent ledger's service_response_blocks at the governing
   QuorumBegin (the largest a seated member declared, 72 if none)."
  (governing-service-response-blocks (sort (copy-list history) #'< :key #'up:update-seq) governing-seq))

(defun rotation-answer (updates anchor txid reserves tier-index)
  "The update among UPDATES that answers an anchored spend of RESERVES' vault as a rotation, or
   NIL: a QuorumBegin whose previous_hash is ANCHOR, signed by RESERVES' operator, whose rungs
   include TXID, and that carries enough cosignatures (ROTATION-COSIGNED-P)."
  (let ((operator (rs:reserves-operator reserves)))
    (multiple-value-bind (keys needed) (answer-cosign-need reserves tier-index)
      (find-if (lambda (u)
                 (let ((o (ignore-errors (op:decode-operation (up:update-message u)))))
                   (and o (eq (op:operation-type o) :quorum-begin)
                        (equalp (up:update-prev-hash u) anchor)
                        (same-x-p (up:update-operator-id u) operator)
                        (member txid (rotation-rungs o) :test #'equalp)
                        (up:verify-operator-signature u)
                        (or (>= (tier-cosignatures u keys) needed)
                            (recorded-threshold-met-p u o reserves)))))
               updates))))

(defun recorded-threshold-met-p (update op reserves)
  "DEP-06 §Spend challenge, strict-lottery-v8 :recorded-threshold-answer (ruled 2026-11-19):
   a rotating QuorumBegin that names a ruleset with that rule also answers when its valid
   cosignatures by the governing quorum's members (RESERVES') reach what the ledger itself
   required of it at the height it was recorded (its signed header's block height): DEP-05's
   establishment requirement in the lifecycle tier of that height (LG:ESTABLISHMENT-REQUIREMENT,
   the same rule COSIGN-REQUIREMENT applied when the ledger accepted it).  The spent tier's
   floor (ANSWER-COSIGN-NEED) is what the operator must reach before recording, and still is;
   this is for rotations recorded below it before that floor was enforced, so a final rescue
   stops drawing proofs against the members who signed its rung (signet C, 2653505d).  It
   cannot be used to answer with fewer than the ledger demanded: a QuorumBegin with fewer
   cosignatures than that was never final, and naming strict-lottery-v8 does not lower the
   count.  Requires a signed header (no height, no tier) and a ruleset the ledger tiers by."
  (let ((height (up:update-block-height update))
        (members (mapcar #'up:x-only (rs:reserves-members reserves))))
    (and (lg:ruleset-rule-p (op:field op :protocol-version) :recorded-threshold-answer)
         (plusp height) members
         (>= (tier-cosignatures update members)
             (lg:establishment-requirement
              (length members)
              (if (member (rs:reserves-ruleset reserves) lg:+rulesets+ :test #'string=)
                  (lg:lifecycle-tier-at (rs:reserves-quorum-expiry reserves) height)
                  :tier0))))))

(defun answer-cosign-need (reserves tier-index)
  "(values keys needed): the x-only keys of RESERVES' tier TIER-INDEX and how many valid
   cosignatures by them a QuorumBegin must carry to answer a spend at that tier
   (ROTATION-ANSWER).  The operator's own signature counts when its key is the tier's; the
   operator's solo tier needs none.  The operator records a rotating QuorumBegin only at or above
   this floor, and a member signs rungs only for one that reaches it, because a rotation recorded
   below it is a spend no judge can answer: signet soak 2026-11-16, C's post-expiry rescue was
   recorded with 3 cosignatures where tier 0 (5 of 8, the operator among them) needs 4; its rung
   was signed by 5 and confirmed, the operator's own vault watch challenged it, and the lapsed
   challenge became proofs against all five signers (2026-11-19)."
  (let* ((tier (nth tier-index (rs:reserves-tiers reserves)))
         (keys (rs:tier-keys tier)))
    (values keys
            (cond ((and (= (rs:tier-threshold tier) 1) (rs:tier-tie-breaker-p tier)) 0)
                  ((member (up:x-only (rs:reserves-operator reserves)) keys :test #'equalp) (1- (rs:tier-threshold tier)))
                  (t (rs:tier-threshold tier))))))

(defun tier-cosignatures (update keys)
  "How many distinct, valid cosignatures on UPDATE are by KEYS (x-only): one per party, by x.  The same signature
   under both parity forms verifies twice and counted twice towards a tier (review 2026-12-23, a QuorumBegin
   seating one party in both forms)."
  (let ((seen (make-hash-table :test #'equalp)))
    (count-if (lambda (c) (let ((x (up:x-only (up:cosig-pubkey c))))
                            (and (member x keys :test #'equalp) (not (gethash x seen)) (up:verify-cosignature update c)
                                 (setf (gethash x seen) t))))
              (up:update-cosignatures update))))

(defun challenge-op (update)
  "UPDATE's QuorumChallenge operation, when it is one and its operator's signature verifies."
  (let ((o (ignore-errors (op:decode-operation (up:update-message update)))))
    (and o (eq (op:operation-type o) :quorum-challenge) (up:verify-operator-signature update) o)))

(defun vault-spend-signers (tx prevouts reserves txid vout)
  "Run the witness of the input of TX spending (TXID, VOUT) against RESERVES's tier
   leaves; TXID may be a list (the rungs of a fee ladder, DEP-03).  (values signer-xonly-list
   input-index tier-index): the keys whose Schnorr signature verifies over the script-path
   sighash, provided at least the tier's threshold did; else NIL."
  (let* ((txids (if (and (consp txid) (not (typep txid 'vector))) txid (list txid)))
         (idx (position-if (lambda (i) (and (member (btx:txin-prev-hash i) txids :test #'equalp) (= (btx:txin-prev-index i) vout)))
                           (btx:tx-inputs tx)))
         (stack (and idx (nth idx (btx:tx-witnesses tx))))
         (n (length stack)))
    (when (and idx (>= n 3))
      (let* ((leaf (nth (- n 2) stack))
             (tier-index (position leaf (rs:reserves-leaves reserves) :test #'equalp)))
        (when (and tier-index (< tier-index (length (rs:reserves-tiers reserves)))
                   (equalp (nth (1- n) stack) (rs:control-block-for-tier reserves tier-index)))
          (let* ((tier (nth tier-index (rs:reserves-tiers reserves)))
                 (keys (if (and (= (rs:tier-threshold tier) 1) (rs:tier-tie-breaker-p tier))
                           (list (up:x-only (rs:reserves-operator reserves)))
                           (rs:tier-keys tier)))
                 (sigs (reverse (subseq stack 0 (- n 2))))
                 (msg (rot:tier-sighash tx idx prevouts leaf))
                 (signers (loop for k in keys for sig in sigs
                                when (and (= (length sig) 64) (schnorr:schnorr-verify k msg sig)) collect k)))
            (when (>= (length signers) (rs:tier-threshold tier))
              (values signers idx tier-index))))))))

(defconstant +date-tolerance+ 6
  "DEP-02: the blocks a cosigner's tip may lie from the block_height it signs (decision 48 (c′)'s t).")

(defun lapse-excused (h w confirmed answer-dates)
  "DEP-06 §Spend challenge, decision 48 (c′): whether a signer of a confiscation resting on a lapsed
   challenge, its own challenge of the spend dated H, the spend's window W, is excused though the spend
   is answered: the confiscation confirmed at CONFIRMED >= H + W + 2t + 1, and none of ANSWER-DATES (the
   counted answer records') is at or before H + W + t.  (values ok why).  Vector answer_excuse.json."
  (let ((deadline (+ h w +date-tolerance+)) (first (+ h w (* 2 +date-tolerance+) 1)))
    (cond ((< confirmed first)
           (values nil (format nil "the confiscation confirmed at ~a, before ~a (its challenge at ~a, window ~a)" confirmed first h w)))
          (t (let ((d (let ((in (remove-if (lambda (d) (> d deadline)) answer-dates))) (and in (reduce #'min in)))))
               (if d
                   (values nil (format nil "an answer was recorded at ~a, by ~a" d deadline))
                   (values t nil)))))))

(defun may-sign-on-lapse (h w tip)
  "Decision 48 (c′): whether a judge whose own challenge is dated H may sign at TIP a confiscation resting
   on its lapse: from H + W + 2t + 1.  Vector answer_excuse.json."
  (>= tip (+ h w (* 2 +date-tolerance+) 1)))

(defun spend-signers-of (ev spent-history)
  "The verified signers (x-only) of the vault spend an UnauthorizedVaultSpend's evidence EV names,
   (values signers reserves tier-index), or NIL."
  (ignore-errors
   (let* ((tx (btx:parse-tx (bw:make-reader (hex->bytes (getf ev :spend-tx-hex)))))
          (prevouts (parse-prevouts (getf ev :prevouts))))
     (multiple-value-bind (reserves rungs vout) (spent-vault spent-history (getf ev :governing-quorumbegin-seq))
       (when reserves
         (multiple-value-bind (signers idx tier) (vault-spend-signers tx prevouts reserves rungs vout)
           (declare (ignore idx))
           (and signers (values signers reserves tier))))))))

(defun verify-unauthorized-vault-spend (proof spent-history height-of-block &key answered-fn (answers-readable t)
                                                                               (output-in-block #'no-chain-view))
  "DEP-06 UnauthorizedVaultSpend.  SPENT-HISTORY is what we hold of the spent ledger (any order).
   The accused must have signed (to threshold) a spend of the vault (output 0 of a rung of the
   governing QuorumBegin) confirmed in the block the proof names.  Unanchored form: the spend
   carries no anchor.  Lapsed form: its anchor H was challenged by CHALLENGE-UPDATE, and
   LAPSE-BLOCK-HASH is a block (HEIGHT-OF-BLOCK) at least the spent ledger's service window past
   the later of the challenge and the spend.  ANSWERED-FN (txid anchor reserves tier-index
   spend-height) -> true when the verifier knows an answer (a rotation or an authorised
   confiscation); a known answer rebuts the lapsed form.
   ANSWERS-READABLE is false when the verifier could not read every place DEP-06 says answers go
   (the relays and its own store): a lapsed form with no answer found is then no verdict, third
   value :UNKNOWN, never a conviction (DEP-06 §Spend challenge: a lapse is judged where answers
   are read).
   The spend is read from our own chain (OUTPUT-IN-BLOCK, NO-CHAIN-VIEW's contract) in the block
   the proof names.  That block's height is where the spend is judged (the eligibility cut of a
   confiscation, the start of a challenge's window), so a block the prover chose is never taken
   for the spend's.  A chain that did not answer is no verdict, :UNKNOWN, as for a payment."
  (handler-case
      (let* ((ev (getf proof :evidence))
             (tx (btx:parse-tx (bw:make-reader (hex->bytes (getf ev :spend-tx-hex)))))
             (txid (btx:tx-txid tx))
             (anchor (rot:anchor-of tx))
             (prevouts (parse-prevouts (getf ev :prevouts))))
        (multiple-value-bind (reserves rungs vvout operator ruleset) (spent-vault spent-history (getf ev :governing-quorumbegin-seq))
          (declare (ignore operator))
          (cond ((null reserves) (values nil "no such QuorumBegin on the spent ledger"))
                ;; DEP-18: proof 10 is a rule of anchor-ladder-v5, judged under the vault's ruleset.
                ((not (lg:ruleset-rule-p ruleset :vault-spend-proofs))
                 (values nil (format nil "the vault's ruleset (~a) has no UnauthorizedVaultSpend" (or ruleset "none"))))
                ((/= (length prevouts) (length (btx:tx-inputs tx))) (values nil "prevouts do not match the inputs"))
                (t
                 (multiple-value-bind (signers idx tier-index) (vault-spend-signers tx prevouts reserves rungs vvout)
                   (declare (ignore idx))
                   (cond ((null signers) (values nil "no tier witness on the vault input verifies"))
                         ((not (member (up:x-only (hex->bytes (getf proof :accused))) signers :test #'equalp))
                          (values nil "the accused is not among the verified signers"))
                         (t
                          ;; What the accused signed is settled; now the chain: the spend is in the
                          ;; block the proof names (every transaction has an output 0).
                          (multiple-value-bind (answer spend-height) (funcall output-in-block txid 0 (getf ev :spend-block-hash))
                            (ecase answer
                              (:unread (values nil (format nil "no verdict: the spend's block was not read~@[ (~a)~]" spend-height) :unknown))
                              (:no-block (values nil "spend block not in our chain"))
                              (:absent (values nil "the spend is not in the block the proof names"))
                              (:paid
                               (cond
                                 ((null anchor)
                                  (if (getf ev :challenge-update)
                                      (values nil "an unanchored spend needs no challenge")
                                      (values t nil)))
                                 ((null (getf ev :challenge-update))
                                  (values nil "an anchored spend is proven only by a lapsed challenge"))
                                 (t
                                  (let* ((cu (up:decode-update (hex->bytes (getf ev :challenge-update))))
                                         (co (challenge-op cu))
                                         (lapse (and (getf ev :lapse-block-hash) (funcall height-of-block (getf ev :lapse-block-hash))))
                                         (w (spend-window spent-history (getf ev :governing-quorumbegin-seq))))
                                    (cond ((null co) (values nil "the challenge is not a signed QuorumChallenge"))
                                          ((not (and (equalp (op:field co :challenged-ledger-id) (hex->bytes (getf ev :spent-ledger-id)))
                                                     (equalp (op:field co :challenged-txid) txid)
                                                     (equalp (op:field co :challenged-anchor) anchor)))
                                           (values nil "the challenge names another spend"))
                                          ((null lapse) (values nil "the lapse block is not in our chain"))
                                          ((< lapse (+ (max (up:update-block-height cu) spend-height) w))
                                           (values nil (format nil "the challenge's window (~a blocks) has not lapsed" w)))
                                          ((and answered-fn (funcall answered-fn txid anchor reserves tier-index spend-height))
                                           (values nil "the spend is answered"))
                                          ((not answers-readable)
                                           (values nil "no verdict: the places answers go could not be read" :unknown))
                                          (t (values t nil))))))))))))))))
    (error (c) (values nil (princ-to-string c)))))

(defun latest-migration (source-history)
  "DEP-20 §8.3: the newest QuorumBegin in SOURCE-HISTORY (ascending) that migrated, and the
   DormancyNotice before it carrying the accept: (values qb-update notice-update qb-op), or NIL."
  (let ((qb nil) (notice nil))
    (dolist (u (reverse source-history))
      (let ((o (and (member (ignore-errors (op:update-type u)) '(:quorum-begin :dormancy-notice))
                    (ignore-errors (op:update-op u)))))
        (cond ((and (null qb) o (eq (op:operation-type o) :quorum-begin) (op:field o :migration-manifest))
               (setf qb u))
              ((and qb o (eq (op:operation-type o) :dormancy-notice) (op:field o :dormancy-accept))
               (setf notice u) (return)))))
    (when (and qb notice) (values qb notice (op:decode-operation (up:update-message qb))))))

(defparameter +default-service-response-blocks+ 72
  "DEP-05: the service deadline when no member of the governing quorum declared one.")

(defun governing-service-response-blocks (history at-seq)
  "The receiver's own terms at AT-SEQ: the largest service_response_blocks its members declared
   (QuorumAddMember) among the members of the QuorumBegin governing AT-SEQ; the default if none.
   Never a value carried by a proof."
  (let ((declared (make-hash-table :test #'equalp)) (members '()))
    (dolist (u history)
      (when (and (<= (up:update-seq u) at-seq)
                 (member (ignore-errors (op:update-type u)) '(:quorum-add-member :quorum-begin)))
        (let ((o (ignore-errors (op:update-op u))))
          (case (and o (op:operation-type o))
            (:quorum-add-member
             (when (op:field o :service-response-blocks)
               (setf (gethash (op:field o :quorum-member) declared) (op:field o :service-response-blocks))))
            (:quorum-begin (setf members (op:field o :quorum-members)))))))
    ;; (LOOP's MAXIMIZE over nothing is 0, not NIL: collect first, so none declared is the default.)
    (let ((vs (loop for m in members for v = (gethash m declared) when v collect v)))
      (if vs (reduce #'max vs) +default-service-response-blocks+))))

;;; DEP-10 §Depth.  A payment is credited once it is so many confirmations deep, so evidence that it
;;; was not credited must leave the operator that wait: a ledger whose terms are shorter than the depth
;;; convicted an operator that did as it must.

(defun network-deposit-depth (network)
  "Confirmations an on-chain payment needs before it is credited, and before its credit is cosigned:
   DEP-03's of a vault (6 on mainnet, 1 on regtest, 3 on every other test network)."
  (cond ((member network '("mainnet" "bitcoin" "main") :test #'string-equal) 6)
        ((string-equal network "regtest") 1)
        (t 3)))

(defun address-deposit-depth (address)
  "NETWORK-DEPOSIT-DEPTH of the network ADDRESS, a segwit address, is on."
  (flet ((on (hrp) (eql 0 (search hrp address))))
    (network-deposit-depth (cond ((on "bcrt1") "regtest") ((on "bc1") "mainnet") (t "signet")))))

(defconstant +credit-margin-blocks+ 6
  "Blocks an operator has at least to credit a payment once it is deep enough: as many as a
   cosigner's tip may lag or lead the update it signs (DEP-02).")

(defun credit-terms (terms depth)
  "DEP-06 §The payment: the blocks after its confirming block that an offer's payment must be credited
   within, on a ledger whose governing service_response_blocks is TERMS: those, but never fewer than
   the DEPTH it is credited at and +CREDIT-MARGIN-BLOCKS+."
  (max terms (+ depth +credit-margin-blocks+)))

;;; DEP-06 §The payment, §The cosigner.  An uncredited payment is the one fault whose evidence is not
;;; the accused's own signature, so whoever sends it may have made all of it up: the payment is read
;;; from our own chain, and its offer counts only when one of the accused's own quorum signed it.

(define-condition no-verdict (simple-error) ()
  (:documentation "The proof cannot be judged yet: our chain did not answer, or has not reached the
   height the evidence needs.  Never a rejection: it is judged again later."))

(defun no-chain-view (txid vout block-hash)
  "The OUTPUT-IN-BLOCK of a verifier that reads no transactions.  One that does takes (txid vout
   block-hash), internal byte order, and returns
     (values :paid height scriptPubKey sats)  that output, in that block of its best chain;
     :absent                                  the block has no such transaction or output;
     (values :no-block tip)                   the block is not on its best chain, tip height TIP;
     (values :unread why)                     its chain did not answer.
   With BLOCK-HASH NIL: that output in whichever block of its best chain holds it, or :absent when
   none does (unknown, or still unconfirmed)."
  (declare (ignore txid vout block-hash))
  (values :unread "this verifier reads no transactions"))

(defun chain-payment (output-in-block txid vout block-hash latest)
  "(values height spk sats) of the output a proof says went uncredited, or an error: NO-VERDICT while
   our chain cannot say.  A block we do not have is a verdict only once our tip is past LATEST, the
   greatest height at which the payment could have confirmed and still convict: anyone can name a
   block that never was, and such a proof must not stay undecided for good."
  (multiple-value-bind (answer a spk sats) (funcall output-in-block txid vout block-hash)
    (ecase answer
      (:paid (values a spk sats))
      (:absent (error "~a:~a is not in the block the proof names" (bytes->hex txid) vout))
      (:no-block (if (>= a latest)
                     (error "confirmed_at_block_hash not in the verifier's chain")
                     (error 'no-verdict :format-control "block ~a is not on our chain, whose tip is ~a"
                                        :format-arguments (list (bytes->hex block-hash) a))))
      (:unread (error 'no-verdict :format-control "~a:~a was not read: ~a" :format-arguments (list (bytes->hex txid) vout a))))))

(defun offer-address-spk (address)
  "The scriptPubKey of an offer's funding_address: a segwit address, as DEP-10 writes one."
  (or (and (stringp address) (notany #'upper-case-p address)
           (some (lambda (p) (and (> (length address) (length p)) (string= p (subseq address 0 (length p))))) '("bc1" "tb1" "bcrt1"))
           (ignore-errors (lg:segwit-address-spk address)))
      (error "funding_address is not a segwit address")))

(defun cosigners-of-operator (history seq &optional height)
  "Who can have cosigned an offer or invoice of the ledger's operator, from HISTORY, the ledger's own
   chain: (values operator members), the operator at SEQ, and every member of a quorum in force while
   it has operated the ledger, up to SEQ: the one it inherited with a DisputeAcquire, and each it
   began, at a signed height at or below HEIGHT when given.  A quorum since replaced counts: an offer
   outlives the quorum that cosigned it."
  (let ((operator nil) (quorum '()) (seats '()))
    (dolist (u (sort (remove-if (lambda (u) (> (up:update-seq u) seq)) (copy-list history)) #'< :key #'up:update-seq))
      (when (null operator)
        (unless (zerop (up:update-seq u))
          (error 'no-verdict :format-control "the ledger's chain is not held from its start" :format-arguments '()))
        (setf operator (up:update-operator-id u)))
      (case (ignore-errors (op:update-type u))
        (:quorum-begin
         (setf quorum (op:field (op:update-op u) :quorum-members))
         (when (or (null height) (<= (up:update-block-height u) height)) (setf seats (append quorum seats))))
        (:dispute-acquire
         (setf operator (op:field (op:update-op u) :new-custodian) seats quorum))))
    (values operator seats)))

(defun check-cosigner (history proof cosigner33 pu &optional height)
  "The offer or invoice is the accused's debt on this ledger and one of its quorum vouched for it: the
   accused operated the ledger at PU, which it signed, and COSIGNER33 is one of COSIGNERS-OF-OPERATOR."
  ;; The digest holds the id as text, so only the one spelling of it counts.
  (unless (equal (getf proof :ledger-id) (bytes->hex (up:update-ledger-id pu))) (error "the proof names another ledger"))
  (multiple-value-bind (operator seats) (cosigners-of-operator history (up:update-seq pu) height)
    (unless (and operator (same-x-p (ignore-errors (hex->bytes (getf proof :accused))) operator) (same-x-p (up:update-operator-id pu) operator))
      (error "the accused did not operate the ledger at proof_sequence"))
    (unless (member cosigner33 seats :test #'equalp)
      (error "the cosigner was in no quorum of the accused's on this ledger then"))))

(defun credits-txid-p (credit txid)
  "An OnchainCredit's txid CREDIT names TXID (internal byte order).  deposits-rust before 2026-12
   recorded the txid as it is displayed, so a credit counts in either order: whoever credited the
   payment owes nothing for it."
  (or (equalp credit txid) (equalp credit (reverse txid))))

(defun uncredited-migration-proof (source-history receiver-history confirmed-block-hash confirmed-height)
  "DEP-20 §8.3 producer: an UncreditedOnchainPayment (migration evidence) against the receiver of
   SOURCE-HISTORY's latest migration, if RECEIVER-HISTORY (ascending) has an update signed its own
   service_response_blocks or more after CONFIRMED-HEIGHT (the rotation's block) while some
   migrated entry is uncredited.  NIL otherwise."
  (multiple-value-bind (qu nu qb) (latest-migration source-history)
    (when qu
      (let* ((notice (op:decode-operation (up:update-message nu)))
             (au (up:decode-update (op:field notice :dormancy-accept)))
             (srb (governing-service-response-blocks receiver-history (up:update-seq au)))
             (txid (op:field qb :new-outpoint-txid)) (vout (op:field qb :migration-vout))
             (pu (car (last (remove-if (lambda (u) (< (up:update-block-height u) (+ confirmed-height srb)))
                                       receiver-history)))))
        (when (and pu (not (migration-credited-p qb receiver-history (up:update-seq pu) txid vout)))
          (list :type :uncredited-onchain-payment
                :accused (bytes->hex (up:update-operator-id au)) :ledger-id (bytes->hex (up:update-ledger-id au))
                :evidence (list :source-notice-update (bytes->hex (up:encode-update nu))
                                :source-qb-update (bytes->hex (up:encode-update qu))
                                :proof-update (bytes->hex (up:encode-update pu))
                                :confirmed-at-block-hash confirmed-block-hash)))))))

(defun migration-vault-spk (qu qb)
  "The script of the vault QB declares with the signer of its update QU as operator, or NIL."
  (ignore-errors
   (rs:reserves-spk (rs:build-reserves :operator (up:update-operator-id qu) :members (op:field qb :quorum-members)
                                       :ledger-hash (op:field qb :ledger-hash) :quorum-expiry (op:field qb :quorum-expiry)
                                       :ruleset (or (op:field qb :protocol-version) "cltv-offset-v2")))))

(defun migration-fault (accept source notice qu qb output-in-block &key block-hash (latest most-positive-fixnum))
  "DEP-06 §Migration evidence, the one rule of who builds, cosigns or judges what rests on a source's
   NOTICE and QuorumBegin (update QU, operation QB), already bound to one another (LG:MIGRATION-EVIDENCE):
   why they are no migration that paid ACCEPT (a plist :hash :spk :total :expires :source), or NIL and the
   height it confirmed at.  SOURCE is the id of the ledger they are on.  Anyone can sign such a pair on a
   ledger of its own, so nothing in it counts but what the accept and the chain bear out:
     - the source is the one the accept names, the notice's manifest the one it hashes, the migrated
       entries are of that manifest, each deposit once, within the accepted total, before it expired;
     - the output pays the accept's address exactly the entries and the premium;
     - the same transaction pays the vault QB declares under its signer's own key: without it a real
       migration's output could be signed for again, by anyone, with other amounts.
   Signals NO-VERDICT while our chain cannot say."
  (let ((offered (op:field notice :migration-manifest)) (entries (op:field qb :migration-manifest))
        (premium (or (op:field notice :premium) 0)) (spk (migration-vault-spk qu qb)))
    (cond
      ((not (and entries (op:field qb :migration-vout))) "the source's QuorumBegin migrates nothing")
      ((and (getf accept :source) (not (equalp (getf accept :source) source))) "the updates are not of the source ledger the accept names")
      ((not (and offered (equalp (op:field notice :manifest-hash) (getf accept :hash))
                 (equalp (sha256 (op:encode-manifest offered)) (getf accept :hash))))
       "the notice does not carry the manifest the accept is for")
      ((notevery (lambda (m) (find-if (lambda (o) (and (equalp (getf o :deposit-id) (getf m :deposit-id)) (equal (getf o :descriptor) (getf m :descriptor)))) offered))
                 entries)
       "the QuorumBegin migrates deposits the accepted manifest does not list")
      ((loop for (a b) on entries thereis (and b (not (bytes< (getf a :deposit-id) (getf b :deposit-id))))) "the migrated deposits are not in ascending order")
      ((> (+ (reduce #'+ entries :key (lambda (m) (getf m :amount))) premium) (getf accept :total)) "the migration exceeds the accepted total")
      ((>= (up:update-block-height qu) (getf accept :expires)) "the accept had expired when the source rotated")
      ((null spk) "the QuorumBegin declares no vault")
      (t
       (flet ((paid (vout)
                (if block-hash
                    (chain-payment output-in-block (op:field qb :new-outpoint-txid) vout block-hash latest)
                    (multiple-value-bind (answer a spk sats) (funcall output-in-block (op:field qb :new-outpoint-txid) vout nil)
                      (ecase answer
                        (:paid (values a spk sats))
                        ((:absent :no-block) nil)
                        (:unread (error 'no-verdict :format-control "the migration output ~a:~a was not read: ~a"
                                                    :format-arguments (list (bytes->hex (op:field qb :new-outpoint-txid)) vout a))))))))
         (multiple-value-bind (height to sats) (paid (op:field qb :migration-vout))
           (let ((due (floor (+ (reduce #'+ entries :key (lambda (m) (getf m :amount))) premium) 1000)))
             (cond
               ((null height) "the migration output is not confirmed")
               ((not (equalp to (getf accept :spk))) "the rotation's migration output does not pay the accept's exit_address")
               ((/= sats due) (format nil "the rotation's migration output is ~a sats, not the ~a of its entries and premium" sats due))
               ((not (equalp (nth-value 1 (paid (op:field qb :new-outpoint-vout))) spk))
                "the transaction does not pay the vault the source's QuorumBegin declares")
               (t (values nil height))))))))))

(defun migration-credited-p (qb history upto-seq txid vout)
  "HISTORY resolves the migration QB records with a MigrationCredit (DEP-20 §8.3) naming a source
   QuorumBegin of the same rotation (TXID) and migration_vout (VOUT) at or before UPTO-SEQ; the
   fold credits exactly QB's migrated entries."
  (declare (ignore qb))
  (some (lambda (u)
          (and (<= (up:update-seq u) upto-seq)
               (let ((o (ignore-errors (op:decode-operation (up:update-message u)))))
                 (and o (eq (op:operation-type o) :migration-credit)
                      (let ((sq (ignore-errors (op:decode-operation (up:update-message (up:decode-update (op:field o :source-qb-update)))))))
                        (and sq (equalp (op:field sq :new-outpoint-txid) txid) (eql (op:field sq :migration-vout) vout)))))))
        history))

(defparameter *max-source-chain* 10000 "The most updates of a source ledger's chain a proof may carry.")

(defun carried-source-chain (proof)
  "The source ledger's updates PROOF carries beside its evidence (DEP-06 §Migration evidence), or NIL."
  (let ((c (e proof :source-chain)))
    (and (typep c 'sequence) (not (stringp c)) (<= (length c) *max-source-chain*)
         (map 'list (lambda (h) (up:decode-update (hex->bytes h))) c))))

;; A relay takes events up to 70 kB; a proof it refuses convicts nobody.
(defparameter *carried-chain-hex* 40000 "The most hex of a source ledger's chain a proof we make carries.")
(defun with-source-chain (proof chain)
  "Migration PROOF with CHAIN, its source ledger's updates, beside it, for judges whose relays withhold
   that ledger; PROOF itself when they are too long."
  (let ((hexes (map 'vector (lambda (u) (bytes->hex (up:encode-update u))) chain)))
    (if (> (reduce #'+ hexes :key #'length) *carried-chain-hex*) proof
        (list* :evidence (append (getf proof :evidence) (list :source-chain hexes)) (loop for (k v) on proof by #'cddr unless (eq k :evidence) append (list k v))))))

(defun on-source-chain (chains updates)
  ":ON when one of CHAINS (each a ledger's verified chain, ascending) holds every one of UPDATES, :OFF when
   one reaches past them and holds another in the place of one, :UNKNOWN while none reaches that far."
  (flet ((at (chain u) (find (up:update-seq u) chain :key #'up:update-seq)))
    (cond ((some (lambda (c) (every (lambda (u) (let ((o (at c u))) (and o (equalp (up:chain-hash o) (up:chain-hash u))))) updates)) chains) :on)
          ((some (lambda (c) (every (lambda (u) (at c u)) updates)) chains) :off)
          (t :unknown))))

(defun no-source-chain (id carried)
  "The SOURCE-CHAINS of a verifier that reads no other ledger.  One that does takes the source ledger's id
   (32 bytes) and the updates the proof carried of it, and returns the chains those and its own reading
   prove (DEP-02 §A reader without a replica)."
  (declare (ignore id carried))
  '())

(defun accept-plist (o)
  "What a ledger keeps of the DormancyAccept O."
  (list :hash (op:field o :manifest-hash) :spk (op:field o :exit-address) :total (op:field o :accepted-total)
        :expires (op:field o :expires-at-height) :source (op:field o :source-ledger-id)))

(defun migration-proof-p (proof)
  (and (eq (getf proof :type) :uncredited-onchain-payment) (stringp (e proof :source-qb-update)) (plusp (length (e proof :source-qb-update))) t))

(defun lapsed-spend-p (proof)
  "Whether PROOF is a vault spend's in its lapsed form."
  (and (eq (getf proof :type) :unauthorized-vault-spend) (e proof :challenge-update) t))

(defun rests-on-silence (proof)
  "What PROOF says its accused left unanswered, when only its accuser says that they were asked: the challenged
   spend (\"SPENT-ID:TXID\"), or the fraud a member did not dispute (\"KEY:PROOF-HASH\").  Else NIL."
  (cond ((lapsed-spend-p proof)
         (format nil "~(~a~):~a" (e proof :spent-ledger-id) (bytes->hex (btx:tx-txid (btx:parse-tx (bw:make-reader (hex->bytes (e proof :spend-tx-hex))))))))
        ((and (eq (getf proof :type) :dispute-dereliction) (e proof :original-proof))
         (let ((a (getf proof :accused)))          ; the party and the fault, whatever form their keys are named in
           (format nil "~(~a~):~a" (subseq a (max 0 (- (length a) 64))) (bytes->hex (same-fault-key (e proof :original-proof))))))))

(defun answer-window (proof history)
  "The blocks whoever judges PROOF leaves the accused, whose HISTORY this is, to answer it, from when it
   could first judge it: for migration evidence the accused's own service_response_blocks at the accept."
  (if (migration-proof-p proof)
      (governing-service-response-blocks
       history (up:update-seq (up:decode-update (op:field (op:update-op (up:decode-update (hex->bytes (e proof :source-notice-update)))) :dormancy-accept))))
      0))

(defun verify-uncredited-migration (proof history output-in-block &optional (source-chains #'no-source-chain))
  "DEP-20 §8.3: the accused (receiver) has a DormancyAccept on its ledger, which the source's notice
   carries; the source's QuorumBegin consumed that notice and migrated entries of the accepted manifest to
   the accused, as our own chain bears out (MIGRATION-FAULT); both are on the source ledger's verified
   chain (SOURCE-CHAINS, the proof carrying what it likes of it), which is the one the accept names; and the
   accused signed PROOF-UPDATE (carried, in its history) at least its own service_response_blocks after the
   payment (its governing terms at the accept, never a carried value), and has recorded no MigrationCredit
   of it, then or since (*ANSWERS-THROUGH*).
   HISTORY is the accused's; (values ok reason), third value :UNKNOWN when it cannot be judged yet."
  (handler-case
      (let* ((nu (up:decode-update (hex->bytes (e proof :source-notice-update))))
             (pu (up:decode-update (hex->bytes (e proof :proof-update))))
             (id (hex->bytes (getf proof :ledger-id))) (accused (hex->bytes (getf proof :accused)))
             (ours (lambda (u) (let ((o (find (up:update-seq u) history :key #'up:update-seq))) (and o (equalp (up:chain-hash o) (up:chain-hash u)))))))
        (multiple-value-bind (notice qb qu to-us) (lg:migration-evidence id (up:encode-update nu) (hex->bytes (e proof :source-qb-update)))
          (let* ((au (up:decode-update (op:field notice :dormancy-accept)))
                 (accept (op:decode-operation (up:update-message au)))
                 (ph (up:update-block-height pu))       ; DEP-02: dated by its signed height
                 (srb (governing-service-response-blocks history (up:update-seq au))))
            (cond
              ((not (and (eq (op:operation-type accept) :dormancy-accept) (up:verify-operator-signature au) (same-x-p (up:update-operator-id au) accused)))
               (values nil "the notice carries no DormancyAccept of the accused's"))
              ((not (funcall ours au)) (values nil "the accept is not in the accused's history"))
              ;; docs/RULINGS.md 15: any ledger could stand for its source
              ((null (op:field accept :source-ledger-id)) (values nil "the accept names no source ledger: it is evidence against nobody"))
              ((not to-us) (values nil "the source QuorumBegin migrates nothing to the accused"))
              ((not (and (up:verify-operator-signature pu) (same-x-p (up:update-operator-id pu) accused) (equalp (up:update-ledger-id pu) id)))
               (values nil "the proof update is not the accused's signed update on its ledger"))
              ((not (funcall ours pu)) (values nil "the proof update is not in the accused's history"))
              ((migration-credited-p qb history (max (up:update-seq pu) (or *answers-through* most-positive-fixnum)) (op:field qb :new-outpoint-txid) (op:field qb :migration-vout))
               (values nil "every migrated deposit was credited: not fraud"))
              (t
               (multiple-value-bind (fault confirmed)
                   (migration-fault (accept-plist accept) (up:update-ledger-id nu) notice qu qb output-in-block
                                    :block-hash (e proof :confirmed-at-block-hash) :latest (max 0 (- ph srb)))
                 (cond
                   (fault (values nil fault))
                   ((< (- ph confirmed) srb)
                    (values nil (format nil "the proof update is fewer than ~a blocks (the accused's terms) after the migration confirmed" srb)))
                   (t (ecase (on-source-chain (funcall source-chains (up:update-ledger-id nu) (carried-source-chain proof)) (list nu qu))
                        (:on (values t nil))
                        (:off (values nil "the notice and QuorumBegin are not on the source ledger's chain"))
                        (:unknown (error 'no-verdict :format-control "the source ledger ~a's chain is not read as far as seq ~a"
                                                     :format-arguments (list (bytes->hex (up:update-ledger-id nu)) (up:update-seq qu))))))))))))) 
    (no-verdict (c) (values nil (format nil "no verdict yet: ~a" c) :unknown))
    (error (c) (values nil (princ-to-string c)))))

(defun offer-deposit-id (proof)
  "The offer evidence's deposit id as bytes (JSON may give hex text or bytes)."
  (let ((d (e proof :deposit-id))) (if (stringp d) (hex->bytes d) d)))

(defparameter *recorded-unsigned-offers* '("f35c645c52cba39a13138a11ed2dc6abe19d66773a782a9a7bac8ab1ea6db31b"
    "af828903ae5003480cfd083ab7db87acbdd76de8691b0dfb5de97c120ca0511c"
    "1ec5fdb192c75fb3f280ae9f84587af028ba3cd49d4052de7a38d8d42e274501"
    "caeb8e6e19f59f3e29060b17f521af67db9f8916b16d89c81459d196edd60e8e"
    "94d1cf865af4ca20acc618f6890a9da574c24e3d4503d135b3ab5e76eed43d1a"
    "626476dcebadf9294a441d72fb4190b5ad0cd95d23713968c157feaebd31bb9f"
    "577cee55219b89f14d03f9509c09fc5aff6c9ad0f47009997b4ecf7c743b47cf"
    "39f6b27957b3964021e156ecf91380f2aa31e9ec15d5ae89c7ffb0bf2de48229"
    "e2b04bdd8990b571fc66208be2e86a1beca06ed0157dbb033b3ddf1bcbbff5b5"
    "6f7769b49abf28c9aeb6175b455af11c3d1f17bbd90ea530f3c6fbee4e409104")
  "DEP-06 §Recorded offers: the cosign digests of the offers that convicted an operator before operators
   signed their offers (regtest, 2026-12).  Their disputes, confiscations and residue are history and are
   judged as they were; no other unsigned offer is evidence.  Vector: recorded_offers.json.")

(defun check-offer-signatures (proof &key on-record)
  "The offer PROOF's evidence carries is the accused operator's, by its signature, and the stated
   cosigner's, by its own, over one set of terms (DEP-10).  Signals otherwise.  Returns the least the
   operator signed to credit, in sats.  An unsigned offer passes only when it is one of
   *RECORDED-UNSIGNED-OFFERS*, or ON-RECORD: where a record is read, not judged."
  (let* ((operator (hex->bytes (e proof :accused-operator-pubkey))) (signature (e proof :operator-signature))
         (offer-id (hex->bytes (e proof :offer-id))) (deposit (offer-deposit-id proof)) (hash (hex->bytes (e proof :cosigner-ledger-hash)))
         (sane (or (and (= (length operator) 33) (= (length offer-id) 32) (= (length deposit) 16) (= (length hash) 32)
                        (typep (e proof :deadline-block) '(unsigned-byte 32))
                        (every (lambda (k) (typep (e proof k) (if signature '(unsigned-byte 64) '(or null (unsigned-byte 64))))) '(:min-sats :max-sats))
                        (typep signature '(or null string)))
                   (error "malformed offer")))
         (legacy (and sane (null signature)
                      (lg:offer-cosign-digest (getf proof :ledger-id) offer-id deposit operator (e proof :funding-address)
                                              (e proof :deadline-block) hash)))
         (digest (or legacy
                     (let ((terms (lg:offer-digest (getf proof :ledger-id) offer-id deposit (e proof :funding-address) (e proof :deadline-block)
                                                   (e proof :min-sats) (e proof :max-sats)))
                           (signature (hex->bytes signature)))
                       (unless (and (= (length signature) 64) (schnorr:schnorr-verify (up:x-only operator) terms signature))
                         (error "the operator's signature on the offer does not verify"))
                       (lg:signed-offer-cosign-digest terms operator signature hash)))))
    (unless (schnorr:schnorr-verify (up:x-only (hex->bytes (e proof :cosigner-pubkey))) digest (hex->bytes (e proof :cosign-signature)))
      (error "offer cosignature does not verify"))
    (when (and legacy (not on-record) (not (member (bytes->hex legacy) *recorded-unsigned-offers* :test #'string=)))
      (error "the operator did not sign the offer"))
    (if legacy 0 (e proof :min-sats))))

(defun verify-uncredited-onchain (proof history output-in-block)
  "DEP-06 offer evidence (mirrors the reference's judge_uncredited_onchain): (values sats nil), the
   payment as our chain holds it, or (values nil reason), third value :UNKNOWN when our chain cannot
   say yet.  The accused signed the offer and a member of a quorum it had by the time of the payment
   cosigned it (CHECK-OFFER-SIGNATURES); its descriptor hashes to its deposit_id; the output TXID:VOUT
   is in the named block of our chain, pays the offer's address the stated amount, no less than the
   offer's minimum, and confirmed by the offer's deadline; the accused
   signed PROOF-SEQUENCE at least CREDIT-TERMS blocks later (the ledger's governing
   service_response_blocks, or the depth a payment is credited at and a margin where that is more; the
   carried required_confirmations is ignored, or a forger lowers it to frame an honest operator); and
   no OnchainCredit of the payment at or before it.  HISTORY is the ledger's own chain
   from sequence 0."
  (handler-case
      (let* ((deposit (offer-deposit-id proof))
             (txid (hex->bytes (e proof :txid))) (vout (e proof :vout))
             (cosigner (hex->bytes (e proof :cosigner-pubkey)))
             (spk (offer-address-spk (e proof :funding-address)))
             (block-hash (let ((b (e proof :confirmed-at-block-hash))) (if (stringp b) (hex->bytes b) b)))
             (seq (e proof :proof-sequence)) (least (check-offer-signatures proof))
             (pu (find seq history :key #'up:update-seq)))
        (unless (same-x-p (ignore-errors (hex->bytes (getf proof :accused))) (ignore-errors (hex->bytes (e proof :accused-operator-pubkey)))) (error "the offer is not the accused's"))
        (unless (and (stringp (e proof :descriptor)) (equalp (op:deposit-id (e proof :descriptor)) deposit))
          (error "descriptor does not hash to the offer's deposit_id"))
        (unless (and (= (length txid) 32) (= (length block-hash) 32)) (error "txid and block hash are 32 bytes"))
        (unless pu (error "proof_sequence not in the accused's history"))
        ;; who cosigned, before anything is asked of the chain
        (check-cosigner history proof cosigner pu)
        (when (onchain-credited-p history seq txid vout) (error "the payment was credited: not fraud"))
        (let ((ph (up:update-block-height pu))       ; DEP-02: dated by its signed height
              (srb (credit-terms (governing-service-response-blocks history seq) (address-deposit-depth (e proof :funding-address)))))
          (multiple-value-bind (confirmed paid-spk sats) (chain-payment output-in-block txid vout block-hash (max 0 (- ph srb)))
            (unless (equalp paid-spk spk) (error "the payment does not pay the offer's address"))
            (unless (eql sats (e proof :amount-sats)) (error "the payment is ~a sats, not the ~a the proof states" sats (e proof :amount-sats)))
            (when (< sats least) (error "the payment is ~a sats, below the offer's minimum ~a" sats least))
            (when (> confirmed (e proof :deadline-block))
              (error "the payment confirmed at ~a, after the offer's deadline ~a" confirmed (e proof :deadline-block)))
            (when (< (- ph confirmed) srb)
              (error "the proof update is fewer than ~a blocks (what the ledger has to credit it in) after the payment confirmed" srb))
            ;; seated by the time of the payment: no offer precedes its signer
            (check-cosigner history proof cosigner pu confirmed)
            (values sats nil))))
    (no-verdict (c) (values nil (format nil "no verdict yet: ~a" c) :unknown))
    (error (c) (values nil (princ-to-string c)))))

(defun verify-uncredited-lightning (proof history)
  "DEP-06 type 2's own evidence (mirrors the reference's verify_uncredited_lightning): the preimage
   hashes to the payment hash; a member of a quorum the accused had on the ledger cosigned the
   invoice (anyone can make a preimage, its hash, and a key to sign with); the accused signed
   PROOF-SEQUENCE; and no credit of the payment at or before it.  Entering a dispute on one also
   needs its embedding, which we verify nowhere and so decline (HANDLE-OPERATOR-FRAUD); grounds
   carried by a DisputeEnter are this evidence alone (DEP-03 §Grounded arms)."
  (handler-case
      (let* ((hash (hex->bytes (e proof :payment-hash))) (cosigner (hex->bytes (e proof :cosigner-pubkey)))
             (seq (e proof :proof-sequence)) (pu (find seq history :key #'up:update-seq)))
        (unless (equalp (sha256 (hex->bytes (e proof :preimage))) hash) (error "the preimage does not hash to the payment hash"))
        (unless (schnorr:schnorr-verify (up:x-only cosigner)
                                        (cl-deposits.lightning::invoice-cosign-message (getf proof :ledger-id) hash (offer-deposit-id proof) (e proof :amount-msat)
                                                               (hex->bytes (e proof :cosigner-ledger-hash)))
                                        (hex->bytes (e proof :cosign-signature)))
          (error "invoice cosignature does not verify"))
        (unless pu (error "proof_sequence not in the accused's history"))
        (check-cosigner history proof cosigner pu)
        (labels ((hit (o) (case (op:operation-type o)
                            (:invoice-credit (equalp (op:field o :payment-hash) hash))
                            (:invoice-fulfill (equalp (sha256 (op:field o :preimage)) hash))
                            (:batch (some #'hit (op:batch-operations o))))))
          (when (some (lambda (u) (and (<= (up:update-seq u) seq)
                                       (let ((o (ignore-errors (op:decode-operation (up:update-message u))))) (and o (hit o)))))
                      history)
            (error "the payment was credited: not fraud")))
        (values t nil))
    (no-verdict (c) (values nil (format nil "no verdict yet: ~a" c) :unknown))
    (error (c) (values nil (princ-to-string c)))))

(defun onchain-credited-p (history upto-seq txid vout &optional (after-seq -1) (least 0))
  "An OnchainCredit of TXID:VOUT, of LEAST msats or more, in HISTORY after AFTER-SEQ, at or before UPTO-SEQ."
  (some (lambda (u)
          (and (< after-seq (up:update-seq u) (1+ upto-seq))
               (let ((o (ignore-errors (op:decode-operation (up:update-message u)))))
                 (labels ((hit (o) (case (op:operation-type o)
                                     (:onchain-credit (and (credits-txid-p (op:field o :txid) txid) (eql (op:field o :vout) vout)
                                                          (>= (op:field o :amount) least)))
                                     (:batch (some #'hit (op:batch-operations o))))))
                   (and o (hit o))))))
        history))

(defun make-uncredited-offer-proof (ledger-id-hex offer descriptor txid vout amount-sats confirmed-block-hash
                                    required-confirmations proof-update)
  "DEP-06 offer evidence (a wallet's): OFFER is the cosigned offer as the operator returned it
   (JSON object: offer_id, deposit_id, operator_id, funding_address, deadline_block, min_sats,
   max_sats, operator_signature, cosigner_pubkey, cosigner_ledger_hash, cosign_signature); PROOF-UPDATE the operator's update
   past the payment's confirmations that does not credit it."
  (list :type :uncredited-onchain-payment :accused (w:jget offer "operator_id") :ledger-id ledger-id-hex
        :evidence (append
                   (list :offer-id (w:jget offer "offer_id") :deposit-id (w:jget offer "deposit_id") :descriptor descriptor
                        :funding-address (w:jget offer "funding_address") :accused-operator-pubkey (w:jget offer "operator_id")
                        :deadline-block (w:jget offer "deadline_block")
                        :cosigner-pubkey (w:jget offer "cosigner_pubkey")
                        :cosigner-ledger-hash (w:jget offer "cosigner_ledger_hash") :cosign-signature (w:jget offer "cosign_signature")
                        :txid (bytes->hex txid) :vout vout :amount-sats amount-sats
                        :confirmed-at-block-hash confirmed-block-hash :required-confirmations required-confirmations
                        :proof-sequence (up:update-seq proof-update))
                   (when (w:jget offer "operator_signature")
                     (list :min-sats (w:jget offer "min_sats") :max-sats (w:jget offer "max_sats")
                           :operator-signature (w:jget offer "operator_signature"))))))

(defun payment-entry (proof &optional (sats (e proof :amount-sats)))
  "The owed entry of an offer-evidence proof: (:deposit-id :amount msat :descriptor).  SATS is the
   payment as our chain holds it (VERIFY-UNCREDITED-ONCHAIN), whatever the evidence says."
  (list :deposit-id (offer-deposit-id proof) :amount (* 1000 sats) :descriptor (e proof :descriptor)
        :fees (op:make-fees)))

(defun check-uncredited-record (ledger bytes)
  "DEP-06 ObligationRecord (payment form), self-contained: offer evidence against LEDGER, its
   descriptor hashing to its deposit_id, signed by the operator it names and by a member of LEDGER's
   quorum.  One that carries no operator's signature is read, as recorded forks hold some, and adds
   nothing: what is owed is judged by VERIFY-UNCREDITED-ONCHAIN."
  (let ((proof (json->proof (w:parse-json (bytes->ascii bytes)))))
    (unless (and (eq (getf proof :type) :uncredited-onchain-payment) (not (e proof :source-qb-update)) (e proof :offer-id))
      (error "not an UncreditedOnchainPayment with offer evidence"))
    (unless (equal (getf proof :ledger-id) (bytes->hex (lg:ledger-id ledger))) (error "the proof is against another ledger"))
    (let ((deposit (offer-deposit-id proof)) (cosigner (hex->bytes (e proof :cosigner-pubkey))))
      (unless (and (stringp (e proof :descriptor)) (equalp (op:deposit-id (e proof :descriptor)) deposit))
        (error "descriptor does not hash to the offer's deposit_id"))
      ;; on a fork (the only place it is recorded) the quorum is the one at the fork point
      (unless (member cosigner (or (lg:ledger-quorum-at-fork ledger) (lg:ledger-quorum-members ledger))
                      :key #'lg:member-pubkey :test #'equalp)
        (error "the offer's cosigner is not a member of the ledger's quorum"))
      (check-offer-signatures proof :on-record t))
    proof))

(setf lg:*uncredited-proof-checker* #'check-uncredited-record)

(defun unpaid-in-tx (entries tx)
  "DEP-06: the ENTRIES no output of TX pays (the splice-out rule's script and value)."
  (let ((outs (mapcar (lambda (o) (cons (btx:txout-script o) (btx:txout-value o))) (btx:tx-outputs tx))))
    (remove-if (lambda (e) (multiple-value-bind (spk sats) (lg:owed-spk-sats e)
                             (and spk (find-if (lambda (o) (and (equalp (car o) spk) (= (cdr o) sats))) outs))))
               entries)))

(defun residue-credited-p (history after-seq upto-seq txid vout)
  "A MigrationCredit after AFTER-SEQ, at or before UPTO-SEQ, resolving the migration TXID:VOUT."
  (some (lambda (u)
          (and (< after-seq (up:update-seq u) (1+ upto-seq))
               (let ((o (ignore-errors (op:decode-operation (up:update-message u)))))
                 (and o (eq (op:operation-type o) :migration-credit)
                      (let ((sq (ignore-errors (op:decode-operation (up:update-message (up:decode-update (op:field o :source-qb-update)))))))
                        (and sq (equalp (op:field sq :new-outpoint-txid) txid) (eql (op:field sq :migration-vout) vout)))))))
        history))

(defun obligation-context (history acquire-update notice-hex qb-hex)
  "A migration's UnhonouredObligation context: the ledger before the acquire and the source
   evidence checked against it.  (values notice qb qu prefix-ledger prefix) or an error."
  (let* ((prefix (remove-if-not (lambda (u) (< (up:update-seq u) (up:update-seq acquire-update))) history))
         (l (lg:replay prefix))
         (a (or (lg:ledger-dormancy-accept l) (error "no accept before the custody change"))))
    (multiple-value-bind (notice qb qu to-us) (lg:migration-evidence l (hex->bytes notice-hex) (hex->bytes qb-hex))
      (unless (and to-us (equalp (op:field notice :manifest-hash) (getf a :hash)) (not (getf a :resolved))
                   (< (up:update-block-height qu) (getf a :expires)))
        (error "the migration was not dangling at the custody change"))
      (values notice qb qu l prefix))))

(defun migration-dangled-p (qb confiscation-tx)
  "A migration is owed at a custody change only if the confiscation swept its output (DEP-06 \"the
   dangling set\"), which is also what proves there was one: the source's signature alone would let
   it bill the new operator for a rotation it never made."
  (some (lambda (in) (and (equalp (btx:txin-prev-hash in) (op:field qb :new-outpoint-txid))
                          (eql (btx:txin-prev-index in) (op:field qb :migration-vout))))
        (btx:tx-inputs confiscation-tx)))

(defun obligation-owed (history acquire-update evidence confiscation-tx output-in-block)
  "The owed obligation EVIDENCE (a plist: :source-notice-update/:source-qb-update hex, or
   :uncredited-proof JSON text) names: (values entries credited-p prefix), CREDITED-P a function
   (pu-seq) true when the new operator credited it, whole, after the acquire, at or before PU-SEQ.  With
   OUTPUT-IN-BLOCK a payment proof is verified against the history before the acquire."
  (let ((prefix (remove-if-not (lambda (u) (< (up:update-seq u) (up:update-seq acquire-update))) history))
        (aseq (up:update-seq acquire-update)))
    (if (getf evidence :uncredited-proof)
        (let* ((proof (json->proof (w:parse-json (getf evidence :uncredited-proof))))
               (txid (hex->bytes (e proof :txid))) (vout (e proof :vout)) (sats (e proof :amount-sats)))
          (unless (and (eq (getf proof :type) :uncredited-onchain-payment) (e proof :offer-id)
                       (string-equal (getf proof :ledger-id) (bytes->hex (up:update-ledger-id acquire-update))))
            (error "not offer evidence against this ledger"))
          (when output-in-block
            (multiple-value-bind (paid why unknown) (verify-uncredited-onchain proof prefix output-in-block)
              (cond (unknown (error 'no-verdict :format-control "the payment proof: ~a" :format-arguments (list why)))
                    ((not paid) (error "the payment proof does not verify before the custody change: ~a" why)))
              (setf sats paid)))
          (values (list (payment-entry proof sats))
                  ;; whole: the winner's reserves were held to it, so it has no want of room to plead, as an
                  ;; operator paid more than it offered has (DEP-10 §Completion)
                  (lambda (pu-seq) (onchain-credited-p history pu-seq txid vout aseq (* 1000 sats)))
                  prefix))
        (multiple-value-bind (notice qb qu l) (obligation-context history acquire-update (getf evidence :source-notice-update)
                                                                  (getf evidence :source-qb-update))
          (unless (migration-dangled-p qb confiscation-tx)
            (error "the confiscation did not sweep the migration output: it was not owed"))
          ;; the producer's own pass (no OUTPUT-IN-BLOCK) reads no chain: what it makes is verified before it goes out
          (when output-in-block
            (let ((fault (migration-fault (lg:ledger-dormancy-accept l) (up:update-ledger-id qu) notice qu qb output-in-block)))
              (when fault (error "the confiscation did not sweep it as a migration: ~a" fault))))
          (values (op:field qb :migration-manifest)
                  (lambda (pu-seq) (residue-credited-p history aseq pu-seq (op:field qb :new-outpoint-txid) (op:field qb :migration-vout)))
                  prefix)))))

(defun residue-due (acquire-height service-response-blocks quorum-begin-height)
  "DEP-06 §Residue: the block a new operator's residue is due at.  Nothing is credited before its
   QuorumBegin, so one whose quorum took most of the time keeps half of it from there.  Vector:
   winner_residue.json, `due`."
  (max (+ acquire-height service-response-blocks) (+ quorum-begin-height (ceiling service-response-blocks 2))))

(defun acquirer-quorum-begin (history aseq)
  "The first QuorumBegin in HISTORY after the DisputeAcquire at ASEQ, or NIL."
  (let ((best nil))
    (dolist (u history best)
      (when (and (> (up:update-seq u) aseq) (or (null best) (< (up:update-seq u) (up:update-seq best)))
                 (eq (ignore-errors (op:update-type u)) :quorum-begin))
        (setf best u)))))

(defun custody-vault-seq (history aseq)
  "The sequence of the QuorumBegin in HISTORY whose vault was confiscated before the DisputeAcquire at
   ASEQ: the last one below it; -1 with none."
  (or (loop for u in history when (and (< (up:update-seq u) aseq) (eq (ignore-errors (op:update-type u)) :quorum-begin))
            maximize (up:update-seq u))
      -1))

(defun uncredited-proofs-of (updates)
  (loop for u in updates
        for o = (and (eq (ignore-errors (op:update-type u)) :obligation-record) (op:update-op u))
        when (and o (op:field o :uncredited-proof)) collect (bytes->ascii (op:field o :uncredited-proof))))

(defun recorded-payments (history aseq)
  "The uncredited_proofs (JSON texts) the custodian's own chain has on record for the custody change
   at ASEQ: its ObligationRecords since the QuorumBegin whose vault was confiscated."
  (let ((q (custody-vault-seq history aseq)))
    (uncredited-proofs-of (remove-if-not (lambda (u) (< q (up:update-seq u) aseq)) history))))

(defun members-updates (updates vault-qb)
  "Those of UPDATES by a member of the quorum VAULT-QB (the QuorumBegin update of the confiscated vault) seated."
  (let ((members (and vault-qb (op:field (op:update-op vault-qb) :quorum-members))))
    (remove-if-not (lambda (u) (member (up:update-operator-id u) members :test #'same-x-p)) updates)))

(defun noted-payments (updates vault-qb)
  "The uncredited_proofs (JSON texts) any member of VAULT-QB's quorum has recorded among UPDATES, of other forks
   of the ledger.  One not among FORK-RECORDED-PAYMENTS is no duty of the winner's: it is told of it."
  (uncredited-proofs-of (remove-if-not #'up:verify-operator-signature
                                       (remove :obligation-record (members-updates updates vault-qb)
                                               :key (lambda (u) (ignore-errors (op:update-type u))) :test-not #'eq))))

(defun fork-recorded-payments (updates vault-qb aseq counted)
  "The uncredited_proofs (JSON texts) on record beneath the arms the claimed lottery drew among (DEP-06
   §Residue; ruled 2026-12-16), from UPDATES, every update of the ledger's other forks, whole: COUNTED is what
   the claim's leaf names (LOT:CLAIM-MEMBERS), each (x-only key . commitment).
   A record is beneath an arm when previous_hash leads from the arm back to it, all in its author's signed
   updates, and on to a DisputeEnter of the dispute over VAULT-QB's vault that the custody change at ASEQ
   ended; an arm that leads to none has nothing beneath it.  Where one key signed several arms of one
   commitment the chain cannot say which was drawn, and only what is beneath each of them counts: the
   signer alone can bring that about, and a second fork adds nothing to what the winner had to read."
  (let ((q (if vault-qb (up:update-seq vault-qb) -1)) (updates (members-updates updates vault-qb)))
    (loop for (key . commitment) in counted
          for own = (remove key updates :key (lambda (u) (up:x-only (up:update-operator-id u))) :test-not #'equalp)
          for by-hash = (let ((h (make-hash-table :test #'equalp))) (dolist (u own h) (setf (gethash (up:chain-hash u) h) u)))
          append (let ((beneath '()))
                   (loop for arm being the hash-values of by-hash
                         when (and (eq (ignore-errors (op:update-type arm)) :dispute-armed)
                                   (equalp (op:field (op:update-op arm) :commitment-hash) commitment)
                                   (up:verify-operator-signature arm))
                           do (let* ((chain '())
                                     (enter (loop for u = arm then (gethash (up:update-prev-hash u) by-hash)
                                                  while (and u (up:verify-operator-signature u))
                                                  when (eq (ignore-errors (op:update-type u)) :dispute-enter) return u
                                                  do (push u chain)))
                                     (lvs (and enter (op:field (op:update-op enter) :last-valid-sequence))))
                                (cond ((null enter) (push '() beneath))
                                      ((and (<= q lvs) (< lvs aseq)) (push (uncredited-proofs-of chain) beneath)))))
                   (and beneath (reduce (lambda (a b) (intersection a b :test #'string=)) beneath))))))

(defun payment-recorded-p (history aseq uncredited-proof records)
  "UNCREDITED-PROOF (a JSON text) is on record, byte for byte: on the custodian's own chain, or in
   RECORDS, FORK-RECORDED-PAYMENTS of the others' forks (DEP-06 §Residue).  The record is what the custodian
   had to judge: one of the same payment under an offer nobody signed, or with another amount, showed it
   nothing owed, and would convict it on a proof that was kept from it."
  (and (member uncredited-proof (append records (recorded-payments history aseq)) :test #'string=) t))

(defun unhonoured-obligation-proof (history acquire-update confiscation-tx &key notice-update qb-update uncredited-proof records)
  "DEP-06 producer: an UnhonouredObligation against the new operator (ACQUIRE-UPDATE's custodian)
   whose HISTORY (ascending) has an update past the residue's deadline (RESIDUE-DUE) without
   crediting it — of a dangling migration (NOTICE-UPDATE, QB-UPDATE) or of a
   proven-uncredited payment (UNCREDITED-PROOF, its JSON text; on record, RECORDS as for
   PAYMENT-RECORDED-P) — that CONFISCATION-TX did not pay.  NIL otherwise."
  (ignore-errors
   (let ((ev (if uncredited-proof
                 (list :uncredited-proof uncredited-proof)
                 (list :source-notice-update (bytes->hex (up:encode-update notice-update))
                       :source-qb-update (bytes->hex (up:encode-update qb-update))))))
     (multiple-value-bind (entries credited-p) (obligation-owed history acquire-update ev confiscation-tx nil)
       (when (and (unpaid-in-tx entries confiscation-tx)
                  (or (null uncredited-proof) (payment-recorded-p history (up:update-seq acquire-update) uncredited-proof records)))
         (let* ((srb (governing-service-response-blocks history (up:update-seq acquire-update)))
                (qb (acquirer-quorum-begin history (up:update-seq acquire-update)))
                (due (and qb (residue-due (up:update-block-height acquire-update) srb (up:update-block-height qb))))
                (pu (and qb (car (last (remove-if (lambda (u) (or (<= (up:update-seq u) (up:update-seq qb)) (< (up:update-block-height u) due))) history))))))
           (when (and pu (not (funcall credited-p (up:update-seq pu))))
             (list :type :unhonoured-obligation
                   :accused (bytes->hex (op:field (op:decode-operation (up:update-message acquire-update)) :new-custodian))
                   :ledger-id (bytes->hex (up:update-ledger-id acquire-update))
                   :evidence (list :source-notice-update (or (getf ev :source-notice-update) "")
                                   :source-qb-update (or (getf ev :source-qb-update) "")
                                   :uncredited-proof (or uncredited-proof "")
                                   :acquire-update (bytes->hex (up:encode-update acquire-update))
                                   :confiscation-tx (bytes->hex (btx:serialize-tx confiscation-tx :witness nil))
                                   :proof-update (bytes->hex (up:encode-update pu)))))))))))

(defun verify-unhonoured-obligation (proof history output-in-block &optional records)
  "DEP-06 §Confiscation obligations: the accused took custody (DisputeAcquire naming the
   confiscation), a dangling obligation's residue was not paid by that confiscation, and the
   accused began a quorum and signed PROOF-UPDATE past the residue's deadline (RESIDUE-DUE) without
   crediting it.  A payment must be on record (PAYMENT-RECORDED-P, with RECORDS): one proven later
   is nothing the accused could have known of.  HISTORY is the accused ledger's; (values ok reason)."
  (handler-case
      (let* ((au (up:decode-update (hex->bytes (e proof :acquire-update))))
             (ao (op:decode-operation (up:update-message au)))
             (tx (btx:parse-tx (bw:make-reader (hex->bytes (e proof :confiscation-tx)))))
             (pu (up:decode-update (hex->bytes (e proof :proof-update))))
             (in (lambda (u) (let ((o (find (up:update-seq u) history :key #'up:update-seq)))
                               (and o (equalp (up:chain-hash o) (up:chain-hash u))))))
             (ev (if (plusp (length (or (e proof :uncredited-proof) "")))
                     (list :uncredited-proof (e proof :uncredited-proof))
                     (list :source-notice-update (e proof :source-notice-update) :source-qb-update (e proof :source-qb-update)))))
        (if (not (and (eq (op:operation-type ao) :dispute-acquire) (funcall in au)
                      (same-x-p (op:field ao :new-custodian) (ignore-errors (hex->bytes (getf proof :accused))))
                      (equalp (op:field ao :confiscation-txid) (btx:tx-txid tx))))
            (values nil "acquire_update is not the accused's custody change naming this confiscation")
            (multiple-value-bind (entries credited-p prefix) (obligation-owed history au ev tx output-in-block)
              (let* ((vault-qb (find :quorum-begin (reverse prefix) :key (lambda (u) (op:update-type u))))
                     (vo (and vault-qb (op:decode-operation (up:update-message vault-qb))))
                     (in0 (first (btx:tx-inputs tx)))
                     (ah (up:update-block-height au))        ; DEP-02: dated by signed heights
                     (ph (up:update-block-height pu))
                     (srb (governing-service-response-blocks history (up:update-seq au)))
                     (qb (acquirer-quorum-begin history (up:update-seq au))))
                (cond
                  ((not (and vo (equalp (btx:txin-prev-hash in0) (op:field vo :new-outpoint-txid))
                             (eql (btx:txin-prev-index in0) (op:field vo :new-outpoint-vout))))
                   (values nil "confiscation_tx does not spend the ledger's vault"))
                  ((null (unpaid-in-tx entries tx)) (values nil "the confiscation paid every entry: no residue"))
                  ((not (and (up:verify-operator-signature pu) (signed-by-p pu (getf proof :accused))
                             (equalp (up:update-ledger-id pu) (up:update-ledger-id au)) (funcall in pu)))
                   (values nil "proof_update is not the accused's update in its history"))
                  ((< (- ph ah) srb) (values nil (format nil "the proof update is fewer than ~a blocks after the custody change" srb)))
                  ((not (and qb (< (up:update-seq qb) (up:update-seq pu))))
                   (values nil "the accused has begun no quorum before the proof update: no residue is due yet"))
                  ((< ph (residue-due ah srb (up:update-block-height qb)))
                   (values nil (format nil "the proof update is fewer than ~a blocks after the accused's QuorumBegin" (ceiling srb 2))))
                  ((funcall credited-p (up:update-seq pu)) (values nil "the residue was credited: not fraud"))
                  ;; a fork that carries the record may yet reach us
                  ((not (or (null (getf ev :uncredited-proof)) (payment-recorded-p history (up:update-seq au) (getf ev :uncredited-proof) records)))
                   (values nil "no verdict yet: the payment is on no record before the custody change that we hold" :unknown))
                  (t (values t nil)))))))
    (no-verdict (c) (values nil (format nil "no verdict yet: ~a" c) :unknown))
    (error (c) (values nil (princ-to-string c)))))

(defun verify-proof (proof &key history height-of-block (output-in-block #'no-chain-view) (prefix-ledger-fn #'lg:replay) records (source-chains #'no-source-chain))
  "(values ok reason) from PROOF's own evidence and the accused's HISTORY; third value :UNKNOWN when it
   cannot be judged yet (NO-VERDICT), which is no reason to reject it."
  (case (getf proof :type)
    (:equivocation (verify-equivocation proof history :prefix-ledger-fn prefix-ledger-fn))
    (:quorum-expired (verify-quorum-expired proof history height-of-block))
    (:non-conforming-update (verify-non-conforming-update proof history :prefix-ledger-fn prefix-ledger-fn))
    (:dispute-dereliction (values nil "dereliction needs the defrauded ledger: verify-dispute-dereliction"))
    (:unhonoured-obligation (verify-unhonoured-obligation proof history output-in-block records))
    (:uncredited-onchain-payment
     (if (e proof :source-qb-update)
         (verify-uncredited-migration proof history output-in-block source-chains)
         (verify-uncredited-onchain proof history output-in-block)))
    (:uncredited-lightning-payment (verify-uncredited-lightning proof history))
    (t (values nil (format nil "cannot verify ~a here" (getf proof :type))))))

;;; ---------------------------------------------------------------------------
;;; JSON (the reference's serde shapes: externally tagged enums, hex for [u8;32])

(defun kebab->snake (k) (substitute #\_ #\- (string-downcase (symbol-name k))))
(defun snake->kebab (s) (intern (string-upcase (substitute #\- #\_ s)) :keyword))

(defun proof->json (proof)
  (let ((ev (w:json-object)))
    (loop for (k v) on (getf proof :evidence) by #'cddr
          do (setf (gethash (kebab->snake k) ev)
                   (cond ((eq k :original-proof) (proof->json v))
                         ((typep v '(vector (unsigned-byte 8))) (bytes->hex v))
                         (t v))))
    (w:json-object "proof_type" (cdr (assoc (getf proof :type) +type-names+))
                   "accused" (getf proof :accused) "ledger_id" (getf proof :ledger-id)
                   "evidence" (w:json-object (evidence-variant (getf proof :type) (e proof :source-qb-update)) ev))))

(defun evidence-variant (type &optional source-qb-update)
  "The reference's serde variant for TYPE's evidence.  Only an UncreditedOnchainPayment's
   migration form is UncreditedMigration: proof 11 carries a source_qb_update too, and
   tagging it so (an empty string is true) made the reference drop every proof 11 we sent
   (\"missing field confirmed_at_block_hash\", regtest 2026-10-14)."
  (case type (:uncredited-onchain-payment (if (and source-qb-update (plusp (length source-qb-update)))
                                              "UncreditedMigration" "UncreditedOnchain"))
        (:uncredited-lightning-payment "UncreditedLightning")
        (:stale-cosignature "StaleCosign") (:non-conforming-update "NonConformingUpdate")
        (t (cdr (assoc type +type-names+)))))

(defparameter +hex-fields+ '(:spend-block-hash :lapse-block-hash :anchor-block-hash :confirmed-at-block-hash :claim-block-hash :deposit-id))

;;; Hex in a proof is lower-case (DEP-06 "Hex in a proof", ruled 2026-12-23).  HEX->BYTES reads either case, and a
;;; field kept as text and hashed as text is a second proof of one fault in another case: deposits-rust verified a
;;; proof with its ledger_id, a member's key, an original_fraud_hash or a txid in capitals, under another
;;; proof_hash and another same_fault, where this program's doors refused it or read it as the lower-case one.
;;; One rule, on the JSON, before anything is read from it: every string of a proof that is hex digits and nothing
;;; else (accused, ledger_id, each field of its evidence, each element of an array there, and the same of a proof
;;; it carries) has no digit in upper case, or it is no proof.  Vector proof_hex_case.json.
(defun %lower-hex-or-refuse (v path)
  (cond ((stringp v)
         (when (and (plusp (length v)) (every (lambda (c) (digit-char-p c 16)) v) (some #'upper-case-p v))
           (error "~a is hex in upper case: no proof" path)))
        ((hash-table-p v) (loop for k being the hash-keys of v using (hash-value x) do (%lower-hex-or-refuse x (format nil "~a/~a" path k))))
        ((and (vectorp v) (not (stringp v))) (loop for x across v for i from 0 do (%lower-hex-or-refuse x (format nil "~a/~a" path i))))
        ((consp v) (loop for x in v for i from 0 do (%lower-hex-or-refuse x (format nil "~a/~a" path i))))))

(defun json->proof (j)
  (%lower-hex-or-refuse j "")
  (let* ((type (car (rassoc (w:jget j "proof_type") +type-names+ :test #'string=)))
         (evj (w:jget j "evidence"))
         (variant (and (hash-table-p evj) (car (loop for k being the hash-keys of evj collect k))))
         (fields (and variant (gethash variant evj)))
         (ev '()))
    (when (hash-table-p fields)
      (loop for k being the hash-keys of fields using (hash-value v)
            do (let ((kk (snake->kebab k)))
                 ;; optional, and null is absent; FALSE, which parses as NIL, is not (the reference refuses the proof)
                 (when (and (null v) (member kk '(:min-sats :max-sats :operator-signature))) (error "~a is false" k))
                 (unless (and (eq v 'null) (member kk '(:min-sats :max-sats :operator-signature)))
                 (setf ev (append ev (list kk (cond ((eq kk :original-proof) (json->proof v))
                                                     ((and (member kk +hex-fields+) (stringp v)) (hex->bytes v))
                                                     ;; the earlier JSON form: an array of byte values
                                                     ((and (member kk +hex-fields+) (vectorp v) (every #'integerp v))
                                                      (coerce v '(vector (unsigned-byte 8))))
                                                     (t v)))))))))
    (list :type type :accused (w:jget j "accused") :ledger-id (w:jget j "ledger_id") :evidence ev)))

(defun requires-embedding-p (type)
  "DEP-06 (Embedding): only a proof whose evidence is off the ledger and depends on when
   something was known needs its hash embedded and causally chained: an uncredited lightning
   payment, whose preimage does not say when the payment settled.  Every other type is itself
   cryptographic evidence of non-conformity, and verifiers must not require one.  An uncredited
   on-chain payment dates itself (its confirming block, and the accused's own update signed at
   least service_response_blocks later without crediting it), so it needs none either; before
   2026-11-04 the reference required one and refused disputes we entered on offer proofs.
   The reference classifies the same way (FraudProofType::requires_embedding)."
  (member type '(:uncredited-lightning-payment)))

(defun dispute-fork-point (proof tip &key cosigned)
  "DEP-06 (Entering a dispute, where it forks): the last_valid_sequence of a dispute entered on
   PROOF from a replica whose tip is TIP.  A faulty update forks from the update before the fault;
   an omission or a lapse forks from the tip, keeping the valid update the proof cites as evidence.
   An equivocation forks from the tip too when every update of our chain carries its cosignatures
   (COSIGNED) and it reaches the sequence signed twice: the sibling nobody cosigned is the
   operator's lie, and the deposits its quorum cosigned are the ledger's.
   Vector: dispute_entry.txt (forkpoint rows)."
  (let ((ev (getf proof :evidence)))
    (min tip (case (getf proof :type)
               (:equivocation (if (and cosigned (>= tip (getf ev :sequence))) tip (1- (getf ev :sequence))))
               (:non-conforming-update (1- (getf ev :fault-sequence)))
               (t tip)))))

(defun proof-history-needs (proof)
  "DEP-06: the ledger sequences PROOF's evidence rests on, as ((ledger-id-hex . seq) ...): a
   verifier whose replica of that ledger stops short of SEQ cannot judge the proof yet, and a
   failed verdict then means \"history missing\", not \"invalid\".  A non-conforming update at
   seq N follows one at N-1 at the latest.  NIL for evidence resting on no ledger sequence
   (QuorumExpired, WinnerCollateralDeviation).  The reference's FraudProof::history_needs.
   Regtest 1120-075609: a member 3 s behind refused seq-9 proofs for good and never armed."
  (let* ((ev (getf proof :evidence)) (id (getf proof :ledger-id))
         (seq-of (lambda (k) (let ((h (getf ev k)))
                               (and (stringp h) (plusp (length h))
                                    (ignore-errors (up:update-seq (up:decode-update (hex->bytes h))))))))
         (need (lambda (l s) (and l s (list (cons l (max 0 s)))))))
    (case (getf proof :type)
      (:non-conforming-update (funcall need id (1- (getf ev :fault-sequence))))
      (:equivocation (funcall need id (1- (getf ev :sequence))))
      (:non-conforming-cosignature (funcall need (getf ev :fault-ledger-id) (1- (getf ev :fault-sequence))))
      (:unauthorized-vault-spend (funcall need (getf ev :spent-ledger-id) (getf ev :governing-quorumbegin-seq)))
      (:dispute-dereliction (funcall need (getf ev :member-ledger-id) (getf ev :member-active-sequence)))
      (:stale-cosignature (append (funcall need id (getf ev :stale-update-sequence))
                                  (funcall need (getf ev :member-ledger-id) (getf ev :member-later-sequence))))
      ((:uncredited-onchain-payment :uncredited-lightning-payment :unhonoured-obligation)
       (funcall need id (or (getf ev :proof-sequence) (funcall seq-of :proof-update))))
      (t '()))))

(defun unmet-history-needs (needs tip-of)
  "The NEEDS (PROOF-HISTORY-NEEDS) our replicas have not reached; TIP-OF maps a ledger id to our
   replica's tip sequence, NIL when we hold none."
  (remove-if (lambda (n) (let ((tip (funcall tip-of (car n)))) (and tip (>= tip (cdr n))))) needs))

(defun proof-verdict (needs tip-of verifies)
  "DEP-06 (Judging a proof): :judge when the proof VERIFIES (act on it); :park when it failed
   while one of NEEDS is unmet (hold it, catch up, judge it again: it MUST NOT be treated as
   invalid); :refuse when it failed with every need met.  The reference's proof_verdict.
   Vector: proof_history_needs.json."
  (cond (verifies :judge)
        ((unmet-history-needs needs tip-of) :park)
        (t :refuse)))

(defun entry-permitted-p (type embedding)
  "DEP-06 (Entering a dispute): whether the rule lets a member enter a dispute on a proof of TYPE
   whose own evidence verified, given how its broadcast carries the embedding: :none, :placeholder
   (present but in no history) or :valid (verified in the accused's history).  The rule holds
   under every ruleset.  Vector: dispute_entry.txt."
  (or (not (requires-embedding-p type)) (eq embedding :valid)))

(defun broadcast->json (proof &key embedding (causal-chain '()))
  "A self-evident proof goes out with no embedding key at all.  It used to carry a
   placeholder (sequence 0, field \"inline\"), which the reference rejected as
   'proof_hash not embedded' (docs/REDTEAM.md 9c)."
  (w:json-object "proof" (proof->json proof)
                 "embedding" (or embedding
                                 (and (requires-embedding-p (getf proof :type))
                                      ;; DEP-20 §8.3 migration evidence is self-evident (DEP-06)
                                      (not (e proof :source-qb-update))
                                      (w:json-object "ledger_id" (getf proof :ledger-id) "sequence" 0 "update_hash" "" "field" "inline")))
                 "causal_chain" (coerce causal-chain 'vector)))

(defun json->broadcast (j) (values (json->proof (w:jget j "proof")) (w:jget j "embedding") (w:jget j "causal_chain")))

;;; ---------------------------------------------------------------------------
;;; DEP-12: provable censorship.  Not a DEP-06 proof type yet in the reference;
;;; this is the verification the spec describes, over public ledger data.  Nothing
;;; acts on it yet (docs/REDTEAM.md, claims #3 and #5).
;;;
;;; The request must still have been servable when the deadline passed: its
;;; operation, replayed onto the operator's chain up to the breach, conforms
;;; (witness, nonce window, expiry at the breach height) and applies (balance).
;;; Otherwise a depositor could escalate a transfer, spend the same funds some
;;; other way before the deadline, and "prove" the first was censored; or a
;;; member could escalate a request no operator could serve.

(defun verify-censorship (request-content embed-update member-history operator-history
                          &key (service-response-blocks 72) processed-p)
  "REQUEST-CONTENT: the signed request's content string.  EMBED-UPDATE: the
   member's DeliveryEmbed update.  PROCESSED-P: (lambda (op)) -> true when an
   operator operation answers the request.  (values ok reason)."
  (let* ((h (sha256 (ascii->bytes request-content)))
         (embed-op (op:decode-operation (up:update-message embed-update)))
         (member-chain (make-hash-table :test #'equalp)))
    (dolist (u member-history) (setf (gethash (up:chain-hash u) member-chain) u))
    (cond
      ((not (eq (op:operation-type embed-op) :delivery-embed)) (values nil "not a DeliveryEmbed"))
      ((not (equalp (op:field embed-op :request-hash) h)) (values nil "embed does not commit to this request"))
      ((not (or (zerop (up:update-seq embed-update)) (gethash (up:update-prev-hash embed-update) member-chain)))
       (values nil "embed is not on the member's chain"))
      (t
       (let* ((member (up:update-operator-id embed-update))
              (embed-height (up:update-block-height embed-update))
              ;; content hashes of the member's ledger at and after the embed
              (later (mapcar #'up:content-hash (remove-if (lambda (u) (< (up:update-seq u) (up:update-seq embed-update))) member-history)))
              (link (find-if (lambda (u) (some (lambda (c) (and (same-x-p (up:cosig-pubkey c) member)
                                                               (member (up:cosig-member-ledger-hash c) later :test #'equalp)
                                                               (up:verify-cosignature u c)))
                                               (up:update-cosignatures u)))
                             operator-history))
              (deadline (+ embed-height service-response-blocks))
              (breach (find-if (lambda (u) (>= (up:update-block-height u) deadline)) operator-history))
              ;; An answer anywhere in the operator's history counts.  Only answers from
              ;; the causal link on were counted: an operator that served the request
              ;; before the member next cosigned was still "proven" to censor it.
              (answered (and processed-p
                             (some (lambda (u) (funcall processed-p (op:decode-operation (up:update-message u))))
                                   operator-history))))
         (cond ((null link) (values nil "no causal link: the member has not cosigned past the embed"))
               ((null breach) (values nil "deadline not reached"))
               (answered (values nil "the operator processed the request"))
               (t (let ((why (unservable-at request-content operator-history breach)))
                    (if why (values nil why) (values t nil))))))))))

(defun unservable-at (request-content operator-history breach)
  "NIL when the request's operation could have been served just before BREACH (the
   operator update that crosses the deadline), else why not."
  (let ((o (ignore-errors (op:decode-operation (base64-decode (w:jget (w:parse-json request-content) "operation"))))))
    (if (null o)
        "the request carries no operation to judge"
        (let ((state (ignore-errors (lg:replay (sort (remove-if-not (lambda (u) (< (up:update-seq u) (up:update-seq breach)))
                                                                    (copy-list operator-history))
                                                     #'< :key #'up:update-seq))))
              (height (up:update-block-height breach)))
          (cond ((null state) "the operator's chain up to the deadline does not replay")
                ((cf:violation state o height)
                 (format nil "the request was not servable at the deadline: ~a" (cf:violation state o height)))
                ;; Served as the operator would serve it: with its balance commitments (DEP-02).
                ((handler-case (let ((seq (up:update-seq breach)))
                                 (lg:speculate state (lg:fill-balance-commitments state o height seq) height seq) nil)
                   (lg:ledger-error (e) (format nil "the request was not servable at the deadline: ~a" e)))))))))


;;; DEP-03 §Lottery: the keys a dispute's grounds convict never win its lottery.

(defun witness-signer-keys (tx prevouts)
  "The x-only keys whose signatures in TX's tapscript witnesses verify, in each input's leaf (keys in
   script order, signatures in reverse stack order, as a CHECKSIG/CHECKSIGADD leaf takes them), over
   the script-path sighash with PREVOUTS (PARSE-PREVOUTS of the evidence's).  A txid commits to no
   witness: anyone can fill a key's empty slot in a copy of the spend, and only the signature says
   the key signed it."
  (when (= (length prevouts) (length (btx:tx-inputs tx)))
    (loop for stack in (btx:tx-witnesses tx)
          for idx from 0
          for n = (length stack)
          when (>= n 3)
            append (let* ((leaf (nth (- n 2) stack))
                          (keys (loop with i = 0 while (< i (length leaf))
                                      for op = (aref leaf i)
                                      if (and (= op 32) (<= (+ i 33) (length leaf)))
                                        collect (subseq leaf (1+ i) (+ i 33)) and do (incf i 33)
                                      else do (incf i)))
                          (sigs (reverse (subseq stack 0 (- n 2))))
                          (msg (rot:tier-sighash tx idx prevouts leaf)))
                     ;; 64 bytes: the default hash type, the only one a vault's signers use
                     (loop for k in keys for sig in sigs
                           when (and (= (length sig) 64) (ignore-errors (schnorr:schnorr-verify k msg sig))) collect k)))))

(defun update-signer-keys (update)
  "The x-only keys that signed UPDATE: its operator and every cosigner whose cosignature verifies.
   The operator's signature does not cover the pubkey beside a cosignature: a copy could name an
   honest armer there."
  (cons (up:x-only (up:update-operator-id update))
        (loop for c in (up:update-cosignatures update)
              when (ignore-errors (up:verify-cosignature update c)) collect (up:x-only (up:cosig-pubkey c)))))

(defun proof-accused-keys (proof)
  "The x-only keys PROOF convicts, from its own evidence (DEP-03 §Lottery): its accused, plus the
   signers of the faulty update (non-conforming update or cosignature), the keys that signed both
   updates (equivocation), or the spend's witness signers (unauthorised vault spend).  An omission
   (uncredited payment, unhonoured obligation) or an expiry convicts only its accused."
  (let ((accused (ignore-errors (up:x-only (hex->bytes (getf proof :accused)))))
        (more (ignore-errors
               (case (getf proof :type)
                 ((:non-conforming-update :non-conforming-cosignature)
                  (update-signer-keys (up:decode-update (hex->bytes (e proof :fault-update-hex)))))
                 (:equivocation
                  (let ((a (update-signer-keys (up:decode-update (hex->bytes (e proof :update-a-hex)))))
                        (b (update-signer-keys (up:decode-update (hex->bytes (e proof :update-b-hex))))))
                    (intersection a b :test #'equalp)))
                 (:unauthorized-vault-spend
                  (witness-signer-keys (btx:parse-tx (bw:make-reader (hex->bytes (e proof :spend-tx-hex))))
                                       (parse-prevouts (e proof :prevouts))))))))
    (remove-duplicates (remove nil (cons accused more)) :test #'equalp)))
