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
  (:export
           #:*answers-through* #:address-deposit-depth #:answer-window #:credit-terms #:even-keyed-proof #:even-keyed-update #:governing-service-response-blocks #:migration-fault #:migration-proof-p #:on-source-chain #:same-fault-key #:with-source-chain #:proof-hash #:evidence-bytes #:proof-discriminant
           #:record-draft-p #:removal-lapse-fault #:carried-proofs #:lapse-window-end #:verify-equivocation #:equivocation-pair-p #:update-binds-to-ledger-p #:update-opens-ledger-p #:bound-hashes #:verify-non-conforming-update #:verify-proof
           #:proof->json #:json->proof #:requires-embedding-p #:entry-permitted-p #:proof-history-needs #:unmet-history-needs #:proof-verdict #:broadcast->json #:json->broadcast #:make-equivocation-proof
           #:make-non-conforming-update-proof #:uncredited-migration-proof #:lapsed-spend-p #:rests-on-silence #:latest-migration #:verify-censorship
           #:make-non-conforming-cosignature-proof #:verify-non-conforming-cosignature
           #:make-dispute-dereliction-proof #:verify-dispute-dereliction #:own-challenge-of #:dereliction-opens #:disclosed-proof #:member-link-in #:content-hashes #:chain-back-from #:member-response-blocks #:+default-dispute-response-blocks+
           #:make-unauthorized-vault-spend-proof #:no-verdict #:no-chain-view #:verify-uncredited-lightning #:verify-unauthorized-vault-spend #:vault-spend-signers #:proof-accused-keys #:*cosignatures-decide*
           #:make-vault-signature-refusal-proof #:verify-vault-signature-refusal #:update-signed-by-p
           #:rotation-rungs #:rotation-answer #:answer-cosign-need #:key-cosignatures #:spend-window #:challenge-op #:spent-vault #:make-uncredited-offer-proof))
(in-package #:cl-deposits.fraud)

(defparameter +types+
  '((:uncredited-onchain-payment . 1) (:uncredited-lightning-payment . 2) (:stale-cosignature . 3)
    (:dispute-dereliction . 4) (:non-conforming-update . 5)
    (:equivocation . 8) (:non-conforming-cosignature . 9) (:unauthorized-vault-spend . 10)
    (:vault-signature-refusal . 12)))

(defparameter +type-names+
  '((:uncredited-onchain-payment . "UncreditedOnchainPayment") (:uncredited-lightning-payment . "UncreditedLightningPayment")
    (:stale-cosignature . "StaleCosignature") (:dispute-dereliction . "DisputeDereliction")
    (:non-conforming-update . "NonConformingUpdate")
    (:equivocation . "Equivocation") (:non-conforming-cosignature . "NonConformingCosignature")
    (:unauthorized-vault-spend . "UnauthorizedVaultSpend")
    (:vault-signature-refusal . "VaultSignatureRefusal")))

(defun proof-discriminant (type) (or (cdr (assoc type +types+)) (error "unknown proof type ~s" type)))
(defun e (proof key) (getf (getf proof :evidence) key))

(defun evidence-bytes (proof)
  (let ((ev (getf proof :evidence)))
    (flet ((s (k) (ascii->bytes (getf ev k))) (b (k) (getf ev k)))
      (ecase (getf proof :type)
        (:equivocation
         (let ((lo (getf ev :update-a-hex)) (hi (getf ev :update-b-hex)))
           (when (string> lo hi) (rotatef lo hi))
           (cat (int->le (getf ev :sequence) 8) (ascii->bytes lo) (ascii->bytes hi))))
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
         (apply #'cat (s :original-fraud-hash) (s :disclosure-update) (s :quorum-begin-update) (s :visibility-update)
                (s :member-ledger-id) (s :member-pubkey) (int->le (getf ev :member-active-sequence) 8)
                (int->le (getf ev :link-sequence) 8) (map 'list #'ascii->bytes (getf ev :record-path))))
        (:unauthorized-vault-spend
         ;; DEP-06: the lapsed form appends the challenge and the block that ends its window.
         (cat (s :spent-ledger-id) (int->le (getf ev :governing-quorumbegin-seq) 8) (s :spend-tx-hex) (b :spend-block-hash)
              (if (getf ev :challenge-update) (cat (s :challenge-update) (b :lapse-block-hash)) (octets))))
        ;; DEP-06 gives this type no evidence_bytes: every update the evidence carries, as the
        ;; dereliction's are.
        (:vault-signature-refusal
         (apply #'cat (s :record-update) (s :visibility-update) (s :active-update)
                (map 'list #'ascii->bytes (getf ev :causal-path))))))))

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

;; docs/RULINGS.md 16.  An entry is judged on the chain it forked from: what is signed after it answers
;; nothing.
(defvar *answers-through* nil "The last sequence at which a MigrationCredit answers the proof being verified; NIL: any.")

(defun signed-by-p (u accused-hex)
  "U's header key is the party ACCUSED-HEX names, by x: the header's parity byte is under no hash, so whoever
   hands U over (a relay, or a proof's maker) chooses it."
  (same-x-p (up:update-operator-id u) (ignore-errors (hex->bytes accused-hex))))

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

(defvar *cosignatures-decide* t
  "DEP-06 §Acting on a proof, an equivocation: the cosignatures decide which version the ledger
   continues from, and a cosigner is convicted with the operator only when it signed updates that
   extend two different updates.  NIL: the rule before it (the update before the fault, always;
   every key whose cosignature is on both updates convicted).")

(defun verify-equivocation (proof history &key (prefix-ledger-fn #'lg:replay) beside)
  "Two updates, same ledger / sequence / operator, both validly signed, two statements
   (different operator digests: see EQUIVOCATION-PAIR-P), and both bound to the ledger through HISTORY (its chain): a pair of
   the operator's honest updates from two of its ledgers, one relabelled, is not
   an equivocation.  PREFIX-LEDGER-FN builds the ledger the operator is read from, as
   for VERIFY-NON-CONFORMING-UPDATE: a node passes its checkpointed one, so judging an
   equivocation at seq 432510 is not a replay of 432510 updates from genesis.  BESIDE: updates the
   verifier holds that the operator signed on this ledger off HISTORY (the other side of a fork an
   earlier Equivocation showed); an update that follows one of them is bound here too."
  (handler-case
      (let* ((a (up:decode-update (hex->bytes (e proof :update-a-hex))))
             (b (up:decode-update (hex->bytes (e proof :update-b-hex))))
             (bound (bound-hashes (append history beside))))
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


(defun record-draft-p (ledger fault)
  "DEP-23 §4, §10: FAULT is a record of DEP-23 (a QuorumBegin, a QuorumRemoval or an OperatorSeat)
   that carries fewer signatures than LEDGER, its state before FAULT, asks of it: verified
   cosignatures by distinct keys of the set it is judged against, the recorder's own among them.
   Such a record is a draft.  It is refused, it is not an update, and it proves nothing against
   whoever signed it: only a record that has its signatures and breaks a rule is non-conforming."
  (let ((o (ignore-errors (op:update-op fault))))
    (and o (lg:record-p o)
         (lg:ruleset-rule-p (or (and (eq (op:operation-type o) :quorum-begin) (op:field o :protocol-version))
                                (lg:ledger-active-ruleset ledger))
                            :one-vault)
         (multiple-value-bind (required signers) (lg:cosign-requirement ledger o (up:update-block-height fault))
           (let ((seen '()))
             (dolist (c (up:update-cosignatures fault))
               (when (and (member (up:cosig-pubkey c) signers :key #'lg:member-pubkey :test #'same-x-p)
                          (ignore-errors (up:verify-cosignature fault c)))
                 (pushnew (up:x-only (up:cosig-pubkey c)) seen :test #'equalp)))
             (< (length seen) required))))))

;;; DEP-23 §5, §8.4, §10; DEP-06 "For NonConformingUpdate".  A QuorumRemoval and an OperatorSeat are
;;; recorded by a key of the vault, not by the ledger's operator.  One that carries its signatures
;;; and breaks a rule is non-conforming, and a NonConformingUpdate is brought against its recorder:
;;; it convicts the recorder and every key that signed it (PROOF-ACCUSED-KEYS).  It convicts only on
;;; what a verifier judges from the chain the record extends (which its previous_hash fixes) and the
;;; record's own bytes.  What rests on anything else has no verdict here, and convicts nobody.

(defparameter +record-rules+
  '(:no-vault :removal-recorder :removed-keys :removal-empty :vacate-reason :ledger-vacant :seated-winner
    :not-inactive :not-expired :uncredited :removal-proofs :keys-left :member-ledger-ids :removal-splice
    :removal-amounts :not-vacant :seat-not-a-vault-key :passed-over)
  "The rules of the fold whose breach by a QuorumRemoval or an OperatorSeat convicts its signers:
   each is judged from the ledger before the record and the record alone.  A refusal of any other
   kind (a reason this program does not implement, proofs it cannot read) is no verdict.")

(defun carried-proofs (o)
  "The proofs the QuorumRemoval O carries, as (values proofs unread): UNREAD when removal_proofs, or
   an element of it, is not something this program reads as a proof."
  (let ((text (op:field o :removal-proofs)))
    (if (null text)
        (values '() nil)
        (let ((j (ignore-errors (w:parse-json text))) (unread nil))
          (if (not (and (vectorp j) (not (stringp j))))
              (values '() t)
              (values (loop for p across j
                            for proof = (ignore-errors (json->proof p))
                            if (and proof (getf proof :type)) collect proof else do (setf unread t))
                      unread))))))

(defun lapse-window-end (proof w)
  "The end of the window the lapsed vault-spend PROOF states, with W the spent ledger's window: the
   signed block_height of the challenge it carries, plus W.  NIL when it carries no signed challenge."
  (let* ((cu (ignore-errors (up:decode-update (hex->bytes (e proof :challenge-update)))))
         (co (and cu (ignore-errors (challenge-op cu)))))
    (and co (integerp w) (+ (up:update-block-height cu) w))))

(defun removal-lapse-fault (o height spend-window)
  "DEP-23 §5 check 1, for the lapsed vault-spend proofs the QuorumRemoval O carries: a removal
   signed at HEIGHT (its block_height) is early when HEIGHT is below the end of the window a proof
   states, its challenge's height plus w (LAPSE-WINDOW-END).  SPEND-WINDOW: a function of the proof
   that returns w, the spent ledger's window, from the caller's copy of that ledger, or NIL when it
   cannot tell.  (values why unknown): WHY a string when the removal is early; UNKNOWN true when
   some proof's window could not be told and none was found early."
  (let ((unknown nil))
    (dolist (p (carried-proofs o) (values nil unknown))
      (when (lapsed-spend-p p)
        (let* ((w (and spend-window (funcall spend-window p))) (end (lapse-window-end p w)))
          (cond ((null end) (setf unknown t))
                ((< height end)
                 (return (values (format nil "a removal signed at ~a carries a lapsed spend proof whose window ends at ~a" height end)
                                 nil)))))))))

(defun carried-proof-fault (o id prefix prefix-ledger-fn spend-window)
  "The proofs the QuorumRemoval O carries that are judged with it: a NonConformingUpdate or an
   Equivocation on the record's own ledger ID whose updates each follow an update of PREFIX, the
   chain the record extends.  That chain is fixed by the record's previous_hash, so the verdict is
   a function of what the record's signers signed.  (values why unknown): WHY when one of them does
   not verify there (§5 check 1 fails); UNKNOWN when one could not be judged yet.  A proof of any
   other kind is not judged here."
  (let ((bound (bound-hashes prefix)) (unknown nil))
    (dolist (p (carried-proofs o) (values nil unknown))
      (when (and (member (getf p :type) '(:non-conforming-update :equivocation))
                 (equal (getf p :ledger-id) (bytes->hex id)))
        (let ((updates (ignore-errors
                        (mapcar (lambda (k) (up:decode-update (hex->bytes (e p k))))
                                (if (eq (getf p :type) :equivocation) '(:update-a-hex :update-b-hex) '(:fault-update-hex))))))
          (when (and updates (every (lambda (u) (and (plusp (up:update-seq u)) (nth-value 1 (gethash (up:update-prev-hash u) bound)))) updates))
            (multiple-value-bind (ok why unk)
                (if (eq (getf p :type) :equivocation)
                    (verify-equivocation p prefix :prefix-ledger-fn prefix-ledger-fn)
                    (verify-non-conforming-update p prefix :prefix-ledger-fn prefix-ledger-fn :spend-window spend-window))
              (cond (ok nil)
                    ;; what this program cannot evaluate, it convicts nobody on (DEP-16 §Errors)
                    ((or unk (cf:unjudged-p why)) (setf unknown t))
                    (t (return (values (format nil "a ~(~a~) proof the removal carries does not verify: ~a" (getf p :type) why) nil)))))))))))

(defun verify-recorded-fault (proof fault at pred pred-seq history prefix-ledger-fn spend-window)
  "The verdict on PROOF, a NonConformingUpdate whose FAULT is a QuorumRemoval or an OperatorSeat that
   follows PRED (at PRED-SEQ) on a one-vault ledger: AT is that ledger after PRED, ours to change.
   (values ok why unknown)."
  (let* ((seq (up:update-seq fault)) (o (op:update-op fault)) (height (up:update-block-height fault)))
    (cond ((/= seq (e proof :fault-sequence)) (values nil "sequence mismatch"))
          ;; DEP-23 §4: a record short of its signatures is a draft, and nobody is accused of one
          ((record-draft-p at fault)
           (values nil "a record short of its signatures is a draft: not an update, and no proof"))
          ;; DEP-02 §Sequence: a skip or a rewind, by the update it chains onto alone
          ((/= pred-seq (1- seq)) (values t (format nil "fault at seq ~a follows seq ~a" seq pred-seq)))
          ((up:header-violation pred fault (lg:signed-header-applies-p at fault))
           (values t (up:header-violation pred fault t)))
          (t
           (let ((prefix (sort (remove-if-not (lambda (u) (< (up:update-seq u) seq)) (copy-list history)) #'< :key #'up:update-seq))
                 (refused (handler-case (progn (lg:apply-update at fault) nil)
                            (lg:ledger-error (c) c))))
             (cond ((and refused (member (lg::ledger-error-kind refused) +record-rules+)) (values t (princ-to-string refused)))
                   (refused (values nil (format nil "no verdict: ~a" refused)))
                   ((not (eq (op:operation-type o) :quorum-removal)) (values nil "the record applies cleanly: conforming"))
                   (t
                    ;; §5 check 1, as far as this ledger and the record say it
                    (multiple-value-bind (early window-unknown) (removal-lapse-fault o height spend-window)
                      (multiple-value-bind (false carried-unknown) (carried-proof-fault o (up:update-ledger-id fault) prefix prefix-ledger-fn spend-window)
                        (cond (early (values t early))
                              (false (values t false))
                              ((or window-unknown carried-unknown)
                               (values nil "no verdict: a proof the removal carries cannot be judged here yet" :unknown))
                              (t (values nil "the record applies cleanly, and nothing it carries is judged false here: no verdict"))))))))))))

(defun verify-non-conforming-update (proof history &key (prefix-ledger-fn #'lg:replay) spend-window)
  "HISTORY is the ledger's canonical chain.  The fault update must be signed by
   the accused and bound to this ledger (it opens it, or its previous_hash names
   one of its updates), and then either follow an update other than its
   predecessor (a rewind or a skip) or chain onto the predecessor and fail to
   apply.  A previous_hash that names nothing here is not proof: it may be an
   honest update of another ledger the same key operates, relabelled.
   PREFIX-LEDGER-FN builds the ledger after the fault's predecessor from the prefix of HISTORY
   (default: a replay from genesis; a node passes one that starts from its replayed checkpoints).
   The accused is the ledger's operator, or (DEP-23 §5, §8.4) the recorder of a QuorumRemoval or an
   OperatorSeat on a one-vault ledger (VERIFY-RECORDED-FAULT).  SPEND-WINDOW: as REMOVAL-LAPSE-FAULT
   takes it.  Third value :UNKNOWN when it cannot be judged yet."
  (handler-case
      (let* ((fault (up:decode-update (hex->bytes (e proof :fault-update-hex))))
             (seq (up:update-seq fault))
             (id (up:update-ledger-id fault))
             (bound (bound-hashes history))
             (prefix (sort (remove-if-not (lambda (u) (< (up:update-seq u) seq)) (copy-list history)) #'< :key #'up:update-seq))
             (prefix-ledger nil)
             ;; a record of a vault key's: the update it follows, and the one-vault ledger after it
             (pred-seq (and (plusp seq) (member (ignore-errors (op:update-type fault)) '(:quorum-removal :operator-seat))
                            (values (gethash (up:update-prev-hash fault) bound))))
             (below (and pred-seq (sort (remove-if-not (lambda (u) (<= (up:update-seq u) pred-seq)) (copy-list history)) #'< :key #'up:update-seq)))
             (at (and below (= (length below) (1+ pred-seq)) (ignore-errors (funcall prefix-ledger-fn below))))
             (recorded (and at (lg:one-vault-p at))))
       (flet ((prefix-enforces-p (rule)
                (declare (ignore rule))
                (lg:signed-header-applies-p (or prefix-ledger (setf prefix-ledger (funcall prefix-ledger-fn prefix))) fault)))
        (cond ((not (signed-by-p fault (getf proof :accused)))
               (values nil "accused is not the signer"))
              ((not (string= (bytes->hex id) (getf proof :ledger-id))) (values nil "ledger id mismatch"))
              ((not (up:verify-operator-signature fault)) (values nil "fault update is not validly signed"))
              (recorded (verify-recorded-fault proof fault at (car (last below)) pred-seq history prefix-ledger-fn spend-window))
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
              ;; DEP-23 §4: a record short of its signatures is a draft, and nobody is accused of one
              ((record-draft-p (or prefix-ledger (setf prefix-ledger (funcall prefix-ledger-fn prefix))) fault)
               (values nil "a record short of its signatures is a draft: not an update, and no proof"))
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
   cosignature as a key the governing record seats: a QuorumBegin or (DEP-23 §5) the
   QuorumRemoval that made the vault since; a member, or for a record (§4) a standby.  And the fault breaks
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
              ((not (and qb-op (member (op:operation-type qb-op) '(:quorum-begin :quorum-removal)) (<= qb-seq seq)))
               (values nil "no governing QuorumBegin or QuorumRemoval at that sequence"))
              ((not (member accused (append (op:field qb-op :quorum-members)
                                            ;; §4: the standbys sign the records, and nothing else
                                            (and (or (member (ignore-errors (op:update-type fault)) '(:quorum-begin :quorum-removal :operator-seat))
                                                     ;; §8.4: and the update that completes a drawn operator's staging
                                                     (ignore-errors
                                                      (lg:staging-completes-p
                                                       (funcall prefix-ledger-fn
                                                                (sort (remove-if-not (lambda (u) (< (up:update-seq u) seq)) (copy-list fault-history))
                                                                      #'< :key #'up:update-seq))
                                                       (op:update-op fault))))
                                                 (op:field qb-op :quorum-standbys)))
                            :test #'same-x-p))
               (values nil "the governing record does not name the accused"))
              (t (verify-non-conforming-update
                  (make-non-conforming-update-proof (up:update-operator-id fault) (up:update-ledger-id fault) fault)
                  fault-history :prefix-ledger-fn prefix-ledger-fn))))
    (error (c) (values nil (princ-to-string c)))))

;;; DEP-06 §Proof Construction "For DisputeDereliction" (DEP-23 §5, §10).  What the accused saw is
;;; what its own signatures reach.  A key that holds a proof records a DisputeEnter carrying it on
;;; the ledger it declared (the disclosure).  Its next cosignature on the accused's declared ledger
;;; cites that ledger at or past the disclosure, and the accused signs over the cosignature (the
;;; link).  When the accused next cosigns the defrauded ledger, citing its own at or past the link
;;; (visibility), it has extended that ledger with the proof in hand, and its window opens.  Its
;;; answer is its own DisputeEnter carrying the proof, on its declared ledger, before the window
;;; closed.  No height anyone but the accused wrote opens or closes the window.  The reach is one
;;; hop: the discloser's cosignature on the accused's own ledger.

(defparameter +default-dispute-response-blocks+ 144
  "DEP-11's default when a member declared none (LG:DISPUTE-RESPONSE-BLOCKS reads it by ruleset).")

(defun disclosed-proof (enter)
  "The proof the DisputeEnter ENTER carries (TLV 345) and cites (TLV 344), or NIL.  Second value:
   the text it carries."
  (let* ((o (ignore-errors (op:update-op enter)))
         (body (and o (eq (op:operation-type o) :dispute-enter) (op:field o :fraud-proof)))
         (j (and (stringp body) (ignore-errors (w:parse-json body))))
         (proof (and (hash-table-p j)
                     (ignore-errors (if (w:jget j "proof") (json->broadcast j) (json->proof j))))))
    (when (and proof (getf proof :type) (ignore-errors (equalp (proof-hash proof) (op:field o :fraud-proof-hash))))
      (values proof body))))

(defun content-hashes (updates)
  "Content hash -> sequence, over UPDATES."
  (let ((h (make-hash-table :test #'equalp))) (dolist (u updates h) (setf (gethash (up:content-hash u) h) (up:update-seq u)))))

(defun member-link-in (u member33 from)
  "The sequence that a valid cosignature on U by MEMBER33 (NIL: by anyone) cites, when what it cites
   is among FROM (content hash -> sequence)."
  (loop for c in (up:update-cosignatures u)
        for s = (gethash (up:cosig-member-ledger-hash c) from)
        when (and s (or (null member33) (same-x-p (up:cosig-pubkey c) member33)) (ignore-errors (up:verify-cosignature u c)))
          return s))

(defun chain-back-from (u updates)
  "U and, of UPDATES, those its hash links reach, newest first."
  (let ((by-hash (make-hash-table :test #'equalp)))
    (dolist (x updates) (setf (gethash (up:chain-hash x) by-hash) x))
    (loop for x = u then (let ((p (gethash (up:update-prev-hash x) by-hash))) (and p (< (up:update-seq p) (up:update-seq x)) p))
          while x collect x)))

(defun chain-ruleset (chain)
  "The ruleset the updates CHAIN last name: a LedgerOpen's or QuorumBegin's, or a QuorumUpgrade's."
  (let ((found nil) (at -1))
    (dolist (u chain found)
      (let* ((o (and (> (up:update-seq u) at) (ignore-errors (op:update-op u))))
             (v (and o (case (op:operation-type o)
                         ((:ledger-open :quorum-begin) (op:field o :protocol-version))
                         (:quorum-upgrade (op:field o :new-protocol-version))))))
        (when v (setf found v at (up:update-seq u)))))))

(defun member-response-blocks (chain member33 record-seq &optional (ruleset (chain-ruleset chain)))
  "MEMBER's own dispute_response_blocks: from its latest QuorumAddMember at or before RECORD-SEQ,
   else the default of RULESET (the ledger's; read from CHAIN when not given)."
  (let ((found nil) (at -1))
    (dolist (u chain)
      (when (and (<= at (up:update-seq u) record-seq) (eq (ignore-errors (op:update-type u)) :quorum-add-member))
        (let ((o (ignore-errors (op:update-op u))))
          (when (and o (same-x-p (op:field o :quorum-member) member33))
            (setf found (op:field o :dispute-response-blocks) at (up:update-seq u))))))
    (or found (lg:dispute-response-blocks ruleset))))

(defun own-challenge-of (proof chain key33 &optional upto)
  "The first QuorumChallenge (lowest sequence) among CHAIN, updates of a ledger KEY33 operates, that
   KEY33 signed and that names the spend the lapsed vault-spend PROOF is about (its ledger, txid and
   anchor); only at or below sequence UPTO when given.  NIL when there is none."
  (let* ((ev (getf proof :evidence))
         (tx (btx:parse-tx (bw:make-reader (hex->bytes (getf ev :spend-tx-hex)))))
         (txid (btx:tx-txid tx)) (anchor (rot:anchor-of tx)) (spent (hex->bytes (getf ev :spent-ledger-id)))
         (found nil))
    (dolist (u chain found)
      (when (and (or (null upto) (<= (up:update-seq u) upto))
                 (or (null found) (< (up:update-seq u) (up:update-seq found)))
                 (same-x-p (up:update-operator-id u) key33))
        (let ((o (challenge-op u)))
          (when (and o (equalp (op:field o :challenged-ledger-id) spent) (equalp (op:field o :challenged-txid) txid)
                     (equalp (op:field o :challenged-anchor) anchor))
            (setf found u)))))))

(defun dereliction-opens (original visibility chain key33 upto spend-window)
  "The height at which the window of KEY33's dereliction on ORIGINAL opens (DEP-23 §10): VISIBILITY's
   signed height.  But a proof that a spend challenge lapsed has no verdict at a key before the end
   of that key's own challenge window, and until then the key enters it nowhere (DEP-06 §Spend
   challenge, The window is the judge's own): for such an ORIGINAL that KEY33 challenged itself on
   CHAIN, its own ledger, at or below sequence UPTO (OWN-CHALLENGE-OF), the window opens no earlier
   than that challenge's signed height plus w.  SPEND-WINDOW (original) -> w, the spent ledger's
   window, from the caller's copy of that ledger.  Every height is one KEY33 signed.
   (values height own-challenge), or (values NIL :unknown) when w is needed and cannot be told."
  (let ((own (and (lapsed-spend-p original) (ignore-errors (own-challenge-of original chain key33 upto)))))
    (if (null own)
        (values (up:update-block-height visibility) nil)
        (let ((w (and spend-window (funcall spend-window original))))
          (if (integerp w)
              (values (max (up:update-block-height visibility) (+ (up:update-block-height own) w)) own)
              (values nil :unknown))))))

(defun make-dispute-dereliction-proof (member33 ledger-id32 declared-ledger-id32 original-proof disclosure-update record-path
                                       link-update quorum-begin-update visibility-update member-active-update)
  "DEP-06, against MEMBER33 on LEDGER-ID32, a ledger it operates.  DISCLOSURE-UPDATE: a co-key's
   DisputeEnter carrying ORIGINAL-PROOF on its own declared ledger; RECORD-PATH: the updates after
   it there, up to the one a cosignature on LINK-UPDATE cites.  LINK-UPDATE and
   MEMBER-ACTIVE-UPDATE are on DECLARED-LEDGER-ID32, the ledger MEMBER33 declared to the defrauded
   ledger's vault record QUORUM-BEGIN-UPDATE (a QuorumBegin or QuorumRemoval);
   VISIBILITY-UPDATE is the defrauded ledger's.  Every element is signed: no embedding."
  (list :type :dispute-dereliction :accused (bytes->hex member33) :ledger-id (bytes->hex ledger-id32)
        :evidence (list :original-proof original-proof
                        :original-fraud-hash (bytes->hex (proof-hash original-proof))
                        :disclosure-update (bytes->hex (up:encode-update disclosure-update))
                        :quorum-begin-update (bytes->hex (up:encode-update quorum-begin-update))
                        :visibility-update (bytes->hex (up:encode-update visibility-update))
                        :member-ledger-id (bytes->hex declared-ledger-id32)
                        :member-pubkey (bytes->hex member33)
                        :member-active-sequence (up:update-seq member-active-update)
                        :link-sequence (up:update-seq link-update)
                        :record-path (mapcar (lambda (u) (bytes->hex (up:encode-update u))) record-path))))

(defun verify-dispute-dereliction (proof member-history &key declared-updates defrauded-updates verify-original spend-window
                                                             (output-in-block #'no-chain-view) (prefix-ledger-fn #'lg:replay))
  "DEP-06's seven checks.  SPEND-WINDOW: as DERELICTION-OPENS takes it (an original that is a lapsed
   vault spend the accused challenged itself opens its window when that challenge's window ends).
    MEMBER-HISTORY: the verifier's copy of the ledger PROOF names (the one
   the accused is convicted on); DECLARED-UPDATES: its copy of member_ledger_id; DEFRAUDED-UPDATES:
   its copy of the defrauded ledger D.  Fails closed without them.  VERIFY-ORIGINAL (proof) ->
   (values ok reason unknown) judges an original whose evidence is not on D (a non-conforming
   cosignature, a vault spend, a refusal: the fault is on another ledger, or on chain); without
   one such an original is a type this verifier cannot verify, and is rejected.
   (values ok reason unknown): UNKNOWN is :UNKNOWN when a copy does not reach what the proof names yet."
  (handler-case
      (flet ((no (fmt &rest args) (return-from verify-dispute-dereliction (values nil (apply #'format nil fmt args))))
             (later (fmt &rest args) (return-from verify-dispute-dereliction (values nil (apply #'format nil fmt args) :unknown)))
             (same (a b) (equalp (up:encode-update a) (up:encode-update b))))
        (let* ((original (or (e proof :original-proof) (no "no original proof")))
               (h (proof-hash original))
               (mk (hex->bytes (getf proof :accused)))
               (d-id (hex->bytes (getf original :ledger-id)))
               (l-hex (or (e proof :member-ledger-id) (no "no member_ledger_id")))
               (l-id (hex->bytes l-hex))
               (disc (up:decode-update (hex->bytes (e proof :disclosure-update))))
               (disc-op (op:decode-operation (up:update-message disc)))
               (path (map 'list (lambda (x) (up:decode-update (hex->bytes x))) (e proof :record-path)))
               (rec (up:decode-update (hex->bytes (e proof :quorum-begin-update))))
               (rec-op (op:decode-operation (up:update-message rec)))
               (vis* (up:decode-update (hex->bytes (e proof :visibility-update))))
               (link-seq (or (e proof :link-sequence) (no "no link_sequence: not the linked form")))
               (active-seq (e proof :member-active-sequence))
               (d-updates (remove-if-not (lambda (u) (equalp (up:update-ledger-id u) d-id)) defrauded-updates))
               (l-updates (remove-if-not (lambda (u) (equalp (up:update-ledger-id u) l-id)) declared-updates)))
          (unless (and (e proof :member-pubkey) (string-equal (e proof :member-pubkey) (getf proof :accused)))
            (no "member_pubkey is not the accused"))
          ;; 1. a real fraud, proven by what the accused extended
          (when (eq (getf original :type) :dispute-dereliction) (no "the original proof is itself a DisputeDereliction"))
          (unless (string-equal (e proof :original-fraud-hash) (bytes->hex h)) (no "original_fraud_hash is not the carried proof's hash"))
          (unless d-updates (later "we hold none of the defrauded ledger's updates"))
          (let* ((vis (or (find vis* d-updates :test #'same) (later "the visibility update is not in our copy of the defrauded ledger")))
                 (d-chain (chain-back-from vis d-updates))       ; newest first, VIS at its head
                 (before-vis (reverse (rest d-chain))))
            (multiple-value-bind (ok why unknown)
                (if (and verify-original
                         (member (getf original :type) '(:non-conforming-cosignature :unauthorized-vault-spend :vault-signature-refusal)))
                    (funcall verify-original original)
                    (verify-proof original :history before-vis :output-in-block output-in-block :prefix-ledger-fn prefix-ledger-fn))
              (unless ok (return-from verify-dispute-dereliction
                           (values nil (format nil "the original proof does not verify on what the accused extended: ~a" why) unknown))))
            ;; 2. the disclosure
            (unless (and (eq (op:operation-type disc-op) :dispute-enter) (up:verify-operator-signature disc))
              (no "the disclosure is not a signed DisputeEnter"))
            (unless (and (equalp (op:field disc-op :fraud-proof-hash) h)
                         (let ((p (disclosed-proof disc))) (and p (equalp (proof-hash p) h))))
              (no "the disclosure does not carry the proof and its hash"))
            (when (same-x-p (up:update-operator-id disc) mk) (no "the accused recorded the disclosure: it acted"))
            ;; 3. the record whose vault governs at the visibility update
            (let ((governing (find-if (lambda (u) (member (ignore-errors (op:update-type u)) '(:quorum-begin :quorum-removal))) (rest d-chain))))
              (unless (and governing (same governing rec)) (no "quorum_begin_update is not the record of D whose vault governs at visibility_update")))
            (let* ((keys (append (op:field rec-op :quorum-members) (op:field rec-op :quorum-standbys)))
                   (ids (op:field rec-op :quorum-member-ledger-ids))
                   (seat (position mk keys :test #'same-x-p)))
              (unless seat (no "the accused holds no seat in that record's vault"))
              (unless (member (up:update-operator-id disc) keys :test #'same-x-p) (no "the discloser holds no seat in that record's vault"))
              (unless (and (< seat (length ids)) (stringp (elt ids seat)) (string-equal (elt ids seat) l-hex))
                (no "member_ledger_id is not the ledger that record lists for the accused")))
            ;; the ledger it is convicted on is one it operates: our copy holds an update it signed
            ;; there as the operator (a vault key signs only removals and seats).  That it still
            ;; holds the seat is for whoever removes it to check.
            (unless (let ((id (hex->bytes (getf proof :ledger-id))))
                      (find-if (lambda (u) (and (equalp (up:update-operator-id u) mk) (equalp (up:update-ledger-id u) id)
                                                (not (member (ignore-errors (op:update-type u)) '(:quorum-removal :operator-seat)))
                                                (up:verify-operator-signature u)))
                               member-history))
              (no "the accused does not operate the ledger named"))
            ;; 4. the record path, and the link
            (loop for (a b) on (cons disc path) while b
                  unless (and (equalp (up:update-prev-hash b) (up:chain-hash a)) (= (up:update-seq b) (1+ (up:update-seq a)))
                              (equalp (up:update-ledger-id b) (up:update-ledger-id a)))
                    do (no "the record path does not chain from the disclosure"))
            (let* ((signed (remove-if-not (lambda (u) (same-x-p (up:update-operator-id u) mk)) l-updates))
                   (active (or (find-if (lambda (u) (and (eql (up:update-seq u) active-seq) (up:verify-operator-signature u))) signed)
                               (later "no update at member_active_sequence signed by the accused in our copy of member_ledger_id")))
                   ;; only what its activity extends: a rival signed beside its chain answers nothing
                   (l-chain (chain-back-from active l-updates))
                   (link (or (find link-seq l-chain :key #'up:update-seq) (later "no update at link_sequence in our copy of member_ledger_id"))))
              (unless (and (same-x-p (up:update-operator-id link) mk) (up:verify-operator-signature link))
                (no "the update at link_sequence is not signed by the accused"))
              (unless (member-link-in link nil (content-hashes (last (cons disc path))))
                (no "no valid cosignature on the update at link_sequence cites the record path's last update"))
              ;; 5. visibility: the accused extended D citing its own ledger at or past the link.
              ;; An update of the operator the proof accuses: what a vault key records on D (its
              ;; removal, the seat after it) and what a later operator signs are not "that
              ;; operator's" (DEP-23 §4), and a key that entered its DisputeEnter and then signed the
              ;; removal has done all that is asked of it.
              (unless (same-x-p (up:update-operator-id vis) (hex->bytes (getf original :accused)))
                (no "visibility_update is not an update of the operator the proof accuses"))
              (let ((seen (or (member-link-in vis mk (content-hashes (remove-if (lambda (u) (< (up:update-seq u) link-seq)) l-chain)))
                              (no "no cosignature by the accused on visibility_update cites its ledger at or past link_sequence")))
                    (window (member-response-blocks before-vis mk (up:update-seq rec))))
                ;; 6. active past its own window
                (when (lg:establishment-p (op:update-op active)) (no "the update at member_active_sequence only re-establishes a quorum"))
                (multiple-value-bind (opens own) (dereliction-opens original vis l-chain mk (up:update-seq active) spend-window)
                  (unless opens
                    (later "the accused challenged the spend itself, and the spent ledger's window is not known here: its window opens when that one ends"))
                  (when (< (up:update-block-height active) (+ opens window))
                    (if (and own (> opens (up:update-block-height vis)))
                        (no "member-active block only ~a past the end of the accused's own challenge window (block ~a); its window is ~a"
                            (- (up:update-block-height active) opens) opens window)
                        (no "member-active block only ~a past visibility; its window is ~a"
                            (- (up:update-block-height active) (up:update-block-height vis)) window))))
                ;; 7. its answer: a DisputeEnter carrying the proof, on its declared ledger, in time.  In
                ;; whichever form (DEP-06: one fault earns one entry): by its hash, a discloser that wrote
                ;; the proof with another parity byte convicted a key that had entered it.
                (when (some (lambda (u) (and (< seen (up:update-seq u)) (<= (up:update-seq u) (up:update-seq active))
                                             (same-x-p (up:update-operator-id u) mk)
                                             (let ((p (disclosed-proof u)))
                                               (and p (equalp (same-fault-key p) (same-fault-key original))))))
                            l-chain)
                  (no "the accused recorded a DisputeEnter carrying the proof before member_active_sequence"))
                (values t nil))))))
    (error (c) (values nil (princ-to-string c)))))

;;; Unauthorised vault spend.  Everything is checked from chain data and the spent
;;; ledger's own history: the signatures are the evidence, so no embedding.

(defun parse-prevouts (strings)
  (coerce (loop for str in (coerce strings 'list)
                collect (let ((c (position #\: str)))
                          (cons (digits->int str :end c) (hex->bytes (subseq str (1+ c))))))
          'vector))

(defun rotation-rungs (o)
  "DEP-03 §Fee ladder: the txids of QuorumBegin O's rungs, rung 0 first; a QuorumBegin with no
   rotation_rungs names one, its new_outpoint_txid."
  (let ((r (op:field o :rotation-rungs)))
    (if (and r (plusp (length r)) (zerop (mod (length r) 32)))
        (loop for i from 0 below (length r) by 32 collect (subseq r i (+ i 32)))
        (list (op:field o :new-outpoint-txid)))))

(defun spent-vault (history governing-seq &key (make-vault #'rs:build-reserves))
  "(values reserves rung-txids vout operator33 ruleset) for the QuorumBegin at GOVERNING-SEQ in
   HISTORY (the spent ledger's chain, any order), or NIL.  The vault is output VOUT of whichever
   rung confirmed (DEP-03 §Fee ladder); RULESET is the one that QuorumBegin names, which judges
   spends of its vault (DEP-18)."
  (let ((operator nil) (qb nil) (prior nil) (seat nil))
    ;; One pass, decoding only the updates it needs (the type is cached on each update).
    (dolist (u history)
      (case (ignore-errors (op:update-type u))
        (:ledger-open (when (and (null operator) (zerop (up:update-seq u)))
                        (setf operator (op:field (op:update-op u) :operator-id))))
        ;; DEP-23 §8.4: the key seated last at or below the governing record operates its vault
        (:operator-seat (when (and (<= (up:update-seq u) governing-seq)
                                   (or (null seat) (> (up:update-seq u) (up:update-seq seat))))
                          (setf seat u)))
        (:quorum-begin (cond ((and (null qb) (eql (up:update-seq u) governing-seq)) (setf qb (op:update-op u)))
                             ;; the QuorumBegin a removal's vault takes its ruleset and expiry from
                             ((and (< (up:update-seq u) governing-seq) (or (null prior) (> (up:update-seq u) (up:update-seq prior))))
                              (setf prior u))))
        ;; DEP-23 §5: a QuorumRemoval makes a vault too, of the keys it leaves
        (:quorum-removal (when (and (null qb) (eql (up:update-seq u) governing-seq))
                           (setf qb (op:update-op u))))))
    (when seat (setf operator (up:update-operator-id seat)))
    (when (and qb operator)
      (let* ((terms (if (op:field qb :protocol-version) qb (and prior (op:update-op prior))))
             (ruleset (and terms (op:field terms :protocol-version))))
        (values (funcall make-vault :operator operator :members (op:field qb :quorum-members) :standbys (op:field qb :quorum-standbys)
                                    :ledger-hash (op:field qb :ledger-hash) :quorum-expiry (and terms (op:field terms :quorum-expiry))
                                    :ruleset (or ruleset lg:+current-ruleset+))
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

(defun rotation-answer (updates anchor txid reserves &key seats)
  "The update among UPDATES that could answer an anchored spend of RESERVES' vault, or NIL: a
   QuorumBegin or QuorumRemoval whose previous_hash is ANCHOR, whose rungs include TXID, and that
   is final by the vault's keys (ANSWER-COSIGN-NEED valid cosignatures by them; a QuorumBegin is
   signed by the ledger's operator at that update too: DEP-06 §Spend challenge).  SEATS are the
   ledger's OperatorSeats: a key seated after the vault was made (DEP-23 §8.4) rotates it, so the
   operator at a QuorumBegin is the recorder of the seat last below it, else the vault's.  A
   candidate only: the record names the spend, and a record that only names a txid excuses
   nothing.  The judge rebuilds the spend from it (DEP-23 §4; the node's ANSWER-REBUILDS-P)."
  (flet ((operator-at (u)
           (let ((seat nil))
             (dolist (s seats)
               (when (and (< (up:update-seq s) (up:update-seq u)) (or (null seat) (> (up:update-seq s) (up:update-seq seat))))
                 (setf seat s)))
             (if seat (up:update-operator-id seat) (rs:reserves-operator reserves)))))
    (multiple-value-bind (keys needed) (answer-cosign-need reserves)
      (find-if (lambda (u)
                 (let* ((type (ignore-errors (op:update-type u)))
                        (o (and (member type '(:quorum-begin :quorum-removal)) (ignore-errors (op:update-op u)))))
                   (and o
                        (equalp (up:update-prev-hash u) anchor)
                        (member txid (rotation-rungs o) :test #'equalp)
                        (or (eq type :quorum-removal)
                            (and (same-x-p (up:update-operator-id u) (operator-at u)) (up:verify-operator-signature u)))
                        (>= (key-cosignatures u keys) needed))))
               updates))))


(defun answer-cosign-need (reserves)
  "(values keys needed): the x-only keys of RESERVES' vault and its threshold T (DEP-23 §3), the
   valid cosignatures by them a record must carry to be final."
  (values (rs:reserves-keys reserves) (rs:reserves-threshold reserves)))

(defun key-cosignatures (update keys)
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
  "Run the witness of the input of TX spending (TXID, VOUT) against RESERVES's leaf; TXID may be
   a list (the rungs of a fee ladder, DEP-03).  (values signer-xonly-list input-index): the keys
   whose Schnorr signature verifies over the script-path sighash, provided at least the vault's
   threshold did; else NIL."
  (let* ((txids (if (and (consp txid) (not (typep txid 'vector))) txid (list txid)))
         (idx (position-if (lambda (i) (and (member (btx:txin-prev-hash i) txids :test #'equalp) (= (btx:txin-prev-index i) vout)))
                           (btx:tx-inputs tx)))
         (stack (and idx (nth idx (btx:tx-witnesses tx))))
         (n (length stack)))
    (when (and idx (>= n 3))
      (let ((leaf (nth (- n 2) stack)))
        (when (and (equalp leaf (rs:reserves-leaf reserves))
                   (equalp (nth (1- n) stack) (rs:reserves-control-block reserves)))
          (let* ((sigs (reverse (subseq stack 0 (- n 2))))
                 (msg (rot:leaf-sighash tx idx prevouts leaf))
                 (signers (loop for k in (rs:reserves-keys reserves) for sig in sigs
                                when (and (= (length sig) 64) (schnorr:schnorr-verify k msg sig)) collect k)))
            (when (>= (length signers) (rs:reserves-threshold reserves))
              (values signers idx))))))))

(defun verify-unauthorized-vault-spend (proof spent-history height-of-block &key answered-fn (answers-readable t)
                                                                               (output-in-block #'no-chain-view) standing)
  "DEP-06 UnauthorizedVaultSpend.  SPENT-HISTORY is what we hold of the spent ledger (any order).
   The accused must have signed (to threshold) a spend of the vault (output 0 of a rung of the
   governing QuorumBegin) confirmed in the block the proof names.  Unanchored form: the spend
   carries no anchor.  Lapsed form: its anchor H was challenged by CHALLENGE-UPDATE, and
   LAPSE-BLOCK-HASH is a block (HEIGHT-OF-BLOCK) at least the spent ledger's service window past
   the later of the challenge and the spend.  ANSWERED-FN (txid anchor reserves spend-height)
   -> true when the verifier knows an answer (a QuorumBegin or QuorumRemoval that rebuilds the
   spend); a known answer rebuts the lapsed form.
   ANSWERS-READABLE is false when the verifier could not read every place DEP-06 says answers go
   (the relays and its own store): a lapsed form with no answer found is then no verdict, third
   value :UNKNOWN, never a conviction (DEP-06 §Spend challenge: a lapse is judged where answers
   are read).
   STANDING: the proof is judged as a final QuorumRemoval carries it (DEP-23 §5).  Its keys signed
   it once the challenge's window had ended, and it is conforming whatever is published afterwards:
   the lapsed form is then judged by the spend, the challenge and the lapse alone, and no answer,
   found or unread, rebuts it.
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
                 (multiple-value-bind (signers idx) (vault-spend-signers tx prevouts reserves rungs vvout)
                   (declare (ignore idx))
                   (cond ((null signers) (values nil "no witness on the vault input verifies"))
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
                                          ;; a final removal stands, whatever was published since
                                          (standing (values t nil))
                                          ((and answered-fn (funcall answered-fn txid anchor reserves spend-height))
                                           (values nil "the spend is answered"))
                                          ((not answers-readable)
                                           (values nil "no verdict: the places answers go could not be read" :unknown))
                                          (t (values t nil))))))))))))))))
    (error (c) (values nil (princ-to-string c)))))

;;; DEP-23 §10 VaultSignatureRefusal (§4 "Duty to sign").  A key of a vault saw a final record R
;;; of that vault (an update it signed reaches R), went on signing past its window, and R's move
;;; still lacks its signatures.  Everything that dates the refusal is signed by the accused; a key
;;; that signs nothing anywhere is absent, and no evidence can be built against it.

(defun update-signed-by-p (u key33)
  "KEY33 signed U: as its operator, or with a cosignature that verifies.  Second value: the
   cosignature, when that is how."
  (if (and (same-x-p (up:update-operator-id u) key33) (ignore-errors (up:verify-operator-signature u)))
      (values t nil)
      (let ((c (find key33 (up:update-cosignatures u) :key #'up:cosig-pubkey :test #'same-x-p)))
        (and c (ignore-errors (up:verify-cosignature u c)) (values t c)))))

(defun causal-step-p (a b &optional by)
  "DEP-06 §Broadcast, one link: B was signed after A.  B extends A on A's ledger, or a
   cosignature on B (BY's, when given) that verifies cites A.  Returns :extends or :cites."
  (cond ((and (equalp (up:update-ledger-id a) (up:update-ledger-id b)) (= (up:update-seq b) (1+ (up:update-seq a)))
              (equalp (up:update-prev-hash b) (up:chain-hash a)))
         :extends)
        ((let ((h (up:content-hash a)))
           (find-if (lambda (c) (and (equalp (up:cosig-member-ledger-hash c) h) (or (null by) (equalp (up:cosig-pubkey c) by))
                                     (ignore-errors (up:verify-cosignature b c))))
                    (up:update-cosignatures b)))
         :cites)))

(defun make-vault-signature-refusal-proof (accused33 record-update visibility-update active-update &optional causal-path)
  "DEP-23 §10, against ACCUSED33 on the ledger of RECORD-UPDATE (R, a final QuorumBegin or
   QuorumRemoval).  VISIBILITY-UPDATE: an update ACCUSED33 signed whose causal chain reaches R (R
   itself when it signed R); CAUSAL-PATH: the updates between the two, oldest first.
   ACTIVE-UPDATE: an update it signed past its window.  Every element is signed: no embedding."
  (flet ((hex (u) (bytes->hex (up:encode-update u))))
    (list :type :vault-signature-refusal :accused (bytes->hex accused33) :ledger-id (bytes->hex (up:update-ledger-id record-update))
          :evidence (list :record-update (hex record-update) :visibility-update (hex visibility-update)
                          :active-update (hex active-update) :causal-path (mapcar #'hex causal-path)))))

(defun vault-moves (history governing record)
  "The rung txids of every record in HISTORY (any order, any fork), and of RECORD, that moves the
   vault GOVERNING made: the next vault record on a chain from it.  A QuorumBegin that rotates
   nothing names GOVERNING's own outpoint, which is no move."
  (let ((made (rotation-rungs (op:update-op governing))))
    (remove-duplicates
     (loop for u in (cons record history)
           when (and (member (ignore-errors (op:update-type u)) '(:quorum-begin :quorum-removal))
                     (> (up:update-seq u) (up:update-seq governing))
                     (let ((before (find-if (lambda (x) (member (ignore-errors (op:update-type x)) '(:quorum-begin :quorum-removal)))
                                            (rest (chain-back-from u history)))))
                       (and before (equalp (up:chain-hash before) (up:chain-hash governing)))))
             append (remove-if (lambda (txid) (member txid made :test #'equalp)) (rotation-rungs (op:update-op u))))
     :test #'equalp)))

(defun verify-vault-signature-refusal (proof spent-history &key confirmed-fn answered-fn signable-fn (prefix-ledger-fn #'lg:replay))
  "DEP-23 §10's checks.  SPENT-HISTORY: the verifier's copy of the ledger PROOF names (any order).
   CONFIRMED-FN (txid) -> true when that transaction is confirmed on the verifier's chain; without
   one there is no verdict.  ANSWERED-FN (record-update accused33) -> true when the verifier holds
   the accused's signatures on the record's rungs.  SIGNABLE-FN (record-update) -> NIL, or why the
   verifier itself would not sign the record's move (the rungs are not the ones it builds).
   (values ok reason unknown)."
  (handler-case
      (flet ((no (fmt &rest args) (return-from verify-vault-signature-refusal (values nil (apply #'format nil fmt args))))
             (later (fmt &rest args) (return-from verify-vault-signature-refusal (values nil (apply #'format nil fmt args) :unknown)))
             (same (a b) (equalp (up:encode-update a) (up:encode-update b))))
        (let* ((mk (hex->bytes (getf proof :accused)))
               (id (hex->bytes (getf proof :ledger-id)))
               (r (up:decode-update (hex->bytes (or (e proof :record-update) (no "no record_update")))))
               (r-op (op:decode-operation (up:update-message r)))
               (type (op:operation-type r-op))
               (vis (up:decode-update (hex->bytes (or (e proof :visibility-update) (no "no visibility_update")))))
               (active (up:decode-update (hex->bytes (or (e proof :active-update) (no "no active_update")))))
               (path (map 'list (lambda (x) (up:decode-update (hex->bytes x))) (e proof :causal-path)))
               (updates (remove-if-not (lambda (u) (equalp (up:update-ledger-id u) id)) spent-history)))
          ;; 1. R: a record of the ledger named, on our copy of it, final and conforming
          (unless (member type '(:quorum-begin :quorum-removal)) (no "record_update is not a QuorumBegin or a QuorumRemoval"))
          (unless (equalp (up:update-ledger-id r) id) (no "record_update is not on the ledger named"))
          (unless (up:verify-operator-signature r) (no "record_update is not signed by its recorder"))
          (let* ((pred (or (find-if (lambda (u) (and (= (up:update-seq u) (1- (up:update-seq r)))
                                                     (equalp (up:chain-hash u) (up:update-prev-hash r))))
                                    updates)
                           (later "the update the record extends is not in our copy of the ledger")))
                 (chain (chain-back-from pred updates))          ; newest first
                 (prefix (reverse chain))
                 (ledger (if (= (length prefix) (up:update-seq r))
                             (funcall prefix-ledger-fn prefix)
                             (later "our copy of the ledger does not reach back from the record")))
                 (governing (or (find-if (lambda (u) (member (ignore-errors (op:update-type u)) '(:quorum-begin :quorum-removal))) chain)
                                (no "the record moves no vault: the ledger has none before it")))
                 (vault (lg:vault-keys ledger)))
            (unless (if (eq type :quorum-begin)
                        (same-x-p (up:update-operator-id r) (lg:ledger-operator-key ledger))
                        (member (up:update-operator-id r) vault :test #'same-x-p))
              (no "the record is not recorded by the ledger's operator (a QuorumBegin) or a key of its vault (a QuorumRemoval)"))
            (multiple-value-bind (required signers) (lg:cosign-requirement ledger r-op (up:update-block-height r))
              (multiple-value-bind (ok why) (up:verify-cosignatures r :quorum (mapcar #'lg:member-pubkey signers) :threshold required)
                (unless ok (no "the record is not final: ~a" why))))
            (handler-case (lg:apply-update ledger r)
              (lg:ledger-error (c) (no "the record does not conform: ~a" c)))
            (let ((moves (vault-moves updates governing r)))
              (unless (intersection (rotation-rungs r-op) moves :test #'equalp) (no "the record names no move of the vault"))
              (let ((why (and signable-fn (funcall signable-fn r))))
                (when why (no "the record's move is not one a key signs: ~a" why)))
              ;; 2. the accused holds a key of the vault the record's move spends
              (unless (member mk vault :test #'same-x-p) (no "the accused holds no key of the vault the record's move spends"))
              ;; 3. visibility: an update the accused signed, whose causal chain reaches R
              (multiple-value-bind (signed cosig) (update-signed-by-p vis mk)
                (unless signed (no "visibility_update is not signed by the accused"))
                (let ((steps (append (list r) path (list vis))))
                  (cond ((same vis r) (when path (no "a causal path from the record to itself")))
                        (t (loop for (a b . more) on steps while b
                                 ;; the last link is one the accused signed over: as the operator it
                                 ;; signs every cosignature, as a cosigner only its own
                                 unless (if (or more (null cosig))
                                            (causal-step-p a b)
                                            (or (eq (causal-step-p a b) :extends) (causal-step-p a b mk)))
                                   do (no "the causal chain does not lead from the record to visibility_update"))))))
              ;; 4. active past its own window
              (unless (update-signed-by-p active mk) (no "active_update is not signed by the accused"))
              (let ((window (member-response-blocks prefix mk (up:update-seq governing) (lg:ledger-active-ruleset ledger))))
                (when (< (up:update-block-height active) (+ (up:update-block-height vis) window))
                  (no "active_update is only ~a blocks past visibility_update; its window is ~a"
                      (- (up:update-block-height active) (up:update-block-height vis)) window)))
              ;; 5. answered: the accused's signatures on the record's rungs, whenever given
              (when (and answered-fn (funcall answered-fn r mk)) (no "answered: the accused signed the record's rungs"))
              ;; 6. lapsed: an authorised move of that vault confirmed
              (unless confirmed-fn (later "no chain view: whether a move of the vault confirmed cannot be said"))
              (when (some confirmed-fn moves) (no "lapsed: a move of the vault has confirmed"))
              (values t nil)))))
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
   it has operated the ledger, up to SEQ: each it began, at a signed height at or below HEIGHT when given.  A quorum since replaced counts: an offer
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
        ;; DEP-23 §8.4: the drawn key takes the seat, and inherits the quorum in force
        (:operator-seat
         (setf operator (up:update-operator-id u) seats quorum))))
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
                                       :standbys (op:field qb :quorum-standbys)   ; DEP-23 §3: the vault's keys are both
                                       :ledger-hash (op:field qb :ledger-hash) :quorum-expiry (op:field qb :quorum-expiry)
                                       :ruleset (or (op:field qb :protocol-version) lg:+current-ruleset+)))))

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
   spend (\"SPENT-ID:TXID\").  Else NIL."
  (when (lapsed-spend-p proof)
    (format nil "~(~a~):~a" (e proof :spent-ledger-id) (bytes->hex (btx:tx-txid (btx:parse-tx (bw:make-reader (hex->bytes (e proof :spend-tx-hex)))))))))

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
   carried by a DisputeEnter are this evidence alone."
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


(defun verify-proof (proof &key history (output-in-block #'no-chain-view) (prefix-ledger-fn #'lg:replay) (source-chains #'no-source-chain) beside spend-window)
  "(values ok reason) from PROOF's own evidence and the accused's HISTORY; third value :UNKNOWN when it
   cannot be judged yet (NO-VERDICT), which is no reason to reject it."
  (case (getf proof :type)
    (:equivocation (verify-equivocation proof history :prefix-ledger-fn prefix-ledger-fn :beside beside))
    (:non-conforming-update (verify-non-conforming-update proof history :prefix-ledger-fn prefix-ledger-fn :spend-window spend-window))
    (:dispute-dereliction (values nil "dereliction needs the ledgers it names: verify-dispute-dereliction"))
    (:vault-signature-refusal (values nil "a refusal needs the verifier's chain: verify-vault-signature-refusal"))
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
                         ((member k '(:record-path :causal-path)) (coerce v 'vector))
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

(defparameter +hex-fields+ '(:spend-block-hash :lapse-block-hash :confirmed-at-block-hash :deposit-id))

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
                                                     ((member kk '(:record-path :causal-path)) (coerce v 'list))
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


(defun proof-history-needs (proof)
  "DEP-06: the ledger sequences PROOF's evidence rests on, as ((ledger-id-hex . seq) ...): a
   verifier whose replica of that ledger stops short of SEQ cannot judge the proof yet, and a
   failed verdict then means \"history missing\", not \"invalid\".  A non-conforming update at
   seq N follows one at N-1 at the latest.  The reference's FraudProof::history_needs."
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
      ;; the record is carried; it binds to the ledger through the update it extends
      (:vault-signature-refusal (let ((s (funcall seq-of :record-update))) (funcall need id (and s (1- s)))))
      (:dispute-dereliction
       (append (funcall need (getf ev :member-ledger-id) (getf ev :member-active-sequence))
               (let ((o (getf ev :original-proof))) (funcall need (and o (getf o :ledger-id)) (funcall seq-of :visibility-update)))))
      (:stale-cosignature (append (funcall need id (getf ev :stale-update-sequence))
                                  (funcall need (getf ev :member-ledger-id) (getf ev :member-later-sequence))))
      ((:uncredited-onchain-payment :uncredited-lightning-payment)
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


;;; DEP-23 §5: the keys a proof convicts, which its removal removes.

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
                          (msg (rot:leaf-sighash tx idx prevouts leaf)))
                     ;; 64 bytes: the default hash type, the only one a vault's signers use
                     (loop for k in keys for sig in sigs
                           when (and (= (length sig) 64) (ignore-errors (schnorr:schnorr-verify k msg sig))) collect k)))))

(defun update-signer-keys (update)
  "The x-only keys that signed UPDATE: its operator and every cosigner whose cosignature verifies.
   The operator's signature does not cover the pubkey beside a cosignature: a copy could name an
   honest key there."
  (cons (up:x-only (up:update-operator-id update))
        (loop for c in (up:update-cosignatures update)
              when (ignore-errors (up:verify-cosignature update c)) collect (up:x-only (up:cosig-pubkey c)))))

(defmethod cl-deposits.chain:spend-signers ((c cl-deposits.chain:bitcoin) tx spent) (witness-signer-keys tx spent))

(defun proof-accused-keys (proof)
  "The x-only keys PROOF convicts, from its own evidence: its accused, plus the
   signers of the faulty update (non-conforming update or cosignature), the keys that signed both
   updates when the two extend different updates (equivocation), or the spend's witness signers (unauthorised vault spend).  An omission
   (an uncredited payment) convicts only its accused."
  (let ((accused (ignore-errors (up:x-only (hex->bytes (getf proof :accused)))))
        (more (ignore-errors
               (case (getf proof :type)
                 ((:non-conforming-update :non-conforming-cosignature)
                  (update-signer-keys (up:decode-update (hex->bytes (e proof :fault-update-hex)))))
                 (:equivocation
                  ;; A cosigner signs every draft that chains onto its tip, and an operator may ask
                  ;; for several at one sequence (DEP-05 §Cosign Rounds): its cosignature on two
                  ;; updates that extend ONE update says nothing against it.  Its replica holds one
                  ;; update at a sequence, so cosignatures on updates that extend two do.
                  (let* ((ua (up:decode-update (hex->bytes (e proof :update-a-hex))))
                         (ub (up:decode-update (hex->bytes (e proof :update-b-hex)))))
                    (when (or (not *cosignatures-decide*)
                              (not (equalp (up:update-prev-hash ua) (up:update-prev-hash ub))))
                      (intersection (update-signer-keys ua) (update-signer-keys ub) :test #'equalp))))
                 (:unauthorized-vault-spend
                  (witness-signer-keys (btx:parse-tx (bw:make-reader (hex->bytes (e proof :spend-tx-hex))))
                                       (parse-prevouts (e proof :prevouts))))))))
    (remove-duplicates (remove nil (cons accused more)) :test #'equalp)))
