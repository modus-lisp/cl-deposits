;;;; src/conformance.lisp — DEP-16 conformance: what a depositor's signature allows.
;;;;
;;;; The fold (ledger.lisp) keeps the books; it does not know who may move a
;;;; deposit.  An operation that spends or re-keys a deposit carries the
;;;; depositor's witness, a nonce and an expiry, and three rules decide whether
;;;; it may apply at a height:
;;;;
;;;;   ExpiryPassed  expiry < height: the signature is past its validity window
;;;;   NonceReplay   the deposit saw this nonce with an expiry still >= height
;;;;   Unauthorized  the witness does not satisfy the deposit's descriptor
;;;;
;;;; (the reference: deposits-protocol ledger_state check_conformance).  These
;;;; are ledger rules, not operator courtesy.  Until they were checked here, cl
;;;; cosigners and replicas never ran them: a cl operator could lock a deposit
;;;; with no witness at all, or replay a depositor's signed lock, and its cl
;;;; members cosigned it.

(defpackage #:cl-deposits.conformance
  (:use #:cl #:cl-deposits.util)
  (:local-nicknames (#:op #:cl-deposits.operation) (#:lg #:cl-deposits.ledger)
                    (#:d16 #:cl-deposits.dep16) (#:d17 #:cl-deposits.dep17))
  (:export #:violation #:authorized-p #:ledger-form #:form-under #:witness-refusal #:resign-ruleset #:nonce-verdict #:operation-deposit-id #:signed-sighash #:cosign-expiry-verdict #:op-expiry-for #:expiry-window-refusal #:+default-max-op-expiry-blocks+
           #:descriptor-refusal #:pending-id-refusal #:lock-id-refusal #:lock-timeout-refusal #:lock-timeout-over #:lock-timeout-cap #:+default-max-transfer-timeout-blocks+))
(in-package #:cl-deposits.conformance)

(defun field (o name) (ignore-errors (op:field o name)))

(defun snapshot (d height)
  (d16:make-snapshot :balance (lg:deposit-balance d)
                     :blocks-since-activity (max 0 (- height (lg:deposit-last-activity-block d)))
                     :blocks-since-open (max 0 (- height (lg:deposit-opened-at-block d)))
                     :blocks-since-received (max 0 (- height (lg:deposit-last-received-block d)))
                     :height height))

;;; DEP-17 §the ledger-bound preimage.  The form a signature takes on a ledger follows the ruleset in
;;; force before the update that carries the operation.  The reference is deposits-protocol
;;; signing_form.rs.

(defun form-under (ruleset ledger-id)
  "The form of a depositor's signature on LEDGER-ID (bytes) under RULESET: the ledger id, or NIL."
  (and (lg:ruleset-rule-p ruleset :ledger-bound-signatures) ledger-id))

(defun ledger-form (ledger)
  (form-under (lg:ledger-active-ruleset ledger) (lg:ledger-id ledger)))

(defun witness-refusal (ledger o d height)
  "NIL when deposit D's descriptor authorizes O on LEDGER, else why not.  One signed in the other
   form is refused like any wrong signature; the marker tells the wallet to sign again, and for which
   ruleset (§across the switch)."
  (let ((form (ledger-form ledger)))
    (cond ((authorized-p form o d height) nil)
          ((authorized-p (if form nil (lg:ledger-id ledger)) o d height)
           (format nil "the depositor's witness does not authorize this operation: signed in the form of another ruleset, sign again [resign ruleset=~a]"
                   (lg:ledger-active-ruleset ledger)))
          (t "the depositor's witness does not authorize this operation"))))

(defun resign-ruleset (err)
  "The ruleset a refusal says to sign again for (WITNESS-REFUSAL's marker, or the reference's), or NIL."
  (let* ((tag "[resign ruleset=") (at (and (stringp err) (search tag err)))
         (end (and at (position #\] err :start at))))
    (and end (subseq err (+ at (length tag)) end))))

(defun authorized-p (form o d height)
  "Does deposit D's descriptor authorize operation O with O's witness, signed in FORM, at HEIGHT?"
  (let ((desc (lg:deposit-descriptor d)) (witness (field o :witness)))
    (if (d17:descriptor-key desc)
        (eq :ok (d17:verify-operation-witness form o desc witness))
        (multiple-value-bind (id type args nonce expiry) (d17:operation->dep16 o)
          (and id
               (let ((descriptor (handler-case (d16:parse-descriptor desc)
                                   ;; an unparseable descriptor authorizes nothing (as in the reference)
                                   (d16:eval-error () (return-from authorized-p nil))))
                     (op (d16:make-operation :form form :deposit-id id :op-type type :args args :nonce nonce :expiry expiry)))
                 (handler-case (d16:evaluate descriptor op (snapshot d height) (d16:witness-from-stack witness descriptor op))
                   (d16:eval-error () nil))))))))

(defun operator-violation (ledger o)
  "DEP-07 FeeCollect, which no depositor signs: the cadence the depositor accepted
   (FeeWindowNotElapsed) and the one-period assessment cap (FeeExceedsAssessment), both read
   from the pre-state deposit.  The cap is a rule of every ruleset (DEP-07, FINDINGS L6)."
  (when (eq (op:operation-type o) :fee-collect)
    (let ((d (gethash (field o :deposit-id) (lg:ledger-deposits ledger))))
      (when d
        (let ((next (+ (lg:deposit-last-fee-assessment d) (op:fees-frequency-blocks (lg:deposit-fees d))))
              (due (lg:fees-due d (field o :block-height))))
          (cond ((< (field o :block-height) next)
                 (format nil "FeeWindowNotElapsed: block ~a is before ~a" (field o :block-height) next))
                ((> (field o :amount) due)
                 (format nil "FeeExceedsAssessment: collected ~a, at most ~a due" (field o :amount) due))))))))

(defun violation (ledger o height)
  "NIL when operation O conforms at HEIGHT on LEDGER (its state before O), else
   a string naming the broken rule.  Depositor-signed operations: expiry, nonce and witness;
   FeeCollect: DEP-07's window and cap.  The fold judges everything else, including an unknown
   deposit and the operator-only transfer and invoice settlements."
  (if (eq (op:operation-type o) :batch)
      (batch-violation ledger o height)
      (or (operator-violation ledger o)
          (depositor-violation ledger o height)
          ;; DEP-09 §Transfer ID, confirmed-vault-v10: one lock for an id (until then policy alone).  After the signature:
          ;; a wallet that signed in the form of another ruleset is told that
          (and (lg:ruleset-rule-p (lg:ledger-active-ruleset ledger) :one-pending-id)
               (or (lock-id-refusal (lg:ledger-id ledger) o) (pending-id-refusal ledger o))))))

(defun batch-violation (ledger o height)
  "DEP-02 §Batch: every inner operation judged exactly as if it stood alone, in order, against the
   state the ones before it left.  An inner operation the fold refuses ends the walk: the fold
   reports that one itself."
  (unless (op:batch-refusal (field o :ops))
    (let ((l (lg:copy-ledger ledger)) (lg:*block-height* height))
      (lg::%release-expired-exits l height)
      (dolist (inner (field o :ops))
        (let ((v (violation l inner height)))
          (when v (return v)))
        (handler-case (lg:apply-operation l inner)
          (lg:ledger-error () (return nil)))))))

(defun depositor-violation (ledger o height)
  (when (d17:operation->dep16 o)
    (let* ((d (ignore-errors (lg:find-deposit ledger (or (field o :source-deposit-id) (field o :deposit-id)))))
           (nonce (field o :nonce)) (expiry (field o :expiry)))
      (cond ((null d) nil)
            ((and expiry (< expiry height)) (format nil "ExpiryPassed: expiry ~a is below height ~a" expiry height))
            ((and (integerp nonce) (lg:nonce-live-p (lg:deposit-nonces d) nonce height))
             (format nil "NonceReplay: nonce ~a" nonce))
            (t (let ((why (witness-refusal ledger o d height)))
                 (and why (format nil "Unauthorized: ~a" why))))))))

;;; DEP-05 §Operation expiry window: cosign policy, never conformance.  Within the quorum's window a
;;; member MUST cosign an otherwise valid depositor-signed operation; past it a member MAY refuse, and
;;; one the quorum cosigns anyway conforms.  Pinned by inspect/vectors/cosign_expiry_window.json,
;;; shared with deposits-rust (cosign_expiry_verdict).

(defparameter +default-op-expiry-margin+ 144 "What a wallet adds to its tip for an operation's expiry.")
(defparameter +default-max-op-expiry-blocks+ 1008 "The window an operator records in its QuorumBegins by default.")

(defun cosign-expiry-verdict (window expiry height)
  ":MUST-COSIGN when EXPIRY is at most HEIGHT + WINDOW or the quorum recorded no WINDOW (NIL), else
   :MAY-REFUSE.  HEIGHT is the carrying update's block_height, as the expiry rule reads it."
  (if (and window (> expiry (+ height window))) :may-refuse :must-cosign))

(defun op-expiry-for (tip window)
  "The expiry a wallet signs at TIP under a quorum whose window is WINDOW (NIL: unknown): tip + 144,
   never past the window."
  (+ tip (if window (min window +default-op-expiry-margin+) +default-op-expiry-margin+)))

(defun expiry-window-refusal (ledger o height cosign-beyond)
  "NIL, or why we do not cosign (or, as operator, build) depositor-signed O at HEIGHT on LEDGER: its
   expiry is past the active quorum's window and COSIGN-BEYOND (our policy) is false."
  (let* ((window (lg:ledger-max-op-expiry-blocks ledger))
         ;; a Batch is refused when any operation it carries would be
         (expiry (loop for leaf in (op:leaves o)
                       for e = (and (d17:operation->dep16 leaf) (field leaf :expiry))
                       when (and (integerp e) (eq (cosign-expiry-verdict window e height) :may-refuse))
                         return e)))
    (when (and expiry (not cosign-beyond))
      (format nil "ExpiryBeyondWindow: expiry ~a is past height ~a + max_op_expiry_blocks ~a (DEP-05: we may refuse)"
              expiry height window))))

;;; DEP-09 §Transfer Timeout Limits: cosign policy like the window above, never conformance.  A lock's
;;; timeout_height is at most the carrying update's block_height plus the least
;;; max_transfer_timeout_blocks a seated member declared (1008 when none did).  Pinned by
;;; inspect/vectors/lock_timeout_cap.json, shared with deposits-rust (lock_timeout_refusal).

(defparameter +default-max-transfer-timeout-blocks+ 1008)

(defun lock-timeout-cap (declared)
  "The cap from the members' declarations (integers or NIL)."
  (let ((caps (remove nil declared)))
    (if caps (reduce #'min caps) +default-max-transfer-timeout-blocks+)))

(defun lock-timeout-over (o cap height)
  "NIL, or why O in an update at HEIGHT is past CAP: a lock it carries (a TransferLock, an InvoiceLock
   naming a timeout; in a Batch, any of them) would hold funds past HEIGHT + CAP.  A HEIGHT of 0 (no
   chain view) objects to nothing."
  (let ((latest (loop for leaf in (op:leaves o)
                      for th = (and (member (op:operation-type leaf) '(:transfer-lock :invoice-lock))
                                    (field leaf :timeout-height))
                      when (integerp th) maximize th)))
    (when (and latest (plusp height) (> latest (+ height cap)))
      (format nil "LockTimeoutBeyondCap: timeout_height ~a is past block_height ~a + max_transfer_timeout_blocks ~a"
              latest height cap))))

(defun lock-timeout-refusal (ledger o height)
  "NIL, or why we do not cosign (or, as operator, build) O in an update at HEIGHT on LEDGER."
  (lock-timeout-over o (lock-timeout-cap (mapcar #'lg::member-max-transfer-timeout-blocks (lg:ledger-quorum-members ledger)))
                     height))

(defun pending-id-of (o)
  "(values kind id deposit-id opens) of the pending entry O opens, or ends; NIL for any other operation."
  (flet ((f (name) (field o name)))
    (case (op:operation-type o)
      (:transfer-lock (values "transfer_id" (f :transfer-id) (f :source-deposit-id) t))
      ((:transfer-complete :transfer-fail) (values "transfer_id" (f :transfer-id) nil nil))
      (:invoice-lock (values "payment_id" (f :payment-id) (f :deposit-id) t))
      ((:invoice-fulfill :invoice-fail) (values "payment_id" (f :payment-id) nil nil))
      (:onchain-lock (values "withdrawal_id" (f :withdrawal-id) (f :deposit-id) t))
      ((:onchain-fulfill :onchain-fail) (values "withdrawal_id" (f :withdrawal-id) nil nil))
      (:exit-request (values "exit_request_id" (sha256 (op:encode-operation o)) (f :deposit-id) t))
      (:exit-cancel (values "exit_request_id" (f :exit-request-id) nil nil)))))

(defun lock-id-refusal (ledger-id o)
  "NIL, or why the id of the TransferLock or OnchainLock O is not the hash of its terms (confirmed-vault-v10)."
  (let ((id (d17:lock-id ledger-id o)))
    (when (and id (not (equalp id (nth-value 1 (pending-id-of o)))))
      (format nil "LockIdMismatch: ~a ~a is not the hash of the lock's terms, ~a"
              (pending-id-of o) (bytes->hex (nth-value 1 (pending-id-of o))) (bytes->hex id)))))

(defun pending-id-refusal (ledger o &optional (paid (constantly nil)))
  "NIL, or why we do not cosign (or, as operator, build) O on LEDGER: it, or an operation of the Batch it is, locks
   under an id that another lock holds by then.  It names the deposit that does: a wallet that finds its own
   knows its earlier request went through.  Nor may an InvoiceLock name a payment that PAID (hash -> the deposit it
   was paid from) knows: a hash is paid once, and a second lock would be debited for the first one's payment."
  (let ((paid-here '()) (seen (make-hash-table :test #'equal)))     ; what the leaves before this one left: a deposit, or NIL for ended
    (dolist (leaf (op:leaves o))
      (multiple-value-bind (kind id deposit opens) (pending-id-of leaf)
        (when (eq (op:operation-type leaf) :invoice-fulfill) (push (cons id (field leaf :deposit-id)) paid-here))
        (when (eq (op:operation-type leaf) :invoice-lock)
          (let ((by (or (cdr (assoc id paid-here :test #'equalp)) (and (null (pending-holder ledger kind id)) (funcall paid id)))))
            (when (and by (not (gethash (cons kind (bytes->hex id)) seen)))
              (return (format nil "PaymentIdPaid: payment_id ~a was paid already, from deposit ~a" (bytes->hex id) (bytes->hex by))))))
        (when kind
          (let ((key (cons kind (bytes->hex id))))
            (when opens
              (multiple-value-bind (by known) (gethash key seen)
                (let ((holder (if known by (pending-holder ledger kind id))))
                  (when holder
                    (return (format nil "PendingIdTaken: ~a ~a is pending already, locked from deposit ~a" kind (bytes->hex id) (bytes->hex holder)))))))
            (setf (gethash key seen) (and opens deposit))))))))

(defun pending-holder (ledger kind id)
  "The deposit whose pending lock on LEDGER has ID."
  (flet ((of (table key) (getf (gethash id table) key)))
    (cond ((string= kind "transfer_id") (of (lg:ledger-pending-transfers ledger) :source))
          ((string= kind "payment_id") (of (lg:ledger-open-invoice-locks ledger) :deposit-id))
          ((string= kind "withdrawal_id") (of (lg:ledger-pending-withdrawals ledger) :deposit-id))
          (t (of (lg:ledger-pending-exits ledger) :deposit-id)))))

;;; DEP-16 §Descriptor validity.  Grounds for a member to refuse a cosignature and for an operator
;;; not to propose, never to convict: the descriptor is the depositor's own, and cl admitted
;;; invalid ones before the shared vector existed (inspect/vectors/descriptor_validity.json).
;;; The reference is deposits-protocol ledger_state check_conformance (UnparseableDescriptor,
;;; DescriptorTooLarge), which proves_non_conformance excludes.

(defun descriptor-refusal (ledger o)
  "NIL, or why a DepositOpen or DepositKeyRotate O may not be cosigned on LEDGER: its descriptor
   is invalid, or longer than the smallest max_descriptor_bytes a quorum member declared."
  (when (eq (op:operation-type o) :batch)
    (return-from descriptor-refusal (some (lambda (leaf) (descriptor-refusal ledger leaf)) (field o :ops))))
  (let ((text (case (op:operation-type o)
                (:deposit-open (field o :descriptor))
                (:deposit-key-rotate (field o :new-descriptor)))))
    (when text
      (or (let ((v (d16:descriptor-violation text)))
            (when v (format nil "UnparseableDescriptor: ~a" v)))
          (let ((caps (remove nil (mapcar #'lg::member-max-descriptor-bytes (lg:ledger-quorum-members ledger))))
                (len (length (sb-ext:string-to-octets text :external-format :utf-8))))
            (when (and caps (> len (reduce #'min caps)))
              (format nil "DescriptorTooLarge: ~a bytes, at most ~a" len (reduce #'min caps))))))))

;;; DEP-17 §duplicate delivery: what an operator does with a request whose operation reuses
;;; a nonce.  Pinned by inspect/vectors/nonce_delivery.json, shared with deposits-rust.

(defun nonce-verdict (accepted nonce expiry sighash height)
  "ACCEPTED is the deposit's accepted operations as (nonce expiry sighash) lists.  Returns
   :EXPIRED (expiry below HEIGHT), :DUPLICATE (the accepted operation with this nonce, still
   within its expiry, has this SIGHASH: the same operation delivered again), :REPLAY (a different
   operation reusing a live nonce) or :ACCEPT.  A lower nonce than the last is accepted."
  (let ((live (remove-if-not (lambda (a) (and (eql (first a) nonce) (>= (second a) height))) accepted)))
    (cond ((< expiry height) :expired)
          ((find sighash live :key #'third :test #'equalp) :duplicate)
          (live :replay)
          (t :accept))))

(defun operation-deposit-id (o)
  "The deposit a depositor-signed operation is signed for."
  (or (field o :source-deposit-id) (field o :deposit-id)))

(defun signed-sighash (form o)
  "The DEP-17 operation sighash O's depositor signs in FORM, or NIL for operations no depositor signs."
  (multiple-value-bind (id type args nonce expiry) (d17:operation->dep16 o)
    (when id (d17:operation-sighash (d17:operation-preimage form id type args nonce expiry)))))
