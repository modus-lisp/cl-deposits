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
  (:export #:violation #:unjudged-p #:authorized-p #:receive-refusal #:offer-terms-refusal #:json-term #:+receive-reorg-margin+ #:receive-args #:receive-preimage #:nonce-verdict #:operation-deposit-id #:signed-sighash #:cosign-expiry-verdict #:op-expiry-for #:expiry-window-refusal #:+default-max-op-expiry-blocks+
           #:descriptor-refusal #:pending-id-refusal #:repeated-hash-refusal #:script-hash #:lock-timeout-refusal #:lock-timeout-over #:lock-timeout-cap #:+default-max-transfer-timeout-blocks+))
(in-package #:cl-deposits.conformance)

(defun field (o name) (ignore-errors (op:field o name)))

(defun snapshot (d height)
  "What a deposit's descriptor reads of D, its state before the operation, at HEIGHT (DEP-16 §Value
   functions): the balance, the blocks since its last authorized operation (its last signed activity,
   DEP-20 §8) and since it was opened, and the height.  No ledger records a rolling window, the spending
   by path or the last credit: a reading of one has no verdict, and a descriptor that has one is not
   valid (§Descriptor validity)."
  (d16:make-snapshot :balance (lg:deposit-balance d)
                     :blocks-since-activity (max 0 (- height (lg::deposit-last-signed-activity d)))
                     :blocks-since-open (max 0 (- height (lg:deposit-opened-at-block d)))
                     :blocks-since-received :unread :rolling :unread :cumulative :unread
                     :height height))

(defun authorized-p (o d height)
  "Does deposit D's descriptor authorize operation O with O's witness, at HEIGHT?  Second value: what it
   read that no ledger records, when it did, and then there is no verdict."
  (let ((desc (lg:deposit-descriptor d)) (witness (field o :witness)))
    (multiple-value-bind (id type args nonce expiry) (d17:operation->dep16 o)
      (and id
           (if (and (d17:descriptor-key desc) (= (length witness) 1))   ; nearly every deposit: no need to parse it
               (eq :ok (d17:verify-operation-witness o desc witness))
               (d16:authorizes-p desc (d16:make-operation :deposit-id id :op-type type :args args :nonce nonce :expiry expiry)
                                 (snapshot d height) witness))))))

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
      (or (operator-violation ledger o) (depositor-violation ledger o height))))

(defun unjudged-p (violation)
  "Whether VIOLATION, of CF:VIOLATION, is no verdict (DEP-16 §Errors): grounds to refuse a cosignature,
   never to convict."
  (and (stringp violation) (eql 0 (search "Unjudged:" violation))))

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
            (t (multiple-value-bind (ok unread) (authorized-p o d height)
                 (cond (unread (format nil "Unjudged: the descriptor reads ~a, which no ledger records" unread))
                       ((not ok) "Unauthorized: the depositor's witness does not authorize this operation"))))))))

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

;;; DEP-09 §Transfer ID, "One lock for an id".  A pending lock is kept by the id its depositor chose, and ids are
;;; public: a second lock of the same id took the first one's place, whoever signed it, and what the first had
;;; locked stayed locked for good (found 2026-12-17).  Grounds for a member to refuse a cosignature and for an
;;; operator not to build, not to convict before the rule is part of a ruleset.  The reference is
;;; deposits-protocol types/pending_ids.rs; vector pending_ids.json.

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

;;; DEP-09 §"One lock for a hash": one preimage opens every lock to its hash, so a deposit that locks to one twice
;;; pays twice.  The reference is LedgerState::repeated_hash_refusal; vector hash_locks.json.

(defun script-hash (script)
  "The hash of a completion SCRIPT that is sha256(H) and nothing else, or NIL."
  (and (stringp script) (= (length script) 72) (string= "sha256(" script :end2 7) (char= (char script 71) #\))
       (every (lambda (c) (and (< (char-code c) 128) (digit-char-p c 16))) (subseq script 7 71))
       (hex->bytes (subseq script 7 71))))

(defun repeated-hash-refusal (ledger o &optional (paid (constantly nil)) (bought (constantly nil)))
  "NIL, or why we do not cosign (or, as operator, build) O on LEDGER: its deposit has a lock to the same hash
   pending, or has paid for the preimage already: BOUGHT (deposit hash) with a transfer, PAID (hash -> the deposit
   that paid that invoice).  Of one deposit only: were another's lock to count, a stranger could keep somebody
   from paying by locking to the hash first."
  (dolist (leaf (op:leaves o))
    (multiple-value-bind (by hash)
        (case (op:operation-type leaf)
          (:transfer-lock (values (field leaf :source-deposit-id) (script-hash (field leaf :completion-script))))
          (:invoice-lock (values (field leaf :deposit-id) (field leaf :payment-id))))
      (when hash
        (multiple-value-bind (kind id)
            (loop for id being the hash-keys of (lg:ledger-pending-transfers ledger) using (hash-value p)
                  when (and (equalp (getf p :source) by) (equalp (script-hash (getf p :completion-script)) hash))
                    return (values "transfer_id" id)
                  finally (return (when (equalp (pending-holder ledger "payment_id" hash) by) (values "payment_id" hash))))
          (cond (kind (return (format nil "HashLockedAgain: deposit ~a has a lock to sha256 ~a pending already, ~a ~a"
                                      (bytes->hex by) (bytes->hex hash) kind (bytes->hex id))))
                ((or (equalp (funcall paid hash) by) (funcall bought by hash))
                 (return (format nil "HashLockedAgain: deposit ~a has paid for the preimage of sha256 ~a already"
                                 (bytes->hex by) (bytes->hex hash))))))))))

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
   is invalid, or longer than the smallest max_descriptor_bytes a quorum member declared; or a
   TransferLock: its completion script is invalid."
  (when (eq (op:operation-type o) :batch)
    (return-from descriptor-refusal (some (lambda (leaf) (descriptor-refusal ledger leaf)) (field o :ops))))
  (when (eq (op:operation-type o) :transfer-lock)
    ;; DEP-16 §Descriptor validity holds for every script a ledger carries: a completion script the two
    ;; programs could judge differently (thresh(-1, false)) must not have money put behind it.
    (return-from descriptor-refusal
      (let ((v (d16:descriptor-violation (field o :completion-script))))
        (when v (format nil "UnparseableDescriptor: the completion script: ~a" v)))))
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

(defun signed-sighash (o)
  "The DEP-17 operation sighash O's depositor signs, or NIL for operations no depositor signs."
  (multiple-value-bind (id type args nonce expiry) (d17:operation->dep16 o)
    (when id (d17:operation-sighash (d17:operation-preimage id type args nonce expiry)))))


;;; DEP-08 §Receive authorization: a deposit opened with receive_requires_sig takes no new offer, invoice or
;;; incoming transfer without a witness of its descriptor.  An operator's rule: no member sees the witness, and
;;; no judge convicts on it.  As deposits-rust has it (Dep16Authorizer::authorize_receive), pinned by
;;; inspect/vectors/receive_witness.json.

(defun strict-hex (text n)
  "TEXT as N bytes of hex, either case, or NIL."
  (and (stringp text) (= (length text) (* 2 n)) (every (function d16::hex-char-p) text) (hex->bytes text)))

(defun json-term (object key)
  "OBJECT's KEY as OFFER-TERMS-REFUSAL reads it: NIL when absent or JSON null, :FALSE when JSON false
   (the parser reads false as NIL, and false is a value given, not a parameter missing), else the value."
  (multiple-value-bind (v present) (and (hash-table-p object) (gethash key object))
    (cond ((not present) nil) ((eq v 'null) nil) ((null v) :false) (t v))))

(defun offer-terms-refusal (max-sats min-sats blocks-valid)
  "NIL when a make_offer's terms are in range (DEP-10 §Offers), else why not.  Each is a JSON integer:
   1 <= min_sats < max_sats <= floor((2^64 - 1) / 1000), and 1 <= blocks_valid <= 2^32 - 1.  One missing
   or out of range is refused, never cut or defaulted (the lifetime's own bound, 1008, is policy after)."
  (flet ((int (name v lo hi)
           (unless (and (integerp v) (<= lo v hi))
             (return-from offer-terms-refusal
               (if (null v)
                   (format nil "Missing ~a parameter" name)
                   (format nil "~a must be an integer from ~a to ~a" name lo hi))))))
    (int "max_sats" max-sats 2 (floor (1- (expt 2 64)) 1000))
    (int "min_sats" min-sats 1 (floor (1- (expt 2 64)) 1000))
    (int "blocks_valid" blocks-valid 1 (1- (expt 2 32)))
    (unless (< min-sats max-sats) "min_sats must be less than max_sats")))

(defparameter +receive-reorg-margin+ 6
  "DEP-08: a receive witness needs this many blocks to go before its expiry, and an operator keeps its
   spent nonce this many blocks past it, so a reorganisation of up to twice this depth (DEP-02's 6) takes
   no witness twice.")

(defun receive-args (ledger-id network request)
  "The arguments of the DEP-17 operation `receive` (DEP-08 §Receive Authorization): the ledger's id, the
   network, the kind of request and what it asks.  REQUEST is (:invoice amount-msats), (:offer max-sats
   min-sats blocks-valid descriptor) or (:transfer transfer-id).  One witness, one request."
  (check-type ledger-id (vector (unsigned-byte 8) 32))
  (check-type network string)
  (append `(("ledger_id" . (:bytes ,ledger-id)) ("network" . (:symbol ,network)))
          (ecase (first request)
            (:invoice (destructuring-bind (amount) (rest request)
                        `(("amount_msats" . (:int ,amount)) ("kind" . (:symbol "invoice")))))
            (:offer (destructuring-bind (max-sats min-sats blocks-valid descriptor) (rest request)
                      `(("blocks_valid" . (:int ,blocks-valid)) ("descriptor" . (:bytes ,(ascii->bytes descriptor)))
                        ("kind" . (:symbol "offer")) ("max_sats" . (:int ,max-sats)) ("min_sats" . (:int ,min-sats)))))
            (:transfer (destructuring-bind (transfer-id) (rest request)
                         `(("kind" . (:symbol "transfer")) ("transfer_id" . (:bytes ,transfer-id))))))))

(defun receive-preimage (deposit-id ledger-id network request nonce expiry)
  "The DEP-17 preimage a receive_witness signs: see RECEIVE-ARGS."
  (d17:operation-preimage (d17::pad-deposit-id deposit-id) "receive" (receive-args ledger-id network request) nonce expiry))

(defun receive-refusal (d witness height &key ledger-id network request (window +default-max-op-expiry-blocks+))
  "NIL when WITNESS, the parsed receive_witness {nonce, expiry, signatures: {key hex: signature hex}}, lets
   deposit D on the ledger LEDGER-ID of NETWORK receive REQUEST (see RECEIVE-ARGS) at HEIGHT, else why not.
   It signs the DEP-17 operation `receive` of D's id, zero-padded, with RECEIVE-ARGS, its nonce and its
   expiry; it is judged under D's descriptor, which reads D as it stands at HEIGHT.  An expiry past
   HEIGHT + WINDOW (the quorum's max_op_expiry_blocks) is refused: the operator keeps a spent nonce until
   its expiry, and none for ever.  Whether the nonce was spent already is the operator's to say
   (ND::SPEND-RECEIVE-NONCE)."
  (let ((nonce (and (hash-table-p witness) (gethash "nonce" witness)))
        (expiry (and (hash-table-p witness) (gethash "expiry" witness)))
        (sigs (and (hash-table-p witness) (gethash "signatures" witness))))
    (cond ((member witness (quote (nil null))) "the deposit requires a receive_witness")
          ((not (and (typep nonce '(integer 0 18446744073709551615)) (typep expiry '(integer 0 4294967295))
                     (hash-table-p sigs) (loop for v being the hash-values of sigs always (stringp v))))
           "the receive_witness has not the shape {nonce, expiry, signatures}")
          ((< expiry (+ height +receive-reorg-margin+))
           (format nil "the receive_witness expires too soon (expiry ~a < tip ~a + ~a)" expiry height +receive-reorg-margin+))
          ((> expiry (+ height window))
           (format nil "the receive_witness expiry ~a is past tip ~a + max_op_expiry_blocks ~a" expiry height window))
          (t
           ;; Keyed by key; of two texts for one key (in two cases) the later in byte order stands, as in the
           ;; reference's map.
           (let ((keyed '()))
             (dolist (k (sort (loop for k being the hash-keys of sigs collect k) #'string<))
               (let ((key (strict-hex k 33)) (sig (strict-hex (gethash k sigs) 64)))
                 (unless (and key sig (ignore-errors (d17::parse-pubkey key) t))
                   (return-from receive-refusal "the receive_witness names no key, or no signature, it could"))
                 (setf keyed (cons (cons key sig) (remove key keyed :key #'car :test #'equalp)))))
             (multiple-value-bind (ok unread)
                 (handler-case
                     (d16:evaluate (d16:parse-descriptor (lg:deposit-descriptor d))
                                   (d16:make-operation :deposit-id (d17::pad-deposit-id (lg:deposit-id d)) :op-type "receive"
                                                       :args (receive-args ledger-id network request)
                                                       :nonce nonce :expiry expiry)
                                   (snapshot d height) (d16:make-witness :signatures keyed))
                   (d16:eval-error () nil)
                   (d16:unread-reading (c) (values nil (d16:unread-what c)))
                   (error () nil))
               (cond (unread (format nil "the descriptor reads ~a, which no ledger records" unread))
                     ((not ok) "the receive_witness does not satisfy the deposit's descriptor"))))))))
