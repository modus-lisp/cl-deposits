;;;; inspect/dep17-test.lisp — DEP-17 operation encoding against the reference
;;;; conformance vector and the fixture ledger's real wallet signatures.

(in-package #:cl-deposits.test)

(defun json-string-field (text key)
  (let* ((k (format nil "\"~a\"" key)) (p (search k text))
         (q (position #\" text :start (+ p (length k) 1)))
         (e (position #\" text :start (1+ q))))
    (subseq text (1+ q) e)))

(with-gate ("dep17: operation preimage matches the reference vector")
  (let* ((text (with-open-file (in (vector-path "calculus/01_pk_valid.json"))
                 (let ((s (make-string (file-length in)))) (subseq s 0 (read-sequence s in)))))
         (expected (hx (json-string-field text "operation_hex")))
         (mine (d17:operation-preimage nil (make-array 32 :element-type '(unsigned-byte 8))
                                       "spend" '(("amount" . (:int 100))) 0 #xffffffff)))
    (check-bytes "spend{amount:100}, deposit 0, nonce 0, expiry max" mine expected)
    (check-bytes "int is 16-byte BE two's complement" (d17:encode-value '(:int -1))
                 (u:cat (hx "00") (make-array 16 :element-type '(unsigned-byte 8) :initial-element 255)))
    (check-bytes "symbol" (d17:encode-value '(:symbol "ab")) (hx "06 00000002 6162"))
    (check-bytes "list of ints" (d17:encode-value '(:list ((:int 1) (:int 2))))
                 (hx "05 00000002 00 00000000000000000000000000000001 00 00000000000000000000000000000002"))))

(with-gate ("dep17: every depositor signature in the fixture verifies")
  ;; Replay the chain so each lock can be checked against the descriptor of the
  ;; deposit it spends from.
  (let* ((chain (chain-in-order *distinct*)) (ledger (lg:make-ledger))
         (results (make-hash-table :test #'equal)) (hashlocks 0) (bad-hashlocks 0))
    (dolist (x chain)
      (let* ((o (op:decode-operation (up:update-message x))) (type (op:operation-type o)))
        (case type
          ((:invoice-lock :transfer-lock :onchain-lock :deposit-key-rotate)
           (let* ((did (or (op:field o :deposit-id) (op:field o :source-deposit-id)))
                  (d (lg:find-deposit ledger did)))
             (incf (gethash (list type (d17:verify-operation-witness nil o (lg:deposit-descriptor d) (op:field o :witness)))
                            results 0))))
          (:transfer-complete
           ;; completion_script "sha256(H)": the script witness must carry H's preimage.
           (let* ((p (gethash (op:field o :transfer-id) (lg:ledger-pending-transfers ledger)))
                  (script (getf p :completion-script))
                  (h (and script (search "sha256(" script)
                          (hx (subseq script 7 (position #\) script)))))
                  (w (op:field o :script-witness)))
             (incf hashlocks)
             (unless (and h w (= (length w) 1) (equalp (u:sha256 (first w)) h)) (incf bad-hashlocks)))))
        (lg:apply-update ledger x :check-chain nil)))   ; the v1 fixture: see *distinct*
    (format t "      ~{~a~^ ~}~%" (loop for k being the hash-keys of results using (hash-value v) collect (format nil "~a=~a" k v)))
    (check-equal "InvoiceLock signatures all verify" (gethash '(:invoice-lock :ok) results 0) 10)
    (check-equal "TransferLock signatures all verify" (gethash '(:transfer-lock :ok) results 0) 4)
    (check-equal "no unverifiable depositor signatures"
                 (loop for k being the hash-keys of results using (hash-value v) unless (eq (second k) :ok) sum v) 0)
    (check-equal "TransferComplete witnesses open their sha256 hashlocks" (list hashlocks bad-hashlocks) '(4 0))
    ;; Mutations: amount, nonce, expiry, deposit id each break the signature.
    (let* ((x (find-if (lambda (x) (eq (op:operation-type (op:decode-operation (up:update-message x))) :invoice-lock)) chain))
           (o (op:decode-operation (up:update-message x)))
           (fresh (lg:make-ledger)))
      (dolist (y chain) (when (< (up:update-seq y) (up:update-seq x)) (lg:apply-update fresh y :check-chain nil)))
      (let ((desc (lg:deposit-descriptor (lg:find-deposit fresh (op:field o :deposit-id)))))
        (check-equal "baseline verifies" (d17:verify-operation-witness nil o desc (op:field o :witness)) :ok)
        (dolist (field '(:amount :nonce :expiry))
          (let ((m (copy-list o)))
            (setf (getf m field) (logxor 1 (getf m field)))
            (check (format nil "changing ~a breaks the signature" field)
                   (null (d17:verify-operation-witness nil m desc (op:field o :witness))))))
        (let ((m (copy-list o)))
          (remf m :fee)
          (check "dropping the optional fee arg breaks the signature (when present)"
                 (or (null (op:field o :fee)) (null (d17:verify-operation-witness nil m desc (op:field o :witness))))))))
    ;; Our own signing round-trips through the same verifier.
    (let* ((priv 777777777777777777777) (pub (up:compressed-pubkey (tk priv)))
           (o (list :type :invoice-lock :deposit-id (op:deposit-id "x") :amount 5 :payment-id (u:sha256 (hx "01"))
                    :sequence-number 1 :nonce 9 :expiry 100 :witness '())))
      (check-equal "sign-operation verifies under pk(K)"
                   (d17:verify-operation-witness nil o (format nil "pk(~a)" (u:bytes->hex pub)) (d17:sign-operation nil o (tk priv)))
                   :ok))))


;;; inspect/vectors/nonce_delivery.json: DEP-17 §nonce and expiry and §duplicate delivery, shared
;;; with deposits-rust (deposits-protocol/tests/vectors/nonce_delivery.json).
(with-gate ("DEP-17 nonce uniqueness and duplicate delivery against the shared vector")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "nonce_delivery.json")))))
    (check "the vector has cases" (>= (length (gethash "cases" v)) 10))
    (loop for c across (gethash "cases" v)
          for o = (gethash "op" c)
          for accepted = (loop for a across (gethash "accepted" c)
                               collect (list (gethash "nonce" a) (gethash "expiry" a) (u:hex->bytes (gethash "sighash" a))))
          do (check-equal (gethash "name" c)
                          (string-downcase (symbol-name (cl-deposits.conformance:nonce-verdict
                                                         accepted (gethash "nonce" o) (gethash "expiry" o)
                                                         (u:hex->bytes (gethash "sighash" o)) (gethash "height" c))))
                          (gethash "verdict" c)))))

;;; inspect/vectors/nonce_window.json: DEP-17 §nonce and expiry through the fold -- replay and expiry
;;; verdicts, and the entries a deposit keeps once expired ones are dropped.  Shared with
;;; deposits-rust (deposits-protocol/tests/vectors/nonce_window.json) and the spec.
(defun %vector-int (x) (and (integerp x) x))

(with-gate ("DEP-17 nonce window through the fold against the shared vector")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "nonce_window.json"))))
        (dep (cl-deposits.util:sha256 (hx "e1"))))
    (check "the vector has cases" (>= (length (gethash "cases" v)) 11))
    (loop for c across (gethash "cases" v)
          for name = (gethash "name" c)
          for l = (cl-deposits.ledger:make-ledger)
          do (setf (cl-deposits.ledger:ledger-active-ruleset l) (gethash "ruleset" c)
                   (cl-deposits.ledger:ledger-max-op-expiry-blocks l) (%vector-int (gethash "max_op_expiry_blocks" c))
                   (gethash dep (cl-deposits.ledger:ledger-deposits l))
                   (cl-deposits.ledger::make-deposit
                    :id dep :balance 1000000
                    :descriptor "pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)"))
             (loop for s across (gethash "steps" c)
                   for i from 1
                   for h = (gethash "height" s)
                   for o = (list :type :invoice-lock :deposit-id dep :amount 1
                                 :payment-id (cl-deposits.util:sha256 (cl-deposits.util:int->be (+ (* 1000 (length name)) i) 4))
                                 :sequence-number i :nonce (gethash "nonce" s) :expiry (gethash "expiry" s) :witness '())
                   for why = (or (cl-deposits.conformance:violation l o h) "")
                   for verdict = (cond ((search "ExpiryPassed" why) "expired") ((search "NonceReplay" why) "replay") (t "accept"))
                   do (check-equal (format nil "~a, step ~a" name i) verdict (gethash "verdict" s))
                      (let ((cl-deposits.ledger:*block-height* h) (cl-deposits.ledger:*update-seq* i)
                            (cl-deposits.ledger::*check-balance-commitments* nil))   ; not what this vector is about
                        (cl-deposits.ledger:apply-operation l o))
                      (check-equal (format nil "~a, step ~a: kept" name i)
                                   (cl-deposits.ledger:nonce-set-pairs
                                    (cl-deposits.ledger:deposit-nonces (gethash dep (cl-deposits.ledger:ledger-deposits l))))
                                   (loop for p across (gethash "kept" s) collect (cons (aref p 0) (aref p 1))))))))

;;; inspect/vectors/cosign_expiry_window.json: DEP-05 §Operation expiry window, the cosign decision.
(with-gate ("DEP-05 operation expiry window: the cosign decision against the shared vector")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "cosign_expiry_window.json")))))
    (check "the vector has cases" (>= (length (gethash "cases" v)) 10))
    (loop for c across (gethash "cases" v)
          do (check-equal (gethash "name" c)
                          (string-downcase (symbol-name (cl-deposits.conformance:cosign-expiry-verdict
                                                         (%vector-int (gethash "max_op_expiry_blocks" c))
                                                         (gethash "expiry" c) (gethash "height" c))))
                          (gethash "verdict" c)))))

;;; inspect/vectors/quorum_begin_expiry_window.json: QuorumBegin TLV 375.
(with-gate ("DEP-02 QuorumBegin max_op_expiry_blocks (TLV 375) against the shared vector")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "quorum_begin_expiry_window.json")))))
    (check "the vector has cases" (>= (length (gethash "cases" v)) 4))
    (loop for c across (gethash "cases" v)
          for bytes = (hx (gethash "operation_hex" c))
          for o = (cl-deposits.operation:decode-operation bytes)
          do (check-equal (format nil "~a: decoded" (gethash "name" c))
                          (cl-deposits.operation:field o :max-op-expiry-blocks) (%vector-int (gethash "max_op_expiry_blocks" c)))
             (check-equal (format nil "~a: re-encoded" (gethash "name" c))
                          (cl-deposits.util:bytes->hex (cl-deposits.operation:encode-operation o)) (gethash "operation_hex" c)))))

;;; inspect/vectors/operation_preimage_v2.json: the ledger-bound preimage (confirmed-vault-v10).
(with-gate ("DEP-17 the ledger-bound preimage against the shared vector")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "operation_preimage_v2.json"))))
         (descriptor (gethash "descriptor" v)) (id (hx (gethash "deposit_id" v)))
         (forms (list (cons "v1" nil) (cons "ledger_a" (hx (gethash "ledger_a" v))) (cons "ledger_b" (hx (gethash "ledger_b" v))))))
    (check-equal "the vector has its cases" (length (gethash "cases" v)) 10)
    (loop for c across (gethash "cases" v)
          for name = (gethash "name" c) for r = (gethash "receive" c)
          for o = (and (null r) (op:decode-operation (hx (gethash "operation" c))))
          do (loop for (key . form) in forms
                   for want = (gethash key c)
                   for p = (if o
                               (multiple-value-bind (d type args nonce expiry) (d17:operation->dep16 o)
                                 (d17:operation-preimage form d type args nonce expiry))
                               (d17:operation-preimage form (d17:pad-deposit-id id) "receive"
                                                       (let ((tid (gethash "transfer_id" r))) (and tid `(("transfer_id" . (:bytes ,(hx tid))))))
                                                       (gethash "nonce" r) (gethash "expiry" r)))
                   do (check-equal (format nil "~a, ~a: preimage" name key) (u:bytes->hex p) (gethash "preimage" want))
                      (check-equal (format nil "~a, ~a: sighash" name key) (u:bytes->hex (d17:operation-sighash p)) (gethash "sighash" want)))
             ;; what a depositor authorizes on a ledger, judged by the ledger's ruleset (a TransferComplete
             ;; is authorized by its lock's script, a receive by the operator that holds the deposit)
             (when (and o (op:field o :nonce))
               (loop for j across (gethash "verdicts" v)
                     for l = (lg:make-ledger)
                     for signed = (alexandria:remove-from-plist o :witness)
                     do (setf (lg::ledger-id l) (cdr (assoc (gethash "on" j) forms :test #'string=))
                              (lg::ledger-active-ruleset l) (gethash "ruleset" j)
                              (gethash id (lg:ledger-deposits l)) (lg::make-deposit :id id :descriptor descriptor))
                        (setf signed (append signed (list :witness (list (hx (gethash "signature" (gethash (gethash "signed" j) c)))))))
                        (check-equal (format nil "~a signed in ~a, on ~a under ~a" name (gethash "signed" j) (gethash "on" j) (gethash "ruleset" j))
                                     ;; (the vector's ids are no hashes of the locks: judged after the signature)
                                     (let ((v (cl-deposits.conformance:violation l signed 1000))) (if (and v (not (search "LockIdMismatch" v))) "refuse" "accept"))
                                     (gethash "verdict" j)))))))
