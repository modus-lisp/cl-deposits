;;;; inspect/batch-test.lisp — DEP-02 §Batch: bounded, flat, transactional, and every inner
;;;; operation judged exactly as if it stood alone, in order, against the state the ones before
;;;; it left.  The shared vector batch_rules.json (written by deposits-rust's batch_rules_tests.rs)
;;;; and the theft it is named for on whole nodes.

(in-package #:cl-deposits.test)

(defun %batch (&rest ops) (list :type :batch :ops ops))

(with-gate ("DEP-02 Batch: the wire form is bounded, flat and non-empty")
  (let* ((id (subseq (u:sha256 (hx "01")) 0 16))
         (fail (list :type :invoice-fail :deposit-id id :payment-id (u:sha256 (hx "02")) :sequence-number 0))
         (b (op:encode-operation (%batch fail fail)))
         (inner (op:encode-operation fail)))
    (check "a batch round-trips" (equalp (op:encode-operation (op:decode-operation b)) b))
    (check-equal "to its operations, in order" (mapcar #'op:operation-type (op:field (op:decode-operation b) :ops))
                 '(:invoice-fail :invoice-fail))
    (flet ((raw (blob) (tlv:encode (list (cons 0 (u:octets 90)) (cons 298 blob))))
           (framed (bytes) (u:cat (u:int->be (length bytes) 4) bytes)))
      (check "the framing is u16 count, then u32 length and the operation"
             (equalp b (raw (u:cat (u:int->be 2 2) (framed inner) (framed inner)))))
      (check-signals "an empty batch is no operation" op:op-error (op:decode-operation (raw (u:int->be 0 2))))
      (check-signals "nor one past 64 operations" op:op-error
        (op:decode-operation (raw (apply #'u:cat (u:int->be 65 2) (loop repeat 65 collect (framed inner))))))
      (check "64 are" (= 64 (length (op:field (op:decode-operation (raw (apply #'u:cat (u:int->be 64 2) (loop repeat 64 collect (framed inner))))) :ops))))
      (check-signals "nor a batch in a batch" op:op-error (op:decode-operation (raw (u:cat (u:int->be 1 2) (framed b)))))
      (check-signals "nor one with bytes after its operations" op:op-error
        (op:decode-operation (raw (u:cat (u:int->be 1 2) (framed inner) (u:octets 0)))))
      (check-signals "nor one cut short" op:op-error
        (op:decode-operation (raw (u:cat (u:int->be 2 2) (framed inner))))))
    (check "a batch may carry only what every check looks inside a batch for"
           (and (null (op:batch-refusal (list (list :type :invoice-lock) (list :type :invoice-fulfill)
                                              (list :type :deposit-open) (list :type :invoice-credit))))
                (op:batch-refusal (list fail))
                (op:batch-refusal (list (list :type :quorum-begin)))
                (op:batch-refusal '())))))

;;; batch_rules.json: each case appends updates to a funded ledger; all but the last conform, and
;;; `conforms` says whether the last does.  Judged as a cosigner asked for it would (the depositor's
;;; rules, then the fold) and as a verifier of the committed history does (NonConformingUpdate).
(with-gate ("DEP-02 Batch: the shared batch_rules vector")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "batch_rules.json")))) (n 0) (batches 0))
    (flet ((updates (hexes) (map 'list (lambda (h) (up:decode-update (hx h))) hexes))
           (refused (ledger u)
             (let ((o (op:decode-operation (up:update-message u))))
               (or (cl-deposits.conformance:violation ledger o (up:update-block-height u))
                   (handler-case (progn (lg:apply-update (lg:copy-ledger ledger) u) nil)
                     (lg:ledger-error (e) (princ-to-string e)))))))
      (let ((chain (updates (gethash "chain" v))))
        (loop for c across (gethash "cases" v)
              for us = (updates (gethash "updates" c))
              for name = (gethash "name" c)
              for conforms = (and (gethash "conforms" c) t)
              do (incf n)
                 (let* ((before (append chain (butlast us))) (u (car (last us)))
                        (ledger (lg:replay before))
                        (o (op:decode-operation (up:update-message u)))
                        (proof (fr:make-non-conforming-update-proof (up:update-operator-id u) (up:update-ledger-id u) u)))
                   (when (eq (op:operation-type o) :batch)
                     (incf batches)
                     (check (format nil "~a: re-encodes to its bytes" name)
                            (equalp (op:encode-operation o) (up:update-message u))))
                   (check-equal (format nil "~a: a cosigner's verdict" name) (null (refused ledger u)) conforms)
                   (check-equal (format nil "~a: a NonConformingUpdate proof of it" name)
                                (and (fr:verify-non-conforming-update proof before) t) (not conforms))
                   (when conforms
                     (check (format nil "~a: an honest operator declares the same balances" name)
                            (equalp (op:encode-operation
                                     (lg:fill-balance-commitments ledger o (up:update-block-height u) (up:update-seq u)))
                                    (up:update-message u)))))))
      (check-equal "batch_rules: every case read" n 19)
      (check "most of them batches" (>= batches 14)))))

;;; The theft on whole nodes: a Batch of an InvoiceLock the depositor never signed and the
;;; InvoiceFulfill that spends it.
(with-gate ("DEP-02 Batch: a batch cannot carry a lock its depositor never signed")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () 1000))
         (a (nd:make-node :priv (tk 11111111111111111901) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222902) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333903) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444904) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:batch" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "ba7c")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555905) :bus bus)) (dep (nd:wallet-open-deposit w id))
           (balance (lambda (n) (lg:deposit-balance (lg:find-deposit (nd:record-ledger (nd:find-record n id)) dep))))
           (pre (u:sha256 (hx "5ec2e7"))) (pre2 (u:sha256 (hx "5ec2e8")))
           (lock (lambda (pre nonce amount)
                   (list :type :invoice-lock :deposit-id dep :amount amount :payment-id (u:sha256 pre) :sequence-number 0
                         :nonce nonce :expiry 1144 :witness '())))
           (fulfill (lambda (pre amount)
                      (list :type :invoice-fulfill :deposit-id dep :amount amount :payment-id (u:sha256 pre) :sequence-number 0
                            :witness '() :preimage pre)))
           (signed (lambda (o) (lg::op-with o :witness (d17:sign-operation (cl-deposits.conformance:ledger-form (nd:record-ledger la)) o (nd::wallet-priv w))))))
      (nd:credit-onchain a la dep 100000 :txid (u:sha256 (hx "ba7c01")))
      ;; A, the operator, plays the adversary: it proposes whatever it is handed, skipping its own
      ;; checks, so that the refusals below are its members'.
      (setf (getf (nd::node-adversary a) :sign-invalid) t)
      ;; 1. Members refuse it.
      (check-signals "the theft gathers no cosignature" nd:node-error
        (nd:append-operation a la (%batch (funcall lock pre 1 80000) (funcall fulfill pre 80000))))
      (check-equal "and moves nothing" (funcall balance a) 100000)
      ;; 2. Signed by the depositor, the same batch is an ordinary payment.
      (let ((u (nd:append-operation a la (%batch (funcall signed (funcall lock pre 1 30000)) (funcall fulfill pre 30000)))))
        (check "the signed batch commits" (and u (= (up:update-seq u) (lg:ledger-sequence (nd:record-ledger la)))))
        (check "every replica applied it" (every (lambda (n) (= (funcall balance n) 70000)) (list a b c d)))
        (check "each inner operation declares the balances right after it"
               (equal (mapcar (lambda (o) (list (op:field o :balance-after) (op:field o :locked-after)))
                              (op:field (op:decode-operation (up:update-message u)) :ops))
                      '((100000 30000) (70000 0))))
        (check-equal "the fulfill's preimage is found inside the batch" (nd::invoice-fulfill-preimage la (u:sha256 pre)) pre)
        (check "the update is tagged with the deposit it moves"
               (member (u:bytes->hex dep) (w:affected-deposit-ids (op:decode-operation (up:update-message u))) :key #'u:bytes->hex :test #'equal))
        ;; 3. Its signed lock cannot be spent again, alone or in another batch.
        (let ((again (first (op:field (op:decode-operation (up:update-message u)) :ops))))
          (check-signals "the signed lock replayed alone is refused" nd:node-error (nd:append-operation a la again))
          (check-signals "and replayed in a batch" nd:node-error
            (nd:append-operation a la (%batch again (funcall fulfill pre 30000))))
          (check-equal "neither moved anything" (funcall balance a) 70000)))
      ;; 4. A colluding majority (B, C cosign blind) commits the theft; the honest member proves it.
      (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) t))
      (let ((u (nd:append-operation a la (%batch (funcall lock pre2 2 60000) (funcall fulfill pre2 60000)))))
        (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) nil))
        (check "the colluding majority committed it" (and u (= (up:update-seq u) (lg:ledger-sequence (nd:record-ledger la)))))
        (check-equal "the honest replica did not apply it" (funcall balance d) 70000)
        (let ((fork (nd:find-fork d id (nd:node-pubkey d))))
          (check "the honest member disputes the ledger" (and fork t))
          (when fork
            (check-equal "as a non-conforming update" (op:field (nth-value 1 (nd::fork-op fork :dispute-enter)) :reason)
                         "non_conforming_update")))
        (check "a NonConformingUpdate proof of it verifies on the history before it"
               (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) u)
                                                (remove u (reverse (nd:record-history la)))))))))

;;; What a member may refuse for a bare operation it may refuse inside a batch.
(with-gate ("DEP-02 Batch: a member's own refusals look inside a batch")
  (let* ((l (lg:make-ledger)) (id (subseq (u:sha256 (hx "03")) 0 16))
         (lock (list :type :invoice-lock :deposit-id id :amount 1 :payment-id (u:sha256 (hx "04")) :sequence-number 0
                     :nonce 1 :expiry 5000 :witness '()))
         (open (list :type :deposit-open :deposit-id id :descriptor "not a descriptor")))
    (setf (lg:ledger-max-op-expiry-blocks l) 1008)
    (check "an expiry past the quorum's window, bare" (cl-deposits.conformance:expiry-window-refusal l lock 1000 nil))
    (check "and in a batch" (cl-deposits.conformance:expiry-window-refusal l (%batch open lock) 1000 nil))
    (check "not when our policy cosigns beyond it" (null (cl-deposits.conformance:expiry-window-refusal l (%batch lock) 1000 t)))
    (let* ((credit (lambda (n) (list :type :invoice-credit :payment-hash (u:sha256 (u:octets n)) :deposit-id id :amount 1
                                     :invoice-id "" :sequence-number 0)))
           (kp (nd::node-keypair (nd:make-node :priv (tk 66666666666666666906) :bus (bus:make-mock-bus) :height-fn (lambda () 1))))
           (u (up:make-signed-update :operator-id (u:hex->bytes (format nil "02~a" (u:bytes->hex (u:sha256 (hx "05")))))
                                     :ledger-id (u:sha256 (hx "06")) :seq 1 :prev-hash (u:sha256 (hx "07"))
                                     :message (op:encode-operation (%batch (funcall credit 1) lock (funcall credit 2)))))
           (tags (cl-nostr.event:event-tags (w:update-event kp u))))
      (check-equal "a batch's update is tagged with every payment it credits"
                   (loop for l in tags when (equal (first l) "payment_hash") collect (second l))
                   (list (u:bytes->hex (u:sha256 (u:octets 1))) (u:bytes->hex (u:sha256 (u:octets 2))))))
    (check "an invalid descriptor, bare" (cl-deposits.conformance:descriptor-refusal l open))
    (check "and in a batch" (cl-deposits.conformance:descriptor-refusal l (%batch lock open)))))

(report)
