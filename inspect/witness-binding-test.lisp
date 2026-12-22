;;;; inspect/witness-binding-test.lisp — DEP-16 §The stack, against the shared vector.
;;;;
;;;; inspect/vectors/witness_binding.json is shared with deposits-rust and the spec.  A case is an operation
;;;; with its witness under a deposit's descriptor, judged as the ledger rules judge it, or a TransferComplete
;;;; under its lock's completion script, judged as the fold does.

(in-package #:cl-deposits.test)

(with-gate ("witness binding (shared vector)")
  (let* ((text (with-open-file (in (vector-path "witness_binding.json") :external-format :utf-8)
                 (let ((s (make-string (file-length in)))) (subseq s 0 (read-sequence s in)))))
         (v (json-simple:parse text)) (cases (gethash "cases" v)))
    (check "the vector has cases" (> (length cases) 85))
    (check-equal "the limits are the vector's" (list d16:+max-witness-trials+ d16:+max-evaluation-steps+) (list (gethash "max_trials" v) (gethash "max_steps" v)))
    (map nil (lambda (c)
               (let* ((d (if (gethash "repeat" c)
                             (with-output-to-string (s)
                               (write-string (gethash "prefix" c) s) (loop repeat (gethash "times" c) do (write-string (gethash "repeat" c) s))
                               (write-string (gethash "suffix" c) s))
                             (gethash "descriptor" c)))
                      (o (op:decode-operation (u:hex->bytes (gethash "operation" c)))) (want (gethash "authorized" c))
                      (got (handler-case (if (string= (gethash "kind" c) "deposit")
                                             (cl-deposits.conformance:authorized-p o (lg::make-deposit :id (op:field o :deposit-id) :descriptor d) 100)
                                             (lg::completion-satisfied-p d (op:field o :script-witness) :transfer-id (op:field o :transfer-id) :height 100))
                             (error (e) (princ-to-string e)))))
                 (check (gethash "name" c) (if (and want (not (eq want :false))) (eq got t) (null got)) (format nil "want ~a, got ~s" want got))))
         cases)))

;;; What it costs when the two programs bind a witness differently: an honest operator's collateral.
(with-gate ("a spend by two keys, and a release by one, convict nobody")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () 1000))
         (ns (loop for i from 1 to 4 collect (nd:make-node :priv (tk (+ 771000 i)) :bus bus :height-fn hf)))
         (a (first ns)) (d (fourth ns)) (k1 (tk 771011)) (k2 (tk 771012)) (bob (tk 771013))
         (la (nd:open-ledger a :reserves-id "genesis:mk" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (flet ((pub (k) (u:bytes->hex (up:compressed-pubkey k))) (signed (o &rest keys) (lg::op-with o :witness (mapcan (lambda (k) (d17:sign-operation o k)) keys))))
      (dolist (m (rest ns)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
        (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
      (nd:begin-quorum a la :funding-txid (u:sha256 (hx "771f")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
      (let* ((both (format nil "and(pk(~a),pk(~a))" (pub k1) (pub k2))) (from (op:deposit-id both)) (tid (u:sha256 (hx "771e")))
             (to (nd:wallet-open-deposit (nd:make-wallet :priv bob :bus bus) id)))
        (nd:append-operation a la (list :type :deposit-open :deposit-id from :descriptor both :fees (op:make-fees)))
        (nd:credit-onchain a la from 100000 :txid (u:sha256 (hx "771c")))
        ;; The operator and two members stand for nodes of deposits-rust, which took both updates all along.
        (setf (getf (nd::node-adversary a) :sign-invalid) t)
        (dolist (m (list (second ns) (third ns))) (setf (getf (nd::node-adversary m) :cosign-blind) t))
        (let ((lock (signed (list :type :transfer-lock :transfer-nonce (u:sha256 (hx "771a")) :source-deposit-id from :destination-deposit-id to
                                  :amount 50000 :fee 0 :completion-script (format nil "pk(~a)" (pub bob)) :timeout-height 1100
                                  :transfer-id tid :nonce 7 :expiry 1144 :witness '())
                            k1 k2))
              (release (list :type :transfer-complete :transfer-id tid :script-witness
                             (d17::%sign-preimage bob (d17:operation-preimage tid "transfer_release" `(("transfer_id" . (:bytes ,tid))) 0 #xffffffff)))))
          (dolist (it (list (list "the spend by two keys" lock) (list "the release by a key" release)))
            (destructuring-bind (what o) it
              (let* ((u (handler-case (nd:append-operation a la o) (error (e) (check (format nil "~a commits" what) nil (princ-to-string e)) nil)))
                     (proof (and u (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) u))))
                (when u
                  (check (format nil "~a: the member that judges it applied it" what)
                         (= (up:update-seq u) (lg:ledger-sequence (nd:record-ledger (nd:find-record d id)))))
                  (check (format nil "~a: a proof against it proves nothing" what)
                         (not (fr:verify-non-conforming-update proof (remove u (reverse (nd:record-history la))))))
                  (nd::broadcast-fraud (second ns) proof)))))
          (check-equal "nobody disputes the ledger" (count-if (lambda (n) (nd:find-fork n id (nd:node-pubkey n))) (rest ns)) 0)
          (check-equal "and Bob has the money" (lg:deposit-balance (lg:find-deposit (nd:record-ledger (nd:find-record d id)) to)) 50000))))))
