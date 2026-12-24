;;;; inspect/count-bounds-test.lisp — DEP-16 counts (thresh, multi) and the validity of a TransferLock's
;;;; completion script.  cl read a count as the integer, the reference as a machine word, so each completed
;;;; what the other convicted (thresh(-1,false) here, multi(2^64,[K]) there; 2026-12-22, the reviewer).
;;;; Now a count is 0 to 2^32 - 1 in both, and a lock whose script is not valid is not taken or cosigned.

(in-package #:cl-deposits.test)

(defvar *height* 1000)

(defun recv-base ()
  "Operator A, members B C D on a ledger, one plain deposit of a wallet's: (values a b id deposit wallet bus)."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (mk (lambda (n) (nd:make-node :priv (tk n) :bus bus :height-fn hf :ln (ln:make-mock-ln))))
         (a (funcall mk 11111111111111111111)) (b (funcall mk 22222222222222222222))
         (c (funcall mk 33333333333333333333)) (d (funcall mk 44444444444444444444))
         (la (nd:open-ledger a :reserves-id "genesis:receive-witness" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d))
      (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "6a92")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (dep (nd:wallet-open-deposit w id)))
      (values a b id dep w bus))))

(defparameter *cb-key* "02311091dd9860e8e20ee13473c1155f5f69635e394704eaa74009452246cfa9b3")

(defun cb-lock (w id d1 d2 script)
  "Send W's lock of 100000 msat from D1 to D2 under SCRIPT: (values T transfer-id) or (values NIL why)."
  (let* ((nonce (u:sha256 (u:ascii->bytes script))) (tid (u:sha256 (u:cat nonce d1 d2)))
         (o (list :type :transfer-lock :transfer-nonce nonce :source-deposit-id d1 :destination-deposit-id d2
                  :amount 100000 :fee 202 :completion-script script :timeout-height (+ *height* 50) :transfer-id tid
                  :nonce (incf (nd::wallet-nonce w)) :expiry (+ *height* 144) :witness '())))
    (setf (getf o :witness) (d17:sign-operation o (nd::wallet-signer w id d1)))
    (handler-case (progn (nd::wallet-send-lock w id o) (values t tid))
      (error (e) (values nil (princ-to-string e))))))

(with-gate ("count bounds: a lock whose completion script is not valid is not taken (DEP-16)")
  (multiple-value-bind (a b id d1 w) (recv-base)
    (declare (ignore b))
    (let* ((rec (nd:find-record a id)) (l (nd:record-ledger rec))
           (w2 (nd:make-wallet :priv (tk 66666666666666666666) :bus (nd::wallet-bus w)))
           (d2 (nd:wallet-open-deposit w2 id)))
      (nd:credit-onchain a rec d1 500000 :txid (u:sha256 (hx "c0")))
      (dolist (script (list "thresh(-1,false)" (format nil "multi(-1,[~a])" *cb-key*) "thresh(18446744073709551616,false)"
                            (format nil "multi(18446744073709551616,[~a])" *cb-key*) (format nil "multi(18446744073709551617,[~a])" *cb-key*)
                            "thresh(4294967296,true)" "sha256(00)"))
        (multiple-value-bind (ok why) (cb-lock w id d1 d2 script)
          (check (format nil "~a: the operator refuses the lock" script) (and (not ok) (search "UnparseableDescriptor" why)) why))
        (check (format nil "~a: a member would refuse it too" script)
               (search "UnparseableDescriptor" (or (cl-deposits.conformance:descriptor-refusal l (list :type :transfer-lock :completion-script script)) "")))
        (check (format nil "~a: its completion is satisfied by nothing" script)
               (not (lg:completion-satisfied-p script '() :height *height*))))
      (check "nothing was locked" (zerop (hash-table-count (lg:ledger-pending-transfers l))))
      (multiple-value-bind (ok tid) (cb-lock w id d1 d2 "thresh(1,true)")
        (check "a count in bounds is taken" ok tid)
        (check "and completes with nothing"
               (first (multiple-value-list
                       (nd::wallet-request w id "transfer_complete"
                                           (w:json-object "operation" (u:base64-encode (op:encode-operation (list :type :transfer-complete :transfer-id tid :script-witness '())))))))))
      (check "a batch carrying an invalid lock is refused as the lock alone"
             (cl-deposits.conformance:descriptor-refusal l (list :type :batch :ops (list (list :type :transfer-lock :completion-script "thresh(-1,false)"))))))))

(report)
