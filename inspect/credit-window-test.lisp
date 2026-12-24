;;;; inspect/credit-window-test.lisp — DEP-10 §Completion: a payment is credited once, however long ago.
;;;; A node keeps its newest updates in memory and the rest in its file (*HISTORY-RETAIN*): what it
;;;; credited must not be forgotten with them, by the operator, by a member asked to cosign a second credit,
;;;; or by the limit on what the operator may sign.  Whole nodes.  Run after acquire-world.lisp.
(in-package #:cl-deposits.test)
(load (asdf:system-relative-pathname "cl-deposits" "inspect/acquire-world.lisp"))
(in-package #:cl-deposits.test)

(defun cw-credits (w n) (length (nd::record-updates-of (base n w) :onchain-credit)))
(defun cw-said (thunk) (handler-case (progn (funcall thunk) nil) (error (e) (princ-to-string e))))

(with-gate ("a payment credited long ago is not credited again, nor held against its operator")
  (setf nd::*history-retain* 6 nd::*compact-threshold* 1 nd::*require-chain-view* t)
  (multiple-value-bind (w a ms la) (offer-world "window" :dirs t)
    (declare (ignore la))
    (let* ((payer (nd:make-wallet :priv (tk (gen-priv w 98)) :bus (w-bus w))) (n 59)
           (offer (nd:wallet-make-offer payer (w-id w) 4000)) (oid (u:hex->bytes (w:jget offer "offer_id"))) (txid (pay-offer w offer 3000 :seed "d1"))
           (dep (op:deposit-id (nd::wallet-descriptor payer (w-id w)))) (address (w:jget offer "funding_address"))
           (more (lambda (k) (loop repeat k do (nd:wallet-open-deposit (nd:make-wallet :priv (tk (gen-priv w (incf n))) :bus (w-bus w)) (w-id w))
                                               (mine w 1) (nd::drive-offer-watch a))))
           (hot-p (lambda (n) (fr::onchain-credited-p (nd::record-hot (base n w)) most-positive-fixnum txid 0))))
      (nd::drive-offer-watch a)
      (check-equal "credited" (cw-credits w a) 1)
      (funcall more 12)
      (check "the operator and its members hold the credit in their files only" (notany hot-p (cons a ms)))
      (flet ((forget () ; the offer's record as it was before the credit, as a crash before it was saved leaves it
               (let ((o (copy-list (gethash oid (nd::record-offers (base a w))))))
                 (remf o :credits) (remf o :credited) (setf (getf o :status) :pending (gethash oid (nd::record-offers (base a w))) o)))
             (claim () (cw-said (lambda () (nd::complete-offer a (base a w) oid txid 0)))))
        (loop for how in '("" ", after a restart")
              do (when (plusp (length how)) (setf a (w-restart w a (gen-priv w 0)) (w-la w) (base a w)) (check "still out of memory" (not (funcall hot-p a))))
                 (check "a dishonest operator's second credit is cosigned by nobody"
                        (and (cw-said (lambda () (nd:credit-onchain a (base a w) dep 3000000 :txid txid :funding-address address)))
                             (last-log (first ms) "was credited at sequence")))
                 (check-equal "and is not on the ledger" (cw-credits w a) 1)
                 (forget) (claim)
                 (check-equal (format nil "claimed again~a: one credit" how) (cw-credits w a) 1)
                 ;; a payment the watch noted as owed, whose credit has since left memory
                 (forget)
                 (push (list oid txid 0 3000 (- *height* 200)) (nd::ow-owed (nd::offer-watch-state a)))
                 (check-equal (format nil "nor does it stop the ledger~a" how) (nd::offer-sign-limit a (base a w))
                              (progn (setf (nd::ow-owed (nd::offer-watch-state a)) '()) (nd::offer-sign-limit a (base a w)))))))))
(setf nd::*history-retain* nil nd::*require-chain-view* nil)
(report)
