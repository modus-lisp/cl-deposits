;;;; inspect/forge-test.lisp — the red team's (:forge-lock ...) still lands its fault.
;;;; An operator judges an operation again before it signs (backport of 2026-12), and that refused the
;;;; forged lock twenty scenarios start from: they waited for a dispute of a fault that never was
;;;; (regtest 1216-smoke4, confiscation-answer).
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(with-gate ("a forged lock: the control command lands it with a blind quorum, an honest one refuses it")
  (multiple-value-bind (w a ms la) (offer-world "forge")
    (nd:credit-onchain a la (w-dep w) 3000000 :txid (u:sha256 (hx "f1")))
    (let* ((dep (u:bytes->hex (w-dep w)))
           (forge (lambda () (handler-case (cl-deposits.daemon::handle-command
                                            a (list :forge-lock :ledger (w-id w) :from dep :to dep :msat 1000000))
                               (error (e) (format nil "refused: ~a" e)))))
           (seq (lambda () (lg:ledger-sequence (nd:record-ledger la))))
           (before (funcall seq)))
      (let ((nd:*cosign-timeout* 2)) (check "an honest quorum cosigns no such lock" (search ":STATUS :ERROR" (funcall forge))))
      (check-equal "and nothing is committed" (funcall seq) before)
      (dolist (m ms) (setf (getf (nd:node-adversary m) :cosign-blind) t))
      (let ((r (funcall forge))) (check (format nil "a blind one does: ~a" r) (search ":STATUS :OK" r)))
      (check-equal "it is on the ledger" (funcall seq) (1+ before))
      (check-equal "a lock no depositor signed" (op:field (op:update-op (nd::record-update-at la (funcall seq))) :witness) '())
      (check "and the operator's check is back for everything else" (not nd::*forging*)))))
(report)
