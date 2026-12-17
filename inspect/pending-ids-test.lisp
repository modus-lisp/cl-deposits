;;;; inspect/pending-ids-test.lisp — DEP-09 §Transfer ID, "One lock for an id".
;;;; Pending locks are kept by an id their depositor chose and everybody can read.  A second lock of the same id
;;;; took the first one's place: for 1 msat anyone locked anyone's pending payment up for good (2026-12-17).
(load (merge-pathnames "acquire-world.lisp" *load-truename*))
(in-package #:cl-deposits.test)

(with-gate ("one lock for an id: the shared vector")
  (let ((n 0))
    (dolist (c (coerce (w:jget (json-simple:parse (uiop:read-file-string (vector-path "pending_ids.json"))) "cases") 'list))
      (let ((l (lg:make-ledger)))
        (dolist (p (coerce (w:jget c "pending") 'list))
          (let ((kind (w:jget p "kind")) (id (hx (w:jget p "id"))) (d (hx (w:jget p "deposit"))))
            (cond ((string= kind "transfer_id") (setf (gethash id (lg:ledger-pending-transfers l)) (list :source d)))
                  ((string= kind "payment_id") (setf (gethash id (lg:ledger-open-invoice-locks l)) (list :deposit-id d)))
                  ((string= kind "withdrawal_id") (setf (gethash id (lg:ledger-pending-withdrawals l)) (list :deposit-id d)))
                  (t (setf (gethash id (lg:ledger-pending-exits l)) (list :deposit-id d))))))
        (check-equal (w:jget c "name") (cl-deposits.conformance:pending-id-refusal
                                            l (op:decode-operation (hx (w:jget c "operation")))
                                            (lambda (id) (loop for p in (coerce (w:jget c "paid") 'list)
                                                               when (equalp id (hx (w:jget p "id"))) return (hx (w:jget p "deposit")))))
                     (let ((r (w:jget c "refusal"))) (and (stringp r) r)))
        ;; confirmed-vault-v10: the same is a fault for every judge; before it, for none
        (let ((o (op:decode-operation (hx (w:jget c "operation")))) (r (w:jget c "refusal")))
          (unless (eq (op:operation-type o) :batch)
            (loop for (ruleset judged) in '(("yield-evidence-v9" nil) ("confirmed-vault-v10" t))
                  do (setf (lg:ledger-active-ruleset l) ruleset (lg:ledger-id l) (hx (make-string 64 :initial-element #\a)))
                     (check-equal (format nil "~a, judged under ~a" (w:jget c "name") ruleset)
                                  (let ((v (cl-deposits.conformance:violation l o 1000)))
                                    ;; (the vector's ids are no hashes: that is said first)
                                    (and v (or (search "PendingIdTaken" v) (search "LockIdMismatch" v)) t))
                                  (and judged (or (cl-deposits.dep17:lock-id (lg:ledger-id l) o) (and (stringp r) (search "PendingIdTaken" r))) t)))))
        (incf n)))
    (check-equal "every case read" n 21)))


(with-gate ("confirmed-vault-v10: a lock's id is the hash of its terms, the shared vector")
  (let ((n 0))
    (dolist (c (coerce (w:jget (json-simple:parse (uiop:read-file-string (vector-path "lock_ids.json"))) "cases") 'list))
      (let ((o (op:decode-operation (hx (w:jget c "operation")))) (id (hx (w:jget c "ledger_id"))) (r (w:jget c "refusal")))
        (check-equal (format nil "~a: its id" (w:jget c "name"))
                     (let ((h (cl-deposits.dep17:lock-id id o))) (and h (u:bytes->hex h))) (let ((h (w:jget c "lock_id"))) (and (stringp h) h)))
        (check-equal (w:jget c "name") (cl-deposits.conformance:lock-id-refusal id o) (and (stringp r) r))
        (incf n)))
    (check-equal "every case read" n 12)))
