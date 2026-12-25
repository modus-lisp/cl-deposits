;;;; inspect/gen-custody-read.lisp — writes inspect/vectors/custody_read.json, shared with deposits-rust: what a
;;;; custody reading (src/custody-read.lisp) makes of some of a one-vault ledger's updates.  The ledger is
;;;; custody-read-world.lisp's.  Run after harness.lisp:  inspect/run-onevault.sh inspect/gen-custody-read.lisp

(load (merge-pathnames "custody-read-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(in-package #:cl-deposits.test)

(defun cr-json (x)
  (cond ((eq x t) "true") ((eq x :false) "false") ((null x) "null") ((integerp x) (princ-to-string x)) ((stringp x) (format nil "~s" x))
        ((and (consp x) (consp (car x))) (format nil "{~{~a~^, ~}}" (mapcar (lambda (kv) (format nil "~s: ~a" (car kv) (cr-json (cdr kv)))) x)))
        (t (format nil "[~{~a~^, ~}]" (mapcar #'cr-json x)))))

(let ((whole (custody-summary (first *cr-whole*))) (cases (cr-subsets)))
  ;; the reading of every update is the whole chain's
  (let ((read (nd::custody-of-ledger *cr-all* *cr-id*)))
    (unless (and read (equal (custody-summary (nd::cr-ledger read)) whole)) (error "the custody reading and the whole chain disagree")))
  (with-open-file (out (vector-path "custody_read.json") :direction :output :if-exists :supersede)
    (format out "{~%  \"_doc\": ~s,~%  \"cases\": [~%"
            "DEP-04, Reading a long ledger, under one vault (DEP-23): what is read of some of a ledger's updates. The ledger was opened, seated a quorum of 3 + 2, lost its operator to a QuorumRemoval for fraud (which extends a payment), had a key of its vault seated by an OperatorSeat, and was rotated by that key to a quorum without it; a TransferLock (transfer) is pending and payments follow. updates are DEP-02 TLV, hex, in no order that matters; asked are the sequences already asked for by tag n. expect is one of: wants (sequences to ask for, which a QuorumRemoval extends); unread (no reading); or the reading: operator (null when vacant), members and standbys (sorted hex), expiry, sequence, vacant, seated (a seated key that has not rotated), and lock, what became of transfer as far as updates show (pending, completed, failed, not shown). cl-deposits inspect/gen-custody-read.lisp.")
    (loop for (name updates asked) in cases for i from 0
          do (format out "~:[~;,~%~]    {\"name\": ~s, \"ledger_id\": ~s, \"transfer\": ~s, \"asked\": ~a,~%     \"expect\": ~a,~%     \"updates\": [~{~s~^, ~}]}"
                     (plusp i) name *cr-id* (u:bytes->hex (getf *cr-w* :transfer)) (cr-json asked) (cr-json (cr-result updates asked))
                     (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) updates))
             (format t "~&~a: ~a~%" name (cr-json (cr-result updates asked))))
    (format out "~%  ]~%}~%")))
