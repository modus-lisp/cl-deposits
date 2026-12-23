;;;; inspect/outcome-queue-test.lisp — the line of spends whose outcomes are tried (JUDGE-OUTCOMES):
;;;; someone running throwaway ledgers of their own cannot keep a theft of a vault we are seated on
;;;; without a verdict.  64 strangers' questions, each one more digest of one spend, refused every other
;;;; spend a place (2026-12-22); as deposits-rust's outcome_queue_tests.rs.

(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defvar *oq-gate* nil "While NIL, the outcomes below take until it is set.")

(defun oq-held (verdict) (lambda () (loop until *oq-gate* do (sleep 0.005)) verdict))
(defun oq-txid (n) (u:sha256 (u:octets (ldb (byte 8 8) n) (ldb (byte 8 0) n))))
(defun oq-ev (n &optional (d 1)) (list (oq-txid n) nil d '() '() '()))
(defun oq-waiting () (bt:with-lock-held (nd::*outcome-jobs-lock*) (mapcar (lambda (j) (first (first j))) (rest nd::*outcome-jobs*))))
(defun oq-taken () (loop repeat 2000 while (oq-waiting) do (sleep 0.005)))
(defun oq-idle () (loop repeat 2000 while nd::*outcome-jobs* do (sleep 0.005)) (null nd::*outcome-jobs*))
(defun oq-reset () (setf *oq-gate* t) (oq-idle) (clrhash nd::*judged-outcomes*) (setf *oq-gate* nil))

(with-gate ("outcomes: a theft of our vault is tried before strangers' spends that fill the line")
  (oq-reset)
  (nd::judge-outcomes (oq-ev 0) (oq-held nil) (cons "00" nil))
  (oq-taken)
  (loop for n from 1 for l = (format nil "~2,'0x" (ceiling n nd::*one-ledgers-waiting*))
        until (>= (length (oq-waiting)) nd::*strangers-waiting*)
        do (nd::judge-outcomes (oq-ev n) (oq-held nil) (cons l nil)))
  (check-equal "strangers fill their places" (length (oq-waiting)) nd::*strangers-waiting*)
  (nd::judge-outcomes (oq-ev 9999) (oq-held nil) (cons "ff" nil))
  (check "one more stranger's is refused" (not (member (oq-txid 9999) (oq-waiting) :test #'equalp)))
  (nd::judge-outcomes (oq-ev 7777 2) (lambda () :theft) (cons "ee" t))
  (check "the theft of our vault is next in line" (equalp (first (oq-waiting)) (oq-txid 7777)))
  (setf *oq-gate* t)
  (check "all are tried" (oq-idle))
  (check-equal "the theft's verdict" (gethash (oq-ev 7777 2) nd::*judged-outcomes*) :theft))

(with-gate ("outcomes: one spend holds one place, whatever it is judged by")
  (oq-reset)
  (nd::judge-outcomes (oq-ev 1) (oq-held nil) (cons "01" nil))
  (oq-taken)
  (loop for d from 1 to 40 do (nd::judge-outcomes (oq-ev 2 d) (oq-held d) (cons "02" nil)))
  (check-equal "one place" (length (oq-waiting)) 1)
  (setf *oq-gate* t)
  (oq-idle)
  (check-equal "the newest question was the one tried" (gethash (oq-ev 2 40) nd::*judged-outcomes*) 40)
  (check "not an older one" (null (nth-value 1 (gethash (oq-ev 2 39) nd::*judged-outcomes*)))))

(with-gate ("outcomes: one ledger's spends hold at most their share")
  (oq-reset)
  (nd::judge-outcomes (oq-ev 1) (oq-held nil) (cons "09" nil))
  (oq-taken)
  (loop for n from 2 to (+ nd::*one-ledgers-waiting* 3) do (nd::judge-outcomes (oq-ev n) (oq-held nil) (cons "01" nil)))
  (check-equal "four of one ledger" (length (oq-waiting)) nd::*one-ledgers-waiting*)
  (nd::judge-outcomes (oq-ev 100) (oq-held nil) (cons "02" nil))
  (check-equal "another ledger's still has a place" (length (oq-waiting)) (1+ nd::*one-ledgers-waiting*))
  (setf *oq-gate* t)
  (oq-idle))

(with-gate ("outcomes: who is seated on the vault a spend takes")
  (let* ((w (acquired-world "seated")) (e (gethash (gethash (let ((qb (op:update-op (nd::record-latest (w-la w) :quorum-begin))))
                                                               (okey (op:field qb :new-outpoint-txid) (op:field qb :new-outpoint-vout)))
                                                             (w-spent w))
                                                    (w-txs w)))
         (tx (first e)) (id (w-id w)) (member (second (w-nodes w))))
    (check "the members confiscated" e)
    (when e
      (format t "~&   members of the replica: ~a~%" (length (lg:ledger-quorum-members (nd:record-ledger (nd:find-record member id)))))
      (check "a member is seated on the vault spent" (nd::seated-on-spent-vault-p member id tx))
      (check "a reader of the ledger is not" (not (nd::seated-on-spent-vault-p (add-outsider w 50) id tx)))
      (check "nor the operator, which holds it but is no member of its quorum"
             (and (nd:find-record (first (w-nodes w)) id) (not (nd::seated-on-spent-vault-p (first (w-nodes w)) id tx))))
      (let ((other (btx:make-tx :version (btx:tx-version tx) :locktime (btx:tx-locktime tx) :segwit-p t
                                :inputs (mapcar (lambda (in) (let ((in (copy-structure in))) (incf (btx:txin-prev-index in)) in))
                                                (coerce (btx:tx-inputs tx) 'list))
                                :witnesses (btx:tx-witnesses tx) :outputs (btx:tx-outputs tx))))
        (check "nor is the member on a spend of something else" (not (nd::seated-on-spent-vault-p member id other)))))))

(report)
