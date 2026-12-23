;;;; inspect/height-refold.lisp: a re-stage folds the same message at a later header height (DEP-03,
;;;; decision 57 (f)).  For every update of the recorded ledgers of RELAY (directories of a file of events
;;;; per ledger, ":"-separated), fold its message on the ledger before it at its own height and at the
;;;; other heights a re-stage pair could carry, from the height of the update before it up (that one,
;;;; h+1, h+6, h+144, and either side of each edge the ledger holds: the quorum's expiry and its tiers
;;;; at +720/+4032/+8064, every pending lock's timeout, every pending exit's expiry, the dormancy
;;;; deadlines), and compare every slot of the resulting ledgers.  The header and the stamps a height is
;;;; recorded as are named in +REFOLD-BOOKKEEPING+; any other difference is printed, as is whether the
;;;; operator's refill of the commitments at the later height changes the message.  Not a gate; prints
;;;; what deposits-rust's height_refold.rs does.  Run after harness.lisp.
(in-package #:cl-deposits.test)

(defparameter +refold-bookkeeping+
  '("SEQUENCE" "CHAIN-TIP" "DEPOSIT.OPENED-AT-BLOCK" "DEPOSIT.LAST-FEE-ASSESSMENT"
    ;; cl-only stamps, no slot of deposits-rust's state
    "DEPOSIT.LAST-ACTIVITY-BLOCK" "DEPOSIT.LAST-RECEIVED-BLOCK"))

(defun refold-events (path)
  (loop for line in (uiop:read-file-lines path) when (plusp (length line)) collect (cl-nostr.event:json->event (w:parse-json line))))

(defun refold-slots (class) (mapcar #'sb-mop:slot-definition-name (sb-mop:class-slots (find-class class))))

(defun refold-diff (a b)
  "The names of the slots of ledgers A and B that differ (a deposit's as DEPOSIT.SLOT)."
  (let ((out '()))
    (dolist (s (refold-slots 'lg::ledger))
      (unless (eq s 'lg::deposits)
        (unless (equalp (slot-value a s) (slot-value b s)) (push (symbol-name s) out))))
    (let ((da (lg::ledger-deposits a)) (db (lg::ledger-deposits b)))
      (maphash (lambda (id x)
                 (let ((y (gethash id db)))
                   (if (null y)
                       (pushnew "DEPOSITS (an id on one side only)" out :test #'string=)
                       (dolist (s (refold-slots 'lg::deposit))
                         (unless (equalp (slot-value x s) (slot-value y s))
                           (pushnew (format nil "DEPOSIT.~a" (symbol-name s)) out :test #'string=))))))
               da)
      (maphash (lambda (id y) (declare (ignore y))
                 (unless (gethash id da) (pushnew "DEPOSITS (an id on one side only)" out :test #'string=)))
               db))
    out))

(defun refold-probes (l h prev)
  "The other heights a re-stage pair with the update at H could carry: from PREV, the height of the
   update before it (no draft is dated lower), up."
  (let ((edges (list prev (+ h 1) (+ h 6) (+ h 144))))
    (let ((e (lg::ledger-quorum-expiry l)))
      (when e (dolist (tier '(0 720 4032 8064)) (push (+ e tier) edges))))
    (maphash (lambda (k v) (declare (ignore k)) (when (getf v :timeout-height) (push (getf v :timeout-height) edges)))
             (lg::ledger-pending-transfers l))
    (maphash (lambda (k v) (declare (ignore k)) (when (getf v :timeout-height) (push (getf v :timeout-height) edges)))
             (lg::ledger-open-invoice-locks l))
    (maphash (lambda (k v) (declare (ignore k)) (when (getf v :expires-at) (push (getf v :expires-at) edges)))
             (lg::ledger-pending-exits l))
    (let ((n (lg::ledger-dormancy-notice l)))
      (when n (push (getf n :height) edges) (push (getf n :rotation-height) edges)))
    (let ((a (lg::ledger-dormancy-accept l)))
      (when (and a (getf a :expires)) (push (getf a :expires) edges)))
    (maphash (lambda (k d) (declare (ignore k))
               (push (+ (lg::deposit-last-signed-activity d) (lg::ledger-dormancy-blocks l)) edges)
               (let ((p (lg::deposit-pending-fee-change d)))
                 (when (and (consp p) (integerp (car (last p)))) (push (car (last p)) edges))))
             (lg::ledger-deposits l))
    (sort (remove-duplicates (loop for e in edges append (list (1- e) e (1+ e)) into all
                                   finally (return (remove-if-not (lambda (p) (and (plusp p) (>= p prev) (/= p h))) all))))
          #'<)))

(defun refold-chains (events)
  "Each ledger's canonical chain: from seq 0, the next update the one chained to the tip (the first such)."
  (let ((by (make-hash-table :test #'equalp)))
    (dolist (e events)
      (when (= (cl-nostr.event:event-kind e) 9100)
        (let ((u (ignore-errors (w:event->update e))))
          (when u
            (let* ((seqs (or (gethash (up::update-ledger-id u) by)
                             (setf (gethash (up::update-ledger-id u) by) (make-hash-table))))
                   (at (gethash (up::update-seq u) seqs)))
              (unless (find (up::chain-hash u) at :key #'up::chain-hash :test #'equalp)
                (setf (gethash (up::update-seq u) seqs) (append at (list u)))))))))
    (loop for seqs being the hash-values of by
          for g = (first (gethash 0 seqs))
          when g collect (loop with chain = (list g)
                               for tip = (first chain)
                               for next = (find (up::chain-hash tip) (gethash (1+ (up::update-seq tip)) seqs)
                                                :key #'up::update-prev-hash :test #'equalp)
                               while next do (push next chain)
                               finally (return (nreverse chain))))))

(defun refold-at (u p)
  (let ((v (up::copy-signed-update u)))
    (setf (up::update-block-height v) p
          (up::update-block-hash v) (make-array 32 :element-type '(unsigned-byte 8) :initial-element (ldb (byte 8 0) p)))
    v))

(let ((folds (make-hash-table :test #'equal)) (found (make-hash-table :test #'equal))
      (remessaged (make-hash-table :test #'equal)) (tiers (make-hash-table :test #'equal)) (ledgers 0))
  (dolist (dir (uiop:split-string (uiop:getenv "RELAY") :separator ":"))
    (dolist (f (sort (directory (merge-pathnames "*.jsonl" (uiop:ensure-directory-pathname dir))) #'string< :key #'namestring))
      (dolist (chain (refold-chains (refold-events f)))
        (incf ledgers)
        (let ((l (lg::make-ledger)) (prev 0))
          (loop for u in chain
                do (let ((before (lg::copy-ledger l)) (prev-h (shiftf prev (up::update-block-height u))))
                     (handler-case (lg::apply-update l u)
                       (error (e) (format t "~&STOP ~a seq ~a: ~a~%" (subseq (u:bytes->hex (up::update-ledger-id u)) 0 16) (up::update-seq u) e)
                         (return)))
                     (let* ((o (op::decode-operation (up::update-message u)))
                            (k (symbol-name (op::operation-type o)))
                            (entry (or (gethash k folds) (setf (gethash k folds) (list 0 0 0))))
                            (h (up::update-block-height u))
                            (here (let ((s (lg::copy-ledger before)))
                                    (and (ignore-errors (lg::apply-update s (refold-at u h)) t) s))))
                       (incf (first entry))
                       (when here
                         (dolist (p (refold-probes before h prev-h))
                           (incf (second entry))
                           (flet ((ask (q) (multiple-value-bind (required signers tier alone allowed) (lg::cosign-requirement before o q)
                                             (declare (ignore signers tier alone))
                                             (list (and allowed t) required))))
                             (let ((was (ask h)) (now (ask p)))
                               (unless (equal was now)
                                 (format t "~&TIERAT ~a ~a seq ~a ~a -> ~a: ~a -> ~a~%" k (subseq (u:bytes->hex (up::update-ledger-id u)) 0 16) (up::update-seq u) h p was now)
                                 (let ((tl (or (gethash k tiers) (setf (gethash k tiers) (list 0 0)))))
                                   (if (and (first was) (not (first now))) (incf (second tl)) (incf (first tl)))))))
                           (let ((s (lg::copy-ledger before))
                                 (where (format nil "~a seq ~a h ~a -> ~a" (subseq (u:bytes->hex (up::update-ledger-id u)) 0 16)
                                                (up::update-seq u) h p)))
                             (if (handler-case (progn (lg::apply-update s (refold-at u p)) nil)
                                   (error (e) (format t "~&REFUSED ~a ~a: ~a~%" k where e) t))
                                 (incf (third entry))
                                 (dolist (d (refold-diff here s))
                                   (unless (member d +refold-bookkeeping+ :test #'string=)
                                     (let ((e (or (gethash (list k d) found) (setf (gethash (list k d) found) (list 0 where)))))
                                       (incf (first e))))))
                             (let ((refilled (ignore-errors (lg::fill-balance-commitments before o p (up::update-seq u))))
                                   (drafted (ignore-errors (lg::fill-balance-commitments before o h (up::update-seq u)))))
                               ;; the operator's own refill at the draft's height is the message it drafted
                               (when (and refilled drafted (not (equalp (op::encode-operation refilled) (op::encode-operation drafted))))
                                 (let ((e (or (gethash k remessaged) (setf (gethash k remessaged) (list 0 where)))))
                                   (incf (first e)))))))))))))))
  (format t "~&~a ledgers~%" ledgers)
  (flet ((sorted (h) (sort (loop for k being the hash-keys of h using (hash-value v) collect (cons k v))
                           #'string< :key (lambda (x) (format nil "~a" (car x))))))
    (loop for (k n p r) in (sorted folds) do (format t "FOLD ~a: ~a updates, ~a later heights, ~a refused there~%" k n p r))
    (loop for ((k d) n w) in (sorted found) do (format t "DIFF ~a ~a: ~a (first ~a)~%" k d n w))
    (loop for (k n w) in (sorted remessaged) do (format t "REMESSAGE ~a: ~a (first ~a)~%" k n w)))
  (loop for (k n m) in (sort (loop for k being the hash-keys of tiers using (hash-value v) collect (cons k v)) #'string< :key #'car)
        do (format t "TIER ~a: ~a later heights ask another number of cosignatures, ~a not cosignable~%" k n m))
  (format t "~a differences beyond the bookkeeping~%" (hash-table-count found)))
