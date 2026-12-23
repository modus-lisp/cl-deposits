;;;; inspect/seat-consent-test.lisp -- AWAITS DECISIONS 59, 60, 62 (with the user): FAILS TODAY, by design, and is
;;;; not in run-all.  The shared vector seat_consent.json (gen-seat-consent.lisp): what a reader with no replica
;;;; takes of each chain now (both programs agree: these checks pass), and what it must take once ruled
;;;; (these fail until the rule is built).  Also: no vault a reader takes seats one party twice.
(in-package #:cl-deposits.test)

(with-gate ("seat consent: the shared seat_consent vector (awaits decisions 59, 60, 62)")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "seat_consent.json")))) (n 0))
    (loop for c across (gethash "cases" v)
          for updates = (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c))
          for name = (gethash "name" c) for d = (gethash "decision" c)
          do (incf n)
             (multiple-value-bind (ledger chain) (nd::verified-ledger updates (gethash "ledger_id" c))
               (let ((today (gethash "today" c)) (cut (gethash "refused_at_or_before" (gethash "ruled" c))))
                 (check-equal (format nil "today, as Rust: ~a" name) (list (and ledger t) (length chain))
                              (list (and (gethash "verified" today) t) (gethash "chain_length" today)))
                 (check (format nil "AWAITS DECISION ~a: ~a: nothing from seq ~a on is taken" d name cut)
                        (every (lambda (u) (< (up:update-seq u) cut)) chain))
                 (let ((qb (find-if (lambda (u) (eq (ignore-errors (op:update-type u)) :quorum-begin)) (reverse chain))))
                   (when qb
                     (let ((keys (cons (up:update-operator-id qb) (op:field (op:update-op qb) :quorum-members))))
                       (check (format nil "AWAITS DECISION 60: ~a: the vault it takes seats each party once (by x)" name)
                              (= (length keys) (length (remove-duplicates (mapcar #'up:x-only keys) :test #'equalp))))))))))
    (check-equal "seat consent: every case read" n 3)))
