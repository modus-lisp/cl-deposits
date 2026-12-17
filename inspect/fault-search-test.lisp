;;;; inspect/fault-search-test.lisp — fault_search.json (written by deposits-rust's fault_search_tests.rs):
;;;; the rules judged from the state before an update.  Each case appends one update to a conforming
;;;; chain; a cosigner's verdict, a proof's, and what a replica that follows the ledger reports agree.
;;;; cl searches no history for faults: it judges each update it applies, live or catching up.
(in-package #:cl-deposits.test)

(with-gate ("DEP-06 rules judged from the state before an update: the shared fault_search vector")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "fault_search.json")))) (n 0)
         (chain (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "chain" v))))
    (flet ((verdict (ledger u)
             (or (cl-deposits.conformance:violation ledger (op:decode-operation (up:update-message u)) (up:update-block-height u))
                 (handler-case (progn (lg:apply-update ledger u) nil) (lg:ledger-error (e) (princ-to-string e))))))
      (loop for c across (gethash "cases" v)
            for u = (up:decode-update (hx (gethash "update" c))) for name = (gethash "name" c)
            for conforms = (and (gethash "conforms" c) t)
            do (incf n)
               (check-equal (format nil "~a: a cosigner's verdict" name) (null (verdict (lg:replay chain) u)) conforms)
               (check-equal (format nil "~a: a NonConformingUpdate proof of it" name)
                            (and (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (up:update-operator-id u) (up:update-ledger-id u) u) chain) t)
                            (not conforms))
               (check-equal (format nil "~a: what following the ledger finds" name)
                            (let ((l (lg:replay (list (first chain)))))
                              (loop for x in (append (rest chain) (list u)) when (verdict l x) return (up:update-seq x)))
                            (if conforms nil (up:update-seq u))))
      (check-equal "every case read" n 13))))
(report)
