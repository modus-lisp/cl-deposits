;;;; inspect/lapse-test.lisp: the operator of a lapsed quorum signs one update to keep its members from
;;;; disputing it (DEP-05 "A replica that is behind").  As deposits-rust's node/lapse_tests.rs.
(in-package #:cl-deposits.test)
(defvar *height* 100)

(with-gate ("a replica that is behind: the rule, against the shared vector")
  (let ((cases (w:jget (w:parse-json (uiop:read-file-string (vector-path "expired_replica.json"))) "cases")))
    (check-equal "cases" (length cases) 17)
    (loop for c across cases
          do (check-equal (w:jget c "name")
                          (nd::judge-lapse (eq t (w:jget c "shown_current")) (intern (string-upcase (w:jget c "next")) :keyword)
                                           (eq t (w:jget c "late")) (eq t (w:jget c "advancing"))
                                           (lambda () (intern (string-upcase (w:jget c "vault")) :keyword)))
                          (intern (substitute #\- #\Space (string-upcase (w:jget c "then"))) :keyword)))))
