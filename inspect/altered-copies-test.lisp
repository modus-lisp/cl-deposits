;;;; inspect/altered-copies-test.lisp — that altered-copies.lisp did what the gates before this one rest on.
(in-package #:cl-deposits.test)
(with-gate ("altered copies were about")
  (check (format nil "~a of them" *copies*) (> *copies* 500)))
(report)
