;;;; inspect/gate-deadline-test.lisp — no gate waits for ever (harness.lisp, CALL-WITH-DEADLINE): one stopped
;;;; past its time fails with what each thread was doing, and the gates after it run.
(in-package #:cl-deposits.test)
(with-gate ("a gate that waits for ever is stopped, and fails with a reason")
  (let* ((l (sb-thread:make-mutex :name "held")) (began (get-internal-real-time))
         (got (progn (sb-thread:grab-mutex l)
                     (handler-case (call-with-deadline 2 (lambda () (sb-thread:join-thread (sb-thread:make-thread (lambda () (sb-thread:grab-mutex l)) :name "stuck")) :finished))
                       (gate-deadline (c) (princ-to-string c))))))
    (check (format nil "stopped: ~a" got) (and (stringp got) (search "no verdict after 2 s" got)))
    (check "in about its time" (< (/ (- (get-internal-real-time) began) internal-time-units-per-second) 10))
    (check-equal "one that finishes is not stopped" (call-with-deadline 2 (lambda () :done)) :done)))
(with-gate ("and the next one runs")
  (check "it runs" t))
(report)
