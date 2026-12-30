;;;; inspect/cli-test.lisp — the commands' argument handling, in the image.
;;;;
;;;; Calls CL-DEPOSITS.CLI:MAIN and WALLET-MAIN the way bin/cl-deposits and
;;;; bin/cl-deposits-wallet do, minus the process.  Every case here returns before a key file
;;;; is made or a relay is contacted.

(defpackage #:cl-deposits.cli-test (:use #:cl) (:export #:run))
(in-package #:cl-deposits.cli-test)

(defun call (fn &rest args)
  "FN on ARGS => (values exit-code stdout stderr)."
  (let* ((err (make-string-output-stream))
         (code nil)
         (out (with-output-to-string (*standard-output*)
                (let ((*error-output* err)) (setf code (funcall fn args))))))
    (values code out (get-output-stream-string err))))

(defun run ()
  (let ((fails 0))
    (flet ((check (name ok) (format t "  ~:[FAIL~;ok  ~]  ~a~%" ok name) (unless ok (incf fails))))
      (format t "~&=== cl-deposits commands ===~%")
      (dolist (flag '("--help" "-h"))
        (multiple-value-bind (code out) (call #'cl-deposits.cli:main flag)
          (check (format nil "cl-deposits ~a: usage on stdout, exit 0" flag)
                 (and (eql code 0) (search "usage: cl-deposits" out))))
        (multiple-value-bind (code out) (call #'cl-deposits.cli:wallet-main flag)
          (check (format nil "cl-deposits-wallet ~a: usage on stdout, exit 0" flag)
                 (and (eql code 0) (search "usage: cl-deposits-wallet" out)))))
      (multiple-value-bind (code out err) (call #'cl-deposits.cli:main "--frob")
        (check "cl-deposits with an argument: usage on stderr, exit 2"
               (and (eql code 2) (string= out "") (search "usage: cl-deposits" err))))
      (multiple-value-bind (code out err) (call #'cl-deposits.cli:wallet-main "only-a-keyfile")
        (check "cl-deposits-wallet with too few arguments: usage on stderr, exit 2"
               (and (eql code 2) (string= out "") (search "usage: cl-deposits-wallet" err))))
      (multiple-value-bind (code out err) (call #'cl-deposits.cli:wallet-main "/nonexistent/k" "00" "frob")
        (check "cl-deposits-wallet with an unknown action: usage on stderr, exit 2, no key file"
               (and (eql code 2) (string= out "") (search "usage: cl-deposits-wallet" err)
                    (not (probe-file "/nonexistent/k"))))))
    (when (plusp fails) (error "cl-deposits commands: ~d failures" fails))
    t))

;; as a gate of inspect/run-all.sh, which loads the harness first
(when (find-package '#:cl-deposits.test) (run))
