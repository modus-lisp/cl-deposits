;;;; inspect/last-words-test.lisp — a lane with a full stack ends the daemon, however it was started.
;;;;
;;;; The daemon's own hook (CL-DEPOSITS.CLI::LAST-WORDS) in a child started without --non-interactive, as an
;;;; operator might.  Without it the lane's thread waits for a terminal and the rest goes on.
(in-package #:cl-deposits.test)

(with-gate ("a lane that dies takes the daemon with it, and says so")
  (uiop:with-temporary-file (:pathname log)
    (multiple-value-bind (out err code)
        (uiop:run-program
         (list "timeout" "120" (or (uiop:getenv "CLD_SBCL") (namestring sb-ext:*runtime-pathname*))
               "--noinform" "--no-userinit" "--eval" "(require :sb-posix)"
               "--load" (namestring (asdf:system-relative-pathname "cl-deposits" "bin/load.lisp"))
               "--eval" (format nil "(cl-deposits.cli::last-words ~s)" (namestring log))
               "--eval" "(defun deep (n) (1+ (deep (1+ n))))"
               "--eval" "(sb-thread:make-thread (lambda () (handler-case (deep 0) (error () nil))) :name \"lane\")"
               "--eval" "(progn (sleep 20) (sb-ext:exit :code 0 :abort t))")
         :output :string :error-output :string :ignore-error-status t :input nil)
      (declare (ignore out))
      (check "the process ended with an error" (= code 1) (format nil "code ~a: ~a" code (subseq err 0 (min 300 (length err)))))
      (check "the log names the thread and what it met"
             (let ((text (uiop:read-file-string log))) (and (search "\"lane\"" text) (search "EXHAUSTED" text)))))))
