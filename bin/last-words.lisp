;;;; bin/last-words.lisp — a condition nobody handles, in any thread, ends the daemon and says so.
;;;;
;;;; A STORAGE-CONDITION (a full stack or heap) is not an ERROR, so the lanes' HANDLER-CASE does not see
;;;; one.  Without --non-interactive SBCL left the thread waiting for a terminal nobody sits at: the node
;;;; went on without its lane, judging and cosigning nothing, and said nothing.  So the debugger is
;;;; switched off here, whatever the command line says.  stderr is cld.log, which the next start used to
;;;; truncate (regtest 1119-185830: cld364 died with three drive slots unwound and nothing left to say
;;;; why); the time, thread, condition and a backtrace go to death.log, beside node.log.
(defun last-words (file)
  (sb-ext:disable-debugger)
  (let ((previous sb-ext:*invoke-debugger-hook*))
    (setf sb-ext:*invoke-debugger-hook*
          (lambda (condition hook)
            (ignore-errors
             (with-open-file (s file :direction :output :if-exists :append :if-does-not-exist :create)
               (let ((*print-length* 20) (*print-level* 6))
                 (format s "~&=== ~a pid ~a thread ~s~%~s: ~a~%"
                         (multiple-value-bind (sec min hr d mo y) (decode-universal-time (get-universal-time) 0)
                           (format nil "~d-~2,'0d-~2,'0dT~2,'0d:~2,'0d:~2,'0dZ" y mo d hr min sec))
                         (sb-posix:getpid) (sb-thread:thread-name sb-thread:*current-thread*)
                         (type-of condition) (ignore-errors (princ-to-string condition)))
                 (ignore-errors (sb-debug:print-backtrace :stream s :count 60))
                 (finish-output s))))
            (when previous (funcall previous condition hook))))))
