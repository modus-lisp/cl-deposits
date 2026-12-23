;;;; inspect/run-program-guard-test.lisp — a program that does not answer is stopped at its deadline.
;;;;
;;;; sb-ext:run-program can stay in its start for good (docs/ADVERSARIAL.md), and a bitcoin-cli can simply never
;;;; exit.  Either way the node's thread waited for ever, and with it every later run-program of the process.
;;;; The stub here is a "bitcoin-cli" that never exits.  What must hold: the call is over at its deadline, the
;;;; child is gone, and the caller is told that the chain could not be asked: never "", which its callers read
;;;; as "no such transaction" or "nothing there".
(in-package #:cl-deposits.test)

(defun stub-never ()
  "The path of a program that takes any arguments and never exits."
  (let* ((dir (format nil "/tmp/cl-deposits-stub-~a/" (sb-posix:getpid))) (path (format nil "~anever.sh" dir)))
    (ensure-directories-exist dir)
    (with-open-file (out path :direction :output :if-exists :supersede) (format out "#!/bin/sh~%exec sleep 86399~%"))
    (sb-posix:chmod path #o755)
    path))

(defun stub-children ()
  "The pids of our own children that are the stub (sleep 86399)."
  (loop for dir in (directory "/proc/*/")
        for pid = (ignore-errors (parse-integer (car (last (pathname-directory dir)))))
        when (and pid
                  (ignore-errors
                   (let ((stat (uiop:read-file-string (format nil "/proc/~a/stat" pid)))
                         (cmd (uiop:read-file-string (format nil "/proc/~a/cmdline" pid))))
                     (and (search "86399" cmd)
                          (= (sb-posix:getpid)
                             (parse-integer (second (uiop:split-string (subseq stat (+ 2 (position #\) stat :from-end t))) :separator " "))))))))
          collect pid))

(defun within (seconds thunk)
  "THUNK in a thread of its own => (:value v...) or (:signalled condition) when it was over within SECONDS, else :waiting."
  (let* ((result :waiting)
         (th (bt:make-thread (lambda () (setf result (handler-case (cons :value (multiple-value-list (funcall thunk)))
                                                       (error (c) (list :signalled c))))))))
    (loop repeat (* 10 seconds) while (bt:thread-alive-p th) do (sleep 0.1))
    result))

(with-gate ("a bitcoin-cli that never exits: the call ends at its deadline, the child is gone, and it is no empty answer")
  (let ((cli (stub-never)))
    (unwind-protect
         (flet ((ask (thunk) (within 20 (lambda () (let ((cl-deposits.util:*program-deadline* 3)) (funcall thunk))))))
           (let ((r (ask (lambda () (cl-deposits.daemon:run-cli cli "getblockcount")))))
             (check "run-cli is over at its deadline" (not (eq r :waiting)))
             (check "and signals that the chain was not read, not \"\""
                    (and (consp r) (eq (first r) :signalled) (typep (second r) 'cl-deposits.node::chain-unread))))
           (let ((r (ask (lambda () (cl-deposits.daemon::run-cli-detailed cli "getrawtransaction" "00" "true")))))
             (check "run-cli-detailed is over at its deadline" (not (eq r :waiting)))
             (check "and gives an error text with its empty answer: its callers do not read that as \"no such thing\""
                    (and (consp r) (eq (first r) :value) (equal (second r) "") (stringp (third r)) (search "did not answer" (third r)))))
           (let ((r (ask (lambda () (cl-deposits.daemon::answer cli '("No such") "gettxout" "00" "0")))))
             (check "ANSWER, which the chain view reads outputs by: not NIL (\"spent\"), the chain is unread"
                    (and (consp r) (eq (first r) :signalled) (typep (second r) 'cl-deposits.node::chain-unread))))
           (let ((r (ask (lambda () (funcall (cl-deposits.daemon:bitcoin-cli-broadcast-fn cli) (u:hex->bytes "00"))))))
             (check "a broadcast signals: nothing says the transaction was sent" (and (consp r) (eq (first r) :signalled))))
           (let ((r (ask (lambda () (funcall (cl-deposits.daemon:bitcoin-cli-tx-fn cli) (u:hex->bytes (format nil "~64,'0x" 7)))))))
             (check "the transaction read says why, as its third value, and not \"bitcoind does not know it\""
                    (and (consp r) (eq (first r) :value) (null (second r)) (stringp (fourth r)))))
           (sleep 1)
           (check-equal "no stub is left running" (length (stub-children)) 0))
      ;; whatever still waits (the unguarded calls): end it, so the threads end
      (dolist (pid (stub-children)) (ignore-errors (sb-posix:kill pid 9))))))

(with-gate ("the guard leaves a program that answers alone, from many threads at once")
  (check-equal "its output" (u:run-program-guarded '("sh" "-c" "echo hi; echo no >&2") :output :string) (format nil "hi~%"))
  (check-equal "its exit code, asked for" (nth-value 2 (u:run-program-guarded '("sh" "-c" "exit 3") :ignore-error-status t)) 3)
  (check "a failing program signals as before" (handler-case (progn (u:run-program-guarded '("false")) nil) (uiop:subprocess-error () t)))
  (let ((p (u:launch-program-guarded '("sh" "-c" "exit 0"))))
    (check-equal "a launched program is handed back, and runs" (uiop:wait-process p) 0))
  (let* ((bad 0) (lock (bt:make-lock))
         (ths (loop for i below 8 collect
                (let ((i i))
                  (bt:make-thread (lambda ()
                                    (dotimes (k 25)
                                      (let ((want (format nil "~a-~a" i k)))
                                        (unless (equal (ignore-errors (string-trim '(#\Newline) (u:run-program-guarded (list "echo" want) :output :string))) want)
                                          (bt:with-lock-held (lock) (incf bad)))))))))))
    (mapc #'bt:join-thread ths)
    (check-equal "200 runs from 8 threads: each its own answer" bad 0))
  (let ((r (within 20 (lambda () (u:run-program-guarded '("sh" "-c" "sleep 86399 & wait") :deadline 2)))))
    (check "a program and what it started are stopped together"
           (and (consp r) (eq (first r) :signalled) (typep (second r) 'u:program-unanswered)
                (progn (sleep 1) (null (stub-children)))))))

;;; The hang itself, as the reviewer mimicked it (2026-12-23): SBCL's wait-for-exec reads the exec-status
;;; pipe inside (with-system-mutex (*spawn-lock*)), where interrupts are off.  A deadline delivered by
;;; interrupting that thread (sb-ext:with-timeout) is deferred until the mutex is released: never.  And every
;;; later sb-ext:run-program waits for the same lock, interrupts off too.  So nothing here may go through
;;; that lock, or wait in the thread that holds it.
(defun hang-in-spawn-lock ()
  "As SBCL's wait-for-exec: read(2) on a pipe nobody writes, inside WITH-SYSTEM-MUTEX (*SPAWN-LOCK*)."
  (multiple-value-bind (r w) (sb-unix:unix-pipe)
    (declare (ignorable w))
    (sb-alien:with-alien ((buf (array (sb-alien:unsigned 8) 4)))
      (sb-thread::with-system-mutex (sb-impl::*spawn-lock*)
        (sb-unix:unix-read r (sb-alien:alien-sap buf) 1)))))

(with-gate ("a spawn stuck for good under SBCL's spawn lock holds up no program we run, and no chain query")
  (let ((stuck (sb-thread:make-thread #'hang-in-spawn-lock :name "stuck in spawn")))
    (sleep 0.5)
    (check "the mimic holds the spawn lock" (and (sb-thread:thread-alive-p stuck) (sb-thread:mutex-owner sb-impl::*spawn-lock*)))
    (let ((r (within 12 (lambda () (u:run-program-guarded '("echo" "through") :output :string :deadline 3)))))
      (check-equal "a guarded run answers while it is stuck" r (list :value (format nil "through~%") nil 0)))
    (let ((r (within 12 (lambda () (u:run-program-guarded '("sleep" "86399") :deadline 2)))))
      (check "a guarded run that does not answer still ends at its deadline"
             (and (consp r) (eq (first r) :signalled) (typep (second r) 'u:program-unanswered))))
    (let* ((dir (format nil "/tmp/cl-deposits-stub-~a/" (sb-posix:getpid))) (cli (format nil "~acount.sh" dir)))
      (ensure-directories-exist dir)
      (with-open-file (out cli :direction :output :if-exists :supersede) (format out "#!/bin/sh~%echo 4242~%"))
      (sb-posix:chmod cli #o755)
      (let ((r (within 12 (lambda () (let ((u:*program-deadline* 3)) (cl-deposits.daemon:run-cli cli "getblockcount"))))))
        (check-equal "run-cli's fallback answers while it is stuck" r '(:value "4242"))))
    (let ((r (within 12 (lambda () (u:launch-program-guarded '("true") :deadline 2)))))
      (check "a launch, which must go through that lock, says so at its deadline: it does not wait for good"
             (and (consp r) (eq (first r) :signalled) (typep (second r) 'u:program-unanswered))))
    (check "(the mimic is still stuck: nothing here released it)" (sb-thread:thread-alive-p stuck))))
