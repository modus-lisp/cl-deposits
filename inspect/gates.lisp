;;;; inspect/gates.lisp — the offline gate suite: every layer against real vectors.
;;;;
;;;; Each gate is a fresh $LISP process that loads cl-deposits, inspect/harness.lisp and the
;;;; gate's test files, the way inspect/run-all.sh used to start them.  A fresh image, not
;;;; this one, because the test files are scripts written for one: they share DEFVARs (the
;;;; chain *HEIGHT* that node-test advances and restart-test expects at 1000), index-test
;;;; wraps REPORT once per load, the node gates start owner threads and lanes that outlive
;;;; their scenarios, and REPORT ends the gate by quitting with its verdict.  The compile
;;;; gate recompiles the system from scratch, which only a fresh image can do honestly.
;;;;
;;;; RUN signals an error if any gate failed: test-op ignores what PERFORM returns.  Each
;;;; gate's output goes to $GATE_LOG_DIR/cl-deposits-gate-NAME.log (default: the temporary
;;;; directory); a failed gate's tail is printed here too.

(defpackage #:cl-deposits.gates (:use #:cl) (:export #:run #:listed-gates))
(in-package #:cl-deposits.gates)

(defun listed-gates ()
  "The gates inspect/run-all.sh lists, the one list there is: (name environment . files) for each line
   [VAR=VALUE] lisp_gate NAME inspect/FILE.lisp...  Its other lines are gates of the shell's."
  (loop for line in (uiop:read-file-lines (asdf:system-relative-pathname "cl-deposits" "inspect/run-all.sh"))
        for words = (remove "" (uiop:split-string (subseq line 0 (position #\# line)) :separator " ") :test #'string=)
        for at = (position "lisp_gate" words :test #'string=)
        when (and at (nth (+ at 2) words) (every (lambda (w) (uiop:string-suffix-p w ".lisp")) (nthcdr (+ at 2) words)))
          collect (list* (nth (1+ at) words) (subseq words 0 at) (nthcdr (+ at 2) words))))

(defun root () (asdf:system-source-directory "cl-deposits"))
(defun lisp () (or (uiop:getenv "LISP") "sbcl"))

(defun log-path (name)
  (merge-pathnames (format nil "cl-deposits-gate-~a.log" name)
                   (let ((d (uiop:getenv "GATE_LOG_DIR")))
                     (if (and d (plusp (length d))) (uiop:ensure-directory-pathname d) (uiop:temporary-directory)))))

(defun lisp-command (&rest args)
  "A fresh $LISP with this tree built and loaded as a node loads it (bin/load.lisp)."
  (append (list (lisp) "--non-interactive" "--no-sysinit" "--no-userinit" "--load" "bin/load.lisp") args))

(defun run-in-fresh-image (command log)
  "Run COMMAND in the repo directory, output to LOG; its exit code."
  (nth-value 2 (uiop:run-program command :directory (root) :ignore-error-status t
                                         :output log :if-output-exists :supersede
                                         :error-output :output)))

(defun gate-command (files)   ; as the paths run-all.sh has
  (apply #'lisp-command "--load" "inspect/harness.lisp"
         (append (loop for f in files append (list "--load" f)) (list "--eval" "(cl-deposits.test::report)"))))

(defun compile-gate (log)
  "A fresh compile of our own systems must not warn of an undefined variable: one is a stray
   form (Nov 5: a docstring that quoted a phrase with bare double quotes became code, and the
   soak's build raised \"variable A is unbound\" in the vault-spend verifier while this suite,
   compiled differently, passed).  0 when clean."
  (let ((code (run-in-fresh-image
               (lisp-command "--eval" "(asdf:load-system \"cl-deposits\" :force (list \"cl-deposits\"))")
               log))
        (out (uiop:read-file-string log)))
    (cond ((or (search "undefined variable: CL-DEPOSITS" out)
               (search "undefined variable: COMMON-LISP:" out))
           1)
          (t code))))

(defun tail (path n)
  (let ((lines (uiop:read-file-lines path)))
    (nthcdr (max 0 (- (length lines) n)) lines)))

(defun run ()
  (format t "~&== cl-deposits offline gate suite ==~%")
  (let ((failed '()) (gates (listed-gates)))
    (flet ((gate (name thunk)
             (let* ((log (log-path name)) (start (get-internal-real-time))
                    (code (funcall thunk log))
                    (secs (round (- (get-internal-real-time) start) internal-time-units-per-second)))
               (cond ((eql code 0) (format t "  ~22a PASS  (~ds)~%" name secs))
                     (t (push name failed)
                        (format t "  ~22a FAIL  (~ds, exit ~a)  -> ~a~%" name secs code (namestring log))
                        (dolist (l (tail log 40)) (format t "      | ~a~%" l))))
               (finish-output))))
      (gate "compile" #'compile-gate)
      (dolist (g gates)
        (destructuring-bind (name environment &rest files) g
          (gate name (lambda (log)
                       (run-in-fresh-image (if environment (list* "env" (append environment (gate-command files))) (gate-command files)) log))))))
    (format t "~&~d passed, ~d failed~@[ ~a~]~%"
            (- (1+ (length gates)) (length failed)) (length failed) (reverse failed))
    (when failed (error "cl-deposits gates failed: ~{~a~^ ~}" (reverse failed)))
    t))
