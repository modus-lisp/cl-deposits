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

(defpackage #:cl-deposits.gates (:use #:cl) (:export #:run #:*gates*))
(in-package #:cl-deposits.gates)

(defparameter *gates*
  '(("vectors"  "update-test" "operation-test" "history-needs-test" "dep17-test" "dep16-test"
                "descriptor-test" "reserves-test" "rotation-test" "commitment-test" "lottery-test")
    ("nodes"    "update-test" "operation-test" "index-test" "node-test")
    ("property" "update-test" "operation-test" "property-test")   ; PROPERTY_SEED reproduces a run
    ("chaos"    "chaos-test")                                      ; CHAOS_SEED reproduces a run
    ("restart"  "index-test" "restart-test")
    ("sockets"  "sockets-test"))   ; bitcoind RPC against python3's http.server, control sockets
  "Each gate: its name, then the inspect/ files it loads after harness.lisp, in order.")

(defun root () (asdf:system-source-directory "cl-deposits"))
(defun lisp () (or (uiop:getenv "LISP") "sbcl"))

(defun log-path (name)
  (merge-pathnames (format nil "cl-deposits-gate-~a.log" name)
                   (let ((d (uiop:getenv "GATE_LOG_DIR")))
                     (if (and d (plusp (length d))) (uiop:ensure-directory-pathname d) (uiop:temporary-directory)))))

(defun prelude ()
  "The --eval forms that set a fresh image up the way bin/test sets this one up: Quicklisp
   if it is there, the repo's parent (the workspace, or CI's checkouts) on ASDF's path."
  (let ((parent (namestring (uiop:pathname-parent-directory-pathname (root)))))
    (list "--eval" "(require :asdf)"
          "--eval" "(let ((ql (merge-pathnames \"quicklisp/setup.lisp\" (user-homedir-pathname)))) (when (probe-file ql) (load ql)))"
          "--eval" (format nil "(asdf:initialize-source-registry '(:source-registry (:tree ~s) (:exclude \"vendor\" \"deps\" \".claude\" \".git\") :inherit-configuration))" parent))))

(defun lisp-command (&rest args)
  (append (list (lisp) "--non-interactive" "--no-sysinit" "--no-userinit") (prelude) args))

(defun run-in-fresh-image (command log)
  "Run COMMAND in the repo directory, output to LOG; its exit code."
  (nth-value 2 (uiop:run-program command :directory (root) :ignore-error-status t
                                         :output log :if-output-exists :supersede
                                         :error-output :output)))

(defun gate-command (files)
  (let ((root (namestring (root))))
    (apply #'lisp-command
           "--eval" "(handler-bind ((warning #'muffle-warning)) (asdf:load-system \"cl-deposits\"))"
           ;; the gate must test THIS checkout, not another copy ASDF happened to find first
           "--eval" (format nil "(let ((d (namestring (truename (asdf:system-source-directory \"cl-deposits\"))))) (unless (string= d ~s) (format t \"~~&gate loaded cl-deposits from ~~a, not ~a~~%\" d) (uiop:quit 3)))" root root)
           "--load" "inspect/harness.lisp"
           (loop for f in files append (list "--load" (format nil "inspect/~a.lisp" f))))))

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
  (let ((failed '()))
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
      (dolist (g *gates*)
        (destructuring-bind (name &rest files) g
          (gate name (lambda (log) (run-in-fresh-image (gate-command files) log))))))
    (format t "~&~d passed, ~d failed~@[ ~a~]~%"
            (- (1+ (length *gates*)) (length failed)) (length failed) (reverse failed))
    (when failed (error "cl-deposits gates failed: ~{~a~^ ~}" (reverse failed)))
    t))
