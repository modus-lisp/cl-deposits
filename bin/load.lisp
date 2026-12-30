;;;; bin/load.lisp — builds and loads cl-deposits: the one way for nodes, the wallet, deployment and the gates.
;;;;
;;;; A call to a function that is not there is only a warning to the compiler.  Every start silenced the
;;;; warnings, so a node came up with a build in which reading what it had missed, and sending its arm
;;;; manifests again, could only fail (2026-12-17: a name our pinned cl-nostr does not have); and the
;;;; gates, which build on this machine's cache, passed.  So here:
;;;;
;;;;   - a build with such a warning in our own files is not loaded: the process ends with 1;
;;;;   - its compiled files are deleted, and compiled files that were never checked (from a build that
;;;;     was silenced, or cut short) are not used: the next start would find them and ask nothing;
;;;;   - a library that deps/ has is loaded from there, not from another checkout ASDF happens to find
;;;;     (from $DEPS, where this checkout's deps/ directory of it is empty: a worktree).
;;;;
;;;; CLD_STRICT=1 (the compile gate): any warning in our own files ends it, a style warning too.

(require :asdf)

(defpackage #:cld-build (:use #:cl))
(in-package #:cld-build)

(defvar *root* (uiop:pathname-parent-directory-pathname (uiop:pathname-directory-pathname *load-truename*)))

(defun refuse (fmt &rest args)
  (format *error-output* "~&cl-deposits is not started: ~?~%" fmt args)
  (finish-output *error-output*)
  (uiop:quit 1))

(defun our-fasls ()
  (labels ((files (c) (if (typep c 'asdf:parent-component) (mapcan #'files (copy-list (asdf:component-children c))) (list c))))
    (loop for c in (files (asdf:find-system "cl-deposits")) append (asdf:output-files 'asdf:compile-op c))))
(defun stamp () (merge-pathnames "checked" (first (our-fasls))))
(defun drop-our-fasls () (dolist (f (cons (stamp) (our-fasls))) (uiop:delete-file-if-exists f)))
(defun written (f) (or (and (probe-file f) (file-write-date f)) 0))

(defun of-no-account-p (c)
  "A macro compiled and then loaded in one image is defined twice there; a second definition of it in our
   files is seen while they are compiled."
  (and (typep c 'sb-kernel:redefinition-with-defmacro) (null *compile-file-truename*)))

(defun ends-it-p (c)
  (or (uiop:getenvp "CLD_STRICT")
      (not (typep c 'style-warning))
      (uiop:string-prefix-p "undefined " (princ-to-string c))))

(defun find-ours ()
  "A command started with no CL_SOURCE_REGISTRY that names this tree (bin/cl-deposits, bin/test): this tree with
   its deps/, and Quicklisp's libraries."
  (unless (equal (ignore-errors (truename (asdf:system-source-directory "cl-deposits"))) (truename *root*))
    (unless (uiop:getenvp "CL_SOURCE_REGISTRY")
      (let ((ql (probe-file (or (uiop:getenvp "CLD_QL_SOFTWARE") (merge-pathnames "quicklisp/dists/quicklisp/software/" (user-homedir-pathname))))))
        (asdf:clear-source-registry)
        (asdf:initialize-source-registry
         `(:source-registry (:tree ,*root*) ,@(and ql `((:tree ,ql))) :inherit-configuration))))))

(defun check-places ()
  (flet ((at (system) (let ((d (ignore-errors (asdf:system-source-directory system)))) (and d (truename d)))))
    (unless (equal (at "cl-deposits") (truename *root*)) (refuse "ASDF has it from ~a, not from ~a" (at "cl-deposits") *root*))
    (dolist (d (uiop:subdirectories (merge-pathnames "deps/" *root*)))
      (let* ((name (car (last (pathname-directory d))))
             ;; a worktree's deps/ are empty directories: DEPS names the populated deps/ that stand for them
             ;; (inspect/run-onevault.sh, devnet/_common.sh), and the library is loaded from there and nowhere else
             (deps (uiop:getenvp "DEPS"))
             (d (if (and deps (null (uiop:directory-files d)) (null (uiop:subdirectories d)))
                    (or (probe-file (uiop:ensure-directory-pathname (format nil "~a/~a" (string-right-trim "/" deps) name))) d)
                    d)))
        (unless (equal (at name) (truename d))
          (refuse "~a is loaded from ~a, not from ~a (git submodule update --init --recursive)" name (or (at name) "nowhere") d))))))

(defun build ()
  (find-ours)
  (check-places)
  (unless (and (probe-file (stamp)) (every (lambda (f) (<= (written f) (written (stamp)))) (our-fasls)))
    (drop-our-fasls))
  (let ((found '()) (out (make-string-output-stream)))
    ;; what others' files warn of is theirs
    (handler-bind ((warning #'muffle-warning))
      (let ((*standard-output* out) (*error-output* out))
        (handler-case (mapc #'asdf:load-system (asdf:system-depends-on (asdf:find-system "cl-deposits")))
          (error (c) (setf found (format nil "a library does not load: ~a" c))))))
    (when (stringp found) (refuse "~a~%~a" found (get-output-stream-string out)))
    (handler-bind ((warning (lambda (c)
                              (unless (of-no-account-p c)
                                (push (list (ends-it-p c) (and *compile-file-truename* (file-namestring *compile-file-truename*))
                                            (substitute #\Space #\Newline (princ-to-string c)))
                                      found))
                              (muffle-warning c))))
      (let ((*standard-output* out) (*error-output* out))
        (handler-case (asdf:load-system "cl-deposits")
          (error (c) (push (list t nil (princ-to-string c)) found)))))
    (loop for (nil file what) in (reverse found) do (format *error-output* "~&~@[src/~a: ~]~a~%" file what))
    (when (find t found :key (lambda (f) (and (first f) t)))
      (drop-our-fasls)
      (refuse "its build is broken (above)"))
    ;; (the stamp is written once the whole of it is checked)
    (when (or (null (probe-file (stamp))) (some (lambda (f) (> (written f) (written (stamp)))) (our-fasls)))
      (with-open-file (s (stamp) :direction :output :if-exists :supersede)
        (format s "~a~%" (lisp-implementation-version))))))

(build)
(in-package #:cl-user)
