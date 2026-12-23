;;;; inspect/no-redefinition.lisp — the compile gate's check that no name is defined in two files of cl-deposits.
;;;;
;;;; Loaded after the system (bin/load.lisp).  Reads every file of the system as the compiler does, package by
;;;; package, and collects what each top-level form defines: a variable or constant (defconstant, defparameter,
;;;; defvar with a value; one without only proclaims it special), a function or macro (defun, defmacro, defgeneric, and the functions a defstruct makes), a method
;;;; (defmethod, by its qualifiers and specialisers), a type (defclass, defstruct, define-condition, deftype).
;;;; A name defined in more than one file is refused: the file that loads later replaces what the earlier one
;;;; defined, for every caller, without a word (found 2026-12-23: the custody reading's +CUSTODY-OPS+, operation
;;;; numbers, replaced the judges' +CUSTODY-OPS+, operation types, and the judges took a QuorumBegin that does
;;;; not decode for one; every gate passed).  Two definitions in one file are not looked for here.
;;;; Exits 1 and names each, with both places, when there is one; 0 when there is none.

(require :asdf)
(defpackage #:cld-no-redefinition (:use #:cl))
(in-package #:cld-no-redefinition)

(defun system-files ()
  (labels ((files (c) (if (typep c 'asdf:parent-component) (mapcan #'files (copy-list (asdf:component-children c)))
                          (and (typep c 'asdf:cl-source-file) (list (asdf:component-pathname c))))))
    (files (asdf:find-system "cl-deposits"))))

(defun struct-functions (spec)
  "The functions a defstruct of SPEC (its name, or (name . options)) makes."
  (let* ((name (if (consp spec) (first spec) spec)) (options (if (consp spec) (rest spec) '()))
         (conc (let ((o (find :conc-name options :key (lambda (o) (if (consp o) (first o) o)))))
                 (cond ((null o) (format nil "~a-" name)) ((or (atom o) (null (second o))) "") (t (string (second o))))))
         (constructors (let ((os (remove :constructor options :key (lambda (o) (if (consp o) (first o) o)) :test-not #'eq)))
                         (if os (loop for o in os when (and (consp o) (second o)) collect (second o))
                             (list (intern (format nil "MAKE-~a" name) (symbol-package name))))))
         (predicate (let ((o (find :predicate options :key (lambda (o) (if (consp o) (first o) o)))))
                      (cond ((null o) (list (intern (format nil "~a-P" name) (symbol-package name)))) ((and (consp o) (second o)) (list (second o))))))
         (copier (let ((o (find :copier options :key (lambda (o) (if (consp o) (first o) o)))))
                   (cond ((null o) (list (intern (format nil "COPY-~a" name) (symbol-package name)))) ((and (consp o) (second o)) (list (second o)))))))
    (values name (append constructors predicate copier) conc)))

(defun definitions (form)
  "What FORM, at top level, defines: a list of (namespace . name)."
  (when (consp form)
    (case (first form)
      ((progn eval-when locally) (loop for f in (if (eq (first form) 'progn) (rest form) (cddr form)) append (definitions f)))
      ((defconstant defparameter) (list (cons :variable (second form))))
      ;; (defvar name) with no value only proclaims it special, as a file that loads first may: no definition
      (defvar (and (cddr form) (list (cons :variable (second form)))))
      ((defun defmacro defgeneric) (list (cons :function (second form))))
      (defmethod (let* ((tail (cddr form)) (qualifiers (loop while (and tail (not (listp (first tail)))) collect (pop tail)))
                        (specialisers (loop for p in (first tail) until (member p lambda-list-keywords)
                                            collect (if (consp p) (second p) t))))
                   (list (cons :method (list (second form) qualifiers specialisers)))))
      ((defclass define-condition deftype) (list (cons :type (second form))))
      (defstruct (multiple-value-bind (name functions conc) (struct-functions (second form))
                   (append (list (cons :type name)) (mapcar (lambda (f) (cons :function f)) functions)
                           (loop for slot in (cddr form)
                                 for s = (if (consp slot) (first slot) slot)
                                 when (and s (symbolp s))
                                   collect (cons :function (intern (format nil "~a~a" conc s) (symbol-package name))))))))))

(defun scan (&optional (files (system-files)))
  "(values collisions files): each collision (namespace name (file line) (file line) ...)."
  (let ((seen (make-hash-table :test #'equal)))
    (dolist (file files)
      (with-open-file (in file)
        (let ((*package* (find-package "CL-USER")) (*read-eval* t) (lines (make-array 0 :adjustable t :fill-pointer 0)))
          ;; the line of each position
          (let ((text (uiop:read-file-string file)))
            (loop for i from 0 below (length text) when (char= (char text i) #\Newline) do (vector-push-extend i lines)))
          (loop
            (let* ((at (loop for c = (peek-char t in nil)       ; past blanks and line comments, to the form's own line
                             while (eql c #\;) do (read-line in nil)
                             finally (return (file-position in))))
                   (form (read in nil in)))
              (when (eq form in) (return))
              (when (and (consp form) (eq (first form) 'in-package))
                (setf *package* (find-package (second form))))
              (dolist (d (definitions form))
                (let ((line (1+ (or (position-if (lambda (p) (>= p at)) lines) (length lines)))))
                  (push (list (enough-namestring file (asdf:system-source-directory "cl-deposits")) line)
                        (gethash (list (car d) (cdr d)) seen)))))))))
    (values (loop for k being the hash-keys of seen using (hash-value places)
                  when (> (length (remove-duplicates places :key #'first :test #'string=)) 1)
                    collect (append k (reverse places)))
            (length files))))

;;; NOREDEF_FILES: other files, loaded together as one gate loads them (each after what it needs is loaded), scanned
;;; instead of the system's.
(multiple-value-bind (collisions n)
    (let ((more (uiop:getenv "NOREDEF_FILES")))
      (if (and more (plusp (length more)))
          (scan (mapcar (lambda (f) (merge-pathnames f (asdf:system-source-directory "cl-deposits"))) (uiop:split-string more :separator " ")))
          (scan)))
  (if (null collisions)
      (progn (format t "~&no name is defined in two of the ~a files~%" n) (uiop:quit 0))
      (progn (format t "~&~a name~:p defined in more than one file (the later file's definition replaces the earlier for every caller):~%" (length collisions))
             (dolist (c (sort collisions #'string< :key (lambda (c) (format nil "~s" (second c)))))
               (format t "~&  ~(~a~) ~s:~{ ~{~a:~a~}~^,~}~%" (first c) (second c) (cddr c)))
             (finish-output)
             (uiop:quit 1))))
