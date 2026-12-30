;;;; bin/cl-deposits.lisp — the daemon: `sbcl ... --load bin/cl-deposits.lisp', configured by the
;;;; environment (bin/cl-deposits --help).  Its body is CL-DEPOSITS.CLI:MAIN.
(load (merge-pathnames "load.lisp" *load-truename*))   ; refuses a broken build
(uiop:quit (uiop:symbol-call '#:cl-deposits.cli '#:main '()))
