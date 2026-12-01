;;;; bin/cl-deposits.lisp — the old name of bin/cl-deposits, kept because devnet/ starts the
;;;; daemon as `--load bin/cl-deposits.lisp' (and finds it by that path) with its own ASDF
;;;; registry in CL_SOURCE_REGISTRY.  The daemon is CL-DEPOSITS.CLI:MAIN; run bin/cl-deposits.
(require :asdf)
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-deposits"))
(uiop:quit (cl-deposits.cli:main '()))
