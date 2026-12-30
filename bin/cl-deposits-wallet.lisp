;;;; bin/cl-deposits-wallet.lisp — a one-shot wallet: bin/cl-deposits-wallet runs it with the heap it
;;;; needs.  `bin/cl-deposits-wallet --help'.  Its body is CL-DEPOSITS.CLI:WALLET-MAIN.
(load (merge-pathnames "load.lisp" *load-truename*))   ; refuses a broken build
;;; sbcl --script THIS KEYFILE ..., with or without a "--" before KEYFILE
(uiop:quit (uiop:symbol-call '#:cl-deposits.cli '#:wallet-main
                             (cdr (or (member "--" sb-ext:*posix-argv* :test #'string=) sb-ext:*posix-argv*))))
