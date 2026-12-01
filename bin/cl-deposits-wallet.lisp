;;;; bin/cl-deposits-wallet.lisp — the old name of bin/cl-deposits-wallet, kept because
;;;; devnet/cld-wallet.sh runs `--load bin/cl-deposits-wallet.lisp -- KEYFILE LEDGER ACTION ...'
;;;; with its own ASDF registry.  The wallet is CL-DEPOSITS.CLI:WALLET-MAIN; run bin/cl-deposits-wallet.
(require :asdf)
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-deposits"))
(uiop:quit (cl-deposits.cli:wallet-main (cdr (member "--" sb-ext:*posix-argv* :test #'string=))))
