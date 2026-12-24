;;;; inspect/relay-custody.lisp — what a wallet's custody reading makes of each ledger whose id stands in the file
;;;; $IDS, off the relay $RELAY: as deposits-rust's deposits-wallet/examples/custody.rs prints it.  By hand.
(in-package #:cl-deposits.node)
(let* ((bus (cl-deposits.nostr-bus:make-nostr-bus (list (uiop:getenv "RELAY")))) (wal (make-wallet :priv (gossamer:pooled-copy (sha256 (ascii->bytes "relay-custody"))) :bus bus)))
  (dolist (id (uiop:read-file-lines (uiop:getenv "IDS")))
    (let ((start (get-internal-real-time)))
      (multiple-value-bind (l chain responders why) (wallet-ledger wal id)
        (declare (ignore chain responders))
        (if l
            (format t "~&CUSTODY ~a ~a ~{~a~^,~} ~a ~a~%" (subseq id 0 16) (bytes->hex (lg:ledger-operator-key l))
                    (sort (mapcar (lambda (m) (subseq (bytes->hex (lg:member-pubkey m)) 0 10)) (lg:ledger-quorum-members l)) #'string<)
                    (or (lg:ledger-quorum-expiry l) "-") (lg:ledger-sequence l))
            (format t "~&CUSTODY ~a UNREAD UNVERIFIED: ~a~%" (subseq id 0 16) why)))
      (format t "TIME ~a ~,2f~%" (subseq id 0 16) (/ (- (get-internal-real-time) start) internal-time-units-per-second))
      (finish-output))))
