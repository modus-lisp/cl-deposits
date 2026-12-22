;;;; inspect/gen-wallet-proof.lisp — writes inspect/vectors/wallet_proof.json (DEP-06 type 1), shared with
;;;; deposits-rust: a ledger's chain, an offer as make_offer answered it, the payment as an explorer shows
;;;; it, and the proof a wallet makes of them.  Run after harness.lisp.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(multiple-value-bind (w a ms la) (offer-world "wallet-proof")
  (declare (ignore ms))
  (setf (getf (nd::node-adversary a) :withhold-credit) t)
  (let* ((wallet (w-wallet w)) (desc (nd::wallet-descriptor wallet (w-id w))) (offer (nd:wallet-make-offer wallet (w-id w) 3000)))
    (multiple-value-bind (txid block) (pay-offer w offer 3000)
      (let ((height *height*) (address (w:jget offer "funding_address")))
        (mine w 80)
        (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
        (let ((history (reverse (nd:record-history la))) (paid (list :vout 0 :sats 3000 :address address :block block :height height)))
          (with-open-file (s (vector-path "wallet_proof.json") :direction :output :if-exists :supersede)
            (format s "~a~%" (w:json (w:json-object "ledger_id" (w-id w) "updates" (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) history)
                                                    "offer" offer "descriptor" desc
                                                    "payment" (w:json-object "txid" (u:bytes->hex (reverse txid)) "vout" 0 "sats" 3000 "address" address
                                                                             "block_hash" (u:bytes->hex (reverse block)) "height" height)
                                                    "proof" (fr:proof->json (nd::payment-proof (w-id w) history offer desc txid paid)))))))))))
