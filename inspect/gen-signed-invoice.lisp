;;;; inspect/gen-signed-invoice.lisp — writes inspect/vectors/signed_invoice.json (DEP-10 §Offline receive),
;;;; shared with deposits-rust: the statement an operator signs of an invoice, and the one a member does.
;;;; Run after harness.lisp.
(in-package #:cl-deposits.test)
(let ((zero (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))
  (flet ((c (name op member ledger hash deposit amount)
           (let* ((o (w:even-y-privkey (tk op))) (m (w:even-y-privkey (tk member))) (ledger (u:bytes->hex (u:sha256 (hx ledger)))) (hash (u:sha256 (hx hash)))
                  (dep (subseq (u:sha256 (hx deposit)) 0 16)) (mlh (u:sha256 (hx "3e")))
                  (terms (ln:invoice-digest ledger hash dep amount)) (sig (secp256k1-fast.schnorr:schnorr-sign o terms zero))
                  (digest (ln:invoice-cosign-digest terms (up:compressed-pubkey o) sig mlh)))
             (w:json (w:json-object "name" name "ledger_id" ledger "operator_pubkey" (u:bytes->hex (up:compressed-pubkey o))
                                    "payment_hash" (u:bytes->hex hash) "deposit_id" (u:bytes->hex dep) "amount_msat" amount
                                    "invoice_digest" (u:bytes->hex terms) "operator_signature" (u:bytes->hex sig)
                                    "cosigner_pubkey" (u:bytes->hex (up:compressed-pubkey m)) "member_ledger_hash" (u:bytes->hex mlh)
                                    "cosign_digest" (u:bytes->hex digest) "cosign_signature" (u:bytes->hex (secp256k1-fast.schnorr:schnorr-sign m digest zero)))))))
    (with-open-file (s (vector-path "signed_invoice.json") :direction :output :if-exists :supersede)
      (format s "{\"cases\": [~%~{  ~a~^,~%~}~%]}~%"
              (list (c "an invoice" 101 111 "01" "0f" "d0" 9000000)
                    (c "a millisatoshi" 102 112 "02" "1f" "d1" 1)
                    (c "every byte of the amount" 103 113 "03" "2f" "d2" 506097522914230528))))))
