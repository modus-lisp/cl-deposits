;;;; inspect/gen-signed-offer.lisp — writes inspect/vectors/signed_offer.json (DEP-10 §Offers), shared with
;;;; deposits-rust: the statement an operator signs of an offer, and the one a member does.  The answer of
;;;; make_offer as a wallet reads it, with the two digests.  Run after harness.lisp.
(in-package #:cl-deposits.test)
(let ((zero (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))
  (flet ((c (name op member ledger offer deposit address deadline min max)
           (let* ((o (w:even-y-privkey (tk op))) (m (w:even-y-privkey (tk member))) (ledger (u:bytes->hex (u:sha256 (hx ledger)))) (offer (u:sha256 (hx offer)))
                  (dep (subseq (u:sha256 (hx deposit)) 0 16)) (mlh (u:sha256 (hx "3e")))
                  (terms (lg:offer-digest ledger offer dep address deadline min max)) (sig (secp256k1-fast.schnorr:schnorr-sign o terms zero))
                  (digest (lg:signed-offer-cosign-digest terms (up:compressed-pubkey o) sig mlh)))
             (w:json (w:json-object "name" name "ledger_id" ledger "offer_id" (u:bytes->hex offer) "operator_id" (u:bytes->hex (up:compressed-pubkey o)) "deposit_id" (u:bytes->hex dep)
                                    "funding_address" address "deadline_block" deadline "min_sats" min "max_sats" max
                                    "offer_digest" (u:bytes->hex terms) "operator_signature" (u:bytes->hex sig)
                                    "cosigner_pubkey" (u:bytes->hex (up:compressed-pubkey m)) "member_ledger_hash" (u:bytes->hex mlh)
                                    "cosign_digest" (u:bytes->hex digest) "cosign_signature" (u:bytes->hex (secp256k1-fast.schnorr:schnorr-sign m digest zero)))))))
    (with-open-file (s (vector-path "signed_offer.json") :direction :output :if-exists :supersede)
      (format s "{\"cases\": [~%~{  ~a~^,~%~}~%]}~%"
              (list (c "taproot" 101 111 "01" "0f" "d0" "bcrt1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9" 4990 1000 20000)
                    (c "p2wpkh on mainnet, an open range" 102 112 "02" "1f" "d1" "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq" 900000 1 2100000000000000)
                    (c "every integer at its widest byte" 103 113 "03" "2f" "d2" "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx" 16909060 72623859790382 72623859790383))))))
