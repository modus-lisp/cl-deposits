;;;; inspect/signed-offer-test.lisp — DEP-10 §Offers: an offer is the operator's when the operator signed
;;;; it.  Until 2026-12-16 the evidence showed only that a seated member had cosigned it, so one member
;;;; convicted an honest operator with an address somebody else had happened to pay, and was paid for it
;;;; out of the vault.  Whole nodes; the verdicts are inspect/vectors/offer_evidence.json.
(in-package #:cl-deposits.test)
(load (merge-pathnames "offer-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defun spk-of (wallet) (nd::p2tr-spk (up:x-only (nd:wallet-pubkey wallet)) (u:octets)))
(defun liar-of (w) (nd:make-wallet :priv (tk (gen-priv w 97)) :bus (w-bus w)))
(defun address-paid (w seed key sats)
  "KEY's address, paid SATS in the next block: (values address txid block)."
  (let ((address (cl-consensus.encoding:segwit-encode "bcrt" 1 (up:x-only (up:compressed-pubkey (tk key))))))
    (multiple-value-bind (txid block) (pay-offer w (w:json-object "funding_address" address) sats :seed seed) (values address txid block))))
(defun judged (n w proof) (nth-value 1 (nd::verify-proof-here n proof :history (reverse (nd:record-history (w-la w))))))

;; What a wallet is sent.
(with-gate ("a wallet pays no offer its operator did not sign")
  (multiple-value-bind (w a ms la) (offer-world "wallets")
    (declare (ignore ms la))
    (let ((wallet (w-wallet w)) (nd:*cosign-timeout* 2))
      (flet ((answer (how) (setf (getf (nd::node-adversary a) :offer-signature) how)
                     (handler-case (progn (nd:wallet-make-offer wallet (w-id w) 1000) :taken) (nd:node-error (e) (princ-to-string e)))))
        (check "unsigned: no member cosigns it" (search "no member cosigned" (answer :none)) (answer :none))
        (check "badly signed: the same" (search "no member cosigned" (answer :bad)) (answer :bad))
        ;; with a member that cosigns whatever it is asked
        (sb-int:encapsulate 'nd::offer-terms-digest 'blind
                            (lambda (f id offer op)
                              (declare (ignorable f op))
                              (values (lg:offer-digest id (u:hex->bytes (w:jget offer "offer_id")) (u:hex->bytes (w:jget offer "deposit_id")) (w:jget offer "funding_address")
                                                       (w:jget offer "deadline_block") (w:jget offer "min_sats") (w:jget offer "max_sats"))
                                      (hx (or (w:jget offer "operator_signature") (make-string 128 :initial-element #\0))))))
        (let (bad)
          (unwind-protect (flet ((raw (how) (setf (getf (nd::node-adversary a) :offer-signature) how)
                                      (nth-value 1 (nd::wallet-request wallet (w-id w) "make_offer" (w:json-object "descriptor" (nd::wallet-descriptor wallet (w-id w)) "max_sats" 1000 "min_sats" 1 "blocks_valid" 144)
                                                                       :timeout 8))))
                            (setf bad (raw :bad)))
            (sb-int:unencapsulate 'nd::offer-terms-digest 'blind))
          (check "a colluding member cosigned the badly signed one" (w:jget bad "cosign_signature"))
          (check "the wallet does not take it" (handler-case (progn (nd::wallet-check-offer wallet (w-id w) bad) nil) (nd:node-error (e) (search "operator's signature" (princ-to-string e)))))
          (let ((unsigned (w:parse-json (w:json bad))))
            (remhash "operator_signature" unsigned)
            (check "nor an unsigned one" (handler-case (progn (nd::wallet-check-offer wallet (w-id w) unsigned) nil) (nd:node-error (e) (search "operator_signature" (princ-to-string e))))))))
      (setf (getf (nd::node-adversary a) :offer-signature) nil)
      (check "an honest operator's it takes" (w:jget (nd:wallet-make-offer wallet (w-id w) 1000) "operator_signature")))))

;; The operator's signature leaves it with the request to cosign.  Whoever it seats can cosign that offer
;; later, answered or not, so the operator keeps the offer from the moment it signs.
(with-gate ("an offer no member answered for is still the operator's, and credited")
  (multiple-value-bind (w a ms la) (offer-world "unanswered" :dirs t)
    (declare (ignore la))
    (let* ((wallet (w-wallet w)) (asked '()) (dep (op:deposit-id (nd::wallet-descriptor wallet (w-id w)))) (nd:*cosign-timeout* 2))
      (sb-int:encapsulate 'nd::handle-cosign-offer 'mute (lambda (f node event params) (declare (ignore f node event)) (push params asked) nil))
      (unwind-protect (check "nobody cosigns" (handler-case (progn (nd:wallet-make-offer wallet (w-id w) 4000) nil) (nd:node-error (e) (search "no member cosigned" (princ-to-string e)))))
        (sb-int:unencapsulate 'nd::handle-cosign-offer 'mute))
      (check "the members saw it signed" (and asked (w:jget (first asked) "operator_signature")))
      (let* ((a (w-restart w a (gen-priv w 0))) (offer (w:parse-json (w:json (first asked)))) (m (first ms)) (mlh (u:sha256 (hx "02"))))
        ;; one of them cosigns it after all
        (multiple-value-bind (terms signature) (nd::offer-terms-digest (w-id w) offer (nd:node-pubkey a))
          (setf (gethash "cosigner_pubkey" offer) (nd:node-pubkey-hex m) (gethash "cosigner_ledger_hash" offer) (u:bytes->hex mlh)
                (gethash "cosign_signature" offer) (u:bytes->hex (secp:schnorr-sign (nd::node-priv m) (lg:signed-offer-cosign-digest terms (nd:node-pubkey a) signature mlh) (nd::random-aux)))))
        (check "a wallet takes it" (eq t (nd::wallet-check-offer wallet (w-id w) offer)))
        (check "the operator, restarted, holds it, with its signature"
               (getf (gethash (u:hex->bytes (w:jget offer "offer_id")) (nd::record-offers (base a w))) :signature))
        (multiple-value-bind (txid block) (pay-offer w offer 3000 :seed "b1")
          (loop repeat 85 do (nd::drive-offer-watch a) (mine w 1))
          (check-equal "and credits what it was paid" (lg:deposit-balance (lg:find-deposit (nd:record-ledger (base a w)) dep)) 3000000)
          (setf (w-la w) (base a w))
          (check "so the payment convicts nobody" (search "credited" (judged m w (offer-proof w offer (nd::wallet-descriptor wallet (w-id w)) txid block 3000)))))))))

;; Offers made before 2026-12-16 and open at the upgrade: stored with no signature, cosigned by a member
;; under the old digest.  The operator still credits what they are paid; if it does not, they prove nothing.
(with-gate ("an unsigned offer open at the upgrade is credited, and convicts nobody")
  (multiple-value-bind (w a ms la) (offer-world "upgrade" :dirs t)
    (declare (ignore la))
    (let* ((wallet (w-wallet w)) (desc (nd::wallet-descriptor wallet (w-id w))) (dep (op:deposit-id desc)) (m (first ms))
           (real (nd:wallet-make-offer wallet (w-id w) 4000)) (rec (base a w)) (file (nd::offers-file a rec))
           (old (made-up-offer w a (nd::node-priv m) (w:jget real "funding_address") :deadline (w:jget real "deadline_block"))))
      ;; the store as the old build wrote it
      (let ((stored (with-open-file (in file) (read in))))
        (with-open-file (out file :direction :output :if-exists :supersede)
          (prin1 (loop for o in stored collect (loop for (k v) on o by #'cddr
                                                     unless (eq k :signature) append (list k (if (eq k :offer-id) (w:jget old "offer_id") v))))
                 out)))
      (let* ((a (w-restart w a (gen-priv w 0))) (held (gethash (u:hex->bytes (w:jget old "offer_id")) (nd::record-offers (base a w)))))
        (check "the operator still holds it, unsigned" (and held (null (getf held :signature)) (eq (getf held :status) :pending)))
        (check "a wallet that asks again takes no such offer" (handler-case (progn (nd::wallet-check-offer wallet (w-id w) old) nil) (nd:node-error (e) (search "operator_signature" (princ-to-string e)))))
        (multiple-value-bind (txid block) (pay-offer w old 3000 :seed "b2")
          (mine w 80)
          (setf (w-la w) (base a w))
          (nd:credit-onchain a (w-la w) dep 1000 :txid (u:sha256 (hx "f1")))
          (check "left uncredited, it is evidence of nothing" (search "did not sign" (judged m w (offer-proof w old desc txid block 3000))))
          (loop repeat 8 do (nd::drive-offer-watch a) (mine w 1))
          (check-equal "and the operator credits it" (lg:deposit-balance (lg:find-deposit (nd:record-ledger (base a w)) dep)) 3001000))))))

(report)
