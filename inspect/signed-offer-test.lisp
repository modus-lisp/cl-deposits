;;;; inspect/signed-offer-test.lisp — DEP-10 §Offers: an offer is the operator's when the operator signed
;;;; it.  Until 2026-12-16 the evidence showed only that a seated member had cosigned it, so one member
;;;; convicted an honest operator with an address somebody else had happened to pay, and was paid for it
;;;; out of the vault.  Whole nodes; the verdicts are inspect/vectors/offer_evidence.json.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defun spk-of (wallet id) "Where a confiscation pays WALLET's deposit on ledger ID: its key there." (lot:key-path-spk (up:x-only (cdr (nd::wallet-ledger-key wallet id)))))
(defun liar-of (w) (nd:make-wallet :priv (tk (gen-priv w 97)) :bus (w-bus w)))
(defun address-paid (w seed key sats)
  "KEY's address, paid SATS in the next block: (values address txid block)."
  (let ((address (cl-consensus.encoding:segwit-encode "bcrt" 1 (up:x-only (up:compressed-pubkey (tk key))))))
    (multiple-value-bind (txid block) (pay-offer w (w:json-object "funding_address" address) sats :seed seed) (values address txid block))))
(defun judged (n w proof) (nth-value 1 (nd::verify-proof-here n proof :history (reverse (nd:record-history (w-la w))))))

;; The attack, as a member runs it: every form of signature it can put on the offer, for a payment of its
;; own and for one between strangers.
(with-gate ("no member convicts its operator with an offer the operator did not make")
  (multiple-value-bind (w a ms la) (offer-world "unsigned")
    (let* ((liar (liar-of w)) (desc (nd::wallet-descriptor liar (w-id w))) (m (second ms)) (key (nd::node-priv m)) (proofs '()))

      ;; an offer the operator did make, whose signature the member then puts on another
      (let ((real (nd:wallet-make-offer liar (w-id w) 7000)))
        (loop for (whose seed payee) in '(("its own payment" "ee01" 4040) ("a payment between strangers" "ee02" 777777))
              do (multiple-value-bind (address txid block) (address-paid w seed payee 9000)
                   (loop for (what why offer)
                           in (list (list "unsigned" "did not sign" (made-up-offer w a key address :id seed :wallet liar))
                                    (list "signed by the member" "operator's signature" (made-up-offer w a key address :id seed :wallet liar :operator-key key))
                                    (list "under a signature of the operator's on another address" "operator's signature"
                                          (made-up-offer w a key address :id seed :wallet liar :operator-key (nd::node-priv a) :signed-address (w:jget real "funding_address")))
                                    (list "the operator's own offer, its address changed" "operator's signature"
                                          (let ((o (w:parse-json (w:json real)))) (setf (gethash "funding_address" o) address) o)))
                         do (push (list (format nil "~a, ~a" whose what) why offer txid block) proofs)))))
      (mine w 80)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
      (loop for (label why offer txid block) in proofs for p = (offer-proof w offer desc txid block 9000)
            do (check (format nil "~a: no evidence" label) (search why (or (judged m w p) "")) (judged m w p))
               (send-proof ms p))
      (check "no member disputes the honest operator" (notany (lambda (x) (fork-of-ours w x)) ms))
      (check "and none waits to" (every (lambda (x) (zerop (hash-table-count (nd::node-parked-proofs x)))) ms))
      (check "nor holds it a debt" (every (lambda (x) (null (gethash (w-id w) (nd::node-obligation-proofs x)))) ms))
      ;; the member enters on it all the same: its arm has no grounds, and no one confiscates
      (destructuring-bind (label why offer txid block) (find "a payment between strangers, unsigned" proofs :key #'first :test #'string=)
        (declare (ignore label why))
        (let ((lie (offer-proof w offer desc txid block 9000)))
        (nd::enter-dispute m (base m w) (lg:ledger-sequence (nd:record-ledger (base m w))) :reason "uncredited_onchain_payment" :fraud-proof-hash (fr:proof-hash lie) :fraud-proof lie))
        (let* ((judge (first ms)) (us (nd::ledger-updates-from-relays judge (w-id w))) (view (nd::dispute-view judge (w-id w) us)))
          (check-equal "a DisputeEnter that carries one has no grounds" (nd::arm-grounds view (w-id w) (nd:find-fork view (w-id w) (nd:node-pubkey m))) :ungrounded))
        (dolist (x ms) (ignore-errors (nd:drive-disputes x))) (mine w 30)
        (loop repeat 4 do (dolist (x ms) (ignore-errors (nd:drive-disputes x))) (mine w 1))
        (check "the vault is not spent" (notany (lambda (e) (some (lambda (o) (equalp (btx:txout-script o) (spk-of liar (w-id w)))) (btx:tx-outputs (first e))))
                                                (loop for e being the hash-values of (w-txs w) collect e)))
        (check "and the operator operates its ledger" (equalp (nd:node-pubkey a) (lg:ledger-operator-key (nd:record-ledger (base (first ms) w)))))))))

;; Beside a real debt: the member that disputes for cause adds a debt of its own to its fork.  The fold
;; reads the record (forks recorded before 2026-12-16 hold unsigned ones); nothing pays it.
(with-gate ("a record of an offer the operator did not sign adds nothing to a confiscation, nor to its residue")
  (multiple-value-bind (w a ms la) (offer-world "beside")
    (let* ((liar (liar-of w)) (desc (nd::wallet-descriptor liar (w-id w))) (m (second ms)) (owed (owe w 3000 "a1")) (small (owe w 300 "a2")) (lies '()))
      (loop for (seed sats) in '(("ee02" 9000) ("ee03" 310))
            do (multiple-value-bind (address txid block) (address-paid w seed 777777 sats)
                 (push (list (made-up-offer w a (nd::node-priv m) address :id seed :wallet liar) desc txid block sats) lies)))
      (mine w 80)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
      (let ((proofs (mapcar (lambda (o) (apply #'offer-proof w o)) (list owed small))) (lies (mapcar (lambda (o) (apply #'offer-proof w o)) lies)))
        (dolist (p lies) (push (w:json (fr:proof->json p)) (gethash (w-id w) (nd::node-obligation-proofs m))))
        (let ((*chain-read* nil)) (dolist (p proofs) (nd::broadcast-fraud (first ms) p)))
        (dolist (p proofs) (dolist (x ms) (nd::dispatch-fraud x p)))
        (dolist (x ms) (nd:drive-disputes x)) (mine w 1)
        (check-equal "every member records the two debts, the liar its own two as well"
                     (mapcar (lambda (x) (length (nd::record-updates-of (fork-of-ours w x) :obligation-record))) ms) '(2 4 2))
        (setf *height* (max *height* (1+ (nd:dispute-arm-closes (first ms) (base (first ms) w)))))
        (let* ((win (second-winner w ms)) (fork (and win (or (winner-fork w win) (fork-of-ours w win))))
               (conf (and fork (first (gethash (lg:ledger-confiscation-txid (nd:record-ledger fork)) (w-txs w))))))
          (check "the ledger is confiscated" conf)
          (flet ((paid (wallet) (loop for o in (btx:tx-outputs conf) when (equalp (btx:txout-script o) (spk-of wallet (w-id w))) sum (btx:txout-value o))))
            (check-equal "the depositor is paid, the liar nothing" (list (paid (w-wallet w)) (paid liar)) '(2914 0)))
          (check-equal "and of the residue the winner owes the real payment alone"
                       (mapcar (lambda (i) (getf i :msats)) (nd::residue-owed win fork (nd::record-latest fork :dispute-acquire) conf)) '(300000)))))))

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

;; Whoever has a copy of the ledger may answer a request to cosign, a member it had before among them.
(with-gate ("an operator takes an offer's cosignature from a member alone")
  (multiple-value-bind (w a ms la) (offer-world "former")
    (declare (ignore ms la))
    (let ((former (tk 606060606060606060)) (nd:*cosign-timeout* 2) (first-of-all 0))
      (sb-int:encapsulate 'nd::handle-cosign-offer 'former
                          (lambda (f node event params)
                            (multiple-value-bind (terms signature) (nd::offer-terms-digest (w-id w) params (nd:node-pubkey a))
                              (incf first-of-all)
                              (nd::respond node event t :result (w:json-object "cosigner_pubkey" (u:bytes->hex (up:compressed-pubkey former)) "member_ledger_hash_hex" (u:bytes->hex (u:sha256 (hx "02")))
                                                                               "signature_hex" (u:bytes->hex (secp:schnorr-sign former (lg:signed-offer-cosign-digest terms (nd:node-pubkey a) signature (u:sha256 (hx "02")))
                                                                                                                                (nd::random-aux))))))
                            (funcall f node event params)))
      (unwind-protect (check "the wallet gets one it takes" (handler-case (nd:wallet-make-offer (w-wallet w) (w-id w) 1000) (nd:node-error (e) (format t "~a~%" e) nil)))
        (sb-int:unencapsulate 'nd::handle-cosign-offer 'former))
      (check "though another answered first" (plusp first-of-all)))))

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

;; Decision 35: past the quorum's term no credit of a payment to an offer can be cosigned, so no member vouches for one.
(with-gate ("no member cosigns an offer at or past the quorum's term (DEP-10)")
  (multiple-value-bind (w a ms la) (offer-world "late")
    (declare (ignore a ms))
    (let ((end (lg:ledger-quorum-expiry (nd:record-ledger la)))
          (ask (lambda () (handler-case (nd:wallet-make-offer (w-wallet w) (w-id w) 3000) (nd:node-error (e) (princ-to-string e))))))
      (let ((*height* (1- end)))
        (check "the block before its end an offer is cosigned" (let ((o (funcall ask))) (and (hash-table-p o) (w:jget o "cosign_signature")))))
      (let ((*height* end))
        (let ((o (funcall ask))) (check "at its end none is" (and (stringp o) (search "cosigned" o)) o))))))

(report)
