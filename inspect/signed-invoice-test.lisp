;;;; inspect/signed-invoice-test.lisp — DEP-06 §Uncredited Lightning payments, DEP-10 §Offline receive.
;;;; Until 2026-12-16 a Lightning proof showed only that a seated member had cosigned an invoice and that
;;;; somebody knew its preimage, and nothing said when: one member convicted an honest operator with an
;;;; invoice it never made, and whoever had paid one it did make and credit, by citing an update from
;;;; before the credit.  Whole nodes; the verdicts are inspect/vectors/offer_evidence.json.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

;; The mock, whose preimages a test may see: what the payer of an invoice learns.
(defstruct (open-ln (:include ln::mock-ln)) (preimages (make-hash-table :test #'equalp)))
(defmethod ln:ln-make-invoice ((b open-ln) amount description)
  (declare (ignore description))
  (let* ((preimage (nd::random-aux)) (hash (u:sha256 preimage)))
    (setf (gethash hash (open-ln-preimages b)) preimage (gethash hash (ln::mock-ln-invoices b)) amount)
    (values (format nil "lnmock1~a~a" amount (u:bytes->hex hash)) hash)))

(defun invoice-world (name)
  "(values world operator members record lightning), the operator with a Lightning node."
  (multiple-value-bind (w a ms la) (offer-world name)
    (let ((b (make-open-ln))) (setf (nd:node-ln a) b) (values w a ms la b))))

(defun invoice-proof (w invoice preimage &optional (update (first (nd:record-history (w-la w)))))
  "The evidence that W's operator had not credited INVOICE, a make_invoice answer, by its UPDATE."
  (list :type :uncredited-lightning-payment :accused (w:jget invoice "operator_pubkey") :ledger-id (w-id w)
        :evidence (append (list :invoice (w:jget invoice "invoice") :payment-hash (w:jget invoice "payment_hash") :deposit-id (hx (w:jget invoice "deposit_id"))
                                :amount-msat (w:jget invoice "amount_msat") :cosigner-pubkey (w:jget invoice "cosigner_pubkey") :cosigner-ledger-hash (w:jget invoice "cosigner_ledger_hash")
                                :cosign-signature (w:jget invoice "cosign_signature") :preimage (u:bytes->hex preimage) :proof-sequence (up:update-seq update))
                          (and (w:jget invoice "operator_signature") (list :operator-signature (w:jget invoice "operator_signature"))))))
(defun cited (proof update)
  "PROOF, citing UPDATE: the same hash, which holds no sequence."
  (let ((p (copy-list proof))) (setf (getf p :evidence) (copy-list (getf p :evidence)) (getf (getf p :evidence) :proof-sequence) (up:update-seq update)) p))

(defun embed-proof (a la proof)
  "What any depositor can have the operator sign: the hash of PROOF, in a transfer or a delivery."
  (nd::append-operation a la (list :type :delivery-embed :request-hash (fr:proof-hash proof) :target-ledger-id (hx (nd:record-id-hex la)) :target-operator (nd:node-pubkey a))))
(defun latest (la) (first (nd:record-history la)))
(defun judged (n w proof) (nth-value 1 (nd::verify-proof-here n proof :history (reverse (nd:record-history (w-la w))))))
(defun made-up-invoice (w a signer preimage &key operator-key (amount 9000000))
  "An invoice in A's name that A never made, SIGNER's cosignature on it; OPERATOR-KEY, if any, signs in A's place."
  (let* ((zero (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)) (hash (u:sha256 preimage)) (dep (w-dep w)) (mlh (u:sha256 (hx "02")))
         (terms (ln:invoice-digest (w-id w) hash dep amount)) (key (w:even-y-privkey signer)) (sig (and operator-key (secp:schnorr-sign operator-key terms zero)))
         (digest (if sig (ln:invoice-cosign-digest terms (nd:node-pubkey a) sig mlh)
                     ;; the statement a member signed before operators signed
                     (ln::tagged-hash "deposits/invoice_cosign" (u:ascii->bytes (w-id w)) hash dep (u:int->le amount 8) mlh)))
         (o (w:json-object "invoice" "lnmock1" "payment_hash" (u:bytes->hex hash) "deposit_id" (u:bytes->hex dep) "amount_msat" amount "operator_pubkey" (nd:node-pubkey-hex a)
                           "cosigner_pubkey" (u:bytes->hex (up:compressed-pubkey key)) "cosigner_ledger_hash" (u:bytes->hex mlh)
                           "cosign_signature" (u:bytes->hex (secp:schnorr-sign key digest zero)))))
    (when sig (setf (gethash "operator_signature" o) (u:bytes->hex sig)))
    o))

(defun grounds-of (w m judge proof)
  "What JUDGE makes of a DisputeEnter of M's on PROOF, M having entered whatever its own rules say."
  (nd::enter-dispute m (base m w) (lg:ledger-sequence (nd:record-ledger (base m w))) :reason "uncredited_lightning_payment" :fraud-proof-hash (fr:proof-hash proof) :fraud-proof proof)
  (let* ((us (nd::ledger-updates-from-relays judge (w-id w))) (view (nd::dispute-view judge (w-id w) us)))
    (nd::arm-grounds view (w-id w) (nd:find-fork view (w-id w) (nd:node-pubkey m)))))

(with-gate ("no member convicts its operator with an invoice the operator did not make")
  (multiple-value-bind (w a ms la) (invoice-world "unsigned")
    (let* ((m (second ms)) (key (nd::node-priv m)) (proofs '()))
      ;; a preimage of the member's own, and one that a payment between two strangers gave it, are the same evidence
      (loop for (label why signer) in (list (list "unsigned" "did not sign" nil) (list "signed by the member" "signature on the invoice" key))
            for p = (invoice-proof w (made-up-invoice w a key (u:sha256 (hx "5e")) :operator-key signer) (u:sha256 (hx "5e")))
            do (embed-proof a la p) (push (list label why p) proofs))
      (mine w 80)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
      (loop for (label why p) in proofs for now = (cited p (latest la))
            do (check (format nil "~a: no evidence" label) (search why (or (judged m w now) "")) (judged m w now))
               (send-proof ms now))
      (check "no member disputes the honest operator" (notany (lambda (x) (fork-of-ours w x)) ms))
      (check "and none waits to" (every (lambda (x) (zerop (hash-table-count (nd::node-parked-proofs x)))) ms))
      (check-equal "a DisputeEnter that carries one has no grounds" (grounds-of w m (first ms) (cited (third (first proofs)) (latest la))) :ungrounded))))

(with-gate ("a payment the operator credited convicts nobody, whichever update is cited")
  (multiple-value-bind (w a ms la ln) (invoice-world "credited")
    (let* ((invoice (nth-value 2 (nd:wallet-make-invoice (w-wallet w) (w-id w) (w-dep w) 4000000))) (hash (hx (w:jget invoice "payment_hash")))
           (preimage (gethash hash (open-ln-preimages ln))) (before (latest la)))
      (mine w 80)
      (ln:mock-ln-settle ln hash)
      (check-equal "the operator credits it" (nd:credit-paid-invoices a) (list hash))
      ;; the payer cites the last update before the credit, and has its hash embedded now
      (let ((p (invoice-proof w invoice preimage before)))
        (send-proof ms p)
        (check "nothing dates the payment before that update" (search "nothing dates" (judged (first ms) w p)) (judged (first ms) w p))
        (embed-proof a la p) (mine w 80)
        (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
        (dolist (cites (list before (first (last (butlast (nd:record-history la) 3))) (latest la)))
          (send-proof ms (cited p cites)))
        (check "cited now, it is credited" (search "credited" (judged (first ms) w (cited p (latest la)))))
        (check "no member disputes the honest operator" (notany (lambda (x) (fork-of-ours w x)) ms))
        (check-equal "and a DisputeEnter that carries it has no grounds" (grounds-of w (second ms) (first ms) p) :ungrounded)))))

(with-gate ("an invoice paid and never credited convicts its operator, a window after the payment was known")
  (multiple-value-bind (w a ms la ln) (invoice-world "theft")
    (let* ((invoice (nth-value 2 (nd:wallet-make-invoice (w-wallet w) (w-id w) (w-dep w) 4000000)))
           (preimage (gethash (hx (w:jget invoice "payment_hash")) (open-ln-preimages ln))) (p (invoice-proof w invoice preimage)))
      (embed-proof a la p) (mine w 71)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
      (let ((early (cited p (latest la))))
        (send-proof ms early)
        (check "a block inside the window it is none" (search "fewer than 72" (judged (first ms) w early)) (judged (first ms) w early))
        (check "and nobody disputes" (notany (lambda (x) (fork-of-ours w x)) ms)))
      (mine w 1)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f2")))
      (let ((now (cited p (latest la))))
        (check-equal "at the window's end it is proven" (judged (first ms) w now) nil)
        (send-proof ms now)
        (check "every member disputes on it" (every (lambda (x) (fork-of-ours w x)) ms))
        (check-equal "for what it is" (op:field (nth-value 1 (nd::fork-op (fork-of-ours w (first ms)) :dispute-enter)) :reason) "uncredited_lightning_payment")
        ;; one judgement: the grounds are read by the function that let them enter
        (let* ((judge (first ms)) (view (nd::dispute-view judge (w-id w) (nd::ledger-updates-from-relays judge (w-id w)))))
          (check-equal "each with grounds" (mapcar (lambda (x) (nd::arm-grounds view (w-id w) (nd:find-fork view (w-id w) (nd:node-pubkey x)))) ms) '(:grounded :grounded :grounded)))
        (dolist (x ms) (nd:drive-disputes x)) (mine w 1)
        (setf *height* (max *height* (1+ (nd:dispute-arm-closes (first ms) (base (first ms) w)))))
        (let* ((win (second-winner w ms)) (fork (and win (or (winner-fork w win) (fork-of-ours w win)))))
          (check "the ledger is confiscated, and custody moves" (and fork (nd::fork-op fork :dispute-acquire)))
          (when fork
            ;; Open (docs/ADVERSARIAL.md): unlike an on-chain payment, this one is recorded nowhere as owed.
            (check-equal "the payment itself is owed by nobody" (nd::record-updates-of fork :obligation-record) '())))))))
;; Option A: who has no balance on the ledger has the hash in no update of it, and anchors it in Bitcoin.
(defun anchor-proofs (w proofs seed)
  "PROOFS with their anchor: one transaction for all, which anybody may send, in the block at the tip."
  (multiple-value-bind (root paths) (fr:anchor-tree (mapcar #'fr:proof-hash proofs))
    (let ((txid (u:sha256 (hx seed))))
      (setf (gethash txid (w-txs w)) (list (btx:make-tx :version 2 :locktime 0 :outputs (list (btx:make-txout :value 0 :script (fr:anchor-spk root)))) *height*))
      (loop for p in proofs for path in paths
            collect (let ((p (copy-list p)))
                      (setf (getf p :evidence) (append (getf p :evidence) (list :anchor-txid (u:bytes->hex txid) :anchor-vout 0 :anchor-block-hash (w-block *height*)
                                                                                :anchor-path (map 'vector #'u:bytes->hex path))))
                      p)))))

(with-gate ("a theft is proven without the operator's help: the proof's hash in a Bitcoin transaction")
  (multiple-value-bind (w a ms la ln) (invoice-world "anchored")
    (flet ((unpaid () (let ((invoice (nth-value 2 (nd:wallet-make-invoice (w-wallet w) (w-id w) (w-dep w) 1000000))))
                        (invoice-proof w invoice (gethash (hx (w:jget invoice "payment_hash")) (open-ln-preimages ln))))))
      (let ((proofs (list (unpaid) (unpaid) (unpaid))) (m (first ms)))
        (mine w 1)
        (let ((anchored (anchor-proofs w proofs "a0")))
          (mine w 71) (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
          (check "a block inside the window" (search "fewer than 72" (judged m w (cited (second anchored) (latest la)))))
          (mine w 1) (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f2")))
          (let ((now (mapcar (lambda (p) (cited p (latest la))) anchored)))
            (check "without the anchor nothing dates it" (search "nothing dates" (judged m w (cited (second proofs) (latest la)))))
            (check "each of the three is proven" (every (lambda (p) (null (judged m w p))) now))
            (let ((*chain-read* nil))
              (send-proof ms (second now))
              (check "no verdict while the chain is silent" (and (null (fork-of-ours w m)) (gethash (w-id w) (nd::node-parked-proofs m)))))
            ;; the anchor's block goes, and another holds the transaction
            (let* ((txid (hx (getf (getf (second now) :evidence) :anchor-txid))) (e (gethash txid (w-txs w))) (at (second e)))
              (setf (gethash at *forks*) "ee")
              (check "reorganised away, it is refused" (search "not in the verifier's chain" (judged m w (second now))) (judged m w (second now)))
              (let ((again (copy-tree (second now))))
                (setf (getf (getf again :evidence) :anchor-block-hash) (w-block at))
                (check "named in its new block, the same proof" (equalp (fr:proof-hash again) (fr:proof-hash (second now))))
                (check-equal "is proven" (judged m w again) nil)
                (send-proof ms again)
                (check "and every member disputes on it" (every (lambda (x) (fork-of-ours w x)) ms)))
              (remhash at *forks*))))))))

(report)
