;;;; inspect/ln-settle-test.lisp — DEP-10 §Operator-direct pay: a lock is released only on a
;;;; definitive failure of its payment from the Lightning node.  The reference refunded a payment
;;;; still in flight twice over (2026-12): on any error of its pay call, its own timeout included,
;;;; and on any lock past its timeout height.  The same scenarios here, on a whole node.

(in-package #:cl-deposits.test)

(with-gate ("lightning: a lock is released only on a definitive failure of its payment")
  (let* ((bus (bus:make-mock-bus)) (tip 1000) (hf (lambda () tip)) (mock-ln (ln:make-mock-ln))
         (a (nd:make-node :priv (tk 11111111111111111941) :bus bus :height-fn hf :ln mock-ln))
         (la (nd:open-ledger a :reserves-id "genesis:ln-settle" :reserves 100000000 :collateral 150000000))
         (id (nd:record-id-hex la))
         (w (nd:make-wallet :priv (tk 55555555555555555945) :bus bus)) (dep (nd:wallet-open-deposit w id))
         (w2 (nd:make-wallet :priv (tk 66666666666666666946) :bus bus)) (dep2 (nd:wallet-open-deposit w2 id))
         (nd::*pay-poll-rounds* 2))
    (nd:credit-onchain a la dep 50000000 :txid (u:sha256 (hx "a501")))
    (flet ((bal () (multiple-value-list (nd:wallet-balance w id dep)))
           (locks () (hash-table-count (lg:ledger-open-invoice-locks (nd:record-ledger la))))
           (last-type () (op:operation-type (op:decode-operation (up:update-message (first (nd:record-history la))))))
           (pay (bolt11 amount) (multiple-value-list (nd:wallet-pay-invoice w id dep bolt11 amount :height tip)))
           ;; Our wallet signs for an invoice once.  Another client may not: a lock signed anew, as the operator gets it.
           (pay-anew (bolt11 hash amount)
             (let ((o (list :type :invoice-lock :deposit-id dep :amount amount :payment-id hash :sequence-number 0
                            :nonce (incf (nd::wallet-nonce w)) :expiry (+ tip 144) :fee 0 :witness '())))
               (setf (getf o :witness) (cl-deposits.dep17:sign-operation o (nd::wallet-signer w id dep)))   ; the deposit's own key
               (multiple-value-bind (ok res err)
                   (nd:wallet-request w id "pay_invoice"
                                      (cl-deposits.wire:json-object "deposit_id" (u:bytes->hex dep) "invoice" bolt11 "payment_hash" (u:bytes->hex hash) "amount_msats" amount
                                                                    "operation" (u:base64-encode (op:encode-operation o))))
                 (list ok res err)))))
      (let ((start (first (bal))))
        ;; 1. The pay call gets no answer (the payee holds the HTLC and the call times out, or
        ;;    the socket drops) while the payment is out.
        (multiple-value-bind (bolt11 hash) (ln:mock-ln-external-invoice mock-ln 4000000)
          (ln:mock-ln-pay-error hash :dropped)
          (let ((r (pay bolt11 4000000)))
            (check "a pay call that got no answer is reported pending, not failed" (and (not (first r)) (search "pending" (third r))) r))
          (ln:mock-ln-hold hash)        ; the payment is out, held by its payee
          (check-equal "and its lock is held" (list (bal) (locks)) (list (list start 4000000) 1))
          (check-equal "the poller does not settle it" (nd:settle-pending-payments a) '())
          ;; 2. Any number of blocks later, still in flight: no height releases it.
          (incf tip 5000)
          (check-equal "5000 blocks on, the poller still does not settle it" (nd:settle-pending-payments a) '())
          (check-equal "the lock is held, whatever the height" (list (bal) (locks)) (list (list start 4000000) 1))
          ;; 3. The Lightning node cannot be asked.
          (let ((nd-ln (nd::node-ln a)))
            (setf (nd::node-ln a) (ln:make-clp-backend "127.0.0.1" 1))
            (check-equal "with the Lightning node unreachable nothing is settled" (nd:settle-pending-payments a) '())
            (check-equal "and the lock is held" (list (bal) (locks)) (list (list start 4000000) 1))
            (setf (nd::node-ln a) nd-ln))
          ;; A second request to pay the same invoice while the first is out.
          (ln:mock-ln-pay-error hash nil)
          (let ((r (pay-anew bolt11 hash 4000000)))
            (check "a second lock for a payment in flight is refused" (and (not (first r)) (search "already being paid" (third r))) r))
          (check "and our wallet does not sign one" (not (first (pay bolt11 4000000))))
          (check-equal "one lock, one amount locked" (list (bal) (locks)) (list (list start 4000000) 1))
          (ln:mock-ln-resolve hash :succeeded)
          (check-equal "once the payee settles, the poller fulfils it" (nd:settle-pending-payments a) (list hash))
          (check-equal "paid for once" (list (bal) (locks) (last-type)) (list (list (- start 4000000) 0) 0 :invoice-fulfill))
          ;; And after it: the same invoice again.
          (let ((r (pay-anew bolt11 hash 4000000)))
            (check "an invoice already paid is not locked for again" (and (not (first r)) (search "already paid" (third r))) r))
          (let ((r (pay bolt11 4000000)))
            (check "nor does our wallet ask for it" (and (not (first r)) (search "nothing sent: this is paid already" (third r))) r))
          (nd:settle-pending-payments a)
          (check-equal "no second debit for the one payment" (list (bal) (locks)) (list (list (- start 4000000) 0) 0))
          ;; Nothing is locked while the Lightning node cannot be asked.
          (let ((nd-ln (nd::node-ln a)))
            (setf (nd::node-ln a) (ln:make-clp-backend "127.0.0.1" 1))
            (multiple-value-bind (b2 h2) (ln:mock-ln-external-invoice mock-ln 1000000)
              (declare (ignore h2))
              (let ((r (pay b2 1000000)))
                (check "with the Lightning node unreachable a payment is refused" (and (not (first r)) (search "unavailable" (third r))) r)))
            (check-equal "before anything is locked" (list (bal) (locks)) (list (list (- start 4000000) 0) 0))
            (setf (nd::node-ln a) nd-ln)))
        ;; 4. A definitive failure releases.
        (multiple-value-bind (bolt11 hash) (ln:mock-ln-external-invoice mock-ln 3000000)
          (ln:mock-ln-pay-error hash :dropped)
          (pay bolt11 3000000) (ln:mock-ln-hold hash)
          (check-equal "a second payment is locked" (second (bal)) 3000000)
          (ln:mock-ln-resolve hash :failed)
          (check-equal "a failure on the Lightning node's record releases it" (nd:settle-pending-payments a) (list hash))
          (check-equal "released" (list (second (bal)) (locks) (last-type)) (list 0 0 :invoice-fail)))
        ;; 5. Refused before anything was sent: released at once.
        (multiple-value-bind (bolt11 hash) (ln:mock-ln-external-invoice mock-ln 2000000)
          (ln:mock-ln-pay-error hash :refused)
          (let ((r (pay bolt11 2000000)))
            (check "a payment the Lightning node refused to send is reported failed" (and (not (first r)) (search "failed" (third r))) r))
          (check-equal "and released" (list (second (bal)) (locks)) (list 0 0)))
        ;; 5a. Refused, yet on the Lightning node's record as in flight (it answered an error
        ;;     after the HTLC went out): not released.
        (multiple-value-bind (bolt11 hash) (ln:mock-ln-external-invoice mock-ln 2000000)
          (ln:mock-ln-pay-error hash :refused-sent)
          (let ((r (pay bolt11 2000000)))
            (check "refused but on record as in flight: reported pending" (and (not (first r)) (search "pending" (third r))) r))
          (check-equal "and its lock is held" (list (second (bal)) (locks)) (list 2000000 1))
          (ln:mock-ln-resolve hash :failed)
          (nd:settle-pending-payments a)
          (check-equal "released once it has failed" (list (second (bal)) (locks)) (list 0 0)))
        ;; 6. An invoice of our own, for another deposit of this ledger.  cl settles nothing
        ;;    between deposits on the ledger alone: the payment goes to the Lightning node like
        ;;    any other, and whatever it says decides.  Never a debit without the credit.
        (let* ((inv (nd:wallet-make-invoice w2 id dep2 1000000))
               (before (first (bal)))
               (r (pay (if (consp inv) (first inv) inv) 1000000)))
          (nd:settle-pending-payments a) (nd:credit-paid-invoices a)
          (let ((paid (- before (first (bal)))) (got (first (multiple-value-list (nd:wallet-balance w2 id dep2)))))
            ;; (A failed lock costs its fee, a few msat: not the payment.)
            (check "a payment to our own invoice debits the payer only if the payee is credited"
                   (or (and (< paid 1000) (zerop got)) (and (>= paid 1000000) (= got 1000000))) (list r paid got (bal)))))))))

;;; Inbound: an invoice we issued is credited when the Lightning node's record of the invoice
;;; says the amount arrived, once, and is not forgotten: paid and uncredited convicts (DEP-06).
;;; The reference read its node's payments list, which on LND and CLN holds only what the node
;;; itself paid.  cl asks for the invoice; but it kept its invoices in memory only, so a restart
;;; lost every one of them (2026-12).
(with-gate ("lightning: a paid invoice is credited once, and an invoice outlives a restart")
  (let* ((dir (uiop:ensure-directory-pathname (format nil "/tmp/cld-ln-invoices-~a/" (scratch-id))))
         (bus (bus:make-mock-bus)) (tip 1000) (hf (lambda () tip)) (mock-ln (ln:make-mock-ln))
         (priv (tk 11111111111111111951))
         (mk (lambda () (nd:make-node :priv priv :bus bus :height-fn hf :ln mock-ln :data-dir dir)))
         (a (funcall mk))
         (la (nd:open-ledger a :reserves-id "genesis:ln-invoices" :reserves 100000000 :collateral 150000000))
         (id (nd:record-id-hex la))
         (w (nd:make-wallet :priv (tk 55555555555555555955) :bus bus)) (dep (nd:wallet-open-deposit w id)))
    (unwind-protect
         (flet ((bal (n) (lg:deposit-balance (lg:find-deposit (nd:record-ledger (nd::find-record n id)) dep)))
                (hash-of (inv) (second inv)))
           (let ((one (multiple-value-list (nd:wallet-make-invoice w id dep 4000000)))
                 (short (multiple-value-list (nd:wallet-make-invoice w id dep 3000000)))
                 (later (multiple-value-list (nd:wallet-make-invoice w id dep 2000000))))
             (check-equal "an unpaid invoice credits nothing" (list (nd:credit-paid-invoices a) (bal a)) '(() 0))
             (ln:mock-ln-settle mock-ln (hash-of one))
             (ln:mock-ln-settle mock-ln (hash-of short) 2999999)
             (check-equal "a paid invoice is credited" (list (nd:credit-paid-invoices a) (bal a)) (list (list (hash-of one)) 4000000))
             (check-equal "once" (list (nd:credit-paid-invoices a) (bal a)) '(() 4000000))
             (check "an invoice paid short is not credited, and is kept" (gethash (hash-of short) (nd:node-invoices a)))
             ;; The Lightning node cannot be asked: nothing is credited, nothing is dropped.
             (let ((real (nd::node-ln a)))
               (setf (nd::node-ln a) (ln:make-clp-backend "127.0.0.1" 1))
               (check-equal "an unreachable Lightning node credits nothing" (nd:credit-paid-invoices a) '())
               (check "and drops no invoice" (gethash (hash-of later) (nd:node-invoices a)))
               (setf (nd::node-ln a) real))
             ;; Long expired, and the Lightning node says nothing was paid to it: dropped.  Never
             ;; while it cannot be asked.
             (let* ((old (multiple-value-list (nd:wallet-make-invoice w id dep 1000000)))
                    (inv (gethash (hash-of old) (nd:node-invoices a))) (real (nd::node-ln a)))
               (setf (getf inv :created) (- (get-universal-time) 7200) (gethash (hash-of old) (nd:node-invoices a)) inv)
               (setf (nd::node-ln a) (ln:make-clp-backend "127.0.0.1" 1))
               (nd:credit-paid-invoices a)
               (check "an expired invoice is not dropped while the Lightning node cannot be asked" (gethash (hash-of old) (nd:node-invoices a)))
               (setf (nd::node-ln a) real)
               (nd:credit-paid-invoices a)
               (check "an invoice long expired and unpaid is dropped" (not (gethash (hash-of old) (nd:node-invoices a))))
               (check "one not yet expired is kept" (gethash (hash-of later) (nd:node-invoices a))))
             ;; Restart.  The invoice still outstanding is paid while we are down.
             (ln:mock-ln-settle mock-ln (hash-of later))
             (nd:stop-node a)
             (let ((b (funcall mk)))
               (nd:load-data-dir b)
               (check "the restarted operator still holds its outstanding invoices"
                      (and (gethash (hash-of later) (nd:node-invoices b)) (gethash (hash-of short) (nd:node-invoices b))))
               (check "and not the one it had credited" (not (gethash (hash-of one) (nd:node-invoices b))))
               (check-equal "the payment that arrived meanwhile is credited"
                            (list (nd:credit-paid-invoices b) (bal b)) (list (list (hash-of later)) 6000000))
               (check-equal "once" (list (nd:credit-paid-invoices b) (bal b)) '(() 6000000))
               (nd:stop-node b))))
      (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore))))
