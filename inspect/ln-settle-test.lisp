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
           (pay (bolt11 amount) (multiple-value-list (nd:wallet-pay-invoice w id dep bolt11 amount :height tip))))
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
          (let ((r (pay bolt11 4000000)))
            (check "a second lock for a payment in flight is refused" (and (not (first r)) (search "already being paid" (third r))) r))
          (check-equal "one lock, one amount locked" (list (bal) (locks)) (list (list start 4000000) 1))
          (ln:mock-ln-resolve hash :succeeded)
          (check-equal "once the payee settles, the poller fulfils it" (nd:settle-pending-payments a) (list hash))
          (check-equal "paid for once" (list (bal) (locks) (last-type)) (list (list (- start 4000000) 0) 0 :invoice-fulfill))
          ;; And after it: the same invoice again.
          (let ((r (pay bolt11 4000000)))
            (check "an invoice already paid is not locked for again" (and (not (first r)) (search "already paid" (third r))) r))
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
