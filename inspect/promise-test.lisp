;;;; inspect/promise-test.lisp — DEP-10 §Obligation Limits as operator policy.  make_offer and
;;;; make_invoice are anyone's to ask, and a promise holds room until it lapses: one free request
;;;; for all the room, open for years, stopped every deposit on the ledger (2026-12).  The shared
;;;; vector promise_policy.json (written by deposits-rust's promise_policy_tests.rs), and the
;;;; attack on whole nodes.

(in-package #:cl-deposits.test)

(with-gate ("promise policy: the shared promise_policy vector")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "promise_policy.json")))) (n 0))
    (check-equal "our defaults are the vector's"
                 (list nd::*max-offer-blocks* nd::*unbacked-promise-share-bps*)
                 (list (gethash "max_offer_blocks" v) (gethash "unbacked_share_bps" v)))
    (flet ((promise (p) (list (hx (gethash "deposit" p)) (gethash "amount" p) (and (gethash "owner" p) t))))
      (loop for c across (gethash "cases" v)
            for request = (promise (gethash "request" c))
            for balances = (gethash "balances" c)
            for want = (let ((r (gethash "refusal" c))) (and (stringp r) r))
            do (incf n)
               (check-equal (gethash "name" c)
                            (nd::promise-policy-refusal
                             :what (gethash "what" c) :reserves (gethash "reserves" c) :owed (gethash "owed" c)
                             :accepted (gethash "accepted" c) :open (map 'list #'promise (gethash "open" c))
                             :balance-of (lambda (id) (or (gethash (u:bytes->hex id) balances) 0))
                             :deposit (first request) :amount (second request) :owner (third request)
                             :blocks-valid (let ((b (gethash "blocks_valid" c))) (and (integerp b) b)))
                            want)))
    (check-equal "promise_policy: every case read" n 19)))

;;; The attack on whole nodes.  15 000 000 msat of room; the depositor holds 600 000.
(with-gate ("promise policy: a stranger's free request does not block a depositor")
  (let* ((bus (bus:make-mock-bus)) (tip 1000) (hf (lambda () tip)) (mock-ln (ln:make-mock-ln))
         (a (nd:make-node :priv (tk 11111111111111111931) :bus bus :height-fn hf :ln mock-ln))
         (b (nd:make-node :priv (tk 22222222222222222932) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333933) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444934) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:promise" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "9e01")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555935) :bus bus)) (dep (nd:wallet-open-deposit w id))
           (stranger (nd:make-wallet :priv (tk 66666666666666666936) :bus bus))
           (other (nd:make-wallet :priv (tk 77777777777777777937) :bus bus)))
      (nd:credit-onchain a la dep 600000 :txid (u:sha256 (hx "9e02")))
      (flet ((refused (text thunk)
               (handler-case (progn (funcall thunk) "it was given")
                 (nd:node-error (e) (if (search text (princ-to-string e)) nil (princ-to-string e))))))
        ;; The attack as it was: all the room, for two years, for nothing.
        (check-equal "a stranger's offer for all the room, open for 100000 blocks, is refused for its lifetime"
                     (refused "open for 100000 blocks, the most is 1008"
                              (lambda () (nd:wallet-make-offer stranger id 15000 :min-sats 1 :blocks-valid 100000)))
                     nil)
        (check-equal "asked again for a day, it is refused for its size (all but the 1000 sats of slack no promise may take)"
                     (refused "do not hold as much" (lambda () (nd:wallet-make-offer stranger id 14000 :min-sats 1 :blocks-valid 144)))
                     nil)
        (check "a stranger is given half the room" (nd:wallet-make-offer stranger id 7500 :min-sats 1 :blocks-valid 144))
        (check-equal "and a second key gets nothing more"
                     (refused "do not hold as much" (lambda () (nd:wallet-make-offer other id 2 :min-sats 1 :blocks-valid 144)))
                     nil)
        (check-equal "nor does naming the depositor's deposit"
                     (refused "do not hold as much"
                              (lambda () (nd:wallet-make-invoice other id dep 1000 :operator-pubkey (nd:node-pubkey a))))
                     nil)
        ;; The depositor is not blocked: its own key is given what its balance backs.
        (check "the depositor is given an invoice for its balance's worth"
               (nd:wallet-make-invoice w id dep 600000 :operator-pubkey (nd:node-pubkey a)))
        (check-equal "past it, it stands with the strangers"
                     (refused "do not hold as much" (lambda () (nd:wallet-make-invoice w id dep 1 :operator-pubkey (nd:node-pubkey a))))
                     nil)
        (check-equal "what is promised is what was given" (nd::promised-msats a la) 8100000)
        ;; The operator's own credit leaves promised room alone.
        (check-signals "the operator's own credit does not take promised room" nd:node-error
          (nd::check-direct-credit-room a la 5900001))
        (check "and may take the rest" (null (nd::check-direct-credit-room a la 5900000)))
        ;; Only the deadline ends an offer: one we hold completed still holds its room.
        (let ((offer (loop for o being the hash-values of (nd::record-offers la) return o)))
          (setf (getf (gethash (getf offer :offer-id) (nd::record-offers la)) :status) :completed)
          (check-equal "an offer held completed holds its room until its deadline" (nd::promised-msats a la) 8100000)
          (setf tip (+ 1000 144 6))
          (check "at its deadline and six blocks it still does" (>= (nd::promised-msats a la) 7500000))
          (setf tip (+ 1000 144 7))
          (check-equal "and then no longer" (reduce #'+ (remove-if-not (lambda (p) (equalp (first p) (getf offer :deposit-id)))
                                                                       (nd::open-promises a la))
                                                    :key #'second)
                       0))
        ;; What the policy leaves open: the unbacked half can be taken again, for nothing.
        (check "the stranger may then ask again" (nd:wallet-make-offer stranger id 7000 :min-sats 1 :blocks-valid 144))))))

(report)
