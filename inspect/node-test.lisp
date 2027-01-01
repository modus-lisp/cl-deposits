;;;; inspect/node-test.lisp — four nodes and two wallets on one in-process bus:
;;;; quorum formation, QuorumBegin, deposits, a hash-locked transfer; every
;;;; published update re-verified with the same code that verified the fixture.

(in-package #:cl-deposits.test)

(defvar *height* 1000)


(with-gate ("nodes: quorum formation over the bus")
  (let* ((bus (bus:make-mock-bus))
         (hf (lambda () *height*))
         (mock-ln (ln:make-mock-ln))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf :ln mock-ln))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a" :reserves 15600000 :collateral 23400000))
         (lb (nd:open-ledger b :reserves-id "genesis:b")) (lc (nd:open-ledger c :reserves-id "genesis:c"))
         (ld (nd:open-ledger d :reserves-id "genesis:d")))
    ;; (with CLD_TEST_ODD_Y=1 a world's keys are as their points are, and this is not what is tested)
    (check "even-y protocol keys" (or w::*odd-y-keys* (every (lambda (n) (= 2 (aref (nd:node-pubkey n) 0))) (list a b c d))))
    (check-equal "genesis applied" (lg:ledger-sequence (nd:record-ledger la)) 0)
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m)))
    (check-equal "three QuorumAddMember on A" (lg:ledger-sequence (nd:record-ledger la)) 3)
    (check-equal "three staged members" (length (lg:ledger-next-quorum-members (nd:record-ledger la))) 3)
    (check "each member recorded QuorumJoin on its own ledger"
           (every (lambda (rec) (and (= 1 (lg:ledger-sequence (nd:record-ledger rec)))
                                     (= 1 (length (lg:ledger-joined-quorums (nd:record-ledger rec))))))
                  (list lb lc ld)))
    (check "members replicate A's ledger at the same tip"
           (every (lambda (n) (let ((r (nd:find-record n (nd:record-id-hex la))))
                                (and r (not (nd:record-owned-p r))
                                     (equalp (lg:ledger-chain-tip (nd:record-ledger r)) (lg:ledger-chain-tip (nd:record-ledger la))))))
                  (list b c d)))
    ;; QuorumBegin: cosigned by a majority of the STAGED set.
    (multiple-value-bind (qb reserves)
        (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d")) :funding-vout 0
                              :amount-msats 15600000 :collateral-msats 23400000)
      (check "QuorumBegin carries >= 2 of 3 staged cosignatures" (>= (length (up:update-cosignatures qb)) 2))
      (check "quorum_expiry does not exceed any member's commitment"
             (<= (rs::reserves-quorum-expiry reserves)
                 (reduce #'min (mapcar #'lg:member-membership-until (lg:ledger-quorum-members (nd:record-ledger la))))))
      (check "reserves address is signet taproot" (string= "tb1p" (subseq (rs:reserves-address reserves) 0 4)))
      (check-equal "ledger quorum active with 3 members"
                   (list (lg:ledger-quorum-state (nd:record-ledger la)) (length (lg:ledger-quorum-members (nd:record-ledger la))))
                   '(:active 3))
      (check-bytes "reserves commit to the pre-QuorumBegin chain hash" (rs:reserves-ledger-hash reserves) (up:update-prev-hash qb))
      (check-signals "a Q=2 QuorumBegin is refused by the fold" lg:ledger-error
        (lg:apply-operation (lg:make-ledger)
                            (list :type :quorum-begin :reserves-id "x" :spending-txid (u:sha256 (hx "01")) :new-outpoint-txid (u:sha256 (hx "01"))
                                  :new-outpoint-vout 0 :amount 1 :quorum-expiry 1 :ledger-hash (u:sha256 (hx "02"))
                                  :quorum-members (list (nd:node-pubkey b) (nd:node-pubkey c)) :collateral-amount 0))))
    ;; Deposits and a transfer.
    (let* ((w1 (nd:make-wallet :priv (tk 55555555555555555555) :bus bus))
           (w2 (nd:make-wallet :priv (tk 66666666666666666666) :bus bus))
           (id (nd:record-id-hex la))
           (d1 (nd:wallet-open-deposit w1 id)) (d2 (nd:wallet-open-deposit w2 id)))
      (check-equal "deposit ids derive from pk() descriptors"
                   (list d1 d2) (list (op:deposit-id (format nil "pk(~a)" (u:bytes->hex (cdr (nd::wallet-ledger-key w1 id)))))
                                      (op:deposit-id (format nil "pk(~a)" (u:bytes->hex (cdr (nd::wallet-ledger-key w2 id)))))))
      (nd:credit-onchain a la d1 100000 :txid (u:sha256 (hx "c0ffee")))
      (check-equal "balance after credit" (nd:wallet-balance w1 id d1) 100000)
      (multiple-value-bind (tid preimage) (nd:wallet-transfer w1 id d1 d2 40000 :height *height*)
        (check-equal "locked after TransferLock" (multiple-value-list (nd:wallet-balance w1 id d1)) '(100000 40082))
        (check "TransferComplete with the preimage" (nd:wallet-complete-transfer w1 id tid preimage))
        (check-equal "balances settle: 40000 moved, and the fee its schedule asks (2 msat and 20 bps: 82) left the payer"
                     (list (nd:wallet-balance w1 id d1) (nd:wallet-balance w2 id d2)) '(59918 40000)))
      ;; Lightning: an invoice, cosigned attestation, payment, InvoiceCredit.
      (multiple-value-bind (bolt11 hash res) (nd:wallet-make-invoice w2 id d2 25000 :operator-pubkey (nd:node-pubkey a))
        (check "invoice minted by the (mock) Lightning node" (string= "lnmock1" (subseq bolt11 0 7)))
        (check "attestation cosigned by a quorum member" (and (w:jget res "cosign_signature") t))
        (check-equal "nothing credited before payment" (nd:credit-paid-invoices a) '())
        ;; L2: an invoice paid short is not credited at the invoiced amount.
        (ln:mock-ln-settle mock-ln hash 1)
        (check-equal "an underpaid invoice is not credited" (nd:credit-paid-invoices a) '())
        (ln:mock-ln-settle mock-ln hash)
        (check-equal "payment settled -> one InvoiceCredit" (nd:credit-paid-invoices a) (list hash))
        (check-equal "w2 balance includes the credit" (nd:wallet-balance w2 id d2) 65000)
        (check "InvoiceCredit carries the bolt11-derived invoice id"
               (let ((o (op:decode-operation (up:update-message (first (nd:record-history la))))))
                 (and (eq (op:operation-type o) :invoice-credit)
                      (string= (op:field o :invoice-id) (format nil "bolt11:~a" (subseq bolt11 0 32))))))
        (check-signals "the same payment cannot be credited twice" lg:ledger-error
          (lg:apply-operation (nd:record-ledger la)
                              (list :type :invoice-credit :payment-hash hash :deposit-id d2 :amount 1 :invoice-id "x" :sequence-number 99)))
        (check-signals "an invoice beyond reserves is refused" nd:node-error
          (nd:wallet-make-invoice w2 id d2 (* 2 (lg:ledger-reserves-amount (nd:record-ledger la))))))
      ;; Rejections.
      (check-signals "transfer signed by the wrong wallet is refused" nd:node-error
        (nd:wallet-transfer w2 id d1 d2 1000 :height *height*))
      (check-signals "insufficient balance is refused" nd:node-error
        (nd:wallet-transfer w1 id d1 d2 999999 :height *height*))
      ;; A wallet takes a nonce no request of the deposit has (LOCK-ONCE); one signed with a nonce the ledger took:
      (let* ((took (find-if (lambda (o) (and (eq (op:operation-type o) :transfer-lock) (equalp (op:field o :source-deposit-id) d1)))
                            (mapcar (lambda (u) (op:decode-operation (up:update-message u))) (nd:record-history la))))
             (tn (u:sha256 (hx "dead")))
             (o (list :type :transfer-lock :transfer-nonce tn :source-deposit-id d1 :destination-deposit-id d2 :amount 1000 :fee 4
                      :completion-script (format nil "sha256(~a)" (u:bytes->hex (u:sha256 (hx "dead")))) :timeout-height (+ *height* 144)
                      :transfer-id (u:sha256 (u:cat tn d1 d2)) :nonce (op:field took :nonce) :expiry (+ *height* 144) :witness '())))
        (setf (getf o :witness) (d17:sign-operation o (nd::wallet-signer w1 id d1)))
        (check-signals "replayed nonce is refused" nd:node-error (nd::wallet-send-lock w1 id o)))
      ;; DEP-17 §duplicate delivery: one transfer_lock delivered twice is committed once, and both
      ;; deliveries get the original answer (the signet soak, 2026-10-21, answered the second
      ;; "nonce already accepted").
      (let* ((tn (u:sha256 (hx "d0d0"))) (tid (u:sha256 (u:cat tn d1 d2)))
             (o (list :type :transfer-lock :transfer-nonce tn :source-deposit-id d1 :destination-deposit-id d2
                      :amount 500 :fee 3 :completion-script (format nil "sha256(~a)" (u:bytes->hex (u:sha256 (hx "01"))))
                      :timeout-height (+ *height* 144) :transfer-id tid
                      :nonce 424242 :expiry (+ *height* 144) :witness '())))
        (setf (getf o :witness) (d17:sign-operation o (nd::wallet-signer w1 id d1)))
        (let* ((params (w:json-object "operation" (u:base64-encode (op:encode-operation o))))
               (before (lg:ledger-sequence (nd:record-ledger la))))
          (multiple-value-bind (ok1 r1) (nd:wallet-request w1 id "transfer_lock" params)
            (multiple-value-bind (ok2 r2 err2) (nd:wallet-request w1 id "transfer_lock" params)
              (check "the first delivery commits" ok1)
              (check "the second delivery is answered, not refused" ok2 err2)
              (check-equal "both answers name the same transfer"
                           (list (w:jget r1 "transfer_id") (w:jget r2 "transfer_id"))
                           (list (u:bytes->hex tid) (u:bytes->hex tid)))
              (check-equal "the lock is committed once" (lg:ledger-sequence (nd:record-ledger la)) (1+ before))))
          ;; A different operation on the same nonce is still refused.
          (let ((o2 (copy-list o)))
            (setf (getf o2 :amount) 501 (getf o2 :witness) '())
            (setf (getf o2 :witness) (d17:sign-operation o2 (nd::wallet-signer w1 id d1)))
            (multiple-value-bind (ok3 r3 err3)
                (nd:wallet-request w1 id "transfer_lock" (w:json-object "operation" (u:base64-encode (op:encode-operation o2))))
              (declare (ignore r3))
              (check "a different operation reusing the nonce is refused" (and (not ok3) (search "nonce replayed" err3)) err3)))
          ;; The same, judged before the first took the nonce and waiting for the append lock since:
          ;; the operator never signs it.
          (let* ((o3 (copy-list o)) (tn3 (u:sha256 (hx "d0d1"))) (seq (lg:ledger-sequence (nd:record-ledger la))))
            (setf (getf o3 :transfer-nonce) tn3 (getf o3 :transfer-id) (u:sha256 (u:cat tn3 d1 d2)) (getf o3 :witness) '())
            (setf (getf o3 :witness) (d17:sign-operation o3 (nd::wallet-signer w1 id d1)))
            (check "an operation whose nonce was taken while it waited is not appended"
                   (handler-case (progn (nd::append-operation a la o3) nil) (error (e) (search "NonceReplay" (princ-to-string e)))))
            (check-equal "and nothing was signed for it" (lg:ledger-sequence (nd:record-ledger la)) seq))))
      ;; Replicas agree, and everything published re-verifies from scratch.
      (check "all replicas at A's tip"
             (every (lambda (n) (equalp (lg:ledger-chain-tip (nd:record-ledger (nd:find-record n id)))
                                        (lg:ledger-chain-tip (nd:record-ledger la))))
                    (list b c d)))
      (let* ((events (bus:bus-fetch bus (cl-nostr.filter:make-filter :kinds (list w:+kind-update+) :tags (list (cons "d" (list (w:ledger-tag (u:hex->bytes id))))))))
             (updates (mapcar #'w:event->update events))
             (fresh (lg:make-ledger)) (members (mapcar #'lg:member-pubkey (lg:ledger-quorum-members (nd:record-ledger la)))))
        (check-equal "published updates cover the whole chain" (mapcar #'up:update-seq updates)
                     (loop for i to (lg:ledger-sequence (nd:record-ledger la)) collect i))
        (check "every Nostr event signature valid" (every #'cl-nostr.event:valid-event-p events))
        (check "every operator signature verifies" (every #'up:verify-operator-signature updates))
        (check "every post-QuorumBegin update has a member majority"
               (loop for u in updates
                     for o = (op:decode-operation (up:update-message u))
                     for after = nil then (or after (eq (op:operation-type (op:decode-operation (up:update-message (nth (1- (up:update-seq u)) updates)))) :quorum-begin))
                     always (or (not after) (up:verify-cosignatures u :quorum members :threshold 2))))
        (check "member_ledger_hash is each member's own tip content hash"
               (every (lambda (cs) (let ((n (find (up:cosig-pubkey cs) (list b c d) :key #'nd:node-pubkey :test #'equalp)))
                                    (equalp (up:cosig-member-ledger-hash cs)
                                            (up:content-hash (first (nd:record-history (nd:own-ledger n)))))))
                      (up:update-cosignatures (car (last updates)))))
        (dolist (u updates) (lg:apply-update fresh u))
        (check-bytes "fold of published updates reaches A's tip" (lg:ledger-chain-tip fresh) (lg:ledger-chain-tip (nd:record-ledger la)))
        (check-equal "obligations from the fold" (lg:total-obligations fresh) 124918))
      ;; Persistence round trip in the fixture format.
      (let* ((dir (scratch "cl-deposits-test-~a/" (scratch-id)))
             (path (progn (setf (nd::node-data-dir a) dir) (nd:save-record a la)
                          (merge-pathnames (format nil "ledger_~a.json" (subseq id 0 16)) dir)))
             (bus2 (bus:make-mock-bus))
             (a2 (nd:make-node :priv (tk 11111111111111111111) :bus bus2 :height-fn hf))
             (x (nd:make-node :priv (tk 77777777777777777777) :bus bus2 :height-fn hf))
             (ra (nd:load-record a2 path :owned-p t))
             (rx (nd:load-record x path)))
        (check-bytes "reloaded owner at the same tip" (lg:ledger-chain-tip (nd:record-ledger ra)) (lg:ledger-chain-tip (nd:record-ledger la)))
        (check-bytes "stranger validates the file as a replica" (lg:ledger-chain-tip (nd:record-ledger rx)) (lg:ledger-chain-tip (nd:record-ledger la)))
        (check-equal "reloaded owner continues the chain (needs cosigs; none reachable -> fails cleanly)"
                     (handler-case (progn (nd:credit-onchain a2 ra d1 1 :txid (u:sha256 (hx "01"))) :committed)
                       (nd:node-error () :refused))
                     :refused)))
    (format t "      A log: ~{~a~^ | ~}~%" (reverse (nd:node-log a)))
    (format t "      B log: ~{~a~^ | ~}~%" (reverse (nd:node-log b)))))


(with-gate ("messaging: delivery escalation (DEP-12) and couriers (DEP-13)")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (e (nd:make-node :priv (tk 99999999999999999999) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (kn (nd:make-node :priv (tk 77777777777777777777) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a3" :reserves 15600000 :collateral 23400000))
         (le (nd:open-ledger e :reserves-id "genesis:e3" :reserves 15600000 :collateral 23400000))
         (ida (nd:record-id-hex la)) (ide (nd:record-id-hex le)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (opnode (list a e))
      (let ((rec (if (eq opnode a) la le)))
        (dolist (m (list b c d)) (nd:add-member opnode rec (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
        (nd:begin-quorum opnode rec :funding-txid (u:sha256 (u:cat (hx "f00d") (nd:node-pubkey opnode))) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)))
    ;; Wallets: w1 on A, w2 on E; courier deposits on both, funded by the operators.
    (let* ((w1 (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666666666) :bus bus))
           (kwa (nd:make-wallet :priv (tk 77777777777777777777) :bus bus)) (kwe (nd:make-wallet :priv (tk 77777777777777777777) :bus bus))
           (d1 (nd:wallet-open-deposit w1 ida)) (d2 (nd:wallet-open-deposit w2 ide))
           (ka (nd:wallet-open-deposit kwa ida)) (ke (nd:wallet-open-deposit kwe ide)))
      (nd:credit-onchain a la d1 500000 :txid (u:sha256 (hx "01")))
      (nd:credit-onchain e le ke 800000 :txid (u:sha256 (hx "02")))
      ;; --- DEP-12: A ignores w1's transfer; w1 escalates through member b.
      (setf (nd:node-ignore-actions a) '("transfer_lock"))
      (let* ((sign-lock (lambda (amount)   ; w1's signed TransferLock from d1 to the courier's deposit on A
                          (let ((o (list :type :transfer-lock :transfer-nonce (u:sha256 (u:int->be amount 8)) :source-deposit-id d1
                                         :destination-deposit-id ka :amount amount :fee 0 :completion-script "sha256(00)"
                                         :timeout-height (+ *height* 400) :transfer-id (u:sha256 (u:cat (u:int->be amount 8) d1))
                                         :nonce (+ 7000 amount) :expiry (+ *height* 400) :witness '())))
                            (setf (getf o :witness) (d17:sign-operation o (nd::wallet-signer w1 ida d1)))
                            o)))
             (params (w:json-object "operation" (u:base64-encode (op:encode-operation (funcall sign-lock 100000)))))
             (h (nd:wallet-request-hash w1 ida "transfer_lock" params)))
        (multiple-value-bind (ok res err rh) (nd:wallet-request w1 ida "transfer_lock" params :timeout 1)
          (declare (ignore res))
          (check "operator silently ignored the request" (and (not ok) (string= err "timeout")))
          (check-bytes "request hash = sha256(content)" rh h))
        ;; What a request without an answer means for the money.
        (setf (nd:node-ignore-actions a) '("transfer_lock" "exit_request" "pay_invoice"))
        (let ((nd::*cosign-timeout* 1))
          (flet ((says (fn &rest parts)
                   (let ((why (handler-case (progn (funcall fn) "") (error (e) (princ-to-string e)))))
                     (and (search "timeout" why) (every (lambda (p) (search (princ-to-string p) why)) parts)))))
            (check "an exit without an answer may be paid, and says until when"
                   (says (lambda () (nd:wallet-exit w1 ida d1 1000 "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx" :height *height*))
                         "paid once" (+ *height* 144)))
            (check "a payment without one is not paid, and says how long it may be held"
                   (says (lambda () (nd:wallet-transfer w1 ida d1 ka 1000 :height *height* :fee 2 :timeout-blocks 50)) "pays nobody" 1002 (+ *height* 50)))
            (check "a lock for another's secret may be collected"
                   (says (lambda () (nd:wallet-lock-to w1 ida d1 ka 1000 (u:sha256 (hx "77")) :height *height*)) "for whoever has the secret" (+ *height* 144)))))
        (setf (nd:node-ignore-actions a) '("transfer_lock"))
        (let* ((lb (nd:own-ledger b))
               (reply (nd:wallet-escalate w1 (nd:record-id-hex lb) h ida (nd:node-pubkey-hex a)))
               (embed (first (nd:record-history lb))))
          (check-equal "member anchored a DeliveryEmbed on its ledger" (op:operation-type (op:decode-operation (up:update-message embed))) :delivery-embed)
          (check-equal "reply carries the embed sequence" (w:jget reply "sequence") (up:update-seq embed))
          ;; No causal link yet: b has not cosigned on A since the embed.
          (check-equal "no proof before the member cosigns again"
                       (nth-value 1 (fr:verify-censorship (w:json params) embed (reverse (nd:record-history lb)) (reverse (nd:record-history la))))
                       "no causal link: the member has not cosigned past the embed")
          ;; A keeps operating (b cosigns, carrying its post-embed ledger hash) and time passes.
          (setf (nd:node-ignore-actions a) '())
          (nd:credit-onchain a la d1 1 :txid (u:sha256 (hx "03")))
          (check-equal "deadline not reached yet"
                       (nth-value 1 (fr:verify-censorship (w:json params) embed (reverse (nd:record-history lb)) (reverse (nd:record-history la))))
                       "deadline not reached")
          ;; Time moves on for good: an operator never signs below a height it signed (DEP-02).
          (progn (incf *height* 100)
            (nd:credit-onchain a la d1 1 :txid (u:sha256 (hx "04")))
            (check "past the service deadline with no answer: censorship proven"
                   (fr:verify-censorship (w:json params) embed (reverse (nd:record-history lb)) (reverse (nd:record-history la))
                                         :processed-p (lambda (o) (eq (op:operation-type o) :transfer-lock))))
            (check "not censorship if the operator answered before the member's causal link"
                   (not (fr:verify-censorship (w:json params) embed (reverse (nd:record-history lb)) (reverse (nd:record-history la))
                                              :processed-p (lambda (o) (eq (op:operation-type o) :deposit-open)))))
            (check "not censorship if the operator answered"
                   (not (fr:verify-censorship (w:json params) embed (reverse (nd:record-history lb)) (reverse (nd:record-history la))
                                              :processed-p (lambda (o) (eq (op:operation-type o) :onchain-credit)))))
            ;; A double spend: w3 escalates a 400000 lock, then spends 150000 (of 500000)
            ;; through the operator before the deadline.  At the deadline the escalated
            ;; lock can no longer be served, so it is not censorship.
            (let* ((w3 (nd:make-wallet :priv (tk 88888888888888888888) :bus bus))
                   (d3 (nd:wallet-open-deposit w3 ida))
                   (o4 (list :type :transfer-lock :transfer-nonce (u:sha256 (hx "d4")) :source-deposit-id d3
                             :destination-deposit-id ka :amount 400000 :fee 0 :completion-script "sha256(00)"
                             :timeout-height (+ *height* 400) :transfer-id (u:sha256 (hx "d5"))
                             :nonce 9400 :expiry (+ *height* 400) :witness '())))
              (setf (getf o4 :witness) (d17:sign-operation o4 (nd::wallet-signer w3 ida d3)))
              (nd:credit-onchain a la d3 500000 :txid (u:sha256 (hx "d3")))
              (let* ((p4 (w:json-object "operation" (u:base64-encode (op:encode-operation o4))))
                     (h4 (nd:wallet-request-hash w3 ida "transfer_lock" p4)))
                (nd:wallet-escalate w3 (nd:record-id-hex lb) h4 ida (nd:node-pubkey-hex a))
                (let ((embed4 (first (nd:record-history lb))))
                  (nd:wallet-transfer w3 ida d3 ka 150000 :height *height*)
                  ;; Time moves on for good: an operator never signs below a height it signed (DEP-02).
                  (progn (incf *height* 100)
                    (nd:credit-onchain a la d3 1 :txid (u:sha256 (hx "d6")))
                    (multiple-value-bind (ok why)
                        (fr:verify-censorship (w:json p4) embed4 (reverse (nd:record-history lb)) (reverse (nd:record-history la))
                                              :processed-p (lambda (o) (declare (ignore o)) nil))
                      (check "a request the depositor double-spent before the deadline is not censorship"
                             (and (not ok) (search "not servable" why)) why))))))
            (check "a request with no operation proves nothing"
                   (not (fr:verify-censorship (w:json (w:json-object "operation" "AAAA")) embed (reverse (nd:record-history lb)) (reverse (nd:record-history la))))))))
      ;; --- DEP-13: w1 (ledger A) pays w2 (ledger E) through courier k.
      (let ((k (cr:make-courier kn)))
        (cr:courier-serve k ida ka kwa) (cr:courier-serve k ide ke kwe)
        (cr:advertise-courier k)
        (let ((ad (cr:courier-advertisement k)))
          (check-equal "advertisement lists both ledgers" (length (w:jget ad "ledgers")) 2)
          (check-equal "courier liquidity on E" (cr::courier-balance k ide) 800000))
        (check-equal "route fee = fee_out(A) + fee_in(E)" (cr:route-fee k ida ide 100000) (+ 100 300 100 100))
        ;; A courier names its own fee: past 5% (at least 10 sats) nothing is locked for it.
        (cr:courier-serve k ida ka kwa :fee-out-fixed 99000)
        (let ((before (multiple-value-list (nd:wallet-balance w1 ida d1))))
          (check "a courier that keeps nearly all of it gets nothing"
                 (handler-case (progn (cr:wallet-route w1 (nd:node-pubkey-hex kn) ida ide d1 d2 100000 :height *height*) nil)
                   (error (e) (search "nothing sent" (princ-to-string e)))))
          (check-equal "and nothing is locked" (multiple-value-list (nd:wallet-balance w1 ida d1)) before))
        ;; The same table the reference wallet is held to.
        (loop for case across (w:jget (w:parse-json (uiop:read-file-string "inspect/vectors/fee_limit.json")) "cases")
              for (pays cost most) = (mapcar (lambda (k) (w:jget case k)) '("payment_msats" "cost_sats" "most_sats"))
              for says = (handler-case (progn (cr:check-cost pays (w:jget case "leaves_msats") (w:jget case "arrives_msats")
                                                             '(("the bridge" . 1) ("the ledger" . 1001)) (w:jget case "max_fee_sats"))
                                              nil)
                           (error (e) (princ-to-string e)))
              do (check-equal (format nil "fee limit: ~a" (w:jget case "name")) says
                              (unless (eq (w:jget case "allowed") t)
                                (format nil "nothing sent: to pay ~d sats would cost ~d sats (1 for the bridge, 2 for the ledger), and the most allowed is ~d. ~@?"
                                        (floor pays 1000) cost most
                                        (if (eq (w:jget case "dear") t)
                                            "That is far too much: the ledger asks for more than anybody should pay. Try another."
                                            ":max-fee ~d allows it.")
                                        cost))))
        (cr:courier-serve k ida ka kwa)
        (multiple-value-bind (leg1 preimage forward) (cr:wallet-route w1 (nd:node-pubkey-hex kn) ida ide d1 d2 100000 :height *height*)
          (check-equal "forward amount = amount - fee" forward (- 100000 600))
          (check-equal "leg 1 locked on A, with the operator's fee" (multiple-value-list (nd:wallet-balance w1 ida d1)) '(500002 100202))
          ;; The courier saw leg 1 and locked leg 2 on E.
          (let ((leg2 (nd:wallet-pending-lock kn ide (u:sha256 preimage) d2)))
            (check "courier locked leg 2 to w2 on E behind the same hash" (and leg2 t))
            (check-equal "leg 2 amount is the forward amount" (getf leg2 :amount) forward)
            (check "leg 2 times out before leg 1" (< (getf leg2 :timeout-height) (+ *height* 288)))
            ;; w2 claims leg 2 with the preimage; the courier completes leg 1.
            (check "w2 completes leg 2" (nd:wallet-complete-transfer w2 ide (getf leg2 :transfer-id) preimage))
            (check-equal "w2 received the forward amount" (nd:wallet-balance w2 ide d2) forward)
            (check-equal "courier collected leg 1 on A" (nd:wallet-balance kwa ida ka) 100000)
            ;; DEP-07 under one-vault-v10: the operator collects the fee the sender declared (202 here)
            (check-equal "w1 paid the full amount and the fee it declared" (multiple-value-list (nd:wallet-balance w1 ida d1)) '(399800 0))
            (check-equal "courier's E balance fell by the forward amount and leg 2's fee" (nd:wallet-balance kwe ide ke) (- 800000 forward 200))
            (check "route recorded the preimage" (equalp (getf (gethash (u:sha256 preimage) (cr:courier-routes k)) :preimage) preimage))))))))


;; The messaging gate moved time on for good (an operator never signs below a height it signed).
(setf *height* 1000)

(with-gate ("lightning pay path and reference-shaped requests")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (mock-ln (ln:make-mock-ln))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf :ln mock-ln))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a4" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d4")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w1 (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666666666) :bus bus))
           (d1 (nd:wallet-open-deposit w1 id)) (d2 (nd:wallet-open-deposit w2 id)))
      (nd:credit-onchain a la d1 100000 :txid (u:sha256 (hx "05")))
      ;; bolt11 decoding against a real invoice (cl-payments minted, from the devnet)
      (check-bytes "payment hash read from a real BOLT11"
                   (cl-deposits.lightning.decode:payment-hash "lntbs1230n1p4fe4mnpp5xsy0ed6dr4tum0066kf468m57d8nzdwfym2ct9mm0ghmkxaeq6xqsp5mrgjknqahtx4lj3mphpjf7el9vdatm4p4sm50uuld3ny3zzlj73qdq2wejkxar0wgxqrrsscqpj9qrsgqsc30p2g88av7u6gg040kvdps454u54xgemdqls346l7dhe8x4krs9jz0je67a3n2a3yak3ty5ztgpr47qsfgj5wwevk2yr9sw5hpg6qpj77x6e")
                   (hx "3408fcb74d1d57cdbdfad5935d1f74f34f3135c926d585977b7a2fbb1bb9068c"))
      (check-equal "amount read from the hrp (1230n = 123000 msat)" (cl-deposits.lightning.decode:invoice-amount-msat "lntbs1230n1p4fe4mnpp5xsy0ed6dr4tum0066kf468m57d8nzdwfym2ct9mm0ghmkxaeq6xqsp5mrgjknqahtx4lj3mphpjf7el9vdatm4p4sm50uuld3ny3zzlj73qdq2wejkxar0wgxqrrsscqpj9qrsgqsc30p2g88av7u6gg040kvdps454u54xgemdqls346l7dhe8x4krs9jz0je67a3n2a3yak3ty5ztgpr47qsfgj5wwevk2yr9sw5hpg6qpj77x6e") 123000)
      ;; Pay an external invoice the mock can settle.
      (multiple-value-bind (bolt11 hash preimage) (ln:mock-ln-external-invoice mock-ln 30000)
        (multiple-value-bind (ok pre err) (nd:wallet-pay-invoice w1 id d1 bolt11 30000 :fee 100 :height *height*)
          (check "pay_invoice succeeded" ok err)
          (check-bytes "wallet learns the preimage" pre preimage)
          (check-equal "deposit debited amount + fee, nothing locked" (multiple-value-list (nd:wallet-balance w1 id d1)) '(69900 0))
          (check-equal "fee accumulated" (lg:ledger-fees-accumulated (nd:record-ledger la)) 100)
          (check "InvoiceFulfill carries the preimage"
                 (let ((o (op:decode-operation (up:update-message (first (nd:record-history la))))))
                   (and (eq (op:operation-type o) :invoice-fulfill) (equalp (op:field o :preimage) preimage) (equalp (op:field o :payment-id) hash))))))
      ;; A payment that fails: lock released, InvoiceFail on the chain.
      (multiple-value-bind (ok pre err) (nd:wallet-pay-invoice w1 id d1 (format nil "lnmock15000~a" (u:bytes->hex (u:sha256 (hx "dead")))) 5000 :height *height*)
        (declare (ignore pre))
        (check "failed payment reported" (and (not ok) (search "failed" err)))
        ;; The deposit opened with no transfer_fees: DEP-07's default schedule, whose fixed 2 msat
        ;; each InvoiceFail keeps (§Fee on Failure).
        (check-equal "funds released after InvoiceFail" (multiple-value-list (nd:wallet-balance w1 id d1)) '(69898 0))
        (check-equal "InvoiceFail recorded" (op:operation-type (op:decode-operation (up:update-message (first (nd:record-history la))))) :invoice-fail))
      ;; L1: an invoice for more than the lock is refused before anything is locked.
      (multiple-value-bind (bolt11 hash) (ln:mock-ln-external-invoice mock-ln 30000)
        (declare (ignore hash))
        (let ((seq (lg:ledger-sequence (nd:record-ledger la))))
          (multiple-value-bind (ok pre err) (nd:wallet-pay-invoice w1 id d1 bolt11 1000 :height *height*)
            (declare (ignore pre))
            (check "an invoice for 30000 msat against a 1000 msat lock is refused" (and (not ok) (search "invoice is for" err)) err)
            (check-equal "nothing was locked or appended" (lg:ledger-sequence (nd:record-ledger la)) seq)
            (check-equal "the balance is untouched" (multiple-value-list (nd:wallet-balance w1 id d1)) '(69898 0)))))
      ;; L3: a payment still in flight keeps its lock — however long it takes —
      ;; and settles only when the Lightning node vouches for the outcome.
      (let ((nd::*pay-poll-rounds* 2))
        ;; (d1 pays 4000 net below, so later balances are 4000 lower.)
      (multiple-value-bind (bolt11 hash) (ln:mock-ln-external-invoice mock-ln 4000)
          (ln:mock-ln-hold hash)
          (multiple-value-bind (ok pre err) (nd:wallet-pay-invoice w1 id d1 bolt11 4000 :height *height*)
            (declare (ignore pre))
            (check "a payment still pending is not reported as failed" (and (not ok) (search "pending" err)) err)
            (check-equal "and its lock is held" (multiple-value-list (nd:wallet-balance w1 id d1)) '(69898 4000))
            (check-equal "the poller does not settle what is still in flight" (nd:settle-pending-payments a) '())
            (check-equal "the lock is still held" (multiple-value-list (nd:wallet-balance w1 id d1)) '(69898 4000))
            ;; One secret opens every lock behind its hash: the user who tries again must not lock twice.
            (check "paying it again sends the same request" (search "pending" (or (nth-value 2 (nd:wallet-pay-invoice w1 id d1 bolt11 4000 :height *height*)) "")))
            (check-equal "and locks nothing more" (multiple-value-list (nd:wallet-balance w1 id d1)) '(69898 4000))
            (let ((restored (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)))
              (check "nor does a wallet with the same key and no list of what it sent"
                     (search "holds 4000 msats of ours" (or (nth-value 2 (nd:wallet-pay-invoice restored id d1 bolt11 4000 :height *height*)) "")))
              (check "nor by a lock to a bridge behind the same hash"
                     (handler-case (progn (nd:wallet-lock-to w1 id d1 d2 4000 hash :height *height*) nil)
                       (nd:node-error (e) (search "another lock behind this hash" (princ-to-string e))))))
            (ln:mock-ln-resolve hash :succeeded)
            (check-equal "once it succeeds, the poller settles it" (nd:settle-pending-payments a) (list hash))
            (check-equal "debited, nothing locked" (multiple-value-list (nd:wallet-balance w1 id d1)) '(65898 0))
            (dolist (w (list w1 (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)))
              (check "what is paid is not paid again" (search "paid already" (or (nth-value 2 (nd:wallet-pay-invoice w id d1 bolt11 4000 :height *height*)) ""))))
            (check-equal "with an InvoiceFulfill" (op:operation-type (op:decode-operation (up:update-message (first (nd:record-history la))))) :invoice-fulfill)))
        (multiple-value-bind (bolt11 hash) (ln:mock-ln-external-invoice mock-ln 3000)
          (ln:mock-ln-hold hash)
          (nd:wallet-pay-invoice w1 id d1 bolt11 3000 :height *height*)
          (check-equal "a second held payment is locked" (multiple-value-list (nd:wallet-balance w1 id d1)) '(65898 3000))
          (ln:mock-ln-resolve hash :failed)
          (check-equal "a definitive failure releases it" (nd:settle-pending-payments a) (list hash))
          (check-equal "unlocked" (multiple-value-list (nd:wallet-balance w1 id d1)) '(65896 0))
          ;; returned on the chain: that one has come to nothing, and the next is signed anew
          (nd:wallet-pay-invoice w1 id d1 bolt11 3000 :height *height*)
          (check-equal "a payment the ledger returned may be tried again" (mapcar #'length (list (remove-if-not (lambda (u) (eq (op:operation-type (op:decode-operation (up:update-message u))) :invoice-fail)) (nd:record-history la)))) '(3))))
      ;; Reference-shaped transfer_lock / transfer_complete (field by field, signature).
      (let* ((preimage (u:sha256 (hx "77"))) (hash (u:sha256 preimage)) (nonce (u:sha256 (hx "88")))
             (tid (u:sha256 (u:cat nonce d1 d2)))
             (o (list :type :transfer-lock :transfer-nonce nonce :source-deposit-id d1 :destination-deposit-id d2 :amount 10000 :fee 22
                      :completion-script (format nil "sha256(~a)" (u:bytes->hex hash)) :timeout-height (+ *height* 144) :transfer-id tid
                      :nonce 424242 :expiry (+ *height* 144) :witness '()))
             (sig (first (d17:sign-operation o (nd::wallet-signer w1 id d1)))))
        (multiple-value-bind (ok res err)
            (nd:wallet-request w1 id "transfer_lock"
                               (w:json-object "transfer_nonce" (u:bytes->hex nonce) "source_deposit_id" (u:bytes->hex d1) "destination_deposit_id" (u:bytes->hex d2)
                                              "amount" 10000 "fee" 22 "completion_script" (op:field o :completion-script) "timeout_height" (+ *height* 144)
                                              "transfer_id" (u:bytes->hex tid) "op_nonce" 424242 "op_expiry" (+ *height* 144) "signature" (u:bytes->hex sig)))
          (declare (ignore res))
          (check "reference-shaped transfer_lock accepted" ok err))
        (multiple-value-bind (ok res err)
            (nd:wallet-request w2 id "transfer_complete" (w:json-object "transfer_id" (u:bytes->hex tid) "preimage" (u:bytes->hex preimage)))
          (declare (ignore res))
          (check "reference-shaped transfer_complete accepted" ok err))
        (check-equal "balances after the field-by-field transfer" (list (nd:wallet-balance w1 id d1) (nd:wallet-balance w2 id d2)) '(55872 10000)))
      ;; `transfer` makes up its secret.  It made one at random each time, and skipped LOCK-ONCE: a lock answered late
      ;; and the same command again were two payments (review, 2026-12-22).  The secret is the payment's now, so the same
      ;; command again is that payment, list or no list.
      (let* ((file (namestring (merge-pathnames (format nil "wallet-sent-~a" (random (expt 10 12) (make-random-state t))) (uiop:temporary-directory))))
             (cli (lambda (nonce &optional (again 0))   ; what bin/cl-deposits-wallet.lisp's transfer does, in a process of its own
                    (let ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus :sent-file file)))
                      (setf (nd::wallet-nonce w) nonce)
                      (nd:wallet-transfer w id d1 d2 1500 :height *height* :preimage (nd:wallet-transfer-secret w id d1 d2 1500 again)))))
             (hash (u:bytes->hex (u:sha256 (nd:wallet-transfer-secret w1 id d1 d2 1500))))
             (behind (lambda (hash) (count-if (lambda (u) (let ((o (op:decode-operation (up:update-message u))))
                                                            (and (eq (op:operation-type o) :transfer-lock) (search hash (op:field o :completion-script)))))
                                              (nd:record-history la))))
             (locks (lambda () (funcall behind hash))))
        (setf (nd:node-ignore-actions a) '("transfer_lock"))
        (let ((nd::*cosign-timeout* 1/2))
          (check-signals "the transfer's lock is not answered" nd:node-error (funcall cli 80001)))
        (setf (nd:node-ignore-actions a) '())
        (multiple-value-bind (tid pre) (funcall cli 80002)
          (check-equal "the same transfer again is the first one's lock" (multiple-value-list (funcall cli 80003)) (list tid pre))
          (check-equal "on the ledger once" (funcall locks) 1)
          (uiop:copy-file file (format nil "~a.kept" file))
          (delete-file file)
          ;; Without the list the ledger's lock is gone on with: the same transfer, whose secret the key makes again
          ;; (review, 2026-12-22: it was refused, and the money sat until the lock's timeout).
          (check-equal "without the list, the ledger's lock is gone on with" (multiple-value-list (funcall cli 80004)) (list tid pre))
          (check-equal "still once" (funcall locks) 1)
          ;; but not one that shares only the hash
          (let* ((secret (nd:wallet-transfer-secret w1 id d1 d2 1700)) (h (u:bytes->hex (u:sha256 secret)))
                 (tn (u:sha256 (hx "0f0f"))) (lone (nd:make-wallet :priv (tk 55555555555555555555) :bus bus))
                 (o (list :type :transfer-lock :transfer-nonce tn :source-deposit-id d1 :destination-deposit-id d2 :amount 1699 :fee 5
                          :completion-script (format nil "sha256(~a)" h) :timeout-height (+ *height* 144)
                          :transfer-id (u:sha256 (u:cat tn d1 d2)) :nonce 909090 :expiry (+ *height* 144) :witness '())))
            (setf (getf o :witness) (d17:sign-operation o (nd::wallet-signer w1 id d1)))
            (nd::wallet-send-lock w1 id o)
            (check "a lock that shares the hash and not the terms is not gone on with"
                   (handler-case (progn (nd:wallet-transfer lone id d1 d2 1700 :height *height* :preimage secret) nil)
                     (nd:node-error (e) (search "this very payment" (princ-to-string e)))))
            (check-equal "and nothing more is locked behind it" (funcall behind h) 1))
          ;; How near the lock's timeout is goes by the height told, not by the ledger's newest update, which can
          ;; be far behind the chain (review, 2026-12-22: it went on with 2 blocks left).
          (let ((at (lambda (nonce height)
                      (let ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus :sent-file file)))
                        (setf (nd::wallet-nonce w) nonce)
                        (nd:wallet-transfer w id d1 d2 1800 :height height :preimage (nd:wallet-transfer-secret w id d1 d2 1800)))))
                (says (lambda (fn) (handler-case (progn (funcall fn) "went on") (nd:node-error (e) (princ-to-string e))))))
            (multiple-value-bind (tid3 pre3) (funcall at 80020 *height*)
              (ignore-errors (delete-file file))
              (check "two blocks before its timeout, its secret is not given"
                     (search "too near" (funcall says (lambda () (funcall at 80021 (+ *height* 142))))))
              ;; With no height given, the operator tells it: in its signed answer to a question of our own, or else in
              ;; an advertisement made within the hour.  A relay that serves an old advertisement, really signed, told
              ;; an old block, and the wallet went on with 2 blocks left (review, 2026-12-22).
              (let* ((op (nd:node-pubkey-hex a)) (hf (nd::node-height-fn a)) (h0 *height*)
                     (ad (lambda (block age)
                           (bus:bus-publish bus (cl-nostr.event:build-event (nd::node-keypair a) w:+kind-advertisement+
                                                                (w::json (w:json-object "ledger_id" id "operator_pubkey" op "current_block" block))
                                                                :tags (list (list "d" id) (list "n" "signet") (list "o" op))
                                                                :created-at (- (- (get-universal-time) 2208988800) age)))))
                     (untold (lambda (why) (or (search "cannot be told" why) (search "height is not known" why)))))
                (unwind-protect
                     (let ((timeout (+ h0 144)))
                       (setf (nd::node-height-fn a) (lambda () nil))   ; an operator whose answer has no block_height
                       (check "nor where no height is told" (funcall untold (funcall says (lambda () (funcall at 80022 0)))))
                       ;; an advertisement counts within 20 minutes, with 12 blocks to spare (ruled, 2026-12-22); they
                       ;; go oldest first, as a relay keeps the newest
                       (funcall ad h0 7200)
                       (check "nor by an advertisement two hours old" (funcall untold (funcall says (lambda () (funcall at 80024 0)))))
                       (funcall ad h0 1230)
                       (check "nor by one 20 minutes and a half old" (funcall untold (funcall says (lambda () (funcall at 80028 0)))))
                       (funcall ad (- timeout 13) 1170)
                       (check-equal "one 19 and a half minutes old tells it, where the operator's answer does not: 13 blocks left, gone on with"
                                    (multiple-value-list (funcall at 80025 0)) (list tid3 pre3))
                       (funcall ad (- timeout 12) 1)
                       (check "with 12 left by a fresh one it is refused, and says by what"
                              (let ((why (funcall says (lambda () (funcall at 80029 0)))))
                                (and (search "too near" why) (search "advertisement" why) (search "HEIGHT" why))))
                       (setf (nd::node-height-fn a) hf)
                       (check-equal "and so does the operator's answer, with none"
                                    (multiple-value-list (funcall at 80026 0)) (list tid3 pre3))
                       (setf *height* (- timeout 2))
                       (check "the advertisement says an older block, the operator's answer two before the timeout: refused"
                              (let ((why (funcall says (lambda () (funcall at 80027 0)))))
                                (and (search "too near" why) (search "operator's answer" why))))
                       (setf *height* (- timeout 6))
                       (check "six before it by the answer: refused" (search "too near" (funcall says (lambda () (funcall at 80030 0)))))
                       (setf *height* (- timeout 7))
                       (check-equal "seven before it: gone on with" (multiple-value-list (funcall at 80031 0)) (list tid3 pre3)))
                  (setf (nd::node-height-fn a) hf *height* h0)))
              (check-equal "and far enough from it, it is gone on with" (multiple-value-list (funcall at 80023 *height*)) (list tid3 pre3))))
          (nd:wallet-complete-transfer w2 id tid pre)
          (check "paid: the same command pays nothing more, without the list"
                 (handler-case (progn (funcall cli 80005) nil) (nd:node-error (e) (search "paid already" (princ-to-string e)))))
          (uiop:copy-file (format nil "~a.kept" file) file)
          (check "nor with it: a secret that is out is locked behind no more"
                 (handler-case (progn (funcall cli 80006) nil) (nd:node-error (e) (search "paid already" (princ-to-string e)))))
          (check-equal "once, paid" (funcall locks) 1)
          ;; another payment of the same is the user's to number: the same number again is that one
          (let ((next (u:bytes->hex (u:sha256 (nd:wallet-transfer-secret w1 id d1 d2 1500 1)))))
            (check "the next one has a secret of its own" (string/= next hash))
            (multiple-value-bind (tid2 pre2) (funcall cli 80007 1)
              (check-equal "and asked for again it is the same" (multiple-value-list (funcall cli 80008 1)) (list tid2 pre2))
              (check-equal "one lock behind it" (funcall behind next) 1)
              (delete-file file)
              (check-equal "without the list too" (multiple-value-list (funcall cli 80009 1)) (list tid2 pre2))
              (check-equal "still one" (funcall behind next) 1)))
          (check-signals "nor does a lock longer than the wallet allows go out" nd:node-error
            (nd:wallet-transfer w1 id d1 d2 1600 :height *height* :timeout-blocks 289))
          (check-equal "and none went out" (funcall locks) 1))
        (mapc (lambda (f) (ignore-errors (delete-file f))) (list file (format nil "~a.lock" file) (format nil "~a.kept" file))))
      ;; One command for each payment: the file beside the key is what the next one knows.
      (let* ((file (namestring (merge-pathnames (format nil "wallet-sent-~a" (random (expt 10 12) (make-random-state t))) (uiop:temporary-directory)))) (hash (u:sha256 (hx "5e47")))
             (command (lambda (nonce) (let ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus :sent-file file)))
                                        (setf (nd::wallet-nonce w) nonce) w)))
             (locks (lambda () (count-if (lambda (u) (let ((o (op:decode-operation (up:update-message u))))
                                                       (and (eq (op:operation-type o) :transfer-lock) (search (u:bytes->hex hash) (op:field o :completion-script)))))
                                         (nd:record-history la)))))
        (setf (nd:node-ignore-actions a) '("transfer_lock"))
        (let ((nd::*cosign-timeout* 1/2))
          (check-signals "the bridge's ledger says nothing" nd:node-error (nd:wallet-lock-to (funcall command 70001) id d1 d2 1000 hash :height *height*)))
        (check-equal "what was signed is kept for the user alone" (logand #o777 (sb-posix:stat-mode (sb-posix:stat file))) #o600)
        (setf (nd:node-ignore-actions a) '())
        (let ((two (list (nd:wallet-lock-to (funcall command 70002) id d1 d2 1000 hash :height *height*)
                         (ignore-errors (nd:wallet-lock-to (funcall command 70003) id d1 d2 1000 hash :height *height*)))))
          (check "another command sends the first one's lock" (first two))
          (check-equal "once on the ledger" (funcall locks) 1)
          (check "by the first one's nonce, which is the payment's own"
                 (let ((own (nd::payment-nonce (nd::wallet-signer w1 id d1) "signet" (u:hex->bytes id) (format nil "hash ~a" (u:bytes->hex hash)) 0)))
                   (find-if (lambda (u) (eql (op:field (op:decode-operation (up:update-message u)) :nonce) own)) (nd:record-history la))))
          (nd:wallet-complete-transfer w2 id (first two) (hx "5e47")))
        (check "paid: no further command signs it" (handler-case (progn (nd:wallet-lock-to (funcall command 70004) id d1 d2 1000 hash :height *height*) nil)
                                                     (nd:node-error (e) (search "paid already" (princ-to-string e)))))
        (mapc (lambda (f) (ignore-errors (delete-file f))) (list file (format nil "~a.lock" file)))))))



;;; A wallet that was restored has no list of what it signed, and a relay can serve a chain that ends before its lock
;;; (run against a node on 2026-12-17: two locks behind one hash).
(defclass cut-short-relay (bus:bus) ((real :initarg :real :reader whole-relay) (upto :initarg :upto :accessor upto)))
(defmethod bus:bus-async-p ((b cut-short-relay)) nil)
(defmethod bus:bus-publish ((b cut-short-relay) event) (bus:bus-publish (whole-relay b) event))
(defmethod bus:bus-subscribe ((b cut-short-relay) filter fn) (bus:bus-subscribe (whole-relay b) filter fn))
(defmethod bus:bus-unsubscribe ((b cut-short-relay) fn) (bus:bus-unsubscribe (whole-relay b) fn))
(defmethod bus:bus-fetch ((b cut-short-relay) filter)
  ;; as a relay hands them out: the newest first, as many as asked for (one second holds them all here: by sequence)
  (flet ((seq (e) (if (= (cl-nostr.event:event-kind e) w:+kind-update+)
                      (up:update-seq (up:decode-update (u:base64-decode (cl-nostr.event:event-content e))))
                      0)))
    (let* ((es (remove-if (lambda (e) (and (upto b) (= (cl-nostr.event:event-kind e) w:+kind-update+) (> (seq e) (upto b))))
                          (bus:bus-fetch (whole-relay b) filter)))
           (es (stable-sort (copy-list es) (lambda (x y) (or (> (cl-nostr.event:event-created-at x) (cl-nostr.event:event-created-at y))
                                                              (and (= (cl-nostr.event:event-created-at x) (cl-nostr.event:event-created-at y))
                                                                   (> (seq x) (seq y)))))))
           (limit (cl-nostr.filter::filter-limit filter)))
      (if limit (subseq es 0 (min limit (length es))) es))))

(with-gate ("a payment is made once: without the list, on a chain cut short, and on other terms")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111711) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:once" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (key (tk 55555555555555555755)) (w2 (nd:make-wallet :priv (tk 66666666666666666766) :bus bus))
         (restored (lambda (&optional upto)   ; the custody reading, unless it says the whole chain
                     (let ((nd::*wallet-whole-chain* nil)) (nd:make-wallet :priv key :bus (make-instance 'cut-short-relay :real bus :upto upto)))))
         (w (funcall restored)) (d1 (nd:wallet-open-deposit w id)) (d2 (nd:wallet-open-deposit w2 id))
         (ops (lambda (type) (remove type (mapcar (lambda (u) (op:decode-operation (up:update-message u))) (reverse (nd:record-history la)))
                                     :key #'op:operation-type :test-not #'eq)))
         (says (lambda (fn) (handler-case (progn (funcall fn) "done") (nd:node-error (e) (princ-to-string e)))))
         (pay (lambda (w hash &optional (msats 1000)) (nd:wallet-lock-to w id d1 d2 msats hash :height *height*)))
         (unheard (lambda (fn) (setf (nd:node-ignore-actions a) '("transfer_lock" "exit_request"))
                    (let ((nd::*cosign-timeout* 1/2)) (handler-case (funcall fn) (nd:node-error () nil)))
                    (setf (nd:node-ignore-actions a) '()))))
    (nd:credit-onchain a la d1 100000 :txid (u:sha256 (hx "0c3e")))
    (let* ((h1 (u:sha256 (hx "01"))) (before (lg:ledger-sequence (nd:record-ledger la))) (tid (funcall pay w h1)))
      (check "a wallet without its list sees the lock" (search "holds 1000 msats" (funcall says (lambda () (funcall pay (funcall restored) h1)))))
      ;; a custody reading holds a ledger's newest updates alone: the lock is read apart
      (let ((busy (+ nd::+custody-newest+ 20)))
        (dotimes (i busy) (nd:credit-onchain a la d2 1000 :txid (u:sha256 (hx (format nil "c0~8,'0x" i)))))
        (check "so does one that read its custody alone, with more after it than the newest it reads"
               (let ((r (funcall restored)))
                 (and (not (nd::wallet-whole-chain r)) (search "holds 1000 msats" (funcall says (lambda () (funcall pay r h1))))))))
      (check "and signs nothing on a chain that ends before it"
             (search "its operator has another end" (funcall says (lambda () (funcall pay (funcall restored before) h1)))))
      ;; An operator that names no update yet: by what the deposit holds.
      (let ((told (fdefinition 'nd:wallet-request)))
        (unwind-protect
             (progn
               (sb-ext:without-package-locks
                 (setf (fdefinition 'nd:wallet-request)
                       (lambda (wal lid action &rest more)
                         (let ((v (multiple-value-list (apply told wal lid action more))))
                           (when (string= action "balance_query") (remhash "chain_hash" (second v)))
                           (values-list v)))))
               (check "nor where the operator names no update: a custody reading has no balances to set against it"
                      (search "names no update" (funcall says (lambda () (funcall pay (funcall restored before) h1)))))
               (check "nor on the whole chain, where what the deposit holds is not what it says"
                      (search "its operator has another end"
                              (funcall says (lambda () (funcall pay (let ((r (funcall restored before))) (setf (nd::wallet-whole-chain r) t) r) h1)))))
               (check "a custody reading has no balances to take its word by"
                      (search "names no update" (funcall says (lambda () (funcall pay (funcall restored) (u:sha256 (hx "02")))))))
               (check "the whole chain takes its word where it fits"
                      (funcall pay (let ((r (funcall restored))) (setf (nd::wallet-whole-chain r) t) r) (u:sha256 (hx "02")))))
          (setf (fdefinition 'nd:wallet-request) told)))
      ;; Whatever the wallet believes: the second request has the first one's nonce, and no ledger takes it.
      (let* ((nonce (lambda (n) (nd::payment-nonce (nd::wallet-signer w id d1) "signet" (u:hex->bytes id) (format nil "hash ~a" (u:bytes->hex h1)) n)))
             (o (list :type :transfer-lock :transfer-nonce (u:sha256 (hx "a1")) :source-deposit-id d1 :destination-deposit-id d2 :amount 2000 :fee 0
                      :completion-script (format nil "sha256(~a)" (u:bytes->hex h1)) :timeout-height (+ *height* 144)
                      :transfer-id (u:sha256 (hx "a2")) :nonce (funcall nonce 0) :expiry (+ *height* 100) :witness '())))
        (setf (getf o :witness) (d17:sign-operation o (nd::wallet-signer w id d1)))
        (check "the first lock has the payment's own nonce" (find (funcall nonce 0) (funcall ops :transfer-lock) :key (lambda (o) (op:field o :nonce))))
        (multiple-value-bind (ok res err) (nd:wallet-request w id "transfer_lock" (w:json-object "operation" (u:base64-encode (op:encode-operation o))))
          (declare (ignore res))
          (check "another with it is refused" (and (not ok) (search "nonce" err)) err))
        ;; Once it was returned the next one is free.
        (let ((*height* (+ *height* 145)))
          (nd:append-operation a la (list :type :transfer-fail :transfer-id tid :reason 1 :block-hash (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))
          (check "returned, it may be signed again" (funcall pay (funcall restored) h1))
          (check "with the next nonce" (find (funcall nonce 1) (funcall ops :transfer-lock) :key (lambda (o) (op:field o :nonce)))))))
    ;; Other terms take the place of a request that nobody answered.  Both reach the operator, in either order.
    (dolist (late '(nil t))
      (let* ((h (u:sha256 (hx (if late "04" "03")))) (wal (funcall restored)) (two '())
             (script (format nil "sha256(~a)" (u:bytes->hex h))))
        (funcall unheard (lambda () (funcall pay wal h 3000)))
        (funcall unheard (lambda () (funcall pay wal h 4000)))
        (setf two (mapcar (lambda (row) (u:base64-decode (getf row :operation))) (nd::wallet-sent wal)))
        (check-equal "both are kept, with one nonce and one expiry"
                     (list (length two) (length (remove-duplicates (mapcar (lambda (b) (let ((o (op:decode-operation b))) (list (op:field o :nonce) (op:field o :expiry)))) two) :test #'equal)))
                     '(2 1))
        (let ((taken (loop for b in (if late two (reverse two))
                           collect (and (nd:wallet-request wal id "transfer_lock" (w:json-object "operation" (u:base64-encode b))) t))))
          (check-equal "the ledger takes the one that comes first" taken '(t nil)))
        (check-equal "and one lock stands" (loop for o in (funcall ops :transfer-lock) when (equal (op:field o :completion-script) script) collect (op:field o :amount))
                     (list (if late 4000 3000)))
        (check "which the wallet knows for its own" (search "not settled" (funcall says (lambda () (funcall pay wal h 5000)))))))
    ;; An exit, which every ledger pays as often as it is asked for.
    (let* ((wal (funcall restored)) (to "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")
           (leave (lambda (wal &rest more) (apply #'nd:wallet-exit wal id d1 5000 to :height *height* more))))
      (funcall unheard (lambda () (funcall leave wal)))
      (funcall leave wal)
      (check-equal "asked for again, an exit is the same request" (length (funcall ops :exit-request)) 1)
      (check "while it is open another is refused" (search "open already" (funcall says (lambda () (funcall leave wal)))))
      (check "without the list too" (search "open already" (funcall says (lambda () (funcall leave (funcall restored))))))
      (check "unless it is meant" (funcall leave wal :again t))
      (check-equal "two, then" (length (funcall ops :exit-request)) 2))))

;;; DEP-07 (ruled 2026-12-28): the fee a TransferLock declares is the most the transfer may cost its sender, and a
;;; TransferComplete collects at most that.  Whether it is enough is the operator's policy: it takes no lock whose fee
;;; is below the deposit's schedule.  A member checks only what is collected against what was declared.
(with-gate ("transfer fees: the operator takes no lock below its schedule; the members hold it to what the lock declared")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111511) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222522) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333533) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444544) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a5f" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d5f")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w1 (nd:make-wallet :priv (tk 55555555555555555515) :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666666616) :bus bus))
           (d1 (nd:wallet-open-deposit w1 id)) (d2 (nd:wallet-open-deposit w2 id))
           (seq (lambda () (lg:ledger-sequence (nd:record-ledger la))))
           (bal (lambda () (multiple-value-list (nd:wallet-balance w1 id d1))))
           (says (lambda (fn) (handler-case (progn (funcall fn) nil) (error (e) (princ-to-string e))))))
      (nd:credit-onchain a la d1 200000 :txid (u:sha256 (hx "06f")))
      (check-equal "the schedule of a deposit that names none asks 2 msat and 20 bps: 22 msat on 10000"
                   (lg:transfer-fee-due (lg:find-deposit (nd:record-ledger la) d1) 10000) 22)
      (let ((before (funcall seq)))
        (let ((why (funcall says (lambda () (nd:wallet-transfer w1 id d1 d2 10000 :fee 21 :height *height*)))))
          (check "a lock one msat below the schedule is refused by the operator" (and why (search "below the 22 msat" why) t) why))
        (check "and one that declares none" (funcall says (lambda () (nd:wallet-transfer w1 id d1 d2 10000 :fee 0 :height *height*))))
        (check-equal "nothing was recorded, nothing locked" (list (funcall seq) (funcall bal)) (list before '(200000 0))))
      (multiple-value-bind (tid pre) (nd:wallet-transfer w1 id d1 d2 10000 :height *height*)
        (check-equal "a wallet that names no fee declares the schedule's, and the lock is taken" (funcall bal) '(200000 10022))
        (nd:wallet-complete-transfer w1 id tid pre)
        (check-equal "completed, it cost its sender the amount and that fee" (funcall bal) '(189978 0)))
      (multiple-value-bind (tid pre) (nd:wallet-transfer w1 id d1 d2 10000 :fee 50 :height *height*)
        (check-equal "a fee above the schedule is the sender's to offer: the lock is taken" (funcall bal) '(189978 10050))
        (let ((why (funcall says (lambda () (nd:append-operation a la (list :type :transfer-complete :transfer-id tid :script-witness (list pre) :fee 51))))))
          (check "a completion that collects more than the lock declared is no update" (and why (search "the sender declared 50" why) t) why))
        (nd:wallet-complete-transfer w1 id tid pre)
        (check-equal "completed, it cost at most what it declared" (funcall bal) '(179928 0)))
      ;; Whether a fee is enough is the operator's to say, and no rule of the ledger: a lock below the schedule that
      ;; its operator records all the same is cosigned, and every replica takes it.
      (let* ((tn (u:sha256 (hx "fee0"))) (tid (u:sha256 (u:cat tn d1 d2)))
             (o (list :type :transfer-lock :transfer-nonce tn :source-deposit-id d1 :destination-deposit-id d2 :amount 10000 :fee 0
                      :completion-script (format nil "sha256(~a)" (u:bytes->hex (u:sha256 (hx "fee1")))) :timeout-height (+ *height* 144)
                      :transfer-id tid :nonce 515151 :expiry (+ *height* 144) :witness '())))
        (setf (getf o :witness) (d17:sign-operation o (nd::wallet-signer w1 id d1)))
        (check "a lock below the schedule that the operator records is cosigned by its members"
               (null (funcall says (lambda () (nd:append-operation a la o)))))
        (check "on every replica"
               (every (lambda (n) (gethash tid (lg:ledger-pending-transfers (nd:record-ledger (nd:find-record n id))))) (list a b c d)))))))

(with-gate ("descriptor deposits: a spending cap enforced by the calculus")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a5" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d5")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w1 (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666666666) :bus bus))
           (desc (format nil "wsh(and(pk(~a), amount_at_most(60000), blocks_since_open_at_least(5)))" (u:bytes->hex (cdr (nd::wallet-ledger-key w1 id)))))
           (d1 (nd:wallet-open-deposit w1 id :descriptor desc)) (d2 (nd:wallet-open-deposit w2 id)))
      (check-bytes "deposit id is the descriptor's hash" d1 (op:deposit-id desc))
      (nd:credit-onchain a la d1 200000 :txid (u:sha256 (hx "06")))
      (check-signals "spend too soon after opening is refused" nd:node-error (nd:wallet-transfer w1 id d1 d2 10000 :height *height*))
      (let ((*height* (+ *height* 10)))
        (check-signals "spend above the cap is refused" nd:node-error (nd:wallet-transfer w1 id d1 d2 70000 :height *height*))
        (multiple-value-bind (tid pre) (nd:wallet-transfer w1 id d1 d2 50000 :height *height*)
          (check "spend within the cap after the wait is authorized" (and tid t))
          (nd:wallet-complete-transfer w1 id tid pre)
          (check-equal "balances" (list (nd:wallet-balance w1 id d1) (nd:wallet-balance w2 id d2)) '(149898 50000))))
      (check-signals "an unparseable descriptor cannot open a deposit" nd:node-error
        (nd:wallet-open-deposit w2 id :descriptor "wsh(frob(1))")))))



;;; A signature before ruleset v10 does not say which ledger it is for, and ledgers are public: what one key signs on
;;; one is valid on every other where it has a deposit (2026-12-17).
(with-gate ("wallet: a key of its own on each ledger and network")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (key (tk 55555555555555555777))
         (op1 (nd:make-node :priv (tk 11111111111111111777) :bus bus :height-fn hf)) (op2 (nd:make-node :priv (tk 22222222222222222777) :bus bus :height-fn hf))
         (l1 (nd:open-ledger op1 :reserves-id "genesis:k1" :reserves 15600000 :collateral 23400000)) (l2 (nd:open-ledger op2 :reserves-id "genesis:k2" :reserves 15600000 :collateral 23400000))
         (id1 (nd:record-id-hex l1)) (id2 (nd:record-id-hex l2))
         (w (nd:make-wallet :priv key :bus bus)) (other (nd:make-wallet :priv (tk 66666666666666666777) :bus bus))
         (d1 (nd:wallet-open-deposit w id1)) (d2 (nd:wallet-open-deposit w id2))
         (to1 (nd:wallet-open-deposit other id1)) (bare (format nil "pk(~a)" (u:bytes->hex (nd:wallet-pubkey w)))))
    (check "another key on another ledger" (not (equalp d1 d2)))
    (check "and on another network" (not (equalp d1 (op:deposit-id (nd::wallet-descriptor (nd:make-wallet :priv key :bus bus :network "mainnet") id1)))))
    (check-equal "the same one each time" (nd::wallet-descriptor (nd:make-wallet :priv key :bus bus) id1) (nd::wallet-descriptor w id1))
    (check "neither is the bare key" (notany (lambda (d) (equalp d (op:deposit-id bare))) (list d1 d2)))
    (nd:credit-onchain op1 l1 d1 100000 :txid (u:sha256 (hx "7701"))) (nd:credit-onchain op2 l2 d2 100000 :txid (u:sha256 (hx "7702")))
    (let* ((shop-key (format nil "pk(~a)" (u:bytes->hex (nd:wallet-pubkey other))))      ; a payee with one key everywhere
           (shop (nd:wallet-open-deposit other id1 :descriptor shop-key)) (old (nd:wallet-open-deposit w id1 :descriptor bare))
           (pays (lambda (from)
                   (nd:wallet-transfer w id1 from shop 4000 :height *height*)
                   (op:decode-operation (up:update-message (first (nd:record-history l1)))))))
      (nd:wallet-open-deposit other id2 :descriptor shop-key)
      (check "(a deposit of the bare key has one id on both ledgers)" (equalp old (nd:wallet-open-deposit w id2 :descriptor bare)))
      (nd:credit-onchain op1 l1 old 50000 :txid (u:sha256 (hx "7703"))) (nd:credit-onchain op2 l2 old 50000 :txid (u:sha256 (hx "7704")))
      ;; the attack, with the one key: the payment made on the first ledger is taken on the second too
      (nd:append-operation op2 l2 (funcall pays old))
      (check-equal "the bare key's payment is taken twice" (multiple-value-list (nd:wallet-balance w id2 old)) '(50000 4010))
      ;; and with a key for each ledger
      (let ((taken (funcall pays d1)))
        (check-signals "a payment signed on one ledger is no payment on another" error (nd:append-operation op2 l2 taken))
        (setf (getf taken :source-deposit-id) d2)
        (check-signals "nor with the deposit there put in" error (nd:append-operation op2 l2 taken)))
      (check-equal "nothing is held there" (multiple-value-list (nd:wallet-balance w id2 d2)) '(100000 0))
      (let ((why (nd:wallet-shared-key-warning w id1 old)))
        (check "whoever uses the bare key is told which other ledger" (and why (search id2 why) (not (search id1 why))) why))
      (check "a deposit with its own key has no warning" (null (nd:wallet-shared-key-warning w id1 d1)))
      ;; and the command line warns for each command that signs for such a deposit or is paid into it
      (dolist (c `(("transfer" ,(u:bytes->hex old) "x" "1") ("invoice" ,(u:bytes->hex old) "1000") ("offer" "10" "144" ,(u:bytes->hex old))))
        (check (format nil "~a names the deposit it is for" (first c)) (equalp (nd:wallet-action-deposit w id1 (first c) (rest c)) old)))
      (check "an offer for the ledger's own key names none" (null (nd:wallet-action-deposit w id1 "offer" '("10")))))
    ;; with no height given it is the chain's, and the payment does not expire at block 144
    (nd:wallet-transfer w id1 d1 to1 3000)
    (let ((o (op:decode-operation (up:update-message (first (nd:record-history l1))))))
      (check-equal "no height given: the chain's" (op:field o :expiry) (+ 144 (up:update-block-height (second (nd:record-history l1))))))
    (check-signals "a deposit of neither key is not signed for" error (nd:wallet-transfer w id1 to1 d1 1000 :height *height*))))
(with-gate ("couriers: a PTLC route (point locks, courier blinding)")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (e (nd:make-node :priv (tk 99999999999999999999) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (kn (nd:make-node :priv (tk 77777777777777777777) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a8" :reserves 15600000 :collateral 23400000))
         (le (nd:open-ledger e :reserves-id "genesis:e8" :reserves 15600000 :collateral 23400000))
         (ida (nd:record-id-hex la)) (ide (nd:record-id-hex le)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (opnode (list a e))
      (let ((rec (if (eq opnode a) la le)))
        (dolist (m (list b c d)) (nd:add-member opnode rec (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
        (nd:begin-quorum opnode rec :funding-txid (u:sha256 (u:cat (hx "f00d8") (nd:node-pubkey opnode))) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)))
    (let* ((w1 (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666666666) :bus bus))
           (kwa (nd:make-wallet :priv (tk 77777777777777777777) :bus bus)) (kwe (nd:make-wallet :priv (tk 77777777777777777777) :bus bus))
           (d1 (nd:wallet-open-deposit w1 ida)) (d2 (nd:wallet-open-deposit w2 ide))
           (ka (nd:wallet-open-deposit kwa ida)) (ke (nd:wallet-open-deposit kwe ide))
           (k (cr:make-courier kn)))
      (nd:credit-onchain a la d1 500000 :txid (u:sha256 (hx "11")))
      (nd:credit-onchain e le ke 800000 :txid (u:sha256 (hx "12")))
      (cr:courier-serve k ida ka kwa) (cr:courier-serve k ide ke kwe)
      (check "pointlock completion accepts the right scalar"
             (nd:completion-satisfied-p (format nil "pointlock(~a)" (u:bytes->hex (up:compressed-pubkey (tk 4242)))) (list (u:int->be 4242 32))))
      (check "pointlock completion rejects a wrong scalar"
             (not (nd:completion-satisfied-p (format nil "pointlock(~a)" (u:bytes->hex (up:compressed-pubkey (tk 4242)))) (list (u:int->be 4243 32)))))
      (check "a wallet takes no such route: not every operator takes the scalar"
             (handler-case (progn (cr:wallet-route w1 (nd:node-pubkey-hex kn) ida ide d1 d2 100000 :height *height* :ptlc t) nil)
               (error (e) (search "switched off" (princ-to-string e)))))
      (multiple-value-bind (leg1 s forward point-p)
          (let ((cr:*ptlc-routes* t)) (cr:wallet-route w1 (nd:node-pubkey-hex kn) ida ide d1 d2 100000 :height *height* :ptlc t))
        (declare (ignore leg1))
        (let ((leg2 (nd:wallet-pending-lock kn ide nil d2 :point point-p)))
          (check "leg 2 locked to P itself on the destination ledger" (and leg2 t))
          (check "leg 1 and leg 2 lock to different points (unlinkable on the relay)"
                 (let ((l1 (find-if (lambda (p) (equalp (getf p :destination) ka))
                                    (loop for p being the hash-values of (lg:ledger-pending-transfers (nd:record-ledger la)) collect p))))
                   (and l1 (not (string= (getf l1 :completion-script) (format nil "pointlock(~a)" (u:bytes->hex point-p)))))))
          (check "receiver completes leg 2 with s" (nd:wallet-complete-transfer w2 ide (getf leg2 :transfer-id) (u:int->be (u:be->int s) 32)))
          (check-equal "receiver got the forward amount" (nd:wallet-balance w2 ide d2) forward)
          (check-equal "courier completed leg 1 with s + t" (nd:wallet-balance kwa ida ka) 100000)
          (check-equal "sender paid in full, with the fee it declared" (multiple-value-list (nd:wallet-balance w1 ida d1)) '(399798 0)))))))

(with-gate ("rotation: a ledger that moves between prepare and begin still rotates")
  ;; The soak's cl ledgers never rotated under traffic: funding the reserves
  ;; takes confirmations, transfers chain meanwhile, and begin-quorum refused
  ;; "ledger moved since the reserves were prepared".  The QuorumBegin anchors
  ;; the hash the reserves commit to, which need not be the tip.
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a9" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d9")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (dw (nd:wallet-open-deposit w id)))
      (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
      (let* ((reserves (nd:prepare-quorum a la :ruleset "one-vault-v10")) (anchor (rs:reserves-ledger-hash reserves)))
        (nd:credit-onchain a la dw 1000 :txid (u:sha256 (hx "79")))
        (check "the ledger moved after prepare" (not (equalp anchor (up:chain-hash (nd::tip la)))))
        (nd:rotate-vault a la :timeout 20)
        (multiple-value-bind (qb r2) (nd:begin-quorum a la)
          (let ((o (op:decode-operation (up:update-message qb))))
            (check "rotation commits" (eq (op:operation-type o) :quorum-begin))
            (check-equal "QuorumBegin anchors the prepared hash" (op:field o :ledger-hash) anchor)
            (check-equal "and the reserves it promotes are the prepared ones" (rs:reserves-address r2) (rs:reserves-address reserves))
            (check-equal "it names the prepared ruleset" (op:field o :protocol-version) "one-vault-v10")
            (check-equal "so a verifier rebuilding from it gets the funded address"
                         (rs:reserves-address (nd::disputed-reserves b (nd:find-record b id))) (rs:reserves-address reserves))
            (check-equal "cosigners replicated it" (lg:ledger-sequence (nd:record-ledger (nd:find-record b id)))
                         (up:update-seq qb))))))))


(with-gate ("DEP-02 sequence: a skip on our chain is disputed as non-conforming, a gap is fetched")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111171) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222272) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333373) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444474) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:skip" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "5c1f")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((rb (nd:find-record b id)) (lb (nd:record-ledger rb))
           (stray (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                  :seq (+ 5 (lg:ledger-sequence lb)) :prev-hash (u:sha256 (hx "e15e"))
                                                  :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx "01")) 0 16))))))
                    (up:sign-operator u (nd::node-priv a)) u))
           (skip (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                 :seq (+ 2 (lg:ledger-sequence lb)) :prev-hash (lg:ledger-chain-tip lb)
                                                 :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx "01")) 0 16))))))
                   (up:sign-operator u (nd::node-priv a)) u)))
      (ignore-errors (nd::handle-update b (w:update-event (nd::node-keypair a) stray)))
      (check "a gap (previous_hash names nothing we hold) is not disputed" (null (disputing-p b id)))
      (ignore-errors (nd::handle-update b (w:update-event (nd::node-keypair a) skip)))
      (check "a skip chained onto our tip is disputed" (disputing-p b id))
      ;; the grounds: still pending, or already in the QuorumRemoval b recorded
      (let* ((pending (gethash id (nd::node-pending-removals b)))
             (rm (nd::record-latest rb :quorum-removal))
             (text (or (first (getf pending :proofs)) (and rm (op:field (op:decode-operation (up:update-message rm)) :removal-proofs)))))
        (check "as a non-conforming update" (and text (search "NonConformingUpdate" text))))
      (check "the skip proof verifies against the canonical history"
             (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) skip)
                                              (reverse (nd:record-history rb)))))))


(with-gate ("red team: an operator cannot spend a depositor's funds without its authorization")
  ;; Depositor authorization (the witness), the nonce window and the operation's
  ;; expiry are ledger rules (DEP-16), not operator courtesy: cosigners refuse an
  ;; update that breaks them.  A (operator) plays the adversary: it builds updates
  ;; straight through APPEND-OPERATION, skipping its own request checks.
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111171) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222272) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333373) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444474) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a7" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d7")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w1 (nd:make-wallet :priv (tk 55555555555555555575) :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666666676) :bus bus))
           (d1 (nd:wallet-open-deposit w1 id)) (d2 (nd:wallet-open-deposit w2 id))
           (balance (lambda () (lg:deposit-balance (lg:find-deposit (nd:record-ledger la) d1)))))
      (nd:credit-onchain a la d1 100000 :txid (u:sha256 (hx "c0ffee7")))
      ;; An operator whose own validator would stop it: what is tested is its members.
      (setf (getf (nd::node-adversary a) :sign-invalid) t)
      ;; 1. No witness at all.
      (let ((forged (list :type :transfer-lock :transfer-nonce (u:sha256 (hx "a1")) :source-deposit-id d1 :destination-deposit-id d2
                          :amount 50000 :fee 0 :completion-script "sha256(00)" :timeout-height (+ *height* 100)
                          :transfer-id (u:sha256 (hx "a2")) :nonce 424242 :expiry (+ *height* 144) :witness '())))
        (check-signals "a TransferLock without the depositor's witness is refused" nd:node-error (nd:append-operation a la forged))
        (check-equal "the depositor's balance is untouched" (funcall balance) 100000))
      ;; 2. Replay the depositor's own, validly signed TransferLock.
      (multiple-value-bind (tid pre) (nd:wallet-transfer w1 id d1 d2 30000 :height *height*)
        (nd:wallet-complete-transfer w1 id tid pre))
      (check-equal "the genuine transfer settled" (funcall balance) 69938)
      (let ((signed (find-if (lambda (u) (eq :transfer-lock (op:operation-type (op:decode-operation (up:update-message u)))))
                             (nd:record-history la))))
        (check-signals "a replay of the depositor's signed TransferLock is refused" nd:node-error
                       (nd:append-operation a la (op:decode-operation (up:update-message signed))))
        (check-equal "the replay moved nothing" (funcall balance) 69938))
      ;; 3. A validly signed lock whose expiry has passed.
      (let ((*height* (- *height* 300)))   ; the wallet signs expiry = its height + 144
        (handler-case (nd:wallet-transfer w1 id d1 d2 1000 :height *height*) (error () nil)))
      (check-equal "an expired signed operation moved nothing" (funcall balance) 69938)
      ;; 4. A colluding majority (B, C cosign blind) commits a lock with no witness.
      ;;    The honest replica (D) must prove it and dispute.
      (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) t))
      (let ((forged (list :type :transfer-lock :transfer-nonce (u:sha256 (hx "b1")) :source-deposit-id d1 :destination-deposit-id d2
                          :amount 60000 :fee 0 :completion-script "sha256(00)" :timeout-height (+ *height* 100)
                          :transfer-id (u:sha256 (hx "b2")) :nonce 515151 :expiry (+ *height* 144) :witness '())))
        (let ((u (nd:append-operation a la forged)))
          (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) nil))
          (setf (getf (nd::node-adversary a) :sign-invalid) nil)
          (check "the colluding majority committed it" (and u (= (up:update-seq u) (lg:ledger-sequence (nd:record-ledger la)))))
          (check "the honest replica disputes the ledger" (disputing-p d id))
          (check "a NonConformingUpdate proof of it verifies on the history before it"
                 (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) u)
                                                  (remove u (reverse (nd:record-history la)))))
          (check "the same update, signed by the depositor, would not be proof"
                 (not (fr:verify-non-conforming-update
                       (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) (find-if (lambda (x) (eq :transfer-lock (op:operation-type (op:decode-operation (up:update-message x))))) (nd:record-history la) :from-end t))
                       (reverse (nd:record-history la))))))))))


(with-gate ("red team: a member cannot freeze an honest ledger by 'equivocating' itself")
  ;; B, a quorum member of A's ledger, signs two different updates at the next
  ;; sequence, chained onto A's tip and carrying A's id, and broadcasts an
  ;; equivocation proof accusing itself.  Only the operator's equivocation is
  ;; fraud on a ledger: C and D must not dispute A.
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111181) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222282) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333383) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444484) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a8" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d8")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((tip (first (nd:record-history la)))
           (mk (lambda (tag)
                 (let ((u (up:make-signed-update :operator-id (nd:node-pubkey b) :ledger-id (u:hex->bytes id)
                                                 :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip) :block-height *height*
                                                 :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
                   (up:sign-operator u (nd::node-priv b)) u)))
           (proof (fr:make-equivocation-proof (nd:node-pubkey b) (u:hex->bytes id) (funcall mk "01") (funcall mk "02"))))
      (check "the pair is two different, validly signed updates by B on A's chain"
             (and (up:verify-operator-signature (funcall mk "01")) (not (equalp (up:content-hash (funcall mk "01")) (up:content-hash (funcall mk "02"))))))
      (check "the proof does not verify: B is not A's operator"
             (not (fr:verify-equivocation proof (reverse (nd:record-history la)))))
      ;; The same with a non-conforming update: B signs one that breaks the rules.
      (let* ((bad (funcall mk "03"))
             (nc (fr:make-non-conforming-update-proof (nd:node-pubkey b) (u:hex->bytes id) bad)))
        (check "a non-conforming update signed by a member is not proof against the ledger"
               (not (fr:verify-non-conforming-update nc (reverse (nd:record-history la)))))
        (nd:broadcast-fraud b nc))
      (nd:broadcast-fraud b proof)
      (check "no honest member disputes A" (notany (lambda (m) (disputing-p m id)) (list c d)))
      ;; And the operator's own equivocation still is.
      (let* ((mk-a (lambda (tag)
                     (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                     :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip) :block-height *height*
                                                     :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
                       (up:sign-operator u (nd::node-priv a)) u))))
        (check "the operator's equivocation still verifies"
               (fr:verify-equivocation (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) (funcall mk-a "01") (funcall mk-a "02"))
                                       (reverse (nd:record-history la))))))))


(defvar *l3* nil "The contagion gate's second ledger of the attacking operator.")

(with-gate ("contagion: a colluding cosigner is disputed on the ledger it operates (DEP-19 §5-6)")
  ;; L1: A operates; B, C, D cosign.  L2: B operates; C, D, E cosign (honest majority D, E).
  ;; B and C cosign blind, so A's witness-less lock on L1 commits.  D (an honest
  ;; replica of L1) proves it, and proves B's cosignature against L2: L2's honest
  ;; members D and E dispute B's own ledger.  E holds no replica of L1: it rebuilds
  ;; the fault's prefix from the relay.
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111191) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222292) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333393) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444494) :bus bus :height-fn hf))
         (e (nd:make-node :priv (tk 55555555555555555595) :bus bus :height-fn hf))
         (l1 (nd:open-ledger a :reserves-id "genesis:c1" :reserves 15600000 :collateral 15600000))
         (l2 (nd:open-ledger b :reserves-id "genesis:c2" :reserves 15600000 :collateral 15600000))
         (id1 (nd:record-id-hex l1)) (id2 (nd:record-id-hex l2)))
    (dolist (m (list c d e)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a l1 (nd:node-pubkey m) :member-ledger-id (if (eq m b) id2 (nd::node-member-ledger-hex m))))
    (nd:begin-quorum a l1 :funding-txid (u:sha256 (hx "c1")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 15600000)
    (dolist (m (list c d e)) (nd:add-member b l2 (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum b l2 :funding-txid (u:sha256 (hx "c2")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 15600000)
    ;; L3: A's second ledger (C, D, E cosign; honest majority D, E).  Operator contagion.
    (setf *l3* (nd:open-ledger a :reserves-id "genesis:c6" :reserves 15600000 :collateral 15600000))
    (dolist (m (list c d e)) (nd:add-member a *l3* (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a *l3* :funding-txid (u:sha256 (hx "c7")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 15600000)
    (let* ((w (nd:make-wallet :priv (tk 66666666666666666696) :bus bus)) (w2 (nd:make-wallet :priv (tk 77777777777777777797) :bus bus))
           (d1 (nd:wallet-open-deposit w id1)) (d2 (nd:wallet-open-deposit w2 id1)))
      (nd:credit-onchain a l1 d1 100000 :txid (u:sha256 (hx "c3")))
      (setf (getf (nd::node-adversary a) :sign-invalid) t)
      (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) t))
      (let ((forged (list :type :transfer-lock :transfer-nonce (u:sha256 (hx "c4")) :source-deposit-id d1 :destination-deposit-id d2
                          :amount 90000 :fee 0 :completion-script "sha256(00)" :timeout-height (+ *height* 100)
                          :transfer-id (u:sha256 (hx "c5")) :nonce 818181 :expiry (+ *height* 144) :witness '())))
        (let ((u (nd:append-operation a l1 forged)))
          (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) nil))
          (setf (getf (nd::node-adversary a) :sign-invalid) nil)
          (check "B and C's cosignatures committed the forged lock on L1"
                 (and u (subsetp (list (nd:node-pubkey b) (nd:node-pubkey c)) (mapcar #'up:cosig-pubkey (up:update-cosignatures u)) :test #'equalp)))
          (check "the honest replica D disputes L1" (disputing-p d id1))
          (check "contagion: D disputes L2, the ledger B operates" (disputing-p d id2))
          (check "contagion: E, with no replica of L1, disputes L2 too" (disputing-p e id2))
          (check "operator contagion: D and E dispute L3, the operator A's other ledger"
                 (every (lambda (m) (disputing-p m (nd:record-id-hex *l3*))) (list d e)))
          (let* ((prefix (remove u (reverse (nd:record-history l1))))
                 (qb (nd::governing-quorum-begin-seq l1 (up:update-seq u))))
            (check "the proof against B verifies"
                   (fr:verify-non-conforming-cosignature (fr:make-non-conforming-cosignature-proof (nd:node-pubkey b) (u:hex->bytes id2) u qb) prefix))
            (check "the proof against A, its operator, presented on L3, verifies"
                   (fr:verify-non-conforming-cosignature (fr:make-non-conforming-cosignature-proof (nd:node-pubkey a) (u:hex->bytes (nd:record-id-hex *l3*)) u qb) prefix))
            ;; In a copy whose cosignature by B carries another ledger hash, B signed nothing: D
            ;; accuses the others, and not B.
            (let ((copy (up:decode-update (up:encode-update u))) (key (subseq (nd:node-pubkey-hex b) 0 8)))
              (flet ((accusations (v)
                       (let ((before (length (nd:node-log d))))
                         ;; D has removed B and A from the ledgers they operated (above), so its
                         ;; replicas no longer name them; their advertisements still would.
                         (sb-int:encapsulate 'nd::ledgers-operated-by 'adverts
                                             (lambda (f n key &rest kw)
                                               (cond ((equalp key (nd:node-pubkey b)) (list id2))
                                                     ((equalp key (nd:node-pubkey a)) (list (nd:record-id-hex *l3*)))
                                                     (t (apply f n key kw)))))
                         (unwind-protect (nd::broadcast-cosigner-contagion d (nd:find-record d id1) v)
                           (sb-int:unencapsulate 'nd::ledgers-operated-by 'adverts))
                         (let ((new (subseq (nd:node-log d) 0 (- (length (nd:node-log d)) before))))
                           (list (count-if (lambda (line) (search (format nil "contagion: ~a" key) (princ-to-string line))) new)
                                 (plusp (count-if (lambda (line) (search "contagion: " (princ-to-string line))) new)))))))
                (setf (up:cosig-member-ledger-hash (find (nd:node-pubkey b) (up:update-cosignatures copy) :key #'up:cosig-pubkey :test #'equalp)) (u:sha256 (hx "a3")))
                (check-equal "contagion names B for its own signature" (accusations u) '(1 t))
                (check-equal "and not for one altered in a copy" (accusations copy) '(0 t))))
            (check "a proof against D, who did not cosign it, does not"
                   (not (fr:verify-non-conforming-cosignature (fr:make-non-conforming-cosignature-proof (nd:node-pubkey d) (u:hex->bytes id2) u qb) prefix)))
            (check "nor one against a conforming update B cosigned"
                   (not (fr:verify-non-conforming-cosignature
                         (fr:make-non-conforming-cosignature-proof (nd:node-pubkey b) (u:hex->bytes id2) (second (nd:record-history l1)) qb)
                         (remove-if (lambda (x) (>= (up:update-seq x) (up:update-seq (second (nd:record-history l1))))) prefix))))))))))


;; DEP-03 Rotation ordering and §Fee ladder: the operator records the QuorumBegin naming every
;; rung (each anchored at the tip it extends), cosigners rebuild the unsigned ladder byte for byte,
;; and only then do members sign the rungs (rotation_sign carries the final QuorumBegin).
(with-gate ("DEP-03 rotation: the QuorumBegin names the ladder, members rebuild it, and sign only after it is final")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (sent '())
         (a (nd:make-node :priv (tk 11111111111111111181) :bus bus :height-fn hf
                          :broadcast-fn (lambda (bytes) (push (btx:tx-txid (btx:parse-tx (cl-consensus.wire:make-reader bytes))) sent) t)))
         (b (nd:make-node :priv (tk 22222222222222222282) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333383) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444484) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:rot" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "70f0")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
    (check-signals "a second QuorumBegin without a rotation is refused (no fresh vault)" nd:node-error
      (nd:begin-quorum a la :funding-txid (u:sha256 (hx "70f1")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (multiple-value-bind (txid sats) (nd:rotate-vault a la :timeout 20)
      (check "rotate-vault plans rung 0" (and txid t))
      (check-equal "the new vault is the old less the DEP-03 fee (five vault keys, one P2TR output and the anchor)"
                   sats (- 39000 (* 2 (rot:rotation-vsize 5 '(34 34) nil))))
      (check "it is remembered until its QuorumBegin" (nd:pending-rotation a la))
      (check "nothing is signed or broadcast before the QuorumBegin (DEP-03 Rotation ordering)"
             (and (null sent) (null (getf (nd:pending-rotation a la) :rungs))))
      ;; Planned but unrecorded, nothing signed: a second rotate-vault plans again on this tip
      ;; (a stale plan's exit cutoff ages out of the window its QuorumBegin may name).
      (check-equal "a second rotate-vault re-plans an unrecorded rotation, on the same tip the same rung"
                   (nd:rotate-vault a la :timeout 5) txid)
      (check "and it is still the pending rotation" (nd:pending-rotation a la))
      (multiple-value-bind (u r2 rtxid) (nd:begin-quorum a la)
        (declare (ignore r2))
        (let* ((o (op:decode-operation (up:update-message u)))
               (rungs (fr:rotation-rungs o)))
          (check-bytes "the QuorumBegin names rung 0 as its new outpoint" (op:field o :new-outpoint-txid) (first rungs))
          (check-equal "at vout 0" (op:field o :new-outpoint-vout) 0)
          (check-equal "four rungs (DEP-03 §Fee ladder)" (length rungs) 4)
          (check-bytes "rung 0 is what was broadcast" rtxid (first rungs))
          (check-equal "its amounts sum to rung 0's new vault" (+ (op:field o :amount) (op:field o :collateral-amount)) (* 1000 sats))
          (check "the rotation is no longer pending" (null (nd:pending-rotation a la)))
          (check "rung 0 was broadcast once its rungs were signed" (member (first rungs) sent :test #'equalp))
          (check "cosigned by the members" (>= (length (up:update-cosignatures u)) 2))
          (let ((held (some (lambda (m) (gethash (first rungs) (nd::node-inflight-rotations m))) (list b c d))))
            (check "cosigners hold every signed rung (Kind 9107) to rebroadcast and bump" (and held (= (length (getf held :rungs)) 4) (every #'identity (getf held :rungs))))
            (let ((signed (mapcar (lambda (b) (btx:parse-tx (cl-consensus.wire:make-reader b))) (getf held :rungs))))
              (check "every signed rung's anchor is the QuorumBegin's previous_hash"
                     (every (lambda (tx) (equalp (rot:anchor-of tx) (up:update-prev-hash u))) signed))
              (check "every replica finds rung 0 and rung 3 answered by the QuorumBegin"
                     (every (lambda (m) (and (nd::authorised-spend-p m (nd:find-record m id) (first signed))
                                             (nd::authorised-spend-p m (nd:find-record m id) (fourth signed))))
                            (list b c d)))
              (check "an unanchored spend of the same vault is answered by nothing"
                     (not (nd::authorised-spend-p b (nd:find-record b id)
                                                  (btx:make-tx :version 2 :locktime 0 :segwit-p t :inputs (btx:tx-inputs (first signed))
                                                               :outputs (butlast (btx:tx-outputs (first signed)))
                                                               :witnesses (btx:tx-witnesses (first signed)))))))))
        ;; cosigners rebuild the ladder; any change is refused
        (let* ((rb (nd:find-record b id)) (view (nd::pre-update-view rb (up:update-seq u)))
               (o (op:decode-operation (up:update-message u)))
               (rungs (nd::expected-ladder b view o (up:update-block-height u) (up:update-prev-hash u))))
          (flet ((refused (txs) (handler-case (progn (nd::check-rotation-rungs b view o txs (up:update-block-height u)) nil) (error () t)))
                 (tweak (tx &key outputs locktime) (btx:make-tx :version 2 :locktime (or locktime (btx:tx-locktime tx)) :segwit-p t
                                                                :inputs (btx:tx-inputs tx) :outputs (or outputs (btx:tx-outputs tx)) :witnesses (list nil))))
            (check "the rebuilt ladder is accepted" (not (refused rungs)))
            (check "a ladder missing a rung is refused" (refused (butlast rungs)))
            (check "rungs in another order are refused" (refused (reverse rungs)))
            (check "a rung with another anchor is refused"
                   (refused (cons (tweak (first rungs) :outputs (append (butlast (btx:tx-outputs (first rungs)))
                                                                         (list (btx:make-txout :value 0 :script (rot:anchor-script (u:sha256 (hx "0dd")))))))
                                  (rest rungs))))
            (check "a rung without its anchor is refused" (refused (cons (tweak (first rungs) :outputs (butlast (btx:tx-outputs (first rungs)))) (rest rungs))))
            (check "a rung paying elsewhere is refused"
                   (refused (cons (tweak (first rungs) :outputs (cons (btx:make-txout :value (btx:txout-value (first (btx:tx-outputs (first rungs))))
                                                                                      :script (rs:reserves-spk (nd::disputed-reserves b view)))
                                                                      (rest (btx:tx-outputs (first rungs)))))
                                  (rest rungs))))
            (check "a lock_time not the ladder's is refused" (refused (cons (tweak (first rungs) :locktime 99) (rest rungs))))))))))

(with-gate ("DEP-20 exits: a request settles at the next rotation; cancel, dust and expiry release")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111191) :bus bus :height-fn hf :broadcast-fn (lambda (bytes) bytes t)))
         (b (nd:make-node :priv (tk 22222222222222222292) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333393) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444494) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:exit" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (w (nd:make-wallet :priv (tk 77777777777777777797) :bus bus))
         (addr1 (cl-consensus.encoding:segwit-encode "bcrt" 0 (u:sha256 (hx "a1"))))   ; 32-byte program: p2wsh
         (addr2 (cl-consensus.encoding:segwit-encode "bcrt" 1 (u:sha256 (hx "a2")))))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "e0f0")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((dep (nd:wallet-open-deposit w id))
           (ledger (lambda () (nd:record-ledger la)))
           (bal (lambda () (let ((x (lg:find-deposit (funcall ledger) dep))) (list (lg:deposit-balance x) (lg:deposit-locked-balance x))))))
      (nd:credit-onchain a la dep 3000000 :txid (u:sha256 (hx "e0c1")))
      (let ((r1 (nd:wallet-exit w id dep 1000000 addr1 :height *height*))
            (r2 (nd:wallet-exit w id dep 200000 addr2 :height *height*))          ; 200 sats: dust, carried
            (r3 (nd:wallet-exit w id dep 500000 addr2 :height *height*)))
        (check "exit requests are appended and return their ids" (and r1 r2 r3 t))
        (check-equal "requests lock their amounts" (funcall bal) '(3000000 1700000))
        (check-signals "an exit beyond the available balance is refused" nd:node-error
          (nd:wallet-exit w id dep 1400000 addr1 :height *height*))
        (nd:wallet-exit-cancel w id dep (u:hex->bytes r3) :height *height*)
        (check-equal "a cancel releases its lock" (funcall bal) '(3000000 1200000))
        (check-signals "cancelling it twice is refused" nd:node-error
          (nd:wallet-exit-cancel w id dep (u:hex->bytes r3) :height *height*))
        (let ((r4 (nd:wallet-exit w id dep 400000 addr1 :height *height* :expires-at (+ *height* 2))))
          (declare (ignore r4))
          (check-equal "an expiring request locks too" (funcall bal) '(3000000 1600000))
          (incf *height* 3)
          (nd:wallet-open-deposit (nd:make-wallet :priv (tk 88888888888888888898) :bus bus) id)   ; any update past its height
          (check-equal "past expires_at_height it is released by the next update" (funcall bal) '(3000000 1200000)))
        (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
        (multiple-value-bind (txid sats) (nd:rotate-vault a la :timeout 20)
          (let* ((tx (btx:parse-tx (cl-consensus.wire:make-reader (u:hex->bytes (getf (nd:pending-rotation a la) :tx)))))
                 (outs (btx:tx-outputs tx)))
            (check-equal "the rotation pays the due exit after the new vault, then the anchor" (length outs) 3)
            (check-bytes "to the request's address" (btx:txout-script (second outs)) (nd:address->spk addr1))
            (check-equal "floor(amount / 1000) sats less the exit's own cost (DEP-20 §3)"
                         (btx:txout-value (second outs)) (- 1000 (* 2 (+ 9 34))))
            (check-equal "the vault pays the exit output and the rest of the fee"
                         sats (- 39000 (- 1000 (* 2 (+ 9 34))) (* 2 (rot:rotation-vsize 5 '(34 34 34) nil)))))
          (let* ((u (nd:begin-quorum a la))
                 (o (op:decode-operation (up:update-message u)))
                 (fee (- 39000 (- 1000 (* 2 (+ 9 34))) sats (* 2 (+ 9 34)))))
            (check "the exit rotation is laddered too" (= (length (fr:rotation-rungs o)) 4))
            (check-bytes "the QuorumBegin names the rotation" (op:field o :new-outpoint-txid) txid)
            (check-equal "and records its exit outputs" (op:field o :exit-outputs) (list (list dep 1000000 1)))
            (check "with its cutoff" (integerp (op:field o :exit-cutoff-height)))
            (check-equal "collateral bears the fee (DEP-20 §3)" (op:field o :collateral-amount) (- 23400000 (* 1000 fee)))
            (check-equal "and reserves fall only by the exit" (op:field o :amount) (- 15600000 1000000))
            (check-equal "the settled exit is debited; the dust stays locked and pending" (funcall bal) '(2000000 200000))
            (check-equal "one request still pending (the dust)" (hash-table-count (lg:ledger-pending-exits (funcall ledger))) 1)
            (check "cosigned by members who rebuilt the same exits" (>= (length (up:update-cosignatures u)) 2))
            (check "every replica settled it identically"
                   (every (lambda (m) (equal (let ((x (lg:find-deposit (nd:record-ledger (nd:find-record m id)) dep)))
                                               (list (lg:deposit-balance x) (lg:deposit-locked-balance x)))
                                             '(2000000 200000)))
                          (list b c d)))))))))

(with-gate ("DEP-20 splice-in: the operator adds a UTXO at rotation; members verify and sign it")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (op-priv 11111111111111111171)
         (splice-txid (u:sha256 (hx "5911ce")))
         (op-spk (nd::p2tr-spk (up:x-only (up:compressed-pubkey (tk op-priv))) (u:octets)))
         (cf (lambda (txid vout) (cond ((and (equalp txid splice-txid) (= vout 2))
                                        (list :value-sats 70000 :confirmations 6 :spk op-spk))
                                       ((equalp txid (u:sha256 (hx "5f0f"))) (list :value-sats 39000 :confirmations 6))
                                       (t (list :value-sats 0 :confirmations 6)))))
         (a (nd:make-node :priv (tk op-priv) :bus bus :height-fn hf :chain-fn cf :broadcast-fn (lambda (b) b t)))
         (b (nd:make-node :priv (tk 22222222222222222272) :bus bus :height-fn hf :chain-fn cf))
         (c (nd:make-node :priv (tk 33333333333333333373) :bus bus :height-fn hf :chain-fn cf))
         (d (nd:make-node :priv (tk 44444444444444444474) :bus bus :height-fn hf :chain-fn cf))
         (la (nd:open-ledger a :reserves-id "genesis:splice" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "5f0f")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (multiple-value-bind (txid sats) (nd:rotate-vault a la :timeout 20 :splice (list splice-txid 2))
      (let* ((tx (btx:parse-tx (cl-consensus.wire:make-reader (u:hex->bytes (getf (nd:pending-rotation a la) :tx)))))
             (fee (* 2 (rot:rotation-vsize 5 '(34 34) t))))
        (check-equal "the rotation spends the vault and the splice" (length (btx:tx-inputs tx)) 2)
        (check-bytes "input 1 is the splice outpoint" (btx:txin-prev-hash (second (btx:tx-inputs tx))) splice-txid)
        (check-equal "the new vault adds the splice, less the fee" sats (- (+ 39000 70000) fee))
        (let* ((u (nd:begin-quorum a la)) (o (op:decode-operation (up:update-message u))))
          (check-bytes "the QuorumBegin names the rotation" (op:field o :new-outpoint-txid) txid)
          (check-bytes "and records the splice outpoint" (op:field o :splice-in-outpoint) (u:cat splice-txid (u:int->be 2 4)))
          (check-equal "and its amount" (op:field o :splice-in-amount) 70000000)
          (check-equal "the splice goes to collateral by default (DEP-20 §4)"
                       (op:field o :collateral-amount)
                       (+ (- 23400000 (* 1000 fee)) 70000000))
          (check "cosigned by members who verified both inputs" (>= (length (up:update-cosignatures u)) 2))
          (check-equal "every replica records the new totals"
                       (remove-duplicates (mapcar (lambda (m) (lg:ledger-collateral-amount (nd:record-ledger (nd:find-record m id)))) (list b c d)))
                       (list (op:field o :collateral-amount))))))))

(with-gate ("DEP-20 §10 migration: an exit pays another ledger's cosigned offer, which credits it")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (chain (make-hash-table :test #'equalp))   ; (txid . vout) -> (:value-sats :confirmations :spk)
         (cf (lambda (txid vout) (or (gethash (cons txid vout) chain) (list :value-sats 39000 :confirmations 6))))
         (a (nd:make-node :priv (tk 11111111111111111161) :bus bus :height-fn hf :chain-fn cf :broadcast-fn (lambda (b) b t)))
         (b (nd:make-node :priv (tk 22222222222222222262) :bus bus :height-fn hf :chain-fn cf))
         (c (nd:make-node :priv (tk 33333333333333333363) :bus bus :height-fn hf :chain-fn cf))
         (d (nd:make-node :priv (tk 44444444444444444464) :bus bus :height-fn hf :chain-fn cf))
         (la (nd:open-ledger a :reserves-id "genesis:migr-src" :reserves 15600000 :collateral 23400000)) (src (nd:record-id-hex la))
         (lb (nd:open-ledger b :reserves-id "genesis:migr-dst" :reserves 15600000 :collateral 23400000)) (dst (nd:record-id-hex lb))
         (w (nd:make-wallet :priv (tk 77777777777777777767) :bus bus)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:m~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "a0a0")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
    (dolist (m (list a c d)) (unless (eq m a) (nd:open-ledger m :reserves-id (format nil "genesis:n~a" (nd:node-pubkey-hex m))))
      (nd:add-member b lb (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum b lb :funding-txid (u:sha256 (hx "b0b0")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((dep (nd:wallet-open-deposit w src)))
      (nd:credit-onchain a la dep 3000000 :txid (u:sha256 (hx "a0c1")))
      (multiple-value-bind (req offer) (nd:wallet-migrate w src dep 1000000 dst :height *height* :blocks-valid 288)
        (check "the destination's offer is cosigned by a member" (w:jget offer "cosign_signature"))
        (check "and verifies against the DEP-10 digest"
               (multiple-value-bind (terms signature) (nd::offer-terms-digest dst offer (nd:node-pubkey b))
                 (secp:schnorr-verify (up:x-only (u:hex->bytes (w:jget offer "cosigner_pubkey")))
                                      (lg:signed-offer-cosign-digest terms (nd:node-pubkey b) signature (u:hex->bytes (w:jget offer "cosigner_ledger_hash")))
                                      (u:hex->bytes (w:jget offer "cosign_signature")))))
        (check "the exit request expires 6 blocks before the offer's deadline"
               (equal (getf (gethash (u:hex->bytes req) (lg:ledger-pending-exits (nd:record-ledger la))) :expires-at)
                      (- (w:jget offer "deadline_block") 6)))
        (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
        (multiple-value-bind (txid) (nd:rotate-vault a la :timeout 20)
          (nd:begin-quorum a la)
          (let* ((tx (btx:parse-tx (cl-consensus.wire:make-reader (first (getf (gethash txid (nd::node-inflight-rotations a)) :rungs)))))
                 (out (second (btx:tx-outputs tx))))
            (check-equal "the rotation pays 1000 sats less the exit's own cost to the offer's address"
                         (btx:txout-value out) (- 1000 (* 2 (+ 9 34))))
            (check-bytes "(that address)" (btx:txout-script out) (nd:address->spk (w:jget offer "funding_address")))
            (setf (gethash (cons txid 1) chain) (list :value-sats (btx:txout-value out) :confirmations 2 :spk (btx:txout-script out)))
            (let ((r (nd:wallet-complete-offer w dst (w:jget offer "offer_id") (u:bytes->hex (reverse txid)) 1)))
              (check "the destination credits the migration on completion" r))
            (let ((d2 (lg:find-deposit (nd:record-ledger lb) (op:deposit-id (nd::wallet-descriptor w dst)))))
              (check-equal "with the output's value" (lg:deposit-balance d2) (* 1000 (- 1000 (* 2 (+ 9 34))))))
            (check-equal "and the source debited it" (lg:deposit-balance (lg:find-deposit (nd:record-ledger la) dep)) 2000000)
            (nd::complete-offer b lb (u:hex->bytes (w:jget offer "offer_id")) txid 1)
            (check-equal "a second completion credits nothing more"
                         (lg:deposit-balance (lg:find-deposit (nd:record-ledger lb) (op:deposit-id (nd::wallet-descriptor w dst))))
                         (* 1000 (- 1000 (* 2 (+ 9 34)))))))))))

(with-gate ("DEP-10 offer cosign digest of recorded offers: the shared vector (deposits-rust generated)")
  (let ((cur nil) (cases '()))
    (with-open-file (in (vector-path "offer_cosign.txt"))
      (loop for line = (read-line in nil) while line
            unless (or (zerop (length line)) (char= (char line 0) #\#))
              do (let* ((sp (position #\Space line)) (k (subseq line 0 sp)) (v (subseq line (1+ sp))))
                   (if (string= k "case") (push (setf cur (list (cons "case" v))) cases) (push (cons k v) (cdr cur))))))
    (dolist (c cases)
      (flet ((f (k) (cdr (assoc k c :test #'string=))))
        (check-equal (format nil "~a digest" (f "case"))
                     (u:bytes->hex (lg:offer-cosign-digest (f "ledger") (u:hex->bytes (f "offer")) (u:hex->bytes (f "deposit")) (u:hex->bytes (f "operator"))
                                                            (f "address") (parse-integer (f "deadline")) (u:hex->bytes (f "member_ledger_hash"))))
                     (f "digest"))))))

(with-gate ("DEP-20 §8 dormancy: a notice; at the rotation large dormant pk() deposits are spun out")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111151) :bus bus :height-fn hf :broadcast-fn (lambda (b) b t)))
         (b (nd:make-node :priv (tk 22222222222222222252) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333353) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444454) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:dorm" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (w1 (nd:make-wallet :priv (tk 77777777777777777751) :bus bus))
         (w2 (nd:make-wallet :priv (tk 77777777777777777752) :bus bus))
         (w3 (nd:make-wallet :priv (tk 77777777777777777753) :bus bus))
         (h0 *height*))
    (flet ((stage () (dolist (m (list b c d))
                       (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)
                                      :dormancy-blocks 5 :dormancy-notice-blocks 3))))
      (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
      (stage)
      (nd:begin-quorum a la :funding-txid (u:sha256 (hx "d0f0")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
      (let ((d1 (nd:wallet-open-deposit w1 id)) (d2 (nd:wallet-open-deposit w2 id)) (d3 (nd:wallet-open-deposit w3 id))
            (ledger (lambda () (nd:record-ledger la))))
        (nd:credit-onchain a la d1 3000000 :txid (u:sha256 (hx "d0c1")))
        (nd:credit-onchain a la d2 300000 :txid (u:sha256 (hx "d0c2")))     ; below the 680000 msat floor at 2 sat/vB
        (nd:credit-onchain a la d3 2000000 :txid (u:sha256 (hx "d0c3")))
        (setf *height* (+ h0 10))
        (check-signals "a notice less than dormancy_notice_blocks ahead is refused" error
          (nd:append-operation a la (list :type :dormancy-notice :rotation-height (+ h0 12))))
        (nd:append-operation a la (list :type :dormancy-notice :rotation-height (+ h0 13)))
        (check-signals "a second notice while one is outstanding is refused" error
          (nd:append-operation a la (list :type :dormancy-notice :rotation-height (+ h0 20))))
        (let ((r (nd:wallet-exit w3 id d3 1000000 (cl-consensus.encoding:segwit-encode "bcrt" 1 (u:sha256 (hx "e3"))) :height *height*)))
          (nd:wallet-exit-cancel w3 id d3 (u:hex->bytes r) :height *height*))   ; signed activity after the notice
        (setf *height* (+ h0 14))
        (check-equal "the bucket's spin-outs: only the large, dormant pk() deposit"
                     (mapcar #'first (lg:dormancy-spin-outs (funcall ledger) *height*)) (list d1))
        (stage)
        (multiple-value-bind (txid sats) (nd:rotate-vault a la :timeout 20)
          (declare (ignore txid))
          (let* ((tx (btx:parse-tx (cl-consensus.wire:make-reader (u:hex->bytes (getf (nd:pending-rotation a la) :tx)))))
                 (out (second (btx:tx-outputs tx))))
            (check-equal "the rotation pays the full balance to the deposit's key" (btx:txout-value out) 3000)
            (check-bytes "at the key-path P2TR of its pk() key"
                         (btx:txout-script out) (lg:pk-key-path-spk (nd::wallet-descriptor w1 id)))
            (let* ((u (nd:begin-quorum a la)) (o (op:decode-operation (up:update-message u))))
              (check-equal "the QuorumBegin records the spin-out" (op:field o :dormancy-outputs) (list (list d1 3000000 1)))
              (check-equal "the deposit is debited to zero" (lg:deposit-balance (lg:find-deposit (funcall ledger) d1)) 0)
              (check-equal "the small and the active deposits stay"
                           (list (lg:deposit-balance (lg:find-deposit (funcall ledger) d2)) (lg:deposit-balance (lg:find-deposit (funcall ledger) d3)))
                           '(300000 2000000))
              (check "the notice is consumed" (null (lg:ledger-dormancy-notice (funcall ledger))))
              (let* ((fee (- 39000 3000 sats)) (fv (- fee 86)))
                (check-equal "collateral pays the spin-out's own cost (DEP-20 §8.4)"
                             (op:field o :collateral-amount) (- 23400000 (* 1000 fv) 86000)))
              (check "members cosigned it" (>= (length (up:update-cosignatures u)) 2)))))))))

(with-gate ("DEP-20 §8.3 dormancy migration: offer, accept, notice, migration output, credit, splice")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (chain (make-hash-table :test #'equalp))
         (cf (lambda (txid vout) (or (gethash (cons txid vout) chain) (list :value-sats 39000 :confirmations 6))))
         (rotation nil)                  ; the source's, once it is on chain: a credit is judged by what it pays
         (outf (lambda (txid vout block) (declare (ignore block))
                 (let ((o (and rotation (equalp txid (btx:tx-txid rotation)) (nth vout (coerce (btx:tx-outputs rotation) 'list)))))
                   (if o (values :paid *height* (btx:txout-script o) (btx:txout-value o)) :absent))))
         (a (nd:make-node :priv (tk 11111111111111111141) :bus bus :height-fn hf :chain-fn cf :output-in-block outf :broadcast-fn (lambda (b) b t)))
         (b (nd:make-node :priv (tk 22222222222222222242) :bus bus :height-fn hf :chain-fn cf :output-in-block outf :broadcast-fn (lambda (b) b t)))
         (c (nd:make-node :priv (tk 33333333333333333343) :bus bus :height-fn hf :chain-fn cf :output-in-block outf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf :chain-fn cf :output-in-block outf))
         (la (nd:open-ledger a :reserves-id "genesis:msrc" :reserves 15600000 :collateral 23400000)) (src (nd:record-id-hex la))
         (lb (nd:open-ledger b :reserves-id "genesis:mdst" :reserves 15600000 :collateral 23400000))
         (w1 (nd:make-wallet :priv (tk 77777777777777777741) :bus bus))
         (h0 *height*))
    (dolist (m (list c d)) (nd:open-ledger m :reserves-id (format nil "genesis:x~a" (nd:node-pubkey-hex m))))
    (flet ((stage-a () (dolist (m (list b c d))
                         (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)
                                        :dormancy-blocks 5 :dormancy-notice-blocks 3)))
           (stage-b () (dolist (m (list a c d)) (nd:add-member b lb (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))))
      (stage-a) (nd:begin-quorum a la :funding-txid (u:sha256 (hx "e1f0")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
      (stage-b) (nd:begin-quorum b lb :funding-txid (u:sha256 (hx "e2f0")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
      (let ((d1 (nd:wallet-open-deposit w1 src)))
        (nd:credit-onchain a la d1 400000 :txid (u:sha256 (hx "e1c1")))      ; below the floor: migrates, not spun out
        (setf *height* (+ h0 10))
        (multiple-value-bind (manifest hash total) (nd::dormancy-offer a la)
          (check-equal "the offer lists the small dormant deposit" (mapcar (lambda (e) (getf e :deposit-id)) manifest) (list d1))
          (let* ((acc (nd::dormancy-accept b lb manifest (u:sha256 (hx "0f")) total :source-ledger (u:hex->bytes src)))
                 (accept-hex (up:encode-update acc)))
            (check "the receiver's members cosigned the accept" (>= (length (up:update-cosignatures acc)) 2))
            (let ((rqb (up:encode-update (nd::receiver-governing-quorum-begin a acc)))
                  (bare (let ((u (copy-structure acc)))   ; L4: the receiver's key alone, no quorum
                          (setf (up:update-cosignatures u) '())
                          (up:sign-operator u (nd::node-priv b))
                          (up:encode-update u))))
              (check-signals "L4: an accept with no receiver-quorum cosignatures is refused" error
                (nd:append-operation a la (list :type :dormancy-notice :rotation-height (+ h0 13)
                                                :migration-receiver (nd:node-pubkey b) :manifest-hash hash
                                                :migration-manifest manifest :dormancy-accept bare :receiver-quorum-begin rqb)))
              (check-signals "L4: a notice without the receiver's QuorumBegin is refused" error
                (nd:append-operation a la (list :type :dormancy-notice :rotation-height (+ h0 13)
                                                :migration-receiver (nd:node-pubkey b) :manifest-hash hash
                                                :migration-manifest manifest :dormancy-accept accept-hex)))
              (check-signals "a notice with another receiver's key is refused" error
                (nd:append-operation a la (list :type :dormancy-notice :rotation-height (+ h0 13)
                                                :migration-receiver (nd:node-pubkey c) :manifest-hash hash
                                                :migration-manifest manifest :dormancy-accept accept-hex
                                                :receiver-quorum-begin rqb)))
              (nd:append-operation a la (list :type :dormancy-notice :rotation-height (+ h0 13)
                                              :migration-receiver (nd:node-pubkey b) :manifest-hash hash
                                              :migration-manifest manifest :dormancy-accept accept-hex
                                              :receiver-quorum-begin rqb)))
            (check-equal "the accept names the receiver's own vault script"
                         (op:field (op:decode-operation (up:update-message acc)) :exit-address)
                         (rs:reserves-spk (nd::disputed-reserves b lb)))
            (stage-b)
            (check-signals "the receiver may not rotate while its accept is outstanding" error
              (progn (nd:rotate-vault b lb :timeout 20) (nd:begin-quorum b lb)))
            (nd::clear-rotation b lb)
            (setf *height* (+ h0 14))
            (stage-a)
            (multiple-value-bind (txid sats) (nd:rotate-vault a la :timeout 20)
              (declare (ignore sats))
              (let* ((tx (btx:parse-tx (cl-consensus.wire:make-reader (u:hex->bytes (getf (nd:pending-rotation a la) :tx)))))
                     (out (second (btx:tx-outputs tx)))
                     (u (nd:begin-quorum a la)) (o (op:decode-operation (up:update-message u))))
                (check-equal "the rotation pays the manifest total to the receiver's accept address"
                             (list (btx:txout-value out) (btx:txout-script out))
                             (list 400 (op:field (op:decode-operation (up:update-message acc)) :exit-address)))
                (check-equal "the QuorumBegin records the migration"
                             (list (length (op:field o :migration-manifest)) (op:field o :migration-vout)) '(1 1))
                (check-equal "the source debits the migrated deposit" (lg:deposit-balance (lg:find-deposit (nd:record-ledger la) d1)) 0)
                (let ((p (fr:uncredited-migration-proof (reverse (nd:record-history la)) (reverse (nd:record-history lb))
                                                        (u:sha256 (hx "b1")) (- h0 200))))
                  (check-equal "before crediting, the producer accuses the receiver"
                               (list (getf p :type) (getf p :accused)) (list :uncredited-onchain-payment (nd:node-pubkey-hex b))))
                (check-equal "the QuorumBegin names the notice it consumed"
                             (op:field o :consumed-notice)
                             (u:sha256 (up:update-message (find :dormancy-notice (reverse (nd:record-history la))
                                                               :key (lambda (x) (op:operation-type (op:decode-operation (up:update-message x))))))))
                (check-signals "a migration our chain does not show is not credited" error (nd::dormancy-credit b lb (nd:record-id-hex la)))
                (setf (gethash (cons txid 1) chain)
                      (list :value-sats 400 :confirmations 3 :spk (btx:txout-script out)))
                (check-signals "members cosign no credit of a migration our chain does not hold" error (nd::dormancy-credit b lb (nd:record-id-hex la)))
                (nd::clear-rotation b lb)
                (setf rotation tx)
                (nd::dormancy-credit b lb (nd:record-id-hex la))
                (check "after crediting, the producer accuses no one"
                       (null (fr:uncredited-migration-proof (reverse (nd:record-history la)) (reverse (nd:record-history lb))
                                                            (u:sha256 (hx "b1")) (- h0 200))))
                (check-equal "the receiver credits the deposit under its descriptor"
                             (lg:deposit-balance (lg:find-deposit (nd:record-ledger lb) d1)) 400000)
                (stage-b)
                (check-signals "the receiver's next rotation without the splice is refused" error
                  (progn (nd:rotate-vault b lb :timeout 20) (nd:begin-quorum b lb)))
                (nd::clear-rotation b lb)
                (stage-b)
                (nd:rotate-vault b lb :timeout 20 :splice (list txid 1))
                (let* ((ub (nd:begin-quorum b lb)) (ob (op:decode-operation (up:update-message ub))))
                  (check "the receiver's rotation splices the migration output in" (op:field ob :splice-in-outpoint))
                  (check "and closes the accept" (null (lg:ledger-dormancy-accept (nd:record-ledger lb))))
                  ;; The same QuorumBegin without the splice, signed by the receiver: NonConformingUpdate.
                  (let* ((m (op:decode-operation (up:update-message ub)))
                         (bad-op (loop for (k v) on m by #'cddr unless (member k '(:splice-in-outpoint :splice-in-amount)) append (list k v)))
                         (fault (up:make-signed-update :operator-id (up:update-operator-id ub) :ledger-id (up:update-ledger-id ub)
                                                       :seq (up:update-seq ub) :prev-hash (up:update-prev-hash ub)
                                                       :message (op:encode-operation bad-op) :block-height (up:update-block-height ub)
                                                       :block-hash (up:update-block-hash ub))))
                    (up:sign-operator fault (nd::node-priv b))
                    ;; DEP-23 §4: with its recorder's signature alone it is a draft, and proves nothing
                    (multiple-value-bind (ok why)
                        (fr:verify-proof (fr:make-non-conforming-update-proof (nd:node-pubkey b) (up:update-ledger-id ub) fault)
                                         :history (remove ub (reverse (nd:record-history lb))))
                      (check "a receiver QuorumBegin omitting the splice, short of its signatures, is a draft: no proof"
                             (and (not ok) (search "is a draft" why) t) why))
                    ;; with the signatures of the keys that signed the true one it is an update, and breaks a rule
                    (dolist (cs (up:update-cosignatures ub))
                      (let ((n (find (up:cosig-pubkey cs) (list a b c d) :key #'nd:node-pubkey :test #'equalp)))
                        (push (up:sign-cosignature fault (nd::node-priv n) (nd:node-pubkey n) (up:cosig-member-ledger-hash cs))
                              (up:update-cosignatures fault))))
                    (up:sign-operator fault (nd::node-priv b))
                    (multiple-value-bind (ok why)
                        (fr:verify-proof (fr:make-non-conforming-update-proof (nd:node-pubkey b) (up:update-ledger-id ub) fault)
                                         :history (remove ub (reverse (nd:record-history lb))))
                      (check (format nil "a receiver QuorumBegin omitting the splice is NonConformingUpdate (~a)" why) ok))))))))))))


(defclass flaky-bus (bus:mock-bus) ((failures :initarg :failures :accessor flaky-failures)))
(defmethod bus:bus-publish :around ((b flaky-bus) event)
  (if (and (= (ev-kind event) w:+kind-fraud-proof+) (plusp (flaky-failures b)))
      (progn (decf (flaky-failures b)) (error "relay refused the event"))
      (call-next-method)))
(defun ev-kind (e) (cl-nostr.event:event-kind e))

(with-gate ("a theft by a member nobody advertised is proven against the ledger the vault seated it with; one with no known ledger stays owed")
  ;; regtest 2026-12-22: a member whose own ledger had no quorum, so was never advertised, signed a theft;
  ;; every member saw it and none proved it, and the owed record was done with nothing sent.
  (let* ((bus (bus:make-mock-bus)) (h 1000)
         (privs (list 1000000007 2000000011 3000000019 4000000027))
         (pubs (mapcar #'up:compressed-pubkey (mapcar (lambda (p) (w:even-y-privkey (tk p))) privs)))
         (keyring (loop for priv in (mapcar (lambda (p) (w:even-y-privkey (tk p))) privs) for pub in pubs collect (cons (up:x-only pub) priv)))
         (r (rs:build-reserves :operator (first pubs) :members (rest pubs) :ledger-hash (u:sha256 (hx "ab"))
                               :quorum-expiry 5000 :network :signet))
         (amount 39000000) (vtxid (u:sha256 (hx "f00e")))
         (prevouts (vector (cons amount (rs:reserves-spk r))))
         (tx (let ((tx (rot:build-spend :prev-txid vtxid :prev-vout 0 :reserves-amount amount
                                        :destination-spk (u:octets 0 20 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20) :fee-rate 1)))
               (rot:attach-witness tx 0 r (rot:sign-vault tx 0 prevouts r (subseq keyring 0 3)))))
         (thief (nd:make-node :priv (tk (w:even-y-privkey (tk (second privs)))) :bus bus :height-fn (lambda () h)))
         (owner (nd:make-node :priv (tk 77777777771) :bus bus :height-fn (lambda () h)))
         (mine (nd:open-ledger thief :reserves-id "genesis:thief"))
         (vault (nd:open-ledger owner :reserves-id "genesis:owner"))
         (id (nd:record-id-hex vault)) (watcher owner))
    (declare (ignore mine))
    (nd:add-member owner vault (nd:node-pubkey thief) :member-ledger-id (nd::node-member-ledger-hex thief))
    (check "the thief's key is the vault's second voter" (equalp (nd:node-pubkey thief) (second pubs)))
    ;; the watcher is the vault's operator: it holds the vault's chain, and no ledger of the thief's
    (check "the watcher holds the vault's chain, and its QuorumAddMember" (nd::seated-ledgers watcher id (nd:node-pubkey thief)))
    (check "and not the thief's own ledger" (not (nd:find-record watcher (nd::node-member-ledger-hex thief))))
    (flet ((proofs () (count w:+kind-fraud-proof+ (bus:mock-bus-events bus) :key #'ev-kind))
           (entry (signer) (list :id id :qb 1 :tx (u:bytes->hex (btx:serialize-tx tx)) :height 990
                                 :block-hash (u:bytes->hex (u:sha256 (hx "98")))
                                 :prevouts (list (format nil "~a:~a" amount (u:bytes->hex (rs:reserves-spk r))))
                                 :signers (list (u:bytes->hex (up:x-only signer))) :published '())))
      (let ((key (nd::vault-spend-key id (btx:tx-txid tx))) (before (proofs)))
        (setf (gethash key (nd::node-reported-vault-spend watcher)) (entry (nd:node-pubkey thief)))
        (nd::publish-owed-vault-spends watcher)
        (check-equal "with nothing advertised, one proof, against the ledger the vault seated the thief with" (- (proofs) before) 1)
        (check "it names that ledger"
               (search (subseq (nd::node-member-ledger-hex thief) 0 8) (or (find-if (lambda (l) (search "proof against its ledger" l)) (nd::node-log watcher)) "")))
        ;; a signer of whom no ledger is known: owed, and never done with nothing sent
        (setf (gethash key (nd::node-reported-vault-spend watcher)) (entry (up:compressed-pubkey (tk 5555555551))) h 2000)
        (nd::publish-owed-vault-spends watcher)
        (let ((e (gethash key (nd::node-reported-vault-spend watcher))))
          (check "a theft with no known ledger is not done, 1,000 blocks on" (and e (not (getf e :done)) (null (getf e :published))))
          (check "and is said" (find-if (lambda (l) (search "VAULT SPEND UNPROVEN" l)) (nd::node-log watcher))))))))

;; DEP-06 §Spend challenge: that a challenge went unanswered is its challenger's word, at a date of its choosing.
(with-gate ("answer_by.json: a judge waits from when the challenge was published, shared with deposits-rust")
  (loop for c across (w:jget (w:parse-json (uiop:read-file-string (vector-path "answer_by.json"))) "cases")
        for kept = nil
        do (loop for s across (w:jget c "steps")
                 do (multiple-value-bind (until waits)
                        (if (w:jget s "challenged") (w:jget s "challenged") (nd::answer-by-height kept (w:jget s "proof") (w:jget s "w")))
                      (unless (or kept (eq t (w:jget s "unpublished"))) (setf kept until))
                      (check-equal (w:jget c "name") (list kept waits)
                                   (list (let ((u (w:jget s "until"))) (and (integerp u) u)) (eq t (w:jget s "waits"))))))))

(with-gate ("D3: a theft is owed until its proofs are published; a relay error never silences it")
  (let* ((dir (uiop:ensure-directory-pathname (scratch "cld-d3-~a" (scratch-id))))
         (bus (make-instance 'flaky-bus :failures 1))
         (privs (list 1000000007 2000000011 3000000019 4000000027))
         (pubs (mapcar #'up:compressed-pubkey (mapcar (lambda (p) (w:even-y-privkey (tk p))) privs)))
         (keyring (loop for priv in (mapcar (lambda (p) (w:even-y-privkey (tk p))) privs) for pub in pubs collect (cons (up:x-only pub) priv)))
         (r (rs:build-reserves :operator (first pubs) :members (rest pubs) :ledger-hash (u:sha256 (hx "aa"))
                               :quorum-expiry 5000 :network :signet))
         (amount 39000000) (vtxid (u:sha256 (hx "f00d")))
         (prevouts (vector (cons amount (rs:reserves-spk r))))
         (tx (let ((tx (rot:build-spend :prev-txid vtxid :prev-vout 0 :reserves-amount amount
                                        :destination-spk (u:octets 0 20 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20) :fee-rate 1)))
               (rot:attach-witness tx 0 r (rot:sign-vault tx 0 prevouts r (subseq keyring 0 3)))))
         (thief (second pubs)) (thief-ledger (u:bytes->hex (u:sha256 (hx "77"))))
         (node (nd:make-node :priv (tk 99999999999) :bus bus :height-fn (lambda () 1000) :data-dir dir))
         (spent-id (u:bytes->hex (u:sha256 (hx "55"))))
         (key (nd::vault-spend-key spent-id (btx:tx-txid tx)))
         (entry (list :id spent-id :qb 1 :tx (u:bytes->hex (btx:serialize-tx tx)) :height 990
                      :block-hash (u:bytes->hex (u:sha256 (hx "99")))
                      :prevouts (list (format nil "~a:~a" amount (u:bytes->hex (rs:reserves-spk r))))
                      :signers (list (u:bytes->hex (up:x-only thief))) :published '())))
    ;; the thief advertises a ledger it operates
    (let ((ad (make-hash-table :test 'equal)))
      (setf (gethash "ledger_id" ad) thief-ledger (gethash "operator_pubkey" ad) (u:bytes->hex thief))
      (bus:bus-publish bus (w:advertisement-event (w:nostr-keypair (tk (w:even-y-privkey (tk (second privs))))) ad)))
    (setf (gethash key (nd::node-reported-vault-spend node)) entry)
    (flet ((proofs () (count w:+kind-fraud-proof+ (bus:mock-bus-events bus) :key #'ev-kind)))
      (nd::publish-owed-vault-spends node)
      (check-equal "the first publish fails at the relay: nothing published" (proofs) 0)
      (check "the theft is still owed, not marked done"
             (let ((e (gethash key (nd::node-reported-vault-spend node)))) (and e (not (getf e :done)) (null (getf e :published)))))
      (nd::publish-owed-vault-spends node)
      (check-equal "the next pass publishes the proof against the thief's ledger" (proofs) 1)
      (nd::publish-owed-vault-spends node)
      (check-equal "and does not publish it twice" (proofs) 1)
      ;; one proof, naming the thief in the form its ledger advertises its key in: never one for each form
      (check-equal "the proof names the thief as its ledger does"
                   (mapcar (lambda (e) (getf (fr:json->broadcast (w:parse-json (cl-nostr.event:event-content e))) :accused))
                           (remove w:+kind-fraud-proof+ (bus:mock-bus-events bus) :key #'ev-kind :test-not #'eql))
                   (list (u:bytes->hex thief)))
      (nd::save-vault-watch node)
      (let ((again (nd:make-node :priv (tk 99999999999) :bus (bus:make-mock-bus) :height-fn (lambda () 1000) :data-dir dir)))
        (nd::load-vault-watch again)
        (check "the owed theft and what was published survive a restart"
               (let ((e (gethash key (nd::node-reported-vault-spend again))))
                 (and e (= 1 (length (getf e :published))))))))
    ;; a spend we cannot judge holds the scan height below its block
    (let* ((n2 (nd:make-node :priv (tk 88888888888) :bus (bus:make-mock-bus) :height-fn (lambda () 1000)
                             :spender-fn (lambda (from to ops) (declare (ignore from to ops))
                                           (list (list :txid vtxid :vout 0 :tx "zz" :height 980)))))
           (rec (nd:open-ledger n2 :reserves-id "genesis:x")))
      (setf (nd::node-vault-scanned n2) 900)
      (handler-bind ((warning #'muffle-warning))
        (let ((nd::*vault-spend-grace-blocks* 3))
          (let ((orig (fdefinition 'nd::vault-watch-targets)) (rec (nd:find-record n2 (nd:record-id-hex rec))))
            (setf (fdefinition 'nd::vault-watch-targets) (lambda (node) (declare (ignore node)) (list (list rec 1 vtxid 0))))
            (unwind-protect (nd:drive-vault-watch n2)
              (setf (fdefinition 'nd::vault-watch-targets) orig)))))
      (check "a spend that failed to judge holds the scan below its block" (< (nd::node-vault-scanned n2) 980)))
    (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore)))

;;; A reorganisation below the scan height: the watch had read those blocks, and never read them again, so a theft
;;; the new chain confirms there went unseen (both implementations, until 2026-12-22; deposits-rust's
;;; a_theft_a_reorganisation_puts_below_the_scan_is_found).
(with-gate ("a theft a reorganisation puts below the vault watch's scan height is read")
  (let* ((dir (uiop:ensure-directory-pathname (format nil "/tmp/cld-reorg-~a" (scratch-id))))
         (vtxid (u:sha256 (hx "f00f"))) (height 1000) (fork 0) (spend-at nil) (judged '())
         (hash-at (lambda (h) (u:sha256 (u:cat (u:octets (ldb (byte 8 8) h) (ldb (byte 8 0) h)) (if (>= h 970) (u:octets fork) (u:octets 0))))))
         (n (nd:make-node :priv (tk 66666666661) :bus (bus:make-mock-bus) :height-fn (lambda () height) :data-dir dir
                          :block-hash-fn hash-at
                          :spender-fn (lambda (from to ops) (declare (ignore ops))
                                        (when (and spend-at (<= from spend-at to))
                                          (list (list :txid vtxid :vout 0 :tx "00" :height spend-at :block-hash (funcall hash-at spend-at)))))))
         (rec (nd:open-ledger n :reserves-id "genesis:reorg")))
    (setf (nd::node-vault-scanned n) 900)
    (flet ((pass ()
             (let ((targets (fdefinition 'nd::vault-watch-targets)) (note (fdefinition 'nd::note-vault-spend))
                   (rec (nd:find-record n (nd:record-id-hex rec))))
               (setf (fdefinition 'nd::vault-watch-targets) (lambda (node) (declare (ignore node)) (list (list rec 1 vtxid 0)))
                     (fdefinition 'nd::note-vault-spend) (lambda (node rec spend &optional qb) (declare (ignore node rec qb)) (push (getf spend :height) judged) nil))
               (unwind-protect (nd:drive-vault-watch n)
                 (setf (fdefinition 'nd::vault-watch-targets) targets (fdefinition 'nd::note-vault-spend) note)))))
      (pass)
      (check-equal "the watch read to the grace depth, and nothing was spent" (list (nd::node-vault-scanned n) judged) '(997 ()))
      ;; the blocks from 970 up are other blocks now, and the vault is spent in the one at 975
      (setf fork 1 spend-at 975 height 1001)
      (pass)
      (check "the theft in the reorganised block is judged" (member 975 judged) judged)
      (check "and the scan stands at the grace depth again" (eql (nd::node-vault-scanned n) 998) (nd::node-vault-scanned n))
      (check "the block it read the spend from is remembered"
             (find 975 (getf (nd::node-vault-scan-marks n) :settled) :key #'second) (nd::node-vault-scan-marks n))
      (nd::save-vault-watch n)
      (let ((again (nd:make-node :priv (tk 66666666661) :bus (bus:make-mock-bus) :height-fn (lambda () height) :data-dir dir)))
        (nd::load-vault-watch again)
        (check-equal "and survives a restart" (nd::node-vault-scan-marks again) (nd::node-vault-scan-marks n))))
    (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore)))

;;; The watch's truth is the outpoint, not the scan (review 2026-12-22, /mnt/lisp/wt/scratch-review/wal/vw-attack.lisp):
;;; each of these thefts went unjudged, the scan's height past its block.  A world of one ledger whose vault V1
;;; (QuorumBegin 1, confirmed at 900) is rotated by R into V2 (QuorumBegin 2); the chain and the backend are ours.
(defun spend-of (txid)
  "A transaction spending output 0 of TXID, as hex, and its txid."
  (let ((tx (btx:make-tx :version 2 :locktime 0 :segwit-p nil
                         :inputs (list (btx:make-txin :prev-hash txid :prev-index 0 :script #() :sequence #xffffffff))
                         :outputs (list (btx:make-txout :value 1000 :script (u:octets #x51))))))
    (let ((bytes (btx:serialize-tx tx)))
      (values (u:bytes->hex bytes) (btx:tx-txid (btx:parse-tx (cl-consensus.wire:make-reader bytes)))))))

(defun outpoint-world (name &key (fork-at 2000) theft (theft-at 975) (tip2 1001) short-tip lie-once rotate-at late-qb (first-tip 1000)
                                independent joined-late)
  "Pass 1 at FIRST-TIP sees V1 unspent.  Then: the chain reorganises from FORK-AT (a chain of SHORT-TIP blocks
   first, if given), V1 is stolen at THEFT-AT (or, ROTATE-AT, rotated into V2 there and V2 stolen at THEFT-AT;
   LATE-QB: QuorumBegin 2 reaches us only after its block was read), LIE-ONCE: the backend answers the
   theft's block empty once; INDEPENDENT: QuorumBegin 2's vault is a coin of its own, confirmed at 950, not V1's
   rotation; JOINED-LATE: V1 is stolen before our first pass, whose scan starts above the theft.  Passes until
   the watch settles.  The heights of the spends judged."
  (let* ((v1 (u:sha256 (hx (format nil "~(~x~)" (sxhash name))))) (height first-tip) (fork 0) (judged '()) (lied nil) (knows-qb2 (not late-qb))
         (r-hex nil) (v2 nil) (spends '()))   ; (txid height tx-hex)
    (when rotate-at (multiple-value-setq (r-hex v2) (spend-of v1)))
    (when independent (setf v2 (u:sha256 (hx "1d1d"))))
    (let* ((hash-at (lambda (h) (and (<= h height) (or (null short-tip) (zerop fork) (<= h short-tip))
                                     (u:sha256 (u:cat (u:octets (ldb (byte 8 8) h) (ldb (byte 8 0) h)) (if (>= h fork-at) (u:octets fork) (u:octets 0)))))))
           (spent-at (lambda (txid) (let ((e (find txid spends :key #'first :test #'equalp))) (and e (<= (second e) height) (second e)))))
           (n (nd:make-node :priv (tk 66666666663) :bus (bus:make-mock-bus) :height-fn (lambda () height) :block-hash-fn hash-at
                            :chain-fn (lambda (txid vout) (declare (ignore vout))
                                        (let ((conf (cond ((equalp txid v1) 900) ((and v2 independent (equalp txid v2)) 950)
                                                          ((and v2 (equalp txid v2)) (funcall spent-at v1)))))
                                          (and conf (<= conf height) (not (funcall spent-at txid)) (list :value-sats 1000 :confirmations (- height conf -1)))))
                            :spender-fn (lambda (from to ops)
                                          (loop for (tx h hex) in spends
                                                when (and (<= from h to) (<= h height) (find tx ops :key #'car :test #'equalp))
                                                  append (if (and lie-once (not lied) (= h theft-at)) (progn (setf lied t) '())
                                                             (list (list :txid tx :vout 0 :tx hex :height h :block-hash (funcall hash-at h))))))))
           (rec (nd:open-ledger n :reserves-id (format nil "genesis:op-~a" name))))
      (setf (nd::node-vault-scanned n) (if joined-late 990 900))
      (when joined-late (push (list v1 theft-at (spend-of v1)) spends) (setf theft nil))
      (flet ((pass ()
               (let ((tg (fdefinition 'nd::vault-watch-targets)) (note (fdefinition 'nd::note-vault-spend))
                     (rec (nd:find-record n (nd:record-id-hex rec))))
                 (setf (fdefinition 'nd::vault-watch-targets)
                       (lambda (node) (declare (ignore node)) (append (list (list rec 1 v1 0)) (and v2 knows-qb2 (list (list rec 2 v2 0)))))
                       (fdefinition 'nd::note-vault-spend) (lambda (node rec spend &optional qb) (declare (ignore node rec qb)) (push (getf spend :height) judged) nil))
                 (unwind-protect (handler-bind ((warning #'muffle-warning)) (let ((nd::*vault-spend-grace-blocks* 3)) (nd:drive-vault-watch n)))
                   (setf (fdefinition 'nd::vault-watch-targets) tg (fdefinition 'nd::note-vault-spend) note)))))
        (pass)
        (when rotate-at (push (list v1 rotate-at r-hex) spends))
        (when theft (push (list (if rotate-at v2 v1) theft-at (spend-of (if rotate-at v2 v1))) spends))
        (setf fork 1 height (or short-tip tip2))
        (pass)
        (when short-tip (setf height tip2) (pass))
        (dotimes (i 3) (incf height) (pass))
        (when late-qb (setf knows-qb2 t) (dotimes (i 3) (incf height) (pass)))
        judged))))

(with-gate ("a vault's theft is judged however the scan missed its block: the outpoint is the truth")
  (check-equal "control: a reorganisation at 970, the theft at 975" (member 975 (outpoint-world "c" :fork-at 970 :theft t)) '(975))
  (check "a reorganisation 40 deep, the theft at 962" (member 962 (outpoint-world "deep" :fork-at 960 :theft t :theft-at 962)))
  (check "a reorganisation to a chain shorter than the scan height, then longer"
         (member 975 (outpoint-world "short" :fork-at 970 :theft t :short-tip 994 :tip2 1005)))
  (check "the backend answers the theft's block empty once" (member 1001 (outpoint-world "lie" :theft t :theft-at 1001 :tip2 1004 :lie-once t)))
  (check "a vault whose QuorumBegin reached us after its theft's block was read"
         (member 990 (outpoint-world "late" :theft t :rotate-at 985 :theft-at 990 :first-tip 980 :late-qb t)))
  (check-equal "nothing spent, nothing read twice: no theft is made up" (outpoint-world "none") '())
  (check "the old vault stolen beside a newer vault the operator funded otherwise"
         (member 1001 (outpoint-world "independent" :theft t :theft-at 1001 :tip2 1004 :lie-once t :independent t)))
  (check "a member that joined after the vault was stolen, and never saw it unspent"
         (member 950 (outpoint-world "joined" :theft-at 950 :joined-late t))))

;;; The reviewer's second attack (/mnt/lisp/wt/scratch-review/wal/vo-attack.lisp): a node with no marks at all (a new
;;; replica, a lost watch file) first holds a ledger whose only vault, confirmed at 900, was stolen at THEFT-AT, tip 1000.
(defun first-look (name &key (theft-at 950) scanned lie-unspent fail-other)
  (let* ((v1 (u:sha256 (hx (format nil "~(~x~)" (sxhash name))))) (v9 (u:sha256 (hx "9e9e"))) (height 1000) (judged '())
         (spends (list (list v1 theft-at (spend-of v1))))
         (hash-at (lambda (h) (and (<= h height) (u:sha256 (u:octets (ldb (byte 8 8) h) (ldb (byte 8 0) h))))))
         (n (nd:make-node :priv (tk 66666666672) :bus (bus:make-mock-bus) :height-fn (lambda () height) :block-hash-fn hash-at
                          :chain-fn (lambda (txid vout) (declare (ignore vout))
                                      (cond ((equalp txid v9) (if fail-other (error "no answer") (list :value-sats 1 :confirmations 10)))
                                            ((equalp txid v1) (and (or lie-unspent (> theft-at height)) (list :value-sats 1000 :confirmations (- height 900 -1))))))
                          :spender-fn (lambda (from to ops)
                                        (loop for (tx h hex) in spends
                                              when (and (<= from h to) (find tx ops :key #'car :test #'equalp) (not lie-unspent))
                                                append (list (list :txid tx :vout 0 :tx hex :height h :block-hash (funcall hash-at h)))))))
         (rec (nd:open-ledger n :reserves-id (format nil "genesis:fl-~a" name)))
         (other (nd:open-ledger n :reserves-id (format nil "genesis:fl2-~a" name))))
    (setf (nd::node-vault-scanned n) scanned)
    (dotimes (i 6)
      (let ((tg (fdefinition 'nd::vault-watch-targets)) (note (fdefinition 'nd::note-vault-spend)))
        (setf (fdefinition 'nd::vault-watch-targets) (lambda (node) (declare (ignore node)) (list (list rec 1 v1 0) (list other 1 v9 0)))
              (fdefinition 'nd::note-vault-spend) (lambda (node rec spend &optional qb) (declare (ignore node rec qb)) (push (getf spend :height) judged) nil))
        (unwind-protect (handler-bind ((warning #'muffle-warning)) (let ((nd::*vault-spend-grace-blocks* 3)) (nd:drive-vault-watch n)))
          (setf (fdefinition 'nd::vault-watch-targets) tg (fdefinition 'nd::note-vault-spend) note)))
      (incf height))
    (values judged (mapcar #'first (getf (nd::node-vault-scan-marks n) :seen)) (nd::vault-op-key v1 0) (nd::vault-op-key v9 0))))

(with-gate ("a vault never seen unspent is read from its QuorumBegin: a node with no marks, a theft below its first scan")
  (check "the theft at 990, inside the first scan" (member 990 (first-look "990" :theft-at 990)))
  (check "the theft at 960, below it" (member 960 (first-look "960" :theft-at 960)))
  (check "the theft at 950" (member 950 (first-look "950")))
  (check "control: a saved scan height of 900" (member 950 (first-look "950s" :scanned 900)))
  (multiple-value-bind (judged seen v1) (first-look "lie" :theft-at 1003 :lie-unspent t)
    ;; OPEN, and the release notes say so: the outpoint check and the block scan read one backend
    (check "a backend that always says unspent: nothing is judged, the vault is seen (the watch is as honest as its bitcoind)"
           (and (null judged) (member v1 seen :test #'string=))))
  (multiple-value-bind (judged seen v1 v9) (first-look "fail" :theft-at 1003 :fail-other t)
    (declare (ignore judged))
    (check "one ledger's unanswered vault costs only its own look" (and (member v1 seen :test #'string=) (not (member v9 seen :test #'string=))))))

;;; Review 2026-12-22: one cursor served both, and each vault newly learned of lowered it, so an upgraded node read
;;; every block back to its oldest QuorumBegin before its live watch moved again.  The read-back goes beside it, a
;;; few hundred blocks a pass, and a theft at the tip is judged in the first pass all the same.
(with-gate ("an upgraded node reads back beside its live watch, and judges a theft at the tip at once")
  (let* ((v1 (u:sha256 (hx "a9a9"))) (height 1000) (judged '()) (read 0) (theft-at 4995)
         (hash-at (lambda (h) (and (<= h height) (u:sha256 (u:octets (ldb (byte 8 8) h) (ldb (byte 8 0) h))))))
         (n (nd:make-node :priv (tk 66666666673) :bus (bus:make-mock-bus) :height-fn (lambda () height) :block-hash-fn hash-at
                          :chain-fn (lambda (txid vout) (declare (ignore vout))
                                      (and (equalp txid v1) (< height theft-at) (list :value-sats 1000 :confirmations (- height 900 -1))))
                          :spender-fn (lambda (from to ops)
                                        (incf read (1+ (- to from)))
                                        (and (<= from theft-at to) (find v1 ops :key #'car :test #'equalp) (<= theft-at height)
                                             (list (list :txid v1 :vout 0 :tx (spend-of v1) :height theft-at :block-hash (funcall hash-at theft-at)))))))
         (rec (nd:open-ledger n :reserves-id "genesis:upgraded")))
    ;; its QuorumBegin at 1000; the node upgraded at 5000, its live watch at the tip, the vault never known
    (setf height 5000 (nd::node-vault-scanned n) 4990)
    (flet ((pass ()
             (setf read 0)
             (let ((tg (fdefinition 'nd::vault-watch-targets)) (note (fdefinition 'nd::note-vault-spend)))
               (setf (fdefinition 'nd::vault-watch-targets) (lambda (node) (declare (ignore node)) (list (list rec 1 v1 0)))
                     (fdefinition 'nd::note-vault-spend) (lambda (node rec spend &optional qb) (declare (ignore node rec qb)) (push (getf spend :height) judged) nil))
               (unwind-protect (handler-bind ((warning #'muffle-warning)) (let ((nd::*vault-spend-grace-blocks* 3)) (nd:drive-vault-watch n)))
                 (setf (fdefinition 'nd::vault-watch-targets) tg (fdefinition 'nd::note-vault-spend) note)))
             read))
      (let ((first (pass)))
        (check "the first pass judges the theft at the tip" (member theft-at judged))
        (check (format nil "and reads no more than its live blocks and one read-back's (~a)" first)
               (<= first (+ 10 nd::*vault-readback-blocks*))))
      (let ((rb (getf (nd::node-vault-scan-marks n) :readback)))
        (incf height) (pass)
        (check "the read-back goes on from where it stopped"
               (let ((now (getf (nd::node-vault-scan-marks n) :readback)))
                 (and rb now (= (car now) (+ (car rb) nd::*vault-readback-blocks*)) (= (cdr now) (cdr rb) 4990)))))
      (dotimes (i 12) (incf height) (pass))
      (check-equal "and ends" (getf (nd::node-vault-scan-marks n) :readback) nil))))

(with-gate ("a node with no chain backend takes no seat: it could watch no vault (policy 2026-12-22)")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (up t)
         ;; a backend: a spender, the tip's hash, and its chain's name; D's is down, E's on another chain
         (backend (lambda (chain &optional (answers (lambda () up)))
                    (list :spender-fn (lambda (from to ops) (declare (ignore from to ops)) '())
                          :block-hash-fn (lambda (h) (if (funcall answers) (u:sha256 (u:ascii->bytes (format nil "block ~a" h))) (error "connection refused")))
                          :chain-state-fn (lambda () (if (funcall answers) (list :blocks *height* :headers *height* :chain chain) (error "connection refused"))))))
         (c (apply #'nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf (funcall backend "signet")))
         (d (apply #'nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf (funcall backend "signet" (lambda () nil))))
         (e (apply #'nd:make-node :priv (tk 55555555555555555555) :bus bus :height-fn hf (funcall backend "main")))
         ;; F's answers name no chain; G's backend has no chain-state question at all
         (f (apply #'nd:make-node :priv (tk 66666666666666666666) :bus bus :height-fn hf (funcall backend nil)))
         (g (apply #'nd:make-node :priv (tk 77777777777777777777) :bus bus :height-fn hf
                   (alexandria:remove-from-plist (funcall backend "signet") :chain-state-fn)))
         (la (nd:open-ledger a :reserves-id "genesis:noseat" :reserves 15600000 :collateral 23400000)))
    (dolist (m (list b c d e f g)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (unwind-protect
         (progn
           (sb-posix:unsetenv "CLD_ALLOW_NO_VAULT_WATCH")
           (check "one with no chain backend refuses the seat"
                  (handler-case (progn (nd:add-member a la (nd:node-pubkey b) :member-ledger-id (nd::node-member-ledger-hex b)) nil)
                    (error (e) (search "can't watch a vault" (princ-to-string e)))))
           (check "and says so" (find-if (lambda (l) (search "no chain backend: this node can't watch a vault" l)) (nd::node-log b)))
           (check "one that can watch takes it"
                  (handler-case (progn (nd:add-member a la (nd:node-pubkey c) :member-ledger-id (nd::node-member-ledger-hex c)) t)
                    (error (e) (print e) nil)))
           (nd:drive-vault-watch b)
           (check "a node with no chain backend says its watch is off" (find-if (lambda (l) (search "VAULT WATCH OFF" l)) (nd::node-log b)))
           ;; review 2026-12-22: a backend that is set is not one that answers
           (flet ((refused (m what)
                    (handler-case (progn (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)) nil)
                      (error (x) (and (search "can't watch a vault" (princ-to-string x))
                                      (find-if (lambda (l) (search what l)) (nd::node-log m)) t)))))
             (check "one whose backend does not answer refuses the seat" (refused d "does not answer"))
             (check "one whose backend is on another chain refuses it" (refused e "is on main"))
             (check "one whose backend's answer names no chain refuses it" (refused f "does not say which chain"))
             (check "one whose backend cannot be asked its chain refuses it" (refused g "cannot say which chain"))
             ;; C's stops answering, seated
             (setf up nil)
             (dotimes (i 2) (nd:drive-vault-watch c))
             (check-equal "a seated node whose backend stops answering says so every pass"
                          (count-if (lambda (l) (search "VAULT WATCH DOWN" l)) (nd::node-log c)) 2)
             (check "and renews no seat until it answers" (refused c "does not answer"))
             (setf up t)
             (check "once it answers again, it does"
                    (handler-case (progn (nd:add-member a la (nd:node-pubkey c) :member-ledger-id (nd::node-member-ledger-hex c)) t)
                      (error (x) (print x) nil)))))
      (sb-posix:setenv "CLD_ALLOW_NO_VAULT_WATCH" "1" 1))
    (check "with the override, a test rig's node takes the seat"
           (handler-case (progn (nd:add-member a la (nd:node-pubkey b) :member-ledger-id (nd::node-member-ledger-hex b)) t)
             (error (e) (print e) nil)))))

(with-gate ("the vault watch watches every QuorumBegin's vault, not the latest two")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a3qb" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d3b")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (dotimes (i 2)
      (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
      (nd:rotate-vault a la :timeout 20)
      (nd:begin-quorum a la))
    (let ((qbs (nd::record-updates-of (nd:find-record b id) :quorum-begin)))
      (check-equal "three QuorumBegins" (length qbs) 3)
      (check-equal "the vault of each is watched"
                   (remove-duplicates (mapcar #'second (remove-if-not (lambda (x) (string= (nd:record-id-hex (first x)) id)) (nd::vault-watch-targets b))))
                   (reverse (mapcar #'up:update-seq qbs))))))

;;; DEP-05 §Cosign Rounds.  A member behind a burst of relay traffic answered a re-add after the
;;; reference operator's 10 s window, and each retry was a new request it answered just as late
;;; (regtest 1013-223054).  Its answer still binds the update: kept, and reused on the retry.
(with-gate ("DEP-05 cosign rounds: late cosignatures kept and reused; cosign requests ahead of other ledgers")
  (let* ((bus (bus:make-mock-bus))
         (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a" :reserves 15600000 :collateral 23400000))
         (lb (nd:open-ledger b :reserves-id "genesis:b")))
    (nd:open-ledger c :reserves-id "genesis:c") (nd:open-ledger d :reserves-id "genesis:d")
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((signers (lg:ledger-quorum-members (nd:record-ledger la)))
           (op (op:decode-operation (up:update-message (nd:tip la))))
           (u (nd::new-update a la op))
           (data (up::cosign-data u))
           (round (nd::begin-cosign-round a la u signers)))
      (flet ((answer (signer request-id &key (over u))
               ;; a cosignature is kept only when what it cites can be found: each cites its own ledger
               (let* ((mlh (nd::member-ledger-hash signer))
                      (cs (up:sign-cosignature over (nd::node-priv signer) (nd:node-pubkey signer) mlh)))
                 (nd::handle-response a (w:response-event (nd::node-keypair signer) request-id (nd:record-id-hex la) t
                                                          :result (w:json-object "cosign_signature_hex" (u:bytes->hex (up:cosig-signature cs))
                                                                                 "cosigner_pubkey" (u:bytes->hex (nd:node-pubkey signer))
                                                                                 "member_ledger_hash_hex" (u:bytes->hex mlh))))))
             (held () (length (nd::cosign-round-cosigs round))))
        ;; req-1 was asked and its deadline passed: the operator no longer waits on it.
        (setf (gethash "req-1" (nd::node-late-cosign-requests a)) data)
        (push "req-1" (nd::cosign-round-request-ids round))
        (answer b "req-1")
        (check-equal "a late answer to a closed request lands in its round" (held) 1)
        (check "and is logged with its ledger, sequence and signer (the only record of it)"
               (find (format nil "late cosignature for ~a seq ~a from ~a kept (1 held)" (subseq (nd:record-id-hex la) 0 8)
                             (up:update-seq u) (subseq (nd:node-pubkey-hex b) 0 16))
                     (nd::node-log a) :test #'string=))
        (answer c "req-1" :over (nd::new-update a la op :height (1+ *height*)))
        (check-equal "a cosignature over other bytes is not kept" (held) 1)
        (answer b "req-1")
        (check-equal "one per member" (held) 1)
        (answer c "req-1")
        (check-equal "a second member's late answer" (held) 2)
        ;; The retry of the same update: every member mute now, so only the round can supply them.
        (dolist (n (list b c d)) (setf (getf (nd:node-adversary n) :mute) t))
        (let ((done (nd::solicit-cosignatures a la u signers 2)))
          (check "the retry of the same update reuses them, asking no one"
                 (and (= 2 (length (up:update-cosignatures done)))
                      (every (lambda (cs) (up:verify-cosignature done cs)) (up:update-cosignatures done)))))
        (check "the round ends once the update has its cosignatures" (null (gethash data (nd::node-cosign-rounds a))))
        (check "and its request ids are released" (null (gethash "req-1" (nd::node-late-cosign-requests a))))
        ;; A short round keeps what it got for the next attempt.
        (let ((u2 (nd::new-update a la op :height (+ 2 *height*))) (nd::*cosign-response-seconds* 1))
          (check-signals "a round all members ignore falls short" nd::node-error
            (nd::solicit-cosignatures a la u2 signers 2))
          (check "and is kept for late answers" (gethash (up::cosign-data u2) (nd::node-cosign-rounds a)))))
      (dolist (n (list b c d)) (setf (getf (nd:node-adversary n) :mute) nil)))
    ;; The replica lane: a cosign request goes ahead of other ledgers' updates, never ahead of
    ;; its own ledger's (the updates it chains onto) or of earlier cosign requests.
    (let* ((n (nd::%make-node))
           (ua1 (w:update-event (nd::node-keypair a) (second (nd:record-history la))))
           (ua2 (w:update-event (nd::node-keypair a) (nd:tip la)))
           (ub (w:update-event (nd::node-keypair b) (nd:tip lb)))
           (req-c (w:request-event (nd::node-keypair a) (make-string 64 :initial-element #\c) "cosign_update" (w:json-object "x" 1)))
           (req-b (w:request-event (nd::node-keypair a) (nd:record-id-hex lb) "cosign_update" (w:json-object "x" 1))))
      (dolist (e (list ua1 ub ua2 req-c req-b)) (nd::enqueue-fast n e))
      (check "cosign requests jump other ledgers' updates, not their own ledger's"
             (equal (nd::node-fast-inbox n) (list req-c ua1 ub req-b ua2))))
    ;; rotation_sign reads the replica the QuorumBegin it names is applied to: it is handled on
    ;; the replica lane, after that ledger's queued updates, never beside them on the main worker.
    (let ((rot (w:request-event (nd::node-keypair a) (nd:record-id-hex la) "rotation_sign" (w:json-object "x" 1)))
          (wallet (w:request-event (nd::node-keypair a) (nd:record-id-hex la) "transfer_lock" (w:json-object "x" 1))))
      (check "rotation_sign is a replica-lane event" (nd::replica-lane-event-p rot))
      (check "updates and cosign requests are too"
             (and (nd::replica-lane-event-p (w:update-event (nd::node-keypair a) (nd:tip la)))
                  (nd::replica-lane-event-p (w:request-event (nd::node-keypair a) (nd:record-id-hex la) "cosign_update" (w:json-object "x" 1)))))
      (check "a wallet request to the operator is not" (not (nd::replica-lane-event-p wallet))))))


(with-gate ("nodes: tables more than one thread writes are synchronized")
  ;; Unlocked concurrent PUTHASH is undefined in SBCL.  Drive slots, the expiry watch, the worker
  ;; lanes and control requests share these.
  (let ((n (nd:make-node :priv (tk 77777777777777777777) :bus (bus:make-mock-bus) :height-fn (lambda () 100))))
    (dolist (acc (list #'nd::node-pending #'nd::node-seen #'nd::node-invoices #'nd::node-dispute-notes
                       #'nd::node-ledgers #'nd::node-pending-removals #'nd::node-parked-proofs #'nd::node-inflight-rotations
                       #'nd::node-spend-answers #'nd::node-reported-vault-spend))
      (check (format nil "~(~a~) is synchronized" (sb-kernel:%fun-name acc)) (sb-ext:hash-table-synchronized-p (funcall acc n))))
    (check "the rung caches are synchronized" (and (sb-ext:hash-table-synchronized-p nd::*confirmed-rungs*)
                                                   (sb-ext:hash-table-synchronized-p nd::*unconfirmed-rungs*)))))

(with-gate ("nodes: a watch pass is timed per step, and a long one says where it went")
  ;; regtest 1119-214607: cld364's once-a-minute watch pass took 7-15 minutes; its vault watch saw a
  ;; theft 407 s late, and a dispute waited a whole pass between drives.
  (let* ((n (nd:make-node :priv (tk 99999999999999999999) :bus (bus:make-mock-bus) :height-fn (lambda () 100)))
         (nd::*watch-log-ms* 0))
    (sb-int:encapsulate 'nd::drive-migration-watch 'slow (lambda (f node) (own:pause-for 0.25) (funcall f node)))
    (unwind-protect (progn (nd::watch-pass n) (nd::watch-pass n))
      (sb-int:unencapsulate 'nd::drive-migration-watch 'slow))
    (let ((st (nd::watch-stats n)))
      (check-equal "two passes counted" (getf st :passes) 2)
      (check-equal "every step of the pass, in order (the vault watch has its own thread)" (mapcar #'car (getf st :last-steps))
                   '(:chain-fault :relays-gone :outbox :missed :parked-proofs :accusations :cosigned-gaps :dispute-expired :inactive-operators :disclosures :removals :refusals :seats :migration-watch :offer-watch :rotation-rebroadcast))
      (check "the slow step is measured" (>= (cdr (assoc :migration-watch (getf st :last-steps))) 240))
      (check-equal "totals add both passes" (cddr (assoc :migration-watch (getf st :totals))) 2)
      (check "no step is shown running between passes" (null (getf st :current))))
    (let ((line (find-if (lambda (l) (search "watch pass took" l)) (nd:node-log n))))
      (check "a pass over the limit logs its breakdown, slowest step first"
             (and line (search "[migration-watch 0." line))))))


(with-gate ("nodes: the vault watch runs on its own timer, while a watch pass is stuck in DRIVE-REMOVALS")
  ;; regtest 1120-063204 (40cb3c4): cld364's first watch pass after a restart spent 20 minutes in
  ;; one step (then DRIVE-REARMS) before the vault watch's turn, and a theft went unreported for the 300 s it had.
  (let* ((n (nd:make-node :priv (tk 88888888888888888888) :bus (bus:make-mock-bus) :height-fn (lambda () 100)))
         (vaults 0) (seen nil) (stuck-in nil))
    ;; Two timers on the owner thread: a step that waits pumps, and the vault timer runs inside that wait.  The
    ;; stuck step waits until the vault watch has run three times, and looks at the stats then.
    (sb-int:encapsulate 'nd::drive-removals 'stuck
                        (lambda (f node)
                          (unless stuck-in
                            (setf stuck-in t)
                            (own:wait-until (lambda () (>= vaults 3)) :timeout 10)
                            (setf seen (list (nd::watch-stats n) vaults (getf (nd::vault-watch-stats n) :passes))))
                          (funcall f node)))
    (sb-int:encapsulate 'nd::drive-vault-watch 'count (lambda (f node) (incf vaults) (funcall f node)))
    (multiple-value-bind (expiry vault gaps) (nd:start-expiry-watch n :interval 0.05 :vault-interval 0.05)
      (unwind-protect
           (progn
             (own:wait-until (lambda () seen) :timeout 15)
             (destructuring-bind (&optional w v vp) seen
               (check "a watch pass is stuck in DRIVE-REMOVALS" (eq (first (getf w :current)) :removals))
               (check-equal "and no watch pass has completed" (getf w :passes) nil)
               (check "the vault watch ran meanwhile, more than once" (and v (>= v 3)))
               (check "and its own stats count it" (and vp (>= vp 3)))))
        (mapc #'own:cancel-timer (list vault expiry gaps))
        (sb-int:unencapsulate 'nd::drive-removals 'stuck)
        (sb-int:unencapsulate 'nd::drive-vault-watch 'count)))))


;;; inspect/vectors/self_dispute.json (shared with deposits-rust, deposits-node/tests/vectors):
;;; DEP-06 §Enter.  A node enters a dispute on a verified proof only when the proof accuses the
;;; ledger's current operator and the node is neither that operator nor the accused; entering
;;; signs exactly one update, its DisputeEnter.
(with-gate ("self-dispute: an operator never disputes its own ledger (shared vector)")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "self_dispute.json"))))
         (keys (make-hash-table :test #'equal))
         (key (lambda (name)
                (and (stringp name)
                     (or (gethash name keys)
                         (setf (gethash name keys)
                               (let ((b (make-array 33 :element-type '(unsigned-byte 8)
                                                       :initial-element (1+ (hash-table-count keys)))))
                                 (setf (aref b 0) 2) b))))))
         (n 0))
    (loop for case across (gethash "proof_cases" v)
          for us = (funcall key (gethash "us" case))
          for operator = (funcall key (gethash "operator" case))
          for accused = (funcall key (gethash "accused" case))
          for dispute = (and (null (nd::self-dispute-refusal us accused operator))
                             operator (equalp accused operator))
          for expect = (gethash "expect" case)
          do (incf n)
             (check-equal (format nil "~a: disputes" (gethash "name" case)) (and dispute t) (eq (gethash "dispute" expect) t))
             (check-equal (format nil "~a: signatures" (gethash "name" case)) (if dispute 1 0) (gethash "signatures" expect)))
    (check-equal "every proof case ran" n 9)))

;; A relay that answers every fetch after 2 s (the catch-up a parked proof starts must not run on
;; the handler's thread).
(defclass slow-relay (bus:mock-bus) ())
(defmethod bus:bus-fetch :before ((b slow-relay) filter) (declare (ignore filter)) (own:pause-for 2))

(with-gate ("a proof we cannot judge YET is parked, not refused (regtest 1120-075609)")
  ;; ref7 held seq 0-4 of 7341c3d1 when four NonConformingUpdate proofs of a seq-9 fault arrived;
  ;; it refused each for good and never judged them again once it caught up.  A member that is
  ;; briefly behind must keep its standing; a proof delivered ahead of its updates must not
  ;; silence one.
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111183) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222283) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333383) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444483) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:park" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "9a4c")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((qb-seq (lg:ledger-sequence (nd:record-ledger la)))
           (w (nd:make-wallet :priv (tk 55555555555555555583) :bus bus)) (dw (nd:wallet-open-deposit w id)))
      (nd:credit-onchain a la dw 100000 :txid (u:sha256 (hx "9a4c01")))
      (nd:credit-onchain a la dw 100000 :txid (u:sha256 (hx "9a4c02")))
      (let* ((history (reverse (nd:record-history la)))
             (tip (lg:ledger-sequence (nd:record-ledger la)))
             (bad (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                  :seq (1+ tip) :prev-hash (lg:ledger-chain-tip (nd:record-ledger la))
                                                  :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx "9a4cdead")) 0 16))))))
                    (up:sign-operator u (nd::node-priv a)) u))
             (proof (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) bad))
             (honest (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) (car (last history))))
             (prefix (remove-if (lambda (x) (> (up:update-seq x) qb-seq)) history))
             (behind (lambda (bus)
                       ;; d's key, on its own node, holding the ledger only to the QuorumBegin
                       (let ((n (nd:make-node :priv (tk 44444444444444444483) :bus bus :height-fn hf)))
                         (setf (gethash id (nd:node-ledgers n))
                               (nd::make-record :id-hex id :ledger (lg:replay prefix) :history (reverse prefix)))
                         n)))
             (catch-up (lambda (n) (setf (gethash id (nd:node-ledgers n))
                                         (nd::make-record :id-hex id :ledger (lg:replay history) :history (reverse history)))))
             (parked (lambda (n) (length (gethash id (nd::node-parked-proofs n)))))
             ;; the catch-up a parked proof starts runs on a thread of its own: wait for it
             (settle (lambda (n &optional (tries 1200))   ; of 0.05 s
                       (own:wait-until (lambda () (zerop (hash-table-count (nd::node-proof-catch-ups n)))) :timeout (* tries 0.05))))
             (logged (lambda (n what) (some (lambda (l) (search what l)) (nd::node-log n)))))
        (check "the fault is behind our replica's tip" (< qb-seq (1- (up:update-seq bad))))
        (check-equal "the proof needs the update before its fault" (fr:proof-history-needs proof)
                     (list (cons id tip)))
        (check "on a caught-up replica the proof verifies" (fr:verify-proof proof :history history))
        ;; A catch-up may end before the call that started it returns: it leaves no entry behind.
        (let ((n (nd:make-node :priv (tk 44444444444444444483) :bus (bus:make-mock-bus) :height-fn hf)))
          (dotimes (i 200) (nd::kick-proof-catch-up n (format nil "~64,'0x" i) 1))
          (check "200 catch-ups with nothing to do leave no entry" (funcall settle n)))
        ;; Behind, with no relay to catch up from: parked, not refused.
        (let ((n (funcall behind (bus:make-mock-bus))))
          (nd::handle-operator-fraud n proof)
          (check "behind: the catch-up ends" (funcall settle n))
          (check "behind: no dispute yet" (null (disputing-p n id)))
          (check-equal "behind: the proof is parked" (funcall parked n) 1)
          (check "behind: it is not refused" (not (funcall logged n "fraud proof rejected")))
          (check "behind: the log says why" (funcall logged n "not judgeable yet"))
          (nd::handle-operator-fraud n proof) (funcall settle n)
          (check-equal "the same proof again parks nothing new" (funcall parked n) 1)
          (check-equal "no progress: nothing to judge" (nd::rejudge-parked-proofs n) 0)
          (funcall catch-up n)
          (check-equal "caught up: the watch judges it again" (nd::rejudge-parked-proofs n) 1)
          (check "caught up: we dispute" (and (disputing-p n id) t))
          (check-equal "caught up: nothing left parked" (funcall parked n) 0))
        ;; Blind to the ledger on the relays (redteam :blind-relay): parked, and nothing fetched.
        ;; regtest 1120-112248: confiscation-answer's blind judge must not read, through a proof's
        ;; catch-up, the dispute the scenario has it miss.  The control is the same replica, not blind.
        (let ((fetches 0))
          (sb-int:encapsulate 'nd::catch-up-to 'count (lambda (f &rest args) (incf fetches) (apply f args)))
          (unwind-protect
               (let ((n (funcall behind (bus:make-mock-bus))))
                 (setf (getf (nd::node-adversary n) :blind-relay) (subseq id 0 16))
                 (nd::handle-operator-fraud n proof)
                 (funcall settle n)
                 (check-equal "blind: the proof is parked" (funcall parked n) 1)
                 (check-equal "blind: no catch-up thread was started" (hash-table-count (nd::node-proof-catch-ups n)) 0)
                 (check-equal "blind: nothing was fetched" fetches 0)
                 (check "blind: the log says why" (funcall logged n "blind to it on the relays"))
                 (check "blind: KICK-PROOF-CATCH-UP refuses too" (null (nd::kick-proof-catch-up n id (1+ qb-seq))))
                 (check-equal "blind: still nothing fetched" fetches 0)
                 ;; Control: the same replica on a node that is not blind does fetch.
                 (nd::handle-operator-fraud (funcall behind (bus:make-mock-bus)) proof)
                 (own:wait-until (lambda () (plusp fetches)) :timeout 10)
                 (check "not blind: the catch-up fetches" (plusp fetches)))
            (sb-int:unencapsulate 'nd::catch-up-to 'count)))
        ;; Behind, and the relays hold the updates but answer slowly (2 s a fetch): the handler
        ;; returns at once, the catch-up runs off it, and the proof is judged when it lands.
        (let* ((slow (make-instance 'slow-relay))
               (n (progn (setf (bus::mock-bus-events slow) (bus::mock-bus-events bus)) (funcall behind slow)))
               (t0 (get-internal-real-time)))
          (nd::handle-operator-fraud n proof)
          (check "behind with a slow relay: the handler does not wait for the catch-up"
                 (< (- (get-internal-real-time) t0) (* 1/2 internal-time-units-per-second)))
          ;; (the thread goes on to record the removal the proof asks for, over the same relay)
          (check "behind with a slow relay: the catch-up ends" (funcall settle n 900))
          (check "behind with a relay: caught up and disputed, no watch pass needed" (and (disputing-p n id) t))
          (check-equal "behind with a relay: nothing parked" (funcall parked n) 0))
        ;; A parked proof expires.
        (let ((n (funcall behind (bus:make-mock-bus))))
          (nd::handle-operator-fraud n proof) (funcall settle n)
          (nd::rejudge-parked-proofs n (+ (get-universal-time) nd::*parked-proof-ttl*))
          (check-equal "a parked proof expires unjudged" (funcall parked n) 0)
          (check "and that is logged" (funcall logged n "unjudged")))
        ;; Bounded per ledger.
        (let ((n (funcall behind (bus:make-mock-bus))) (nd::*parked-proofs-per-ledger* 2))
          (dolist (k '(1 2 3))
            (nd::park-proof n (list :type :non-conforming-update :accused (nd:node-pubkey-hex a) :ledger-id id
                                    :evidence (list :fault-sequence (+ 1000 k) :fault-update-hex (format nil "~2,'0x" k)))
                            (list (cons id (+ 999 k)))))
          (check-equal "the parked set is bounded" (funcall parked n) 2)
          (check-equal "a nearer proof displaces the furthest-reaching" (nd::park-proof n proof (list (cons id tip)))
                       :parked-displacing)
          ;; Copies of one hash have one place together, and put nothing out (a stale cosignature's sequences are
          ;; no part of its hash): neither another proof nor one of themselves.
          (flet ((copy (k) (nd::park-proof n (list :type :stale-cosignature :accused (nd:node-pubkey-hex a) :ledger-id id
                                                   :evidence (list :stale-update-sequence k :stale-update-hash "aa" :declared-member-hash "bb"
                                                                   :member-later-sequence 9 :member-later-hash "cc" :member-ledger-id id))
                                           (list (cons id (+ tip k)))))
                 (waits (p) (find (nd::parked-proof-key p) (gethash id (nd::node-parked-proofs n)) :key (lambda (e) (getf e :key)) :test #'equalp)))
            (check-equal "four copies wait, however many come" (loop for k from 1 to 9 collect (copy k))
                         '(:parked-displacing :parked :parked :parked :full :full :full :full :full))
            (check "the proof that waited still does" (waits proof))
            (check-equal "in two places of two" (funcall parked n) 5))
          ;; by the pass that says so, or waits out a chain that cannot answer
          (nd::park-proof n proof (list (cons id tip)) :now (+ (get-universal-time) nd::*parked-proof-ttl*))
          (check-equal "a late one is not dropped because another comes" (funcall parked n) 5))
        ;; Every need met and it still fails: refused, as before.
        (let ((n (funcall behind (bus:make-mock-bus))))
          (funcall catch-up n)
          (nd::handle-operator-fraud n honest) (funcall settle n)
          (check "caught up, an honest update is no proof: refused" (funcall logged n "fraud proof rejected"))
          (check-equal "and not parked" (funcall parked n) 0))))))

;; Signet soak, 2026-11-20: a pool node woken while bitcoind rejected every RPC ran add-member
;; before its first getblockcount, stamped membership_until = 0 + 4320 at a real height of 11050,
;; and prepare-quorum then refused the quorum as born expired.  An unknown height must be refused
;; by everything that stamps one, never read as 0.  The negative control below restores the old
;; reading (unknown = 0) and requires the same checks to catch it.
(defun unknown-height-observations ()
  "Run the soak's shape on fresh nodes; return (refused-add refused-prepare refused-open
   untils-staged-while-unknown untils-after)."
  (let* ((bus (bus:make-mock-bus)) (h 11050) (hf (lambda () h))
         (a (nd:make-node :priv (tk 12121212121212121212) :bus bus :height-fn hf))
         (ms (loop for k in '(13131313131313131313 14141414141414141414 15151515151515151515)
                   collect (nd:make-node :priv (tk k) :bus bus :height-fn hf)))
         (la (nd:open-ledger a :reserves-id "genesis:unknown-height" :reserves 15600000 :collateral 23400000)))
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:uh-~a" (nd:node-pubkey-hex m))))
    (setf h nil)                       ; bitcoind stops answering before our first successful read
    (let* ((refused-add (handler-case (progn (nd:add-member a la (nd:node-pubkey (first ms))) nil)
                          (nd:node-error (e) (search "chain height unknown" (princ-to-string e)))))
           (staged-unknown (mapcar #'lg:member-membership-until (lg:ledger-next-quorum-members (nd:record-ledger la))))
           (refused-prepare (handler-case (progn (nd:prepare-quorum a la) nil)
                              (nd:node-error (e) (search "chain height unknown" (princ-to-string e)))))
           (refused-open (handler-case (progn (nd:open-ledger a :reserves-id "genesis:uh-second") nil)
                           (nd:node-error (e) (search "chain height unknown" (princ-to-string e))))))
      (setf h 11050)
      (dolist (m ms) (handler-case (nd:add-member a la (nd:node-pubkey m)) (error () nil)))
      (list refused-add refused-prepare refused-open staged-unknown
            (mapcar #'lg:member-membership-until (lg:ledger-next-quorum-members (nd:record-ledger la)))))))

(with-gate ("nodes: an unknown chain height is refused, never stamped as 0")
  (let ((cli-unknown (funcall (cl-deposits.daemon:bitcoin-cli-height-fn "false")))
        (cli-known (funcall (cl-deposits.daemon:bitcoin-cli-height-fn "printf 11050"))))
    (check-equal "bitcoin-cli height before any successful getblockcount is NIL, not 0" cli-unknown nil)
    (check-equal "and the real height once bitcoind answers" cli-known 11050))
  (destructuring-bind (add prepare open staged untils) (unknown-height-observations)
    (check "add-member refuses while the height is unknown" add)
    (check-equal "nothing was staged while the height was unknown" staged nil)
    (check "prepare-quorum refuses while the height is unknown" prepare)
    (check "a new update (open-ledger) refuses while the height is unknown" open)
    (check-equal "once known, every staged commitment runs from the real height" untils (list 15370 15370 15370)))
  ;; Negative control: the old reading of an unknown height as 0.  The checks above must catch it.
  (let ((fixed (fdefinition 'nd::known-height)))
    (unwind-protect
         (progn
           (setf (fdefinition 'nd::known-height) (lambda (node) (or (funcall (nd::node-height-fn node)) 0)))
           (destructuring-bind (add prepare open staged untils) (unknown-height-observations)
             (declare (ignore untils))
             (check "control (unknown read as 0): add-member is NOT refused" (not add))
             (check "control: prepare-quorum is NOT refused" (not prepare))
             (check "control: open-ledger is NOT refused" (not open))
             (check-equal "control: the soak's signature, a commitment staged to end at 0 + 4320" staged '(4320))))
      (setf (fdefinition 'nd::known-height) fixed))))


;;; DEP-05 §Cosign Rounds, catching up to answer (red team catchup-amplify, 2026-12-12): a cosign
;;; request ahead of the replica fetches the relays only for a short gap, one fetch per replica at a
;;; time and at most one every +CATCHUP-MIN-INTERVAL-MS+.  Before, every request ahead of us fetched,
;;; on the one cosigner lane, whoever sent it.  Shared vector catchup_gate.json (deposits-rust
;;; cosign.rs, catchup_admit).
(with-gate ("cosign catch-up: the gate against the shared vector")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "catchup_gate.json")))) (n 0))
    (check-equal "max_gap is ours" (gethash "max_gap" v) nd::+catchup-max-gap+)
    (check-equal "min_interval_ms is ours" (gethash "min_interval_ms" v) nd::+catchup-min-interval-ms+)
    (loop for c across (gethash "cases" v)
          for last = (gethash "last_fetch_ms" c)
          do (incf n)
             (check-equal (format nil "catchup gate: ~a" (gethash "name" c))
                          (and (nd::catchup-admit-p (gethash "have" c) (gethash "need" c)
                                                    (eq (gethash "inflight" c) t) (and (integerp last) last) (gethash "now_ms" c))
                               t)
                          (eq (gethash "fetch" c) t)))
    (check-equal "every catchup_gate case ran" n 10)))

(with-gate ("cosign catch-up: a burst of requests ahead of the replica fetches once")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:catchup" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (fetches 0))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "c0f0")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((rd (nd:find-record d id)) (have (1+ (lg:ledger-sequence (nd:record-ledger rd)))))
      (sb-int:encapsulate 'nd::catch-up-to 'count (lambda (f &rest args) (incf fetches) (apply f args)))
      (unwind-protect
           (progn
             (check "one update ahead: fetched" (nd::cosign-catch-up d rd (1+ have)))
             (dotimes (i 50) (nd::cosign-catch-up d rd (+ have 1 (mod i 4))))
             (check-equal "fifty more requests inside the interval: still one fetch" fetches 1)
             (check "five ahead is a resync, not fetched" (null (nd::cosign-catch-up d rd (+ have 5))))
             (setf (cdr (gethash id (nd::node-cosign-catchups d))) (- (nd::%now-ms) nd::+catchup-min-interval-ms+))
             (check "once the interval has passed: fetched again" (nd::cosign-catch-up d rd (+ have 2)))
             (check-equal "two fetches in all" fetches 2)
             (check "nothing left in flight" (null (car (gethash id (nd::node-cosign-catchups d))))))
        (sb-int:unencapsulate 'nd::catch-up-to 'count)))))

;; The coin lookup: a busy scan slot is "unknown", never "no coins" (regtest 1212-212858, veto-pledge:
;; five retries two seconds apart came back NIL, the adversary logged "have 0 unpledged" and armed
;; after the confiscation; and PLEDGE-COLLATERAL dropped a standing reservation as spent).
(defun %fake-cli (dir busy unspents)
  "A bitcoin-cli stand-in in DIR answering scantxoutset: busy (RPC -8 on stderr) for its first BUSY
   calls, then the JSON UNSPENTS (a string).  Its calls are counted in DIR/count."
  (let ((script (merge-pathnames "fake-cli.sh" dir)))
    (with-open-file (o script :direction :output :if-exists :supersede)
      (format o "#!/bin/sh~%n=$(cat '~acount' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '~acount'~%" (namestring dir) (namestring dir))
      (format o "if [ $n -le ~a ]; then printf 'error code: -8~~nerror message:~~nScan already in progress, use action \"abort\" or \"status\"~~n' >&2; exit 1; fi~%" busy)
      (format o "printf '%s\\n' '{\"success\":true,\"height\":100,\"unspents\":~a}'~%" unspents))
    (ignore-errors (delete-file (merge-pathnames "count" dir)))
    ;; -rpcport=1: the RPC path is refused at once and the call goes through the script
    (format nil "sh ~a -regtest -rpcport=1" (namestring script))))

(with-gate ("collateral wallet: a busy scan slot is waited out, and is never \"no coins\"")
  (let* ((dir (uiop:ensure-directory-pathname (scratch "cld-scan-test-~a" (scratch-id))))
         (one "[{\"txid\":\"aa00000000000000000000000000000000000000000000000000000000000001\",\"vout\":1,\"amount\":0.0001,\"height\":98}]")
         (count (lambda () (with-open-file (in (merge-pathnames "count" dir)) (parse-integer (read-line in))))))
    (ensure-directories-exist dir)
    (unwind-protect
         (progn
           (let ((u (funcall (cl-deposits.daemon:bitcoin-cli-utxos-fn (%fake-cli dir 3 one) :wait-seconds 30) "bcrt1qtest")))
             (check-equal "busy three times, then the scan's coin" (length u) 1)
             (check-equal "its value" (getf (first u) :sats) 10000)
             (check-equal "its confirmations from the scan's height" (getf (first u) :confirmations) 3)
             (check-equal "four scans asked: three busy, one answered" (funcall count) 4))
           (check-equal "a scan that ran and found nothing is NIL, not an error"
                        (funcall (cl-deposits.daemon:bitcoin-cli-utxos-fn (%fake-cli dir 0 "[]") :wait-seconds 5) "bcrt1qtest") nil)
           (check-signals "a slot busy past the wait signals: the coins are unknown, not none"
                          cl-deposits.daemon::utxo-scan-unavailable
                          (funcall (cl-deposits.daemon:bitcoin-cli-utxos-fn (%fake-cli dir 1000 one) :wait-seconds 1) "bcrt1qtest"))
           (check "it waited before giving up" (>= (funcall count) 2)))
      (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore))))


;;; C1 (signet 2026-12-12, ledger F 5effb9e8 at 722066): an update we cosigned, committed by the
;;; operator, never reached us and the relay has no copy.  Every later request was refused
;;; "expected seq N" for good.  The cure: the request's previous_updates (the reference attaches
;;; them), the relay retried by ledger + sequence, and the operator itself (ledger_history).
(defun %gap-setup (tag)
  "Operator A, members B C D; two credits committed after the QuorumBegin, N and N+1.  D's replica
   is rolled back by two (it lacks both) and the relay loses N.  Returns (values a d la id rec-d n)."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id (format nil "genesis:gap-~a" tag) :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "6a90")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (dw (nd:wallet-open-deposit w id)))
      (nd:credit-onchain a la dw 1000 :txid (u:sha256 (hx (format nil "~a1" tag))))
      (nd:credit-onchain a la dw 2000 :txid (u:sha256 (hx (format nil "~a2" tag)))))
    (let* ((n (1- (lg:ledger-sequence (nd:record-ledger la))))     ; the one the relay loses
           (full (nd::record-history (nd:find-record d id)))
           (stale (nthcdr 2 full))
           (rd (nd::make-record :id-hex id :ledger (lg:replay (reverse stale)) :history stale)))
      (setf (gethash id (nd:node-ledgers d)) rd)
      ;; the relay lost update N (an 18% drop window)
      (setf (bus::mock-bus-events bus)
            (remove-if (lambda (e) (and (= (cl-nostr.event:event-kind e) w:+kind-update+)
                                        (let ((u (ignore-errors (w:event->update e))))
                                          (and u (string= (u:bytes->hex (up:update-ledger-id u)) id) (= (up:update-seq u) n)))))
                       (bus:mock-bus-events bus)))
      (values a d la id rd n))))

(defun %cosign-answer (d a la id seq &key previous)
  "D's answer to A's cosign_update for LA's committed update SEQ (its cosign_data), with PREVIOUS as
   its previous_updates: (values success error)."
  (let* ((u (nd::record-update-at la seq))
         (params (w:json-object "sequence_number" seq "cosign_data_hex" (u:bytes->hex (up::cosign-data u))
                                "content_hash_hex" (u:bytes->hex (up:content-hash u)) "message_type" 32769
                                "previous_updates" previous))
         (event (w:request-event (nd::node-keypair a) id "cosign_update" params))
         (answer nil))
    (sb-int:encapsulate 'nd::respond 'capture
                        (lambda (f node request success &rest kw)
                          (when (eq node d) (setf answer (list success (getf kw :error))))
                          (apply f node request success kw)))
    (unwind-protect (nd::handle-cosign d event (w:parse-json (w:json params)))
      (sb-int:unencapsulate 'nd::respond 'capture))
    (values-list answer)))

(defun %b64s (updates) (coerce (mapcar (lambda (u) (u:base64-encode (up:encode-update u))) updates) 'vector))

(with-gate ("C1: a cosigned update the relay lost is taken from previous_updates (ledger F, signet 2026-12-12)")
  (multiple-value-bind (a d la id rd n) (%gap-setup "c1a")
    (check-equal "d's replica lacks N and N+1" (lg:ledger-sequence (nd:record-ledger rd)) (1- n))
    ;; d already holds N-1; the request for N+1 needs N, which the relay has lost.
    (setf (gethash id (nd::node-cosign-catchups d)) nil)
    (multiple-value-bind (ok err) (%cosign-answer d a la id (1+ n))
      (check "negative control: without previous_updates the request is refused" (not ok))
      (check "... 'expected seq N', as on signet" (and (stringp err) (search (format nil "expected seq ~a" n) err)) err))
    (let ((good (list (nd::record-update-at la (1- n)) (nd::record-update-at la n))))
      ;; tampered: N without its cosignatures (the threshold is checked, not assumed)
      (let ((bare (up:decode-update (up:encode-update (second good)))))
        (setf (up:update-cosignatures bare) '())
        (multiple-value-bind (ok) (%cosign-answer d a la id (1+ n) :previous (%b64s (list (first good) bare)))
          (check "an uncosigned N in previous_updates is not applied" (not ok))
          (check-equal "and the replica did not move" (lg:ledger-sequence (nd:record-ledger rd)) (1- n))))
      ;; tampered: N with a broken operator signature
      (let ((forged (up:decode-update (up:encode-update (second good)))))
        (setf (up:update-operator-sig forged) (make-array 64 :element-type '(unsigned-byte 8) :initial-element 7))
        (multiple-value-bind (ok) (%cosign-answer d a la id (1+ n) :previous (%b64s (list forged)))
          (check "an N whose operator signature fails is not applied" (not ok))
          (check-equal "the replica still did not move" (lg:ledger-sequence (nd:record-ledger rd)) (1- n))))
      ;; garbage entries are skipped, not fatal
      (multiple-value-bind (ok err) (%cosign-answer d a la id (1+ n)
                                                    :previous (concatenate 'vector #("not base64!" "AAAA") (%b64s good)))
        (check "with the reference's previous_updates d applies N and cosigns N+1" ok err)
        (check-equal "d's replica holds N" (lg:ledger-sequence (nd:record-ledger rd)) n)
        (check "N applied is the operator's N" (equalp (up:content-hash (nd::record-update-at rd n))
                                                       (up:content-hash (nd::record-update-at la n))))))))

;;; Anyone can publish under a ledger's tag.  A forged update that links to our tip, or the
;;; operator's own short of its cosignatures, used to stop the catch-up that met it before the
;;; genuine one at its sequence; and every early one, forged or not, cost a relay fetch.
(defun %copy-update (u) (up:decode-update (up:encode-update u)))

(defun %impostors (a u)
  "Two updates that may sit beside U, A's: one A never signed, and one it signed without U's
   cosignatures."
  (let ((forged (%copy-update u)) (bare (%copy-update u)))
    (setf (up:update-operator-sig forged) (make-array 64 :element-type '(unsigned-byte 8) :initial-element 7)
          (up:update-cosignatures bare) '())
    (up:sign-operator bare (nd::node-priv a))
    (list forged bare)))

(defun %relay-put (d updates)
  "The relay holds UPDATES, before anything else, and has delivered none of them."
  (let ((bus (nd::node-bus d)))
    (setf (bus::mock-bus-events bus)
          (append (mapcar (lambda (u) (w:update-event (nd::node-keypair d) u)) updates) (bus::mock-bus-events bus)))))

(with-gate ("verified inbound: what the operator did not sign, or its quorum did not cosign, blocks nothing")
  (multiple-value-bind (a d la id rd n) (%gap-setup "f1a")
    (let* ((good (nd::record-update-at la n)) (forged (first (%impostors a good))))
      (check "the forged one links to d's tip" (nd::chains-on-p rd forged))
      (%relay-put d (list forged good))
      (nd::catch-up d rd)
      (check-bytes "catch-up passes it over and reaches the operator's tip"
                   (let ((u (nd::record-update-at rd (1+ n)))) (and u (up:chain-hash u)))
                   (up:chain-hash (nd::record-update-at la (1+ n))))
      (check-bytes "on the genuine N" (up:chain-hash (nd::record-update-at rd n)) (up:chain-hash good))
      (check "no one is accused" (null (gethash id (nd::node-refused d))))))
  ;; the twin the operator did sign is another matter: two statements in one slot (DEP-06).  The
  ;; cosigned one was built on (N + 1 follows it), so its branch stands and the operator is removed
  ;; at its tip (DEP-06 §Acting on a proof, two updates at one sequence)
  (multiple-value-bind (a d la id rd n) (%gap-setup "f1e")
    (let* ((good (nd::record-update-at la n)) (bare (second (%impostors a good))))
      (%relay-put d (list bare good))
      (nd::catch-up d rd)
      (check "a twin the operator signed: d holds grounds against it, or its removal already stands past the cosigned branch"
             (or (nd::holds-proof-against-operator-p d rd)
                 (eq (ignore-errors (op:update-type (nd::record-update-at rd (+ n 2)))) :quorum-removal)))
      (check-bytes "the cosigned update at that slot, which was built on, is the ledger's"
                   (let ((u (nd::record-update-at rd n))) (and u (up:chain-hash u))) (up:chain-hash good))
      ;; d meets the twin before N + 1 or after it, as the relay hands them over: a copy that holds the
      ;; proof applies nothing more the operator signed, so it ends at N + 1 or at N, on the same branch
      (check "and the update that follows it, or nothing of the operator's: d took the proof at N"
             (let ((u (ignore-errors (nd::record-update-at rd (1+ n)))))
               (or (null u) (eq (ignore-errors (op:update-type u)) :quorum-removal)
                   (equalp (up:chain-hash u) (up:chain-hash (nd::record-update-at la (1+ n)))))))
      (check "nothing more of the operator's past them"
             (loop for s from (+ n 2) to (lg:ledger-sequence (nd:record-ledger rd))
                   never (equalp (up:update-operator-id (nd::record-update-at rd s)) (nd:node-pubkey a))))
      (check "the bare twin is kept beside the ledger"
             (find (up:chain-hash bare) (gethash id (nd::node-beside d)) :key #'up:chain-hash :test #'equalp))))
  (multiple-value-bind (a d la id rd n) (%gap-setup "f1b")
    (declare (ignore id))
    (let ((good (nd::record-update-at la n)))
      (check-equal "nor do they stop a run of piggybacked ones"
                   (nd::apply-update-run d rd (append (%impostors a good) (list good))) 1)))
  (multiple-value-bind (a d la id rd n) (%gap-setup "f1c")
    (declare (ignore a id))
    (let* ((altered (%copy-update (nd::record-update-at la n))) (c (first (up:update-cosignatures altered))))
      (setf (up:cosig-member-ledger-hash c) (u:sha256 (hx "00")))
      (check "the operator's signature does not cover a cosignature's member_ledger_hash" (up:verify-operator-signature altered))
      (check-signals "a copy altered there is refused" nd:node-error (nd::accept-update d rd altered)))))

(with-gate ("verified inbound: an early update costs a relay fetch only if the operator signed it, and is not lost")
  (multiple-value-bind (a d la id rd n) (%gap-setup "f2")
    (let ((next (nd::record-update-at la (1+ n))) (fetches 0))
      (clrhash (nd::node-cosigned-ahead d))     ; it cosigned both: forget that it did
      (flet ((live (u) (nd::handle-update d (w:update-event (nd::node-keypair a) u)))
             (seq () (lg:ledger-sequence (nd:record-ledger rd))))
        (sb-int:encapsulate 'nd::ledger-updates-from-relays 'count (lambda (f &rest args) (incf fetches) (apply f args)))
        (unwind-protect
             (progn
               (live (first (%impostors a next)))
               (check-equal "a forged one: no fetch" fetches 0)
               (check "and nothing held" (null (gethash id (nd::node-early d))))
               (live next)
               (check "the operator's: we ask the relay, which lacks N" (plusp fetches)))
          (sb-int:unencapsulate 'nd::ledger-updates-from-relays 'count))
        (check-equal "the replica waits" (seq) (1- n))
        (check-equal "the watch will chase N" (getf (gethash id (nd::node-cosigned-ahead d)) :seq) n)
        (live (nd::record-update-at la n))
        (check-equal "N arrives: the held N+1 follows with no further event" (seq) (1+ n))
        (check "and is held no longer" (null (gethash id (nd::node-early d))))))))

;;; Two updates the operator signed for one sequence prove equivocation whichever of them the
;;; replica applied, and whichever way the two came in.
(with-gate ("verified inbound: two the operator signed for one sequence are reported, whichever came first")
  (flet ((reports (tag setup)
           "Whether D publishes an equivocation proof when SETUP is called with A, its N, D, RD, N+1."
           (multiple-value-bind (a d la id rd n) (%gap-setup tag)
             (declare (ignore id))
             (let ((proofs '()))
               (sb-int:encapsulate 'nd::broadcast-fraud 'count
                                   (lambda (f node proof) (declare (ignore f node)) (push proof proofs)))
               (unwind-protect (funcall setup a (nd::record-update-at la n) d rd (nd::record-update-at la (1+ n)))
                 (sb-int:unencapsulate 'nd::broadcast-fraud 'count))
               (when proofs
                 (check (format nil "~a: the proof verifies" tag)
                        (fr:verify-equivocation (first proofs) (reverse (nd:record-history rd)))))
               (and proofs t))))
         (live (d a u) (ignore-errors (nd::handle-update d (w:update-event (nd::node-keypair a) u))))
         (bare (a u) (second (%impostors a u)))
         (bare2 (a u)                      ; another it signed alone
           (let ((x (second (%impostors a u))))
             (incf (up:update-block-height x))
             (up:sign-operator x (nd::node-priv a))
             x)))
    (check-equal "N, then its rival" (reports "e1" (lambda (a u d rd next) (declare (ignore rd next))
                                                      (live d a u) (live d a (bare a u)))) t)
    (check-equal "the rival, refused for want of cosignatures, then N"
                 (reports "e2" (lambda (a u d rd next) (declare (ignore rd next))
                                  (live d a (bare a u)) (live d a u))) t)
    (check-equal "two rivals, neither of which applies"
                 (reports "e3" (lambda (a u d rd next) (declare (ignore rd next))
                                  (live d a (bare a u)) (live d a (bare2 a u)))) t)
    (check-equal "both early, until N arrives"
                 (reports "e4" (lambda (a u d rd next) (declare (ignore rd))
                                  (live d a next) (live d a (bare a next)) (live d a u))) t)
    (check-equal "both off the relay"
                 (reports "e5" (lambda (a u d rd next) (declare (ignore next))
                                  (%relay-put d (list (bare a u) u)) (nd::catch-up d rd))) t)
    (check-equal "both piggybacked on a cosign request"
                 (reports "e6" (lambda (a u d rd next) (declare (ignore next))
                                  (nd::apply-update-run d rd (list u (bare a u))))) t)
    (check-equal "a stranger's is no one's"
                 (reports "e7" (lambda (a u d rd next) (declare (ignore next))
                                  (let ((forged (first (%impostors a u))))
                                    (live d a forged) (live d a u) (live d a forged)
                                    (nd::report-conflict d rd forged)))) nil)
    (check-equal "nor is a copy with a cosignature's member_ledger_hash altered a second word of the operator's"
                 (reports "e8" (lambda (a u d rd next) (declare (ignore next))
                                  (let ((altered (%copy-update u)))
                                    (setf (up:cosig-member-ledger-hash (first (up:update-cosignatures altered))) (u:sha256 (hx "00")))
                                    (live d a u) (live d a altered)
                                    (nd::report-conflict d rd altered)))) nil)))

(with-gate ("C1: our own cosign requests carry previous_updates, as the reference's do")
  (multiple-value-bind (a d la id) (%gap-setup "c1b")
    (declare (ignore a d id))
    (let* ((tipu (nd::tip la))
           (pu (nd::previous-updates-param la tipu)))
      (check-equal "the 20 before it (or all there are), oldest first"
                   (length pu) (min 20 (up:update-seq tipu)))
      (check "each the base64 TLV of the update at its sequence"
             (loop for b64 across pu for s from (- (up:update-seq tipu) (length pu))
                   always (equalp (up:content-hash (up:decode-update (u:base64-decode b64)))
                                  (up:content-hash (nd::record-update-at la s)))))
      (check "what we send, we accept" (equal (mapcar #'up:update-seq (nd::piggybacked-updates (w:json-object "previous_updates" pu)))
                                              (loop for s from (- (up:update-seq tipu) (length pu)) below (up:update-seq tipu) collect s))))))

(with-gate ("C1: a cosigned sequence that never arrives is chased: the relay, then the operator (ledger_history)")
  (multiple-value-bind (a d la id rd n) (%gap-setup "c1c")
    (nd::note-cosigned d rd (1+ n))
    (check-equal "not chased before its wait" (nd::chase-cosigned-gaps d) '())
    ;; Negative control: an operator that answers nothing (:mute) and a relay without N.
    (setf (nd:node-adversary a) (list :mute t))
    (check-equal "with the relay lacking N and the operator mute, it stays missing"
                 (nd::chase-cosigned-gaps d :now (+ (get-universal-time) 3600)) (list id))
    (check-equal "the replica did not move" (lg:ledger-sequence (nd:record-ledger rd)) (1- n))
    (check "and the next chase is backed off" (> (getf (gethash id (nd::node-cosigned-ahead d)) :next) (+ (get-universal-time) 30)))
    ;; The operator answers ledger_history.
    (setf (nd:node-adversary a) '())
    (check-equal "once the operator answers, the gap closes" (nd::chase-cosigned-gaps d :now (+ (get-universal-time) 7200)) '())
    (check-equal "d's replica holds what it cosigned" (lg:ledger-sequence (nd:record-ledger rd)) (1+ n))
    (check "and the chase is forgotten" (null (gethash id (nd::node-cosigned-ahead d))))
    ;; ledger_history refuses nonsense and is capped
    (clrhash (nd::node-history-answers a))   ; the budget is tested on its own, below
    (let ((rs (nd::send-request d id "ledger_history" (w:json-object "from_sequence" "x") :want 1 :timeout 2
                                :extra-tags (list (list "p" (nd::x-hex (nd:node-pubkey a)))))))
      (check "a from_sequence that is not a sequence is refused" (and rs (not (w:jget (first rs) "success")))))
    (clrhash (nd::node-history-answers a))
    (let* ((rs (nd::send-request d id "ledger_history" (w:json-object "from_sequence" 0 "to_sequence" 100000) :want 1 :timeout 2
                                 :extra-tags (list (list "p" (nd::x-hex (nd:node-pubkey a))))))
           (items (and rs (w:jget (first rs) "result" "updates"))))
      (check-equal "an answer carries at most *ledger-history-max*"
                   (length items) (min nd::*ledger-history-max* (1+ (lg:ledger-sequence (nd:record-ledger la))))))))

;;; C2 (signet 2026-12-11, cld3 on L fdeb53f9): a relay-tip lookup that found none of the operator's
;;; updates read as "current", and a replica ~86k behind disputed an expiry its operator had moved.
;;; Unknown is not current.
(defclass %down-bus (bus:mock-bus) ())
(defmethod bus:bus-fetch ((b %down-bus) filter) (declare (ignore filter)) (error "relay down"))

(with-gate ("C2: an expired quorum is judged only on a replica the relays show current (cld3 on L, signet 2026-12-11)")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:c2" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "c2f0")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    ;; a credit after the QuorumBegin: the tail a stale replica misses is not the expiry itself
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (dw (nd:wallet-open-deposit w id)))
      (nd:credit-onchain a la dw 1000 :txid (u:sha256 (hx "c2c1"))))
    (let* ((expiry (lg:ledger-quorum-expiry (nd:record-ledger la)))
           (*height* (+ expiry 4)))
      (check-equal "the tip lookup of a ledger the relays hold nothing of is NIL, not 0"
                   (nd::relay-tip-seq b (make-string 64 :initial-element #\a) (nd:node-pubkey a)) nil)
      (check-equal "b's replica: the relays show it current" (nd::replica-currency b (nd:find-record b id)) :current)
      (let ((read (fdefinition 'nd::relay-read)))
        (setf (fdefinition 'nd::relay-read) (lambda (&rest a) (prog1 (apply read a) (setf nd::*cut-read* t))))
        (unwind-protect (check-equal "a lookup cut short may lack the operator's next: unknown" (nd::replica-currency b (nd:find-record b id)) :unknown)
          (setf (fdefinition 'nd::relay-read) read)))
      ;; c is behind (it missed the tail), and the newest-20 lookup finds none of the operator's
      ;; updates (on L: the members' forks crowded them out).  Before: "tip NIL" = current, disputed.
      (let* ((rc (nd:find-record c id))
             (stale (nd::make-record :id-hex id :ledger (lg:replay (reverse (rest (nd::record-history rc))))
                                     :history (rest (nd::record-history rc)))))
        (setf (gethash id (nd:node-ledgers c)) stale)
        (sb-int:encapsulate 'nd::relay-tip-seq 'blind (lambda (f &rest args) (declare (ignore f args)) nil))
        (unwind-protect
             (progn (check "c's stale replica still shows the lapsed expiry" (nd::expired-quorum-p c stale *height* 3))
                    (check-equal "a replica behind, the tip lookup blind: behind, by number" (nd::replica-currency c stale) :behind)
                    (check-equal "so c does not judge" (nd:dispute-expired-quorums c :grace 3) '())
                    (check "and says why" (search "behind the relay" (gethash id (nd::node-dispute-notes c)))))
          (sb-int:unencapsulate 'nd::relay-tip-seq 'blind))
        (setf (gethash id (nd:node-ledgers c)) rc))
      ;; the relays fail outright
      (setf (nd::node-bus d) (make-instance '%down-bus))
      (check-equal "a lookup that fails: unknown" (nd::replica-currency d (nd:find-record d id)) :unknown)
      (check-equal "and unknown is not current: d does not judge" (nd:dispute-expired-quorums d :grace 3) '())
      (check "it says that the relays have not finished" (search "the relays have not finished" (gethash id (nd::node-dispute-notes d))))
      (setf (nd::node-bus d) bus)
      ;; the relays lost our tip: nothing shows the replica current
      (let* ((saved (bus:mock-bus-events bus))
             (tipseq (lg:ledger-sequence (nd:record-ledger (nd:find-record d id)))))
        (setf (bus::mock-bus-events bus)
              (remove-if (lambda (e) (and (= (cl-nostr.event:event-kind e) w:+kind-update+)
                                          (let ((u (ignore-errors (w:event->update e))))
                                            (and u (string= (u:bytes->hex (up:update-ledger-id u)) id) (= (up:update-seq u) tipseq)))))
                         saved))
        (check-equal "relays without our tip: unknown" (nd::replica-currency d (nd:find-record d id)) :unknown)
        (check-equal "d does not judge" (nd:dispute-expired-quorums d :grace 3) '())
        (setf (bus::mock-bus-events bus) saved))
      ;; positive control: the same d, the relays healthy
      (check-equal "positive control: shown current, d disputes the lapsed quorum" (nd:dispute-expired-quorums d :grace 3) (list id)))))

;;; C3 (signet B, H, J, D): a rotating QuorumBegin whose rungs never confirmed named a vault that never
;;; existed; read as "spent", the disputes stuck on "reserves spent, but not by a confiscation we can
;;; rebuild" with the real vault unspent.  Which vault the ledger names then is open (P1); that an
;;; outpoint that never existed is not spent is not.
(with-gate ("C3: a QuorumBegin whose rungs never confirmed names no spent vault; the dispute targets the unspent one")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111181) :bus bus :height-fn hf :broadcast-fn (lambda (bytes) bytes t)))
         (b (nd:make-node :priv (tk 22222222222222222282) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333383) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444484) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:c3" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (unspent (make-hash-table :test #'equalp)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "c3f0")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:rotate-vault a la :timeout 20)
    (nd:begin-quorum a la)
    (let* ((rb (nd:find-record b id))
           (qbs (nd::record-updates-of rb :quorum-begin))
           (qb2 (op:update-op (first qbs))) (qb1 (op:update-op (second qbs)))
           (rungs (fr:rotation-rungs qb2))
           (old (list (op:field qb1 :new-outpoint-txid) (op:field qb1 :new-outpoint-vout))))
      (check-equal "two QuorumBegins, the second rotating over four rungs" (list (length qbs) (length rungs)) '(2 4))
      (setf (nd::node-chain-fn b) (lambda (txid vout &optional (mempool t)) (declare (ignore mempool))
                                    (gethash (list txid vout) unspent)))
      (flet ((resolved () (multiple-value-list (nd::disputed-reserves b rb))))
        ;; never confirmed: the old vault is unspent, so no rung exists
        (setf (gethash old unspent) (list :value-sats 39000 :confirmations 10))
        (let ((r (resolved)))
          (check-equal "status: the rungs never confirmed" (eighth r) :never-confirmed)
          (check-equal "the QuorumBegin skipped is the rotating one" (mapcar #'up:update-seq (ninth r)) (list (up:update-seq (first qbs))))
          (check-bytes "the vault is the one that exists: the previous QuorumBegin's" (second r) (first old))
          (check-equal "at its vout" (third r) (second old))
          (check-equal "and its script is the previous quorum's (members)" (rs:reserves-members (first r)) (op:field qb1 :quorum-members))
          (check "which is not spent" (not (nd::vault-spent-p b (second r) (third r))))
          (check-bytes "the ledger still NAMES rung 0 (named-reserves; P1 open)" (second (multiple-value-list (nd::named-reserves b rb))) (first rungs))
          (check "negative control: the old reading of the named vault is 'spent'"
                 (nd::vault-spent-p b (first rungs) 0)))
        ;; positive control: rung 1 confirmed (the old vault is spent by it)
        (remhash old unspent)
        (setf (gethash (list (second rungs) 0) unspent) (list :value-sats 38500 :confirmations 3))
        (let ((r (resolved)))
          (check-equal "a confirmed rung: the named vault" (eighth r) :named)
          (check-bytes "rung 1's output" (second r) (second rungs))
          (check-equal "at the chain's amount" (fourth r) 38500))
        ;; both gone: spent, as before
        (clrhash unspent)
        (clrhash nd::*vault-rungs*)
        (let ((r (resolved)))
          (check-equal "no vault unspent: spent" (eighth r) :spent)
          (check-bytes "named: the latest's rung 0, as before" (second r) (first rungs)))))))

(defun %capture-respond (node thunk)
  "Call THUNK; NODE's last respond as (success error)."
  (let ((answer nil))
    (sb-int:encapsulate 'nd::respond 'capture
                        (lambda (f n request success &rest kw)
                          (when (eq n node) (setf answer (list success (getf kw :error))))
                          (apply f n request success kw)))
    (unwind-protect (funcall thunk) (sb-int:unencapsulate 'nd::respond 'capture))
    answer))

;;; DEP-03 Rotation ordering.  Members that answer after the 30 s round (signet: 60-90 s) are counted.
(with-gate ("a rung signature that answers after its round counts in the next")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111161) :bus bus :height-fn hf :broadcast-fn (lambda (bytes) bytes t)))
         (ms (loop for k in '(22222222222222222262 33333333333333333363 44444444444444444464)
                   collect (nd:make-node :priv (tk k) :bus bus :height-fn hf)))
         (la (nd:open-ledger a :reserves-id "genesis:latesig" :reserves 15600000 :collateral 23400000))
         (asked 0) (slow t) (late '()))
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (flet ((seat () (dolist (m ms) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))))
      (seat)
      (nd:begin-quorum a la :funding-txid (u:sha256 (hx "1a7e51")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
      (seat))
    (nd:rotate-vault a la :timeout 20)
    ;; every answer to a rotation_sign is held back past its round
    (sb-int:encapsulate 'nd::handle-response 'slow
                        (lambda (f n e)
                          (if (and slow (eq n a) (gethash (w:event-request-id e) (nd::node-rung-requests a)))
                              (push e late)
                              (funcall f n e))))
    (sb-int:encapsulate 'nd::send-request 'count
                        (lambda (f n l act p &rest r)
                          (when (string= act "rotation_sign") (incf asked) (setf (getf r :timeout) 3))
                          (apply f n l act p r)))
    (unwind-protect
         (progn
           (check "the round falls short" (null (nth-value 2 (nd:begin-quorum a la))))
           (check "the rotation waits, recorded" (getf (nd::pending-rotation a la) :qb-seq))
           (check "the members had signed" late)
           (setf slow nil)
           (dolist (e late) (nd::handle-response a e))
           (let ((n asked)) 
             (nd::drive-rotation-rebroadcast a)
             (check "the next pass broadcasts it" (null (nd::pending-rotation a la)))
             (check-equal "without asking again" asked n))
           (check "and nothing of it is kept" (and (zerop (hash-table-count (nd::node-rung-answers a)))
                                                   (zerop (hash-table-count (nd::node-rung-requests a))))))
      (sb-int:unencapsulate 'nd::handle-response 'slow)
      (sb-int:unencapsulate 'nd::send-request 'count))
    ))

;;; DEP-03 Rotation ordering.  BEGIN-QUORUM records the QuorumBegin and gathers the rung signatures;
;;; the watch's pass, on its own thread, resumes a rotation recorded but not yet signed.  One that
;;; falls while the call is still gathering leaves the rotation to it.
(with-gate ("a rotation's keys are asked once: the watch leaves a gathering in progress alone")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (sent 0)
         (a (nd:make-node :priv (tk 11111111111111111171) :bus bus :height-fn hf :broadcast-fn (lambda (bytes) (incf sent) bytes t)))
         (ms (loop for k in '(22222222222222222272 33333333333333333373 44444444444444444474)
                   collect (nd:make-node :priv (tk k) :bus bus :height-fn hf)))
         (la (nd:open-ledger a :reserves-id "genesis:askedonce" :reserves 15600000 :collateral 23400000))
         (asked 0) (signed 0) (passes 0))
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (flet ((seat () (dolist (m ms) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))))
      (seat)
      (nd:begin-quorum a la :funding-txid (u:sha256 (hx "1a7e52")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
      (seat))
    (nd:rotate-vault a la :timeout 20)
    ;; the watch's pass runs once the call's request is about to go out: recorded, not yet signed
    (sb-int:encapsulate 'nd::send-request 'once
                        (lambda (f n l act p &rest r)
                          (when (and (eq n a) (string= act "rotation_sign"))
                            (when (= (incf asked) 1)
                              (at-once (lambda () (nd::drive-rotation-rebroadcast a) (incf passes)))))
                          (apply f n l act p r)))
    (sb-int:encapsulate 'nd::respond 'once
                        (lambda (f n request success &rest kw)
                          (when (and success (member n ms) (string= (w:event-action request) "rotation_sign")) (incf signed))
                          (apply f n request success kw)))
    (unwind-protect
         (multiple-value-bind (qu reserves txid) (nd:begin-quorum a la)
           (declare (ignore reserves))
           (check "the QuorumBegin is recorded" (and qu t))
           (check "the watch's pass ran while the call was gathering" (= passes 1))
           (check "the call signed and broadcast the rotation" (and txid t))
           (check "nothing of it is left pending" (null (nd::pending-rotation a la)))
           (check-equal "the keys were asked once" asked 1)
           (check "no key signed the ladder twice" (<= signed (length ms)))
           (check-equal "rung 0 was broadcast once" sent 1)
           (check "no ledger is left marked" (zerop (hash-table-count (nd::node-rung-gathering a)))))
      (sb-int:unencapsulate 'nd::respond 'once)
      (sb-int:unencapsulate 'nd::send-request 'once))))

(with-gate ("ledger_history: answers are budgeted per member, strangers share one budget and cannot starve a member")
  (multiple-value-bind (a d la id) (%gap-setup "c1f")
    (declare (ignore la))
    (let* ((stranger (nd:make-node :priv (tk 99999999999999999991) :bus (nd::node-bus a) :height-fn (lambda () *height*)))
           (to-a (list (list "p" (nd::x-hex (nd:node-pubkey a)))))
           (ask (lambda (n) (nd::send-request n id "ledger_history" (w:json-object "from_sequence" 0) :want 1 :timeout 0.3 :extra-tags to-a))))
      (check "pure gate: none given yet" (nd::history-admit-p nil 5 2000))
      (check "pure gate: inside the interval, no" (not (nd::history-admit-p 1000 2999 2000)))
      (check "pure gate: at the interval, yes" (nd::history-admit-p 1000 3000 2000))
      (check "a stranger's first request is answered" (funcall ask stranger))
      (check "its second, at once, is not" (null (funcall ask stranger)))
      (check "nor five more (well inside its interval)" (notany #'identity (loop repeat 5 collect (funcall ask stranger))))
      (check "a member is still answered while the stranger spams" (funcall ask d))
      (check "the member's own second, at once, is not" (null (funcall ask d)))
      (setf (gethash (concatenate 'string id ":" (string-downcase (nd::x-hex (nd:node-pubkey d)))) (nd::node-history-answers a))
            (- (nd::%now-ms) nd::*history-member-interval-ms*))
      (check "after its interval, the member is answered again" (funcall ask d))
      ;; negative control: no stranger budget, and the stranger is answered every time
      (let ((nd::*history-stranger-interval-ms* 0))
        (check "negative control: unbudgeted, every stranger request is answered"
               (every #'identity (loop repeat 3 collect (funcall ask stranger))))))))

;;; What a reader with no replica makes of everything a relay returns under a ledger's tag, on a ledger of
;;; this design.  (The shared vectors of this walk, verified_chain.json, named_form.json and
;;; cosigner_twice.json, are written by deposits-rust on ledgers of rulesets this tree no longer folds.)
(with-gate ("wallet reads: a reader with no replica verifies a one-vault ledger from its updates alone")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111171) :bus bus :height-fn hf))
         (ms (loop for k in '(22222222222222222272 33333333333333333373 44444444444444444474)
                   collect (nd:make-node :priv (tk k) :bus bus :height-fn hf)))
         (la (nd:open-ledger a :reserves-id "genesis:reader" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la))
         (stranger (nd:make-node :priv (tk 99999999999999999979) :bus (bus:make-mock-bus) :height-fn hf)))
    (dolist (m ms)
      (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "5eade5")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let ((w (nd:make-wallet :priv (tk 55555555555555555575) :bus bus)))
      (nd:wallet-open-deposit w id))
    (let* ((chain (reverse (nd:record-history la)))
           (hashes (lambda (us) (mapcar (lambda (u) (u:bytes->hex (up:chain-hash u))) us))))
      (check "the ledger has cosigned updates above its QuorumBegin" (up:update-cosignatures (car (last chain))))
      (multiple-value-bind (ledger got) (nd::verified-ledger chain id)
        (check "the chain, as a relay returns it, verifies under its operator"
               (and ledger (equalp (lg:ledger-operator-key ledger) (nd:node-pubkey a))))
        (check-equal "and is read whole" (funcall hashes got) (funcall hashes chain)))
      (check-equal "in any order" (funcall hashes (nth-value 1 (nd::verified-ledger (reverse chain) id))) (funcall hashes chain))
      (check "without its LedgerOpen nothing verifies" (null (nd::verified-ledger (rest chain) id)))
      (let* ((k (floor (length chain) 2)) (gapped (append (subseq chain 0 k) (nthcdr (1+ k) chain))))
        (check-equal "with a gap, the chain ends below it"
                     (funcall hashes (nth-value 1 (nd::verified-ledger gapped id))) (funcall hashes (subseq chain 0 k))))
      ;; the last update again without its cosignatures, signed by the operator alone: beside the cosigned one it is nothing
      (let* ((top (car (last chain)))
             (alone (let ((u (up::copy-signed-update top))) (setf (up:update-cosignatures u) '()) (up:sign-operator u (nd::node-priv a)) u)))
        (check-equal "the operator's word alone does not replace the cosigned update"
                     (funcall hashes (nth-value 1 (nd::verified-ledger (append chain (list alone)) id))) (funcall hashes chain))
        (check-equal "nor stand for it where the cosigned one is missing"
                     (funcall hashes (nth-value 1 (nd::verified-ledger (append (butlast chain) (list alone)) id))) (funcall hashes (butlast chain))))
      ;; a stranger's LedgerOpen and updates under this id's tag
      (let ((ls (nd:open-ledger stranger :reserves-id "genesis:reader-stranger")))
        (check-equal "a stranger's ledger beside it is not this one"
                     (funcall hashes (nth-value 1 (nd::verified-ledger (append (reverse (nd:record-history ls)) chain) id))) (funcall hashes chain))))))

;;; A watch step that took a seat ended in "The value 0 is not of type RECORD" (devnet, 2027-01-01): what it
;;; sent waited, a message run meanwhile added a ledger, and the table it was walking grew.
(with-gate ("the ledgers we hold, walked while others are added")
  (let* ((node (nd:make-node :priv (tk 66666666666666666601) :bus (bus:make-mock-bus) :height-fn (lambda () 100))) (seen '()))
    (flet ((open-some (from n) (loop for i from from below (+ from n) do (nd:open-ledger node :reserves-id (format nil "genesis:walk~a" i)))))
      (open-some 0 7)
      (loop for rec in (nd::held-records node) for first = t then nil
            do (push rec seen) (when first (open-some 7 30)))
      (check-equal "each of the seven is given once" (length (remove-duplicates seen)) 7)
      (check "and each is a record" (every (function nd::record-p) seen))
      (check-equal "the next walk has them all" (length (nd::held-records node)) 37))))

;; Last: REPORT quits, so a gate after it never runs (the h_L gate sat after it from d390361 to
;; 2026-12-12, unexecuted; the next one until 2027-01-01).
(report)
