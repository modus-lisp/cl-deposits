;;;; inspect/node-test.lisp — four nodes and two wallets on one in-process bus:
;;;; quorum formation, QuorumBegin, deposits, a hash-locked transfer; every
;;;; published update re-verified with the same code that verified the fixture.

(in-package #:cl-deposits.test)

(defvar *height* 1000)

;; These gates predate grounded arms (DEP-18 grounded-arms-v7): many of their disputes carry the
;; reason "test" and no proof, which grounded-arms-v7 disregards.  They run under the ruleset
;; before it; the gate "grounded arms" below runs under grounded-arms-v7.
(setf lg:+current-ruleset+ "balance-anchor-v6")
(defvar *d2-theft* nil "The D2 theft transaction, for the authorised_confiscation vector.")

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
        (check-equal "locked after TransferLock" (multiple-value-list (nd:wallet-balance w1 id d1)) '(100000 40000))
        (check "TransferComplete with the preimage" (nd:wallet-complete-transfer w1 id tid preimage))
        (check-equal "balances settle 60000 / 40000"
                     (list (nd:wallet-balance w1 id d1) (nd:wallet-balance w2 id d2)) '(60000 40000)))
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
             (o (list :type :transfer-lock :transfer-nonce tn :source-deposit-id d1 :destination-deposit-id d2 :amount 1000 :fee 0
                      :completion-script (format nil "sha256(~a)" (u:bytes->hex (u:sha256 (hx "dead")))) :timeout-height (+ *height* 144)
                      :transfer-id (u:sha256 (u:cat tn d1 d2)) :nonce (op:field took :nonce) :expiry (+ *height* 144) :witness '())))
        (setf (getf o :witness) (d17:sign-operation o (nd::wallet-signer w1 id d1)))
        (check-signals "replayed nonce is refused" nd:node-error (nd::wallet-send-lock w1 id o)))
      ;; DEP-17 §duplicate delivery: one transfer_lock delivered twice is committed once, and both
      ;; deliveries get the original answer (the signet soak, 2026-10-21, answered the second
      ;; "nonce already accepted").
      (let* ((tn (u:sha256 (hx "d0d0"))) (tid (u:sha256 (u:cat tn d1 d2)))
             (o (list :type :transfer-lock :transfer-nonce tn :source-deposit-id d1 :destination-deposit-id d2
                      :amount 500 :fee 0 :completion-script (format nil "sha256(~a)" (u:bytes->hex (u:sha256 (hx "01"))))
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
      ;; The cut leaves the list it was given as it was (SORT over REMOVE-IF relinked a shared tail).
      (let* ((arms (loop for i in '(3 1 2) collect (list (u:hex->bytes (format nil "0~a" i)) nil nil nil i))) (was (copy-list arms)))
        (nd:split-armers arms 0 (constantly nil) :confiscated-at 10)
        (check-equal "split-armers leaves its caller's list alone" arms was))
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
        (check-equal "obligations from the fold" (lg:total-obligations fresh) 125000))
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



(with-gate ("disputes: fraud proof, forks, confiscation, lottery, custody transfer")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a2" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d2")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w1 (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (d1 (nd:wallet-open-deposit w1 id)))
      (nd:credit-onchain a la d1 100000 :txid (u:sha256 (hx "c0ffee2")))
      ;; --- The operator equivocates: two different updates at the same sequence.
      (let* ((seq (1+ (lg:ledger-sequence (nd:record-ledger la))))
             (mk (lambda (amount)
                   (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id) :seq seq
                                                   :prev-hash (lg:ledger-chain-tip (nd:record-ledger la))
                                                   ;; DEP-02: at the chain's height, naming a block
                                                   :block-height *height* :block-hash (u:sha256 (u:ascii->bytes "block"))
                                                   :message (op:encode-operation
                                                             (lg:fill-balance-commitments
                                                              (nd:record-ledger la)
                                                              (list :type :onchain-credit :txid (u:sha256 (hx "ee")) :vout 0
                                                                    :deposit-id d1 :amount amount :funding-address "x")
                                                              *height* seq)))))
                     (up:sign-operator u (nd::node-priv a)) u)))
             (u1 (funcall mk 1)) (u2 (funcall mk 2))
             (proof (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) u1 u2)))
        (check "equivocation proof verifies" (fr:verify-equivocation proof (reverse (nd:record-history la))))
        (check "a same-content pair is not an equivocation" (not (fr:verify-equivocation (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) u1 u1) (reverse (nd:record-history la)))))
        ;; The operator's signature covers the cosignatures' bytes, not the member_ledger_hash beside
        ;; each: anyone can alter one in a copy of an honest update.
        (let* ((ours (find-if #'up:update-cosignatures (nd:record-history la)))
               (copy (up:decode-update (up:encode-update ours)))
               (history (reverse (nd:record-history la)))
               (accuse (lambda (u v) (fr:verify-equivocation (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) u v) history))))
          (setf (up:cosig-member-ledger-hash (first (up:update-cosignatures copy))) (u:sha256 (hx "a1")))
          (check "the copy's operator signature verifies and its content hash differs"
                 (and (up:verify-operator-signature copy) (not (equalp (up:content-hash copy) (up:content-hash ours)))))
          (check "an altered copy of an honest update is no equivocation"
                 (not (or (funcall accuse ours copy) (funcall accuse copy ours))))
          (check "nor a non-conforming update"
                 (not (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) copy) history)))
          (check "nor a non-conforming cosignature of its cosigner or its operator"
                 (notany (lambda (who) (fr:verify-non-conforming-cosignature
                                        (fr:make-non-conforming-cosignature-proof who (u:sha256 (hx "a2")) copy
                                                                                  (up:update-seq (find :quorum-begin (nd:record-history la) :key (lambda (u) (op:update-type u)))))
                                        history))
                         (list (nd:node-pubkey a) (up:cosig-pubkey (first (up:update-cosignatures copy)))))))
        (check-bytes "proof hash survives the JSON round trip" (fr:proof-hash (fr:json->proof (fr:proof->json proof))) (fr:proof-hash proof))
        (check-equal "proof discriminant" (fr:proof-discriminant :equivocation) 8)
        ;; A non-conforming update: crediting beyond... (a DepositClose on a funded deposit)
        (let ((bad (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id) :seq seq
                                                   :prev-hash (lg:ledger-chain-tip (nd:record-ledger la))
                                                   :message (op:encode-operation (list :type :deposit-close :deposit-id d1)))))
                     (up:sign-operator u (nd::node-priv a)) u)))
          (check "non-conforming update proof verifies against the canonical history"
                 (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) bad)
                                                  (reverse (nd:record-history la))))
          (check "a conforming update is not a valid proof"
                 (not (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) u1)
                                                       (reverse (nd:record-history la))))))
        ;; --- A replica whose state is wrong (an update applied twice, as racing catch-ups did on
        ;; the soak, 2026-10-30) refuses a conforming update on its commitments.  The fault is
        ;; ours: no proof, no dispute, the replica is rebuilt from its history.
        (let* ((hist (nd:record-history la))
               (rec (nd::index-record (nd::make-record :id-hex id :ledger (lg:replay (reverse hist)) :history hist)))
               (dep (lg:find-deposit (nd:record-ledger rec) d1))
               (right (lg:deposit-balance dep))
               (dd (nd::node-data-dir a)))
          (incf (lg:deposit-balance dep) 7)
          (setf (nd::node-data-dir a) nil)
          (unwind-protect
               (check-equal "a replica's own fault is not reported" (nd::report-non-conforming a rec u1 "test: commitment mismatch") nil)
            (setf (nd::node-data-dir a) dd))
          (check-equal "and the replica is repaired from its history"
                       (lg:deposit-balance (lg:find-deposit (nd:record-ledger rec) d1)) right)
          (check "with no dispute fork" (not (nd::live-fork a id (nd:node-pubkey a)))))
        ;; --- Checkpoints are made by replay, never copied from the live state.  A live state that
        ;; went wrong (here: a balance bumped, as a double apply would) is caught at the next
        ;; checkpoint, replaced by the replay, counted, and no one is accused.  Proofs are judged
        ;; from the replayed checkpoints, and a genuine fault is still proven from them.
        (let* ((hist (nd:record-history la))
               (rec (nd::index-record (nd::make-record :id-hex id :ledger (lg:replay (reverse hist)) :history '())))
               (chron (reverse hist)))
          ;; rebuild REC by pushing every update, with a checkpoint at every push past the first few
          ;; (in line here; the background worker's turn is below)
          (setf (nd:record-ledger rec) (lg:make-ledger) (nd::record-count rec) 0)
          (let ((nd::*async-checkpoints* nil))
          (let ((nd::*checkpoint-every* 1000000))
            (dolist (u (butlast chron 2)) (lg:apply-update (nd:record-ledger rec) u) (nd::record-push rec u)))
          (let ((nd::*checkpoint-every* 1))
            ;; a clean checkpoint first
            (let ((u (car (last chron 2)))) (lg:apply-update (nd:record-ledger rec) u) (nd::record-push rec u))
            (check-equal "a clean checkpoint finds no mismatch" (nd::record-ckpt-mismatches rec) 0)
            (let ((u (car (last chron))))
              (lg:apply-update (nd:record-ledger rec) u)
              (incf (lg:deposit-balance (lg:find-deposit (nd:record-ledger rec) d1)) 7)   ; as a double apply would
              (let ((nd::*verify-indexes* nil)) (nd::record-push rec u)))))
          ;; The same off the append path: the live state is copied at the checkpoint, the worker
          ;; replays and compares, and the repair lands at the owner's next push.
          (let ((arec (nd::index-record (nd::make-record :id-hex id :ledger (lg:make-ledger) :history '())))
                (nd::*async-checkpoints* t))
            (let ((nd::*checkpoint-every* 1000000))
              (dolist (u (butlast chron 2)) (lg:apply-update (nd:record-ledger arec) u) (nd::record-push arec u)))
            (let ((nd::*checkpoint-every* 1))
              (let ((u (car (last chron 2)))) (lg:apply-update (nd:record-ledger arec) u) (nd::record-push arec u))
              (check "background checkpoints finish" (nd::checkpoint-quiesce 60))
              (check-equal "a clean background checkpoint finds no mismatch" (nd::record-ckpt-mismatches arec) 0)
              (let ((u (car (last chron))))
                (lg:apply-update (nd:record-ledger arec) u)
                (incf (lg:deposit-balance (lg:find-deposit (nd:record-ledger arec) d1)) 7)
                ;; the index check (index-test.lisp) looks at a random sequence: one run in seven it
                ;; was the one corrupted here, and the gate failed for it
                (let ((nd::*verify-indexes* nil)) (nd::record-push arec u)))
              (check "and finish again" (nd::checkpoint-quiesce 60))
              (check-equal "a background checkpoint catches the corrupted live state" (nd::record-ckpt-mismatches arec) 1)
              (check "logged, accusing no one" (some (lambda (m) (search "CHECKPOINT MISMATCH" m)) (nd::record-ckpt-events arec)))
              (check "and holds the replay for the owner" (nd::record-ckpt-repair arec))
              (nd::carry-checkpoint-repair arec)
              (check-equal "which the owner takes as its live state"
                           (lg:encode-state (nd:record-ledger arec)) (lg:encode-state (nd:record-ledger la)))))
          (check-equal "a corrupted live state is caught at the next checkpoint" (nd::record-ckpt-mismatches rec) 1)
          (check-equal "and replaced by the replay"
                       (lg:deposit-balance (lg:find-deposit (nd:record-ledger rec) d1))
                       (lg:deposit-balance (lg:find-deposit (nd:record-ledger la) d1)))
          (check "and logged, accusing no one"
                 (some (lambda (m) (search "CHECKPOINT MISMATCH" m)) (nd::record-ckpt-events rec)))
          (check-equal "the live state now encodes as the replayed checkpoint"
                       (lg:encode-state (nd:record-ledger rec)) (lg:encode-state (cdr (first (nd::record-checkpoints rec)))))
          (check-equal "the state encoding round-trips"
                       (lg:encode-state (lg:decode-state (lg:encode-state (nd:record-ledger la)))) (lg:encode-state (nd:record-ledger la)))
          (let ((bad (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id) :seq seq
                                                     :prev-hash (lg:ledger-chain-tip (nd:record-ledger la))
                                                     :message (op:encode-operation (list :type :deposit-close :deposit-id d1)))))
                       (up:sign-operator u (nd::node-priv a)) u)))
            (check "a genuine fault is still proven from the replayed checkpoints"
                   (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) bad)
                                                    (reverse (nd:record-history rec)) :prefix-ledger-fn (nd::prefix-ledger-fn rec)))
            (check "and a conforming update is not"
                   (not (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) u1)
                                                         (reverse (nd:record-history rec)) :prefix-ledger-fn (nd::prefix-ledger-fn rec)))))
          ;; persisted and read back
          (let ((dir (scratch "cl-deposits-ckpt-~a/" (scratch-id))) (dd (nd::node-data-dir a)))
            (ensure-directories-exist dir)
            (setf (nd::node-data-dir a) dir)
            (unwind-protect
                 (progn (nd::persist-checkpoint a rec)
                        (multiple-value-bind (cseq chash cl) (nd::read-checkpoint (nd::checkpoint-path a rec))
                          (check-equal "a persisted checkpoint reads back at its sequence" cseq (car (first (nd::record-checkpoints rec))))
                          (check "with its update's chain hash" (string= chash (u:bytes->hex (up:chain-hash (nd::record-update-at rec cseq)))))
                          (check-equal "and the same state" (lg:encode-state cl) (lg:encode-state (cdr (first (nd::record-checkpoints rec)))))))
              (setf (nd::node-data-dir a) dd)
              (uiop:delete-directory-tree (pathname dir) :validate t :if-does-not-exist :ignore))))
        ;; --- Relabelling (red team, the reference's bedabe0/f581dba): ledger_id is signed by
        ;; no one and A signs its other ledger with the same key, so any of that ledger's
        ;; updates carries a valid signature under this ledger's id.  None of them is proof.
        (let* ((lx (nd:open-ledger a :reserves-id "genesis:a2-other"))
               (history (reverse (nd:record-history la)))
               (relabel (lambda (u) (let ((c (up:decode-update (up:encode-update u)))) (setf (up:update-ledger-id c) (u:hex->bytes id)) c)))
               (x0 (funcall relabel (first (last (nd:record-history lx)))))
               (a0 (first history))
               (stray (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id) :seq seq
                                                      :prev-hash (u:sha256 (hx "e15e")) ; another ledger's tip
                                                      :message (op:encode-operation (list :type :deposit-close :deposit-id d1)))))
                        (up:sign-operator u (nd::node-priv a)) u))
               (rewind (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id) :seq seq
                                                       :prev-hash (up:chain-hash (nth (- seq 3) history))
                                                       :message (op:encode-operation (list :type :deposit-close :deposit-id d1)))))
                         (up:sign-operator u (nd::node-priv a)) u)))
          ;; v2 signs ledger_id: the relabelled copy no longer verifies at all.  The
          ;; chain-binding checks below stay as a second line (STRAY and REWIND are
          ;; signed as this ledger's, and still must bind to its chain).
          (check "a relabelled update no longer carries a valid operator signature (v2)" (not (up:verify-operator-signature x0)))
          (check "the other ledger's genesis, relabelled, is not an equivocation with this one's"
                 (not (fr:verify-equivocation (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) a0 x0) history)))
          (check "an update following nothing in this ledger is not a non-conforming proof"
                 (not (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) stray) history)))
          (check "an update that rewinds this ledger's chain is a non-conforming proof"
                 (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) rewind) history))
          (check "the other ledger's genesis, relabelled, is not a non-conforming seq-0 proof"
                 (not (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) x0) history)))
          (ignore-errors (nd::accept-update b (nd:find-record b id) x0))   ; refused: bad signature
          (check "a member handed a relabelled update does not cry equivocation"
                 (notany (lambda (m) (nd:find-fork m id (nd:node-pubkey m))) (list b c d)))
          ;; The relabelled updates now sit on the relay beside the real ones at the
          ;; same sequences.  Rebuilding the ledger from the relay must follow the chain.
          (let* ((k (- seq 3))
                 (stray-k (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id) :seq k
                                                          :prev-hash (u:sha256 (hx "e15e"))
                                                          :message (op:encode-operation (list :type :deposit-close :deposit-id d1)))))
                            (up:sign-operator u (nd::node-priv a)) u))
                 (e (nd:make-node :priv (tk 66666666666666666666) :bus bus :height-fn hf)))
            (bus:bus-publish bus (w:update-event (nd::node-keypair a) x0))
            (bus:bus-publish bus (w:update-event (nd::node-keypair a) stray-k))
            (let ((f (nd::follow-ledger e id)))
              (check-equal "a follower rebuilds the ledger itself past a relabelled genesis"
                           (list (nd:record-id-hex f) (lg:ledger-sequence (nd:record-ledger f)))
                           (list id (lg:ledger-sequence (nd:record-ledger la)))))
            (let* ((prefix (subseq history 0 k))
                   (behind (nd::make-record :id-hex id :ledger (lg:replay prefix) :history (reverse prefix))))
              (nd::catch-up e behind)
              (check-equal "catch-up steps over a relabelled update at its next sequence"
                           (lg:ledger-sequence (nd:record-ledger behind)) (lg:ledger-sequence (nd:record-ledger la))))))
        ;; --- Broadcast the proof: every member verifies it and forks.
        (nd:broadcast-fraud b proof)
        (check "all three members opened dispute forks"
               (every (lambda (m) (nd:find-fork m id (nd:node-pubkey m))) (list b c d)))
        (check "members replicate each other's forks"
               (every (lambda (m) (= 3 (length (nd:forks-of m id)))) (list b c d)))
        (check-equal "the operator sees its whole quorum disputing" (length (nd::disputing-members a la)) 3)
        (check "a disputing member refuses to extend the operator's base chain"
               (every (lambda (m) (search "ledger disputed" (handler-case (progn (nd::check-not-deposed m (nd:find-record m id)) "")
                                                                  (error (e) (princ-to-string e)))))
                      (list b c d)))
        (check "and stands down at once instead of soliciting cosignatures it cannot get"
               (search "ledger disputed" (handler-case (progn (nd:credit-onchain a la (nd:wallet-open-deposit (nd:make-wallet :priv (tk 66666666666666666666) :bus bus) id) 5000 :txid (u:sha256 (hx "c0ffee3"))) "")
                                           (error (e) (princ-to-string e)))))
        (let ((f (nd::follow-ledger (nd:make-node :priv (tk 77777777777777777777) :bus bus :height-fn hf) id)))
          (check-equal "rebuilding from the relay follows the operator's chain, not the forks' updates beside it"
                       (lg:ledger-sequence (nd:record-ledger f)) (lg:ledger-sequence (nd:record-ledger la))))
        (check-equal "fork state is disputed" (lg:ledger-dispute-state (nd:record-ledger (nd:find-fork b id (nd:node-pubkey b)))) :disputed)
        ;; --- Arm.
        (dolist (m (list b c d)) (nd:arm-dispute m (nd:find-fork m id (nd:node-pubkey m)) :replacement (list (u:sha256 (nd:node-pubkey m)) 0 10000000)))
        (check-equal "three armers visible to everyone" (mapcar (lambda (m) (length (nd:armers-of m id))) (list b c d)) '(3 3 3))
        ;; A re-arm (the same commitment, new collateral) replaces the first arm; it is not a fourth armer.
        (nd:arm-dispute b (nd:find-fork b id (nd:node-pubkey b)) :replacement (list (u:sha256 (hx "be")) 1 12000000))
        (check-equal "a re-arm is still three armers" (mapcar (lambda (m) (length (nd:armers-of m id))) (list b c d)) '(3 3 3))
        (check-equal "and the re-armed member's latest collateral counts"
                     (third (fourth (find (nd:node-pubkey b) (nd:armers-of c id) :key #'first :test #'equalp))) 12000000)
        ;; --- FINDINGS D2: one armer proposes a "confiscation" paying its own key, with a sighash
        ;; honestly computed over that transaction.  Co-signers must sign only their own rebuild.
        (multiple-value-bind (honest lottery0 prevouts reserves tier) (nd:build-confiscation b id)
          (declare (ignore lottery0))
          (let* ((sats (car (aref prevouts 0)))
                 (theft (btx:parse-tx (cl-consensus.wire:make-reader (btx:serialize-tx
                          (btx:make-tx :version 2 :locktime (btx:tx-locktime honest) :segwit-p t
                                       :inputs (btx:tx-inputs honest)
                                       :outputs (list (btx:make-txout :value (- sats 5000)
                                                                      :script (concatenate '(vector (unsigned-byte 8)) #(#x51 #x20) (up:x-only (nd:node-pubkey b)))))
                                       :witnesses (list nil))))))
                 (sighash (nd::confiscation-sighash theft prevouts reserves tier))
                 (responses (nd::send-request b id "confiscation_sign"
                                              (w:json-object "sighash" (u:bytes->hex sighash) "respectful" nil "tier_index" tier
                                                             "unsigned_tx" (nd::unsigned-tx-hex theft)
                                                             "last_valid_sequence" (lg:ledger-sequence (nd:record-ledger (nd:find-fork b id (nd:node-pubkey b)))))
                                              :want 2 :timeout 3)))
            (setf *d2-theft* theft)
            (check "D2: no member signs a proposed confiscation that pays the proposer's key"
                   (notany (lambda (r) (w:jget r "success")) responses))
            (check "D2: and no vault watch excuses it (it is not the rebuild from public state)"
                   (every (lambda (m) (not (nd::authorised-spend-p m (nd:find-record m id) theft :spend-height *height*)))
                          (list b c d)))))
        ;; --- Confiscation, built by b, signed by the recovery quorum over the relay.
        (past-arm-window b id)
        (multiple-value-bind (ctx lottery)
            (handler-case (nd::confiscate b id)
              (error (e) (format t "      confiscate failed: ~a~%      c log: ~{~a~^ | ~}~%      d log: ~{~a~^ | ~}~%" e (reverse (nd:node-log c)) (reverse (nd:node-log d))) (error e)))
          (check "confiscation spends the reserves via tier 0 (verified under consensus)" (and ctx t))
          (check-equal "punitive: the lottery output, then the anchor" (length (btx:tx-outputs ctx)) 2)
          (check "the confiscation's anchor is its dispute's fork-point anchor"
                 (equalp (rot:anchor-of ctx) (nd::dispute-anchor b id)))
          (check "lottery output pays the lottery script" (equalp (btx:txout-script (first (btx:tx-outputs ctx))) (lot:lottery-spk lottery)))
          (check "other members rebuilt the same lottery" (every (lambda (m) (let ((f (nd:find-fork m id (nd:node-pubkey m)))) (and (nd:record-lottery f) (equalp (lot:lottery-spk (nd:record-lottery f)) (lot:lottery-spk lottery))))) (list c d)))
          (check "signers kept the unsigned confiscation (same txid as the broadcast one)"
                 (every (lambda (m) (equalp (btx:tx-txid (nd:record-confiscation (nd:find-fork m id (nd:node-pubkey m)))) (btx:tx-txid ctx))) (list c d)))
;; inspect/vectors/authorised_confiscation.txt (DEP-06 "Authorised confiscation"), written
          ;; from this dispute when CL_DEPOSITS_WRITE_VECTORS is set; inspect/lottery-test.lisp
          ;; and deposits-rust (confiscation_rebuild) check it.
          (when (uiop:getenv "CL_DEPOSITS_WRITE_VECTORS")
            (let* ((ups (nd::ledger-updates-from-relays b id))
                   (armers (sort (copy-list (nd:armers-of b id)) #'u:bytes< :key #'first))
                   (out (lambda (tx) (u:bytes->hex (nd::unsigned-bytes tx))))
                   (with-outputs (lambda (outs) (btx:make-tx :version (btx:tx-version ctx) :locktime (btx:tx-locktime ctx) :segwit-p t
                                                             :inputs (btx:tx-inputs ctx) :outputs outs :witnesses (list nil))))
                   (first-out (first (btx:tx-outputs ctx)))
                   (subset (nd:build-confiscation b id :armers (subseq armers 0 2)
                                                       :snapshot (nth-value 2 (nd:split-armers (subseq armers 0 2) 0 nil)))))
              (with-open-file (o "inspect/vectors/authorised_confiscation.txt" :direction :output :if-exists :supersede)
                (format o "# DEP-06 \"Authorised confiscation\" (shared cl-deposits / deposits-rust), generated by cl-deposits~%")
                (format o "# (inspect/node-test.lisp): a vault spend is excused iff it is the confiscation the rules build~%")
                (format o "# from public state. Every update the relay holds of the ledger; each armer's pledge (created,~%")
                (format o "# value, unspent); then candidate spends, 1 = excused.~%")
                (format o "network signet~%ledger ~a~%spend_height ~a~%" id *height*)
                (dolist (u ups) (format o "update ~a~%" (u:bytes->hex (up:encode-update u))))
                (dolist (a armers)
                  (destructuring-bind (txid vout sats) (fourth a)
                    (format o "pledge ~a ~a ~a 1~%" (u:bytes->hex txid) vout sats)))
                (format o "case exact 1 ~a~%" (funcall out ctx))
                (format o "case subset 1 ~a~%" (funcall out subset))
                (format o "case theft 0 ~a~%" (funcall out *d2-theft*))
                (format o "case amount 0 ~a~%" (funcall out (funcall with-outputs
                                                                    (cons (btx:make-txout :value (- (btx:txout-value first-out) 1000) :script (btx:txout-script first-out))
                                                                          (rest (btx:tx-outputs ctx))))))
                (format o "case extra_output 0 ~a~%" (funcall out (funcall with-outputs
                                                                          (append (btx:tx-outputs ctx)
                                                                                  (list (btx:make-txout :value 1000 :script (btx:txout-script first-out)))))))
                (let* ((stranger (lot:make-participant :pubkey (up:x-only (nd:node-pubkey (nd:make-node :priv (tk 99999999999999999999) :bus (bus:make-mock-bus))))
                                                       :commitment (make-array 20 :element-type '(unsigned-byte 8) :initial-element 9) :target "t"))
                       (l (lot:build-lottery (cons stranger (lot:lottery-participants lottery)) (lot:lottery-recovery-voters lottery) (lot:lottery-recovery-threshold lottery) :network :signet)))
                  (format o "case stranger_in_lottery 0 ~a~%"
                          (funcall out (funcall with-outputs (cons (btx:make-txout :value (btx:txout-value first-out) :script (lot:lottery-spk l))
                                                                  (rest (btx:tx-outputs ctx))))))))))
                    ;; DEP-06 "Authorised confiscation": excused iff it is the rebuild from public state.
          (check "the vault watch excuses the confiscation: it is the rebuild from public state"
                 (every (lambda (m) (nd::authorised-spend-p m (nd:find-record m id) ctx :spend-height *height*)) (list b c d)))
          ;; The fork forgets its confiscation once the lottery output is spent (the winner's claim);
          ;; it stays excused, being rebuilt, not remembered (regtest red team, 2026-10-03: a
          ;; disputant accused the signers of its own concluded confiscation).
          (clrhash nd::*rebuilt-confiscations*)
          (let ((f (nd:find-fork c id (nd:node-pubkey c))) (saved nil))
            (setf saved (nd:record-confiscation f) (nd:record-confiscation f) nil)
            (check "a confiscation stays excused after its fork forgets it (the lottery claimed)"
                   (nd::authorised-spend-p c (nd:find-record c id) ctx :spend-height *height*))
            (setf (nd:record-confiscation f) saved))
          ;; ...and by a node that never saw the dispute: it rebuilds from the relay (regtest
          ;; 2026-10-14: restarted and new members accused the signers of a real confiscation).
          (clrhash nd::*rebuilt-confiscations*)
          (let ((stranger (nd:make-node :priv (tk 88888888888888888888) :bus bus :height-fn hf)))
            (check "a node that never saw the dispute excuses the real confiscation"
                   (nd::rebuilt-confiscation-p stranger id ctx :spend-height *height*)))
          ;; DEP-06 proof 10: the spend is read from the judge's own chain, in the block the proof
          ;; names.  A confiscation is the rebuild as of its block (the eligibility cut), so a judge
          ;; that took the block's height from the proof and never looked for the spend in it was
          ;; told by anyone when the spend happened: a copy naming a block from before the arms
          ;; rebuilt nothing, found no answer, and convicted every honest signer of the real
          ;; confiscation on a challenge the accuser signed itself (docs/ADVERSARIAL.md, 2026-12).
          (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
          (let* ((prevouts (nth-value 2 (nd:build-confiscation b id)))
                 (gseq (nd::latest-quorum-begin-seq (nd:find-record b id)))
                 (real (u:sha256 (hx "b10c"))) (early (u:sha256 (hx "ea71"))) (late (u:sha256 (hx "1a7e")))
                 (down nil)
                 (judge (nd:make-node :priv (tk 88888888888888888886) :bus bus :height-fn hf
                                      :height-of-block (lambda (h) (cond ((equalp h real) *height*) ((equalp h early) 1)
                                                                         ((equalp h late) (+ *height* 500))))
                                      :output-in-block (lambda (txid vout block)
                                                         (declare (ignore vout))
                                                         (cond (down (values :unread "down"))
                                                               ((not (member block (list real early late) :test #'equalp))
                                                                (values :no-block (+ *height* 500)))
                                                               ((and (equalp block real) (equalp txid (btx:tx-txid ctx)))
                                                                (let ((o (first (btx:tx-outputs ctx))))
                                                                  (values :paid *height* (btx:txout-script o) (btx:txout-value o))))
                                                               (t :absent)))))
                 (signer (find-if (lambda (m) (member (up:x-only (nd:node-pubkey m)) (fr::witness-signer-keys ctx prevouts) :test #'equalp))
                                  (list b c d)))
                 (accuser (tk 77777777777777777771))
                 (challenge (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey accuser) :ledger-id (u:sha256 (hx "acc5"))
                                                            :seq 7 :prev-hash (u:sha256 (hx "7e")) :block-height 1
                                                            :block-hash (u:sha256 (u:ascii->bytes "block"))
                                                            :message (op:encode-operation
                                                                      (list :type :quorum-challenge :challenged-ledger-id (u:hex->bytes id)
                                                                            :challenged-txid (btx:tx-txid ctx) :challenged-anchor (rot:anchor-of ctx))))))
                              (up:sign-operator u accuser) u))
                 (proof (lambda (block)
                          (fr:make-unauthorized-vault-spend-proof (nd:node-pubkey signer) (u:sha256 (hx "a11ce")) (u:hex->bytes id) gseq ctx prevouts block
                                                                  :challenge-update challenge :lapse-block-hash late)))
                 (verdict (lambda (block)
                            (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
                            (multiple-value-list (nd::vault-spend-proof-verdict judge (funcall proof block))))))
            (check "a signer of the real confiscation is among its witness" (and signer t))
            (check-equal "a lapsed challenge of the real confiscation convicts no signer: it is answered"
                         (funcall verdict real) '(nil "the spend is answered"))
            (check-equal "nor does a copy naming a block from before the arms: the spend is not in it"
                         (funcall verdict early) '(nil "the spend is not in the block the proof names"))
            (check-equal "nor one naming a block our chain does not hold"
                         (funcall verdict (u:sha256 (hx "0b0e"))) '(nil "spend block not in our chain"))
            (setf down t)
            (check-equal "a chain that does not answer is no verdict yet"
                         (third (funcall verdict real)) :unknown)
            (setf down nil)
            (check-equal "and the verdict comes once it answers"
                         (funcall verdict real) '(nil "the spend is answered")))
          ;; DEP-03 §"The dispute": a member's older DisputeEnter, on a vault the ledger rotated away
          ;; before this dispute, is no part of it.  The confiscation the disputants built must still
          ;; be recognised by a watch that sees that stale DisputeEnter (signet soak, 2026-11-02: it
          ;; moved the watch's fork point, the anchor missed, and the challenge lapsed into contagion).
          (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
          (let* ((stranger (nd:make-node :priv (tk 88888888888888888887) :bus bus :height-fn hf))
                 (q (nd::latest-quorum-begin-seq (nd:find-record b id)))
                 (stale (let ((u (up:make-signed-update :operator-id (nd:node-pubkey c) :ledger-id (u:hex->bytes id) :seq (max 1 (- q 1))
                                                        :prev-hash (u:sha256 (hx "57a1e"))
                                                        :block-height 1 :block-hash (u:sha256 (u:ascii->bytes "block"))
                                                        :message (op:encode-operation (list :type :dispute-enter :last-valid-sequence (max 0 (- q 2))
                                                                                            :reason "non_conforming_update")))))
                          (up:sign-operator u (nd::node-priv c)) u))
                 (relay (nd::ledger-updates-from-relays stranger id)))
            (check "a stale DisputeEnter is outside the dispute's scope"
                   (not (member stale (nd::dispute-scope (cons stale relay)))))
            (check "a watch that sees a member's stale DisputeEnter still excuses the real confiscation"
                   (nd::rebuilt-confiscation-p stranger id ctx :spend-height *height* :updates (cons stale relay)))
            (check "and the builder's anchor is the scoped fork point's"
                   (equalp (rot:anchor-of ctx) (nd::dispute-anchor (nd::dispute-view stranger id (nd::dispute-scope (cons stale relay))) id))))
;; DEP-03 §Arm manifests (ruled 2026-11-15, option A; docs/ADVERSARIAL.md §Backdated arms).
          ;; A participant signs a round-1 re-arm dated at the confiscation's block, pledging a coin
          ;; no pledge lookup knows, and publishes it after the spend: every subset of the latest
          ;; arms then fails to rebuild the spend, while the arm set its signers used still does.
          ;; Built on a copy of the relay's updates: nothing is published.
          (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
          (let* ((known (mapcar #'fourth (nd:armers-of b id)))
                 ;; the vector's pledges: each armer's declared coin, created at block 1 and unspent;
                 ;; any other coin is unknown (not found)
                 (judge (nd:make-node :priv (tk 88888888888888888886) :bus bus :height-fn hf
                                      :pledge-fn (lambda (txid vout from) (declare (ignore from))
                                                   (let ((k (find-if (lambda (p) (and (equalp (first p) txid) (eql (second p) vout))) known)))
                                                     (and k (list :created 1 :value-sats (third k) :spend :unspent))))))
                 (relay (nd::ledger-updates-from-relays judge id))
                 (manifest (nd::lottery-manifest b id lottery))
                 (armer (find-if (lambda (m) (equalp (nd:node-pubkey m) (first (first manifest)))) (list b c d)))
                 (fork (and armer (nd:find-fork armer id (nd:node-pubkey armer))))
                 (prior (and fork (car (last (nd::record-updates-of fork :dispute-armed)))))
                 (backdated (and prior
                                 (let* ((o (op:update-op prior))
                                        (u (nd::new-update armer fork
                                                           (list :type :dispute-armed :armed-block *height*
                                                                 :commitment-hash (op:field o :commitment-hash)
                                                                 :target-reserves (op:field o :target-reserves)
                                                                 :replacement-collateral-txid (u:sha256 (u:ascii->bytes "a coin created after E"))
                                                                 :replacement-collateral-vout 0
                                                                 :replacement-collateral-amount (op:field o :replacement-collateral-amount))
                                                           :height *height*)))
                                   (up:sign-operator u (nd::node-priv armer)) u)))
                 (after (and backdated (cons backdated relay)))
                 (view (and after (nd::dispute-view judge id (nd::dispute-scope after) :confiscated-at *height*))))
            (check "manifest: the confiscation's signer names one arm per participant"
                   (= (length manifest) (length (lot:lottery-participants lottery))))
            (check "manifest: the backdated re-arm is built (signed at the confiscation's block)"
                   (and backdated (= (up:update-block-height backdated) *height*)))
            (check "manifest: before A, every subset of the latest arms fails to rebuild the confiscation"
                   (and view (not (nd::rebuild-matches-p view id ctx))))
            (check "manifest: the arm set its signers used still rebuilds it, backdated arm and all"
                   (and view (nd::rebuild-matches-p view id ctx :manifest manifest)))
            (check "manifest: a set that leaves out a participant does not rebuild it (no answer)"
                   (and view (> (length manifest) 1) (not (nd::rebuild-matches-p view id ctx :manifest (rest manifest)))))
            ;; Permissionless: a manifest published by a node that signed nothing (a stranger's key)
            ;; answers for the spend; the judge checks it from public state.
            (let ((orig (fdefinition 'nd::ruleset-at-fork-point)))
              (setf (fdefinition 'nd::ruleset-at-fork-point) (lambda (&rest a) (declare (ignore a)) "strict-lottery-v8"))
              (unwind-protect
                   (progn
                     (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
                     ;; its signers published theirs on this bus: a judge that cannot read it
                     (let ((read (fdefinition 'nd::refresh-spend-answers)))
                       (setf (fdefinition 'nd::refresh-spend-answers) (constantly nil))
                       (unwind-protect
                            (progn (clrhash (nd::node-arm-manifests judge))
                                   (check "manifest: without one, the judge does not excuse the spend after the backdated arm"
                                          (not (nd::rebuilt-confiscation-p judge id ctx :spend-height *height* :updates after))))
                         (setf (fdefinition 'nd::refresh-spend-answers) read)))
                     (let ((stranger (nd:make-node :priv (tk 77777777777777777771) :bus (bus:make-mock-bus))))
                       (nd::handle-challenge-answer
                        judge (w:challenge-answer-event (nd::node-keypair stranger) id (u:bytes->hex (btx:tx-txid ctx)) "" '()
                                                        :arms manifest)))
                     (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
                     (check "manifest: a non-signer's published manifest answers for it (permissionless)"
                            (nd::rebuilt-confiscation-p judge id ctx :spend-height *height* :updates after)))
                (setf (fdefinition 'nd::ruleset-at-fork-point) orig)))
            (check "manifest: naming the backdated arm instead does not rebuild it"
                   (and view (not (nd::rebuild-matches-p view id ctx
                                                         :manifest (cons (list (first (first manifest)) (up:update-seq backdated)) (rest manifest))))))
            (when (and backdated (uiop:getenv "CL_DEPOSITS_WRITE_VECTORS"))
              (let ((out (lambda (tx) (u:bytes->hex (nd::unsigned-bytes tx))))
                    (armers (sort (copy-list (nd:armers-of b id)) #'u:bytes< :key #'first)))
                (with-open-file (o "inspect/vectors/confiscation_manifest.txt" :direction :output :if-exists :supersede)
                  (format o "# DEP-03 §Arm manifests (shared cl-deposits / deposits-rust), generated by cl-deposits~%")
                  (format o "# (inspect/node-test.lisp).  authorised_confiscation.txt's dispute, plus a participant's round-1~%")
                  (format o "# re-arm signed at the spend's block and pledging an unknown coin (published after the spend).~%")
                  (format o "# A case is a spend, the arm manifest it is judged by (armer:seq, comma-separated; - for none:~%")
                  (format o "# the subsets of the latest arms), and 1 = excused.~%")
                  (format o "network signet~%ledger ~a~%spend_height ~a~%" id *height*)
                  (dolist (u after) (format o "update ~a~%" (u:bytes->hex (up:encode-update u))))
                  (dolist (a armers)
                    (destructuring-bind (txid vout sats) (fourth a)
                      (format o "pledge ~a ~a ~a 1~%" (u:bytes->hex txid) vout sats)))
                  (flet ((m (l) (format nil "~{~a~^,~}" (mapcar (lambda (e) (format nil "~a:~a" (u:bytes->hex (first e)) (second e))) l))))
                    (format o "case latest_arms 0 - ~a~%" (funcall out ctx))
                    (format o "case manifest 1 ~a ~a~%" (m manifest) (funcall out ctx))
                    (format o "case manifest_missing_a_participant 0 ~a ~a~%" (m (rest manifest)) (funcall out ctx))
                    (format o "case manifest_names_the_backdated_arm 0 ~a ~a~%"
                            (m (cons (list (first (first manifest)) (up:update-seq backdated)) (rest manifest))) (funcall out ctx)))))))
                    ;; DEP-06 §Authorised confiscation: the base ends at the dispute's last fork point.  The
          ;; operator's chain may carry on past it with the fault itself (a colluding majority's
          ;; invalid credit): a judge that replayed it failed to rebuild an honest rung and
          ;; challenged it (signet soak, 6056fb38 rung 1, 2026-11-04).  Here the relay shows one of
          ;; the two equivocating updates, then an operator update over the reserves after it.
          (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
          (let* ((stranger (nd:make-node :priv (tk 88888888888888888886) :bus bus :height-fn hf))
                 (relay (nd::ledger-updates-from-relays stranger id))
                 (lvs (loop for u in relay when (eq (ignore-errors (op:update-type u)) :dispute-enter)
                            minimize (op:field (op:update-op u) :last-valid-sequence)))
                 (mine (lambda (u) (nd::same-party-p (up:update-operator-id u) (nd:node-pubkey a))))
                 (at-fork (find-if (lambda (u) (and (funcall mine u) (= (up:update-seq u) lvs))) relay))
                 (over (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id) :seq (1+ lvs)
                                                       :prev-hash (up:chain-hash at-fork)
                                                       :block-height *height* :block-hash (u:sha256 (u:ascii->bytes "block"))
                                                       :message (op:encode-operation (list :type :onchain-credit :txid (u:sha256 (hx "0b0e")) :vout 0
                                                                                           :deposit-id (u:sha256 (hx "d0")) :amount 999999999999
                                                                                           :funding-address "x")))))
                         (up:sign-operator u (nd::node-priv a)) u))
                 ;; the operator's chain carries on linearly from the fork point with the fault
                 (seen (cons over (remove-if (lambda (u) (and (funcall mine u) (> (up:update-seq u) lvs))) relay))))
            (check "the fork point's update is on the relay" at-fork)
            (check "the base ends at the fork point: an operator chain past it that does not replay is not read"
                   (nd::rebuilt-confiscation-p stranger id ctx :spend-height *height* :updates seen)))
          ;; --- Reveal.  Red team #7: once B has revealed, D publishes B's preimage as its
          ;; own (signed by D).  It opens B's commitment, not D's; honest nodes must not
          ;; count it, or D could pick, after seeing every reveal, the copy that makes it win.
          (nd:publish-reveal b id)
          (let* ((pre-b (nd:record-preimage (nd:find-fork b id (nd:node-pubkey b))))
                 (sig (secp:schnorr-sign (nd::node-priv d) (w:reveal-message id pre-b) (u:sha256 (hx "00")))))
            (bus:bus-publish bus (w:reveal-event (nd::node-keypair d) (nd:node-pubkey-hex d) id pre-b sig))
            (check "a member's copy of another's preimage is not its reveal"
                   (notany (lambda (m) (equalp (cdr (assoc (nd:node-pubkey d) (nd:reveals-of m id) :test #'equalp)) pre-b)) (list b c))))
          (dolist (m (list b c d)) (nd:publish-reveal m id))
          (check-equal "every member holds all three reveals" (mapcar (lambda (m) (length (nd:reveals-of m id))) (list b c d)) '(3 3 3))
          ;; --- Claim or yield.
          (let ((outcomes (mapcar (lambda (m) (multiple-value-list (nd:claim-or-yield m id))) (list b c d))))
            (check-equal "exactly one winner" (count :won outcomes :key #'first) 1)
            (check-equal "two yields" (count :yielded outcomes :key #'first) 2)
            (let* ((winner (nth (position :won outcomes :key #'first) (list b c d)))
                   (claim (second (find :won outcomes :key #'first)))
                   (wfork (nd:find-fork winner id (nd:node-pubkey winner))))
              (check "winner is the script-selected participant"
                     (equalp (up:x-only (nd:node-pubkey winner))
                             (lot:participant-pubkey (nth (lot:calculate-winner (mapcar (lambda (p) (cdr (find (lot:participant-pubkey p) (nd:reveals-of b id) :key (lambda (r) (up:x-only (car r))) :test #'equalp))) (lot:lottery-participants lottery))) (lot:lottery-participants lottery)))))
              (check "claim tx spends the lottery output (verified under consensus)" (equalp (btx:txin-prev-hash (first (btx:tx-inputs claim))) (btx:tx-txid ctx)))
              (check-equal "winner's fork: DisputeAcquire, custody transferred"
                           (list (lg:ledger-dispute-state (nd:record-ledger wfork)) (equalp (lg:ledger-operator-key (nd:record-ledger wfork)) (nd:node-pubkey winner)))
                           '(:normal t))
              (check "losers' forks tombstoned"
                     (every (lambda (m) (or (eq m winner) (eq :tombstoned (lg:ledger-dispute-state (nd:record-ledger (nd:find-fork m id (nd:node-pubkey m))))))) (list b c d)))
              (check "everyone replicates the winner's DisputeAcquire"
                     (every (lambda (m) (let ((f (nd:find-fork m id (nd:node-pubkey winner)))) (and f (equalp (lg:ledger-operator-key (nd:record-ledger f)) (nd:node-pubkey winner))))) (list b c d)))
              (check "the deposed operator sees custody moved to the winner"
                     (equalp (nd::custody-moved-to a la) (nd:node-pubkey winner)))
              ;; DEP-06, strict-lottery-v8: the acquire binds only because its claim spends THIS
              ;; dispute's lottery outpoint.  Judged by the deposed operator from the chain: the
              ;; real confiscation and claim bind; the same confirmed claim whose input leads to a
              ;; confiscation of another vault (regtest 1120-090836's shape) does not.
              (let* ((wf (nd:find-fork a id (nd:node-pubkey winner)))
                     (chain (lambda (txs) (lambda (txid) (let ((tx (find txid txs :key #'btx:tx-txid :test #'equalp)))
                                                           (and tx (values tx 6))))))
                     (elsewhere (btx:make-tx :version 2 :locktime 0
                                             :inputs (list (btx:make-txin :prev-hash (u:sha256 (hx "0e15e")) :prev-index 0
                                                                          :script (make-array 0 :element-type '(unsigned-byte 8))
                                                                          :sequence #xfffffffd))
                                             :outputs (btx:tx-outputs ctx)))
                     (saved (nd::node-tx-fn a)))
                (unwind-protect
                     (progn
                       (clrhash nd::*acquire-verdicts*) (clrhash nd::*unconfirmed-claims*)
                       (setf (nd::node-tx-fn a) (funcall chain (list ctx claim)))
                       (check "v8: the winner's acquire binds: its claim spends this dispute's lottery outpoint"
                              (nd::acquire-confirmed-p a wf))
                       (clrhash nd::*acquire-verdicts*)
                       (setf (nd::node-tx-fn a)
                             (lambda (txid) (if (equalp txid (btx:tx-txid ctx)) (values elsewhere 6) (funcall (funcall chain (list claim)) txid))))
                       (check "v8: the same confirmed claim does not bind when its lottery is another vault's"
                              (not (nd::acquire-confirmed-p a wf)))
                       (check-equal "  ... and the verdict is final" (hash-table-count nd::*acquire-verdicts*) 1)
                       (clrhash nd::*acquire-verdicts*)
                       (setf (nd::node-tx-fn a) (lambda (txid) (if (equalp txid (btx:tx-txid claim)) (values claim 0) (funcall (funcall chain (list ctx)) txid))))
                       (check "v8: an unconfirmed claim does not bind (and is asked again later)"
                              (and (not (nd::acquire-confirmed-p a wf)) (zerop (hash-table-count nd::*acquire-verdicts*)))))
                  (clrhash nd::*acquire-verdicts*) (clrhash nd::*unconfirmed-claims*)
                  (setf (nd::node-tx-fn a) saved))))))))))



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
            (check-equal "w1 paid the full amount" (multiple-value-list (nd:wallet-balance w1 ida d1)) '(400002 0))
            (check-equal "courier's E balance fell by the forward amount" (nd:wallet-balance kwe ide ke) (- 800000 forward))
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
             (o (list :type :transfer-lock :transfer-nonce nonce :source-deposit-id d1 :destination-deposit-id d2 :amount 10000 :fee 0
                      :completion-script (format nil "sha256(~a)" (u:bytes->hex hash)) :timeout-height (+ *height* 144) :transfer-id tid
                      :nonce 424242 :expiry (+ *height* 144) :witness '()))
             (sig (first (d17:sign-operation o (nd::wallet-signer w1 id d1)))))
        (multiple-value-bind (ok res err)
            (nd:wallet-request w1 id "transfer_lock"
                               (w:json-object "transfer_nonce" (u:bytes->hex nonce) "source_deposit_id" (u:bytes->hex d1) "destination_deposit_id" (u:bytes->hex d2)
                                              "amount" 10000 "fee" 0 "completion_script" (op:field o :completion-script) "timeout_height" (+ *height* 144)
                                              "transfer_id" (u:bytes->hex tid) "op_nonce" 424242 "op_expiry" (+ *height* 144) "signature" (u:bytes->hex sig)))
          (declare (ignore res))
          (check "reference-shaped transfer_lock accepted" ok err))
        (multiple-value-bind (ok res err)
            (nd:wallet-request w2 id "transfer_complete" (w:json-object "transfer_id" (u:bytes->hex tid) "preimage" (u:bytes->hex preimage)))
          (declare (ignore res))
          (check "reference-shaped transfer_complete accepted" ok err))
        (check-equal "balances after the field-by-field transfer" (list (nd:wallet-balance w1 id d1) (nd:wallet-balance w2 id d2)) '(55894 10000)))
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
                 (o (list :type :transfer-lock :transfer-nonce tn :source-deposit-id d1 :destination-deposit-id d2 :amount 1699 :fee 0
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
          (check-equal "balances" (list (nd:wallet-balance w1 id d1) (nd:wallet-balance w2 id d2)) '(150000 50000))))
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
      (check-equal "the bare key's payment is taken twice" (multiple-value-list (nd:wallet-balance w id2 old)) '(50000 4000))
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

;;; Signet cld7 (ea90aca): four identical QuorumExpired proofs re-broadcast every ~72 s pass, 43 per
;;; ledger per hour, because CHECK-EXPIRED-QUORUMS published on every pass where no fork of ours
;;; was live and nothing remembered the last publication.
(with-gate ("quorum expiry: the proof is published once, then on backoff or relay loss; never once the vault is confiscated")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111161) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222262) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333363) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444464) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:x1" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (now 1000000) (me (cl-nostr.keys:public-hex (nd::node-keypair b))))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "e1")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (labels ((ours () (count-if (lambda (e) (and (= (cl-nostr.event:event-kind e) w:+kind-fraud-proof+) (string= (cl-nostr.event:event-pubkey e) me)
                                                  (search "quorum" (string-downcase (cl-nostr.event:event-content e)))))
                                (bus::mock-bus-events bus)))
             (passes (n) (loop repeat n do (nd:check-expired-quorums b) (incf now 72))))
      (let ((*height* (+ (lg:ledger-quorum-expiry (nd:record-ledger la)) 1))
            (nd::*expiry-proof-clock* (lambda () now)))
        ;; As on cld7: no fork of ours ever becomes live (ENTER-DISPUTE refuses), so every pass qualifies.
        (sb-int:encapsulate 'nd::enter-dispute 'refuse (lambda (f &rest args) (declare (ignore f args)) nil))
        (unwind-protect
             (progn
               (passes 1)
               (check-equal "the first pass publishes the proof" (ours) 1)
               (passes 7)
               (check-equal "seven more passes (8.4 min) publish nothing: the relay holds it" (ours) 1)
               ;; 200 passes = 4 h at the 72 s cadence: the old code published 200.  The backoff
               ;; republishes at +600, +1800, +4200 and +9000 s.
               (passes 192)
               (check-equal "200 passes over 4 h: 1 + 4 backoff republications, not 200" (ours) 5)
               ;; The relays lose it: republished within one relay check (10 min), once.
               (setf (bus::mock-bus-events bus) '())
               (passes 10)
               (check-equal "relay loss: republished within 10 min" (ours) 1)
               (passes 8)
               (check-equal "and not again while the relay holds it" (ours) 1)
               (check "the republication was logged" (some (lambda (l) (search "no longer on the relays" l)) (nd::node-log b)))
               ;; A later quorum_expiry is a new proof: published at once.
               (let ((k (cons id (lg:ledger-quorum-expiry (nd:record-ledger la)))))
                 (check "one entry per (ledger, quorum_expiry)" (gethash k (nd::node-expiry-proofs b)))
                 (check-equal "and only that one" (hash-table-count (nd::node-expiry-proofs b)) 1)))
          (sb-int:unencapsulate 'nd::enter-dispute 'refuse))
        ;; Confiscated: the expiry's dispute is already over, so no proof at all (cld7's four ledgers
        ;; logged "not disputing (quorum_expired): its vault was confiscated" on every pass).
        (setf (bus::mock-bus-events bus) '())
        (clrhash (nd::node-expiry-proofs c))
        (sb-int:encapsulate 'nd::reserves-confiscated-p 'yes (lambda (f node rec) (declare (ignore f node rec)) t))
        (unwind-protect
             (let ((mec (cl-nostr.keys:public-hex (nd::node-keypair c))))
               (loop repeat 50 do (nd:check-expired-quorums c) (incf now 72))
               (check-equal "confiscated: 50 passes publish no proof"
                            (count-if (lambda (e) (and (= (cl-nostr.event:event-kind e) w:+kind-fraud-proof+) (string= (cl-nostr.event:event-pubkey e) mec)))
                                      (bus::mock-bus-events bus))
                            0)
               (check "confiscated: and dispute nothing" (null (nd:find-fork c id (nd:node-pubkey c)))))
          (sb-int:unencapsulate 'nd::reserves-confiscated-p 'yes))))))

;; These gates arm by hand: a dispute driven on entry may yield first (an expiry inside its grace,
;; a test reason), and a yielded fork takes no further arm of its round (DEP-06 Phase 4 fold, as
;; deposits-rust's Tombstoned).
(setf cl-deposits.node::*drive-dispute-on-enter* nil)
;; Nor do they wait for the operator (DEP-05, 144 blocks; inspect/expiry-wait-test.lisp): they dispute
;; a block or a few past the expiry, some of them on another member's proof.
(setf nd:*expiry-grace-blocks* 0)
(with-gate ("respectful dispute on quorum expiry; the winner re-establishes a quorum on its fork")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:a6" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d6")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (let* ((expiry (lg:ledger-quorum-expiry (nd:record-ledger la)))
           (w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (dw (nd:wallet-open-deposit w id)))
      (check-equal "nothing to dispute before expiry" (nd:check-expired-quorums b) '())
      ;; A cached height one block behind the tip (bitcoin-cli-height-fn's 3 s TTL) must not hide
      ;; an expiry the caller's own tip read shows (regtest 1213-104406, drive-load extra 2).
      ;; Shown in the direction that disputes nothing (a dispute here would be consumed, and the
      ;; mock bus delivers the proof to c and d under the same binding): the node's cached height
      ;; past expiry, the caller's :HEIGHT not: the caller's decides.
      (let ((*height* (+ expiry 1)))
        (check-equal "the caller's tip height decides, not the node's cached one"
                     (nd:check-expired-quorums b :height expiry) '()))
      (let ((*height* (+ expiry 1)))
        (check-signals "past expiry, value-moving operations are uncosignable" nd:node-error
          (nd:credit-onchain a la dw 1 :txid (u:sha256 (hx "78"))))
        (check-equal "member b disputes the expired quorum" (nd:check-expired-quorums b) (list id))
        ;; DEP-05 "A replica that is behind": anybody can publish the proof, so each enters by its own watch
        (check "the QuorumExpired proof alone has nobody else enter"
               (notany (lambda (m) (nd:find-fork m id (nd:node-pubkey m))) (list c d)))
        (dolist (m (list c d)) (nd:check-expired-quorums m))
        (check "their own watch does"
               (every (lambda (m) (nd:find-fork m id (nd:node-pubkey m))) (list c d)))
        ;; DEP-06 §Enter (signet 2026-11-19, deposits-rust ref4 on 5effb9e8): the accused operator
        ;; received the same proof and must open no fork of its own ledger and sign nothing.
        (let ((signed (length (nd:record-history la)))
              (proof (fr:make-quorum-expired-proof (nd:node-pubkey a) (u:hex->bytes id) (make-array 32) expiry)))
          (check "the operator, which received that proof too, opened no fork of its own ledger"
                 (null (nd::find-fork a id (nd:node-pubkey a))))
          (nd::handle-operator-fraud a proof)
          (check "the proof against itself, handled again, opens none" (null (nd::find-fork a id (nd:node-pubkey a))))
          (check "enter-dispute on a ledger it operates refuses, whatever the caller"
                 (null (nd:enter-dispute a la (lg:ledger-sequence (nd:record-ledger la)) :reason "quorum_expired"
                                                                                       :fraud-proof proof)))
          (check "and leaves no fork" (null (nd::find-fork a id (nd:node-pubkey a))))
          (check-equal "and signs nothing on its own chain" (length (nd:record-history la)) signed))
        (check "respectful proof type" (fr:respectful-p (fr:make-quorum-expired-proof (nd:node-pubkey a) (u:hex->bytes id) (make-array 32) expiry)))
        ;; Run the lottery through (respectful: obligations to the lottery, change back to the operator).
        (dolist (m (list b c d)) (nd:arm-dispute m (nd:find-fork m id (nd:node-pubkey m)) :replacement (list (u:sha256 (nd:node-pubkey m)) 0 10000000)))
        (past-arm-window b id)
        (multiple-value-bind (ctx lottery) (nd:confiscate b id :respectful t)
          (declare (ignore lottery))
          (check-equal "respectful confiscation: lottery output + operator change + anchor" (length (btx:tx-outputs ctx)) 3)
          (dolist (m (list b c d)) (nd:publish-reveal m id))
          (let* ((outcomes (mapcar (lambda (m) (multiple-value-list (nd:claim-or-yield m id))) (list b c d)))
                 (winner (nth (position :won outcomes :key #'first) (list b c d)))
                 (wfork (nd:find-fork winner id (nd:node-pubkey winner))))
            (check "a winner took custody" (and winner t))
            ;; Re-establishment: the new custodian stages the other members and begins a quorum on the fork.
            (let ((e (nd:make-node :priv (tk 99999999999999999999) :bus bus :height-fn hf)))
              (nd:open-ledger e :reserves-id "genesis:e6")
              (dolist (m (cons e (remove winner (list b c d))))
                (nd:add-member winner wfork (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m))))
            ;; The deposed operator cannot join: its own expired ledger takes no QuorumJoin.
            (check-signals "the deposed operator's consent fails on its expired ledger" nd:node-error
              (nd:add-member winner wfork (nd:node-pubkey a) :member-ledger-id (nd:record-id-hex la)))
            (check-equal "three members staged on the fork" (length (lg:ledger-next-quorum-members (nd:record-ledger wfork))) 3)
            (multiple-value-bind (qb reserves) (nd:begin-quorum winner wfork :funding-txid (u:sha256 (hx "f00d7")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
              (check "QuorumBegin on the fork cosigned by the staged majority" (>= (length (up:update-cosignatures qb)) 2))
              (check-equal "fork quorum active under the new custodian"
                           (list (lg:ledger-quorum-state (nd:record-ledger wfork)) (equalp (lg:ledger-operator-key (nd:record-ledger wfork)) (nd:node-pubkey winner)))
                           '(:active t))
              (check "new reserves belong to the winner's voter set" (equalp (rs:reserves-operator reserves) (nd:node-pubkey winner))))
            (check "every node replicates the fork at the winner's tip"
                   ;; (the fork, or the base it became: PROMOTE-FORK)
                   (every (lambda (m) (let ((f (or (nd:find-fork m id (nd:node-pubkey winner)) (nd:find-record m id))))
                                        (and f (equalp (lg:ledger-chain-tip (nd:record-ledger f)) (lg:ledger-chain-tip (nd:record-ledger wfork))))))
                          (remove winner (list a b c d))))))))))



;; These gates arm by hand: a dispute driven on entry may yield first (an expiry inside its grace,
;; a test reason), and a yielded fork takes no further arm of its round (DEP-06 Phase 4 fold, as
;; deposits-rust's Tombstoned).
(setf cl-deposits.node::*drive-dispute-on-enter* nil)

(with-gate ("replacement collateral: declared, verified, and spent into the new vault by the winner")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (chain (make-hash-table :test #'equalp))      ; "txid:vout" -> sats  (a mock chain view)
         (cf (lambda (txid vout) (let ((v (gethash (cons (coerce txid 'list) vout) chain))) (and v (list :value-sats v :confirmations 3)))))
         ;; The DEP-03 cut's view: confirmed at block 1, unspent while on the mock chain.
         (pf (lambda (txid vout scan-from) (declare (ignore scan-from))
               (let ((v (gethash (cons (coerce txid 'list) vout) chain)))
                 (list :created 1 :value-sats (or v 1) :spend (if v :unspent :before)))))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf :chain-fn cf :pledge-fn pf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf :chain-fn cf :pledge-fn pf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf :chain-fn cf :pledge-fn pf))
         (la (nd:open-ledger a :reserves-id "genesis:a7" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (setf (gethash (cons (coerce (u:sha256 (hx "f00d8")) 'list) 0) chain) (floor (+ 15600000 23400000) 1000))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d8")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (dw (nd:wallet-open-deposit w id)))
      (nd:credit-onchain a la dw 4000000 :txid (u:sha256 (hx "09")))
      (let ((floor-sats (nd:collateral-floor-sats la)))
        (check-equal "collateral floor = obligations x ratio + claim fee" floor-sats (+ (ceiling (* 4000 3/2)) 5000))
        ;; Members fund their own collateral UTXOs (key-path P2TR) on the mock chain, then dispute.
        (dolist (m (list b c d))
          (setf (gethash (cons (coerce (u:sha256 (nd:node-pubkey m)) 'list) 1) chain) (+ floor-sats 1000)))
        (dolist (m (list b c d)) (nd:enter-dispute m la (lg:ledger-sequence (nd:record-ledger la)) :reason "test"))
        (dolist (m (list b c d))
          (nd:arm-dispute m (nd:find-fork m id (nd:node-pubkey m)) :replacement (list (u:sha256 (nd:node-pubkey m)) 1 (+ floor-sats 1000))))
        (check "every armer's collateral is visible" (every (lambda (x) (fourth x)) (nd:armers-of b id)))
        ;; A too-small declaration is refused by the cosigners' rebuild.
        (let ((short (nd:make-node :priv (tk 88888888888888888888) :bus bus :height-fn hf :chain-fn cf)))
          (declare (ignore short)))
        ;; This gate reads the pledges at one height throughout; its members' arm window is none, so its
        ;; voters sign here (DEP-03 §Signing: after the window closes; gate sign-window).
        (multiple-value-bind (ctx lottery) (let ((nd::*default-dispute-arm-blocks* 0)) (nd::confiscate b id))
          (declare (ignore lottery))
          (check "confiscation signed with collateral checks passing" (and ctx t))
          (dolist (m (list b c d)) (nd:publish-reveal m id))
          (let* ((outcomes (mapcar (lambda (m) (multiple-value-list (nd:claim-or-yield m id))) (list b c d)))
                 (won (find :won outcomes :key #'first)) (claim (second won)))
            (check-equal "claim has two inputs: lottery output + replacement collateral" (length (btx:tx-inputs claim)) 2)
            (check-equal "claim pays lottery + collateral - fee into the new vault"
                         (btx:txout-value (first (btx:tx-outputs claim)))
                         (- (+ (btx:txout-value (first (btx:tx-outputs ctx))) (+ floor-sats 1000)) lot:+claim-fee-floor+))
            (check "second input is a key-path spend with a 64-byte signature" (= 64 (length (first (second (btx:tx-witnesses claim))))))))
        ;; DEP-03: a pledge spent before the snapshot excludes its armer; it no
        ;; longer blocks the confiscation (one armer could veto the dispute).
        (remhash (cons (coerce (u:sha256 (nd:node-pubkey c)) 'list) 1) chain)
        (multiple-value-bind (in out) (nd:lottery-armers b id)
          (check-equal "a spent pledge excludes only its armer"
                       (list (length in) (mapcar (lambda (x) (first (car x))) out))
                       (list 2 (list (nd:node-pubkey c)))))
        (check "the confiscation still builds over the other two" (nd:build-confiscation b id))
        ;; One honest armer left (the veto case the floor of 2 reintroduced): it takes custody alone.
        (remhash (cons (coerce (u:sha256 (nd:node-pubkey b)) 'list) 1) chain)
        (check-equal "one eligible armer is the sole participant"
                     (mapcar #'first (nd:lottery-armers b id)) (list (nd:node-pubkey d)))
        (check "and its confiscation builds over a one-participant lottery"
               (= 1 (length (lot:lottery-participants (nth-value 1 (nd:build-confiscation b id))))))
        ;; None left: no confiscation; an armer re-arms with a fresh pledge to reopen the window.
        (remhash (cons (coerce (u:sha256 (nd:node-pubkey d)) 'list) 1) chain)
        (check "no eligible armer: no confiscation is built" (null (ignore-errors (nd:build-confiscation b id))))
        (setf (gethash (cons (coerce (u:sha256 (hx "dd2")) 'list) 0) chain) (+ floor-sats 1000))
        ;; d yielded its claim above; these re-arms exercise the DEP-03 cut, so put its fork back to
        ;; armed on every replica (a yielded fork takes no further arm of its round: the DEP-06 Phase 4 fold).
        (dolist (m (list b c d))
          (let ((f (nd:find-fork m id (nd:node-pubkey d))))
            (when f (setf (lg::ledger-dispute-state (nd:record-ledger f)) :armed))))
        (nd:arm-dispute d (nd:find-fork d id (nd:node-pubkey d)) :replacement (list (u:sha256 (hx "dd2")) 0 (+ floor-sats 1000)))
        (check-equal "a re-arm with a fresh pledge reopens it"
                     (mapcar #'first (nd:lottery-armers b id)) (list (nd:node-pubkey d)))
        ;; Arms 3..6 declare 1..4 sats: only arms 3 and 4 count, so the latest counted is 2.
        (loop for sats from 1 to 4
              do (nd:arm-dispute d (nd:find-fork d id (nd:node-pubkey d)) :replacement (list (u:sha256 (hx "dd2")) 0 sats)))
        (check-equal "arms beyond the fourth are ignored (a griefer cannot keep moving E)"
                     (third (fourth (find (nd:node-pubkey d) (nd:armers-of b id) :key #'first :test #'equalp)))
                     2)))))



(setf cl-deposits.node::*drive-dispute-on-enter* t)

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
          (check-equal "sender paid in full" (multiple-value-list (nd:wallet-balance w1 ida d1)) '(400000 0)))))))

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
      (let* ((reserves (nd:prepare-quorum a la :ruleset "cltv-offset-v2")) (anchor (rs:reserves-ledger-hash reserves)))
        (nd:credit-onchain a la dw 1000 :txid (u:sha256 (hx "79")))
        (check "the ledger moved after prepare" (not (equalp anchor (up:chain-hash (nd::tip la)))))
        (nd:rotate-vault a la :timeout 20)
        (multiple-value-bind (qb r2) (nd:begin-quorum a la)
          (let ((o (op:decode-operation (up:update-message qb))))
            (check "rotation commits" (eq (op:operation-type o) :quorum-begin))
            (check-equal "QuorumBegin anchors the prepared hash" (op:field o :ledger-hash) anchor)
            (check-equal "and the reserves it promotes are the prepared ones" (rs:reserves-address r2) (rs:reserves-address reserves))
            (check-equal "it names the prepared ruleset, not begin-quorum's default" (op:field o :protocol-version) "cltv-offset-v2")
            (check-equal "so a verifier rebuilding from it gets the funded address"
                         (rs:reserves-address (nd::disputed-reserves b (nd:find-record b id))) (rs:reserves-address reserves))
            (check-equal "cosigners replicated it" (lg:ledger-sequence (nd:record-ledger (nd:find-record b id)))
                         (up:update-seq qb))))))))

(with-gate ("expiry watch: members dispute a lapsed quorum by themselves, after a grace")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:ab" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00db")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (let ((expiry (lg:ledger-quorum-expiry (nd:record-ledger la))))
      (let ((*height* (+ expiry 1)))
        (check-equal "inside the grace, nobody disputes" (nd:dispute-expired-quorums b :grace 3) '()))
      (let ((*height* (+ expiry 4)))
        (check-equal "past the grace, member b disputes on its own" (nd:dispute-expired-quorums b :grace 3) (list id))
        (check "b forked" (nd:find-fork b id (nd:node-pubkey b)))
        (check-equal "and does not dispute twice" (nd:dispute-expired-quorums b :grace 3) '())
        (check-equal "the operator never disputes its own ledger" (nd:dispute-expired-quorums a :grace 3) '())
        ;; c's replica is behind the relay (it missed the tail): it must not judge.
        (let* ((rec (nd:find-record c id))
               (stale (nd::make-record :id-hex id :ledger (lg:replay (reverse (rest (nd::record-history rec))))
                                       :history (rest (nd::record-history rec)))))
          (setf (gethash id (nd:node-ledgers c)) stale)
          (check-equal "a replica behind the relay does not judge" (nd:dispute-expired-quorums c :grace 3) '())
          (setf (gethash id (nd:node-ledgers c)) rec))
        ;; The operator re-establishes (establishment ops stay cosignable past expiry):
        ;; b, which disputed, stands down.
        (let ((*height* (+ expiry 5)))
          (dolist (m (list c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
          (nd:add-member a la (nd:node-pubkey b) :member-ledger-id (nd::node-member-ledger-hex b))
          (nd:rotate-vault a la :timeout 20)
          (nd:begin-quorum a la)
          (check "the quorum was re-established" (> (lg:ledger-quorum-expiry (nd:record-ledger (nd:find-record b id))) *height*))
          (nd:drive-disputes b)
          (check-equal "the DisputeEnter reason is the reference's" 
                       (op:field (nth-value 1 (nd::fork-op (nd:find-fork b id (nd:node-pubkey b)) :dispute-enter)) :reason) "quorum_expired")
          (check "b yielded its now-baseless dispute" (nd::fork-op (nd:find-fork b id (nd:node-pubkey b)) :dispute-yield))
          ;; FINDINGS D4: the yielded fork is history.  It must not blind b to the next lapse.
          (check "the yielded fork is not live" (null (nd:live-fork b id (nd:node-pubkey b))))
          (check "(:info)'s fork summary shows it, not live"
                 (find-if (lambda (f) (and (string= (getf f :ledger) id) (eq (getf f :state) :yielded) (not (getf f :live))))
                          (nd:fork-summaries b)))
          (let* ((expiry2 (lg:ledger-quorum-expiry (nd:record-ledger (nd:find-record b id))))
                 (*height* (+ expiry2 4)))
            (check-equal "when the new quorum lapses too, b disputes it again" (nd:dispute-expired-quorums b :grace 3) (list id))
            (let ((f (nd:find-fork b id (nd:node-pubkey b))))
              (check "with a fresh, live fork from the new QuorumBegin's epoch"
                     (and f (nd:fork-live-p b f) (null (nd::fork-op f :dispute-yield)))))
            (check "c sees b's new DisputeEnter on a fresh fork (its stale copy retired)"
                   (let ((f (nd:find-fork c id (nd:node-pubkey b)))) (and f (null (nd::fork-op f :dispute-yield)))))))))))

;; DEP-06 "A yield binds only its author" (ruled 2026-11-24, latest counts): a disputant's later
;; DisputeEnter supersedes its earlier fork whatever that fork's yield says, and superseding never
;; ends a pledge (DEP-03 "When a pledge is live").  b arms (pledging P), yields naming a claim not yet
;; confirmed (void), and enters again: c takes the new entry at once; b's superseded fork keeps P
;; held until its own yield counts.  Then c takes a re-entry over a live fork that never yielded.
;; Vector enter_after_yield.txt.
(with-gate ("a re-entry supersedes the disputant's fork; superseding ends no pledge (DEP-03, DEP-06)")
  (let ((lg:+current-ruleset+ "yield-evidence-v9"))   ; the reasons are v9 TLVs
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (claim (u:sha256 (hx "c1a1")))
         (pledge (u:sha256 (hx "c0be")))
         (confirmed nil)
         (a (nd:make-node :priv (tk 11111111111111111198) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222298) :bus bus :height-fn hf
                          :tx-confs-fn (lambda (txid) (and confirmed (equalp txid claim) 3))))
         (c (nd:make-node :priv (tk 33333333333333333398) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444498) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:ry" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d98")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (let ((*height* (+ (lg:ledger-quorum-expiry (nd:record-ledger la)) 4)) (bk (nd:node-pubkey b))
          (pkey (nd::outpoint-key pledge 0)))
      (check-equal "b opens an expiry dispute" (nd:dispute-expired-quorums b :grace 3) (list id))
      (let ((old (nd:find-fork b id bk)))
        (nd::commit-update b old (nd::new-update b old (list :type :dispute-armed :armed-block *height*
                                                             :commitment-hash (make-array 20 :element-type '(unsigned-byte 8) :initial-element 7)
                                                             :target-reserves "genesis:ry"
                                                             :replacement-collateral-txid pledge :replacement-collateral-vout 0
                                                             :replacement-collateral-amount 1000)))
        (setf (gethash pkey (nd:node-pledges b)) id)
        (check "b's fork armed, pledging P" (nd::fork-op old :dispute-armed))
        (nd::commit-update b old (nd::new-update b old (list :type :dispute-yield :lost-to claim)))
        (check "b yielded naming a claim not confirmed: void, P still held"
               (and (nd::fork-op old :dispute-yield)
                    (equal (nd::fork-pledges-held (nd::fork-pledge-events b old)) (list pkey))))
        (check "c applied b's yield" (nd::fork-op (nd:find-fork c id bk) :dispute-yield))
        ;; the operator moves on; b enters again at its new tip
        (nd:add-member a la (nd:node-pubkey d) :member-ledger-id (nd::node-member-ledger-hex d))
        (let* ((lvs (lg:ledger-sequence (nd:record-ledger (nd:find-record b id))))
               (new (nd::enter-dispute b (nd:find-record b id) lvs :reason "quorum_expired")))
          (check "b's re-entry opens a new fork" (and new (not (eq new old)) (eq new (nd:find-fork b id bk))))
          (check "c takes it at once, the yield's claim still unconfirmed"
                 (let ((f (nd:find-fork c id bk)))
                   (and f (null (nd::fork-op f :dispute-yield))
                        (equalp (up:content-hash (nd::fork-op f :dispute-enter)) (up:content-hash (nd::fork-op new :dispute-enter))))))
          (check-equal "superseding ended no pledge: b's superseded fork still holds P" (nd::superseded-holds b) (list pkey))
          (setf confirmed t)
          (check-equal "once the claim confirms, its own yield counts: P is free" (nd::superseded-holds b) '())
          (check "and the superseded fork is forgotten" (null (nd::node-superseded b)))))
      ;; a re-entry over a live fork that never yielded: taken too; a relay's echo of it changes nothing
      (nd:add-member a la (nd:node-pubkey d) :member-ledger-id (nd::node-member-ledger-hex d))
      (let* ((base (nd:find-record c id))
             (lvs (lg:ledger-sequence (nd:record-ledger base)))
             (at (find lvs (nd::record-history base) :key #'up:update-seq))
             (live (nd:find-fork c id bk))
             (re (up:make-signed-update :operator-id bk :ledger-id (u:hex->bytes id) :seq (1+ lvs) :prev-hash (up:chain-hash at)
                                        :block-height *height* :block-hash (u:sha256 (hx (format nil "~8,'0x" *height*)))
                                        :message (op:encode-operation (list :type :dispute-enter :last-valid-sequence lvs :reason "quorum_expired")))))
        (up:sign-operator re (nd::node-priv b))
        (check "c's fork of b is live and never yielded" (and live (nd:fork-live-p c live) (null (nd::fork-op live :dispute-yield))))
        (nd::handle-update c (w:update-event (nd::node-keypair b) re))
        (let ((f (nd:find-fork c id bk)))
          (check "c takes the later entry over it" (and f (not (eq f live)) (equalp (up:content-hash (nd::fork-op f :dispute-enter)) (up:content-hash re))))
          (nd::handle-update c (w:update-event (nd::node-keypair b) re))
          (check "the echo is not a new entry" (eq f (nd:find-fork c id bk)))))))))

;; DEP-03 "The dispute": the fork a member holds for a disputant is a function of the SET of that
;; disputant's updates, never of the order they arrived in.  b enters (fork A) and arms, the operator
;; moves on, b enters again and arms: on a new fork B that supersedes A, whether A yielded first or
;; not; or (CONTINUED) as a continuation appended to A, as ENTER-DISPUTE wrote it while A was live
;; until 2026-12-16 (it chains to no update its entry names, so it names no fork point now).  A fresh member is handed b's updates in
;; every order and must end on the fork holding b's later entry and its arm.
(defun %arrival-order-gate (yield-first tag &key continued)
  (let ((lg:+current-ruleset+ "yield-evidence-v9"))
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111194) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222294) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333394) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444494) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id tag :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d94")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (let ((*height* (+ (lg:ledger-quorum-expiry (nd:record-ledger la)) 4)) (bk (nd:node-pubkey b)))
      (flet ((arm (fork n)
               (nd::commit-update b fork (nd::new-update b fork (list :type :dispute-armed :armed-block *height*
                                                                      :commitment-hash (make-array 20 :element-type '(unsigned-byte 8) :initial-element n)
                                                                      :target-reserves tag))))
             (own (fork type) (nd::fork-op fork type)))
        (check-equal "b opens an expiry dispute" (nd:dispute-expired-quorums b :grace 3) (list id))
        (let* ((fa (nd:find-fork b id bk)) (e1 (progn (arm fa 1) (own fa :dispute-enter))) (a1 (own fa :dispute-armed))
               (y1 (when yield-first
                     (nd::commit-update b fa (nd::new-update b fa (list :type :dispute-yield :lost-to (u:sha256 (hx "c1a9")))))
                     (own fa :dispute-yield))))
          (nd:add-member a la (nd:node-pubkey d) :member-ledger-id (nd::node-member-ledger-hex d))
          (let* ((tip (lg:ledger-sequence (nd:record-ledger (nd:find-record b id))))
                 (fb (if continued
                         (progn (nd::commit-update b fa (nd::new-update b fa (nd::punitive-enter-op tip "quorum_expired" nil nil nil nil))) fa)
                         (nd::enter-dispute b (nd:find-record b id) tip :reason "quorum_expired")))
                 (e2 (progn (arm fb 2) (own fb :dispute-enter))) (a2 (own fb :dispute-armed))
                 (four (remove nil (list e1 a1 y1 e2 a2)))
                 (base (nd:find-record c id)) (hist (nd::record-history base))
                 (wrong 0) (orders 0))
            (check "b's updates: two entries, two arms" (and e1 a1 e2 a2 (not (eq e1 e2))))
            (check "the second entry is on a new fork, unless it was appended" (eq (and continued t) (eq fa fb)))
            (labels ((perms (l) (if (null l) (list nil) (loop for x in l append (mapcar (lambda (p) (cons x p)) (perms (remove x l)))))))
              (dolist (ord (perms four))
                (let ((m (nd:make-node :priv (tk 55555555555555555594) :bus (bus:make-mock-bus) :height-fn hf)))
                  (setf (gethash id (nd:node-ledgers m))
                        (nd::make-record :id-hex id :ledger (lg:replay (reverse hist)) :history hist))
                  (dolist (u ord) (nd::handle-update m (w:update-event (nd::node-keypair b) u)))
                  (incf orders)
                  (let ((f (nd:find-fork m id bk)))
                    (unless (and f (equalp (up:content-hash (own f :dispute-enter)) (up:content-hash e2))
                                 (own f :dispute-armed) (equalp (up:content-hash (own f :dispute-armed)) (up:content-hash a2)))
                      (incf wrong)
                      (format t "~&    order ~a: fork enter ~a~%" (mapcar (lambda (u) (position u four)) ord)
                              (and f (up:update-seq (own f :dispute-enter)))))))))
            (check-equal "every order tried" orders (if yield-first 120 24))
            (check-equal "every order ends on the later entry's fork, with its arm" wrong 0))))))))

(with-gate ("a member's fork of a disputant is the same in every arrival order: a continuation (DEP-03)")
  (%arrival-order-gate nil "genesis:ao" :continued t))
(with-gate ("a member's fork of a disputant is the same in every arrival order: a new fork past a live one (DEP-03)")
  (%arrival-order-gate nil "genesis:aq"))
(with-gate ("a member's fork of a disputant is the same in every arrival order: a superseding fork (DEP-03)")
  (%arrival-order-gate t "genesis:ap"))


;; DEP-06 "A yield binds only its author": a yield builder runs the judge first (YIELD-SELF-CHECK in
;; YIELD-ONCE).  Invalid: never signed or broadcast.  Pending: held, signed once the chain answers.
(with-gate ("a yield builder runs the judge before signing (DEP-06 self-check)")
  (let ((lg:+current-ruleset+ "yield-evidence-v9"))   ; the reasons are v9 TLVs
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (claim (u:sha256 (hx "c1a2")))
         (confirmed nil)
         (a (nd:make-node :priv (tk 11111111111111111196) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222296) :bus bus :height-fn hf
                          :tx-confs-fn (lambda (txid) (and confirmed (equalp txid claim) 3))))
         (c (nd:make-node :priv (tk 33333333333333333396) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444496) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:ys" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d96")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (let ((*height* (+ (lg:ledger-quorum-expiry (nd:record-ledger la)) 4)) (bk (nd:node-pubkey b)))
      (check-equal "b opens an expiry dispute" (nd:dispute-expired-quorums b :grace 3) (list id))
      (let* ((fork (nd:find-fork b id bk))
             (qb (find :quorum-begin (nd::record-history (nd:find-record b id)) :key (lambda (u) (ignore-errors (op:update-type u)))))
             (yields-published (lambda () (count-if (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                                                                   (and u (nd::same-party-p (up:update-operator-id u) bk)
                                                                        (eq (ignore-errors (op:update-type u)) :dispute-yield))))
                                                    (bus:mock-bus-events bus)))))
        (check "the fork judges yields under yield-evidence-v9" (nd::fork-yield-evidence-p fork))
        (check-equal "invalid (reestablished by a QuorumBegin at or before the fork point): its verdict"
                     (nd::yield-self-check b fork (list :reestablished (up:content-hash qb))) :invalid)
        (check "and it is never signed" (null (nd::yield-once b fork :reason (list :reestablished (up:content-hash qb)))))
        (check-equal "pending (superseded_by a DisputeEnter nobody holds): its verdict"
                     (nd::yield-self-check b fork (list :superseded-by (u:sha256 (hx "dead")))) :pending)
        (check "and it waits" (null (nd::yield-once b fork :reason (list :superseded-by (u:sha256 (hx "dead"))))))
        (check-equal "pending (lost_to a claim not confirmed): its verdict" (nd::yield-self-check b fork (list :lost-to claim)) :pending)
        (check "and it waits" (null (nd::yield-once b fork :reason (list :lost-to claim))))
        (check "nothing was signed or broadcast" (and (null (nd::fork-op fork :dispute-yield)) (zerop (funcall yields-published))))
        (setf confirmed t)
        (check-equal "once the claim confirms: valid" (nd::yield-self-check b fork (list :lost-to claim)) :valid)
        (check "and the yield is signed" (nd::yield-once b fork :reason (list :lost-to claim)))
        (check "once" (and (nd::fork-op fork :dispute-yield) (= 1 (funcall yields-published)))))))))

;; deposits-rust ref7 (signet, 2026-11-20): an un-armed quorum_expired fork of 5effb9e8 absorbed a
;; self-detected Equivocation, so ref7 signed no punitive DisputeEnter and cld4 proved it derelict.
;; Here the same fork made HANDLE-OPERATOR-FRAUD skip the proof (it was "live").
(defun %punitive-not-absorbed (v9)
  "The gate below, under the pinned ruleset (V9 NIL) or yield-evidence-v9 (V9 T: the expiry fork's
   yield names the punitive DisputeEnter, superseded_by, and the judge finds it valid)."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111197) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222297) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333397) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444497) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id (if v9 "genesis:pf9" "genesis:pf") :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d9f")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (let ((*height* (+ (lg:ledger-quorum-expiry (nd:record-ledger la)) 4)))
      (check-equal "b opens an expiry dispute" (nd:dispute-expired-quorums b :grace 3) (list id))
      (let ((expiry-fork (nd:find-fork b id (nd:node-pubkey b))))
        ;; Only master's own API here, so this gate runs (and fails) on an unpatched tree.
        (check "it is un-armed and live"
               (and (nd::fork-op expiry-fork :dispute-enter) (not (nd::fork-op expiry-fork :dispute-armed))
                    (nd:live-fork b id (nd:node-pubkey b)))))
      ;; The operator equivocates at its tip.
      (let* ((tip (first (nd:record-history la)))
             (mk (lambda (tag)
                   (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                   :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip) :block-height *height*
                                                   :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
                     (up:sign-operator u (nd::node-priv a)) u)))
             (proof (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) (funcall mk "01") (funcall mk "02"))))
        (nd::handle-operator-fraud b proof)
        (let ((f (nd:find-fork b id (nd:node-pubkey b))))
          (multiple-value-bind (u o) (nd::fork-op f :dispute-enter)
            (check-equal "b entered a punitive dispute" (op:field o :reason) "equivocation")
            (check "citing the proof" (equalp (op:field o :fraud-proof-hash) (fr:proof-hash proof)))
            (check "which counts as acting on it (DEP-19 §6)" (fr::acted-on-p u (nd:node-pubkey b) (u:hex->bytes id)))
            (check "on a live fork" (nd:fork-live-p b f))))
        (check "c holds b's punitive DisputeEnter"
               (let ((f (nd:find-fork c id (nd:node-pubkey b))))
                 (and f (equal (op:field (nth-value 1 (nd::fork-op f :dispute-enter)) :reason) "equivocation"))))
        (check "the predicate: an un-armed expiry fork blocks an expiry proof, not a punitive one"
               (let ((f (nd:find-fork b id (nd:node-pubkey b))))
                 (and (not (nd::unarmed-expiry-fork-p f)) (nd::blocking-fork b id t))))
        (check "and b's expiry dispute was yielded on the relay"
               (some (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                                   (and u (nd::same-party-p (up:update-operator-id u) (nd:node-pubkey b))
                                        (eq (ignore-errors (op:update-type u)) :dispute-yield))))
                     (bus:mock-bus-events bus)))
        ;; DEP-06 reason 4 (ruled 2026-11-24): under yield-evidence-v9 that yield names b's punitive
        ;; DisputeEnter by its content hash, and a judge holding the relay's DisputeEnters finds it
        ;; valid.  (Without the reason, the v9 fold refuses the yield and it is never published.)
        (when v9
          (let* ((mine (loop for e in (bus:mock-bus-events bus)
                             for u = (ignore-errors (w:event->update e))
                             when (and u (nd::same-party-p (up:update-operator-id u) (nd:node-pubkey b))
                                       (equalp (up:update-ledger-id u) (u:hex->bytes id)))
                               collect u))
                 (y (find :dispute-yield mine :key (lambda (u) (ignore-errors (op:update-type u)))))
                 (enters (remove :dispute-enter mine :key (lambda (u) (ignore-errors (op:update-type u))) :test-not #'eq))
                 (exp-enter (find-if (lambda (u) (nd::expiry-reason-p (op:field (op:update-op u) :reason))) enters))
                 (pun-enter (find-if-not (lambda (u) (nd::expiry-reason-p (op:field (op:update-op u) :reason))) enters))
                 (sb (and y (op:field (op:update-op y) :superseded-by))))
            (check-equal "v9: the fork is under yield-evidence-v9"
                         (lg:ledger-active-ruleset (nd:record-ledger (nd:find-record b id))) "yield-evidence-v9")
            (check "v9: b's yield names its punitive DisputeEnter (superseded_by)"
                   (and sb pun-enter (equalp sb (up:content-hash pun-enter))))
            (check-equal "v9: the judge finds that yield valid"
                         (and y exp-enter
                              (multiple-value-list
                               (nd::judge-yield :ruleset "yield-evidence-v9" :reasons (list :superseded-by sb)
                                                :yield-height (up:update-block-height y) :arm-round 0
                                                :yielder (up:x-only (nd:node-pubkey b)) :ledger-id (u:hex->bytes id)
                                                :fork-enter-seq (up:update-seq exp-enter)
                                                :enters (mapcar (lambda (u) (list :hash (up:content-hash u) :by (up:x-only (up:update-operator-id u))
                                                                                  :ledger (up:update-ledger-id u) :seq (up:update-seq u)
                                                                                  :punitive (not (nd::expiry-reason-p (op:field (op:update-op u) :reason)))
                                                                                  :on-ledger t))
                                                                enters))))
                         '(:valid :valid))))))))

(with-gate ("a punitive proof is not absorbed by an un-armed expiry dispute")
  (%punitive-not-absorbed nil))

(with-gate ("a punitive proof is not absorbed by an un-armed expiry dispute (yield-evidence-v9: superseded_by)")
  (let ((lg:+current-ruleset+ "yield-evidence-v9"))
    (%punitive-not-absorbed t)))

(with-gate ("a drive slot waits a moment for a fork's lock, and leaves a fork whose lock stays taken")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111197) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222297) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:lockw" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (driven (sb-thread:make-semaphore)) (saved nd::*drive-fn*) (wait nd::*drive-lock-wait*) (pk (nd:node-pubkey b)))
    (dolist (m (list* b (loop for k in '(33333333333333333397 44444444444444444497) collect (nd:make-node :priv (tk k) :bus bus :height-fn hf))))
      (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d97")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (let ((*height* (+ (lg:ledger-quorum-expiry (nd:record-ledger la)) 4)))
      (nd:dispute-expired-quorums b :grace 3)
      (let ((lock (nd::drive-lock b (nd:find-fork b id pk))))
        (flet ((slots () (bt:with-lock-held (nd::*drive-threads-lock*) (gethash pk nd::*drive-threads* 0)))
               (queued () (bt:with-lock-held (nd::*drive-threads-lock*) (length (gethash pk nd::*drive-queues*))))
               (until (fn) (loop repeat 3000 until (funcall fn) do (sleep 0.1) finally (return (funcall fn)))))
          (setf nd::*drive-fn* (lambda (node fork) (declare (ignore node fork)) (sb-thread:signal-semaphore driven)))
          (unwind-protect
               (progn
                 (setf nd::*drive-lock-wait* 300)              ; no bound on the machine: released once the slot is at it
                 (sb-thread:with-mutex (lock)
                   (nd::drive-disputes b :parallel t :rearms nil)
                   (check "a slot takes the fork off the queue" (until (lambda () (zerop (queued)))))
                   (sleep 0.5)
                   (check-equal "it does not drive while the lock is taken" (sb-thread:semaphore-count driven) 0))
                 (check "released, the fork is driven in the same pass" (sb-thread:wait-on-semaphore driven :timeout 300))
                 (check "the slot ends" (until (lambda () (zerop (slots)))))
                 (setf nd::*drive-lock-wait* 0.2)
                 (sb-thread:with-mutex (lock)
                   (nd::drive-disputes b :parallel t :rearms nil)
                   (check "a lock that stays taken does not keep the slot" (until (lambda () (zerop (slots))))))
                 (check-equal "nor is that fork driven" (sb-thread:semaphore-count driven) 0)
                 (nd::drive-disputes b :parallel t :rearms nil)
                 (check "the next pass drives it" (sb-thread:wait-on-semaphore driven :timeout 300))
                 ;; The daemon's pass: the queue, then the re-arms on the pass's own thread.  Here the
                 ;; re-arm of this fork asks a slow node, until after the slot came for the lock.
                 (check "the slot ends again" (until (lambda () (zerop (slots)))))
                 (let ((held (sb-thread:make-semaphore)) (go-on (sb-thread:make-semaphore)) pass)
                   (sb-int:encapsulate 'nd::%drive-rearm 'slow
                                       (lambda (f &rest args)
                                         (sb-thread:signal-semaphore held) (sb-thread:wait-on-semaphore go-on :timeout 600) (apply f args)))
                   (unwind-protect
                        (progn
                          (setf pass (bt:make-thread (lambda () (nd::drive-rearms b)) :name "pass"))
                          (check "a re-arm holds the fork's lock" (sb-thread:wait-on-semaphore held :timeout 300))
                          (nd::drive-disputes b :parallel t :rearms nil)
                          (check "the slot gives way" (until (lambda () (and (zerop (queued)) (zerop (slots))))))
                          (check-equal "and has not driven it" (sb-thread:semaphore-count driven) 0)
                          (sb-thread:signal-semaphore go-on)
                          (check "the re-arm over, the fork is driven, with no other pass" (sb-thread:wait-on-semaphore driven :timeout 60))
                          (bt:join-thread pass)
                          (check "the slots end" (until (lambda () (zerop (slots)))))
                          (check-equal "it was driven once" (sb-thread:semaphore-count driven) 0)
                          (check-equal "and nothing is left to drive" (hash-table-count nd::*drive-missed*) 0))
                     (sb-int:unencapsulate 'nd::%drive-rearm 'slow)
                     (sb-thread:signal-semaphore go-on 10))))
            (setf nd::*drive-fn* saved nd::*drive-lock-wait* wait)))))))

(with-gate ("entering never waits for a running drive, whose fork then signs no more")
  ;; Drives run long: in the signet logs one held its ledger's lock 1617 s (CONFISCATE), on regtest
  ;; 1161 s (FORK-LOTTERY), and an entry behind it misses its arm window.  Here a drive of b's expiry
  ;; fork hangs while a punitive proof arrives, and goes on to arm that fork after it was replaced.
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111196) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222296) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333396) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444496) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:drv" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (go-on (sb-thread:make-semaphore)) (driving (sb-thread:make-semaphore)) (done (sb-thread:make-semaphore)) (armed nil)
         (saved nd::*drive-fn*))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d96")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (let ((*height* (+ (lg:ledger-quorum-expiry (nd:record-ledger la)) 4)))
      (nd:dispute-expired-quorums b :grace 3)
      (let ((expiry-fork (nd:find-fork b id (nd:node-pubkey b))))
        (setf nd::*drive-fn* (lambda (node fork)
                               (nd::drive-timed node fork
                                                (lambda ()
                                                  (sb-thread:signal-semaphore driving)
                                                  ;; until the test lets it go, however slow the machine
                                                  (sb-thread:wait-on-semaphore go-on :timeout 900)
                                                  (setf armed (handler-case (progn (nd:arm-dispute node fork) t) (error (e) (princ-to-string e))))
                                                  (nd::release-pledges node id)
                                                  (nd::note-dispute node id "concluded")))
                               (sb-thread:signal-semaphore done)))
        (unwind-protect
             (progn
               ;; The re-arm pass that follows takes each fork's lock for a moment.  A slot used to skip
               ;; a fork whose lock was taken, so this drive never started in about half the runs
               ;; (2026-12-16; read at first as a loaded machine's slow thread): the gate below.
               (nd::drive-disputes b :parallel t)
               (check "a slot drives b's expiry fork" (sb-thread:wait-on-semaphore driving :timeout 300))
               (let* ((tip (first (nd:record-history la)))
                      (mk (lambda (tag)
                            (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                            :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip) :block-height *height*
                                                            :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
                              (up:sign-operator u (nd::node-priv a)) u)))
                      (t0 (get-internal-real-time)))
                 (nd::handle-operator-fraud b (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) (funcall mk "01") (funcall mk "02")))
                 (check "b enters while that drive still runs, at once" (< (nd::ms-since t0) 20000))
                 (check-equal "the drive is still running" (sb-thread:semaphore-count done) 0))
               (let* ((f (nd:find-fork b id (nd:node-pubkey b))) (note (gethash id (nd::node-dispute-notes b))))
                 (check "on a new fork" (not (eq f expiry-fork)))
                 (check-equal "with its ground" (op:field (nth-value 1 (nd::fork-op f :dispute-enter)) :reason) "equivocation")
                 (check "which no drive holds: it can arm now" (let ((taken (nd::try-fork-lock (nd::drive-lock b f))))
                                                                 (nd::release-fork-lock (nd::drive-lock b f) taken) (eq taken t)))
                 (setf (gethash "the new dispute's pledge" (nd::node-pledges b)) id)
                 (sb-thread:signal-semaphore go-on)
                 (check "the old drive ends" (sb-thread:wait-on-semaphore done :timeout 300))
                 (check "it did not arm the replaced fork" (and (stringp armed) (search "replaced this fork" armed)))
                 (check "nor release the new dispute's pledge" (gethash "the new dispute's pledge" (nd::node-pledges b)))
                 (check-equal "nor note the new dispute concluded" (gethash id (nd::node-dispute-notes b)) note)
                 (let ((mine (loop for e in (bus:mock-bus-events bus)
                                   for u = (ignore-errors (w:event->update e))
                                   when (and u (nd::same-party-p (up:update-operator-id u) (nd:node-pubkey b)) (equalp (up:update-ledger-id u) (u:hex->bytes id)))
                                     collect u)))
                   (check-equal "b signed its two DisputeEnters and the expiry fork's yield, no arm"
                                (sort (mapcar (lambda (u) (string (op:update-type u))) (remove-duplicates mine :test #'equalp :key #'up:operator-digest)) #'string<)
                                '("DISPUTE-ENTER" "DISPUTE-ENTER" "DISPUTE-YIELD")))))
          (setf nd::*drive-fn* saved)
          (sb-thread:signal-semaphore go-on))))))

(with-gate ("confiscation signs the tier open at the height: a minority past expiry + 720")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:ac" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00dc")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (let* ((expiry (lg:ledger-quorum-expiry (nd:record-ledger la)))
           (reserves (nd::disputed-reserves b (nd:find-record b id))))
      (check-equal "just past expiry: Tier 0 (majority)" (nd::confiscation-tier reserves (+ expiry 1)) 0)
      (check-equal "at expiry + 720: Tier 1 (minority)" (nd::confiscation-tier reserves (+ expiry 720)) 1)
      (check "the operator's tie-breaker tier is never chosen"
             (not (rs:tier-tie-breaker-p (nth (nd::confiscation-tier reserves (+ expiry 9000)) (rs:reserves-tiers reserves)))))
      (let ((*height* (+ expiry 721)))
        ;; Only b and c dispute and arm; d stays out.  A majority of four voters is
        ;; out of reach, the Tier-1 minority (one) is not.
        (dolist (m (list b c)) (nd:dispute-expired-quorums m :grace 3) (nd:arm-dispute m (nd:find-fork m id (nd:node-pubkey m)) :replacement (list (u:sha256 (nd:node-pubkey m)) 0 10000000)))
        (past-arm-window b id)
        (multiple-value-bind (ctx lottery) (nd:confiscate b id :respectful t)
          (declare (ignore lottery))
          (check-equal "nLockTime is Tier 1's CLTV" (btx:tx-locktime ctx) (+ expiry 720))
          (check "the one-signature Tier-1 spend verifies"
                 (rot:verify-spend ctx 0 (vector (cons (floor (+ 15600000 23400000) 1000) (rs:reserves-spk reserves))))))))))

(with-gate ("collateral wallet: pledge a whole confirmed UTXO, never twice; consolidate when none fits")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (utxos '())
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf :utxos-fn (lambda (addr) (declare (ignore addr)) utxos)))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:ad" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00dd")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (dw (nd:wallet-open-deposit w id)))
      (nd:credit-onchain a la dw 1000000 :txid (u:sha256 (hx "c0ffeed"))))
    (let ((need (nd:required-replacement-sats (nd:find-record b id))))
      (check-equal "the reference's floor binds: 1000 sats x 1.5 + 5000" need 6500)
      (flet ((utxo (tag sats conf) (list :txid (u:sha256 (hx tag)) :vout 0 :sats sats :confirmations conf)))
        (setf utxos (list (utxo "01" 4000 3) (utxo "02" 9000 0) (utxo "03" 20000 2) (utxo "04" 7000 5)))
        (let ((p (nd:pledge-collateral b id)))
          (check-equal "smallest confirmed UTXO that covers it, at its full value" (third p) 7000)
          (check-equal "asked again for the same dispute: the same pledge" (nd:pledge-collateral b id) p)
          (let ((other (nd:pledge-collateral b (nd::node-member-ledger-hex b))))
            (check "another dispute gets a different UTXO" (and other (not (equalp (first other) (first p)))))))
        (nd:release-pledges b (nd::node-member-ledger-hex b))
        ;; Nothing single fits, but together they do: consolidate, pledge nothing yet.
        (setf utxos (list (utxo "05" 4000 3) (utxo "06" 3500 1) (utxo "07" 2000 4)))
        (nd:release-pledges b id)
        (check-equal "no single UTXO fits: nothing pledged yet" (nd:pledge-collateral b id) nil)
        (let ((tx (first (nd::node-broadcasts b))))
          (check-equal "a consolidation of all three was broadcast" (length (btx:tx-inputs tx)) 3)
          (check-equal "back to our own key-path address" (btx:txout-script (first (btx:tx-outputs tx)))
                       (lot:key-path-spk (up:x-only (nd:node-pubkey b)))))
        (setf utxos (list (utxo "08" 1000 3)))
        (check-equal "too little altogether: declined" (nd:pledge-collateral b id) nil)))))

(defun %dispute-driver (v9)
  "The gate below, under the pinned ruleset (V9 NIL), or under yield-evidence-v9 (V9 T), where a
   loser yields only once the winner's claim binds, naming it (lost_to): so each node also gets a
   TX-FN over the mock chain's broadcast transactions once the reserves are confiscated, which
   the binding judgment reads."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (chain (make-hash-table :test #'equalp))   ; (txid-list . vout) -> (sats . spk)
         (txs (make-hash-table :test #'equalp))     ; txid -> tx, every broadcast (V9's TX-FN)
         (cf (lambda (txid vout) (let ((v (gethash (cons (coerce txid 'list) vout) chain))) (and v (list :value-sats (car v) :confirmations 3)))))
         (bf (lambda (bytes)   ; the mock mempool confirms at once: spend the inputs, add the outputs
               (let ((tx (btx:parse-tx (cl-consensus.wire:make-reader bytes))))
                 (setf (gethash (btx:tx-txid tx) txs) tx)
                 (dolist (in (btx:tx-inputs tx)) (remhash (cons (coerce (btx:txin-prev-hash in) 'list) (btx:txin-prev-index in)) chain))
                 (loop for o in (btx:tx-outputs tx) for i from 0
                       do (setf (gethash (cons (coerce (btx:tx-txid tx) 'list) i) chain) (cons (btx:txout-value o) (btx:txout-script o))))
                 (btx:tx-txid tx))))
         (uf-for (lambda (priv)
                   (let ((spk (lot:key-path-spk (up:x-only (up:compressed-pubkey (tk (w:even-y-privkey (tk priv))))))))
                     (lambda (addr) (declare (ignore addr))
                       (loop for k being the hash-keys of chain using (hash-value v)
                             when (equalp (cdr v) spk)
                               collect (list :txid (coerce (car k) '(vector (unsigned-byte 8))) :vout (cdr k) :sats (car v) :confirmations 3))))))
         (tf (and v9 (lambda (txid) (let ((tx (gethash txid txs))) (and tx (values tx 3))))))
         (mk (lambda (priv) (nd:make-node :priv (tk priv) :bus bus :height-fn hf :chain-fn cf :broadcast-fn bf :utxos-fn (funcall uf-for priv))))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (funcall mk 22222222222222222222)) (c (funcall mk 33333333333333333333)) (d (funcall mk 44444444444444444444))
         ;; a ledger of its own per variant: the process-wide caches (confiscations seen, verdicts) key by ledger id
         (la (nd:open-ledger a :reserves-id (if v9 "genesis:ae9" "genesis:ae") :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (setf (gethash (cons (coerce (u:sha256 (hx "f00de")) 'list) 0) chain) (cons (floor (+ 15600000 23400000) 1000) nil))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00de")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    ;; The reserves spk, now that the vault exists.
    (let ((r (nd::disputed-reserves b (nd:find-record b id))))
      (setf (cdr (gethash (cons (coerce (u:sha256 (hx "f00de")) 'list) 0) chain)) (rs:reserves-spk r)))
    ;; Each member's wallet: one coin at its own key-path address.
    (dolist (m (list b c d))
      (setf (gethash (cons (coerce (u:sha256 (nd:node-pubkey m)) 'list) 0) chain) (cons 50000 (lot:key-path-spk (up:x-only (nd:node-pubkey m))))))
    (let ((expiry (lg:ledger-quorum-expiry (nd:record-ledger la))))
      (let ((*height* (+ expiry 4)))
        (dolist (m (list b c d)) (nd:dispute-expired-quorums m :grace 3))
        (dolist (m (list b c d)) (nd:drive-disputes m))
        (check "every member armed by itself, pledging its coin" (= 3 (count-if #'fourth (nd:armers-of b id))))
        (check "each pledge is recorded" (every (lambda (m) (plusp (hash-table-count (nd:node-pledges m)))) (list b c d)))
        (clrhash (nd:node-pledges b))   ; as after a restart that lost pledges.sexp
        (check-equal "a coin declared in our DisputeArmed is never pledged again" (nd:pledge-collateral b (nd::node-member-ledger-hex b)) nil)
        (dolist (m (list b c d)) (nd:drive-disputes m))
        (check "nobody confiscates inside the arm window" (gethash (cons (coerce (u:sha256 (hx "f00de")) 'list) 0) chain)))
      (let ((*height* (+ (nd:dispute-arm-closes b (nd:find-record b id)) 1)))
        (dolist (m (list b c d)) (nd:drive-disputes m))
        (check "the reserves were confiscated" (null (gethash (cons (coerce (u:sha256 (hx "f00de")) 'list) 0) chain)))
        ;; A restart forgets the confiscation and lottery: each member must rebuild
        ;; the (respectful, tiered) transaction from public state to reveal and claim.
        (dolist (m (list b c d))
          (dolist (f (nd::forks-of m id)) (setf (nd::record-confiscation f) nil (nd::record-lottery f) nil)))
        (check "after a restart the confiscation still rebuilds" (nd::confiscation-on-chain c id))
        ;; A signer keeps every proposal it signed; one that never confirmed must not
        ;; hide the one that did.
        (multiple-value-bind (stale sl) (nd:build-confiscation d id :tier-index 1 :respectful t)
          (dolist (f (nd::forks-of d id)) (setf (nd::record-confiscation f) stale (nd::record-lottery f) sl))
          (multiple-value-bind (tx l state) (nd::fork-lottery d id)
            (declare (ignore l))
            (check "a stale cached proposal is dropped for the confiscation on chain"
                   (and (eq state :pending) (equalp (btx:tx-txid tx) (btx:tx-txid (nd::confiscation-on-chain c id)))))))
        (let* ((conf (nd::confiscation-on-chain c id)) (bytes (u:hex->bytes (nd::unsigned-tx-hex conf))))
          (check "an unsigned tx goes out without the segwit marker (BIP-144)" (/= 0 (aref bytes 4)))
          (check "and parses back to the same txid"
                 (equalp (btx:tx-txid (btx:parse-tx (cl-consensus.wire:make-reader bytes))) (btx:tx-txid conf))))
        ;; V9: from here each node reads the dispute's transactions (the confiscation and the claim),
        ;; which a loser's binding judgment of the winner's claim needs.  Not earlier: the arm-time
        ;; pledge checks read the mock coins' creation from the chain view, and a TX-FN that cannot
        ;; answer for them refuses them.
        (when v9
          ;; the members' mock coins get a funding transaction to read (a claim's collateral input is
          ;; refused when its funding transaction cannot be read: CLAIM-COLLATERAL-REFUSAL)
          (dolist (m (list b c d))
            (setf (gethash (u:sha256 (nd:node-pubkey m)) txs)
                  (btx:make-tx :version 2 :locktime 0
                               :inputs (list (btx:make-txin :prev-hash (u:sha256 (hx "f0f0")) :prev-index 0
                                                            :script (make-array 0 :element-type '(unsigned-byte 8))
                                                            :sequence #xfffffffd))
                               :outputs (list (btx:make-txout :value 50000 :script (lot:key-path-spk (up:x-only (nd:node-pubkey m))))))))
          (dolist (m (list b c d)) (setf (nd::node-tx-fn m) tf)))
        (loop repeat 3 do (dolist (m (list b c d)) (nd:drive-disputes m)))
        (check "every member revealed" (= 3 (length (nd:reveals-of b id))))
        (let ((acquired (count-if (lambda (m) (nd::fork-op (nd:find-fork m id (nd:node-pubkey m)) :dispute-acquire)) (list b c d)))
              (yielded (count-if (lambda (m) (nd::fork-op (nd:find-fork m id (nd:node-pubkey m)) :dispute-yield)) (list b c d))))
          (check-equal "one winner claimed, the others yielded" (list acquired yielded) '(1 2)))
        (check "every pledge released" (every (lambda (m) (zerop (hash-table-count (nd:node-pledges m)))) (list b c d)))
        ;; DEP-03: only a LIVE dispute holds a pledge.  A loser's coin, its dispute over (yielded),
        ;; is pledgeable again (regtest 1120-next4: counting every pledge ever declared left ref6
        ;; with 31 coins and none it could pledge).
        (let ((l (find-if (lambda (m) (nd::fork-op (nd:find-fork m id (nd:node-pubkey m)) :dispute-yield)) (list b c d))))
          (check "a loser's coin is unspent" (gethash (cons (coerce (u:sha256 (nd:node-pubkey l)) 'list) 0) chain))
          (check "and, its dispute over, is pledgeable to another"
                 (equalp (first (nd:pledge-collateral l (nd::node-member-ledger-hex l))) (u:sha256 (nd:node-pubkey l)))))
        ;; The winner's claim pays its own key-path address, where its coins are; until it is
        ;; rotated into a vault it is this ledger's custody, never a pledge for another dispute.
        (let* ((w (find-if (lambda (m) (nd::fork-op (nd:find-fork m id (nd:node-pubkey m)) :dispute-acquire)) (list b c d)))
               (claim (op:field (nth-value 1 (nd::fork-op (nd:find-fork w id (nd:node-pubkey w)) :dispute-acquire)) :claim-txid)))
          (check "the claim output is unspent at the winner's own address"
                 (equalp (cdr (gethash (cons (coerce claim 'list) 0) chain)) (lot:key-path-spk (up:x-only (nd:node-pubkey w)))))
          (check-equal "and is never pledged to another dispute" (nd:pledge-collateral w (nd::node-member-ledger-hex w)) nil)
          (check "nor consolidated away" (gethash (cons (coerce claim 'list) 0) chain))
          ;; yield-evidence-v9: each loser's yield names the winner's claim (lost_to).
          (when v9
            (check-equal "v9: the ledger is under yield-evidence-v9"
                         (lg:ledger-active-ruleset (nd:record-ledger (nd:find-record b id))) "yield-evidence-v9")
            (check "v9: every loser's yield names the winning claim (lost_to)"
                   (every (lambda (m)
                            (let ((o (nth-value 1 (nd::fork-op (nd:find-fork m id (nd:node-pubkey m)) :dispute-yield))))
                              (or (null o) (equalp (op:field o :lost-to) claim))))
                          (list b c d)))))))))

(with-gate ("dispute driver: an expired quorum is armed, confiscated, revealed and claimed without a command")
  (%dispute-driver nil))

(with-gate ("dispute driver under yield-evidence-v9: losers yield naming the winner's binding claim")
  (let ((lg:+current-ruleset+ "yield-evidence-v9"))
    (%dispute-driver t)))

(with-gate ("withheld reveal: past the deadline the revealer claims its subset leaf, attested; never the operator")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (depth 3)
         (chain (make-hash-table :test #'equalp))   ; (txid-list . vout) -> (sats . spk)
         (cf (lambda (txid vout) (let ((v (gethash (cons (coerce txid 'list) vout) chain))) (and v (list :value-sats (car v) :confirmations depth)))))
         (bf (lambda (bytes)
               (let ((tx (btx:parse-tx (cl-consensus.wire:make-reader bytes))))
                 (dolist (in (btx:tx-inputs tx)) (remhash (cons (coerce (btx:txin-prev-hash in) 'list) (btx:txin-prev-index in)) chain))
                 (loop for o in (btx:tx-outputs tx) for i from 0
                       do (setf (gethash (cons (coerce (btx:tx-txid tx) 'list) i) chain) (cons (btx:txout-value o) (btx:txout-script o))))
                 (btx:tx-txid tx))))
         (uf-for (lambda (priv)
                   (let ((spk (lot:key-path-spk (up:x-only (up:compressed-pubkey (tk (w:even-y-privkey (tk priv))))))))
                     (lambda (addr) (declare (ignore addr))
                       (loop for k being the hash-keys of chain using (hash-value v)
                             when (equalp (cdr v) spk)
                               collect (list :txid (coerce (car k) '(vector (unsigned-byte 8))) :vout (cdr k) :sats (car v) :confirmations 3))))))
         (mk (lambda (priv) (nd:make-node :priv (tk priv) :bus bus :height-fn hf :chain-fn cf :broadcast-fn bf :utxos-fn (funcall uf-for priv))))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (funcall mk 22222222222222222222)) (c (funcall mk 33333333333333333333)) (d (funcall mk 44444444444444444444))
         (la (nd:open-ledger a :reserves-id "genesis:af" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (reserves-key (cons (coerce (u:sha256 (hx "f00df")) 'list) 0)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (setf (gethash reserves-key chain) (cons (floor (+ 15600000 23400000) 1000) nil))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00df")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (setf (cdr (gethash reserves-key chain)) (rs:reserves-spk (nd::disputed-reserves b (nd:find-record b id))))
    (dolist (m (list b c d))
      (setf (gethash (cons (coerce (u:sha256 (nd:node-pubkey m)) 'list) 0) chain) (cons 50000 (lot:key-path-spk (up:x-only (nd:node-pubkey m))))))
    (flet ((drive () (dolist (m (list b c d)) (nd:drive-disputes m))))
      (let ((expiry (lg:ledger-quorum-expiry (nd:record-ledger la))))
        (let ((*height* (+ expiry 4)))
          (let ((nd::*drive-dispute-on-enter* nil)) (dolist (m (list b c d)) (nd:dispute-expired-quorums m :grace 3)))
          ;; Q = 3, but only b and c arm; c will withhold its reveal.
          (nd:arm-dispute b (nd:find-fork b id (nd:node-pubkey b)) :replacement (nd:pledge-collateral b id))
          (nd:arm-dispute c (nd:find-fork c id (nd:node-pubkey c)) :replacement (nd:pledge-collateral c id))
          (setf (getf (nd:node-adversary c) :withhold-reveal) t))
        (let* ((closes (nd:dispute-arm-closes b (nd:find-record b id))))
          (let ((*height* (+ closes 1)))
            (drive)
            (check "two of three armed: they confiscate without waiting for the third" (null (gethash reserves-key chain)))
            (drive)
            (check "b revealed, c withheld" (and (assoc (nd:node-pubkey b) (nd:reveals-of d id) :test #'equalp)
                                                 (not (assoc (nd:node-pubkey c) (nd:reveals-of d id) :test #'equalp))))
            (multiple-value-bind (conf lottery) (nd::fork-lottery b id)
              (check "the lottery has a leaf for each proper revealer subset" (= 2 (length (lot:lottery-subsets lottery))))
              (drive)
              (check "before the reveal deadline nobody claims" (gethash (cons (coerce (btx:tx-txid conf) 'list) 0) chain))
              (setf depth 80)
              (drive)
              (check "past it the sole revealer claims through its subset leaf" (null (gethash (cons (coerce (btx:tx-txid conf) 'list) 0) chain)))
              (check "b took custody" (nd::fork-op (nd:find-fork b id (nd:node-pubkey b)) :dispute-acquire))
              (multiple-value-bind (witver program)
                  (cl-consensus.encoding:segwit-decode (nd::our-target-address b) "tb")
                (let ((spk (u:cat (u:octets (if (zerop witver) 0 (+ #x50 witver)) (length program)) program))
                      (lottery-sats (btx:txout-value (first (btx:tx-outputs conf)))))
                  (check "the lottery output went to b's declared target, less the claim fee"
                         (loop for v being the hash-values of chain thereis (and (equalp (cdr v) spk) (> (car v) (- lottery-sats 1000))))))))
            (check "the withholder did not take custody" (null (nd::fork-op (nd:find-fork c id (nd:node-pubkey c)) :dispute-acquire)))))))))

;;; Regtest rearm-rust (2026-11-21, deposits-rust ref7 / ledger c8b9b7b1): a member that armed only
;;; ROUND 2 had its round-2 arm judged by the round-1 lottery, in which it is no participant, so it
;;; "lost" and yielded, Tombstoning its fork for the round it armed in; it then won round 2 with
;;; no acquire possible.  The round-1 driver must leave a later round's arm to DRIVE-REARM: no
;;; yield, and no reveal of the round-2 preimage into round 1.
(with-gate ("a round-2 arm is not judged by the round-1 lottery: no yield, no reveal")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (chain (make-hash-table :test #'equalp))
         (cf (lambda (txid vout) (let ((v (gethash (cons (coerce txid 'list) vout) chain))) (and v (list :value-sats (car v) :confirmations 80)))))
         (bf (lambda (bytes)
               (let ((tx (btx:parse-tx (cl-consensus.wire:make-reader bytes))))
                 (dolist (in (btx:tx-inputs tx)) (remhash (cons (coerce (btx:txin-prev-hash in) 'list) (btx:txin-prev-index in)) chain))
                 (loop for o in (btx:tx-outputs tx) for i from 0
                       do (setf (gethash (cons (coerce (btx:tx-txid tx) 'list) i) chain) (cons (btx:txout-value o) (btx:txout-script o))))
                 (btx:tx-txid tx))))
         (uf-for (lambda (priv)
                   (let ((spk (lot:key-path-spk (up:x-only (up:compressed-pubkey (tk (w:even-y-privkey (tk priv))))))))
                     (lambda (addr) (declare (ignore addr))
                       (loop for k being the hash-keys of chain using (hash-value v)
                             when (equalp (cdr v) spk)
                               collect (list :txid (coerce (car k) '(vector (unsigned-byte 8))) :vout (cdr k) :sats (car v) :confirmations 3))))))
         (mk (lambda (priv) (nd:make-node :priv (tk priv) :bus bus :height-fn hf :chain-fn cf :broadcast-fn bf :utxos-fn (funcall uf-for priv))))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (funcall mk 22222222222222222222)) (c (funcall mk 33333333333333333333)) (d (funcall mk 44444444444444444444))
         (la (nd:open-ledger a :reserves-id "genesis:r2" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (reserves-key (cons (coerce (u:sha256 (hx "f00e2")) 'list) 0)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (setf (gethash reserves-key chain) (cons (floor (+ 15600000 23400000) 1000) nil))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00e2")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (setf (cdr (gethash reserves-key chain)) (rs:reserves-spk (nd::disputed-reserves b (nd:find-record b id))))
    (dolist (m (list b c d))
      (setf (gethash (cons (coerce (u:sha256 (nd:node-pubkey m)) 'list) 0) chain) (cons 50000 (lot:key-path-spk (up:x-only (nd:node-pubkey m))))))
    (let ((expiry (lg:ledger-quorum-expiry (nd:record-ledger la))))
      (let ((*height* (+ expiry 4)))
        ;; All three enter; only b and c arm round 1 (d is the redteam that holds its arm).
        (let ((nd::*drive-dispute-on-enter* nil)) (dolist (m (list b c d)) (nd:dispute-expired-quorums m :grace 3)))
        (nd:arm-dispute b (nd:find-fork b id (nd:node-pubkey b)) :replacement (nd:pledge-collateral b id))
        (nd:arm-dispute c (nd:find-fork c id (nd:node-pubkey c)) :replacement (nd:pledge-collateral c id)))
      (let ((*height* (+ (nd:dispute-arm-closes b (nd:find-record b id)) 1)))
        (dolist (m (list b c)) (nd:drive-disputes m))
        (check "b and c confiscated" (null (gethash reserves-key chain)))
        (dolist (m (list b c)) (nd:drive-disputes m))
        (check "b and c revealed round 1" (= 2 (length (nd:reveals-of d id))))
        ;; Round 1 is unclaimed (its winner is not driven).  d arms ROUND 2 only.
        (let ((fd (nd:find-fork d id (nd:node-pubkey d))))
          (nd:arm-dispute d fd :replacement (nd:pledge-collateral d id) :round 2)
          (check-equal "d's fork is armed, for round 2" (list (lg:ledger-dispute-state (nd:record-ledger fd))
                                                              (op:field (nth-value 1 (nd::fork-op fd :dispute-armed)) :rearm-round))
                       '(:armed 2))
          (loop repeat 3 do (nd:drive-disputes d))
          (check "d did not yield its round-2 arm to round 1's lottery" (null (nd::fork-op fd :dispute-yield)))
          (check-equal "d's fork is still armed" (lg:ledger-dispute-state (nd:record-ledger fd)) :armed)
          (check "d did not reveal its round-2 preimage into round 1"
                 (not (assoc (nd:node-pubkey d) (nd:reveals-of b id) :test #'equalp))))))))

;;; Regtest 1209 (scenario rearm, cld364): b18ea614 pledged 5cdf9f09:0 and yielded round 1, which
;;; freed the coin; c9009227 then pledged it; b18ea614 re-armed (round 2, a fresh coin), won round 2
;;; and its claim spent its ROUND-1 pledge 5cdf9f09:0, so c9009227's claim, which needs that coin, was
;;; refused bad-txns-inputs-missingorspent 140 times.  DEP-03 §Claim transaction: a round's claim
;;; spends that round's declared collateral; DEP-03: one coin, one live DisputeArmed, and a later
;;; round's arm holds its coin again.  The mock chain refuses a transaction spending a coin it no
;;; longer holds, as bitcoind does.
(with-gate ("regtest 1209: a round-2 claim spends round 2's pledge, so the dispute that took the freed coin can claim with it")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (chain (make-hash-table :test #'equalp))
         (refused 0)
         (cf (lambda (txid vout) (let ((v (gethash (cons (coerce txid 'list) vout) chain))) (and v (list :value-sats (car v) :confirmations 80)))))
         (bf (lambda (bytes)
               (let ((tx (btx:parse-tx (cl-consensus.wire:make-reader bytes))))
                 (if (notevery (lambda (in) (gethash (cons (coerce (btx:txin-prev-hash in) 'list) (btx:txin-prev-index in)) chain))
                               (btx:tx-inputs tx))
                     (progn (incf refused) nil)       ; bad-txns-inputs-missingorspent
                     (progn
                       (dolist (in (btx:tx-inputs tx)) (remhash (cons (coerce (btx:txin-prev-hash in) 'list) (btx:txin-prev-index in)) chain))
                       (loop for o in (btx:tx-outputs tx) for i from 0
                             do (setf (gethash (cons (coerce (btx:tx-txid tx) 'list) i) chain) (cons (btx:txout-value o) (btx:txout-script o))))
                       (btx:tx-txid tx))))))
         (bpriv 22222222222222222291)
         (bspk (lot:key-path-spk (up:x-only (up:compressed-pubkey (tk (w:even-y-privkey (tk bpriv)))))))
         (uf (lambda (addr) (declare (ignore addr))
               (loop for k being the hash-keys of chain using (hash-value v)
                     when (equalp (cdr v) bspk)
                       collect (list :txid (coerce (car k) '(vector (unsigned-byte 8))) :vout (cdr k) :sats (car v) :confirmations 3))))
         (a (nd:make-node :priv (tk 11111111111111111191) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk bpriv) :bus bus :height-fn hf :chain-fn cf :broadcast-fn bf :utxos-fn uf))
         (c (nd:make-node :priv (tk 33333333333333333391) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444491) :bus bus :height-fn hf))
         (l1 (nd:open-ledger a :reserves-id "genesis:1209-b18e" :reserves 15600000 :collateral 23400000))
         (l2 (nd:open-ledger a :reserves-id "genesis:1209-c900" :reserves 15600000 :collateral 23400000))
         (id1 (nd:record-id-hex l1)) (id2 (nd:record-id-hex l2))
         (coin (lambda (tag) (u:sha256 (hx tag))))
         (key (lambda (txid) (nd::outpoint-key txid 0)))
         (x (funcall coin "c0c1")) (y (funcall coin "c0c2")) (z (funcall coin "c0c3"))
         (nd::*rearm-pledge-reserve* 0))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (loop for l in (list l1 l2) for tag in '("f12091" "f12092")
          do (dolist (m (list b c d))
               (nd:add-member a l (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
             (nd:begin-quorum a l :funding-txid (u:sha256 (hx tag)) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100))
    ;; b's wallet: X is the smallest coin, so every first pick takes it (5cdf9f09:0's role).
    (loop for (txid sats) in (list (list x 30000) (list y 60000) (list z 90000))
          do (setf (gethash (cons (coerce txid 'list) 0) chain) (cons sats bspk)))
    ;; both vaults unspent: no rotation renewed the quorum
    (dolist (tag '("f12091" "f12092")) (setf (gethash (cons (coerce (u:sha256 (hx tag)) 'list) 0) chain) (cons 39000 nil)))
    (let ((*height* (+ (max (lg:ledger-quorum-expiry (nd:record-ledger l1)) (lg:ledger-quorum-expiry (nd:record-ledger l2))) 4)))
      (let ((nd::*drive-dispute-on-enter* nil)) (nd:dispute-expired-quorums b :grace 3))
      (let ((f1 (nd:find-fork b id1 (nd:node-pubkey b))) (f2 (nd:find-fork b id2 (nd:node-pubkey b))))
        (check "b entered both disputes" (and f1 f2))
        ;; 1. b18ea614 arms round 1, pledging X.
        (let ((p (nd:pledge-collateral b id1)))
          (check-equal "round 1 of ledger 1 pledges X, the smallest coin" (funcall key (first p)) (funcall key x))
          (nd:arm-dispute b f1 :replacement p))
        ;; 2. it yields round 1 (the driver releases the pledge on :yielded): X is free.
        (check "ledger 1's round-1 yield is signed" (nd::yield-once b f1))
        (nd:release-pledges b id1)
        (check-equal "ledger 1's fork is tombstoned" (lg:ledger-dispute-state (nd:record-ledger f1)) :tombstoned)
        ;; 3. c9009227 arms, taking the freed coin.
        (let ((p (nd:pledge-collateral b id2)))
          (check-equal "ledger 2 takes the coin ledger 1's yield freed" (funcall key (first p)) (funcall key x))
          (nd:arm-dispute b f2 :replacement p))
        ;; 4. b18ea614 re-arms round 2: X is live in ledger 2's arm, so not X, though it is ledger 1's
        ;; own earlier pledge.
        (let ((p (nd:pledge-collateral b id1 :round 2)))
          (check-equal "ledger 1's round-2 arm pledges a fresh coin, not ledger 2's" (funcall key (first p)) (funcall key y))
          (nd:arm-dispute b f1 :replacement p :round 2))
        (check-equal "ledger 1's fork is armed again, for round 2"
                     (list (lg:ledger-dispute-state (nd:record-ledger f1)) (op:field (nth-value 1 (nd::fork-op f1 :dispute-armed)) :rearm-round))
                     '(:armed 2))
        (check-equal "ledger 1's fork holds Y from its round-2 arm"
                     (nd::fork-pledges-held (nd::fork-pledge-events b f1)) (list (funcall key y)))
        (let ((p (nd:pledge-collateral b (nd::node-member-ledger-hex b))))
          (check "a third dispute takes neither X nor Y" (and p (equalp (first p) z))))
        (nd:release-pledges b (nd::node-member-ledger-hex b))
        ;; 5. both win: ledger 1 round 2, ledger 2 round 1.  Each lottery has b as its sole participant
        ;; (a sole participant claims without a draw), over its arm of that round.
        (flet ((claim (id round tag)
                 (let* ((arm (find (nd:node-pubkey b) (nd:armers-of b id :round round) :key #'first :test #'equalp))
                        (l (multiple-value-bind (voters threshold) (nd::lottery-voters b id)
                             (lot:build-lottery (list (lot:make-participant :pubkey (up:x-only (first arm)) :commitment (second arm) :target (third arm)))
                                                voters threshold :network (intern (string-upcase (nd::node-network b)) :keyword))))
                        ;; the transaction whose output 0 is the round's lottery output
                        (ltx (btx:parse-tx (cl-consensus.wire:make-reader
                                            (btx:serialize-tx
                                             (btx:make-tx :version 2 :locktime 0
                                                          :inputs (list (btx:make-txin :prev-hash (u:sha256 (hx tag)) :prev-index 0
                                                                                       :script (make-array 0 :element-type '(unsigned-byte 8)) :sequence #xfffffffd))
                                                          :outputs (list (btx:make-txout :value 39000 :script (lot:lottery-spk l)))))))))
                   (setf (gethash (cons (coerce (btx:tx-txid ltx) 'list) 0) chain) (cons 39000 (lot:lottery-spk l)))
                   (multiple-value-list
                    (handler-case (nd:claim-or-yield b id :lottery l :lottery-tx ltx :round round :confiscation-txid (btx:tx-txid ltx))
                      (error (e) (values :error (princ-to-string e))))))))
          (destructuring-bind (o1 tx1) (claim id1 2 "a12091")
            (when (eq o1 :error) (format t "    claim 1: ~a~%" tx1))
            (check-equal "ledger 1 won round 2" o1 :won)
            (check-equal "its claim spends round 2's pledge Y as input 1, not round 1's X"
                         (and tx1 (not (stringp tx1)) (funcall key (btx:txin-prev-hash (second (btx:tx-inputs tx1))))) (funcall key y))
            (check "X is still unspent" (gethash (cons (coerce x 'list) 0) chain)))
          (destructuring-bind (o2 tx2) (claim id2 1 "a12092")
            (when (eq o2 :error) (format t "    claim 2: ~a~%" tx2))
            (check-equal "ledger 2 won round 1, its claim not refused" o2 :won)
            (check-equal "its claim spends its own pledge X" (and tx2 (not (stringp tx2)) (funcall key (btx:txin-prev-hash (second (btx:tx-inputs tx2))))) (funcall key x)))
          (check-equal "no claim was refused for a missing input" refused 0))))))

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
      (check "a gap (previous_hash names nothing we hold) is not disputed" (null (nd:find-fork b id (nd:node-pubkey b))))
      (ignore-errors (nd::handle-update b (w:update-event (nd::node-keypair a) skip)))
      (let ((fork (nd:find-fork b id (nd:node-pubkey b))))
        (check "a skip chained onto our tip is disputed" (and fork t))
        (when fork
          (check-equal "as a non-conforming update" (op:field (nth-value 1 (nd::fork-op fork :dispute-enter)) :reason) "non_conforming_update")))
      (check "the skip proof verifies against the canonical history"
             (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) skip)
                                              (reverse (nd:record-history rb)))))))

(with-gate ("red team #1: a majority-cosigned invalid update is reported and disputed by every replica")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:b1" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "b1f0")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (dw (nd:wallet-open-deposit w id))
           (before (lg:ledger-sequence (nd:record-ledger (nd:find-record d id)))))
      ;; Honest cosigners: the over-reserves credit gathers no cosignature.
      (setf (getf (nd:node-adversary a) :sign-invalid) t)
      (check-signals "honest quorum: the invalid credit cannot be cosigned" nd:node-error
        (nd:credit-onchain a la dw 999999999999 :txid (u:sha256 (hx "b1c1"))))
      ;; b and c collude (cosign blind): it commits and is published.
      (dolist (m (list b c)) (setf (getf (nd:node-adversary m) :cosign-blind) t))
      (nd:credit-onchain a la dw 999999999999 :txid (u:sha256 (hx "b1c2")))
      (check "the colluding operator published it" (> (lg:ledger-sequence (nd:record-ledger la)) before))
      (check "the honest replica did not apply it" (= (lg:ledger-sequence (nd:record-ledger (nd:find-record d id))) before))
      (let ((fork (nd:find-fork d id (nd:node-pubkey d))))
        (check "the honest minority disputed" (and fork t))
        (check-equal "for non-conformance, in the reference's words"
                     (op:field (nth-value 1 (nd::fork-op fork :dispute-enter)) :reason) "non_conforming_update")
        (check-equal "from the last valid sequence" (lg:ledger-sequence (nd:record-ledger fork)) (1+ before)))
      (let ((logged (lambda () (count-if (lambda (l) (search "stopped at seq" l)) (nd::node-log d)))))
        (nd:catch-up d (nd:find-record d id))
        (let ((once (funcall logged)))
          (nd:catch-up d (nd:find-record d id)) (nd:catch-up d (nd:find-record d id))
          (check-equal "the refusal is logged once" once 1)
          (check "catch-up does not retry an update the rules rejected" (= once (funcall logged)))))
      (check "so did the colluders' own replicas (their validation is honest)"
             (every (lambda (m) (nd:find-fork m id (nd:node-pubkey m))) (list b c)))
      ;; 9c: the proof of it is self-evident — it goes out with no embedding at all.
      (let* ((fault (first (nd::record-history la)))
             (proof (fr:make-non-conforming-update-proof (nd:node-pubkey a) (u:hex->bytes id) fault)))
        (check "a self-evident proof is broadcast without an embedding"
               (null (nth-value 1 (gethash "embedding" (fr:broadcast->json proof)))))
        (check "an off-ledger proof whose timing needs one still carries one"
               (nth-value 1 (gethash "embedding" (fr:broadcast->json (list :type :uncredited-lightning-payment :accused "00" :ledger-id id :evidence '())))))
        ;; DEP-06 §Embedding (2026-11-04): an offer proof dates itself, so it goes out bare too.
        (check "an uncredited on-chain payment proof is broadcast without an embedding"
               (null (nth-value 1 (gethash "embedding" (fr:broadcast->json (list :type :uncredited-onchain-payment :accused "00" :ledger-id id :evidence '())))))))
      ;; Finding 10: an armer that declares no replacement collateral is never a
      ;; lottery participant (it could win custody with no bond).  DEP-03 excludes
      ;; it rather than refusing; here that leaves one participant.
      (nd:arm-dispute d (nd:find-fork d id (nd:node-pubkey d)) :replacement (list (u:sha256 (hx "b1d0")) 0 10000000))
      (nd:arm-dispute b (nd:find-fork b id (nd:node-pubkey b)))
      (check-equal "an armer with no replacement collateral is excluded"
                   (mapcar (lambda (x) (first (car x))) (nth-value 1 (nd:lottery-armers d id))) (list (nd:node-pubkey b)))
      (check "the sole participant's confiscation builds (it takes custody without a draw)"
             (= 1 (length (lot:lottery-participants (nth-value 1 (nd:build-confiscation d id)))))))))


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
      (check-equal "the genuine transfer settled" (funcall balance) 70000)
      (let ((signed (find-if (lambda (u) (eq :transfer-lock (op:operation-type (op:decode-operation (up:update-message u)))))
                             (nd:record-history la))))
        (check-signals "a replay of the depositor's signed TransferLock is refused" nd:node-error
                       (nd:append-operation a la (op:decode-operation (up:update-message signed))))
        (check-equal "the replay moved nothing" (funcall balance) 70000))
      ;; 3. A validly signed lock whose expiry has passed.
      (let ((*height* (- *height* 300)))   ; the wallet signs expiry = its height + 144
        (handler-case (nd:wallet-transfer w1 id d1 d2 1000 :height *height*) (error () nil)))
      (check-equal "an expired signed operation moved nothing" (funcall balance) 70000)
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
          (check "the honest replica disputes the ledger" (nd:find-fork d id (nd:node-pubkey d)))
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
      (check "no honest member disputes A" (notany (lambda (m) (nd:find-fork m id (nd:node-pubkey m))) (list c d)))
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
          (check "the honest replica D disputes L1" (nd:find-fork d id1 (nd:node-pubkey d)))
          (check "contagion: D disputes L2, the ledger B operates" (nd:find-fork d id2 (nd:node-pubkey d)))
          (check "contagion: E, with no replica of L1, disputes L2 too" (nd:find-fork e id2 (nd:node-pubkey e)))
          (check "operator contagion: D and E dispute L3, the operator A's other ledger"
                 (every (lambda (m) (nd:find-fork m (nd:record-id-hex *l3*) (nd:node-pubkey m))) (list d e)))
          (check "and L1 itself keeps its own dispute, from before the fault"
                 (= (lg:ledger-sequence (nd:record-ledger (nd:find-fork d id1 (nd:node-pubkey d)))) (1+ (1- (up:update-seq u)))))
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
                         (nd::broadcast-cosigner-contagion d (nd:find-record d id1) v)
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



;;; FAULT :blind-relay covers the dispute's updates on every path, not only a proof's catch-up.
;;; regtest 1121-next4c: confiscation-answer's blind judge (cld364) saw every member's fork and arm
;;; on the live subscription, confiscated the vault itself, and so had nothing to challenge.
(with-gate ("blind-relay: a blind member follows the operator's chain but none of the dispute's updates")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111171) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222272) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333373) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444474) :bus bus :height-fn hf))
         (l1 (nd:open-ledger a :reserves-id "genesis:blind1" :reserves 15600000 :collateral 15600000))
         (id1 (nd:record-id-hex l1)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a l1 (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a l1 :funding-txid (u:sha256 (hx "b1")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 15600000)
    (let* ((w (nd:make-wallet :priv (tk 66666666666666666676) :bus bus)) (w2 (nd:make-wallet :priv (tk 77777777777777777777) :bus bus))
           (d1 (nd:wallet-open-deposit w id1)) (d2 (nd:wallet-open-deposit w2 id1)))
      (nd:credit-onchain a l1 d1 100000 :txid (u:sha256 (hx "b3")))
      ;; B is blind to L1 on the relays from here on; B and C cosign blind, so A's forged lock commits
      ;; and D, the honest replica, disputes.
      (setf (getf (nd::node-adversary b) :blind-relay) (subseq id1 0 16) (getf (nd::node-adversary a) :sign-invalid) t)
      (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) t))
      (let* ((forged (list :type :transfer-lock :transfer-nonce (u:sha256 (hx "b4")) :source-deposit-id d1 :destination-deposit-id d2
                           :amount 90000 :fee 0 :completion-script "sha256(00)" :timeout-height (+ *height* 100)
                           :transfer-id (u:sha256 (hx "b5")) :nonce 717171 :expiry (+ *height* 144) :witness '()))
             (u (nd:append-operation a l1 forged))
             (op-key (nd:node-pubkey a))
             (others (lambda (n) (remove-if (lambda (x) (nd::same-party-p (up:update-operator-id x) op-key))
                                            (nd::ledger-updates-from-relays n id1)))))
        (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) nil))
        (check "the forged lock committed" (and u t))
        (check "D disputes L1" (and (nd:find-fork d id1 (nd:node-pubkey d)) t))
        (check "the relays hold D's dispute updates (the control reads them)" (plusp (length (funcall others c))))
        (check "control: C, not blind, holds D's fork" (and (nd:find-fork c id1 (nd:node-pubkey d)) t))
        (check "blind: B holds no fork of D's" (null (nd:find-fork b id1 (nd:node-pubkey d))))
        (check-equal "blind: B's relay reads of L1 carry none of the dispute's updates" (length (funcall others b)) 0)
        (check "blind: B still reads the operator's chain on the relays"
               (plusp (length (nd::ledger-updates-from-relays b id1))))
        (check "blind: B's replica followed the operator's chain to the fault"
               (>= (lg:ledger-sequence (nd:record-ledger (nd::find-record b id1))) (1- (up:update-seq u))))
        (nd::catch-up-all b)
        (check "blind: catching up every replica still makes no fork of D's" (null (nd:find-fork b id1 (nd:node-pubkey d))))
        ;; Lifting the fault restores the reads (it is a prefix match on the ledger id, nothing more).
        (setf (getf (nd::node-adversary b) :blind-relay) nil)
        (check "unblinded: B's relay reads carry the dispute again" (plusp (length (funcall others b))))))))

;;; FINDINGS D1: a dereliction proof must bind to a real fraud, disclosed by a seated co-member,
;;; seen by the accused, and judged on the accused's own window.  The cases are written to
;;; inspect/vectors/dereliction.json (CL_DEPOSITS_WRITE_VECTORS=1) and re-verified from it here and
;;; by the reference (deposits-protocol/tests/dereliction_vector.rs).

(defun dereliction-vector-case (name proof expect)
  (w:json-object "name" name "expect" (if expect "ok" "reject") "proof" (fr:proof->json proof)
                 "proof_hash" (u:bytes->hex (fr:proof-hash proof))))

(with-gate ("dereliction: binds to a real, disclosed, seen fraud; forgeries fail (FINDINGS D1, DEP-19 §6)")
  (let* ((bus (bus:make-mock-bus))
         (heights (make-hash-table :test #'equalp))
         (bhf (lambda (h) (let ((hash (u:sha256 (u:int->be h 4)))) (setf (gethash hash heights) h) hash)))
         (hob (lambda (hash) (gethash hash heights)))
         (mk (lambda (priv) (nd:make-node :priv (tk priv) :bus bus :height-fn (lambda () *height*) :height-of-block hob :block-hash-fn bhf)))
         (a (funcall mk 11111111111111111211)) (b (funcall mk 22222222222222222212))
         (c (funcall mk 33333333333333333313)) (d (funcall mk 44444444444444444414))
         (o (funcall mk 77777777777777777717))                        ; an outsider: no seat anywhere
         (la (nd:open-ledger a :reserves-id "genesis:dw1" :reserves 15600000 :collateral 15600000))
         (id (nd:record-id-hex la)) (*height* 1000))
    (funcall bhf *height*)
    (dolist (m (list b c d o)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :dispute-response-blocks 5))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "d001")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 15600000)
    (dolist (m (list c d o)) (nd::follow-ledger b (nd::node-member-ledger-hex m)))
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555515) :bus bus)) (dep (nd:wallet-open-deposit w id)))
      (nd:credit-onchain a la dep 100000 :txid (u:sha256 (hx "d002")))
      (setf (getf (nd::node-adversary c) :ignore-fraud) t (getf (nd::node-adversary d) :ignore-fraud) t)
      ;; b self-detects a forged witness-less lock from a and discloses it in its DisputeEnter
      (let* ((rec (nd:find-record b id)) (ledger (nd:record-ledger rec))
             (forged (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                     :seq (1+ (lg:ledger-sequence ledger)) :prev-hash (lg:ledger-chain-tip ledger) :block-height *height*
                                                     :block-hash (funcall bhf *height*)
                                                     :message (op:encode-operation (list :type :transfer-lock :transfer-nonce (u:sha256 (hx "d004"))
                                                                                         :source-deposit-id dep :destination-deposit-id dep :amount 10000 :fee 0
                                                                                         :completion-script "sha256(00)" :timeout-height (+ *height* 100)
                                                                                         :transfer-id (u:sha256 (hx "d005")) :nonce 7777 :expiry (+ *height* 144) :witness '())))))
                       (up:sign-operator u (nd::node-priv a)) u)))
        (check "b has no derelict-watch before the fault" (null (nd::node-derelict-watch-keys b)))
        (nd::report-non-conforming b rec forged "test: witness-less lock")
        (let* ((watch (gethash id (nd::node-derelict-watch b)))
               (disc (getf watch :disclosure)) (original (getf watch :proof)))
          (check "b's DisputeEnter cites the proof it disputes on"
                 (and disc (equalp (op:field (op:decode-operation (up:update-message disc)) :fraud-proof-hash) (fr:proof-hash original))))
          ;; the operator carries on, still cosigned by c and d, which ignore the fraud: they saw it
          (let ((*height* (+ *height* 1))) (funcall bhf *height*)
            (nd:credit-onchain a la dep 1000 :txid (u:sha256 (hx "d006"))))
          ;; ...and keep operating their own ledgers well past their 5-block window
          (let ((*height* (+ *height* 20))) (funcall bhf *height*)
            (dolist (m (list c d o))
              (nd:credit-onchain m (nd:own-ledger m) (nd:wallet-open-deposit (nd:make-wallet :priv (tk (+ 66666666666666666600 (random 99))) :bus bus) (nd::node-member-ledger-hex m))
                                 1000 :txid (u:sha256 (u:int->be (random 100000) 4)))))
          ;; c disputes after all, within its window measured from when it saw the fraud: a rebuttal
          (let ((*height* (+ *height* 3))) (funcall bhf *height*)
            (nd:enter-dispute c (nd:find-record c id) (op:field (op:decode-operation (up:update-message disc)) :last-valid-sequence)
                              :reason "non_conforming_update" :fraud-proof-hash (fr:proof-hash original)))
          (let* ((before (length (bus:bus-fetch bus (cl-nostr.filter:make-filter :kinds (list w:+kind-fraud-proof+))))))
            (remhash (nd::fork-key id (nd:node-pubkey c)) (nd::node-ledgers b))   ; b was offline when c entered
            (let ((*height* (+ *height* 21)) (read (fdefinition 'nd::relay-read)))
              (setf (fdefinition 'nd::relay-read) (lambda (&rest a) (declare (ignore a)) (setf nd::*cut-read* t) nil))
              (unwind-protect (nd::drive-dereliction b) (setf (fdefinition 'nd::relay-read) read)))
            (check-equal "a read cut short: nobody is reported yet"
                         (length (bus:bus-fetch bus (cl-nostr.filter:make-filter :kinds (list w:+kind-fraud-proof+)))) before)
            (let ((*height* (+ *height* 21))) (nd::drive-dereliction b))
            (let* ((after (bus:bus-fetch bus (cl-nostr.filter:make-filter :kinds (list w:+kind-fraud-proof+))))
                   (der (remove-if-not (lambda (p) (eq :dispute-dereliction (getf p :type)))
                                       (mapcar (lambda (e) (fr:json->broadcast (w:parse-json (cl-nostr.event:event-content e)))) (subseq after before))))
                   (pd (find (nd:node-pubkey-hex d) der :key (lambda (p) (getf p :accused)) :test #'string=))
                   (dhist (lambda (n) (reverse (nd::record-history (nd:find-record b (nd::node-member-ledger-hex n))))))
                   (all (append (nd::updates-of-ledger b id) (nd::dispute-acts-on-relays b id '())))
                   (verify (lambda (p n) (fr:verify-dispute-dereliction p (funcall dhist n) hob :defrauded-updates all)))
                   (mut (lambda (p &rest kvs) (let ((q (copy-tree p))) (loop for (k v) on kvs by #'cddr do (setf (getf (getf q :evidence) k) v)) q))))
              (check "drive-dereliction reports d, which saw the fraud and stayed active past its window" pd)
              (check "and not c, which disputed within its window" (notany (lambda (p) (string= (getf p :accused) (nd:node-pubkey-hex c))) der))
              (check "the report verifies" (and pd (funcall verify pd d)))
              (check "its proof hash round-trips through JSON" (and pd (equalp (fr:proof-hash (fr:json->proof (fr:proof->json pd))) (fr:proof-hash pd))))
              (check "a second pass does not re-report (dedup)"
                     (progn (let ((*height* (+ *height* 22))) (nd::drive-dereliction b))
                            (= (length (bus:bus-fetch bus (cl-nostr.filter:make-filter :kinds (list w:+kind-fraud-proof+)))) (length after))))
              (when pd
                (let* ((ev (getf pd :evidence))
                       (vis (up:decode-update (u:hex->bytes (getf ev :visibility-update))))
                       (newest-of (lambda (n) (first (nd::record-history (nd:find-record b (nd::node-member-ledger-hex n))))))
                       (invented (list :type :non-conforming-update :accused (nd:node-pubkey-hex a) :ledger-id id
                                       :evidence (list :fault-sequence 99 :fault-update-hex (u:bytes->hex (up:encode-update forged)))))
                       ;; the D1 probe: an outsider's own "disclosure", an old block, a zero window
                       (outsider-disc (let ((u (up:make-signed-update :operator-id (nd:node-pubkey o) :ledger-id (u:hex->bytes id) :seq 3
                                                                       :prev-hash (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)
                                                                       :block-height 1000 :block-hash (funcall bhf 1000)
                                                                       :message (op:encode-operation (list :type :dispute-enter :last-valid-sequence (op:field (op:decode-operation (up:update-message disc)) :last-valid-sequence) :reason "fraud"
                                                                                                           :fraud-proof-hash (fr:proof-hash original))))))
                                        (up:sign-operator u (nd::node-priv o)) u))
                       (cases
                         (list (list "valid" pd t d)
                               (list "invented original hash" (funcall mut pd :original-fraud-hash (u:bytes->hex (u:sha256 (hx "f00f")))) nil d)
                               (list "invented original proof" (funcall mut pd :original-proof invented :original-fraud-hash (u:bytes->hex (fr:proof-hash invented))) nil d)
                               (list "outsider forgery: own disclosure, old block, window 0"
                                     (let ((q (funcall mut pd :disclosure-update (u:bytes->hex (up:encode-update outsider-disc)))))
                                       (setf (getf (getf q :evidence) :required-response-blocks) 0) q)
                                     nil d)
                               (list "srb=0 carried, active inside the accused's window"
                                     (let ((q (fr:make-dispute-dereliction-proof (nd:node-pubkey d) (u:hex->bytes (nd::node-member-ledger-hex d)) original disc
                                                                                 (up:decode-update (u:hex->bytes (getf ev :quorum-begin-update)))
                                                                                 vis (or (find-if (lambda (u) (< (up:update-block-height u) (+ (up:update-block-height vis) 5)))
                                                                                                  (nd::record-history (nd:find-record b (nd::node-member-ledger-hex d))))
                                                                                         (funcall newest-of d)))))
                                       (setf (getf (getf q :evidence) :required-response-blocks) 0) q)
                                     nil d)
                               (list "accused not seated"
                                     (fr:make-dispute-dereliction-proof (nd:node-pubkey o) (u:hex->bytes (nd::node-member-ledger-hex o)) original disc
                                                                        (up:decode-update (u:hex->bytes (getf ev :quorum-begin-update))) vis (funcall newest-of o))
                                     nil o)
                               (list "rebutted: the accused disputed within its window"
                                     (fr:make-dispute-dereliction-proof (nd:node-pubkey c) (u:hex->bytes (nd::node-member-ledger-hex c)) original disc
                                                                        (up:decode-update (u:hex->bytes (getf ev :quorum-begin-update))) vis (funcall newest-of c))
                                     nil c))))
                  (dolist (k cases)
                    (destructuring-bind (name p expect n) k
                      (multiple-value-bind (ok why) (funcall verify p n)
                        (check (format nil "~a: ~:[rejected~;verifies~]~@[ (~a)~]" name expect (and (not expect) why)) (eq (and ok t) expect)))))
                  ;; b, a judge that never heard c enter, asks the relays before it convicts
                  (flet ((judged (p n) (multiple-value-list (nd::dereliction-verdict b p (nd:find-record b (nd::node-member-ledger-hex n)) hob))))
                    (let ((against-c (second (car (last cases)))) (read (fdefinition 'nd::relay-read)))
                      (check "a judge that missed the accused's entry acquits it" (null (first (judged against-c c))))
                      ;; DEP-19 §6, "The window is the judge's own": none before d's window from b's first sight
                      (check-equal "b gives d its window first" (let ((v (judged pd d))) (list (first v) (third v) (fourth v))) (list nil :unknown (+ *height* 5)))
                      (setf (gethash (fr:rests-on-silence pd) (nd::answer-by b)) *height*)   ; as if it had passed
                      (check "and when it has passed, convicts the one that sat idle" (first (judged pd d)))
                      ;; large entries a relay cannot give in time: a stranger's hide c's from nobody, and the
                      ;; idle one's own hold off no verdict on it
                      (flet ((flooded-by (who p n)
                               (setf (fdefinition 'nd::relay-read)
                                     (lambda (node id-hex filter)
                                       (let ((by (cl-nostr.filter::filter-authors filter)))
                                         (if (or (null by) (equal by (list (nd::node-author who))))
                                             (progn (setf nd::*cut-read* t)
                                                    (list (cl-nostr.event:build-event (nd::node-keypair who) w:+kind-update+ (make-string 300000 :initial-element #\A)
                                                                                      :tags (list (list "d" (subseq id 0 16)) (list "t" "54")))))
                                             (funcall read node id-hex filter)))))
                               (unwind-protect (let ((v (judged p n))) (list (and (first v) t) (third v))) (setf (fdefinition 'nd::relay-read) read))))
                        (reads-by-name (:row "BY-NAME" :unjudged 1)
                          (check-equal "a stranger floods: c is acquitted" (flooded-by o against-c c) '(nil nil)))
                        (check-equal "a stranger floods: d is convicted" (flooded-by o pd d) '(t nil))
                        (check-equal "d floods: it is convicted all the same" (flooded-by d pd d) '(t nil)))
                      (setf (fdefinition 'nd::relay-read) (lambda (&rest a) (declare (ignore a)) (setf nd::*cut-read* t) nil))
                      (unwind-protect (check-equal "with the read cut short: no verdict" (let ((v (judged against-c c))) (list (first v) (third v))) '(nil :unknown))
                        (setf (fdefinition 'nd::relay-read) read))))
                  ;; the shared vector: every case, the histories, and the block heights
                  (let ((path (vector-path "dereliction.json"))
                        (doc (w:json-object
                              "cases" (coerce (loop for (name p expect n) in cases
                                                    collect (let ((j (dereliction-vector-case name p expect)))
                                                              (setf (gethash "member_ledger" j) (coerce (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) (funcall dhist n)) 'vector))
                                                              j))
                                              'vector)
                              "defrauded_updates" (coerce (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) all) 'vector)
                              "blocks" (let ((h (w:json-object))) (maphash (lambda (k v) (setf (gethash (u:bytes->hex k) h) v)) heights) h))))
                    (when (uiop:getenv "CL_DEPOSITS_WRITE_VECTORS")
                      (with-open-file (out path :direction :output :if-exists :supersede) (write-string (w:json doc) out)))
                    (let* ((v (json-simple:parse (uiop:read-file-string path)))
                           (vh (gethash "blocks" v))
                           (vhob (lambda (hash) (gethash (u:bytes->hex hash) vh)))
                           (vall (map 'list (lambda (x) (up:decode-update (u:hex->bytes x))) (gethash "defrauded_updates" v))))
                      (check "the shared dereliction vector re-verifies with its recorded verdicts"
                             (every (lambda (k)
                                      (let ((ok (fr:verify-dispute-dereliction (fr:json->proof (gethash "proof" k))
                                                                               (map 'list (lambda (x) (up:decode-update (u:hex->bytes x))) (gethash "member_ledger" k))
                                                                               vhob :defrauded-updates vall)))
                                        (and (eq (and ok t) (string= (gethash "expect" k) "ok"))
                                             (string= (u:bytes->hex (fr:proof-hash (fr:json->proof (gethash "proof" k)))) (gethash "proof_hash" k)))))
                                    (gethash "cases" v))))))))))))))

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
      (check-equal "the new vault is the old less the DEP-03 fee (4 voters, one P2TR output and the anchor)"
                   sats (- 39000 (* 2 (rot:rotation-vsize 4 '(34 34) nil))))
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
               (rungs (nd::expected-ladder b view o (up:update-block-height u) (up:update-prev-hash u) 0)))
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
            (check "a lock_time not the tier's is refused" (refused (cons (tweak (first rungs) :locktime 99) (rest rungs))))))))))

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
                         sats (- 39000 (- 1000 (* 2 (+ 9 34))) (* 2 (rot:rotation-vsize 4 '(34 34 34) nil)))))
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
         (op-spk (lot:p2tr-spk (up:x-only (up:compressed-pubkey (tk op-priv))) (u:octets)))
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
             (fee (* 2 (rot:rotation-vsize 4 '(34 34) t))))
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
                    (multiple-value-bind (ok why)
                        (fr:verify-proof (fr:make-non-conforming-update-proof (nd:node-pubkey b) (up:update-ledger-id ub) fault)
                                         :history (remove ub (reverse (nd:record-history lb))))
                      (check (format nil "a receiver QuorumBegin omitting the splice is NonConformingUpdate (~a)" why) ok))))))))))))

(with-gate ("arming waits for its pledge's height: a stale cached height never excludes the armer")
  ;; regtest smoke flake: each pledge mined, then armed at once with a cached height one
  ;; block behind, so every arm named a height before its own pledge and the cut dropped all.
  (let* ((h 100) (pledge (list (u:sha256 (hx "a1")) 0 1000000))
         (node (nd:make-node :priv (tk 66666666666666666666) :bus (bus:make-mock-bus) :height-fn (lambda () h)
                             :pledge-fn (lambda (txid vout from) (declare (ignore txid vout from))
                                          (list :created 101 :value-sats 1000000 :spend :unspent))))
         (nd::*pledge-height-wait-seconds* 1))
    (check "with the node's height behind the pledge, arming refuses"
           (handler-case (progn (nd::await-pledge-height node pledge) nil) (error () t)))
    (setf h 101)
    (check "once the height reaches the pledge's block, arming proceeds"
           (handler-case (progn (nd::await-pledge-height node pledge) t) (error () nil)))
    (check "and the cut includes the armer at that snapshot"
           (null (nd::pledge-failure (nd:node-pledge-fn node) pledge 101 1000 101)))))


(defclass flaky-bus (bus:mock-bus) ((failures :initarg :failures :accessor flaky-failures)))
(defmethod bus:bus-publish :around ((b flaky-bus) event)
  (if (and (= (ev-kind event) w:+kind-fraud-proof+) (plusp (flaky-failures b)))
      (progn (decf (flaky-failures b)) (error "relay refused the event"))
      (call-next-method)))
(defun ev-kind (e) (cl-nostr.event:event-kind e))

(with-gate ("a theft by a member nobody advertised is proven against the ledger the vault seated it with; one with no known ledger stays owed")
  ;; regtest 2026-12-22: a member whose own ledger had no quorum, so was never advertised, stole at the
  ;; one-signature tier; every member saw it and none proved it, and the owed record was done with nothing sent.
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
               (rot:attach-tier-witness tx 0 r 0 (rot:sign-tier tx 0 prevouts r 0 (subseq keyring 0 3)))))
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
               (rot:attach-tier-witness tx 0 r 0 (rot:sign-tier tx 0 prevouts r 0 (subseq keyring 0 3)))))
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
           (round (nd::begin-cosign-round a u signers))
           (mlh (make-array 32 :element-type '(unsigned-byte 8) :initial-element 7)))
      (flet ((answer (signer request-id &key (over u))
               (let ((cs (up:sign-cosignature over (nd::node-priv signer) (nd:node-pubkey signer) mlh)))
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


(with-gate ("DEP-06 proof 11: a member disputes the new operator, however it holds the chain")
  ;; The shared proof-11 vector's ledger: member 3 holds it as a replica (the reference's shape)
  ;; or, as cl does after a custody change, as the original chain plus the winner's fork.
  (let ((kv (make-hash-table :test #'equal)) (history '()) (chain nil))
    (with-open-file (in (vector-path "unhonoured_obligation.txt"))
      (loop for line = (read-line in nil) while line
            unless (or (zerop (length line)) (char= (char line 0) #\#))
              do (let ((w (uiop:split-string line :separator " ")))
                   (cond ((string= (first w) "output") (setf chain (output-line w (constantly 250) chain)))
                         ((string= (first w) "update") (setf history (append history (list (up:decode-update (u:hex->bytes (second w)))))))
                         ((member (first w) '("ledger" "accused" "notice" "qb" "confiscation") :test #'string=)
                          (setf (gethash (first w) kv) (second w)))))))
    (let* ((id (gethash "ledger" kv)) (winner (u:hex->bytes (gethash "accused" kv)))
           (acquire (find :dispute-acquire history :key (lambda (u) (op:operation-type (op:decode-operation (up:update-message u))))))
           (proof-at (lambda (seq)
                       (list :type :unhonoured-obligation :accused (gethash "accused" kv) :ledger-id id
                             :evidence (list :source-notice-update (gethash "notice" kv) :source-qb-update (gethash "qb" kv) :uncredited-proof ""
                                             :acquire-update (u:bytes->hex (up:encode-update acquire))
                                             :confiscation-tx (gethash "confiscation" kv)
                                             :proof-update (u:bytes->hex (up:encode-update (find seq history :key #'up:update-seq)))))))
           (member-node (lambda () (nd:make-node :priv (tk 3) :bus (bus:make-mock-bus) :height-fn (lambda () 400) :output-in-block chain)))
           (disputed-p (lambda (n)
                         (let* ((f (nd::find-fork n id (nd:node-pubkey n))) (u (and f (first (nd:record-history f)))))
                           (and u (nd::same-party-p (up:update-operator-id u) (nd:node-pubkey n))
                                (eq (op:operation-type (op:decode-operation (up:update-message u))) :dispute-enter)))))
           (as-replica (lambda (n)
                         (setf (gethash id (nd:node-ledgers n))
                               (nd::make-record :id-hex id :ledger (lg:replay history) :history (reverse history)))))
           (as-fork (lambda (n)
                      ;; cl's shape: the base stops before the custody change; the winner's fork holds the rest
                      (let* ((base (remove-if-not (lambda (u) (< (up:update-seq u) (up:update-seq acquire))) history))
                             (l (lg:replay history)))
                        (setf (gethash id (nd:node-ledgers n))
                              (nd::make-record :id-hex id :ledger (lg:replay base) :history (reverse base)))
                        (setf (lg:ledger-quorum-at-fork l) (lg:ledger-quorum-members l)
                              (lg:ledger-quorum-members l) '() (lg:ledger-next-quorum-members l) '())
                        (setf (gethash (nd::fork-key id winner) (nd:node-ledgers n))
                              (nd::make-record :id-hex id :ledger l :history (reverse history) :fork-p t :fork-of id
                                               :fork-operator winner))))))
      (dolist (shape (list (cons "a replica" as-replica) (cons "the winner's fork" as-fork)
                           ;; as the fold leaves it live: the fork's DisputeEnter cleared its
                           ;; quorum and the DisputeAcquire its quorum-at-fork (regtest 2026-10-14:
                           ;; no member found itself in the quorum, no one disputed)
                           (cons "the winner's fork, quorum cleared by the acquire"
                                 (lambda (n)
                                   (funcall as-fork n)
                                   (let ((l (nd:record-ledger (gethash (nd::fork-key id winner) (nd:node-ledgers n)))))
                                     (setf (lg:ledger-quorum-at-fork l) '() (lg:ledger-quorum-members l) '()))))))
        (let ((n (funcall member-node)))
          (funcall (cdr shape) n)
          (nd::handle-operator-fraud n (funcall proof-at 16))
          (check (format nil "held as ~a: a proof that does not verify (residue credited) disputes no one" (car shape))
                 (not (funcall disputed-p n)))
          (nd::handle-operator-fraud n (funcall proof-at 15))
          (check (format nil "held as ~a: a verified proof 11 disputes the new operator" (car shape))
                 (funcall disputed-p n))
          (let ((f (nd::find-fork n id (nd:node-pubkey n))))
            (check-equal (format nil "held as ~a: from the new operator's chain, at its tip" (car shape))
                         (op:field (op:decode-operation (up:update-message (first (nd:record-history f)))) :last-valid-sequence)
                         (up:update-seq (car (last history)))))
          (let ((before (length (nd:record-history (nd::find-fork n id (nd:node-pubkey n))))))
            (nd::handle-operator-fraud n (funcall proof-at 15))
            (check (format nil "held as ~a: the same proof again opens nothing new" (car shape))
                   (= before (length (nd:record-history (nd::find-fork n id (nd:node-pubkey n))))))))))))

(with-gate ("grounded arms (grounded-arms-v7): an arm without grounds is disregarded")
  (let ((lg:+current-ruleset+ "grounded-arms-v7"))
    (dolist (rs '("grounded-arms-v7" "balance-anchor-v6"))
      (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
             (chain (make-hash-table :test #'equalp))
             (cf (lambda (txid vout) (let ((v (gethash (cons (coerce txid 'list) vout) chain))) (and v (list :value-sats v :confirmations 3)))))
             (pf (lambda (txid vout scan-from) (declare (ignore scan-from))
                   (let ((v (gethash (cons (coerce txid 'list) vout) chain)))
                     (list :created 1 :value-sats (or v 1) :spend (if v :unspent :before)))))
             (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
             (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf :chain-fn cf :pledge-fn pf))
             (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf :chain-fn cf :pledge-fn pf))
             (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf :chain-fn cf :pledge-fn pf))
             (la (nd:open-ledger a :reserves-id (format nil "genesis:g7-~a" rs) :reserves 15600000 :collateral 23400000))
             (id (nd:record-id-hex la)))
        (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
          (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
        (setf (gethash (cons (coerce (u:sha256 (u:ascii->bytes rs)) 'list) 0) chain) (floor (+ 15600000 23400000) 1000))
        (nd:begin-quorum a la :funding-txid (u:sha256 (u:ascii->bytes rs)) :funding-vout 0 :amount-msats 15600000
                              :collateral-msats 23400000 :expiry-blocks 100 :ruleset rs)
        (check-equal (format nil "~a: the quorum is seated under it" rs) (lg:ledger-active-ruleset (nd:record-ledger la)) rs)
        (let* ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (dw (nd:wallet-open-deposit w id)))
          (nd:credit-onchain a la dw 4000000 :txid (u:sha256 (u:ascii->bytes (format nil "credit ~a" rs))))
          (let ((floor-sats (nd:collateral-floor-sats la))
                (expiry (lg:ledger-quorum-expiry (nd:record-ledger la))))
            (dolist (m (list b c d))
              (setf (gethash (cons (coerce (u:sha256 (nd:node-pubkey m)) 'list) 1) chain) (+ floor-sats 1000)))
            ;; Past the quorum's expiry: b and c have an expiry ground; d enters on no grounds at all.
            (setf *height* (+ expiry 10))
            (let ((lvs (lg:ledger-sequence (nd:record-ledger la))))
              (dolist (m (list b c)) (nd:enter-dispute m la lvs :reason "quorum_expired"))
              (nd:enter-dispute d la lvs :reason "non_conforming_update"))
            (dolist (m (list b c d))
              (nd:arm-dispute m (nd:find-fork m id (nd:node-pubkey m)) :replacement (list (u:sha256 (nd:node-pubkey m)) 1 (+ floor-sats 1000))))
            (multiple-value-bind (in out) (nd::lottery-armers b id)
              (if (string= rs "grounded-arms-v7")
                  (progn
                    (check-equal "v7: the two grounded armers are the participants" (length in) 2)
                    (check "v7: the armer without grounds is excluded, and says why"
                           (and (= (length out) 1) (equalp (first (car (first out))) (nd:node-pubkey d)) (search "no grounds" (cdr (first out))))))
                  (check-equal "v6: every armer is a participant (grounds are not examined)" (length in) 3)))
            ;; The pure classifier the vector pins.
            (multiple-value-bind (u o) (nd::fork-op (nd:find-fork d id (nd:node-pubkey d)) :dispute-enter)
              (check-equal (format nil "~a: a punitive DisputeEnter with no fraud_proof is ungrounded" rs)
                           (nd::grounds-class o (up:update-block-height u) expiry (nd:node-pubkey a)) :ungrounded))
            (when (string= rs "grounded-arms-v7")
              ;; A proposal whose lottery includes d is refused by a cosigner; ours is accepted.
              (let* ((all (sort (copy-list (nd:armers-of b id)) #'u:bytes< :key #'first))
                     (resp (nd::dispute-respectful-p b id))
                     (with-d (ignore-errors (nd::build-confiscation b id :armers all :respectful resp)))
                     (ours (nd::build-confiscation b id :respectful resp)))
                (check "v7: a cosigner refuses a confiscation whose lottery includes the ungrounded arm"
                       (and with-d (null (nd::confiscation-match c id with-d))))
                (check "v7: a cosigner accepts the grounded cut's confiscation" (nd::confiscation-match c id ours))
                ;; A judge that never followed the ledger rebuilds it from every node's updates and excuses it.
                (let* ((fresh (nd:make-node :priv (tk 99999999999999999999) :bus bus :height-fn hf :chain-fn cf :pledge-fn pf))
                       (updates (remove-duplicates
                                 (append (nd:record-history la)
                                         (loop for m in (list b c d) append (nd:record-history (nd:find-fork m id (nd:node-pubkey m)))))
                                 :test #'equalp :key #'up:chain-hash)))
                  (check "v7: a judge that never saw the dispute excuses the grounded confiscation"
                         (nd::rebuilt-confiscation-p fresh id ours :updates updates))
                  (check "v7: the same judge does not excuse the one over the ungrounded arm"
                         (not (nd::rebuilt-confiscation-p fresh id with-d :updates updates))))))))))))

;;; Regtest 1211-002456 (rearm): a non-conforming update reaches ENTER-DISPUTE from the replica lane
;;; (REPORT-NON-CONFORMING) while another member's proof of it reaches it from the main worker
;;; (HANDLE-OPERATOR-FRAUD).  Unserialised, both found no fork and each made and entered its own:
;;; the drive armed one, the next pass armed the other at the same sequence, and the peers' copy of
;;; our fork (the first arm) never chained to our round-2 re-arm.  MAKE-FORK is slowed so the two
;;; callers overlap every time.
(with-gate ("enter-dispute: two concurrent callers on one ledger open one fork, entered once")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (chain (make-hash-table :test #'equalp))
         (cf (lambda (txid vout) (let ((v (gethash (cons (coerce txid 'list) vout) chain))) (and v (list :value-sats v :confirmations 3)))))
         (pf (lambda (txid vout scan-from) (declare (ignore scan-from))
               (let ((v (gethash (cons (coerce txid 'list) vout) chain)))
                 (list :created 1 :value-sats (or v 1) :spend (if v :unspent :before)))))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf :chain-fn cf :pledge-fn pf))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf :chain-fn cf :pledge-fn pf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf :chain-fn cf :pledge-fn pf))
         (la (nd:open-ledger a :reserves-id "genesis:enter-race" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la))
         (nd::*drive-dispute-on-enter* nil))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (setf (gethash (cons (coerce (u:sha256 (u:ascii->bytes "enter-race")) 'list) 0) chain) (floor (+ 15600000 23400000) 1000))
    (nd:begin-quorum a la :funding-txid (u:sha256 (u:ascii->bytes "enter-race")) :funding-vout 0 :amount-msats 15600000
                          :collateral-msats 23400000 :expiry-blocks 100)
    (let ((saved *height*)
          (lvs (lg:ledger-sequence (nd:record-ledger la))))
      (setf *height* (+ (lg:ledger-quorum-expiry (nd:record-ledger la)) 10))
      (sb-int:encapsulate 'nd::make-fork 'slow (lambda (f &rest args) (sleep 0.3) (apply f args)))
      (unwind-protect
           (let* ((results (make-array 2 :initial-element nil))
                  (threads (loop for i below 2
                                 collect (let ((i i))
                                           (bt:make-thread (lambda ()
                                                             (setf (aref results i)
                                                                   (handler-case (nd:enter-dispute b la lvs :reason "quorum_expired")
                                                                     (error (e) e))))
                                                           :name "enter-race")))))
             (mapc #'bt:join-thread threads)
             (let ((f (nd:find-fork b id (nd:node-pubkey b))))
               (check "both callers return a fork, neither an error"
                      (every (lambda (r) (typep r 'nd::record)) results) (coerce results 'list))
               (check "both callers return the same fork, the one in the table"
                      (and f (eq (aref results 0) f) (eq (aref results 1) f)))
               (check-equal "that fork holds exactly one DisputeEnter"
                            (count-if (lambda (u) (and (nd::same-party-p (up:update-operator-id u) (nd:node-pubkey b))
                                                       (eq (op:operation-type (op:decode-operation (up:update-message u))) :dispute-enter)))
                                      (nd::fork-own-pool f (nd:node-pubkey b)))
                            1)
               ;; The arm that follows lands once, on the fork the peers hold.
               (nd:arm-dispute b f)
               (check-equal "the arm is at the sequence after the one DisputeEnter"
                            (up:update-seq (nd::tip f)) (+ lvs 2))
               ;; DEP-03 sign-once, one FORK-LOCK for entering, driving, re-arming and yielding:
               ;; re-entries at the same fork point racing drives and re-arm passes on the same
               ;; fork sign nothing new, and never a second update at a sequence.
               (let ((ts (append (loop repeat 3 collect (bt:make-thread (lambda () (ignore-errors (nd:enter-dispute b la lvs :reason "quorum_expired"))) :name "re-enter"))
                                 (loop repeat 3 collect (bt:make-thread (lambda () (let ((nd::*drive-dispute-on-enter* t) (nd::*drive-dispute-async* nil))
                                                                                     (ignore-errors (nd::drive-dispute-now b f))))
                                                                        :name "drive-now"))
                                 (loop repeat 3 collect (bt:make-thread (lambda () (ignore-errors (nd::drive-rearm b id))) :name "rearm")))))
                 (mapc #'bt:join-thread ts))
               (let ((own (nd::fork-own-pool f (nd:node-pubkey b))))
                 (check-equal "after the race: still one DisputeEnter of ours"
                              (count-if (lambda (u) (eq (op:operation-type (op:decode-operation (up:update-message u))) :dispute-enter)) own)
                              1)
                 (check "after the race: never two updates of ours at one sequence"
                        (= (length own) (length (remove-duplicates (mapcar #'up:update-seq own)))))
                 (check-equal "and the DisputeEnter was never re-signed (its chain hash is the one the arm extends)"
                              (up:update-seq (nd::tip f)) (+ lvs 2)))))
        (sb-int:unencapsulate 'nd::make-fork 'slow)
        (setf *height* saved)))))

;;; DEP-06 Phase 4: a voter that did not broadcast the re-arm spend follows it into the next round
;;; from the chain.  FOLLOW-REARM-SPEND once asked the spender for (txid 0), not (txid . 0), and
;;; read the spend's :tx hex as a parsed tx, so only the voter that broadcast it ever registered
;;; round 2 (regtest, 2026-11-07: cld28 never attested round 2's claim on 75395b59 or 7c4d6b2a).
(let* ((seed (lambda (i) (gossamer:pooled-copy (make-array 32 :element-type '(unsigned-byte 8) :initial-element i))))
       (mk (lambda (ks) (lot:build-lottery (loop for i in ks collect (lot:make-participant :pubkey (up:x-only (up:compressed-pubkey (tk (funcall seed i))))
                                                                                         :commitment (make-array 20 :element-type '(unsigned-byte 8) :initial-element i)
                                                                                         :target (format nil "tb1p~a" i)))
                                           (loop for j from 1 to 3 collect (up:x-only (up:compressed-pubkey (tk (funcall seed (+ 20 j)))))) 2 :network :regtest)))
       (rt (lambda (tx) (btx:parse-tx (cl-consensus.wire:make-reader (btx:serialize-tx tx)))))   ; parse fills tx-txid
       (l1 (funcall mk '(1 2))) (l2 (funcall mk '(3 4)))
       (r1 (funcall rt (btx:make-tx :version 2 :locktime 0 :inputs (list (btx:make-txin :prev-hash (make-array 32 :element-type '(unsigned-byte 8) :initial-element 9) :prev-index 0 :script (u:octets) :sequence 0))
                        :outputs (list (btx:make-txout :value 50000000 :script (lot:lottery-spk l1))))))
       (spend (funcall rt (btx:make-tx :version 2 :locktime 0 :inputs (list (btx:make-txin :prev-hash (btx:tx-txid r1) :prev-index 0 :script (u:octets) :sequence 144))
                           :outputs (list (btx:make-txout :value 49999000 :script (lot:lottery-spk l2))))))
       (asked nil)
       (node (nd:make-node :priv (tk 77777777777) :bus (bus:make-mock-bus) :height-fn (lambda () 1660)
                           :spender-fn (lambda (from to ops) (declare (ignore from to)) (setf asked ops)
                                         (loop for o in ops when (and (consp o) (equalp (car o) (btx:tx-txid r1)) (eql (cdr o) 0))
                                               collect (list :txid (car o) :vout (cdr o) :tx (u:bytes->hex (btx:serialize-tx spend)) :height 1647)))))
       (id (make-string 64 :initial-element #\a)))
  (handler-bind ((warning #'muffle-warning))
    (let ((orig-w (fdefinition 'nd::rearm-window)) (orig-l (fdefinition 'nd::rearm-lottery)))
      (setf (fdefinition 'nd::rearm-window) (lambda (&rest a) (declare (ignore a)) (values 1575 1581))
            (fdefinition 'nd::rearm-lottery) (lambda (&rest a) (declare (ignore a)) l2))
      (unwind-protect
           (let ((got (nd::follow-rearm-spend node id (list :round 1 :tx r1 :height 1503 :lottery l1))))
             (check "a re-arm spend is looked up by its (txid . 0) outpoint" (and asked (consp (first asked)) (eql (cdr (first asked)) 0)))
             (check "a voter that did not broadcast it follows the re-arm spend from the chain"
                    (and got (equalp (btx:tx-txid got) (btx:tx-txid spend))))
             (check-equal "and registers round 2 at the spend's block"
                          (let ((r (first (nd::rearm-rounds node id)))) (list (getf r :round) (getf r :height))) '(2 1647))
             ;; After a restart LOAD-REARMS has no lottery for round 1: it is rebuilt from the
             ;; output the round-1 transaction pays.
             (let ((orig-p (fdefinition 'nd::lottery-paid-by)))
               (setf (gethash id (nd::node-rearms node)) nil
                     (fdefinition 'nd::lottery-paid-by) (lambda (n i spk) (declare (ignore n i)) (and (equalp spk (lot:lottery-spk l1)) l1)))
               (unwind-protect
                    (check "after a restart (round 1 loaded without its lottery) the spend is still followed"
                           (nd::follow-rearm-spend node id (list :round 1 :tx r1 :height 1503)))
                 (setf (fdefinition 'nd::lottery-paid-by) orig-p))))
        (setf (fdefinition 'nd::rearm-window) orig-w (fdefinition 'nd::rearm-lottery) orig-l)))))

;;; DEP-06 Phase 4: a voter's late lottery_rearm_sign answer is kept for the next pass.  On the signet
;;; soak (2026-11-11) cld4, cld5 and cld6 each signed d5880288's re-arm spend on every pass, but every
;;; answer came after its proposer's wait and was dropped: "only 1 of 3 re-arm signatures", forever.
(let* ((ka (tk 61616161616)) (kb (tk 62626262626)) (kc (tk 63636363636))
       (voters (mapcar (lambda (k) (up:x-only (up:compressed-pubkey k))) (list ka kb kc)))
       (part (lambda (i) (lot:make-participant :pubkey (up:x-only (up:compressed-pubkey (tk (+ 500 i))))
                                               :commitment (make-array 20 :element-type '(unsigned-byte 8) :initial-element i)
                                               :target (format nil "tb1p~a" i))))
       (l1 (lot:build-lottery (list (funcall part 1) (funcall part 2)) voters 2 :network :regtest))
       (l2 (lot:build-lottery (list (funcall part 3)) voters 2 :network :regtest))
       (txid (make-array 32 :element-type '(unsigned-byte 8) :initial-element 7))
       (spend (lot:rearm-spend l1 txid 0 50000000 0 (lot:lottery-spk l2) :feerate 2))
       (prevouts (vector (cons 50000000 (lot:lottery-spk l1))))
       (leaf (nth (lot::recovery-leaf-index l1 0) (lot:lottery-leaves l1)))
       (sighash (rot:tier-sighash spend 0 prevouts leaf))
       (bus (bus:make-mock-bus))
       (a (nd:make-node :priv ka :bus bus :height-fn (lambda () 900)))
       (id (make-string 64 :initial-element #\c))
       (nd::*rearm-sign-timeout* 1))
  (check "a re-arm pass with no answer in time falls short"
         (handler-case (progn (nd::rearm-signatures a id l1 spend 0 prevouts) nil) (error () t)))
  (let ((req (loop for k being the hash-keys of (nd::node-rearm-late-requests a) return k)))
    (check "the unanswered request is remembered" req)
    ;; voter B's answer arrives after the wait
    (nd::handle-event a (w:response-event (w:nostr-keypair kb) req id t
                                          :result (w:json-object "signer" (u:bytes->hex (up:compressed-pubkey kb))
                                                                 "signature" (u:bytes->hex (secp256k1-fast.schnorr:schnorr-sign kb sighash (make-array 32 :element-type '(unsigned-byte 8) :initial-element 1))))))
    (let ((sigs (handler-case (nd::rearm-signatures a id l1 spend 0 prevouts) (error () nil))))
      (check "the next pass uses the late signature and reaches the threshold" (= 2 (count-if #'identity sigs)))
      (check "the assembled spend verifies"
             (and sigs (rot:verify-spend (btx:parse-tx (cl-consensus.wire:make-reader
                                                        (btx:serialize-tx (btx:make-tx :version 2 :locktime 0 :segwit-p t
                                                                                       :inputs (btx:tx-inputs spend) :outputs (btx:tx-outputs spend)
                                                                                       :witnesses (list (lot:recovery-witness l1 0 sigs))))))
                                         0 prevouts)))))
  ;; a forged late answer (a signature over something else) is not kept
  (nd::keep-rearm-signature a (u:bytes->hex sighash)
                            (let ((h (make-hash-table :test #'equal)))
                              (setf (gethash "success" h) t
                                    (gethash "result" h) (w:json-object "signer" (u:bytes->hex (up:compressed-pubkey kc))
                                                                        "signature" (u:bytes->hex (secp256k1-fast.schnorr:schnorr-sign kc txid (make-array 32 :element-type '(unsigned-byte 8) :initial-element 2)))))
                              h))
  (check "a signature that does not verify is not kept"
         (not (assoc (third voters) (gethash (u:bytes->hex sighash) (nd::node-rearm-sigs a)) :test #'equalp))))

;;; DEP-06 Phase 4 step 3 (strict-lottery-v8, ruled 2026-11-07): a round's windows recur while its
;;; lottery output is unspent.  Regtest 4a6487ee: round 1's output at 649, nobody revealed, so o = 721,
;;; w = 6, and both scheduled windows were long past by 1750.  The next recurring window is (1873, 1879].
(handler-bind ((warning #'muffle-warning))
  (let ((orig (fdefinition 'nd::rearm-armers)) (orig-a (fdefinition 'nd::%all-arms)))
    (setf (fdefinition 'nd::rearm-armers)
          (lambda (n i r o c) (declare (ignore n i r)) (and (< o 1875 (1+ c)) (list :an-armer)))
          ;; one round-2 arm, signed at 1875 (an arm's fifth element is its block height, sixth its
          ;; sequence, seventh its round)
          (fdefinition 'nd::%all-arms) (lambda (&rest a) (declare (ignore a)) (list (list :k :c :t :x 1875 7 2))))
    (unwind-protect
         (progn
           (check-equal "past both scheduled windows with no arm, no window has a cut"
                        (nd::rearm-round-window-of nil "x" 2 721 727 1750) nil)
           (check-equal "a recurring window armed and closed is the round's window"
                        (multiple-value-list (nd::rearm-round-window-of nil "x" 2 721 727 1880)) '(9 1873 1879))
           (check-equal "while it is still open, no spend is due"
                        (nd::rearm-round-window-of nil "x" 2 721 727 1879) nil))
      (setf (fdefinition 'nd::rearm-armers) orig (fdefinition 'nd::%all-arms) orig-a))))

;;; A restarted node and a confiscated ledger (signet soak 2026-11-07, 751e6951).  After a restart
;;; cld7 opened a second dispute on the dead vault, rebuilt a confiscation that was not on chain,
;;; "won" its lottery off chain, and its fellows concluded "claimed by its winner" from not being
;;; able to rebuild; the output never re-armed.
(let* ((seed (lambda (i) (gossamer:pooled-copy (make-array 32 :element-type '(unsigned-byte 8) :initial-element i))))
       (l (lot:build-lottery (loop for i in '(1 2 3) collect (lot:make-participant :pubkey (up:x-only (up:compressed-pubkey (tk (funcall seed i))))
                                                                                   :commitment (make-array 20 :element-type '(unsigned-byte 8) :initial-element i)
                                                                                   :target (format nil "tb1p~a" i)))
                             (loop for j from 1 to 3 collect (up:x-only (up:compressed-pubkey (tk (funcall seed (+ 20 j)))))) 2 :network :regtest))
       (conf (btx:parse-tx (cl-consensus.wire:make-reader
                            (btx:serialize-tx (btx:make-tx :version 2 :locktime 0
                                                           :inputs (list (btx:make-txin :prev-hash (make-array 32 :element-type '(unsigned-byte 8) :initial-element 7) :prev-index 0 :script (u:octets) :sequence 0))
                                                           :outputs (list (btx:make-txout :value 50000000 :script (lot:lottery-spk l))))))))
       (dir (uiop:ensure-directory-pathname (scratch "cld-restart-test-~a/" (scratch-id))))
       (id (make-string 64 :initial-element #\b))
       (unspent t)
       (chain (lambda (txid vout) (declare (ignore vout)) (and unspent (equalp txid (btx:tx-txid conf)) (list :confirmations 3))))
       (mk (lambda () (nd:make-node :priv (tk 88888888888) :bus (bus:make-mock-bus) :height-fn (lambda () 5500) :network "regtest"
                                    :data-dir dir :chain-fn chain))))
  (ensure-directories-exist dir)
  (unwind-protect
       (let ((a (funcall mk)))
         (nd::save-confirmed-lottery a id conf l)
         (let ((b (funcall mk)))
           (nd::load-confirmed-lotteries b)
           (let ((e (first (gethash id (nd::node-signed-confiscations b)))))
             (check "a confirmed lottery comes back after a restart, with its confiscation"
                    (and e (equalp (btx:tx-txid (car e)) (btx:tx-txid conf)) (equalp (lot:lottery-spk (cdr e)) (lot:lottery-spk l))))
             (check "and its confiscation is known again" (member (btx:tx-txid conf) (gethash id (nd::node-known-confiscations b)) :test #'equalp))))
         ;; A saved lottery that is not output 0 of its confiscation is never used.
         (let* ((path (nd::confirmed-lottery-path a id))
                (text (uiop:read-file-string path)))
           (with-open-file (out path :direction :output :if-exists :supersede)
             (let ((i (search ":THRESHOLD 2" text))) (write-string (concatenate 'string (subseq text 0 i) ":THRESHOLD 3" (subseq text (+ i 12))) out)))
           (check "a saved lottery whose script is not the confiscation's output 0 is refused"
                  (null (nd::read-confirmed-lottery path))))
         ;; "Claimed by its winner" is literal: the known confiscation's lottery output is spent.
         (let ((c (funcall mk)))
           (nd::note-confiscation c id (btx:tx-txid conf))
           (check "an unspent lottery output is not claimed" (not (nd::lottery-output-spent-p c id)))
           (setf unspent nil)
           (check "a spent one is" (nd::lottery-output-spent-p c id))
           (check "no known confiscation: nothing is claimed" (not (nd::lottery-output-spent-p c (make-string 64 :initial-element #\c))))
           (setf unspent t)
           ;; No second dispute on a vault already confiscated.
           (let ((orig (fdefinition 'nd::disputed-reserves))
                 (rec (nd::make-record :id-hex id)))
             (handler-bind ((warning #'muffle-warning))
               (setf (fdefinition 'nd::disputed-reserves) (lambda (&rest args) (declare (ignore args)) (values :reserves (make-array 32 :element-type '(unsigned-byte 8) :initial-element 5) 0))))
             (unwind-protect
                  (progn
                    (check "reserves spent by a known confiscation: the ledger is confiscated" (nd::reserves-confiscated-p c rec))
                    (check "and enter-dispute opens no second dispute on it" (null (nd::enter-dispute c rec 8 :reason "quorum_expired")))
                    ;; Nor is a contagion proof sent against it (regtest 12bc96d2, 2026-11-21: a
                    ;; restart re-sent one 10 767 blocks after the confiscation, a member entered on
                    ;; it, and its grounds cut round 2's only arm).
                    (setf (gethash id (nd::node-ledgers c)) rec)
                    (check "and no contagion proof is sent against it" (not (nd::contagion-target-p c id)))
                    (check "while one is against a ledger we do not hold" (nd::contagion-target-p c (make-string 64 :initial-element #\c)))
                    (remhash id (nd::node-ledgers c))
                    (check "a ledger with no known confiscation is not" (not (nd::reserves-confiscated-p c (nd::make-record :id-hex (make-string 64 :initial-element #\c))))))
               (handler-bind ((warning #'muffle-warning)) (setf (fdefinition 'nd::disputed-reserves) orig))))))
    (uiop:delete-directory-tree dir :validate (lambda (p) (search "cld-restart-test-" (namestring p))))))

;;; inspect/vectors/post_expiry_rotation.json, shared with deposits-rust
;;; (deposits-protocol/tests/vectors/post_expiry_rotation.json): a rotation past expiry is offered,
;;; never owed (ruled 2026-11-14), and a re-establishment ends our expiry dispute, armed or not.
(with-gate ("rotation past expiry: member policy and dispute outcome, against the shared vector")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "post_expiry_rotation.json")))))
    (loop for c across (gethash "cosign" v)
          for e = (gethash "quorum_expiry" c)
          do (check-equal (gethash "name" c)
                          (nd::member-cosigns-post-expiry-p (gethash "block_height" c) (and (integerp e) e)
                                                            (eq (gethash "establishment" c) t)
                                                            (eq (gethash "cosign_post_expiry" c) t))
                          (eq (gethash "cosign" c) t)))
    (loop for c across (gethash "outcome" v)
          do (multiple-value-bind (y r) (nd::expiry-dispute-outcome (eq (gethash "armed" c) t)
                                                                    (eq (gethash "reestablished" c) t)
                                                                    (eq (gethash "confiscation_confirmed" c) t))
               (check-equal (format nil "~a: yield" (gethash "name" c)) (and y t) (eq (gethash "yield" c) t))
               (check-equal (format nil "~a: pledge" (gethash "name" c)) (and r t) (eq (gethash "release_pledge" c) t))))
    ;; REVIEW 11: the rungs follow the same opt-out, against the spent vault's expiry.
    (loop for c across (gethash "rung_sign" v)
          do (check-equal (gethash "name" c)
                          (and (nd::rung-sign-policy-allows-p (gethash "qb_block_height" c) (gethash "old_quorum_expiry" c)
                                                              (eq (gethash "cosign_post_expiry" c) t))
                               t)
                          (eq (gethash "sign" c) t)))))

(with-gate ("nodes: the dispute watch drives every live fork (no starvation)")
  ;; regtest rotation-post-expiry, 2026-11-19: a pool node held 8 live forks against 3 drive
  ;; slots, three of them re-proposing a confiscation (20 s of signature timeout a pass); in
  ;; hash order those re-took every freed slot and the rescue dispute behind them went 28
  ;; minutes undriven.  Simulated passes: the slow forks' drives span two passes.
  (labels ((simulate (passes lru)
             ;; -> hash id -> list of passes the fork was started in
             (let* ((ids '("a" "b" "c" "d" "e" "f" "g" "h")) (slow '("a" "b" "c"))
                    (last (make-hash-table :test #'equal)) (busy-until (make-hash-table :test #'equal))
                    (started (make-hash-table :test #'equal)))
               (loop for p from 1 to passes
                     do (let* ((inflight (loop for id in ids when (> (gethash id busy-until 0) p) collect id))
                               (rows (loop for id in ids
                                           collect (list id nil (and lru (gethash id last)) (and (member id inflight :test #'equal) t))))
                               (start (nd::drive-schedule rows (- 3 (length inflight)) 1)))
                          (dolist (id start)
                            (setf (gethash id last) p
                                  (gethash id busy-until) (+ p (if (member id slow :test #'equal) 2 1)))
                            (push p (gethash id started)))))
               started))
           (max-gap (started passes)
             (loop for id in '("a" "b" "c" "d" "e" "f" "g" "h")
                   maximize (let ((ps (sort (copy-list (gethash id started)) #'<)))
                              (if (null ps) passes
                                  (loop for (x y) on (append (list 0) ps (list (1+ passes))) while y maximize (- y x)))))))
    (let ((new (simulate 30 t)) (old (simulate 30 nil)))
      (check "every live fork is driven" (every (lambda (id) (gethash id new)) '("a" "b" "c" "d" "e" "f" "g" "h")))
      (check "no live fork waits more than 4 passes" (<= (max-gap new 30) 4))
      ;; The control: the same workload in table order starves the forks behind the slow ones.
      (check "control: table order never drives h" (null (gethash "h" old)))
      (check "control: table order never drives d" (null (gethash "d" old)))))
  (check-equal "a fork in flight takes no slot"
               (nd::drive-schedule '(("x" nil nil t) ("y" nil 5 nil) ("z" nil nil nil)) 3 1) '("z" "y"))
  (check-equal "live before dormant, dormant capped at its slot"
               (nd::drive-schedule '(("d1" t nil nil) ("d2" t nil nil) ("l1" nil 9 nil)) 3 1) '("l1" "d1"))
  (check-equal "least recently driven first, within the slots"
               (nd::drive-schedule '(("p" nil 30 nil) ("q" nil 10 nil) ("r" nil 20 nil)) 2 0) '("q" "r")))

(with-gate ("nodes: a dispute drive is timed, per step, and a slow one says where it went")
  ;; regtest 1119-111730: cld364 carried ~60 live disputes against 3 drive slots and left one
  ;; undriven 897 s, and nothing recorded how long a drive took or in which step.
  (let* ((n (nd:make-node :priv (tk 55555555555555555555) :bus (bus:make-mock-bus) :height-fn (lambda () 100)))
         (fork (nd::make-record :id-hex "ab12cd34ef560000000000000000000000000000000000000000000000000000"))
         (nd::*drive-log-ms* 50))
    (nd::drive-timed n fork (lambda ()
                              (nd::dstep :fork-lottery (sleep 0.08))
                              (nd::dstep :chain-conf (sleep 0.01))
                              (nd::dstep :chain-conf (sleep 0.01))
                              (setf (gethash (nd:record-id-hex fork) (nd::node-dispute-notes n)) "armed; waiting")))
    (let ((line (find-if (lambda (l) (search "drive took" l)) (nd::node-log n)))
          (stats (nd::drive-stats n)))
      (check "a slow drive logs one line" line)
      (check "the line names the dispute, the slowest step first, and the note it left"
             (and line (search "dispute ab12cd34: drive took" line) (search "[fork_lottery" (substitute #\_ #\- line))
                  (search "chain-conf" line) (search "x2" line) (search "-> armed; waiting" line)))
      (check "the slowest step comes first" (and line (< (search "fork-lottery" line) (search "chain-conf" line))))
      (check-equal "stats: the drive and both steps, slowest total first"
                   (mapcar #'first stats) '(:drive :fork-lottery :chain-conf))
      (check-equal "stats count calls" (mapcar #'third stats) '(1 1 2))
      (check "the drive's total covers its steps" (>= (second (first stats)) (+ (second (second stats)) (second (third stats))))))
    ;; Under the threshold: counted, not logged.
    (setf (nd::node-log n) nil)
    (nd::drive-timed n fork (lambda () (nd::dstep :bump nil)))
    (check "a fast drive logs nothing" (notany (lambda (l) (search "drive took" l)) (nd::node-log n)))
    (check-equal "but is counted" (third (assoc :drive (nd::drive-stats n))) 2)
    (check "a step outside a drive is a no-op" (eq (nd::dstep :x 7) 7))))

(with-gate ("nodes: a drive slot takes the next fork the moment its drive ends")
  ;; regtest 1119-111730: started once per watch pass, three slots drove at most three forks
  ;; a minute however short the drives; cld364 held ~60 live forks and drove each about every
  ;; 20 minutes (897 s the worst wait), and three scenarios missed their windows.
  (let* ((n (nd:make-node :priv (tk 66666666666666666666) :bus (bus:make-mock-bus) :height-fn (lambda () 100)))
         (ids (loop for i below 24 collect (format nil "~2,'0x~62,'0d" i 0)))
         (lock (bt:make-lock)) (inside 0) (peak 0) (driven '()))
    (dolist (id ids)
      (setf (gethash id (nd::node-ledgers n)) (nd::make-record :id-hex id :fork-p t :owned-p t)))
    ;; one fork in a re-arm round: DRIVE-REARM's, never queued
    (setf (gethash (first ids) (nd::node-rearms n)) (list (list :round 1) (list :round 2)))
    ;; SETF, not LET: the slots are threads, which do not see this thread's bindings.
    (let ((saved nd::*drive-fn*))
     (setf nd::*drive-fn* (lambda (node rec)
                            (declare (ignore node))
                            (bt:with-lock-held (lock) (setf peak (max peak (incf inside))))
                            (sleep 0.05)
                            (bt:with-lock-held (lock) (decf inside) (push (nd:record-id-hex rec) driven))))
     (unwind-protect
     (let ((t0 (get-internal-real-time)))
      (nd::drive-disputes n :parallel t)
      (loop repeat 200 until (= (length driven) 23) do (sleep 0.05))
      (let ((secs (/ (- (get-internal-real-time) t0) internal-time-units-per-second)))
        (check-equal "one pass drives every live fork but the re-arm round" (length driven) 23)
        (check "the re-arm-round fork is not driven" (not (member (first ids) driven :test #'equal)))
        (check "each fork once" (= (length (remove-duplicates driven :test #'equal)) 23))
        (check-equal "never more than the live slots at once" peak nd::*max-drive-threads*)
        (check "in about 23 x 50 ms / 3 slots, not 8 passes" (< secs 2))
        (loop repeat 40 until (zerop (gethash (nd:node-pubkey n) nd::*drive-threads* 0)) do (sleep 0.05))
        (check-equal "every slot given back" (gethash (nd:node-pubkey n) nd::*drive-threads* 0) 0)
        (check "nothing left in flight"
               (notany (lambda (id) (gethash (cons (nd:node-pubkey n) id) nd::*drive-inflight*)) ids))))
       (setf nd::*drive-fn* saved)))))

;;; DEP-06 rotation answer floor.  Signet soak, ledger C (8b19a178): a rescue planned at vault tier 0
;;; just before tier 1 opened (8285) was recorded at 8287 with the minority DEP-05 asks there (3),
;;; while its rung still spent tier 0 (5 of 8, a judge needs 4 cosignatures).  No judge accepts that
;;; QuorumBegin as the answer; the operator challenged its own rotation, and the lapsed challenge
;;; proved all five signers (2026-11-19).
(with-gate ("rotation answer: the signet C rescue answers by the ledger's threshold at its recorded height, not by the tier floor (vector)")
  ;; Ruled 2026-11-19 (strict-lottery-v8 :recorded-threshold-answer): a rotating QuorumBegin that
  ;; met the ledger's own DEP-05 requirement where it was recorded answers the spend of its rung,
  ;; even below the spent tier's floor; one cosignature short of that requirement, it does not.
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "rotation_answer_floor.json"))))
         (e (gethash "expect" v))
         (dec (lambda (k) (up:decode-update (hx (gethash (concatenate (quote string) k "_hex") v)))))
         (ups (list (funcall dec "ledger_open") (funcall dec "governing_quorum_begin") (funcall dec "answer_quorum_begin")))
         (ans (third ups))
         (spend (btx:parse-tx (cl-consensus.wire:make-reader (hx (gethash "spend_tx_hex" v)))))
         (reserves (fr:spent-vault ups (gethash "governing_seq" e)))
         (members (mapcar #'up:x-only (rs:reserves-members reserves)))
         (stack (first (btx:tx-witnesses spend)))
         (ti (position (nth (- (length stack) 2) stack) (rs:reserves-leaves reserves) :test #'equalp))
         (anchor (rot:anchor-of spend)) (txid (btx:tx-txid spend)))
    (check-equal "the rung spent the tier the vector names" ti (gethash "tier_index" e))
    (check-equal "that tier's threshold" (rs:tier-threshold (nth ti (rs:reserves-tiers reserves))) (gethash "tier_threshold" e))
    (check-equal "the governing QuorumBegin's ruleset" (rs:reserves-ruleset reserves) (gethash "governing_ruleset" e))
    (check-equal "the answer's ruleset" (op:field (op:update-op ans) :protocol-version) (gethash "answer_ruleset" e))
    (multiple-value-bind (keys need) (fr:answer-cosign-need reserves ti)
      (check-equal "its keys" (length keys) (gethash "tier_keys" e))
      (check-equal "cosignatures the tier floor needs (the operator's counts)" need (gethash "needed_cosignatures" e))
      (check-equal "cosignatures the QuorumBegin carries by them" (fr:tier-cosignatures ans keys) (gethash "tier_cosignatures" e))
      (check-equal "so by the tier floor it does not answer" (>= (fr:tier-cosignatures ans keys) need) (gethash "answers_by_tier_floor" e)))
    (check "it is otherwise the answer: anchor, operator, rung, operator signature"
           (and (equalp (up:update-prev-hash ans) anchor)
                (member txid (fr:rotation-rungs (op:update-op ans)) :test #'equalp)
                (up:verify-operator-signature ans)))
    (let ((h (up:update-block-height ans)))
      (check-equal "recorded at the vector's height" h (gethash "answer_block_height" e))
      (check-equal "in lifecycle tier 1 of the governing quorum"
                   (string-downcase (symbol-name (lg:lifecycle-tier-at (rs:reserves-quorum-expiry reserves) h)))
                   (gethash "recorded_lifecycle_tier" e))
      (check-equal "where the ledger required" (lg:establishment-requirement (length members) :tier1) (gethash "recorded_threshold" e)))
    (check-equal "cosignatures by the governing quorum's members" (fr:tier-cosignatures ans members) (gethash "member_cosignatures" e))
    ;; one party's cosignature under both parity forms is one cosignature (review 2026-12-23: a QuorumBegin
    ;; seating a member in both forms made one signature count twice toward a tier)
    (let* ((c (first (up:update-cosignatures ans)))
           (twin (up::copy-cosignature c))
           (two (up::copy-signed-update ans)))
      (setf (up:cosig-pubkey twin) (let ((k (copy-seq (up:cosig-pubkey c)))) (setf (aref k 0) (logxor 1 (aref k 0))) k)
            (up:update-cosignatures two) (cons twin (up:update-cosignatures ans)))
      (check-equal "a member's cosignature under both parity forms counts once" (fr:tier-cosignatures two members)
                   (fr:tier-cosignatures ans members)))
    (check-equal "so a judge accepts it as the answer" (and (fr:rotation-answer (list ans) anchor txid reserves ti) t) (gethash "answers" e))
    ;; The negative: C's operations re-signed with test keys (C's own update cannot lose a
    ;; cosignature and keep its operator signature, which commits to them).
    (let* ((syn (gethash "synthetic" v)) (se (gethash "expect" syn))
           (sd (lambda (k) (up:decode-update (hx (gethash (concatenate (quote string) k "_hex") syn)))))
           (sups (list (funcall sd "ledger_open") (funcall sd "governing_quorum_begin")))
           (sres (fr:spent-vault sups (gethash "governing_seq" e)))
           (smembers (mapcar #'up:x-only (rs:reserves-members sres)))
           (a3 (funcall sd "answer3")) (a2 (funcall sd "answer2")))
      (check "both synthetic answers carry a valid operator signature"
             (and (up:verify-operator-signature a3) (up:verify-operator-signature a2)))
      (check-equal "the synthetic floor is C's" (nth-value 1 (fr:answer-cosign-need sres ti)) (gethash "tier_floor_needed" se))
      (check-equal "with the 3 cosignatures the ledger required" (fr:tier-cosignatures a3 smembers) (gethash "answer3_member_cosignatures" se))
      (check-equal "it answers" (and (fr:rotation-answer (list a3) anchor txid sres ti) t) (gethash "answer3_answers" se))
      (check-equal "with 2" (fr:tier-cosignatures a2 smembers) (gethash "answer2_member_cosignatures" se))
      (check-equal "one cosignature below the recorded threshold, it answers nothing"
                   (and (fr:rotation-answer (list a2) anchor txid sres ti) t) (gethash "answer2_answers" se))
      ;; The operator adds the flipped twin of one member's cosignature to that answer and signs it again: three
      ;; entries, two parties.  Counted by the whole key, the one signature answered a spend challenge the tier
      ;; floor refuses (review 2026-12-23; fixed: one per x).
      (let* ((a2x (up:decode-update (up:encode-update a2)))
             (c (first (up:update-cosignatures a2x))) (twin (up::copy-cosignature c)))
        (setf (up:cosig-pubkey twin) (let ((k (copy-seq (up:cosig-pubkey c)))) (setf (aref k 0) (logxor 1 (aref k 0))) k)
              (up:update-cosignatures a2x) (cons twin (up:update-cosignatures a2x)))
        (up:sign-operator a2x (tk 9001))
        (check "the operator's answer with a cosignature's twin carries a valid operator signature" (up:verify-operator-signature a2x))
        (check-equal "and still counts 2 member cosignatures" (fr:tier-cosignatures a2x smembers) 2)
        (check-equal "so it answers nothing" (and (fr:rotation-answer (list a2x) anchor txid sres ti) t) nil)))
    (check "the rule is strict-lottery-v8's alone"
           (and (lg:ruleset-rule-p "strict-lottery-v8" :recorded-threshold-answer)
                (not (lg:ruleset-rule-p "grounded-arms-v7" :recorded-threshold-answer))))))

(with-gate ("rotation answer floor: a rotation planned at tier 0 and recorded past tier 1's opening")
  (flet ((setup (salt)
           (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (sent (list nil))
                  (a (nd:make-node :priv (tk (+ 11111111111111119000 salt)) :bus bus :height-fn hf
                                   :broadcast-fn (lambda (bytes) (push (btx:tx-txid (btx:parse-tx (cl-consensus.wire:make-reader bytes))) (car sent)) t)))
                  (b (nd:make-node :priv (tk (+ 22222222222222229000 salt)) :bus bus :height-fn hf))
                  (c (nd:make-node :priv (tk (+ 33333333333333339000 salt)) :bus bus :height-fn hf))
                  (d (nd:make-node :priv (tk (+ 44444444444444449000 salt)) :bus bus :height-fn hf))
                  (la (nd:open-ledger a :reserves-id (format nil "genesis:floor~a" salt) :reserves 15600000 :collateral 23400000)))
             (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
               (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 2000))
             (nd:begin-quorum a la :funding-txid (u:sha256 (hx (format nil "f1f00~a" salt))) :funding-vout 0 :amount-msats 15600000
                                   :collateral-msats 23400000 :expiry-blocks 100)
             (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 2000))
             (list a b c d la sent))))
    ;; Operator arm: the floor refuses to record it; nothing is signed or broadcast.
    (destructuring-bind (a b c d la sent) (setup 1)
      (declare (ignore b))
      (let* ((expiry (lg:ledger-quorum-expiry (nd:record-ledger la)))
             (open1 (+ expiry lg::+tier-1-offset+)) (seq0 nil))
        (let ((*height* (1- open1)))
          (nd:rotate-vault a la :timeout 5)
          (check-equal "planned at tier 0, just before tier 1 opens" (getf (getf (nd:pending-rotation a la) :plan) :tier-index) 0))
        (let ((*height* (+ open1 2)))
          (check-equal "recorded past the opening, the ledger asks for the minority" (lg:lifecycle-tier (nd:record-ledger la) *height*) :tier1)
          (setf (nd::node-adversary c) (list :refuse-cosign t) (nd::node-adversary d) (list :refuse-cosign t))
          (setf seq0 (lg:ledger-sequence (nd:record-ledger la)))
          (check-signals "a QuorumBegin below tier 0's floor is not recorded" nd:node-error (nd:begin-quorum a la))
          (check-equal "nothing was recorded" (lg:ledger-sequence (nd:record-ledger la)) seq0)
          (check "nothing was broadcast" (null (car sent)))
          (check "the rotation is still pending, unrecorded (the next pass re-plans)"
                 (let ((r (nd:pending-rotation a la))) (and r (null (getf r :qb-seq)))))
          (check-equal "re-planned now, it spends tier 1" (progn (nd:rotate-vault a la :timeout 5)
                                                                 (getf (getf (nd:pending-rotation a la) :plan) :tier-index))
                       1))))
    ;; Member arm: an operator that skips the floor records it; the members' rung gate refuses.
    (destructuring-bind (a b c d la sent) (setup 2)
      (let* ((expiry (lg:ledger-quorum-expiry (nd:record-ledger la)))
             (open1 (+ expiry lg::+tier-1-offset+)))
        (let ((*height* (1- open1))) (nd:rotate-vault a la :timeout 5))
        (let ((*height* (+ open1 2)))
          (setf (nd::node-adversary c) (list :refuse-cosign t) (nd::node-adversary d) (list :refuse-cosign t)
                (nd::node-adversary a) (list :skip-answer-floor t))
          (multiple-value-bind (u r rtxid) (nd:begin-quorum a la)
            (declare (ignore r))
            (check "the adversary records it at DEP-05's minority" (and u (eq (op:update-type u) :quorum-begin)))
            (check "no rung is signed past the members' gate" (null rtxid))
            (check "nothing was broadcast" (null (car sent)))
            (check "a member says why"
                   (some (lambda (m) (some (lambda (l) (search "no judge can answer" l)) (nd:node-log m))) (list b c d)))))))))


;;; Our ladder and another disputant's confiscation spend the same vault.  Once theirs is in a block
;;; none of our rungs can be, so "until a rung of ours confirms" never ends: every pass sent one for
;;; the chain to refuse.  Theirs is final only with the confirmations asked of a vault (6 / 3 / 1).
(with-gate ("confiscation ladder: not sent while another's confiscation is in a block, let go once that is settled")
  (let* ((seen (make-hash-table :test #'equalp)) (sent '())
         (n (nd:make-node :priv (tk 77777777777777777779) :bus (bus:make-mock-bus) :height-fn (lambda () 100)
                          :chain-fn (lambda (txid vout &optional m) (declare (ignore m)) (and (eql vout 0) (gethash txid seen)))
                          :broadcast-fn (lambda (b) (push b sent) t)))
         (deep (nd::acquisition-min-confs n)) (id (make-string 64 :initial-element #\a)) (key (cons (nd:node-pubkey n) id))
         (txs (loop for fee in '(0 300 900) collect (nd::unsigned-spend (list (list (u:sha256 (hx "a1")) 0)) (list (cons (- 40000 fee) (hx "5120aa"))) 0)))
         (ours (subseq txs 0 2)) (theirs (third txs)))
    (flet ((confs (tx c) (if c (setf (gethash (btx:tx-txid tx) seen) (list :value-sats 39100 :confirmations c)) (remhash (btx:tx-txid tx) seen)))
           (bump (landed) (setf sent '()) (let ((i (nd::bump-confiscation n id landed))) (list i (length sent))))
           (held () (and (gethash key nd::*confiscation-ladders*) t)))
      (unwind-protect
           (progn
             (setf (gethash key nd::*confiscation-ladders*) (list ours 100))
             (check "the network asks more than one confirmation of a vault here" (> deep 1))
             (check-equal "nothing on chain: our rung is sent" (bump nil) '(0 1))
             (confs theirs 0)
             (check-equal "theirs only in the mempool: ours is still sent" (bump theirs) '(0 1))
             (confs theirs 1)
             (check-equal "theirs in a block: nothing is sent" (bump theirs) '(nil 0))
             (check "and ours is kept" (held))
             (confs theirs nil)
             (check-equal "theirs reorganised out: ours is sent again" (bump nil) '(0 1))
             (confs (first ours) 1)
             (check-equal "our own rung in a block: nothing is sent" (bump (first ours)) '(nil 0))
             (check "and the ladder is kept" (held))
             (confs (first ours) nil) (confs theirs (1- deep)) (bump theirs)
             (check "theirs one short of settled: ours is kept" (held))
             (confs theirs deep)
             (check-equal "theirs settled: nothing is sent" (bump theirs) '(nil 0))
             (check "and ours is let go" (not (held))))
        (remhash key nd::*confiscation-ladders*)))))

(with-gate ("nodes: a confiscation rebuild that finds nothing is not repeated until the arms change")
  ;; regtest 1119-185830: cld364's spent-vault forks each spent 4-13 s rebuilding (every shape x
  ;; tier x armer subset) on a node's first passes.  A miss on a spent vault is final for the arms
  ;; it was built from, and is redone only when a new arm or arm manifest arrives.
  (let* ((n (nd:make-node :priv (tk 66666666666666666666) :bus (bus:make-mock-bus) :height-fn (lambda () 100)
                          :chain-fn (lambda (txid vout) (declare (ignore txid vout)) nil)))   ; every outpoint spent
         (id "cd34ef5600000000000000000000000000000000000000000000000000000000")
         (arms (list (list (tk 1) nil nil nil 90 7 1)))
         (rebuilds 0))
    (sb-int:encapsulate 'nd::rebuild-confiscation-on-chain 'count (lambda (f node id-hex) (declare (ignore f node id-hex)) (incf rebuilds) nil))
    (sb-int:encapsulate 'nd::disputed-reserves 'stub (lambda (f node rec) (declare (ignore f node rec)) (values nil (make-array 32 :initial-element 1) 0)))
    (sb-int:encapsulate 'nd::%all-arms 'stub (lambda (f node id-hex) (declare (ignore f node id-hex)) arms))
    (unwind-protect
         (progn
           (nd::confiscated-lottery n id) (nd::confiscated-lottery n id) (nd::confiscated-lottery n id)
           (check-equal "three passes over a spent vault that rebuilds to nothing: one rebuild" rebuilds 1)
           (push (list (tk 2) nil nil nil 95 9 1) arms)
           (nd::confiscated-lottery n id) (nd::confiscated-lottery n id)
           (check-equal "a new arm (a higher sequence): rebuilt once more" rebuilds 2)
           (push (list 1 (list :arms)) (gethash id (nd::node-arm-manifests n)))
           (nd::confiscated-lottery n id)
           (check-equal "a new arm manifest: rebuilt once more" rebuilds 3)
           (nd::confiscated-lottery n id)
           (check-equal "and then not again" rebuilds 3)
           (let ((other "ef56000000000000000000000000000000000000000000000000000000000000"))
             (nd::confiscated-lottery n other)
             (check-equal "the miss is per ledger" rebuilds 4)))
      (sb-int:unencapsulate 'nd::rebuild-confiscation-on-chain 'count)
      (sb-int:unencapsulate 'nd::disputed-reserves 'stub)
      (sb-int:unencapsulate 'nd::%all-arms 'stub))))

(with-gate ("nodes: a final rebuild miss survives a restart; one that is not final does not")
  ;; regtest n9b: cld364 restarted 9 times in 6 hours, and each restart sent every spent-vault
  ;; dispute (~20) through the whole rebuild again (~870 gettxouts apiece): one drive took 1161 s
  ;; and live disputes went undriven.  A FINAL miss (REBUILD-CONFISCATION-ON-CHAIN's second value)
  ;; is kept in rebuild-misses.sexp and holds while the stamp's core does.
  (let* ((dir (uiop:ensure-directory-pathname (scratch "cld-rebuild-miss-~a/" (scratch-id))))
         (priv 88888888888888888888)
         (mk (lambda () (nd:make-node :priv (tk priv) :bus (bus:make-mock-bus) :height-fn (lambda () 100) :data-dir dir
                                      :chain-fn (lambda (txid vout &optional mempool) (declare (ignore txid vout mempool)) nil))))
         (n (funcall mk))
         (final-id "ab12000000000000000000000000000000000000000000000000000000000000")
         (open-id "ab34000000000000000000000000000000000000000000000000000000000000")
         (arms (list (list (tk 1) nil nil nil 90 7 1)))
         (rebuilds '()))
    (sb-int:encapsulate 'nd::rebuild-confiscation-on-chain 'count
                        (lambda (f node id-hex) (declare (ignore f node)) (push id-hex rebuilds) (values nil (string= id-hex final-id))))
    (sb-int:encapsulate 'nd::disputed-reserves 'stub (lambda (f node rec) (declare (ignore f node rec)) (values nil (make-array 32 :initial-element 1) 0)))
    (sb-int:encapsulate 'nd::%all-arms 'stub (lambda (f node id-hex) (declare (ignore f node id-hex)) arms))
    (flet ((restart! ()
             (bt:with-lock-held (nd::*rebuild-misses-lock*)
               (dolist (id (list final-id open-id)) (remhash (cons (nd:node-pubkey n) id) nd::*rebuild-misses*)))
             (setf n (funcall mk))
             (nd::load-rebuild-misses n))
           (count-of (id) (count id rebuilds :test #'string=)))
      (unwind-protect
           (progn
             (dolist (id (list final-id open-id)) (nd::confiscated-lottery n id) (nd::confiscated-lottery n id))
             (check-equal "each rebuilt once" (list (count-of final-id) (count-of open-id)) '(1 1))
             (check "the final miss is on disk" (probe-file (merge-pathnames "rebuild-misses.sexp" dir)))
             (restart!)
             (dolist (id (list final-id open-id)) (nd::confiscated-lottery n id))
             (check-equal "after a restart the final miss is not rebuilt; the other is" (list (count-of final-id) (count-of open-id)) '(1 2))
             (push (list 2 (list :arms)) (gethash final-id (nd::node-arm-manifests n)))
             (nd::confiscated-lottery n final-id)
             (check-equal "a miss read back from disk does not hinge on manifests (held in memory only)" (count-of final-id) 1)
             (restart!)
             (push (list (tk 2) nil nil nil 95 9 1) arms)
             (nd::confiscated-lottery n final-id) (nd::confiscated-lottery n final-id)
             (check-equal "a new arm after a restart: rebuilt once more, then not" (count-of final-id) 2))
        (sb-int:unencapsulate 'nd::rebuild-confiscation-on-chain 'count)
        (sb-int:unencapsulate 'nd::disputed-reserves 'stub)
        (sb-int:unencapsulate 'nd::%all-arms 'stub)
        (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore)))))

(with-gate ("nodes: tables more than one thread writes are synchronized")
  ;; Unlocked concurrent PUTHASH is undefined in SBCL.  Drive slots, the expiry watch, the worker
  ;; lanes and control requests share these.
  (let ((n (nd:make-node :priv (tk 77777777777777777777) :bus (bus:make-mock-bus) :height-fn (lambda () 100))))
    (dolist (acc (list #'nd::node-pending #'nd::node-seen #'nd::node-reveals #'nd::node-invoices #'nd::node-dispute-notes
                       #'nd::node-ledgers #'nd::node-pledges #'nd::node-signed-confiscations #'nd::node-seen-confiscations
                       #'nd::node-known-confiscations #'nd::node-arm-manifests #'nd::node-rearms #'nd::node-confiscation-heights
                       #'nd::node-confiscation-height-probes))
      (check (format nil "~(~a~) is synchronized" (sb-kernel:%fun-name acc)) (sb-ext:hash-table-synchronized-p (funcall acc n))))
    (check "the rung caches are synchronized" (and (sb-ext:hash-table-synchronized-p nd::*confirmed-rungs*)
                                                   (sb-ext:hash-table-synchronized-p nd::*unconfirmed-rungs*)))))

;;; A rung with one confirmation is not final: a reorganisation can put another rung of the ladder
;;; (all spend the same vault) in its place, or none.  What is decided on a confirmation is decided
;;; again until the rung is as deep as a cosigner asks of a vault (DEP-03: 6 / 3 / 1).
(with-gate ("rotation rungs: one confirmation is asked of again, a settled one is kept (a reorganisation)")
  (let* ((seen (make-hash-table :test #'equalp)) (sent '())
         (n (nd:make-node :priv (tk 77777777777777777778) :bus (bus:make-mock-bus) :height-fn (lambda () 100)
                          :chain-fn (lambda (txid vout &optional m) (declare (ignore m)) (and (eql vout 0) (gethash txid seen)))
                          :tx-confs-fn (lambda (txid) (getf (gethash txid seen) :confirmations))
                          :broadcast-fn (lambda (b) (push b sent) t)))
         (deep (nd::acquisition-min-confs n))
         (txs (loop for fee in '(0 300) collect (nd::unsigned-spend (list (list (u:sha256 (hx "a0")) 0)) (list (cons (- 40000 fee) (hx "5120aa"))) 0)))
         (r0 (btx:tx-txid (first txs))) (r1 (btx:tx-txid (second txs)))
         (qb (list :type :quorum-begin :rotation-rungs (concatenate '(vector (unsigned-byte 8)) r0 r1)
                   :new-outpoint-txid r0 :new-outpoint-vout 0 :amount 30000000 :collateral-amount 10000000)))
    (flet ((chain (&rest txid-confs)
             (clrhash seen)
             (loop for (txid confs sats) on txid-confs by #'cdddr do (setf (gethash txid seen) (list :value-sats sats :confirmations confs))))
           (vault () (multiple-value-list (nd::vault-rung n qb))))
      (check "the network asks more than one confirmation of a vault here" (> deep 1))
      ;; which rung is the vault
      (clrhash nd::*vault-rungs*)
      (chain r1 1 39700)
      (check-bytes "rung 1 confirmed once: the vault" (first (vault)) r1)
      (chain r0 1 40000)
      (check-bytes "reorganised, rung 0 in its place: the vault is rung 0" (first (vault)) r0)
      (check-equal "at the recorded amount" (second (vault)) 40000)
      (chain r1 deep 39700)
      (check-bytes "rung 1 settled" (first (vault)) r1)
      (clrhash seen)
      (check-equal "and remembered once its vault is spent" (vault) (list r1 39700))
      (clrhash nd::*vault-rungs*)
      ;; a vault spent on before it was settled: the chain still says which rung confirmed
      (clrhash seen)
      (setf (nd::node-tx-fn n) (lambda (txid) (and (equalp txid r1) (values (second txs) 2))))
      (check-equal "rung 1 confirmed and its vault is spent: still the vault, at its own amount" (vault) (list r1 39700))
      (setf (nd::node-tx-fn n) nil)
      (check-bytes "(a chain view that cannot say: rung 0, as before)" (first (vault)) r0)
      (clrhash nd::*vault-rungs*)
      ;; the rungs we hold to send again
      (setf (gethash r0 (nd::node-inflight-rotations n)) (list :rungs (mapcar #'btx:serialize-tx txs) :qb-height 100))
      (chain r0 1 40000)
      (nd::drive-rotation-rebroadcast n)
      (check "a rung confirmed once: nothing is sent, and the rungs are kept" (and (null sent) (gethash r0 (nd::node-inflight-rotations n))))
      (clrhash seen)
      (nd::drive-rotation-rebroadcast n)
      (check "reorganised away: it is sent again" (and sent (equalp (btx:tx-txid (btx:parse-tx (cl-consensus.wire:make-reader (first sent)))) r0)))
      (chain r0 deep 40000)
      (nd::drive-rotation-rebroadcast n)
      (check "settled: the rungs are let go of" (null (gethash r0 (nd::node-inflight-rotations n))))
      ;; its vault spent on before it was settled: the transaction's own depth settles it
      (setf (gethash r0 (nd::node-inflight-rotations n)) (list :rungs (mapcar #'btx:serialize-tx txs) :qb-height 100) sent '())
      (clrhash seen)
      (let ((depth 1))
        (setf (nd::node-tx-confs-fn n) (lambda (txid) (and (equalp txid r0) depth)))
        (nd::drive-rotation-rebroadcast n)
        (check "a rung one block deep whose vault is spent: kept, nothing sent" (and (null sent) (gethash r0 (nd::node-inflight-rotations n))))
        (setf depth deep)
        (nd::drive-rotation-rebroadcast n)
        (check "settled, though its vault is spent: let go of" (null (gethash r0 (nd::node-inflight-rotations n)))))
      (setf (nd::node-tx-confs-fn n) (lambda (txid) (getf (gethash txid seen) :confirmations)))
      ;; whether a re-establishment's spend confirmed (DEP-05: a quorum_expired dispute ends on it)
      (remhash r1 nd::*confirmed-rungs*) (remhash r1 nd::*unconfirmed-rungs*)
      (chain r1 1 39700)
      (check "one confirmation: confirmed" (nd::rung-confirmed-p n r1))
      (clrhash seen)
      (check "reorganised away: not confirmed" (not (nd::rung-confirmed-p n r1)))
      (remhash r1 nd::*unconfirmed-rungs*)
      (chain r1 deep 39700)
      (check "settled: confirmed" (nd::rung-confirmed-p n r1))
      (clrhash seen)
      (check "and not asked of again" (nd::rung-confirmed-p n r1))
      (remhash r1 nd::*confirmed-rungs*))))

(with-gate ("nodes: a drive in flight past the stall limit says where it is, once")
  ;; regtest 1119-194245: cld364's drive slots were all busy for 12 minutes, finished no drive, and
  ;; nothing said what they were waiting on.  :drive-stats lists every drive in flight with its
  ;; step; one in flight over *DRIVE-STALL-SECONDS* logs its own thread's backtrace, once.
  (let* ((n (nd:make-node :priv (tk 88888888888888888888) :bus (bus:make-mock-bus) :height-fn (lambda () 100)))
         (fork (nd::make-record :id-hex "9a8b7c6d00000000000000000000000000000000000000000000000000000000"))
         (gate (bt:make-semaphore)) (nd::*drive-stall-seconds* 1)
         (th (bt:make-thread (lambda () (nd::drive-timed n fork (lambda () (nd::dstep :fork-lottery (bt:wait-on-semaphore gate :timeout 20)))))
                             :name "drive-dispute")))
    (sleep 0.3)
    (let ((in (nd::drive-inflight n)))
      (check-equal "the running drive is listed with its step" (mapcar (lambda (r) (list (first r) (third r) (fourth r))) in)
                   '(("9a8b7c6d" :fork-lottery "drive-dispute"))))
    (sleep 1.8)
    (nd::log-stalled-drives n) (sleep 0.5) (nd::log-stalled-drives n) (sleep 0.5)
    (let ((lines (remove-if-not (lambda (l) (search "drive in flight" l)) (nd:node-log n))))
      (check-equal "logged once" (length lines) 1)
      (check "with its step and its own backtrace (the wait it is in)"
             (and lines (search "in step FORK-LOTTERY" (first lines)) (search "WAIT-ON-SEMAPHORE" (string-upcase (first lines))))))
    (bt:signal-semaphore gate) (bt:join-thread th)
    (check "a finished drive is no longer listed" (null (nd::drive-inflight n)))))


(with-gate ("nodes: a watch pass is timed per step, and a long one says where it went")
  ;; regtest 1119-214607: cld364's once-a-minute watch pass took 7-15 minutes; its vault watch saw a
  ;; theft 407 s late, and a dispute waited a whole pass between drives.
  (let* ((n (nd:make-node :priv (tk 99999999999999999999) :bus (bus:make-mock-bus) :height-fn (lambda () 100)))
         (nd::*watch-log-ms* 0))
    (sb-int:encapsulate 'nd::drive-obligation-watch 'slow (lambda (f node) (sleep 0.25) (funcall f node)))
    (unwind-protect (progn (nd::watch-pass n) (nd::watch-pass n))
      (sb-int:unencapsulate 'nd::drive-obligation-watch 'slow))
    (let ((st (nd::watch-stats n)))
      (check-equal "two passes counted" (getf st :passes) 2)
      (check-equal "every step of the pass, in order (the vault watch has its own thread)" (mapcar #'car (getf st :last-steps))
                   '(:chain-fault :relays-gone :outbox :missed :manifests :parked-proofs :accusations :cosigned-gaps :dispute-expired :removals :seats :drive-disputes :drive-rearms :dereliction :migration-watch :obligation-watch :offer-watch :acquisition :rotation-rebroadcast))
      (check "the slow step is measured" (>= (cdr (assoc :obligation-watch (getf st :last-steps))) 240))
      (check-equal "totals add both passes" (cddr (assoc :obligation-watch (getf st :totals))) 2)
      (check "no step is shown running between passes" (null (getf st :current))))
    (let ((line (find-if (lambda (l) (search "watch pass took" l)) (nd:node-log n))))
      (check "a pass over the limit logs its breakdown, slowest step first"
             (and line (search "[obligation-watch 0." line))))))


(with-gate ("nodes: the vault watch runs on its own thread, while a watch pass is stuck in DRIVE-REARMS")
  ;; regtest 1120-063204 (40cb3c4): cld364's first watch pass after a restart spent 20 minutes in
  ;; DRIVE-REARMS before the vault watch's turn, and a theft went unreported for the 300 s it had.
  (let* ((n (nd:make-node :priv (tk 88888888888888888888) :bus (bus:make-mock-bus) :height-fn (lambda () 100)))
         (gate (bt:make-semaphore)) (vaults 0))
    (sb-int:encapsulate 'nd::drive-rearms 'stuck (lambda (f node) (bt:wait-on-semaphore gate) (funcall f node)))
    (sb-int:encapsulate 'nd::drive-vault-watch 'count (lambda (f node) (incf vaults) (funcall f node)))
    (multiple-value-bind (expiry vault) (nd:start-expiry-watch n :interval 0.05 :vault-interval 0.05)
      (unwind-protect
           (progn
             (loop repeat 200 until (>= vaults 3) do (sleep 0.05))
             (let ((w (nd::watch-stats n)))
               (check "a watch pass is stuck in DRIVE-REARMS" (eq (first (getf w :current)) :drive-rearms))
               (check-equal "and no watch pass has completed" (getf w :passes) nil))
             (check "the vault watch ran meanwhile, more than once" (>= vaults 3))
             (check "and its own stats count it" (>= (getf (nd::vault-watch-stats n) :passes) 3)))
        (bt:destroy-thread vault) (bt:destroy-thread expiry)
        (bt:signal-semaphore gate :count 10)
        (sb-int:unencapsulate 'nd::drive-rearms 'stuck)
        (sb-int:unencapsulate 'nd::drive-vault-watch 'count)))))


(with-gate ("nodes: a re-arm round's lottery output is followed incrementally, reorg-safe, and concluded once a claim is deep")
  ;; regtest 1120-055242: FOLLOW-REARM-SPEND rescanned from the round's lottery height to the tip on
  ;; every watch pass for every fork whose output a claim had spent (cld364: 867,503 blocks a pass;
  ;; one pass spent 1112 s and more in DRIVE-REARMS, and its vault watch never ran).
  (let* ((tip 150) (hashes (make-hash-table)) (spends '()) (scanned 0)
         (hash-of (lambda (h) (or (gethash h hashes) (setf (gethash h hashes) (u:sha256 (coerce (list (mod h 256) (floor h 256) 1) '(vector (unsigned-byte 8))))))))
         (lot-tx (btx:finalize-tx (btx:make-tx :version 2 :locktime 0 :segwit-p nil
                              :inputs (list (btx:make-txin :prev-hash (make-array 32 :element-type '(unsigned-byte 8) :initial-element 7) :prev-index 0 :script (u:octets) :sequence #xfffffffd))
                              :outputs (list (btx:make-txout :value 5000 :script (u:hex->bytes "5120aa00000000000000000000000000000000000000000000000000000000000000"))))))
         (claim (btx:finalize-tx (btx:make-tx :version 2 :locktime 0 :segwit-p nil
                             :inputs (list (btx:make-txin :prev-hash (btx:tx-txid lot-tx) :prev-index 0 :script (u:octets) :sequence #xfffffffd))
                             :outputs (list (btx:make-txout :value 3000 :script (u:hex->bytes "5120bb00000000000000000000000000000000000000000000000000000000000000"))
                                            (btx:make-txout :value 1000 :script (u:hex->bytes "5120cc00000000000000000000000000000000000000000000000000000000000000"))))))
         (n (nd:make-node :priv (tk 12121212121212121212) :bus (bus:make-mock-bus) :height-fn (lambda () tip)
                          :block-hash-fn (lambda (h) (funcall hash-of h))
                          :spender-fn (lambda (from to outpoints)
                                        (declare (ignore outpoints))
                                        (incf scanned (max 0 (1+ (- to from))))
                                        (loop for (h . tx) in spends when (<= from h to)
                                              collect (list :txid (btx:tx-txid lot-tx) :vout 0 :tx (u:bytes->hex (btx:serialize-tx tx)) :height h)))))
         (r (list :round 1 :tx lot-tx :height 100 :lottery :a-lottery))
         (pass (lambda (id) (setf scanned 0)
                 ;; A re-arm-shaped spend goes on to derive the next round, which needs a real
                 ;; LOTTERY; the follow state is recorded before that, and is what is checked here.
                 (ignore-errors (nd::follow-rearm-spend n id r)) scanned))
         (a "a1a1a1a1000000000000000000000000000000000000000000000000000000000") (b "b2b2b2b2000000000000000000000000000000000000000000000000000000000"))
    (check-equal "the first pass scans from the lottery height to the tip" (funcall pass a) 51)
    (check-equal "the next pass, same tip: nothing" (funcall pass a) 0)
    (setf tip 152)
    (check-equal "two new blocks: two blocks" (funcall pass a) 2)
    (push (cons 153 claim) spends) (setf tip 153)
    (funcall pass a)
    (setf tip 154)
    (check-equal "a claim one confirmation deep: scanned again from its own height" (funcall pass a) 2)
    (setf tip 155)
    (funcall pass a)
    (setf tip 170)
    (check-equal "three confirmations deep: concluded, never scanned again" (funcall pass a) 0)
    ;; A reorganisation removes the claim before it is deep.
    (setf spends '() tip 150 (gethash 153 hashes) nil)
    (funcall pass b) (push (cons 151 claim) spends) (setf tip 152) (funcall pass b)
    (setf spends '()) (remhash 151 hashes) (remhash 152 hashes) (setf tip 153)
    (funcall pass b)
    (check "the reorganised-out claim is forgotten, not concluded" (not (getf (gethash (nd::rearm-follow-key n b 1 lot-tx) nd::*rearm-follow*) :concluded)))
    (check-equal "and the next pass rescans from the lottery height" (funcall pass b) 54)
    ;; A reorganisation under what was scanned (the block at scanned-to changes): from the lottery height.
    (setf tip 160) (funcall pass b) (setf (gethash 160 hashes) (u:sha256 (coerce '(9 9 9) '(vector (unsigned-byte 8)))))
    (check-equal "the block at scanned-to changed: rescanned from the lottery height" (funcall pass b) 61)
    ;; A re-arm-shaped spend (one in, one out) is never concluded here: the next round may not be
    ;; registrable yet (its arms or manifest still arriving), so it is followed again, from its height.
    (let ((c "c3c3c3c3000000000000000000000000000000000000000000000000000000000")
          (rearm (btx:finalize-tx (btx:make-tx :version 2 :locktime 0 :segwit-p nil
                                               :inputs (list (btx:make-txin :prev-hash (btx:tx-txid lot-tx) :prev-index 0 :script (u:octets) :sequence #xfffffffd))
                                               :outputs (list (btx:make-txout :value 4000 :script (u:hex->bytes "5120dd00000000000000000000000000000000000000000000000000000000000000")))))))
      (setf spends (list (cons 161 rearm)) tip 170)
      (funcall pass c)
      (check "a deep re-arm spend whose next round did not register is not concluded"
             (not (getf (gethash (nd::rearm-follow-key n c 1 lot-tx) nd::*rearm-follow*) :concluded)))
      (check-equal "and is scanned again from its own height" (funcall pass c) 10))))


(with-gate ("nodes: the re-arm follow state survives a restart, and a stale one falls back to a full scan")
  ;; regtest 1120-063204 (40cb3c4): with the follow state in memory only, cld364's first watch pass
  ;; after a restart was back in DRIVE-REARMS for 462 s and more, rescanning every claimed fork.
  (let* ((dir (uiop:ensure-directory-pathname (scratch "cld-follow-~a/" (scratch-id))))
         (tip 150) (hashes (make-hash-table)) (spends '()) (scanned 0)
         (hash-of (lambda (h) (or (gethash h hashes) (setf (gethash h hashes) (u:sha256 (coerce (list (mod h 256) (floor h 256) 2) '(vector (unsigned-byte 8))))))))
         (lot-tx (btx:finalize-tx (btx:make-tx :version 2 :locktime 0 :segwit-p nil
                              :inputs (list (btx:make-txin :prev-hash (make-array 32 :element-type '(unsigned-byte 8) :initial-element 9) :prev-index 0 :script (u:octets) :sequence #xfffffffd))
                              :outputs (list (btx:make-txout :value 5000 :script (u:hex->bytes "5120ee00000000000000000000000000000000000000000000000000000000000000"))))))
         (claim (btx:finalize-tx (btx:make-tx :version 2 :locktime 0 :segwit-p nil
                             :inputs (list (btx:make-txin :prev-hash (btx:tx-txid lot-tx) :prev-index 0 :script (u:octets) :sequence #xfffffffd))
                             :outputs (list (btx:make-txout :value 3000 :script (u:hex->bytes "5120bb00000000000000000000000000000000000000000000000000000000000000"))
                                            (btx:make-txout :value 1000 :script (u:hex->bytes "5120cc00000000000000000000000000000000000000000000000000000000000000"))))))
         (mk (lambda () (nd:make-node :priv (tk 13131313131313131313) :bus (bus:make-mock-bus) :height-fn (lambda () tip) :data-dir dir
                                     :block-hash-fn (lambda (h) (funcall hash-of h))
                                     :spender-fn (lambda (from to outpoints)
                                                   (declare (ignore outpoints))
                                                   (incf scanned (max 0 (1+ (- to from))))
                                                   (loop for (h . tx) in spends when (<= from h to)
                                                         collect (list :txid (btx:tx-txid lot-tx) :vout 0 :tx (u:bytes->hex (btx:serialize-tx tx)) :height h))))))
         (n (funcall mk))
         (r (list :round 1 :tx lot-tx :height 100 :lottery :a-lottery))
         (forget (lambda (node) (loop for k in (loop for k being the hash-keys of nd::*rearm-follow* collect k)
                                      when (equalp (first k) (nd:node-pubkey node)) do (remhash k nd::*rearm-follow*))))
         (pass (lambda (node id) (setf scanned 0) (ignore-errors (nd::follow-rearm-spend node id r)) scanned))
         (a "a4a4a4a4000000000000000000000000000000000000000000000000000000000")
         (b "b5b5b5b5000000000000000000000000000000000000000000000000000000000"))
    (unwind-protect
         (progn
           (funcall pass n a) (funcall pass n b)
           (push (cons 155 claim) spends)
           (setf tip 160) (funcall pass n a)
           (check "fork A's claim is concluded" (getf (gethash (nd::rearm-follow-key n a 1 lot-tx) nd::*rearm-follow*) :concluded))
           (setf spends '())
           (funcall pass n b)
           (check "the state is on disk" (probe-file (merge-pathnames "rearm-follow.sexp" dir)))
           ;; A restart: the in-memory state is gone; a fresh node reloads it from its data dir.
           (funcall forget n)
           (let ((n2 (funcall mk)))
             (nd::load-rearm-follow n2)
             (check-equal "after a restart, an open round resumes where it stopped" (funcall pass n2 b) 0)
             (setf tip 163)
             (check-equal "a concluded round is not scanned at all, three blocks later" (funcall pass n2 a) 0)
             (check-equal "and the open one scans just the three new blocks" (funcall pass n2 b) 3)
             ;; A reorganisation while it was down: the block at scanned-to is not the one recorded.
             (funcall forget n2)
             (setf (gethash 163 hashes) (u:sha256 (coerce '(7 7 7) '(vector (unsigned-byte 8)))))
             (let ((n3 (funcall mk)))
               (nd::load-rearm-follow n3)
               (check-equal "a stale scanned-to (its block replaced) rescans from the lottery height" (funcall pass n3 b) 64))))
      (funcall forget n)
      (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore))))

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
(defmethod bus:bus-fetch :before ((b slow-relay) filter) (declare (ignore filter)) (sleep 2))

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
             (settle (lambda (n) (loop repeat 1200 until (zerop (hash-table-count (nd::node-proof-catch-ups n)))
                                       do (sleep 0.05))
                       ;; Stuck for a minute once in a full suite (1217-m18) and not in repeats:
                       ;; say where, so that the next time is not a guess.
                       (loop for th being the hash-values of (nd::node-proof-catch-ups n)
                             do (format t "~&    stuck: ~a~%" th)
                                (when (bt:thread-alive-p th)
                                  (sb-thread:interrupt-thread th (lambda () (sb-debug:print-backtrace :count 40 :stream *standard-output*) (finish-output)))
                                  (sleep 2)))
                       (zerop (hash-table-count (nd::node-proof-catch-ups n)))))
             (logged (lambda (n what) (some (lambda (l) (search what l)) (nd::node-log n)))))
        (check "the fault is behind our replica's tip" (< qb-seq (1- (up:update-seq bad))))
        (check-equal "the proof needs the update before its fault" (fr:proof-history-needs proof)
                     (list (cons id tip)))
        (check "on a caught-up replica the proof verifies" (fr:verify-proof proof :history history))
        ;; A catch-up that ends before its starter has stored the thread leaves nothing behind.
        (let ((n (funcall behind (bus:make-mock-bus))))
          (sb-int:encapsulate 'bt:make-thread 'late
                              (lambda (f fn &rest r) (prog1 (apply f fn r) (sleep 1/2))))
          (unwind-protect (nd::kick-proof-catch-up n id tip)
            (sb-int:unencapsulate 'bt:make-thread 'late))
          (loop repeat 40 until (zerop (hash-table-count (nd::node-proof-catch-ups n))) do (sleep 0.05))
          (check "a catch-up that ends at once is not kept as running" (zerop (hash-table-count (nd::node-proof-catch-ups n)))))
        ;; A catch-up may end before the call that started it returns: it leaves no entry behind.
        (let ((n (nd:make-node :priv (tk 44444444444444444483) :bus (bus:make-mock-bus) :height-fn hf)))
          (dotimes (i 2000) (nd::kick-proof-catch-up n (format nil "~64,'0x" i) 1))
          (check "2000 catch-ups with nothing to do leave no entry" (funcall settle n)))
        ;; Behind, with no relay to catch up from: parked, not refused.
        (let ((n (funcall behind (bus:make-mock-bus))))
          (nd::handle-operator-fraud n proof)
          (check "behind: the catch-up ends" (funcall settle n))
          (check "behind: no dispute yet" (null (nd:find-fork n id (nd:node-pubkey n))))
          (check-equal "behind: the proof is parked" (funcall parked n) 1)
          (check "behind: it is not refused" (not (funcall logged n "fraud proof rejected")))
          (check "behind: the log says why" (funcall logged n "not judgeable yet"))
          (nd::handle-operator-fraud n proof) (funcall settle n)
          (check-equal "the same proof again parks nothing new" (funcall parked n) 1)
          (check-equal "no progress: nothing to judge" (nd::rejudge-parked-proofs n) 0)
          (funcall catch-up n)
          (check-equal "caught up: the watch judges it again" (nd::rejudge-parked-proofs n) 1)
          (check "caught up: we dispute" (and (nd:find-fork n id (nd:node-pubkey n)) t))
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
                 (loop repeat 200 until (plusp fetches) do (sleep 0.05))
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
          (check "behind with a slow relay: the catch-up ends" (funcall settle n))
          (check "behind with a relay: caught up and disputed, no watch pass needed" (and (nd:find-fork n id (nd:node-pubkey n)) t))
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


(with-gate ("nodes: h_L is the block the output confirmed in, never our cached tip minus a confirmation count")
  ;; regtest n9b: cld364 noted confiscation c34cac2e at 65989; it confirmed in 65991.  The cached
  ;; tip and a fresh confirmation count were mixed and the first value memoized, so cl's re-arm
  ;; windows ran two blocks early and the reference refused cl's re-arm spend for 30 minutes.
  (let* ((best (make-array 32 :element-type '(unsigned-byte 8) :initial-element 7))
         (blocks (list (cons best 65993)))
         (n (nd:make-node :priv (tk 99999999999999999999) :bus (bus:make-mock-bus)
                          :height-fn (lambda () 65991)   ; cached, two blocks behind the chain view
                          :height-of-block (lambda (h) (cdr (assoc h blocks :test #'equalp))))))
    (check-equal "the chain view's own tip names the block" (nd::output-block-height n (list :confirmations 3 :bestblock best)) 65991)
    (check-equal "an unconfirmed output has none" (nd::output-block-height n (list :confirmations 0 :bestblock best)) nil)
    (check-equal "a tip the chain cannot name: no height, not a guess"
                 (nd::output-block-height n (list :confirmations 3 :bestblock (make-array 32 :element-type '(unsigned-byte 8) :initial-element 9))) nil)
    (check-equal "a chain view that names no tip (the offline suite's) counts from ours" (nd::output-block-height n (list :confirmations 3)) 65989)
    (let ((id "c34cac2e00000000000000000000000000000000000000000000000000000000"))
      (nd::note-confiscation-height n id (list :confirmations 3 :bestblock (make-array 32 :element-type '(unsigned-byte 8) :initial-element 9)))
      (check-equal "nothing is memoized from an answer that names no block" (gethash id (nd::node-confiscation-heights n)) nil)
      (nd::note-confiscation-height n id (list :confirmations 3 :bestblock best))
      (check-equal "h_L noted from the chain view" (gethash id (nd::node-confiscation-heights n)) 65991)))
  ;; A height recorded before the fix is read again from its block on load; a later round's window,
  ;; the one its lottery was built from, is kept.
  (let* ((mk (lambda (b) (btx:parse-tx (cl-consensus.wire:make-reader (btx:serialize-tx (btx:make-tx :version 2 :locktime 0
                                      :inputs (list (btx:make-txin :prev-hash (make-array 32 :element-type '(unsigned-byte 8) :initial-element b)
                                                                   :prev-index 0 :script (make-array 0 :element-type '(unsigned-byte 8)) :sequence #xfffffffd))
                                      :outputs (list (btx:make-txout :value 1000 :script (make-array 1 :element-type '(unsigned-byte 8) :initial-element 81)))
                                      :witnesses (list nil)) :witness nil)))))   ; parsed: TX-TXID is computed by the parser
         (tx1 (funcall mk 1)) (tx2 (funcall mk 2))
         (t1 (copy-seq (btx:tx-txid tx1))) (t2 (copy-seq (btx:tx-txid tx2)))
         (n (nd:make-node :priv (tk 99999999999999999998) :bus (bus:make-mock-bus) :height-fn (lambda () 70000)
                          :tx-height-fn (lambda (txid) (cond ((equalp txid t1) 65991) ((equalp txid t2) 66509)))))
         (id "478b99cd00000000000000000000000000000000000000000000000000000000"))
    (setf (gethash id (nd::node-rearms n))
          (list (list :round 2 :tx tx2 :height 66509 :opens 66062 :closes 66068)
                (list :round 1 :tx tx1 :height 65989 :opens nil :closes nil)))
    (check-equal "one recorded height corrected" (nd::correct-rearm-heights n :log-fn (lambda (&rest a) (declare (ignore a)))) 1)
    (check-equal "round 1 now names its block; round 2 and its window are as recorded"
                 (mapcar (lambda (r) (list (getf r :round) (getf r :height) (getf r :opens) (getf r :closes))) (nd::rearm-rounds n id))
                 '((2 66509 66062 66068) (1 65991 nil nil)))))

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

(with-gate ("offer watch: a block is one getblockhash and one getblock, an unread block is never an empty one")
  (let* ((dir (uiop:ensure-directory-pathname (scratch "cld-block-test-~a" (scratch-id))))
         (script (merge-pathnames "fake-cli.sh" dir))
         (hash (make-string 64 :initial-element #\b)) (prev (make-string 64 :initial-element #\a))
         (txid "cc00000000000000000000000000000000000000000000000000000000000001"))
    (ensure-directories-exist dir)
    (with-open-file (o script :direction :output :if-exists :supersede)
      (format o "#!/bin/sh~%echo \"$3\" >> '~acalls'~%case \"$3 $4\" in~%" (namestring dir))
      (format o "'getblockhash 7') echo ~a;;~%" hash)
      (format o "'getblockhash 9') echo ~a;;~%" prev)
      (format o "'getblockhash 8') printf 'error code: -8~~nerror message:~~nBlock height out of range~~n' >&2; exit 1;;~%")
      (format o "'getblock ~a') printf '%s\\n' '{\"hash\":\"~a\",\"previousblockhash\":\"~a\",\"tx\":[{\"txid\":\"~a\",\"vout\":[{\"value\":0.00012345,\"n\":0,\"scriptPubKey\":{\"hex\":\"0014aabb\"}},{\"value\":1.5,\"n\":1,\"scriptPubKey\":{\"hex\":\"51\"}}]}]}';;~%"
              hash hash prev txid)
      (format o "*) echo 'error: timeout' >&2; exit 1;;~%esac~%"))
    (unwind-protect
         (let ((read (cl-deposits.daemon:bitcoin-cli-block-outputs-fn (format nil "sh ~a -regtest -rpcport=1" (namestring script)))))
           (multiple-value-bind (h p outs) (funcall read 7)
             (check-equal "the block's hash and its parent's, internal byte order"
                          (list (u:txid-hex h) (u:txid-hex p)) (list hash prev))
             (check-equal "every output: txid, index, sats, script"
                          (loop for (txid vout sats spk) in outs collect (list (u:txid-hex txid) vout sats (u:bytes->hex spk)))
                          (list (list txid 0 12345 "0014aabb") (list txid 1 150000000 "51"))))
           (check-equal "two calls for the block"
                        (with-open-file (in (merge-pathnames "calls" dir)) (loop for l = (read-line in nil) while l collect l))
                        '("getblockhash" "getblock"))
           (check-equal "above the tip there is no block" (funcall read 8) nil)
           (check-signals "a block that was not read signals" error (funcall read 9))
           (check-signals "and so does a bitcoind that does not answer" error (funcall read 10)))
      (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore))))

(with-gate ("collateral wallet: an unknown coin set keeps the dispute's reservation")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (unknown nil)
         (utxos (list (list :txid (u:sha256 (hx "c01")) :vout 0 :sats 7000 :confirmations 3)))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf
                          :utxos-fn (lambda (addr)
                                      (if unknown
                                          (error 'cl-deposits.daemon::utxo-scan-unavailable :address addr :reason "the scan slot is busy" :seconds 0)
                                          utxos))))
         (c (nd:make-node :priv (tk 33333333333333333333) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:scanbusy" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00de")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (dw (nd:wallet-open-deposit w id)))
      (nd:credit-onchain a la dw 1000000 :txid (u:sha256 (hx "c0ffeee"))))
    (let ((p (nd:pledge-collateral b id)))
      (check-equal "pledged the one coin" (third p) 7000)
      (setf unknown t)
      (check-signals "the coin set unknown: the pledge lookup signals, it does not answer \"none\""
                     cl-deposits.daemon::utxo-scan-unavailable (nd:pledge-collateral b id))
      (check-equal "and the reservation stands" (gethash (nd:outpoint-key (first p) (second p)) (nd:node-pledges b)) id)
      (setf unknown nil)
      (check-equal "the scan back: the same pledge" (nd:pledge-collateral b id) p))))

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
    (let* ((good (nd::record-update-at la n)) (bad (%impostors a good)))
      (check "the impostors link to d's tip"
             (every (lambda (u) (nd::chains-on-p rd u)) bad))
      (%relay-put d (append bad (list good)))
      (nd::catch-up d rd)
      (check-equal "catch-up passes them over and reaches the operator's tip" (lg:ledger-sequence (nd:record-ledger rd)) (1+ n))
      (check-bytes "on the genuine N" (up:chain-hash (nd::record-update-at rd n)) (up:chain-hash good))
      (check "no one is accused" (null (gethash id (nd::node-refused d))))))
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

;;; update_acceptance.json (shared with deposits-rust, whose verified_inbound_tests.rs writes it, and
;;; the spec): an update as it arrives from the relay, at a replica holding the chain before it.
(with-gate ("verified inbound: the shared update_acceptance vector")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "update_acceptance.json")))) (n 0))
    (flet ((updates (hexes) (map 'list (lambda (h) (up:decode-update (hx h))) hexes)))
      (loop for c across (gethash "cases" v)
            for chain = (updates (gethash (gethash "after" c) (gethash "chains" v)))
            for u = (up:decode-update (hx (gethash "update" c)))
            for id = (u:bytes->hex (up:update-ledger-id u))
            do (incf n)
               (let* ((d (nd:make-node :priv (tk 77777777777777777777) :bus (bus:make-mock-bus) :height-fn (lambda () 100000)))
                      (rec (nd::make-record :id-hex id :ledger (lg:make-ledger))))
                 (setf (gethash id (nd:node-ledgers d)) rec)
                 (let ((nd::*replaying* t)) (dolist (x chain) (nd::accept-update d rec x)))
                 (ignore-errors (nd::handle-update d (w:update-event (nd::node-keypair d) u)))
                 (check-equal (format nil "update_acceptance: ~a" (gethash "name" c))
                              (or (= (lg:ledger-sequence (nd:record-ledger rec)) (up:update-seq u))
                                  ;; a member's dispute opens a fork beside the base
                                  (and (nd::find-fork d id (up:update-operator-id u)) t))
                              (and (gethash "accepted" c) t))))
      (check-equal "update_acceptance: every case read" n 17))))

;;; verified_chain.json (shared with deposits-rust, whose wallet_verify_tests.rs writes it, and the
;;; spec): what a reader with no replica makes of everything a relay returns under a ledger's tag.
(with-gate ("wallet reads: the shared verified_chain vector")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "verified_chain.json")))) (n 0))
    (loop for c across (gethash "cases" v)
          for updates = (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c))
          do (incf n)
             (multiple-value-bind (ledger chain) (nd::verified-ledger updates (gethash "ledger_id" c))
               (check-equal (format nil "verified_chain: ~a" (gethash "name" c))
                            (list (and ledger t)
                                  (and ledger (u:bytes->hex (lg:ledger-operator-key ledger)))
                                  (mapcar (lambda (u) (u:bytes->hex (up:chain-hash u))) chain))
                            (list (and (gethash "verified" c) t)
                                  (gethash "operator" c)
                                  (coerce (gethash "chain" c #()) 'list)))))
    (check-equal "verified_chain: every case read" n 15)))

;;; named_form.json (shared with deposits-rust, which writes it): a member, or the operator, names members' keys
;;; in their other parity form on updates nobody cosigned.  Every case reads as the ledger alone (DEP-02 "Keys are
;;; compared by x"; review 2026-12-23: one member's word cut every reader off at the first cosigned update).
(with-gate ("the form a member names decides nothing: the shared named_form vector")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "named_form.json")))) (n 0))
    (loop for c across (gethash "cases" v)
          for updates = (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c))
          do (incf n)
             (multiple-value-bind (ledger chain) (nd::verified-ledger updates (gethash "ledger_id" c))
               (check-equal (format nil "named_form: ~a" (gethash "name" c))
                            (list (and ledger t) (and ledger (u:bytes->hex (lg:ledger-operator-key ledger)))
                                  (mapcar (lambda (u) (u:bytes->hex (up:chain-hash u))) chain))
                            (list (and (gethash "verified" c) t) (gethash "operator" c) (coerce (gethash "chain" c #()) 'list)))))
    (check-equal "named_form: every case read" n 22)))

;;; cosigner_twice.json (shared with deposits-rust, which writes it): one party's cosignature under both forms of its key.
(with-gate ("each cosigner once, by x: the shared cosigner_twice vector")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "cosigner_twice.json")))) (n 0))
    (loop for c across (gethash "cases" v)
          for updates = (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c))
          do (incf n)
             (check-equal (format nil "cosigner_twice: ~a" (gethash "name" c))
                          (list (and (up:authentic-p (car (last updates))) t)
                                (length (nth-value 1 (nd::verified-ledger updates (gethash "ledger_id" c)))))
                          (list (and (gethash "authentic" c) t) (gethash "held" c))))
    (check-equal "cosigner_twice: every case read" n 6)))

;;; The same cases off a relay: what a wallet with no replica takes, and from whom.
(with-gate ("wallet reads: a forged lock is no lock, only the operator answers, an unverified ledger moves nothing")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "verified_chain.json"))))
         (pub (w:nostr-keypair (tk 4242424242424242)))
         (operator (w:nostr-keypair (make-array 32 :element-type '(unsigned-byte 8) :initial-element 1))) ; the vector's
         (stranger (w:nostr-keypair (tk 6666666666666666))))
    (labels ((case-of (name) (find name (gethash "cases" v) :key (lambda (c) (gethash "name" c)) :test #'string=))
             (updates (c) (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c)))
             (relay (c) (let ((bus (bus:make-mock-bus)))
                          (dolist (u (updates c) bus) (bus:bus-publish bus (w:update-event pub u))))))
      (let* ((forged (case-of "beside it: a stranger's lock, the operator's alone, and one with a bad signature"))
             (cosigned (case-of "the lock a majority cosigned, among the forged ones"))
             (id (gethash "ledger_id" forged))
             (lock (find :transfer-lock (mapcar (lambda (u) (op:decode-operation (up:update-message u))) (updates forged))
                         :key #'op:operation-type))
             (hash (hx (subseq (op:field lock :completion-script) 7 71))) (us (op:field lock :destination-deposit-id)))
        ;; three TransferLocks to us behind our hash sit under the ledger's tag, none on its chain
        (let ((wal (nd:make-wallet :priv (tk 5151515151515151) :bus (relay forged))))
          (check "the ledger verifies" (nd:wallet-ledger wal id))
          (check "a forged lock is no lock to reveal against" (null (nd:wallet-verified-lock wal id hash us)))
          ;; DEP-10: a funding address is taken only from an offer a seated member cosigned
          (let ((member (tk #x0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b))
                (op33 (lg:ledger-operator-key (nd:wallet-ledger wal id))))
            (labels ((offer (by signed shown &key (operator op33) (key (tk #x0101010101010101010101010101010101010101010101010101010101010101)) (min 1) (max 5000) (deadline 400000000)
                                                  (shown-max max) (deposit (op:deposit-id (nd::wallet-descriptor wal id))))
                       ;; KEY the operator's (the vector's); SIGNED the address both signed, SHOWN the one the answer gives
                       (let* ((offer-id (make-array 32 :element-type '(unsigned-byte 8) :initial-element 5))
                              (mh (make-array 32 :element-type '(unsigned-byte 8) :initial-element 6))
                              (terms (lg:offer-digest id offer-id deposit signed deadline min max))
                              (sig (if key (secp:schnorr-sign key terms (nd::random-aux)) (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0))))
                         (apply #'w:json-object "offer_id" (u:bytes->hex offer-id) "operator_id" (u:bytes->hex operator) "deposit_id" (u:bytes->hex deposit)
                                "funding_address" shown "deadline_block" deadline "min_sats" min "max_sats" shown-max
                                "cosigner_pubkey" (u:bytes->hex (up:compressed-pubkey by)) "cosigner_ledger_hash" (u:bytes->hex mh)
                                "cosign_signature" (u:bytes->hex (secp:schnorr-sign by (if key (lg:signed-offer-cosign-digest terms op33 sig mh)
                                                                                           (lg:offer-cosign-digest id offer-id deposit op33 signed deadline mh))
                                                                                    (nd::random-aux)))
                                (and key (list "operator_signature" (u:bytes->hex sig))))))
                     (refused (why label offer)
                       (check (format nil "~a" label)
                              (handler-case (progn (nd::wallet-check-offer wal id offer :min-sats 1 :max-sats 5000) nil)
                                (nd:node-error (e) (search why (princ-to-string e)))))))
              (check "an offer its operator signed and a member cosigned is taken"
                     (eq t (nd::wallet-check-offer wal id (offer member "bcrt1qfund" "bcrt1qfund") :min-sats 1 :max-sats 5000)))
              (refused "operator's signature" "not with the address swapped after they signed" (offer member "bcrt1qfund" "bcrt1qthief"))
              (refused "operator_signature" "nor one the operator did not sign, its member's cosignature good" (offer member "bcrt1qfund" "bcrt1qfund" :key nil))
              (refused "operator's signature" "nor one signed by another key, the one that answers for the operator included"
                       (offer member "bcrt1qfund" "bcrt1qfund" :key (tk 6666666666666666)))
              (refused "operator's signature" "nor with its maximum raised after it was signed" (offer member "bcrt1qfund" "bcrt1qfund" :max 10 :shown-max 5000))
              (refused "not what was asked" "nor one that credits less than was asked" (offer member "bcrt1qfund" "bcrt1qfund" :max 4999))
              (refused "not what was asked" "nor one that credits nothing as small as was asked" (offer member "bcrt1qfund" "bcrt1qfund" :min 2))
              (refused "deadline" "nor one whose deadline has passed" (offer member "bcrt1qfund" "bcrt1qfund" :deadline 1))
              (refused "another deposit" "nor one for another deposit" (offer member "bcrt1qfund" "bcrt1qfund" :deposit (make-array 16 :element-type '(unsigned-byte 8) :initial-element 9)))
              (refused "not in the ledger's quorum" "nor one a stranger cosigned" (offer (tk 6666666666666666) "bcrt1qthief" "bcrt1qthief"))
              (refused "does not name" "nor one that names another operator" (offer member "bcrt1qfund" "bcrt1qfund" :operator (up:compressed-pubkey (tk 6666666666666666))))
              (refused "no cosignature" "nor one with no cosignature"
                       (let ((o (offer member "bcrt1qfund" "bcrt1qfund"))) (remhash "cosign_signature" o) o)))))
        ;; an event says itself when it was made: one dated ahead (a stranger's, for nothing) had the
        ;; wallet ask from then on, so that it read nothing newer until that day came
        (let* ((chain (sort (updates (case-of "the chain, as a relay returns it")) #'< :key #'up:update-seq)) (bus (bus:make-mock-bus))
               (wal (nd:make-wallet :priv (tk 5151515151515151) :bus bus)) (seq (lambda () (lg:ledger-sequence (nd:wallet-ledger wal id :refresh t)))))
          (dolist (u (butlast chain)) (bus:bus-publish bus (w:update-event pub u)))
          (let ((before (funcall seq)))
            (bus:bus-publish bus (w:update-event stranger (find :transfer-lock (updates forged) :key #'op:update-type)
                                                 :created-at (+ (- (get-universal-time) 2208988800) 600)))
            (check-equal "a stranger's update dated ahead changes nothing" (funcall seq) before)
            (bus:bus-publish bus (w:update-event pub (car (last chain))))
            (check-equal "and what comes after it is read" (funcall seq) (1+ before))))
        (let* ((bus (relay cosigned)) (wal (nd:make-wallet :priv (tk 5151515151515151) :bus bus)))
          (check "the lock its quorum cosigned is" (nd:wallet-verified-lock wal id hash us))
          ;; anyone sees the request's id: a stranger answers first, then the operator
          (bus:bus-subscribe bus (cl-nostr.filter:make-filter :kinds (list w:+kind-request+))
                             (lambda (e)
                               (bus:bus-publish bus (w:response-event stranger (cl-nostr.event:event-id e) id t :result (w:json-object "balance_msats" 21000000)))
                               (bus:bus-publish bus (w:response-event operator (cl-nostr.event:event-id e) id t :result (w:json-object "balance_msats" 5)))))
          (multiple-value-bind (ok result error hash unverified) (nd:wallet-request wal id "balance_query" (w:json-object) :timeout 5)
            (declare (ignore error hash))
            (check-equal "the operator's answer is the answer, not the stranger's before it"
                         (list (and ok t) (and result (w:jget result "balance_msats")) unverified) (list t 5 nil))))
        ;; without its LedgerOpen nothing is proven: a question is asked of anyone and marked, a transfer is not sent
        (let* ((bus (relay (case-of "without its LedgerOpen"))) (wal (nd:make-wallet :priv (tk 5151515151515151) :bus bus)) (asked 0))
          (bus:bus-subscribe bus (cl-nostr.filter:make-filter :kinds (list w:+kind-request+))
                             (lambda (e) (incf asked)
                               (bus:bus-publish bus (w:response-event stranger (cl-nostr.event:event-id e) id t :result (w:json-object "balance_msats" 7)))))
          (check "it is unverified" (null (nd:wallet-ledger wal id)))
          (check "no lock is read off it" (null (nd:wallet-verified-lock wal id hash us)))
          (check-equal "a balance is whoever's that answers, and says so"
                       (nth-value 4 (nd:wallet-request wal id "balance_query" (w:json-object) :timeout 5)) t)
          (multiple-value-bind (ok result error) (nd:wallet-request wal id "transfer_lock" (w:json-object) :timeout 5)
            (declare (ignore result))
            (check "a request that moves value is not sent" (and (null ok) (search "UNVERIFIED" error) (= asked 1)))))))))

;;; What this replica does with an update its operator signed, its quorum cosigned, and that breaks a
;;; rule: pinned so that a change is a decision.  It REFUSES the update, stays at the sequence before
;;; it, holds what is built on it without applying it, and publishes a NonConformingUpdate proof.
;;; deposits-rust applies the same update and goes on (rule_break_tests.rs), so the two hold different
;;; states for one ledger.  DEP-05 §Co-signing and DEP-06 §Verify before publishing read as this does.
(with-gate ("a cosigned update that breaks a rule: the replica refuses it and what is built on it")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "verified_chain.json"))))
         (c (find "a cosigned update that breaks a rule, and one built on it" (gethash "cases" v)
                  :key (lambda (c) (gethash "name" c)) :test #'string=))
         (us (sort (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c)) #'< :key #'up:update-seq))
         (id (gethash "ledger_id" c)) (bus (bus:make-mock-bus)) (proofs 0)
         (d (nd:make-node :priv (tk 77777777777777777777) :bus bus :height-fn (lambda () 100)))
         (rec (nd::make-record :id-hex id :ledger (lg:make-ledger))))
    (bus:bus-subscribe bus (cl-nostr.filter:make-filter :kinds (list w:+kind-fraud-proof+))
                       (lambda (e) (declare (ignore e)) (incf proofs)))
    (setf (gethash id (nd:node-ledgers d)) rec)
    (let ((nd::*replaying* t)) (dolist (x (subseq us 0 9)) (nd::accept-update d rec x)))
    (check-equal "it holds the chain before it" (lg:ledger-sequence (nd:record-ledger rec)) 8)
    (let ((before (lg:encode-state (nd:record-ledger rec))))
      (check-signals "the update that breaks a rule is refused" lg:ledger-error
                     (nd::handle-update d (w:update-event (nd::node-keypair d) (nth 9 us))))
      ;; its TransferLock is refused for its balance commitment, which is judged once the lock is
      ;; folded: the pending transfer it made stayed behind (0 before, 1 after)
      (check "and leaves no trace: the whole state is as before" (string= before (lg:encode-state (nd:record-ledger rec)))))
    (ignore-errors (nd::handle-update d (w:update-event (nd::node-keypair d) (nth 10 us))))
    (check-equal "the replica stays where it was, through what is built on it" (lg:ledger-sequence (nd:record-ledger rec)) 8)
    (check-equal "and its history with it" (length (nd::record-history rec)) 9)
    (check "a NonConformingUpdate proof is published" (plusp proofs))))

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

;;; C3 hold: while the governing QuorumBegin's rungs never confirmed, no confiscation of any vault
;;; (P1 open).  The hazard is concrete: an exit due at the rotation is settled only in its rungs, so
;;; the ledger at the fork point no longer owes it, and a confiscation built from it would not pay
;;; that depositor.  Once a rung confirms (it pays the exit), the dispute goes on.
(defun %capture-respond (node thunk)
  "Call THUNK; NODE's last respond as (success error)."
  (let ((answer nil))
    (sb-int:encapsulate 'nd::respond 'capture
                        (lambda (f n request success &rest kw)
                          (when (eq n node) (setf answer (list success (getf kw :error))))
                          (apply f n request success kw)))
    (unwind-protect (funcall thunk) (sb-int:unencapsulate 'nd::respond 'capture))
    answer))

(with-gate ("C3 hold: no arm, proposal, signature or broadcast while the rotation never executed; resumed once a rung confirms")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111171) :bus bus :height-fn hf :broadcast-fn (lambda (bytes) bytes t)))
         (b (nd:make-node :priv (tk 22222222222222222272) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333373) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444474) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:c3hold" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (w (nd:make-wallet :priv (tk 77777777777777777771) :bus bus))
         (addr1 (cl-consensus.encoding:segwit-encode "bcrt" 0 (u:sha256 (hx "c3a1"))))
         (unspent (make-hash-table :test #'equalp))
         (broadcasts 0))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "c3e0")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
    (let ((dep (nd:wallet-open-deposit w id)))
      (nd:credit-onchain a la dep 3000000 :txid (u:sha256 (hx "c3c1")))
      (nd:wallet-exit w id dep 1000000 addr1 :height *height*))
    (let* ((rb (nd:find-record b id))
           (owed-before (lg:total-obligations (nd:record-ledger rb))))
      (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
      (nd:rotate-vault a la :timeout 20)
      (nd:begin-quorum a la)
      (let* ((qbs (nd::record-updates-of rb :quorum-begin))
             (qb2 (op:update-op (first qbs))) (qb1 (op:update-op (second qbs)))
             (rungs (fr:rotation-rungs qb2))
             (old (list (op:field qb1 :new-outpoint-txid) (op:field qb1 :new-outpoint-vout))))
        (check "the rotating QuorumBegin settles the due exit" (op:field qb2 :exit-outputs))
        (check-equal "negative control (the hazard): the ledger after it no longer owes the exit"
                     (- owed-before (lg:total-obligations (nd:record-ledger rb))) 1000000)
        ;; the rotation never executed: the old vault is unspent, no rung exists
        (setf (gethash old unspent) (list :value-sats 39000 :confirmations 10))
        (setf (nd::node-chain-fn b) (lambda (txid vout &optional (mempool t)) (declare (ignore mempool))
                                      (gethash (list txid vout) unspent))
              (nd::node-broadcast-fn b) (lambda (bytes) (declare (ignore bytes)) (incf broadcasts) t))
        (check "held" (nd::confiscation-held-p b id))
        (let ((nd::*drive-dispute-on-enter* nil))
          (nd:enter-dispute b rb (lg:ledger-sequence (nd:record-ledger rb)) :reason "test"))
        (let ((fork (nd:find-fork b id (nd:node-pubkey b))))
          (check "b disputes" fork)
          (nd::drive-dispute b fork)
          (let ((note (gethash id (nd::node-dispute-notes b))))
            (check "the drive holds, and says why" (and note (search "holding" note) (search "P1 open" note)) note)
            (check "not concluded, not 'reserves spent'" (not (or (search "concluded" note) (search "reserves spent" note)))))
          (check "no arm" (null (nd::fork-op fork :dispute-armed)))
          (check "no pledge" (notany (lambda (v) (equal v id)) (alexandria:hash-table-values (nd::node-pledges b))))
          (check-signals "arming by hand is refused" nd:node-error
            (nd::arm-dispute b fork :replacement (list (u:sha256 (hx "c3b0")) 0 10000000)))
          (check-signals "proposing is refused" nd:node-error (nd::confiscate b id))
          (let ((answer (%capture-respond b (lambda ()
                                              (nd::handle-confiscation-sign
                                               b (w:request-event (nd::node-keypair c) id "confiscation_sign" (w:json-object "unsigned_tx" "00"))
                                               (w:json-object "unsigned_tx" "00"))))))
            (check "a confiscation_sign is refused" (and answer (not (first answer)) (search "holding" (second answer))) answer))
          (check-equal "nothing broadcast" broadcasts 0)
          (check-equal "no confiscation signed" (gethash id (nd::node-signed-confiscations b)) nil)
          ;; drive again: still held (re-judged each pass), still nothing
          (nd::drive-dispute b fork)
          (check "a second pass still holds" (search "holding" (gethash id (nd::node-dispute-notes b))))
          ;; rung 1 confirms (it pays the exit): the old vault is spent by it
          (remhash old unspent)
          (setf (gethash (list (second rungs) 0) unspent) (list :value-sats 38500 :confirmations 1))
          (check "no longer held" (null (nd::confiscation-held-p b id)))
          (nd::drive-dispute b fork)
          (let ((note (gethash id (nd::node-dispute-notes b))))
            (check "the dispute resumes: on to arming" (and note (not (search "holding" note))
                                                            (or (search "waiting for collateral" note) (search "armed" note)))
                   note)))))))

;;; Signet L and B (rehearsed 2026-12-16): the operator broadcast the rungs of a re-establishment, and
;;; within seconds, before any confirmed, a member still disputing the old quorum's expiry proposed a
;;; confiscation of the vault they make, and two others signed it.  DEP-06 §Authorised confiscation:
;;; only the vault governing the fork point is this dispute's.
(with-gate ("an expiry dispute never confiscates the vault a later QuorumBegin made: no arm, proposal or signature")
  (let* ((lg:+current-ruleset+ "yield-evidence-v9") (bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111161) :bus bus :height-fn hf :broadcast-fn (lambda (bytes) bytes t)))
         (b (nd:make-node :priv (tk 22222222222222222262) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333363) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444464) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:offground" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (unspent (make-hash-table :test #'equalp)) (broadcasts 0))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "0ff0")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:rotate-vault a la :timeout 20)
    (nd:begin-quorum a la)
    (let* ((rb (nd:find-record b id))
           (qbs (nd::record-updates-of rb :quorum-begin))
           (rungs (fr:rotation-rungs (op:update-op (first qbs)))))
      (setf (nd::node-chain-fn b) (lambda (txid vout &optional (mempool t)) (declare (ignore mempool)) (gethash (list txid vout) unspent))
            (nd::node-broadcast-fn b) (lambda (bytes) (declare (ignore bytes)) (incf broadcasts) t))
      (let ((nd::*drive-dispute-on-enter* nil))
        (nd:enter-dispute b rb (1- (up:update-seq (first qbs))) :reason "quorum_expired"))
      (let ((fork (nd:find-fork b id (nd:node-pubkey b))))
        (check "b disputes from below the re-establishment" fork)
        (setf (nd::node-tx-confs-fn b) (lambda (txid) (getf (gethash (list txid 0) unspent) :confirmations)))
        ;; rung 1 is in the mempool: the dispute stands, and the vault there is the new one
        (setf (gethash (list (second rungs) 0) unspent) (list :value-sats 38500 :confirmations 0))
        (check "the C3 hold is off: the vault named exists" (null (nd::confiscation-held-p b id)))
        (check "but it is not this dispute's" (nd::confiscation-off-ground b id))
        (nd::drive-dispute b fork)
        (let ((note (gethash id (nd::node-dispute-notes b))))
          (check "the drive waits, and says why" (and note (search "after the dispute's fork point" note)) note))
        (check "no arm" (null (nd::fork-op fork :dispute-armed)))
        (check "and no pledge tied up" (notany (lambda (v) (equal v id)) (alexandria:hash-table-values (nd::node-pledges b))))
        (flet ((why (thunk) (handler-case (progn (funcall thunk) "done") (error (e) (princ-to-string e)))))
          (let ((arm (why (lambda () (nd::arm-dispute b fork :replacement (list (u:sha256 (hx "0fb0")) 0 10000000)))))
                (propose (why (lambda () (nd::confiscate b id))))
                (sign (second (%capture-respond b (lambda ()
                                                    (nd::handle-confiscation-sign
                                                     b (w:request-event (nd::node-keypair c) id "confiscation_sign" (w:json-object "unsigned_tx" "00"))
                                                     (w:json-object "unsigned_tx" "00")))))))
            (check "arming is refused" (search "fork point" arm) arm)
            (check "proposing is refused" (search "fork point" propose) propose)
            (check "another's proposal is not signed, whatever it says" (search "fork point" sign) sign)))
        (check-equal "nothing broadcast" broadcasts 0)
        (check-equal "no confiscation signed" (gethash id (nd::node-signed-confiscations b)) nil)
        ;; a dispute from at or past the re-establishment does reach its vault
        (sb-int:encapsulate 'nd::dispute-last-valid-seq 'later (lambda (f n i) (declare (ignore f n i)) (up:update-seq (first qbs))))
        (unwind-protect (check "a dispute of the new quorum may confiscate it" (null (nd::confiscation-off-ground b id)))
          (sb-int:unencapsulate 'nd::dispute-last-valid-seq 'later))))))

;;; DEP-03 Rotation ordering.  Members that answer after the 30 s round (signet: 60-90 s) are counted.
(with-gate ("a rung signature that answers after its round counts in the next")
  (let* ((lg:+current-ruleset+ "yield-evidence-v9") (bus (bus:make-mock-bus)) (hf (lambda () *height*))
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

;;; DEP-05 §"After a late rotation".  Signet B, H and J (2026-12): the operator's lost rotation completes
;;; long past the expiry it records, and the members that had entered confiscated the new vault within
;;; two blocks, before the next rotation could be landed.
(with-gate ("after a late rotation members wait service_response_blocks before acting on the expiry")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "expiry_wait.json")))))
    (loop for c across (gethash "cases" v)
          do (check-equal (gethash "name" c)
                          (nd::expiry-wait-until (let ((x (gethash "confirmed_at" c))) (and (integerp x) x))
                                                 (let ((x (gethash "first_seen" c))) (and (integerp x) x))
                                                 (gethash "service_response_blocks" c))
                          (gethash "from" c)))
    (loop for c across (gethash "terms" v)
          do (let ((l (lg:make-ledger)))
               (setf (lg:ledger-quorum-members l)
                     (loop for d across (gethash "declared" c) collect (lg::make-quorum-member :service-response-blocks (and (integerp d) d))))
               (check-equal (gethash "name" c) (nd::seated-service-response-blocks l) (gethash "service_response_blocks" c)))))
  (let* ((lg:+current-ruleset+ "yield-evidence-v9") (tip *height*) (bus (bus:make-mock-bus)) (hf (lambda () tip))
         (a (nd:make-node :priv (tk 11111111111111111141) :bus bus :height-fn hf :broadcast-fn (lambda (bytes) bytes t)))
         (b (nd:make-node :priv (tk 22222222222222222242) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333343) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444444) :bus bus :height-fn hf))
         (e (nd:make-node :priv (tk 55555555555555555545) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:latewait" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (block nil) (nd::*drive-dispute-on-enter* nil))
    (dolist (m (list b c d e)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "1a7e0a")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000)
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:rotate-vault a la :timeout 20)
    (nd:begin-quorum a la)
    (let* ((rb (nd:find-record b id)) (qb (op:update-op (first (nd::record-updates-of rb :quorum-begin))))
           (rungs (fr:rotation-rungs qb)) (expiry (op:field qb :quorum-expiry)))
      (dolist (m (list b c))
        (setf (nd::node-tx-height-fn m) (lambda (txid) (and block (equalp txid (second rungs)) block))
              (nd::node-chain-fn m) (lambda (txid vout &optional mempool) (declare (ignore mempool))
                                      (and (eql vout 0) (equalp txid (second rungs))
                                           (list :value-sats 38500 :confirmations (if block (1+ (- tip block)) 0))))))
      (flet ((late (h) (setf tip h))
             (why (thunk) (handler-case (progn (funcall thunk) "done") (error (x) (princ-to-string x))))
             (entered (m) (nd:find-fork m id (nd:node-pubkey m))))
        ;; in the mempool, long past its expiry
        (late (+ expiry 5000))
        (nd:check-expired-quorums b)
        (check "in the mempool: not entered" (null (entered b)))
        (check "and it says why" (search "has not confirmed" (gethash id (nd::node-dispute-notes b))) (gethash id (nd::node-dispute-notes b)))
        (late (+ expiry 5071)) (nd:check-expired-quorums b)
        (check "nor 71 blocks later" (null (entered b)))
        ;; it confirms: counted from there
        (late (+ expiry 5080)) (setf block tip)
        (nd:check-expired-quorums b)
        (check "confirmed: still not entered" (null (entered b)))
        (nd::handle-operator-fraud b (fr:make-quorum-expired-proof (nd:node-pubkey a) (u:hex->bytes id) (u:sha256 (hx "aa")) expiry))
        (check "nor on another member's proof of the expiry" (null (entered b)))
        (check "nor by hand" (null (nd:enter-dispute b rb (lg:ledger-sequence (nd:record-ledger rb)) :reason "quorum_expired")))
        (late (+ block 71))
        (check "the last block of the wait" (nd::expiry-wait b rb))
        (late (+ block 72))
        (check "and it is over" (null (nd::expiry-wait b rb)))
        (nd:check-expired-quorums b)
        (check "then the expiry is disputed" (entered b))
        ;; one that entered before the rotation confirmed neither arms, proposes nor signs during it
        (sb-int:encapsulate 'nd::expiry-wait 'before (lambda (f n r) (declare (ignore f n r)) nil))
        (unwind-protect (nd:enter-dispute c (nd:find-record c id) (lg:ledger-sequence (nd:record-ledger (nd:find-record c id))) :reason "quorum_expired")
          (sb-int:unencapsulate 'nd::expiry-wait 'before))
        (late (+ block 1))
        (let ((fork (entered c)))
          (check "c had entered" fork)
          (nd::drive-dispute c fork)
          (check "its drive waits" (search "the operator's to answer until" (gethash id (nd::node-dispute-notes c))) (gethash id (nd::node-dispute-notes c)))
          (check "no pledge" (notany (lambda (x) (equal x id)) (alexandria:hash-table-values (nd::node-pledges c))))
          (let ((arm (why (lambda () (nd::arm-dispute c fork :replacement (list (u:sha256 (hx "0fb1")) 0 10000000)))))
                (propose (why (lambda () (nd::confiscate c id))))
                (sign (second (%capture-respond c (lambda ()
                                                    (nd::handle-confiscation-sign
                                                     c (w:request-event (nd::node-keypair b) id "confiscation_sign" (w:json-object "unsigned_tx" "00"))
                                                     (w:json-object "unsigned_tx" "00")))))))
            (check "arming waits" (search "to answer until" arm) arm)
            (check "proposing waits" (search "to answer until" propose) propose)
            (check "signing waits" (search "to answer until" sign) sign))
          (late (+ block 72))
          (check "after it nothing of this holds c" (null (nd::confiscation-refusal c id)) (nd::confiscation-refusal c id))
          ;; a punitive dispute never waits
          (late (+ block 1))
          (sb-int:encapsulate 'nd::dispute-respectful-p 'punitive (lambda (f n i) (declare (ignore f n i)) nil))
          (unwind-protect (check "a punitive dispute does not wait" (null (nd::confiscation-refusal c id)) (nd::confiscation-refusal c id))
            (sb-int:unencapsulate 'nd::dispute-respectful-p 'punitive))
          ;; membership comes first
          (sb-int:encapsulate 'nd::dispute-respectful-p 'punitive (lambda (f n i) (declare (ignore f n i)) nil))
          (sb-int:encapsulate 'nd::find-record 'theirs (lambda (f n i) (declare (ignore n)) (funcall f b i)))
          (unwind-protect
               (check "who is not in the vault's quorum neither proposes nor signs"
                      (search "not a member of the vault" (or (nd::confiscation-refusal e id) "")) (nd::confiscation-refusal e id))
            (sb-int:unencapsulate 'nd::find-record 'theirs)
            (sb-int:unencapsulate 'nd::dispute-respectful-p 'punitive)))))))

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

;; Last: REPORT quits, so a gate after it never runs (the h_L gate sat after it from d390361 to
;; 2026-12-12, unexecuted).
(report)
