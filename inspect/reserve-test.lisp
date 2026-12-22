;;;; inspect/reserve-test.lisp — DEP-05 §Obligation Limits (obligations never exceed reserves:
;;;; judged after every credit and every QuorumBegin, and by an operator before it promises a
;;;; credit) and DEP-09 §Transfer Timeout Limits (the cap on a lock's timeout_height).  The shared
;;;; vectors reserve_rules.json and lock_timeout_cap.json (written by deposits-rust's
;;;; reserve_rules_tests.rs), and an operator at the edge of its reserves on whole nodes.

(in-package #:cl-deposits.test)

;;; reserve_rules.json: each case appends updates to the chain it names; all but the last conform,
;;; and `conforms` says whether the last does.  Judged as a cosigner asked for it would and as a
;;; verifier of the committed history does (NonConformingUpdate).
(with-gate ("DEP-05 Obligation Limits: the shared reserve_rules vector")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "reserve_rules.json")))) (n 0))
    (flet ((updates (hexes) (map 'list (lambda (h) (up:decode-update (hx h))) hexes))
           (refused (ledger u)
             (let ((o (op:decode-operation (up:update-message u))))
               (or (cl-deposits.conformance:violation ledger o (up:update-block-height u))
                   (handler-case (progn (lg:apply-update (lg:copy-ledger ledger) u) nil)
                     (lg:ledger-error (e) (princ-to-string e)))))))
      (loop for c across (gethash "cases" v)
            for chain = (updates (gethash (gethash "after" c) (gethash "chains" v)))
            for us = (updates (gethash "updates" c))
            for name = (gethash "name" c)
            for conforms = (and (gethash "conforms" c) t)
            do (incf n)
               (let* ((before (append chain (butlast us))) (u (car (last us)))
                      (ledger (lg:replay before))
                      (proof (fr:make-non-conforming-update-proof (up:update-operator-id u) (up:update-ledger-id u) u)))
                 (check-equal (format nil "~a: a cosigner's verdict" name) (null (refused ledger u)) conforms)
                 (check-equal (format nil "~a: a NonConformingUpdate proof of it" name)
                              (and (fr:verify-non-conforming-update proof before) t) (not conforms))))
      (check-equal "reserve_rules: every case read" n 15)
      (let ((m 0))
        (loop for p across (gethash "promises" v)
              do (incf m)
                 (check-equal (format nil "a promise of ~a with ~a owed and ~a promised against ~a"
                                      (gethash "more" p) (gethash "owed" p) (gethash "promised" p) (gethash "reserves" p))
                              (and (nd::promise-refusal (gethash "reserves" p) (gethash "owed" p) (gethash "promised" p)
                                                        (gethash "more" p) "invoice")
                                   t)
                              (and (gethash "refused" p) t)))
        (check-equal "reserve_rules: every promise read" m 7)))))

(with-gate ("DEP-09 Transfer Timeout Limits: the shared lock_timeout_cap vector")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "lock_timeout_cap.json")))) (n 0))
    (loop for c across (gethash "cases" v)
          for declared = (map 'list (lambda (d) (and (integerp d) d)) (gethash "declared" c))
          for o = (op:decode-operation (hx (gethash "operation" c)))
          for cap = (cl-deposits.conformance:lock-timeout-cap declared)
          do (incf n)
             (check-equal (format nil "~a: the cap" (gethash "name" c)) cap (gethash "cap" c))
             (check (format nil "~a: re-encodes to its bytes" (gethash "name" c))
                    (equalp (op:encode-operation o) (hx (gethash "operation" c))))
             (check-equal (format nil "~a: refused" (gethash "name" c))
                          (and (cl-deposits.conformance:lock-timeout-over o cap (gethash "block_height" c)) t) (and (gethash "refused" c) t)))
    (check-equal "lock_timeout_cap: every case read" n 14)))

;;; DEP-20 §8.3: an accepted total counts against the receiver's capacity until it resolves or
;;; lapses (expires_at_height + 6), whichever way a credit arrives.
(with-gate ("DEP-20 accept reservation: no credit eats it, by invoice or on chain")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "reserve_rules.json"))))
         (ledger (lg:replay (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "funded" (gethash "chains" v)))))
         (dep (loop for id being the hash-keys of (lg:ledger-deposits ledger) return id))
         (room (- (lg:ledger-reserves-amount ledger) (lg:total-obligations ledger)))
         (total 6000000)
         (paid (lambda (amount) (list :type :invoice-credit :payment-hash (u:sha256 (hx "a1")) :deposit-id dep :amount amount
                                      :invoice-id "bolt11:paid" :sequence-number 0)))
         (funded (lambda (amount) (list :type :onchain-credit :txid (u:sha256 (hx "a2")) :vout 0 :deposit-id dep :amount amount
                                        :funding-address "bcrt1qother")))
         (takes (lambda (o height) (let ((lg::*block-height* height))
                                     (handler-case
                                         (let ((o (lg:fill-balance-commitments ledger o height (1+ (lg:ledger-sequence ledger)))))
                                           (lg:apply-operation (lg:copy-ledger ledger) o)
                                           t)
                                       (lg:ledger-error () nil))))))
    (setf (lg:ledger-dormancy-accept ledger) (list :total total :expires 1100 :resolved nil))
    (check "the room is past the accept's total" (> room total))
    (check "an invoice credit that leaves the reservation whole is taken" (funcall takes (funcall paid (- room total)) 1000))
    (check "one msat into it is refused" (not (funcall takes (funcall paid (1+ (- room total))) 1000)))
    (check "as an on-chain credit is" (and (funcall takes (funcall funded (- room total)) 1000)
                                           (not (funcall takes (funcall funded (1+ (- room total))) 1000))))
    (check "until the accept lapses" (and (not (funcall takes (funcall paid room) 1105)) (funcall takes (funcall paid room) 1106)))
    (setf (getf (lg:ledger-dormancy-accept ledger) :resolved) t)
    (check "or resolves" (funcall takes (funcall paid room) 1000))
    ;; Which ledgers the rule binds: any that has begun a quorum, whatever reserves it declared.
    (setf (lg:ledger-reserves-amount ledger) (lg:total-obligations ledger))
    (check "a ledger with a quorum and no room takes no credit" (not (funcall takes (funcall paid 1) 1000)))
    (setf (lg:ledger-reserves-amount ledger) 0)
    (check "nor does one whose quorum declared no reserves" (not (funcall takes (funcall paid 1) 1000)))
    (setf (lg:ledger-quorum-state ledger) :pre-quorum)
    (check "one that has begun no quorum and declared none is not held to it" (funcall takes (funcall paid 1) 1000))))

;;; An operator at the edge of its reserves.  What it may still promise is its reserves less what it
;;; owes AND what it has promised: the second invoice is refused when it is asked for, not when it
;;; has been paid and cannot be credited.
;; This gate stands at the exact edge of the reserves: without the slack an operator keeps for
;; payments nobody was promised (offer-evidence-test has that).
(setf nd::*repeat-credit-slack-msat* 0)
(with-gate ("DEP-05 Obligation Limits: an operator at the edge refuses the invoice before payment")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () 1000)) (mock-ln (ln:make-mock-ln))
         (a (nd:make-node :priv (tk 11111111111111111911) :bus bus :height-fn hf :ln mock-ln))
         (b (nd:make-node :priv (tk 22222222222222222912) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333913) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444914) :bus bus :height-fn hf))
         (reserves 15600000)
         (la (nd:open-ledger a :reserves-id "genesis:reserve" :reserves reserves :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "4e5e")) :funding-vout 0 :amount-msats reserves :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555915) :bus bus)) (dep (nd:wallet-open-deposit w id))
           (owed (lambda (n) (lg:total-obligations (nd:record-ledger (nd:find-record n id)))))
           (invoice (lambda (msats) (nd:wallet-make-invoice w id dep msats :operator-pubkey (nd:node-pubkey a))))
           (seq (lambda () (lg:ledger-sequence (nd:record-ledger la)))))
      (nd:credit-onchain a la dep 5600000 :txid (u:sha256 (hx "4e5e01")))
      ;; 10,000,000 of room.  Two invoices that each fit alone, and together do not.  (The depositor's own
      ;; key asks, and its 5,600,000 back most of them: the policy on unbacked promises is promise-test's.)
      (multiple-value-bind (bolt1 hash1) (funcall invoice 6000000)
        (declare (ignore bolt1))
        (check-signals "a second invoice that fits alone but not beside the first is refused when asked for" nd:node-error
          (funcall invoice 4000001))
        (check-equal "the refused invoice was never made" (hash-table-count (ln::mock-ln-invoices mock-ln)) 1)
        (check-signals "so is an offer for the room the first invoice holds" nd:node-error
          (nd::make-offer a la (format nil "pk(~a)" (u:bytes->hex (nd:wallet-pubkey w))) 4001 1 144))
        (multiple-value-bind (bolt2 hash2) (funcall invoice 4000000)
          (declare (ignore bolt2))
          (check "one for exactly the room left is made" (and hash2 t))
          (check-signals "and then not one msat more" nd:node-error (funcall invoice 1))
          ;; Both are paid: both are credited, and the ledger owes exactly its reserves.
          (ln:mock-ln-settle mock-ln hash1) (ln:mock-ln-settle mock-ln hash2)
          (check-equal "every invoice the operator made is credited once paid"
                       (sort (mapcar #'u:bytes->hex (nd:credit-paid-invoices a)) #'string<)
                       (sort (mapcar #'u:bytes->hex (list hash1 hash2)) #'string<))
          (check "on every replica, up to the reserves" (every (lambda (n) (= (funcall owed n) reserves)) (list a b c d)))))
      (check-signals "a full ledger makes no invoice" nd:node-error (funcall invoice 1))
      ;; The operator turns adversary and proposes what it is handed: its members refuse.
      (setf (getf (nd::node-adversary a) :sign-invalid) t)
      (let ((before (funcall seq))
            (over (lambda (n) (list :type :invoice-credit :payment-hash (u:sha256 (hx (format nil "0~a" n))) :deposit-id dep
                                    :amount 1 :invoice-id "bolt11:over" :sequence-number 0))))
        (check-signals "an InvoiceCredit one msat past reserves gathers no cosignature" nd:node-error
          (nd:append-operation a la (funcall over 1)))
        (check-signals "nor does an OnchainCredit" nd:node-error
          (nd:credit-onchain a la dep 1 :txid (u:sha256 (hx "4e5e02"))))
        (check-equal "nothing was committed" (funcall seq) before)
        ;; A colluding majority commits it; the honest member does not follow and holds the proof.
        (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) t))
        (let ((u (nd:append-operation a la (funcall over 2))))
          (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) nil))
          (check "a colluding majority commits it" (and u (= (up:update-seq u) (funcall seq))))
          (check-equal "the honest replica does not apply it" (funcall owed d) reserves)
          (let* ((rd (nd:find-record d id))
                 (proof (fr:make-non-conforming-update-proof (up:update-operator-id u) (up:update-ledger-id u) u)))
            (check "and its history proves a NonConformingUpdate"
                   (fr:verify-non-conforming-update proof (reverse (nd:record-history rd))))))))))

;;; The cap on whole nodes: the operator does not build the lock, and a member asked to cosign one
;;; refuses.
(setf nd::*repeat-credit-slack-msat* 1000)

(with-gate ("DEP-09 Transfer Timeout Limits: neither built nor cosigned past the cap")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () 1000))
         (a (nd:make-node :priv (tk 11111111111111111921) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222922) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333923) :bus bus :height-fn hf))
         (d (nd:make-node :priv (tk 44444444444444444924) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:timeout" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "71e0")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w1 (nd:make-wallet :priv (tk 55555555555555555925) :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666666926) :bus bus))
           (d1 (nd:wallet-open-deposit w1 id)) (d2 (nd:wallet-open-deposit w2 id))
           (cap (cl-deposits.conformance:lock-timeout-cap (mapcar #'lg::member-max-transfer-timeout-blocks (lg:ledger-quorum-members (nd:record-ledger la)))))
           (locked (lambda (n) (lg:deposit-locked-balance (lg:find-deposit (nd:record-ledger (nd:find-record n id)) d1))))
           (seq (lambda () (lg:ledger-sequence (nd:record-ledger la)))))
      (nd:credit-onchain a la d1 100000 :txid (u:sha256 (hx "71e001")))
      (check "the quorum has a cap" (and (integerp cap) (plusp cap)))
      (let ((before (funcall seq)))
        (check-signals "the operator does not build a lock a block past the cap" nd:node-error
          (nd:wallet-transfer w1 id d1 d2 1000 :height 1000 :timeout-blocks (1+ cap) :max-blocks (1+ cap)))
        (check-equal "nothing was committed" (funcall seq) before)
        ;; The operator skips its own checks: now the refusal is its members'.
        (setf (getf (nd::node-adversary a) :sign-invalid) t)
        (check-signals "nor does a member cosign one" nd:node-error
          (nd:wallet-transfer w1 id d1 d2 1000 :height 1000 :timeout-blocks (1+ cap) :max-blocks (1+ cap)))
        (check-equal "still nothing committed" (funcall seq) before)
        (setf (getf (nd::node-adversary a) :sign-invalid) nil)
        (check "a lock at the cap is built and cosigned" (nd:wallet-transfer w1 id d1 d2 1000 :height 1000 :timeout-blocks cap :max-blocks cap))
        (check "on every replica" (every (lambda (n) (= (funcall locked n) 1000)) (list a b c d)))))))

;;; Ruled 2026-12-16, as the reference: a TransferComplete is judged on a ledger over its reserves as on
;;; any other.  It raises nothing (it moves a locked amount from one deposit to another); held to the
;;; reserves it was refused, the recipient's preimage out, and the lock timed out back to the payer.  A
;;; ledger is over its reserves only by a path the rule does not judge (reserve_rules.json `over`: a
;;; MigrationCredit after its accept's reservation lapsed); here the fold's reserves are set under what is
;;; owed by hand.
(with-gate ("DEP-05 Obligation Limits: a ledger over its reserves completes a transfer, and still takes no credit")
  (let* ((bus (bus:make-mock-bus)) (h 1000) (hf (lambda () h))
         (a (nd:make-node :priv (tk 11111111111111111931) :bus bus :height-fn hf))
         (ms (loop for i from 2 to 4 collect (nd:make-node :priv (tk (+ 11111111111111111931 (* i 1000))) :bus bus :height-fn hf)))
         (la (nd:open-ledger a :reserves-id "genesis:over" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m ms) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "0e50")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w1 (nd:make-wallet :priv (tk 55555555555555555935) :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666666936) :bus bus))
           (d1 (nd:wallet-open-deposit w1 id)) (d2 (nd:wallet-open-deposit w2 id))
           (preimage (u:sha256 (hx "5ec2e7")))
           (bal (lambda (d) (let ((x (lg:find-deposit (nd:record-ledger la) d))) (list (lg:deposit-balance x) (lg:deposit-locked-balance x))))))
      (nd:credit-onchain a la d1 100000 :txid (u:sha256 (hx "0e5001")))
      (let ((tid (nd:wallet-lock-to w1 id d1 d2 40000 (u:sha256 preimage) :height h :timeout-blocks 20)))
        (check-equal "the payer's 40000 are locked for the recipient" (funcall bal d1) '(100000 40000))
        ;; the ledger is over its reserves, on every replica
        (dolist (n (cons a ms)) (setf (lg:ledger-reserves-amount (nd:record-ledger (nd:find-record n id))) 50000))
        (check "a credit is refused" (not (ignore-errors (nd:credit-onchain a la d2 1 :txid (u:sha256 (hx "0e5002"))))))
        (nd:wallet-complete-transfer w2 id tid preimage)
        (check-equal "the recipient's completion is committed, cosigned by its members, and pays it"
                     (list (funcall bal d1) (funcall bal d2)) '((60000 0) (40000 0)))
        (check "on every replica"
               (every (lambda (n) (= 40000 (lg:deposit-balance (lg:find-deposit (nd:record-ledger (nd:find-record n id)) d2)))) ms))))))

(report)
