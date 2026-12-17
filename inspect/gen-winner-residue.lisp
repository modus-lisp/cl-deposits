;;;; inspect/gen-winner-residue.lisp — writes inspect/vectors/winner_residue.json, shared with deposits-rust:
;;;; DEP-06 §Residue's deadline, what an acquirer's reserves are sized for, and what a member accepts
;;;; between an acquire and its QuorumBegin.  (Proof 11 over a whole chain: unhonoured_obligation.txt.)
;;;; Run after harness.lisp.
(in-package #:cl-deposits.test)
(let* ((t1 (u:sha256 (hx "01"))) (t2 (u:sha256 (hx "02"))) (d1 (op:deposit-id "pk(d1)")) (d2 (op:deposit-id "pk(d2)")) (hex #'u:bytes->hex)
       (owed (list (list t1 0 d1 300000) (list t2 1 d2 1500000)))
       (key (up:compressed-pubkey (tk 3)))
       (join (list :type :quorum-join :operator-id key :ledger-id "00" :membership-expires 9))
       (remove (list :type :quorum-remove-member :quorum-member key :operator-signature (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0)))
       (migration (list :type :migration-credit :source-notice-update (hx "01") :source-qb-update (hx "02") :confiscation-tx (hx "03"))))
  (labels ((dopen (d) (list :type :deposit-open :deposit-id d :descriptor "pk(d)"))
           (credit (tx vout d msats) (list :type :onchain-credit :txid tx :vout vout :deposit-id d :amount msats :funding-address "bcrt1qoffer"))
           (early (why ops &key reached (from owed))
             (w:json-object "why" why "migration_reached" (and reached t)
                            "owed" (map 'vector (lambda (o) (destructuring-bind (tx v d m) o (w:json-object "txid" (funcall hex tx) "vout" v "deposit_id" (funcall hex d) "msats" m))) from)
                            "ops" (map 'vector (lambda (o) (funcall hex (op:encode-operation o))) ops)
                            "refused" (or (nd::early-op-refused ops (mapcar (lambda (o) (destructuring-bind (tx v d m) o (list :kind :payment :txid tx :vout v :msats m :entry (list :deposit-id d)))) from)
                                                                (constantly reached))
                                          'null))))
    (with-open-file (o (vector-path "winner_residue.json") :direction :output :if-exists :supersede)
      (write-string
       (w:json
        (w:json-object
         "slack" nd::*repeat-credit-slack-msat*
         "due" (map 'vector (lambda (c) (destructuring-bind (a s q) c
                                          (w:json-object "acquired" a "service_response_blocks" s "quorum_begin" (or q 'null) "due" (if q (fr::residue-due a s q) 'null))))
                    '((200 72 205) (200 72 236) (200 72 237) (200 72 271) (200 72 900) (100 5 102) (100 5 103) (100 0 100) (200 72 nil)))
         "amounts" (map 'vector (lambda (c) (destructuring-bind (v r co ow h b) c
                                              (w:json-object "vault" v "reserves" r "collateral" co "owed" ow "hold" h "floor_bps" b
                                                             "divided" (multiple-value-bind (x y) (nd::size-vault v r co ow h b) (if x (vector x y) 'null)))))
                    '((80298000 15600000 23400000 3301000 0 2000) (39000000 15600000 23400000 15600000 300000 2000) (39000000 15600000 23400000 20000000 0 2000)
                      (10000000 5000000 5000000 6000000 900000 2000) (10000000 5000000 5000000 6000000 1000000 2000) (10000000 5000000 5000000 6000000 1000001 2000)
                      (10000000 5000000 5000000 7000000 1 2000) (10000000 5000000 5000000 7000001 0 2000) (10000000 5000000 5000000 8000000 0 2000) (10000000 5000000 5000000 8000001 0 2000)))
         "early" (vector
                  (early "only what seats the quorum" (list join remove))
                  (early "a deposit opened moves nothing" (list join (dopen d1)))
                  (early "each payment left unpaid, once" (list (dopen d1) (credit t1 0 d1 300000) join (credit t2 1 d2 1500000)))
                  (early "the same payment twice" (list (credit t1 0 d1 300000) (credit t1 0 d1 300000)))
                  (early "another output of the payment's transaction" (list (credit t1 1 d1 300000)))
                  (early "more than was paid" (list (credit t1 0 d1 300001)))
                  (early "less than was paid" (list (credit t1 0 d1 299999)))
                  (early "to another deposit" (list (credit t1 0 d2 300000)))
                  (early "a payment nobody is owed" (list join (credit t1 0 d1 300000)) :from '())
                  (early "a migration that reached the ledger's vault" (list migration) :reached t)
                  (early "one that did not" (list join migration))
                  (early "a fee taken" (list (dopen d1) (list :type :fee-collect :deposit-id d1 :amount 1 :block-height 5)))
                  (early "the ledger closed" (list (list :type :ledger-close))))))
       o)
      (terpri o))))
