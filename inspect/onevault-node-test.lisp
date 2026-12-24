;;;; inspect/onevault-node-test.lisp — DEP-23 between nodes: an operator seats three members and
;;;; two standbys under one-vault-v10, and rotates the vault with their signatures.

(in-package #:cl-deposits.test)

(defvar *height* 1000)

(with-gate ("onevault nodes: a quorum of 3 + 2 is seated, and its vault rotated")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (sent '())
         (confirmed (make-hash-table :test #'equalp))                 ; txid -> the height it confirmed at
         (txh (lambda (txid) (gethash txid confirmed)))
         (bh (lambda (h) (u:sha256 (u:int->be (+ 777000 h) 4))))      ; the test chain's block hashes
         (a (nd:make-node :priv (tk 11111111111111112181) :bus bus :height-fn hf :tx-height-fn txh :block-hash-fn bh
                          :broadcast-fn (lambda (bytes) (push (btx:tx-txid (btx:parse-tx (cl-consensus.wire:make-reader bytes))) sent) t)))
         (keys (loop for i from 1 to 5 collect (nd:make-node :priv (tk (+ 22222222222222222282 (* i 1111))) :bus bus :height-fn hf
                                                              :tx-height-fn txh :block-hash-fn bh)))
         (members (subseq keys 0 3)) (standbys (subseq keys 3))
         (la (nd:open-ledger a :reserves-id "genesis:onevault" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (flet ((stage ()
             (dolist (m members)
               (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                      :succession-max 100000000000))
             (dolist (m standbys)
               (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                      :role 1 :succession-max 100000000000))))
      (dolist (m keys) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
      (stage)
      (multiple-value-bind (u reserves)
          (nd:begin-quorum a la :funding-txid (u:sha256 (hx "70f0")) :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000
                                :ruleset "one-vault-v10")
        (let* ((o (op:decode-operation (up:update-message u)))
               (v (ov:build-vault :keys (mapcar #'nd:node-pubkey keys) :ledger-hash (op:field o :ledger-hash) :network :signet))
               (l (nd:record-ledger la)))
          (check-equal "the QuorumBegin names the ruleset" (op:field o :protocol-version) "one-vault-v10")
          (check-equal "three members" (length (op:field o :quorum-members)) 3)
          (check-equal "two standbys" (mapcar #'u:bytes->hex (op:field o :quorum-standbys)) (mapcar #'nd:node-pubkey-hex standbys))
          (check-bytes "its vault is DEP-23 §3's: the five keys, three to sign, no operator key" (rs:reserves-spk reserves) (ov:vault-spk v))
          (check "the ledger is a one-vault ledger" (lg:one-vault-p l))
          (check-equal "with its standbys" (length (lg:ledger-quorum-standbys l)) 2)
          (check "the first QuorumBegin is signed by three of the keys it seats" (>= (length (up:update-cosignatures u)) 3))
          (check "every key's node holds the ledger, standbys too"
                 (every (lambda (m) (let ((r (nd:find-record m id))) (and r (= (lg:ledger-sequence (nd:record-ledger r)) (lg:ledger-sequence l))))) keys))))
      ;; the same five again: a rotation, with no new key
      (stage)
      (multiple-value-bind (txid sats) (nd:rotate-vault a la :timeout 20 :ruleset "one-vault-v10")
        (check "rotate-vault plans rung 0" (and txid t))
        (check-equal "the new vault is the old less DEP-03's fee over five keys" sats (- 39000 (* 2 (rot:rotation-vsize 5 '(34 34) nil))))
        (check "nothing is signed or broadcast before the record" (null sent))
        (multiple-value-bind (u r2 rtxid) (nd:begin-quorum a la :ruleset "one-vault-v10")
          (declare (ignore r2))
          (let* ((o (op:decode-operation (up:update-message u)))
                 (rungs (fr:rotation-rungs o))
                 (vault-keys (mapcar #'nd:node-pubkey keys))
                 (signed-by (mapcar #'up:cosig-pubkey (up:update-cosignatures u))))
            (check-equal "four rungs" (length rungs) 4)
            (check-bytes "rung 0 was broadcast" rtxid (first rungs))
            (check "rung 0 was broadcast once signed" (member (first rungs) sent :test #'equalp))
            (check "the record carries three signatures by the vault's keys"
                   (>= (count-if (lambda (k) (member k vault-keys :test #'equalp)) signed-by) 3)
                   (format nil "~a cosignatures" (length signed-by)))
            (let* ((held (some (lambda (m) (gethash (first rungs) (nd::node-inflight-rotations m))) keys))
                   (signed (and held (mapcar (lambda (b) (btx:parse-tx (cl-consensus.wire:make-reader b))) (getf held :rungs))))
                   (old (ov:build-vault :keys vault-keys :network :signet
                                        :ledger-hash (op:field (op:decode-operation (up:update-message (nd::record-update-at la 6))) :ledger-hash))))
              (check "the keys' nodes hold every signed rung" (and held (= (length signed) 4)))
              (when signed
                (check "every rung spends the old vault under cl-consensus"
                       (every (lambda (tx) (rot:verify-spend tx 0 (vector (cons 39000 (ov:vault-spk old))))) signed))
                (check "each carries at least three signatures, all by the vault's keys"
                       (every (lambda (tx) (<= 3 (length (ov:vault-signers tx 0 old)) 5)) signed))
                (check "none is the operator's" (notany (lambda (tx) (member (up:x-only (nd:node-pubkey a)) (ov:vault-signers tx 0 old) :test #'equalp)) signed))
                (check "locktime 0: there is no timelock" (every (lambda (tx) (zerop (btx:tx-locktime tx))) signed))
                (check "each rung's anchor is the record's previous_hash"
                       (every (lambda (tx) (equalp (rot:anchor-of tx) (up:update-prev-hash u))) signed))
                (check "every key's node finds rung 0 answered by the record"
                       (every (lambda (m) (nd::authorised-spend-p m (nd:find-record m id) (first signed))) keys)))))))
      ;; ---- removal: a member is removed, the operator stays
      (let* ((w1 (nd:make-wallet :priv (tk 55555555555555557755) :bus bus)) (d1 (nd:wallet-open-deposit w1 id))
             (m0 (first members)) (m1 (second members)) (m2 (third members)) (s0 (first standbys)) (s1 (second standbys))
             (r0 (nd:find-record m0 id)))
        (nd:credit-onchain a la d1 10000000 :txid (u:sha256 (hx "c0ffee77")))
        (flet ((seqs () (mapcar (lambda (n) (lg:ledger-sequence (nd:record-ledger (nd:find-record n id)))) (cons a keys)))
               (vault-of (seq n)       ; the vault the update at SEQ made, on N's replica
                 (let ((view (nd::pre-update-view (nd:find-record n id) (1+ seq))))
                   (multiple-value-bind (r txid vout sats) (nd::named-reserves n view)
                     (declare (ignore txid vout))
                     (vector (cons sats (rs:reserves-spk r))))))
               (signed-rungs (txid) (let ((held (some (lambda (m) (gethash txid (nd::node-inflight-rotations m))) keys)))
                                      (and held (mapcar (lambda (b) (btx:parse-tx (cl-consensus.wire:make-reader b))) (getf held :rungs))))))
          (check-signals "the operator cannot record a removal: it holds no key of the vault" nd:node-error
            (nd:record-removal a la :removed (list (nd:node-pubkey m2)) :proofs "stand-in"))
          (check-signals "a key cannot remove itself" error
            (nd:record-removal m0 r0 :removed (list (nd:node-pubkey m0)) :proofs "stand-in"))
          (check-signals "a removal with no proof is not recorded" error
            (nd:record-removal m0 r0 :removed (list (nd:node-pubkey m2))))
          (let ((before (lg:ledger-sequence (nd:record-ledger la)))
                (old (vault-of (lg:ledger-sequence (nd:record-ledger la)) m0)))
            (multiple-value-bind (u txid) (nd:record-removal m0 r0 :removed (list (nd:node-pubkey m2)) :proofs "stand-in")
              (let* ((o (op:decode-operation (up:update-message u))) (l (nd:record-ledger la)))
                (check-bytes "the removal is recorded by the member, not the operator" (up:update-operator-id u) (nd:node-pubkey m0))
                (check-equal "every node took it, the operator onto its own chain" (seqs) (make-list 6 :initial-element (1+ before)))
                (check-equal "the first standby fills the emptied seat"
                             (mapcar #'u:bytes->hex (mapcar #'lg:member-pubkey (lg:ledger-quorum-members l)))
                             (mapcar #'nd:node-pubkey-hex (list m0 m1 s0)))
                (check-equal "one standby is left" (mapcar #'u:bytes->hex (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys l)))
                             (list (nd:node-pubkey-hex s1)))
                (check "the operator keeps its seat, and its ledger" (and (nd:record-owned-p la) (equalp (lg:ledger-operator-key l) (nd:node-pubkey a))))
                (check "the record carries three signatures by the vault's keys, the recorder's among them"
                       (and (>= (length (up:update-cosignatures u)) 3)
                            (member (nd:node-pubkey m0) (up:update-cosignatures u) :key #'up:cosig-pubkey :test #'equalp)))
                (check "its move was signed" (and txid t))
                (let ((signed (signed-rungs txid)))
                  (check-equal "four rungs: the operator is in place, its collateral pays" (length signed) 4)
                  (check "each spends the five-key vault under cl-consensus"
                         (every (lambda (tx) (rot:verify-spend tx 0 old)) signed))
                  (check-equal "rung 0's vault is what the record says" (* 1000 (btx:txout-value (first (btx:tx-outputs (first signed)))))
                               (+ (op:field o :amount) (op:field o :collateral-amount)))
                  (check-equal "two outputs: the next vault and the anchor" (length (btx:tx-outputs (first signed))) 2)
                  (check-bytes "the next vault is the four keys left, three to sign"
                               (btx:txout-script (first (btx:tx-outputs (first signed))))
                               (ov:vault-spk (ov:build-vault :keys (mapcar #'nd:node-pubkey (list m0 m1 s0 s1)) :network :signet
                                                             :ledger-hash (up:update-prev-hash u))))
                  (check "the removed key's node is asked for nothing more: it is no key of the new vault"
                         (not (member (nd:node-pubkey m2) (lg:vault-keys l) :test #'equalp))))
                (check "the operator goes on: a credit is cosigned by the new members"
                       (nd:credit-onchain a la d1 1000000 :txid (u:sha256 (hx "c0ffee78")))))))
          ;; ---- removal: the operator, for fraud
          (let* ((before (lg:ledger-sequence (nd:record-ledger la)))
                 (owed (lg:total-obligations (nd:record-ledger la)))
                 (old (vault-of (up:update-seq (nd::latest-vault-record (nd:find-record m1 id))) m1)))
            (multiple-value-bind (u txid) (nd:record-removal m1 (nd:find-record m1 id) :reason 1 :proofs "stand-in")
              (let* ((l (nd:record-ledger la)) (signed (signed-rungs txid)) (tx (first signed)))
                (check-bytes "recorded by another member" (up:update-operator-id u) (nd:node-pubkey m1))
                (check-equal "every node took it" (seqs) (make-list 6 :initial-element (1+ before)))
                (check "the ledger is vacant on every node"
                       (every (lambda (n) (let ((x (nd:record-ledger (nd:find-record n id)))) (and (lg:ledger-vacant x) (null (lg:ledger-operator-key x)))))
                              (cons a keys)))
                (check "the removed operator no longer operates it" (not (nd:record-owned-p la)))
                (check-signals "and can append nothing" error (nd:credit-onchain a la d1 1000 :txid (u:sha256 (hx "c0ffee79"))))
                (check-equal "four rungs, the shares paying for each" (length signed) 4)
                (check "each spends the four-key vault under cl-consensus" (every (lambda (tx) (rot:verify-spend tx 0 old)) signed))
                (check "on every rung the next vault holds what is owed"
                       (every (lambda (tx) (= (* 1000 (btx:txout-value (first (btx:tx-outputs tx)))) owed)) signed))
                (check-equal "six outputs: the next vault, four shares, the anchor" (length (btx:tx-outputs tx)) 6)
                (check-equal "the next vault holds what is owed" (* 1000 (btx:txout-value (first (btx:tx-outputs tx)))) owed)
                (check "the four keys left have equal shares, at their own keys"
                       (let ((shares (subseq (btx:tx-outputs tx) 1 5)))
                         (and (<= (- (btx:txout-value (first shares)) (btx:txout-value (second shares))) 3)
                              (= (btx:txout-value (second shares)) (btx:txout-value (third shares)) (btx:txout-value (fourth shares)))
                              (null (set-exclusive-or (mapcar #'btx:txout-script shares)
                                                      (mapcar (lambda (n) (ov:pay-to-key-spk (nd:node-pubkey n))) (list m0 m1 s0 s1))
                                                      :test #'equalp)))))
                (check-equal "the ledger's books hold only what is owed" (list (lg:ledger-reserves-amount l) (lg:ledger-collateral-amount l)) (list owed 0))
                (check "the vault's keys are still seated" (= (length (lg:vault-keys l)) 4))
                ;; ---- succession: the draw, and the seat
                (let* ((left (list m0 m1 s0 s1)) (h (+ *height* 2)) (d1 (+ h 3))       ; signet: final_depth 3
                       (expected (ov:draw-winner (u:hex->bytes id) (funcall bh d1) (mapcar #'nd:node-pubkey (list m0 m1 s0))))
                       (winner (find expected left :key #'nd:node-pubkey :test #'equalp))
                       (other (find-if-not (lambda (n) (eq n winner)) left))
                       (wrec (nd:find-record winner id)))
                  (check "before the removal's move confirms there is no round" (null (nd:succession-round m0 (nd:find-record m0 id))))
                  (setf (gethash txid confirmed) h)
                  (setf *height* (+ d1 2))
                  (check-equal "round 1's deciding block is final_depth past the removal's move"
                               (multiple-value-list (nd:succession-round m0 (nd:find-record m0 id))) (list 1 d1 nil))
                  (check-signals "nobody takes the seat before that block is final" nd:node-error (nd:take-seat winner wrec))
                  (setf *height* (+ d1 3))
                  (check "every key's node draws the same key from its own chain, a member's"
                         (every (lambda (n) (equalp (nth-value 2 (nd:succession-round n (nd:find-record n id))) expected)) left))
                  (check-signals "a key the draw did not pick does not ask" nd:node-error (nd:take-seat other (nd:find-record other id)))
                  (check-signals "and if it asks anyway, no other key signs" error
                    (bt:with-lock-held ((nd::record-append-lock (nd:find-record other id)))
                      (nd::commit-vault-record other (nd:find-record other id)
                                               (list :type :operator-seat :removal-hash (up:content-hash u)
                                                     :deciding-block-hash (funcall bh d1) :deciding-block-height d1)
                                               *height*)))
                  (let* ((su (nd:take-seat winner wrec)) (so (op:decode-operation (up:update-message su))))
                    (check-bytes "the winner records its OperatorSeat" (up:update-operator-id su) expected)
                    (check-bytes "naming the removal" (op:field so :removal-hash) (up:content-hash u))
                    (check "three keys of the vault signed it" (>= (length (up:update-cosignatures su)) 3))
                    (check "every node has the winner as the ledger's operator"
                           (every (lambda (n) (equalp (lg:ledger-operator-key (nd:record-ledger (nd:find-record n id))) expected)) (cons a keys)))
                    (check "the winner operates the ledger now, and nobody else"
                           (equal (mapcar (lambda (n) (and (nd:record-owned-p (nd:find-record n id)) t)) (cons a left))
                                  (cons nil (mapcar (lambda (n) (eq n winner)) left))))
                    (check-signals "until its first rotation the ledger takes no credit" error
                      (nd:credit-onchain winner wrec d1 1000 :txid (u:sha256 (hx "c0ffee80"))))
                    (check "but it stages its quorum"
                           (nd:add-member winner wrec (nd:node-pubkey other) :member-ledger-id (nd::node-member-ledger-hex other)
                                                                             :ruleset "one-vault-v10" :succession-max 100000000000))
                    (check-equal "the round is still its own" (nth-value 2 (nd:succession-round m0 (nd:find-record m0 id))) expected)
                    (setf *height* (+ d1 ov:+succession-blocks+))
                    (check "a winner that has not staged a full quorum by D + s is passed over: round 2 draws another key"
                           (multiple-value-bind (round d2 w2) (nd:succession-round other (nd:find-record other id) (+ d1 ov:+succession-blocks+ 3))
                             (and (= round 2) (= d2 (+ d1 ov:+succession-blocks+)) w2 (not (equalp w2 expected)))))))))))))))

(report)
