;;;; inspect/onevault-node-test.lisp — DEP-23 between nodes: an operator seats three members and
;;;; two standbys under one-vault-v10, and rotates the vault with their signatures.

(in-package #:cl-deposits.test)

(defvar *height* 1000)
(load (merge-pathnames "custody-agrees.lisp" (or *load-truename* *default-pathname-defaults*)))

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
      (custody-agrees "a first quorum" bus id)
      ;; the red team's theft (DEP-06 proof 10): it takes the vault's threshold, and no less
      (let ((loot (nd::our-target-address (first keys))))
        (flet ((collude (n) (loop for m in keys for i from 0 do (setf (nd::node-adversary m) (and (< i n) '(:theft-sign t))))))
          (collude 2)
          (check-signals "two of the vault's keys cannot spend it (T 3)" nd:node-error (nd:vault-spend (first keys) id loot))
          (check "and send nothing" (null sent))
          (collude 3)
          (setf (nd:node-broadcast-fn (first keys)) (nd:node-broadcast-fn a))
          (multiple-value-bind (tx n) (nd:vault-spend (first keys) id loot :anchor (u:sha256 (hx "f0")))
            (check-equal "three can" n 3)
            (check "what they send is that spend" (equalp sent (list (btx:tx-txid tx)))))
          (collude 0) (setf sent '() (nd:node-broadcast-fn (first keys)) nil)))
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
      (custody-agrees "a rotation" bus id)
      (let* ((w1 (nd:make-wallet :priv (tk 55555555555555557755) :bus bus)) (d1 (nd:wallet-open-deposit w1 id))
             (m0 (first members)) (m1 (second members)) (m2 (third members)) (s0 (first standbys)) (s1 (second standbys))
             (r0 (nd:find-record m0 id)))
        (nd:credit-onchain a la d1 10000000 :txid (u:sha256 (hx "c0ffee77")))
        ;; the operator signs two updates at the sequence after its tip, COSIGNERS both: one onto the
        ;; tip and one onto the update before it.  (Cosignatures on two updates that extend ONE
        ;; update convict nobody: a member signs every draft that chains onto its tip.)
        (flet ((equivocation (cosigners &optional prev)
                 (let* ((tip (first (nd:record-history la)))
                        (mk (lambda (tag)
                              (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                              :seq (1+ (up:update-seq tip))
                                                              :prev-hash (if (string= tag "01")
                                                                             (or prev (up:chain-hash tip))
                                                                             (if prev (u:sha256 prev) (up:update-prev-hash tip)))
                                                              :block-height *height*
                                                              :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
                                (dolist (c cosigners)
                                  (push (up:sign-cosignature u (nd::node-priv c) (nd:node-pubkey c) (nd::member-ledger-hash c)) (up:update-cosignatures u)))
                                (up:sign-operator u (nd::node-priv a))   ; over the cosignatures as they stand
                                u))))
                   (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) (funcall mk "01") (funcall mk "02"))))
               (proofs (&rest ps) (format nil "[~{~a~^,~}]" (mapcar (lambda (p) (w:json (fr:proof->json p))) ps))))
         (let ((against-m2 (equivocation (list m2))) (against-m1 (equivocation (list m1)))
               ;; convicts by its shape, but its two updates follow nothing of this ledger
               (unbound (equivocation (list m2) (u:sha256 (hx "0bad")))))
        (flet ((seqs () (mapcar (lambda (n) (lg:ledger-sequence (nd:record-ledger (nd:find-record n id)))) (cons a keys)))
               (vault-of (seq n)       ; the vault the update at SEQ made, on N's replica
                 (let ((view (nd::pre-update-view (nd:find-record n id) (1+ seq))))
                   (multiple-value-bind (r txid vout sats) (nd::named-reserves n view)
                     (declare (ignore txid vout))
                     (vector (cons sats (rs:reserves-spk r))))))
               (signed-rungs (txid) (let ((held (some (lambda (m) (gethash txid (nd::node-inflight-rotations m))) keys)))
                                      (and held (mapcar (lambda (b) (btx:parse-tx (cl-consensus.wire:make-reader b))) (getf held :rungs))))))
          (check-signals "the operator cannot record a removal: it holds no key of the vault" nd:node-error
            (nd:record-removal a la :removed (list (nd:node-pubkey m2)) :proofs (proofs against-m2)))
          (check-signals "a key cannot remove itself" error
            (nd:record-removal m0 r0 :removed (list (nd:node-pubkey m0)) :proofs (proofs against-m2)))
          (check-signals "a removal whose proof is no proof is not recorded" error
            (nd:record-removal m0 r0 :removed (list (nd:node-pubkey m2)) :proofs "stand-in"))
          (check-signals "nor one whose proof convicts another key" error
            (nd:record-removal m0 r0 :removed (list (nd:node-pubkey m2)) :proofs (proofs against-m1)))
          (check "a proof that convicts by its shape passes the recorder's own fold"
                 (nd::removal-proofs-convict (nd:record-ledger r0) (proofs unbound) (list (nd:node-pubkey m2)) nil nil))
          ;; DEP-23 §5, DEP-06: a proof with an upper-case hex digit is no proof; the accused is found by x;
          ;; two forms of one proof are one proof and show a payment once
          (let* ((l0 (nd:record-ledger r0)) (hexkey (nd:node-pubkey-hex m2))
                 (upper (let* ((text (proofs against-m2)) (at (search hexkey text)))
                          (concatenate 'string (subseq text 0 at) (string-upcase hexkey) (subseq text (+ at (length hexkey))))))
                 (payment (let ((v (w:parse-json (uiop:read-file-string (vector-path "offer_evidence.json")))))
                            (w:jget (find "the operator never credited it" (coerce (w:jget v "cases") 'list)
                                          :key (lambda (c) (w:jget c "name")) :test #'string=)
                                    "proof")))
                 (accused (w:jget payment "accused"))
                 (form (lambda (parity) (let ((text (w:json payment)) (at (search accused (w:json payment))))
                                          (concatenate 'string (subseq text 0 at) parity (subseq accused 2) (subseq text (+ at (length accused)))))))
                 (one (list (cons (subseq (u:sha256 (hx "0d")) 0 16) 1000)))
                 (two (append one (list (cons (subseq (u:sha256 (hx "0e")) 0 16) 1000)))))
            (check "the proof as written convicts the removed key"
                   (nd::removal-proofs-convict l0 (proofs against-m2) (list (nd:node-pubkey m2)) nil nil))
            (check-signals "the same proof with its accused in upper case is no proof" error
              (nd::removal-proofs-convict l0 upper (list (nd:node-pubkey m2)) nil nil))
            (check "a proof of an uncredited payment shows one payment"
                   (nd::removal-proofs-convict l0 (format nil "[~a]" (funcall form "02")) nil nil one))
            (check-signals "and not two" error
              (nd::removal-proofs-convict l0 (format nil "[~a]" (funcall form "02")) nil nil two))
            (check "the proof in both its forms is one proof still: one payment"
                   (nd::removal-proofs-convict l0 (format nil "[~a,~a]" (funcall form "02") (funcall form "03")) nil nil one))
            (check-signals "and not two (counted by same_fault)" error
              (nd::removal-proofs-convict l0 (format nil "[~a,~a]" (funcall form "02") (funcall form "03")) nil nil two)))
          (check-signals "but its evidence does not verify, and the vault's keys do not sign" error
            (nd:record-removal m0 r0 :removed (list (nd:node-pubkey m2)) :proofs (proofs unbound)))
          (check-equal "no replica moved" (seqs) (make-list 6 :initial-element (lg:ledger-sequence (nd:record-ledger la))))
          (check-signals "a removal with no proof is not recorded" error
            (nd:record-removal m0 r0 :removed (list (nd:node-pubkey m2))))
          (let ((before (lg:ledger-sequence (nd:record-ledger la)))
                (old (vault-of (lg:ledger-sequence (nd:record-ledger la)) m0)))
            (multiple-value-bind (u txid) (nd:record-removal m0 r0 :removed (list (nd:node-pubkey m2)) :proofs (proofs against-m2))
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
          (custody-agrees "a member removed, and a payment since" bus id)
          (let* ((before (lg:ledger-sequence (nd:record-ledger la)))
                 (owed (lg:total-obligations (nd:record-ledger la)))
                 (old (vault-of (up:update-seq (nd::latest-vault-record (nd:find-record m1 id))) m1)))
            (multiple-value-bind (u txid first-key)
                ;; nobody is asked to record it: the proof reaches each key's node as a broadcast does,
                ;; each judges it, and the one whose turn it is records the removal
                (let* ((proof (equivocation '())) (left (list m0 m1 s0 s1))
                       (first-key (find 0 left :key (lambda (n) (nd::removal-turn n (nd:find-record n id) '())))))
                  (nd::handle-operator-fraud a proof)
                  (check-equal "the accused operator's node does nothing with the proof" (lg:ledger-sequence (nd:record-ledger la)) before)
                  ;; the keys whose turn it is not hold the proof first
                  (dolist (n (remove first-key left)) (nd::handle-operator-fraud n proof))
                  (check-equal "they wait their turn" (lg:ledger-sequence (nd:record-ledger la)) before)
                  (check-signals "and cosign nothing more of the operator's" error
                    (nd:credit-onchain a la d1 1000 :txid (u:sha256 (hx "c0ffee7a"))))
                  (nd::handle-operator-fraud first-key proof)
                  (let ((u (nd::latest-vault-record (nd:find-record m0 id))))
                    (check "no key's node is left with grounds to act on"
                           (progn (dolist (n left) (nd::drive-removals n))
                                  (every (lambda (n) (zerop (hash-table-count (nd::node-pending-removals n)))) left)))
                    (check "the removal carries the proof" (search (fr::e proof :update-a-hex) (op:field (op:update-op u) :removal-proofs)))
                    (values u (op:field (op:update-op u) :new-outpoint-txid) first-key)))
              (let* ((l (nd:record-ledger la)) (signed (signed-rungs txid)) (tx (first signed)))
                (check-bytes "recorded by the vault key whose turn it was, once" (up:update-operator-id u) (nd:node-pubkey first-key))
                (check-equal "every node took it" (seqs) (make-list 6 :initial-element (1+ before)))
                (check "the ledger is vacant on every node"
                       (every (lambda (n) (let ((x (nd:record-ledger (nd:find-record n id)))) (and (lg:ledger-vacant x) (null (lg:ledger-operator-key x)))))
                              (cons a keys)))
                (check "the removed operator no longer operates it" (not (nd:record-owned-p la)))
                (check "every key's vault watch watches the vault the removal's move makes, each rung of it"
                       (every (lambda (n)
                                (let ((targets (nd::vault-watch-targets n)))
                                  (every (lambda (rung) (find-if (lambda (e) (and (eql (second e) (up:update-seq u)) (equalp (third e) rung))) targets))
                                         (fr::rotation-rungs (op:update-op u)))))
                              keys))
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
                (custody-agrees "the operator removed" bus id)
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
                  (let* ((su (progn (dolist (n left) (nd::drive-seats n))    ; the watch's step, on every key's node
                                    (nd::record-latest wrec :operator-seat))) (so (op:decode-operation (up:update-message su))))
                    (check-bytes "the winner records its OperatorSeat" (up:update-operator-id su) expected)
                    (check-bytes "naming the removal" (op:field so :removal-hash) (up:content-hash u))
                    (check "three keys of the vault signed it" (>= (length (up:update-cosignatures su)) 3))
                    (check "every node has the winner as the ledger's operator"
                           (every (lambda (n) (equalp (lg:ledger-operator-key (nd:record-ledger (nd:find-record n id))) expected)) (cons a keys)))
                    (check "the winner operates the ledger now, and nobody else"
                           (equal (mapcar (lambda (n) (and (nd:record-owned-p (nd:find-record n id)) t)) (cons a left))
                                  (cons nil (mapcar (lambda (n) (eq n winner)) left))))
                    (custody-agrees "a seated winner" bus id)
                    (check-signals "until its first rotation the ledger takes no credit" error
                      (nd:credit-onchain winner wrec d1 1000 :txid (u:sha256 (hx "c0ffee80"))))
                    (check "but it stages its quorum"
                           (nd:add-member winner wrec (nd:node-pubkey other) :member-ledger-id (nd::node-member-ledger-hex other)
                                                                             :ruleset "one-vault-v10" :succession-max 100000000000))
                    (custody-agrees "a seated winner that stages" bus id)
                    (check-equal "the round is still its own" (nth-value 2 (nd:succession-round m0 (nd:find-record m0 id))) expected)
                    (setf *height* (+ d1 ov:+succession-blocks+))
                    (check "a winner that has not staged a full quorum by D + s is passed over: round 2 draws another key"
                           (multiple-value-bind (round d2 w2) (nd:succession-round other (nd:find-record other id) (+ d1 ov:+succession-blocks+ 3))
                             (and (= round 2) (= d2 (+ d1 ov:+succession-blocks+)) w2 (not (equalp w2 expected)))))))))))))))))

(with-gate ("onevault nodes: a lapsed quorum ends in a removal, not a fork")
  (let* ((*height* 2000) (bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111113191) :bus bus :height-fn hf))
         (keys (loop for i from 1 to 5 collect (nd:make-node :priv (tk (+ 22222222222222223292 (* i 1111))) :bus bus :height-fn hf)))
         (la (nd:open-ledger a :reserves-id "genesis:onevault-expiry" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m keys) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (loop for m in keys for i from 0
          do (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                    :role (if (< i 3) 0 1) :succession-max 100000000000))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "70f1")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000
                          :ruleset "one-vault-v10" :expiry-blocks 100)
    (let ((expiry (lg:ledger-quorum-expiry (nd:record-ledger la))) (before (lg:ledger-sequence (nd:record-ledger la))))
      (dolist (n keys) (nd:dispute-expired-quorums n :grace 3))
      (check-equal "before the expiry nobody acts" (lg:ledger-sequence (nd:record-ledger la)) before)
      (setf *height* (+ expiry 4))
      (dolist (n keys) (nd:dispute-expired-quorums n :grace 3))
      (let* ((l (nd:record-ledger la)) (u (nd::latest-vault-record la)) (o (op:update-op u)))
        (check "no key's node forked the ledger" (notany (lambda (n) (loop for r being the hash-values of (nd:node-ledgers n) thereis (nd:record-fork-p r))) keys))
        (check-equal "one removal is recorded, by the expiry watch" (lg:ledger-sequence l) (1+ before))
        (check-equal "for reason 3, at the quorum_expiry" (list (op:field o :vacate-reason) (op:field o :vacate-height)) (list 3 expiry))
        (check "it removes no key and carries no proof" (and (null (op:field o :removed-keys)) (null (op:field o :removal-proofs))))
        (check "the ledger is vacant" (and (lg:ledger-vacant l) (null (lg:ledger-operator-key l))))
        (check-equal "the books hold only what is owed: the stake goes back to the operator" (lg:ledger-collateral-amount l) 0)
        (custody-agrees "a lapsed quorum's removal" bus id)
        (dolist (n keys) (nd:dispute-expired-quorums n :grace 3) (nd::drive-removals n))
        (check-equal "and the watch records nothing more" (lg:ledger-sequence (nd:record-ledger la)) (1+ before))))))

(report)
