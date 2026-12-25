;;;; inspect/step-back-test.lisp — DEP-23 §5: a removal extends the ledger's last conforming update.
;;;; The operator equivocates below the tip, and both versions were built on (a member cosigned on
;;;; top of each); every key's replica has gone on past the fault.  The replicas step back to the
;;;; update before it and the removal is recorded there.  (One version built on: its branch stands,
;;;; and nothing steps back.  That is equivocation-fork-test's.)

(in-package #:cl-deposits.test)

(defvar *height* 1000)
(load (merge-pathnames "custody-agrees.lisp" (or *load-truename* *default-pathname-defaults*)))

(with-gate ("step back: a removal extends the last conforming update, below every replica's tip")
  (let* ((*height* 3000) (bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111114201) :bus bus :height-fn hf))
         (keys (loop for i from 1 to 5 collect (nd:make-node :priv (tk (+ 22222222222222224302 (* i 1111))) :bus bus :height-fn hf)))
         (la (nd:open-ledger a :reserves-id "genesis:onevault-step-back" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m keys) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (loop for m in keys for i from 0
          do (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                    :role (if (< i 3) 0 1) :succession-max 100000000000))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "70f2")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000
                          :ruleset "one-vault-v10")
    (let* ((w1 (nd:make-wallet :priv (tk 55555555555555558866) :bus bus)) (d1 (nd:wallet-open-deposit w1 id)))
      (nd:credit-onchain a la d1 1000000 :txid (u:sha256 (hx "5b01")))
      (flet ((replica (n) (nd:find-record n id))
             (balance (n) (lg:deposit-balance (lg:find-deposit (nd:record-ledger (nd:find-record n id)) d1))))
        (let* ((good (first (nd:record-history la)))              ; the last update before the fault
               (good-seq (up:update-seq good)))
          (nd:credit-onchain a la d1 2000000 :txid (u:sha256 (hx "5b02")))   ; the update the operator will sign a twin of
          (let ((ua (first (nd:record-history la))))
            ;; and the ledger goes on past it, the first two members cosigning
            (setf (getf (nd:node-adversary (third keys)) :refuse-cosign) t)
            (nd:credit-onchain a la d1 4000000 :txid (u:sha256 (hx "5b03")))
            (setf (getf (nd:node-adversary (third keys)) :refuse-cosign) nil)
            (check "every key's replica is two updates past the one before the fault"
                   (every (lambda (n) (= (lg:ledger-sequence (nd:record-ledger (replica n))) (+ good-seq 2))) keys))
            (check-equal "and holds all three credits" (mapcar #'balance keys) (make-list 5 :initial-element 7000000))
            (let* ((stale nil)
                   ;; the twin, and an update on top of it: both cosigned by the second and third
                   ;; members, so the second cosigned on top of both versions
                   (twin (lambda (like prev ledger tag)
                           (let* ((desc (format nil "pk(~a)" (u:bytes->hex (up:compressed-pubkey (tk (+ 940000 tag))))))
                                  (o (lg:fill-balance-commitments ledger (list :type :deposit-open :deposit-id (op:deposit-id desc) :descriptor desc
                                                                               :receive-requires-sig nil)
                                                                  (up:update-block-height like) (up:update-seq like)))
                                  (u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                            :seq (up:update-seq like) :prev-hash (up:chain-hash prev)
                                                            :block-height (up:update-block-height like) :block-hash (up:update-block-hash like)
                                                            :message (op:encode-operation o))))
                             (dolist (m (list (second keys) (third keys)))
                               (push (up:sign-cosignature u (nd::node-priv m) (nd:node-pubkey m) (nd::member-ledger-hash m)) (up:update-cosignatures u)))
                             (up:sign-operator u (nd::node-priv a))
                             u)))
                   (ub (funcall twin ua good (nd::ledger-at la good-seq) 1))
                   (ub1 (funcall twin (first (nd:record-history la)) ub
                                 (let ((l (nd::ledger-at la good-seq))) (lg:apply-update l ub) l) 2))
                   (proof (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) ua ub)))
              (bus:bus-publish bus (cl-deposits.wire:update-event (nd::node-keypair a) ub1))   ; the relays hold what followed the twin
              (check "the twin is an equivocation with the update every replica applied"
                     (fr:verify-equivocation proof (reverse (nd:record-history (replica (first keys))))))
              ;; the last key drops every proof: it judges nothing, and follows what the vault signed
              (setf (getf (nd:node-adversary (fifth keys)) :ignore-fraud) t)
              (setf stale (copy-list (nd:record-history (replica (fifth keys)))))
              (dolist (n (butlast keys)) (nd::handle-operator-fraud n proof))
              (check "the last key holds no grounds" (zerop (hash-table-count (nd::node-pending-removals (fifth keys)))))
              ;; (its place in the turn order may be the first: the others wait it out)
              (loop repeat 8 until (nd::record-latest (replica (first keys)) :quorum-removal)
                    do (dolist (n keys) (nd::drive-removals n)) (incf *height* 3))
              (let* ((recs (mapcar #'replica keys))
                     (rms (mapcar (lambda (r) (nd::record-latest r :quorum-removal)) recs))
                     (rm (first rms)))
                (check "a removal is recorded" (and rm t))
                (when rm
                  (check-equal "for fraud" (op:field (op:update-op rm) :vacate-reason) 1)
                  (check-equal "at the sequence of the fault" (up:update-seq rm) (up:update-seq ua))
                  (check-bytes "extending the update before it, not anyone's old tip" (up:update-prev-hash rm) (up:chain-hash good))
                  (check-equal "it removes the member that cosigned on top of both versions, with the operator"
                               (mapcar #'u:bytes->hex (op:field (op:update-op rm) :removed-keys)) (list (nd:node-pubkey-hex (second keys))))
                  (check "every key's replica holds the same removal as its tip"
                         (every (lambda (r u) (and u (equalp (up:chain-hash u) (up:chain-hash rm))
                                                   (= (lg:ledger-sequence (nd:record-ledger r)) (up:update-seq rm))
                                                   (equalp (lg:ledger-chain-tip (nd:record-ledger r)) (up:chain-hash rm))))
                                recs rms))
                  (check "the key that judged no proof took it on the vault's signatures"
                         (not (find (nd:node-pubkey (fifth keys)) (up:update-cosignatures rm) :key #'up:cosig-pubkey :test #'equalp)))
                  (check "the removed operator's own copy ends on it too"
                         (and (equalp (lg:ledger-chain-tip (nd:record-ledger la)) (up:chain-hash rm))
                              (lg:ledger-vacant (nd:record-ledger la)) (not (nd::record-owned-p la))))
                  (check "a key keeps what the operator signed past the fault beside the ledger"
                         (find (up:chain-hash ua) (gethash id (nd::node-beside (first keys))) :key #'up:chain-hash :test #'equalp))
                  (check "the operator's updates from the fault on are in no replica's history"
                         (notany (lambda (r) (find (up:chain-hash ua) (nd:record-history r) :key #'up:chain-hash :test #'equalp)) recs))
                  (check-equal "the books are as they stood before the fault" (mapcar #'balance keys) (make-list 5 :initial-element 1000000))
                  (check "the ledger is vacant on every replica"
                         (every (lambda (r) (and (lg:ledger-vacant (nd:record-ledger r)) (null (lg:ledger-operator-key (nd:record-ledger r))))) recs))
                  (check "the removal's move is signed"
                         (some (lambda (n) (gethash (op:field (op:update-op rm) :new-outpoint-txid) (nd::node-inflight-rotations n))) keys))
                  (custody-agrees "a removal that steps back over payments" bus id)
                  (check "each replica's indexes agree with its history"
                         (every (lambda (r) (and (equalp (nd::record-update-at r (up:update-seq rm)) (first (nd:record-history r)))
                                                 (null (nd::record-update-at r (1+ (up:update-seq rm))))
                                                 (= (length (nd:record-history r)) (1+ (up:update-seq rm)))))
                                recs))
                  (dolist (n keys) (nd::drive-removals n))       ; the watch's next pass: the grounds are answered
                  (check "no key is left holding grounds" (every (lambda (n) (zerop (hash-table-count (nd::node-pending-removals n)))) keys))
                  ;; a key that was away through all of it: its copy still runs along the operator's branch
                  (let* ((k5 (fifth keys)) (k1 (first keys))
                         (back (lambda () (setf (gethash id (nd:node-ledgers k5))
                                                (nd::make-record :id-hex id :ledger (lg:replay (reverse stale)) :history stale))
                                 (clrhash (nd::node-sought k5)))))
                    (funcall back)
                    (check "away, a key's copy is still two updates past the fault"
                           (= (lg:ledger-sequence (nd:record-ledger (replica k5))) (+ good-seq 2)))
                    (check-equal "its catch-up reads past its tip and finds nothing" (nd::catch-up k5 (replica k5)) 0)
                    (check "looking below its tip it finds the removal, and takes it" (nd::seek-standing-removal k5 (replica k5)))
                    (check-bytes "its copy ends on the removal" (lg:ledger-chain-tip (nd:record-ledger (replica k5))) (up:chain-hash rm))
                    (check "it looks once per tip" (null (nd::seek-standing-removal k5 (replica k5))))
                    ;; and what sends it looking: a key of the vault signing where its copy seats the operator
                    (funcall back)
                    (let ((u (up:make-signed-update :operator-id (nd:node-pubkey k1) :ledger-id (u:hex->bytes id)
                                                    :seq (1+ (up:update-seq rm)) :prev-hash (up:chain-hash rm) :block-height *height*
                                                    :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx "5bee")) 0 16))))))
                      (up:sign-operator u (nd::node-priv k1))
                      (nd::handle-update k5 (w:update-event (nd::node-keypair k1) u))
                      (check-bytes "an update by a vault key its copy does not seat sends it looking"
                                   (lg:ledger-chain-tip (nd:record-ledger (replica k5))) (up:chain-hash rm))))
                  (check-signals "the removed operator's next update finds no cosigner" error
                    (nd:credit-onchain a la d1 1000 :txid (u:sha256 (hx "5b04"))))
                  (check "and moves no replica"
                         (every (lambda (r) (= (lg:ledger-sequence (nd:record-ledger r)) (up:update-seq rm))) recs)))))))))))

(report)
