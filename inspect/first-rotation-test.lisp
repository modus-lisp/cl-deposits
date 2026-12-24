;;;; inspect/first-rotation-test.lisp — DEP-23 §8.4-8.5 between nodes: the key a succession draws
;;;; takes the seat, stages a quorum without itself, and rotates the vault away from its own key;
;;;; and §8.1: a winner that misses either deadline is passed over.

(in-package #:cl-deposits.test)

(defvar *height* 1000)

(defun fr-world (seed tag)
  "An operator, five keys (3 + 2) and two nodes new to the vault on one relay and one chain; the
   operator is removed for fraud and the removal's move confirmed.  Returns a plist."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (utxos (make-hash-table :test #'equal))                      ; "txid:vout" -> chain-fn's plist
         (confirmed (make-hash-table :test #'equalp))                 ; txid -> the height it confirmed at
         (sent (make-hash-table :test #'equalp))                      ; txid -> bytes broadcast
         (key (lambda (txid vout) (format nil "~a:~a" (u:bytes->hex txid) vout)))
         (cf (lambda (txid vout &optional mempool) (declare (ignore mempool)) (gethash (funcall key txid vout) utxos)))
         (txh (lambda (txid) (gethash txid confirmed)))
         (bh (lambda (h) (u:sha256 (u:int->be (+ seed h) 8))))
         (bf (lambda (bytes) (setf (gethash (btx:tx-txid (btx:parse-tx (cl-consensus.wire:make-reader bytes))) sent) bytes) t))
         (fund (lambda (txid vout sats &optional spk)
                 (setf (gethash (funcall key txid vout) utxos) (list* :value-sats sats :confirmations 6 (and spk (list :spk spk))))))
         (confirm (lambda (txid height)          ; mine a broadcast transaction
                    (let ((tx (btx:parse-tx (cl-consensus.wire:make-reader (or (gethash txid sent) (error "~a was not broadcast" (u:bytes->hex txid)))))))
                      (dolist (in (btx:tx-inputs tx)) (remhash (funcall key (btx:txin-prev-hash in) (btx:txin-prev-index in)) utxos))
                      (loop for out in (btx:tx-outputs tx) for i from 0
                            do (setf (gethash (funcall key txid i) utxos)
                                     (list :value-sats (btx:txout-value out) :confirmations 6 :spk (btx:txout-script out))))
                      (setf (gethash txid confirmed) height)
                      tx))))
    (flet ((node (k) (nd:make-node :priv (tk k) :bus bus :height-fn hf :chain-fn cf :tx-height-fn txh :block-hash-fn bh :broadcast-fn bf)))
      (let* ((a (node (+ seed 11111111111111115001)))
             (keys (loop for i from 1 to 5 collect (node (+ seed 22222222222222225002 (* i 1111)))))
             (fresh (loop for i from 1 to 2 collect (node (+ seed 33333333333333335003 (* i 1111)))))
             (la (nd:open-ledger a :reserves-id (format nil "genesis:first-rotation-~a" tag) :reserves 15600000 :collateral 23400000))
             (id (nd:record-id-hex la))
             (funding (u:sha256 (u:int->be seed 8))))
        (dolist (m (append keys fresh)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
        (loop for m in keys for i from 0
              do (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                        :role (if (< i 3) 0 1) :succession-max 100000000000))
        (funcall fund funding 1 39000)
        (nd:begin-quorum a la :funding-txid funding :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000 :ruleset "one-vault-v10")
        (let* ((w1 (nd:make-wallet :priv (tk (+ seed 55555555555555559977)) :bus bus)) (d1 (nd:wallet-open-deposit w1 id)))
          (nd:credit-onchain a la d1 10000000 :txid (u:sha256 (hx "f1c0ffee")))
          ;; the operator signs two updates onto its tip; each key's node judges the proof, and the
          ;; one whose turn it is records the removal
          (let* ((tip (first (nd:record-history la)))
                 (mk (lambda (tag)
                       (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                       :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip) :block-height *height*
                                                       :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
                         (up:sign-operator u (nd::node-priv a))
                         u)))
                 (proof (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) (funcall mk "01") (funcall mk "02")))
                 (first-key (find 0 keys :key (lambda (n) (nd::removal-turn n (nd:find-record n id) '())))))
            (dolist (n (remove first-key keys)) (nd::handle-operator-fraud n proof))
            (nd::handle-operator-fraud first-key proof)
            (let* ((removal (or (nd::record-latest (nd:find-record first-key id) :quorum-removal) (error "no removal was recorded")))
                   (txid (op:field (op:update-op removal) :new-outpoint-txid))
                   (h (+ *height* 2)))
              (funcall confirm txid h)
              (list :bus bus :a a :keys keys :fresh fresh :la la :id id :d1 d1 :removal removal :h h
                    :deciding (+ h 3)                                  ; signet: final_depth 3
                    :fund fund :confirm confirm :sent sent :bh bh))))))))

(defmacro check-refused (label needle &body body)
  "BODY signals, and what it says holds NEEDLE."
  `(let ((why (handler-case (progn ,@body nil) (error (e) (princ-to-string e)))))
     (check ,label (and why (search ,needle why :test #'char-equal) t)
            (if why (format nil "signalled: ~a" why) "did not signal"))))

(defun fr-drive-seats (w height)
  "At HEIGHT every key's watch runs its seat step.  Returns the node of the ledger's operator."
  (let ((keys (getf w :keys)) (id (getf w :id)))
    (setf *height* height)
    (dolist (n keys) (nd::drive-seats n))
    (let ((op (lg:ledger-operator-key (nd:record-ledger (nd:find-record (first keys) id)))))
      (or (find op keys :key #'nd:node-pubkey :test #'equalp) (error "nobody holds the seat")))))

(defun fr-plan (w winner &optional (new-keys 1))
  "A 3 + 2 quorum without WINNER as ((node . role) ...): the other two members and NEW-KEYS nodes
   new to the vault as members, the standbys as standbys."
  (let* ((l (nd:record-ledger (nd:find-record winner (getf w :id))))
         (by-key (lambda (m) (find (lg:member-pubkey m) (getf w :keys) :key #'nd:node-pubkey :test #'equalp))))
    (append (mapcar (lambda (n) (cons n 0)) (append (remove winner (mapcar by-key (lg:ledger-quorum-members l))) (subseq (getf w :fresh) 0 new-keys)))
            (mapcar (lambda (n) (cons n 1)) (mapcar by-key (lg:ledger-quorum-standbys l))))))

(defun fr-stage (w winner plan)
  "WINNER stages PLAN's keys.  Returns their nodes."
  (let ((wrec (nd:find-record winner (getf w :id))))
    (loop for (n . role) in plan
          do (nd:add-member winner wrec (nd:node-pubkey n) :member-ledger-id (nd::node-member-ledger-hex n) :ruleset "one-vault-v10"
                                                           :role role :succession-max 100000000000))
    (mapcar #'car plan)))

(defun fr-ledger (w n) (nd:record-ledger (nd:find-record n (getf w :id))))

(defun fr-agree-p (w nodes)
  "Every one of NODES holds the ledger at one sequence and one chain hash."
  (let ((tips (mapcar (lambda (n) (let ((r (nd:find-record n (getf w :id))))
                                    (and r (list (lg:ledger-sequence (nd:record-ledger r)) (u:bytes->hex (lg:ledger-chain-tip (nd:record-ledger r)))))))
                      nodes)))
    (and (first tips) (every (lambda (x) (equal x (first tips))) tips))))

(defun fr-logged-p (n needle) (and (find-if (lambda (line) (search needle line)) (nd:node-log n)) t))

(defun fr-check-next-round (w w1 d2 label &key by-request)
  "Round 1's winner W1 was passed over at D2: the checks every such ending shares.  BY-REQUEST: W1's
   watch never runs, and it learns of it when round 2's winner asks for its signature.  Returns
   round 2's winner."
  (let* ((id (getf w :id)) (keys (getf w :keys)) (a (getf w :a)) (wrec (nd:find-record w1 id))
         (other (find-if-not (lambda (n) (eq n w1)) keys)))
    (flet ((gone ()
             (check "the passed-over winner's node operates the ledger no more" (not (nd:record-owned-p wrec)))
             (check-refused "and appends nothing to it" "not our ledger"
               (nd:append-operation w1 wrec (list :type :quorum-remove-member :quorum-member (nd:node-pubkey other)
                                                  :operator-signature (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0))))))
      (unless by-request
        (dolist (n keys) (nd::drive-seats n))
        (check (format nil "~a: at the deadline nobody is seated in its place yet" label)
               (every (lambda (n) (equalp (lg:ledger-operator-key (fr-ledger w n)) (nd:node-pubkey w1))) keys))
        (gone))
      (check-equal "round 2's deciding block is the height round 1 ended at"
                   (subseq (multiple-value-list (nd:succession-round other (nd:find-record other id))) 0 2) (list 2 d2))
      (let* ((w2 (if by-request
                     ;; two keys sign nothing: the seat needs the passed-over winner's own signature
                     (let* ((k2 (progn (setf *height* (+ d2 3)) (nth-value 2 (nd:succession-round other (nd:find-record other id)))))
                            (w2 (find k2 keys :key #'nd:node-pubkey :test #'equalp))
                            (mute (remove w1 (remove w2 keys))))
                       (dolist (n (rest mute)) (setf (getf (nd:node-adversary n) :refuse-cosign) t))
                       (nd::drive-seats w2)
                       (dolist (n mute) (setf (getf (nd:node-adversary n) :refuse-cosign) nil))
                       w2)
                     (fr-drive-seats w (+ d2 3))))
             (su (nd::record-latest (nd:find-record w2 id) :operator-seat)))
        (check "round 2 draws another key, and its node takes the seat"
               (and (not (eq w2 w1)) (equalp (up:update-operator-id su) (nd:node-pubkey w2))))
        (check-equal "its OperatorSeat names round 2's deciding block" (op:field (op:update-op su) :deciding-block-height) d2)
        (check "the vault's keys signed it" (>= (length (up:update-cosignatures su)) 3))
        (when by-request
          (check "the passed-over winner's key among them" (member (nd:node-pubkey w1) (up:update-cosignatures su) :key #'up:cosig-pubkey :test #'equalp))
          (gone))
        (check "every node has round 2's winner as the operator"
               (every (lambda (n) (equalp (lg:ledger-operator-key (fr-ledger w n)) (nd:node-pubkey w2))) (cons a keys)))
        (check "what the passed-over winner staged is dropped, on every node"
               (every (lambda (n) (null (lg:ledger-next-quorum-members (fr-ledger w n)))) (cons a keys)))
        (check "its key stays in the vault" (member (nd:node-pubkey w1) (lg:vault-keys (fr-ledger w w2)) :test #'equalp))
        (check "only round 2's winner operates the ledger"
               (equal (mapcar (lambda (n) (and (nd:record-owned-p (nd:find-record n id)) t)) keys) (mapcar (lambda (n) (eq n w2)) keys)))
        (check "and it stages its own quorum, the passed-over key in it"
               (fr-stage w w2 (list (cons w1 0))))
        (check "every node agrees" (fr-agree-p w (cons a keys)))
        w2))))

(with-gate ("first rotation: the drawn key takes the seat, stages a quorum without itself and rotates")
  (let* ((*height* 5000) (w (fr-world 7100000 "a")) (id (getf w :id)) (a (getf w :a)) (keys (getf w :keys)) (fresh (getf w :fresh))
         (d (getf w :deciding)) (winner (fr-drive-seats w (+ d 3))) (wrec (nd:find-record winner id))
         (old-keys (lg:vault-keys (nd:record-ledger wrec)))
         (owed (lg:total-obligations (nd:record-ledger wrec))))
    (check "the winner operates the ledger, and holds a key of its vault" (and (nd:record-owned-p wrec) (member (nd:node-pubkey winner) old-keys :test #'equalp) t))
    (check-equal "the vacant ledger's books hold only what is owed"
                 (list (lg:ledger-reserves-amount (nd:record-ledger wrec)) (lg:ledger-collateral-amount (nd:record-ledger wrec))) (list owed 0))
    (let* ((plan (fr-plan w winner)) (staged (fr-stage w winner plan)) (new (first fresh)) (staged-at *height*)
           (splice (u:sha256 (hx "f15911ce"))) (splice-spk (nd::p2tr-spk (up:x-only (nd:node-pubkey winner)) (u:octets)))
           (seq (lambda () (lg:ledger-sequence (nd:record-ledger wrec)))) (before (funcall seq)))
      (check "it stages a quorum of 3 + 2 without its own key, one key new to the vault"
             (multiple-value-bind (ms ss) (nd::staged-seats (lg:ledger-next-quorum-members (nd:record-ledger wrec)))
               (and (= (length ms) 3) (= (length ss) 2) (not (member (nd:node-pubkey winner) (append ms ss) :test #'equalp))
                    (member (nd:node-pubkey new) ms :test #'equalp) t)))
      (check-equal "the round is still its own" (nth-value 2 (nd:succession-round (first staged) (nd:find-record (first staged) id))) (nd:node-pubkey winner))
      (funcall (getf w :fund) splice 0 20000 splice-spk)
      (check-refused "before the new key's notice has run no rotation is recorded" "key-notice"
        (progn (nd:rotate-vault winner wrec :ruleset "one-vault-v10" :splice (list splice 0))
               (nd:begin-quorum winner wrec :ruleset "one-vault-v10" :splice-collateral-msats 8000000)))
      ;; the watch: it rotates with the splice-in named for it, and not before the notice has run
      (check-equal "the splice-in is named on the control socket; the rotation is not due yet"
                   (cl-deposits.daemon:handle-command winner (list :first-rotation :ledger id :collateral-sats 8000
                                                                   :splice (format nil "~a:0" (u:bytes->hex (reverse splice)))))
                   "(:STATUS :OK :DUE NIL)")
      (nd::drive-first-rotations winner)
      (check-equal "nor does the watch record one" (funcall seq) before)
      (setf *height* (+ staged-at ov:+key-notice-blocks+ 1))
      (check-refused "without a splice-in the vacant ledger's vault has no collateral to rotate with" "splice funds in"
        (progn (nd:rotate-vault winner wrec :ruleset "one-vault-v10")
               (nd:begin-quorum winner wrec :ruleset "one-vault-v10")))
      ;; one key of the old vault signs nothing: the winner's own signature is the fourth (§4)
      (setf (getf (nd:node-adversary (car (find 1 plan :key #'cdr :from-end t))) :refuse-cosign) t)
      (nd::drive-first-rotations winner)
      (let* ((u (nd::record-latest wrec :quorum-begin)) (o (op:update-op u)) (l (nd:record-ledger wrec))
             (reserves (nd:record-reserves wrec)) (rtxid (first (fr:rotation-rungs o)))
             (signed-by (mapcar #'up:cosig-pubkey (up:update-cosignatures u)))
             (old (ov:build-vault :keys old-keys :network :signet :ledger-hash (op:field (op:update-op (getf w :removal)) :ledger-hash))))
        (check-equal "once the notice has run the watch records the rotation" (funcall seq) (1+ before))
        (check "before D + 2s + w" (< (up:update-block-height u) (+ d (* 2 ov:+succession-blocks+) ov:+key-notice-blocks+)))
        (check-bytes "by the winner" (up:update-operator-id u) (nd:node-pubkey winner))
        (check-equal "with T + 1 = 4 signatures by keys of the old vault, the winner's own among them: it seats a new key"
                     (list (count-if (lambda (k) (member k old-keys :test #'equalp)) signed-by)
                           (and (member (nd:node-pubkey winner) signed-by :test #'equalp) t))
                     (list 4 t))
        (check-bytes "it names the splice-in" (op:field o :splice-in-outpoint) (u:cat splice (u:int->be 0 4)))
        (check "reserves did not fall: they cover what is owed" (>= (op:field o :amount) owed))
        (check "the collateral it brings meets the floor (DEP-05: a fifth of the vault)"
               (>= (* 5 (op:field o :collateral-amount)) (+ (op:field o :amount) (op:field o :collateral-amount))))
        (check "its rungs were signed and rung 0 broadcast" (and (gethash rtxid (getf w :sent)) t))
        (when (gethash rtxid (getf w :sent))
          (let ((tx (btx:parse-tx (cl-consensus.wire:make-reader (gethash rtxid (getf w :sent)))))
                (prev (vector (cons (floor owed 1000) (ov:vault-spk old)) (cons 20000 splice-spk))))
            (check "the move spends the old vault and the splice-in under cl-consensus"
                   (and (= (length (btx:tx-inputs tx)) 2) (rot:verify-spend tx 0 prev) (rot:verify-spend tx 1 prev) t))
            (check "signed by three keys of the old vault" (<= 3 (length (ov:vault-signers tx 0 old)) 5))
            (check-bytes "into the vault of the staged quorum" (btx:txout-script (first (btx:tx-outputs tx))) (rs:reserves-spk reserves))
            (check-equal "which holds the reserves and the collateral the record names"
                         (* 1000 (btx:txout-value (first (btx:tx-outputs tx)))) (+ (op:field o :amount) (op:field o :collateral-amount)))
            (check "every other key's node finds the move answered by the record"
                   (every (lambda (n) (nd::authorised-spend-p n (nd:find-record n id) tx)) (remove winner keys)))
            (funcall (getf w :confirm) rtxid (1+ *height*))
            (incf *height* 2)))
        (check "the succession is over" (and (null (lg:ledger-seated l)) (null (lg:ledger-vacant l)) (null (nd:succession-round winner wrec))))
        (check "the winner's key holds no key of the new vault" (not (member (nd:node-pubkey winner) (lg:vault-keys l) :test #'equalp)))
        (check-equal "the new vault is the staged quorum's" (mapcar #'u:bytes->hex (lg:vault-keys l)) (mapcar #'nd:node-pubkey-hex staged))
        (check "the ledger takes ordinary operations again: a credit, cosigned by the new members"
               (and (nd:credit-onchain winner wrec (getf w :d1) 1000000 :txid (u:sha256 (hx "f1c0ffef"))) t))
        (check-equal "and it is owed" (lg:total-obligations l) (+ owed 1000000))
        (check "every node agrees: the removed operator, the old keys, the new one" (fr-agree-p w (append (list a new) keys)))
        (check "and only the winner operates the ledger"
               (equal (mapcar (lambda (n) (and (nd:record-owned-p (nd:find-record n id)) t)) (append (list a new) keys))
                      (append (list nil nil) (mapcar (lambda (n) (eq n winner)) keys))))))))

(with-gate ("passed over: no full quorum staged by D + s")
  (let* ((*height* 6000) (w (fr-world 7200000 "b")) (id (getf w :id)) (keys (getf w :keys))
         (d (getf w :deciding)) (s ov:+succession-blocks+) (w1 (fr-drive-seats w (+ d 3)))
         (plan (fr-plan w w1)) (other (find-if-not (lambda (n) (eq n w1)) keys)))
    (fr-stage w w1 (subseq plan 0 4))
    (setf *height* (+ d s -1))
    (check-equal "a block before D + s the round is still the winner's, four keys staged"
                 (multiple-value-list (nd:succession-round other (nd:find-record other id))) (list 1 d (nd:node-pubkey w1)))
    (setf *height* (+ d s))
    ;; a winner that goes on regardless: the fifth key, a block late
    (setf (getf (nd:node-adversary w1) :keep-seat) t)
    (check-refused "at D + s its members cosign nothing more of it" "cosignatures" (fr-stage w w1 (subseq plan 4)))
    (check "for it was passed over" (fr-logged-p (car (first plan)) "passed over"))
    (setf (getf (nd:node-adversary w1) :keep-seat) nil)
    (fr-check-next-round w w1 (+ d s) "D + s" :by-request t)))

(with-gate ("passed over: a full quorum staged in time, and no rotation recorded by D + 2s + w")
  (let* ((*height* 7000) (w (fr-world 7300000 "c")) (id (getf w :id)) (keys (getf w :keys))
         (d (getf w :deciding)) (s ov:+succession-blocks+) (end (+ d (* 2 s) ov:+key-notice-blocks+))
         (w1 (fr-drive-seats w (+ d 3))) (wrec (nd:find-record w1 id))
         (plan (fr-plan w w1)) (other (find-if-not (lambda (n) (eq n w1)) keys))
         (splice (u:sha256 (hx "f25911ce"))))
    (fr-stage w w1 plan)
    (funcall (getf w :fund) splice 0 20000 (nd::p2tr-spk (up:x-only (nd:node-pubkey w1)) (u:octets)))
    (setf *height* (+ d s 5))
    (dolist (n keys) (nd::drive-seats n))
    (check "past D + s a winner that staged in time keeps the seat" (nd:record-owned-p wrec))
    (setf *height* (1- end))
    (check-equal "and the round is its own to the last block before D + 2s + w"
                 (multiple-value-list (nd:succession-round other (nd:find-record other id))) (list 1 d (nd:node-pubkey w1)))
    (setf *height* end)
    (setf (getf (nd:node-adversary w1) :keep-seat) t)
    (check-refused "at D + 2s + w the vault's keys sign no rotation of its own" "cosignatures"
      (progn (nd:rotate-vault w1 wrec :ruleset "one-vault-v10" :splice (list splice 0))
             (nd:begin-quorum w1 wrec :ruleset "one-vault-v10")))
    (check "for it was passed over" (fr-logged-p other "passed over"))
    (check "no QuorumBegin of its own is on any replica" (every (lambda (n) (lg:ledger-seated (fr-ledger w n))) keys))
    (setf (getf (nd:node-adversary w1) :keep-seat) nil)
    (nd::set-seat-splice w1 wrec splice 0)
    (nd::drive-first-rotations w1)
    (check "its own watch rotates nothing, and drops the rotation it planned" (and (lg:ledger-seated (fr-ledger w w1)) (null (nd:pending-rotation w1 wrec))))
    (fr-check-next-round w w1 end "D + 2s + w")))

;;; §8.1 as a ledger rule: what a passed-over winner signs is non-conforming, whoever cosigns it.
(with-gate ("passed over: a late staging cosigned anyway is proven, and its signers removed")
  (let* ((*height* 9000) (w (fr-world 7500000 "e")) (id (getf w :id)) (keys (getf w :keys))
         (d (getf w :deciding)) (s ov:+succession-blocks+) (w1 (fr-drive-seats w (+ d 3))) (wrec (nd:find-record w1 id))
         (plan (fr-plan w w1)) (blind (subseq (remove w1 keys) 0 2)) (honest (subseq (remove w1 keys) 2)))
    (fr-stage w w1 (subseq plan 0 4))
    (setf *height* (+ d s))
    ;; a winner that goes on regardless, and publishes what its own fold refuses
    (setf (getf (nd:node-adversary w1) :keep-seat) t (getf (nd:node-adversary w1) :sign-invalid) t)
    (dolist (n blind) (setf (getf (nd:node-adversary n) :cosign-blind) t))
    (let ((before (lg:ledger-sequence (fr-ledger w (first honest)))))
      (fr-stage w w1 (subseq plan 4))
      (let* ((fault (first (nd:record-history wrec)))
             (h1 (first honest)) (hrec (nd:find-record h1 id)) (history (reverse (nd:record-history hrec)))
             (proof (fr:make-non-conforming-update-proof (nd:node-pubkey w1) (u:hex->bytes id) fault))
             (governing (nd::record-latest hrec :quorum-removal)))
        (check-equal "the winner's fifth key, signed at D + s, gathers T signatures: its own and two keys that sign whatever chains"
                     (list (up:update-seq fault) (up:update-block-height fault)
                           (sort (mapcar (lambda (c) (u:bytes->hex (up:cosig-pubkey c))) (up:update-cosignatures fault)) #'string<))
                     (list (1+ before) (+ d s) (sort (mapcar #'nd:node-pubkey-hex (cons w1 blind)) #'string<)))
        (check "no honest replica takes it" (every (lambda (n) (= (lg:ledger-sequence (fr-ledger w n)) before)) honest))
        (check "they call it non-conforming" (every (lambda (n) (fr-logged-p n "NON-CONFORMING")) honest))
        (multiple-value-bind (ok why) (fr:verify-proof proof :history history)
          (check "the update is a NonConformingUpdate of the winner: the fold refuses it" (and ok (search "PASSED-OVER" why) t) (format nil "~a ~a" ok why)))
        (check "each key that cosigned it is proven by a NonConformingCosignature"
               (every (lambda (n) (fr:verify-non-conforming-cosignature
                                 (fr:make-non-conforming-cosignature-proof (nd:node-pubkey n) (u:hex->bytes id) fault (up:update-seq governing)) history))
                      blind))
        (check "a key that did not sign it is not"
               (not (fr:verify-non-conforming-cosignature
                     (fr:make-non-conforming-cosignature-proof (nd:node-pubkey h1) (u:hex->bytes id) fault (up:update-seq governing)) history)))
        ;; the same update a block earlier is the winner's to sign
        (let ((early (up:make-signed-update :operator-id (nd:node-pubkey w1) :ledger-id (u:hex->bytes id) :seq (up:update-seq fault)
                                            :prev-hash (up:update-prev-hash fault) :block-height (+ d s -1) :block-hash (funcall (getf w :bh) (+ d s -1))
                                            :message (up:update-message fault))))
          (up:sign-operator early (nd::node-priv w1))
          (check "signed a block earlier the same update conforms: nothing is proven"
                 (not (fr:verify-proof (fr:make-non-conforming-update-proof (nd:node-pubkey w1) (u:hex->bytes id) early) :history history))))
        ;; the removal.  The vault of a ledger whose operator has not rotated holds no collateral,
        ;; so the removal's move needs a splice-in, which REMOVAL-LADDER does not build yet: the
        ;; record the node's grounds ask for is put to its proof check and to the fold here, not
        ;; signed between nodes.
        (check "every honest key's node verified the proof" (every (lambda (n) (fr-logged-p n "fraud proof NON-CONFORMING-UPDATE")) honest))
        (let* ((l (nd:record-ledger hrec)) (convicted (mapcar #'nd:node-pubkey (cons w1 blind)))
               (hh (u:sha256 (hx "a1"))))
          (multiple-value-bind (removed reason proofs) (nd::pending-removal-terms h1 hrec (gethash id (nd::node-pending-removals h1)))
            (check "its grounds ask for the three keys that signed the fault to leave the vault"
                   (and (= (length removed) 3) (null (set-difference removed convicted :test #'equalp)) (null reason)
                        (search "NonConformingUpdate" proofs) t))
            (multiple-value-bind (ms ss) (lg:keys-left (mapcar #'lg:member-pubkey (lg:ledger-quorum-members l))
                                                       (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys l)) removed)
              (flet ((removal (case reason proofs)
                       (let* ((plan (ov:ledger-removal-plan l case nil 2 5000000))
                              (o (append (list :type :quorum-removal :reserves-id "v2" :spending-txid hh :new-outpoint-txid hh :new-outpoint-vout 0
                                               :ledger-hash (lg:ledger-chain-tip l) :removed-keys removed :removal-proofs proofs
                                               :quorum-members ms :quorum-standbys ss
                                               :amount (ov:plan-reserves-msats plan) :collateral-amount (ov:plan-collateral-msats plan)
                                               :splice-in-outpoint (u:cat hh (u:int->be 0 4)) :splice-in-amount 5000000)
                                         (and reason (list :vacate-reason reason)))))
                         (handler-case (progn (nd::check-removal-proofs h1 hrec o)
                                              (let ((lg::*update-operator* (nd:node-pubkey h1))) (lg:speculate l o *height* (1+ before))))
                           (error (e) (princ-to-string e)))))
                     (left-p (v) (equalp (lg:vault-keys v) (mapcar #'nd:node-pubkey (remove-if (lambda (n) (member n (cons w1 blind))) keys)))))
                (let ((v (removal :vacant nil proofs)))
                  (check "that removal, on the update before the fault and carrying the proof, is the ledger's: two keys are left"
                         (and (lg::ledger-p v) (left-p v)) (format nil "~a" v)))
                (let ((v (removal :fraud 1 proofs)))
                  (check "so is one that vacates the winner's seat for fraud"
                         (and (lg::ledger-p v) (left-p v) (lg:ledger-vacant v) (null (lg:ledger-seated v)) (null (lg:ledger-operator-key v)))
                         (format nil "~a" v)))
                (check "without the proof neither is" (and (stringp (removal :vacant nil "[]")) (stringp (removal :fraud 1 "[]"))))))))))))

(with-gate ("a key that cosigned the staging signs no seat for the next round at D + s")
  (let* ((*height* 8000) (w (fr-world 7400000 "d")) (id (getf w :id)) (keys (getf w :keys)) (a (getf w :a))
         (d (getf w :deciding)) (s ov:+succession-blocks+) (w1 (fr-drive-seats w (+ d 3))) (wrec (nd:find-record w1 id))
         (plan (fr-plan w w1))
         (l (nd:record-ledger wrec))
         (members (remove w1 (mapcar (lambda (m) (find (lg:member-pubkey m) keys :key #'nd:node-pubkey :test #'equalp)) (lg:ledger-quorum-members l))))
         (others (remove w1 keys)))
    (fr-stage w w1 (subseq plan 0 4))
    ;; the update that completes the staging is cosigned, and never reaches the relay
    (check-refused "the winner's last staging update is cosigned and not published" "held back"
      (let ((nd::*before-publish-hook* (lambda (n r u) (declare (ignore r u)) (when (eq n w1) (error "held back")))))
        (fr-stage w w1 (subseq plan 4))))
    (let ((held (first (nd:record-history wrec))))
      (check "no other node holds it" (every (lambda (n) (= (lg:ledger-sequence (fr-ledger w n)) (1- (up:update-seq held)))) (remove w1 keys)))
      (setf *height* (+ d s 3))
      (let* ((w2 (find (ov:draw-winner (u:hex->bytes id) (funcall (getf w :bh) (+ d s)) (mapcar #'nd:node-pubkey members))
                       members :key #'nd:node-pubkey :test #'equalp))
             (m (find-if-not (lambda (n) (eq n w2)) members))
             (seat (list :type :operator-seat :removal-hash (up:content-hash (getf w :removal))
                         :deciding-block-hash (funcall (getf w :bh) (+ d s)) :deciding-block-height (+ d s))))
        (check "by their replicas alone the round ended at D + s: four keys staged, and round 2 draws another key"
               (every (lambda (n) (not (nd::round-progress (nd:find-record n id) (nd:node-pubkey w1) d))) others))
        ;; every key of the vault answered the cosign request, the standbys too
        (check-equal "the keys that cosigned the staging read round 1 still"
                     (mapcar (lambda (n) (multiple-value-list (nd:succession-round n (nd:find-record n id)))) others)
                     (make-list 4 :initial-element (list 1 d (nd:node-pubkey w1))))
        (dolist (n keys) (nd::drive-seats n))
        (check "so the key round 2 would draw does not take the seat" (every (lambda (n) (equalp (lg:ledger-operator-key (fr-ledger w n)) (nd:node-pubkey w1))) keys))
        (check-refused "and the other signs no OperatorSeat for round 2" "is not round 1"
          (nd::check-operator-seat m (nd:find-record m id) seat (nd:node-pubkey w2)))
        (check "the winner still operates the ledger" (progn (nd::drive-seats w1) (nd:record-owned-p wrec)))
        ;; the update arrives after all
        (bus:bus-publish (getf w :bus) (w:update-event (nd::node-keypair w1) held))
        (check "once the update is published every node holds the staging, and agrees" (fr-agree-p w (cons a keys)))
        (check "and reads round 1 from its replica" (every (lambda (n) (nd::round-progress (nd:find-record n id) (nd:node-pubkey w1) d)) others))))))

;;; §8.4: the update that completes a winner's staging is signed by T of the vault's keys, so any
;;; T signers of the next round's seat include one that knows the staging was complete.
(with-gate ("the staging is completed by T keys of the vault, and they sign no seat for the next round")
  (let* ((*height* 9500) (w (fr-world 7600000 "f")) (id (getf w :id)) (keys (getf w :keys)) (a (getf w :a))
         (d (getf w :deciding)) (s ov:+succession-blocks+) (w1 (fr-drive-seats w (+ d 3))) (wrec (nd:find-record w1 id))
         (plan (fr-plan w w1)) (l (nd:record-ledger wrec))
         (standbys (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys l)))
         ;; the other four keys, standbys first: the first two are never a majority of the members
         (others (stable-sort (remove w1 (copy-list keys)) #'> :key (lambda (n) (if (member (nd:node-pubkey n) standbys :test #'equalp) 1 0))))
         (signers (subseq others 0 2)) (rest (subseq others 2)))
    (flet ((mute (ns v) (dolist (n ns) (setf (getf (nd:node-adversary n) :refuse-cosign) v))))
      (fr-stage w w1 (subseq plan 0 4))
      (check-equal "the update that would complete the staging asks for 3 of the vault's 5 keys"
                   (let ((r (multiple-value-list (lg:cosign-requirement l (list :type :quorum-add-member :quorum-member (nd:node-pubkey (car (fifth plan)))
                                                                                   :role (cdr (fifth plan)))
                                                                        *height*))))
                     (list (first r) (length (second r))))
                   '(3 5))
      (mute (cdr others) t)
      (check-refused "with one key beside the winner's it is not completed" "cosignatures" (fr-stage w w1 (subseq plan 4)))
      (check "nothing was staged" (= (length (lg:ledger-next-quorum-members l)) 4))
      (mute (cdr others) nil)
      ;; two keys that are no majority of the members sign it with the winner; it is not published
      (mute rest t)
      (check-refused "with two it is: T keys of the vault, the winner's own among them" "held back"
        (let ((nd::*before-publish-hook* (lambda (n r u) (declare (ignore r u)) (when (eq n w1) (error "held back")))))
          (fr-stage w w1 (subseq plan 4))))
      (mute rest nil)
      (let ((held (first (nd:record-history wrec))))
        (check-equal "the winner's signature and theirs are on it"
                     (sort (mapcar (lambda (c) (u:bytes->hex (up:cosig-pubkey c))) (up:update-cosignatures held)) #'string<)
                     (sort (mapcar #'nd:node-pubkey-hex (cons w1 signers)) #'string<))
        (check "the winner's replica holds a full staging" (lg:staged-full-p (lg:ledger-next-quorum-members (nd:record-ledger wrec)) (nd:node-pubkey w1)))
        (setf *height* (+ d s 3))
        (let* ((k2 (nth-value 2 (nd:succession-round (first rest) (nd:find-record (first rest) id))))
               (seat (list :type :operator-seat :removal-hash (up:content-hash (getf w :removal))
                           :deciding-block-hash (funcall (getf w :bh) (+ d s)) :deciding-block-height (+ d s))))
          (check-equal "the two keys that did not sign read round 2 from their replicas"
                       (mapcar (lambda (n) (subseq (multiple-value-list (nd:succession-round n (nd:find-record n id))) 0 2)) rest)
                       (make-list 2 :initial-element (list 2 (+ d s))))
          (check "and would sign its winner's seat"
                 (every (lambda (n) (or (equalp (nd:node-pubkey n) k2) (nd::check-operator-seat n (nd:find-record n id) seat k2))) rest))
          (check-equal "the two that signed read round 1 still"
                       (mapcar (lambda (n) (multiple-value-list (nd:succession-round n (nd:find-record n id)))) signers)
                       (make-list 2 :initial-element (list 1 d (nd:node-pubkey w1))))
          (dolist (n signers)
            (check-refused "and sign no OperatorSeat for round 2" "is not round 1" (nd::check-operator-seat n (nd:find-record n id) seat k2)))
          (dolist (n keys) (nd::drive-seats n))
          (check "so no seat for round 2 gathers T signatures: the winner is still the operator everywhere"
                 (every (lambda (n) (equalp (lg:ledger-operator-key (fr-ledger w n)) (nd:node-pubkey w1))) keys))
          (check "and still operates the ledger" (nd:record-owned-p wrec))
          (bus:bus-publish (getf w :bus) (w:update-event (nd::node-keypair w1) held))
          (check "once the update is published every node holds the staging, and agrees" (fr-agree-p w (cons a keys))))))))

(report)
