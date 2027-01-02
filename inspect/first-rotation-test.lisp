;;;; inspect/first-rotation-test.lisp — DEP-23 §8.4-8.5 between nodes: the key a succession draws
;;;; takes the seat, stages a quorum without itself, and rotates the vault away from its own key;
;;;; and §8.1: a winner that misses either deadline is passed over.

(load (merge-pathnames "first-rotation-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(in-package #:cl-deposits.test)
(load (merge-pathnames "custody-agrees.lisp" (or *load-truename* *default-pathname-defaults*)))

(defmacro check-refused (label needle &body body)
  "BODY signals, and what it says holds NEEDLE."
  `(let ((why (handler-case (progn ,@body nil) (error (e) (princ-to-string e)))))
     (check ,label (and why (search ,needle why :test #'char-equal) t)
            (if why (format nil "signalled: ~a" why) "did not signal"))))

;;; Every reading of a succession's round in this file is made twice: with the rounds the node
;;; remembers as ended, and afresh.  The two must agree (the check is at the end).
(defvar *rounds-read* 0)
(defvar *rounds-resumed* 0 "readings that began past round 1, from remembered rounds")
(defvar *rounds-differ* '())
(sb-int:encapsulate 'nd:succession-round 'fresh-too
  (lambda (f node rec &rest more)
    (flet ((kept () (length (cdr (gethash (nd::seat-table-key node rec) nd::*settled-rounds*))))
           (read-it () (handler-case (multiple-value-list (apply f node rec more)) (error (e) (list :error (princ-to-string e))))))
      (let* ((before (kept))
             (ours (read-it))
             (fresh (let ((nd::*settled-rounds* (make-hash-table :test #'equal :synchronized t))) (read-it))))
        (incf *rounds-read*)
        (when (and (plusp before) (integerp (first ours)) (> (first ours) 1)) (incf *rounds-resumed*))
        (unless (equalp ours fresh) (push (list ours fresh) *rounds-differ*))
        (if (eq (first ours) :error) (error "~a" (second ours)) (values-list ours))))))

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
      ;; an outpoint is looked at when it is named: one the chain does not show, and one of another key
      (check-refused "an outpoint our chain does not show is not named" "nothing is named"
        (nd::check-named-splice winner wrec splice 7))
      (funcall (getf w :fund) splice 1 20000 (ov:pay-to-key-spk (nd:node-pubkey new)))
      (check-refused "nor is one that pays another key" "does not pay our own key"
        (nd::check-named-splice winner wrec splice 1))
      (check-equal "the splice-in is named on the control socket; the rotation is not due yet"
                   (let ((r (cl-deposits.daemon:handle-command winner (list :first-rotation :ledger id :collateral-sats 8000
                                                                           :splice (format nil "~a:0" (u:bytes->hex (reverse splice)))))))
                     (subseq r 0 (min (length r) 34)))
                   "(:STATUS :OK :DUE NIL :SATS 20000 ")
      (nd::drive-first-rotations winner)
      (check-equal "nor does the watch record one" (funcall seq) before)
      (setf *height* (+ staged-at ov:+key-notice-blocks+ 1))
      (check-refused "without a splice-in the vacant ledger's vault has no collateral to rotate with" "splice funds in"
        (progn (nd:rotate-vault winner wrec :ruleset "one-vault-v10")
               (nd:begin-quorum winner wrec :ruleset "one-vault-v10")))
      ;; one key of the old vault signs nothing: the winner's own signature is the fourth (§4)
      (setf (getf (nd:node-adversary (car (find 1 plan :key #'cdr :from-end t))) :refuse-cosign) t)
      ;; DEP-20 §4: the operator's witness for input 1 of every rung comes with the request, and a key
      ;; verifies it against the rungs it rebuilds before it signs the QuorumBegin: a recorded
      ;; rotation must be broadcastable
      (loop for (how label needle) in '((:withheld "no signature on its splice-in" "and none came")
                                        (:forged "a signature on its splice-in that is not the operator's" "does not verify for rung 0"))
            do (setf (getf (nd:node-adversary winner) :splice-witnesses) how)
               (nd::drive-first-rotations winner)
               (check-equal (format nil "a rotation asked for with ~a is not recorded" label) (funcall seq) before)
               (check "the keys asked refused, and their logs say why"
                      (<= 3 (count-if (lambda (n) (fr-logged-p n needle)) (remove winner keys)))))
      (remf (nd:node-adversary winner) :splice-witnesses)
      (let ((carried nil))
        (sb-int:encapsulate 'nd::check-splice-witnesses 'fr-carried
                            (lambda (f &rest args) (setf carried (sixth args)) (apply f args)))
        (unwind-protect (nd::drive-first-rotations winner)
          (sb-int:unencapsulate 'nd::check-splice-witnesses 'fr-carried))
        (setf (getf w :carried) carried))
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
            (check "input 1's witness is the one the request carried, which the keys verified before they signed the QuorumBegin"
                   (let ((carried (getf w :carried)))
                     (and (vectorp carried) (= (length carried) (/ (length (op:field o :rotation-rungs)) 32))
                          (equal (mapcar #'u:bytes->hex (second (btx:tx-witnesses tx))) (coerce (aref carried 0) 'list)))))
            (check "signed by three keys of the old vault" (<= 3 (length (ov:vault-signers tx 0 old)) 5))
            (check-bytes "into the vault of the staged quorum" (btx:txout-script (first (btx:tx-outputs tx))) (rs:reserves-spk reserves))
            (check-equal "which holds the reserves and the collateral the record names"
                         (* 1000 (btx:txout-value (first (btx:tx-outputs tx)))) (+ (op:field o :amount) (op:field o :collateral-amount)))
            (check "every other key's node finds the move answered by the record"
                   (every (lambda (n) (nd::authorised-spend-p n (nd:find-record n id) tx)) (remove winner keys)))
            (funcall (getf w :confirm) rtxid (1+ *height*))
            (incf *height* 2)
            ;; DEP-06 §Spend challenge: the move has confirmed, and its splice-in is spent with it.  A
            ;; judge rebuilds it from the record and the spend, whose inputs say what the splice-in held.
            (let ((spend (list :tx (u:bytes->hex (btx:serialize-tx tx)) :prevouts (coerce prev 'list) :height (1- *height*)
                               :block-hash (funcall (getf w :bh) (1- *height*))))
                  (gseq (up:update-seq (getf w :removal))))
              (check "the splice-in is spent on every node's chain"
                     (null (funcall (nd:node-chain-fn winner) splice 0)))
              (check "once the move has confirmed every key's watch still finds it answered: no key that signed its rungs, none that did not, nor the key it seats challenges it"
                     (notany (lambda (n) (nd::note-vault-spend n (nd:find-record n id) spend gseq)) (append keys (list new a))))
              (check "and the record answers it, rebuilt"
                     (every (lambda (n) (let ((r (nd:find-record n id)))
                                          (and (nd::spend-answered-p n id tx gseq (nd::spent-vault n r gseq) :prevouts (coerce prev 'list)) t)))
                            (append keys (list new a))))
              ;; a record that names the spend and another splice-in does not rebuild it: said of the
              ;; record, with no chain asked
              (check "a spend that does not spend the splice-in its record names is not rebuilt from it"
                     (let* ((r (nd:find-record (first staged) id))
                            (lie (btx:parse-tx (cl-consensus.wire:make-reader (btx:serialize-tx tx)))))
                       (setf (btx:txin-prev-index (second (btx:tx-inputs lie))) 7)
                       (not (nd::answer-rebuilds-p (first staged) id (nd::record-latest r :quorum-begin) lie))))
              ;; DEP-06 §Spend challenge: a key signs a rung only as the rebuild of a final record, so a
              ;; spend its own key signed is authorised whatever its judge finds later.  A judge at
              ;; fault (here: nothing rebuilds) makes it challenge nothing and accuse nobody.
              (let* ((signed (ov:vault-signers tx 0 old))
                     (signer (find-if (lambda (n) (member (up:x-only (nd:node-pubkey n)) signed :test #'equalp)) keys))
                     (other (find-if-not (lambda (n) (member (up:x-only (nd:node-pubkey n)) signed :test #'equalp)) keys))
                     (prevs (mapcar (lambda (pv) (format nil "~a:~a" (car pv) (u:bytes->hex (cdr pv)))) (coerce prev 'list)))
                     (table (nd::node-reported-vault-spend signer)) (sent 0))
                (flet ((entry () (loop for e being the hash-values of table using (hash-key k)
                                       when (and (listp e) (equal (getf e :tx) (getf spend :tx))) return (values e k))))
                  (check "its own signature on the spend is known to a key that signed, and to no other"
                         (and (nd::own-signed-spend-p signer (nd:record-history (nd:find-record signer id)) gseq tx prevs)
                              (not (nd::own-signed-spend-p other (nd:record-history (nd:find-record other id)) gseq tx prevs))))
                  (sb-int:encapsulate 'nd::answer-rebuilds-p 'fr-fault (lambda (f &rest args) (declare (ignore f args)) nil))
                  (sb-int:encapsulate 'nd::broadcast-fraud 'fr-count (lambda (f &rest args) (declare (ignore f args)) (incf sent) nil))
                  (unwind-protect
                       (progn
                         (nd::note-vault-spend signer (nd:find-record signer id) spend gseq)
                         (multiple-value-bind (e k) (entry)
                           (check "a key whose judge does not rebuild a move it signed itself opens no challenge of it"
                                  (and e (getf e :done) (null (getf e :challenge)) t))
                           (check "and says that its judgement disagrees with its own conduct"
                                  (fr-logged-p signer "DISAGREES WITH OUR OWN CONDUCT"))
                           (nd::publish-owed-vault-spends signer)
                           ;; what a node before this rule kept owed: proven at the next pass
                           (when e
                             (setf (gethash k table)
                                   (list* :form :unanchored :published '()
                                          (loop for (p v) on e by #'cddr unless (member p '(:done :own :form :published)) append (list p v))))
                             (nd::publish-owed-vault-spends signer)
                             (remhash k table))
                           (check-equal "and it proves the spend against none of its co-signers" sent 0)))
                    (sb-int:unencapsulate 'nd::answer-rebuilds-p 'fr-fault)
                    (sb-int:unencapsulate 'nd::broadcast-fraud 'fr-count)))))))
        (check "the succession is over" (and (null (lg:ledger-seated l)) (null (lg:ledger-vacant l)) (null (nd:succession-round winner wrec))))
        (check "the winner's key holds no key of the new vault" (not (member (nd:node-pubkey winner) (lg:vault-keys l) :test #'equalp)))
        (check-equal "the new vault is the staged quorum's" (mapcar #'u:bytes->hex (lg:vault-keys l)) (mapcar #'nd:node-pubkey-hex staged))
        (check "the ledger takes ordinary operations again: a credit, cosigned by the new members"
               (and (nd:credit-onchain winner wrec (getf w :d1) 1000000 :txid (u:sha256 (hx "f1c0ffef"))) t))
        (check-equal "and it is owed" (lg:total-obligations l) (+ owed 1000000))
        (custody-agrees "a winner's first rotation, and a payment since" (getf w :bus) id)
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
        ;; the removal: what the node's grounds ask for, put to its proof check and to the fold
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
                ;; §5, §7: passed over, the winner is the operator no longer.  A removal for fraud
                ;; finds no operator to remove; before it was passed over that was the removal due.
                (let ((v (removal :vacant 1 proofs)))
                  (check "one that names fraud (vacate_reason 1) is not: the winner was passed over, and there is no operator to remove"
                         (and (stringp v) (search "LEDGER-VACANT" v) t)
                         (format nil "~a" v)))
                (check "without the proof neither is" (and (stringp (removal :vacant nil "[]")) (stringp (removal :fraud 1 "[]")))))
              ;; between nodes.  The vault of a ledger whose operator has not rotated holds no
              ;; collateral, so the removal's move takes a splice-in from the key that records it.
              (let* ((rk (find 0 honest :key (lambda (n) (nd::removal-turn n (nd:find-record n id) removed))))
                     (rrec (nd:find-record rk id))
                     (old (multiple-value-bind (r txid vout sats) (nd::named-reserves rk rrec)
                            (declare (ignore txid vout))
                            (cons sats (rs:reserves-spk r))))
                     (splice (u:sha256 (hx "5911ce0b"))) (splice-spk (ov:pay-to-key-spk (nd:node-pubkey rk))))
                (dolist (n honest) (nd::drive-removals n))
                (check "no removal is recorded: the vault cannot pay the move's fee, and the key whose turn it is was named no splice-in"
                       (and (every (lambda (n) (= (lg:ledger-sequence (fr-ledger w n)) before)) honest)
                            (fr-logged-p rk "it needs a splice-in, and we were named no outpoint")))
                (funcall (getf w :fund) splice 0 3000 splice-spk)
                (check-equal "an outpoint of its own is named on the control socket"
                             (cl-deposits.daemon:handle-command rk (list :removal-splice :ledger id
                                                                         :splice (format nil "~a:0" (u:bytes->hex (reverse splice)))))
                             "(:STATUS :OK :SATS 3000 :CONFIRMATIONS 6)")
                (dolist (n honest) (nd::drive-removals n))
                (let* ((u (nd::record-latest rrec :quorum-removal)) (o (op:update-op u))
                       (txid (op:field o :new-outpoint-txid))
                       (bytes (gethash txid (getf w :sent)))
                       (tx (and bytes (btx:parse-tx (cl-consensus.wire:make-reader bytes))))
                       (fee (* 2 (ov:removal-vsize 5 0 t))))
                  (check-equal "the removal is recorded by that key, on the update before the fault"
                               (list (u:bytes->hex (up:update-operator-id u)) (up:update-seq u)) (list (nd:node-pubkey-hex rk) (1+ before)))
                  (check-equal "it removes the winner and the two keys that cosigned the fault, with no vacate_reason: the seat was lost at D + s"
                               (list (sort (mapcar #'u:bytes->hex (op:field o :removed-keys)) #'string<) (op:field o :vacate-reason))
                               (list (sort (mapcar #'u:bytes->hex convicted) #'string<) nil))
                  (check-equal "and names the splice-in: the outpoint and its value"
                               (list (u:bytes->hex (op:field o :splice-in-outpoint)) (op:field o :splice-in-amount))
                               (list (u:bytes->hex (u:cat splice (u:int->be 0 4))) 3000000))
                  (check "T keys of the five-key vault signed the record" (>= (length (up:update-cosignatures u)) 3))
                  (check "its move was signed and broadcast" (and tx t))
                  (when tx
                    (check-equal "two inputs, the vault and the splice-in, replaceable"
                                 (mapcar (lambda (in) (list (u:bytes->hex (btx:txin-prev-hash in)) (btx:txin-prev-index in) (btx:txin-sequence in)))
                                         (btx:tx-inputs tx))
                                 (list (list (u:bytes->hex (op:field (op:update-op governing) :new-outpoint-txid)) 0 #xfffffffd)
                                       (list (u:bytes->hex splice) 0 #xfffffffd)))
                    (check-equal "two outputs: the vault of the two keys left takes V + X - fee, and the anchor"
                                 (mapcar #'btx:txout-value (btx:tx-outputs tx)) (list (- (+ (car old) 3000) fee) 0))
                    (check-bytes "anchored at the update the removal extends" (rot:anchor-of tx) (up:update-prev-hash u))
                    (check "both inputs verify under cl-consensus: the vault's by its keys, the splice-in by the recorder's"
                           (let ((spent (vector old (cons 3000 splice-spk))))
                             (and (rot:verify-spend tx 0 spent) (rot:verify-spend tx 1 spent))))
                    (check-equal "the ledger's reserves are the new vault, and it has no collateral"
                                 (list (lg:ledger-reserves-amount (fr-ledger w rk)) (lg:ledger-collateral-amount (fr-ledger w rk)))
                                 (list (* 1000 (- (+ (car old) 3000) fee)) 0))
                    (check "reserves did not fall" (>= (lg:ledger-reserves-amount (fr-ledger w rk)) (* 1000 (car old))))
                    (check "the recorder said what the outpoint brought beyond the shortfall"
                           (fr-logged-p rk (format nil "takes a splice-in of 3000: ~a covers the shortfall" fee)))
                    (funcall (getf w :confirm) txid (+ d s 1))
                    (check "once it is mined, every honest key finds the spend answered by the record"
                           (every (lambda (n) (nd::authorised-spend-p n (nd:find-record n id) tx)) honest)))
                  (check "the honest replicas agree, and their vault is the two keys left" (and (fr-agree-p w honest) (equalp (lg:vault-keys (fr-ledger w rk)) (mapcar #'nd:node-pubkey honest))))
                  ;; §7: vacant again from the height the winner was passed over; round 2 goes on
                  (check "the removed winner is no key of the vault, and its seat is lost"
                         (every (lambda (n) (nd::passed-over-p n (nd:find-record n id))) honest))
                  (setf *height* (+ d s 3))
                  (check-equal "round 2's deciding block is the height round 1 ended at"
                               (subseq (multiple-value-list (nd:succession-round rk rrec)) 0 2) (list 2 (+ d s)))
                  ;; §7: a removal changes only who is seated when a LATER deciding block is mined.
                  ;; Round 2's was mined at D + s, where the fault was signed: it may draw a key
                  ;; since removed, which can take no seat, and the round after draws from the keys left.
                  (let* ((left (mapcar #'nd:node-pubkey honest))
                         (rounds (loop for r from 2 to 4
                                       do (setf *height* (+ d (* (1- r) s) 3))
                                       collect (nth-value 2 (nd:succession-round rk rrec))
                                       do (dolist (n honest) (nd::drive-seats n))
                                       until (lg:ledger-vacant (fr-ledger w rk))
                                       until (member (lg:ledger-operator-key (fr-ledger w rk)) left :test #'equalp)))
                         (su (nd::record-latest rrec :operator-seat)))
                    (check "the draw goes on: no round seats a removed key, and the first that draws one of the two keys left seats it"
                           (and (every (lambda (k) (member k convicted :test #'equalp)) (butlast rounds))
                                (member (car (last rounds)) left :test #'equalp)
                                (equalp (up:update-operator-id su) (car (last rounds))))
                           (format nil "~a" (mapcar (lambda (k) (and k (subseq (u:bytes->hex k) 0 8))) rounds)))
                    (check-equal "its OperatorSeat names that round's deciding block, and both keys left signed it"
                                 (list (op:field (op:update-op su) :deciding-block-height) (length (up:update-cosignatures su)))
                                 (list (+ d (* (length rounds) s)) 2))
                    (check "every honest node has it as the operator"
                           (every (lambda (n) (equalp (lg:ledger-operator-key (fr-ledger w n)) (up:update-operator-id su))) honest))))))))))))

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
        ;; DEP-23 §8.3: an OperatorSeat's recorder is compared with the winner by x
        (let ((seat1 (list :type :operator-seat :removal-hash (up:content-hash (getf w :removal))
                           :deciding-block-hash (funcall (getf w :bh) d) :deciding-block-height d))
              (other-form (lambda (k) (let ((c (copy-seq k))) (setf (aref c 0) (logxor 1 (aref c 0))) c))))
          (check "round 1's winner is the recorder its seat wants"
                 (ignore-errors (nd::check-operator-seat m (nd:find-record m id) seat1 (nd:node-pubkey w1))))
          (check "and so is the same key in its other form: recorder and winner are compared by x"
                 (ignore-errors (nd::check-operator-seat m (nd:find-record m id) seat1 (funcall other-form (nd:node-pubkey w1)))))
          (check-refused "another key in either form is not" "draws"
            (nd::check-operator-seat m (nd:find-record m id) seat1 (funcall other-form (nd:node-pubkey w2)))))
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

;;; §6 and Limits: a vacant ledger with no stake cannot pay a fee, so a removal there takes a
;;; splice-in from the key that records it (DEP-20 §4: every signer looks the outpoint up itself).
(with-gate ("a vacant ledger with no stake: a key is removed by a removal with a splice-in")
  (let* ((*height* 12000) (w (fr-world 7700000 "f")) (id (getf w :id)) (keys (getf w :keys))
         (vacating (getf w :removal)) (bad (third keys)) (rest (remove bad keys))
         (proof (fr-cosigned-twice w bad))
         (rk (find 0 rest :key (lambda (n) (nd::removal-turn n (nd:find-record n id) (list (nd:node-pubkey bad))))))
         (rrec (nd:find-record rk id)) (signers (remove rk keys))
         (seqs (lambda () (mapcar (lambda (n) (lg:ledger-sequence (fr-ledger w n))) keys)))
         (before (funcall seqs))
         (owed (lg:total-obligations (nd:record-ledger rrec)))
         (old (multiple-value-bind (r txid vout sats) (nd::named-reserves rk rrec)
                (declare (ignore txid vout))
                (cons sats (rs:reserves-spk r))))
         (splice (u:sha256 (hx "5911ce0a"))) (splice-spk (ov:pay-to-key-spk (nd:node-pubkey rk)))
         (fee (* 2 (ov:removal-vsize 5 0 t)))
         (cf (nd::node-chain-fn rk)))
    (check-equal "the ledger is vacant and its vault holds only what is owed: no stake"
                 (list (and (lg:ledger-vacant (nd:record-ledger rrec)) t) (lg:ledger-collateral-amount (nd:record-ledger rrec)) (* 1000 (car old)))
                 (list t 0 owed))
    (dolist (n (remove rk rest)) (nd::handle-operator-fraud n proof))
    (nd::handle-operator-fraud rk proof)
    (check-equal "the proof convicts the key that cosigned both updates, which extend different updates, and asks for it to leave the vault"
                 (multiple-value-bind (removed reason) (nd::pending-removal-terms rk rrec (gethash id (nd::node-pending-removals rk)))
                   (list (mapcar #'u:bytes->hex removed) reason))
                 (list (list (nd:node-pubkey-hex bad)) nil))
    (check-equal "with no splice-in named the removal is not recorded" (funcall seqs) before)
    (check "and the log of the key whose turn it is says why"
           (fr-logged-p rk "not recorded: node: removal: nothing pays the fee; it needs a splice-in, and we were named no outpoint"))
    (funcall (getf w :fund) splice 0 2000 splice-spk)
    (nd::set-removal-splice rk rrec splice 0)
    ;; DEP-20 §4: the outpoint is confirmed, unspent and of the stated value on each signer's own chain
    (loop for (label needle lie) in (list (list "spent" "is spent or unknown" nil)
                                          (list "unconfirmed" "the splice-in outpoint has 0 of"
                                                (list :value-sats 2000 :confirmations 0 :spk splice-spk))
                                          (list "of another value" "splice_in_amount_msats is not the outpoint's value"
                                                (list :value-sats 1999 :confirmations 6 :spk splice-spk)))
          do (dolist (n signers)
               (setf (nd::node-chain-fn n)
                     (let ((lie lie))
                       (lambda (txid vout &optional mempool)
                         (if (and (equalp txid splice) (eql vout 0)) lie (funcall cf txid vout mempool))))))
             (nd::drive-removals rk)
             (check-equal (format nil "an outpoint ~a on the signers' chain: the record gathers no signature but its recorder's" label)
                          (funcall seqs) before)
             (check "each signer's log says why" (every (lambda (n) (fr-logged-p n needle)) signers)))
    (dolist (n signers) (setf (nd::node-chain-fn n) cf))
    ;; §6: the recorder's witness for input 1 comes with the request, and a key verifies it against
    ;; the rung it rebuilds before it signs the record: a recorder that never signs its own input
    ;; binds nobody (§4)
    (loop for (how label needle) in '((:withheld "no signature on the splice-in" "and none came")
                                      (:forged "a signature on the splice-in that is not its recorder's" "does not verify for rung 0"))
          do (setf (getf (nd:node-adversary rk) :splice-witnesses) how)
             (nd::drive-removals rk)
             (check-equal (format nil "a request with ~a: the record gathers no signature but its recorder's" label)
                          (funcall seqs) before)
             (check "every key refused, and its log says why" (every (lambda (n) (fr-logged-p n needle)) signers)))
    (remf (nd:node-adversary rk) :splice-witnesses)
    (nd::drive-removals rk)
    (let* ((u (nd::record-latest rrec :quorum-removal)) (o (op:update-op u))
           (txid (op:field o :new-outpoint-txid))
           (bytes (gethash txid (getf w :sent)))
           (tx (and bytes (btx:parse-tx (cl-consensus.wire:make-reader bytes)))))
      (check-equal "with the outpoint there, the removal is recorded by the key whose turn it is, and every key's node takes it"
                   (list (u:bytes->hex (up:update-operator-id u)) (funcall seqs))
                   (list (nd:node-pubkey-hex rk) (mapcar #'1+ before)))
      (check-equal "it removes the convicted key and no operator"
                   (list (mapcar #'u:bytes->hex (op:field o :removed-keys)) (op:field o :vacate-reason))
                   (list (list (nd:node-pubkey-hex bad)) nil))
      (check-equal "and names the splice-in: the outpoint and its value"
                   (list (u:bytes->hex (op:field o :splice-in-outpoint)) (op:field o :splice-in-amount))
                   (list (u:bytes->hex (u:cat splice (u:int->be 0 4))) 2000000))
      (check "its move was signed and broadcast: one rung" (and tx (= (length (fr:rotation-rungs o)) 1)))
      (when tx
        (check-equal "input 0 is the vault and input 1 the splice-in, both replaceable"
                     (mapcar (lambda (in) (list (u:bytes->hex (btx:txin-prev-hash in)) (btx:txin-prev-index in) (btx:txin-sequence in)))
                             (btx:tx-inputs tx))
                     (list (list (u:bytes->hex (op:field (op:update-op vacating) :new-outpoint-txid)) 0 #xfffffffd)
                           (list (u:bytes->hex splice) 0 #xfffffffd)))
        (check-equal "output 0, the vault of the four keys left, is V + X - fee; the anchor is last, and there is no other"
                     (mapcar #'btx:txout-value (btx:tx-outputs tx)) (list (- (+ (car old) 2000) fee) 0))
        (check-bytes "anchored at the update the removal extends" (rot:anchor-of tx) (up:update-prev-hash u))
        (check "both inputs verify under cl-consensus: the vault's by its keys, the splice-in by the recorder's key"
               (let ((spent (vector old (cons 2000 splice-spk))))
                 (and (rot:verify-spend tx 0 spent) (rot:verify-spend tx 1 spent))))
        (check "input 1's witness is the one the request carried, which the keys verified before they signed the record"
               (let ((sent (gethash (u:bytes->hex txid) nd::*removal-splice-witnesses*)))
                 (and sent (equalp (second (btx:tx-witnesses tx)) (first sent)))))
        (check "the splice-in paid the fee: reserves are the new vault and cover what is owed"
               (let ((l (fr-ledger w rk)))
                 (and (= (lg:ledger-reserves-amount l) (* 1000 (- (+ (car old) 2000) fee))) (>= (lg:ledger-reserves-amount l) owed)
                      (zerop (lg:ledger-collateral-amount l)))))
        (check "the recorder said what the outpoint brought beyond the shortfall"
               (fr-logged-p rk (format nil "takes a splice-in of 2000: ~a covers the shortfall, and the ~a beyond it" fee (- 2000 fee))))
        (funcall (getf w :confirm) txid (+ *height* 1))
        (check "once it is mined and the outpoint spent, every key left finds the spend answered by the record"
               (every (lambda (n) (nd::authorised-spend-p n (nd:find-record n id) tx)) rest)))
      (check "the ledger is still vacant, and its vault is the four keys left"
             (every (lambda (n) (let ((l (fr-ledger w n)))
                                  (and (lg:ledger-vacant l) (null (set-exclusive-or (lg:vault-keys l) (mapcar #'nd:node-pubkey rest) :test #'equalp)))))
                    rest))
      (check "the splice-in named is spent with the removal: nothing is left to use again"
             (null (gethash (nd::seat-table-key rk rrec) nd::*removal-splices*)))
      ;; §7: the removal does not alter the rounds; it changes who can be drawn
      (let* ((winner (fr-drive-seats w (+ (getf w :deciding) 3)))
             (su (nd::record-latest rrec :operator-seat)))
        (check "the draw proceeds: round 1 seats one of the four keys left, with T of their signatures"
               (and (member winner rest) su (>= (length (up:update-cosignatures su)) 3)
                    (eql (op:field (op:update-op su) :deciding-block-height) (getf w :deciding))))
        (check "the keys left agree" (fr-agree-p w rest))))))

;;; DEP-23 §5: a winner seated and not yet passed over is the ledger's operator, and holds a key of
;;; its vault.  Convicted then, it is removed as the operator it is: a removal for fraud
;;; (vacate_reason 1) that removes its key.  It brought no collateral, so nothing is split; the
;;; ledger is vacant again and succession starts again from that removal's confirmation.
(with-gate ("a seated winner that signs twice before it is passed over is removed for fraud with its key, and succession starts again")
  (let* ((*height* 14000) (w (fr-world 7900000 "g")) (id (getf w :id)) (keys (getf w :keys))
         (d (getf w :deciding)) (w1 (fr-drive-seats w (+ d 3))) (rest (remove w1 keys))
         (tip (first (nd:record-history (nd:find-record w1 id))))
         (mk (lambda (tag)
               (let ((u (up:make-signed-update :operator-id (nd:node-pubkey w1) :ledger-id (u:hex->bytes id)
                                               :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip) :block-height *height*
                                               :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
                 (up:sign-operator u (nd::node-priv w1))
                 u)))
         (proof (fr:make-equivocation-proof (nd:node-pubkey w1) (u:hex->bytes id) (funcall mk "05") (funcall mk "06")))
         (rk (find 0 rest :key (lambda (n) (nd::removal-turn n (nd:find-record n id) (list (nd:node-pubkey w1))))))
         (rrec (nd:find-record rk id))
         (seqs (lambda () (mapcar (lambda (n) (lg:ledger-sequence (fr-ledger w n))) rest)))
         (before (funcall seqs))
         (owed (lg:total-obligations (nd:record-ledger rrec)))
         (splice (u:sha256 (hx "5ea7ed0a"))) (splice-spk (ov:pay-to-key-spk (nd:node-pubkey rk))))
    (check-equal "the winner is seated: it operates the ledger, holds a key of its vault, and the ledger has no collateral"
                 (let ((l (nd:record-ledger rrec)))
                   (list (u:bytes->hex (getf (lg:ledger-seated l) :key)) (and (lg:ledger-vacant l) t)
                         (and (member (nd:node-pubkey w1) (lg:vault-keys l) :test #'equalp) t) (lg:ledger-collateral-amount l)))
                 (list (nd:node-pubkey-hex w1) nil t 0))
    (check-equal "the ledger's rule: its removal for fraud takes the amounts of a ledger already vacant"
                 (lg:removal-case (nd:record-ledger rrec) 1) :vacant)
    (dolist (n (remove rk rest)) (nd::handle-operator-fraud n proof))
    (nd::handle-operator-fraud rk proof)
    (check-equal "the proof convicts the winner's key, and the grounds ask for a removal for fraud that removes it"
                 (multiple-value-bind (removed reason) (nd::pending-removal-terms rk rrec (gethash id (nd::node-pending-removals rk)))
                   (list (mapcar #'u:bytes->hex removed) reason))
                 (list (list (nd:node-pubkey-hex w1)) 1))
    (check-equal "there is no stake to pay the fee from: with no splice-in named nothing is recorded" (funcall seqs) before)
    (funcall (getf w :fund) splice 0 2000 splice-spk)
    (nd::set-removal-splice rk rrec splice 0)
    (nd::drive-removals rk)
    (let* ((u (nd::record-latest rrec :quorum-removal)) (o (op:update-op u))
           (txid (op:field o :new-outpoint-txid))
           (bytes (gethash txid (getf w :sent)))
           (tx (and bytes (btx:parse-tx (cl-consensus.wire:make-reader bytes)))))
      (check-equal "the removal is recorded by the key whose turn it is, without waiting for the operator, and the keys left take it"
                   (list (u:bytes->hex (up:update-operator-id u)) (funcall seqs))
                   (list (nd:node-pubkey-hex rk) (mapcar #'1+ before)))
      (check-equal "it is a removal for fraud (vacate_reason 1) that removes the winner's key, and credits nothing"
                   (list (mapcar #'u:bytes->hex (op:field o :removed-keys)) (op:field o :vacate-reason) (op:field o :uncredited))
                   (list (list (nd:node-pubkey-hex w1)) 1 nil))
      (check "it is not the removal that vacated the ledger before" (not (equalp (up:content-hash u) (up:content-hash (getf w :removal)))))
      (check "its move was broadcast: the vault of the four keys left and the anchor, and no stake output"
             (and tx (= (length (btx:tx-outputs tx)) 2)))
      (check "the ledger is vacant again, nobody is seated, there is no collateral, and the vault is the four keys left"
             (every (lambda (n) (let ((l (fr-ledger w n)))
                                  (and (lg:ledger-vacant l) (null (lg:ledger-seated l)) (zerop (lg:ledger-collateral-amount l))
                                       (>= (lg:ledger-reserves-amount l) owed)
                                       (null (set-exclusive-or (lg:vault-keys l) (mapcar #'nd:node-pubkey rest) :test #'equalp)))))
                    rest))
      (check "the keys left agree" (fr-agree-p w rest))
      ;; succession starts again from this removal's confirmation: round 1 of a new vacancy
      (let ((h2 (+ *height* 5)))
        (funcall (getf w :confirm) txid h2)
        (setf *height* (+ h2 3 3))
        (check-equal "a new succession: round 1, decided final_depth blocks after this removal's move confirmed"
                     (subseq (multiple-value-list (nd:succession-round rk rrec)) 0 2) (list 1 (+ h2 3)))
        (dolist (n rest) (nd::drive-seats n))
        (let* ((su (nd::record-latest rrec :operator-seat)) (so (and su (op:update-op su)))
               (op-key (lg:ledger-operator-key (fr-ledger w rk))))
          (check "one of the four keys left takes the seat, with T of their signatures"
                 (and su (member op-key (mapcar #'nd:node-pubkey rest) :test #'equalp)
                      (not (equalp op-key (nd:node-pubkey w1))) (>= (length (up:update-cosignatures su)) 3) t))
          (check-equal "its seat names this removal and this round's deciding block"
                       (and so (list (u:bytes->hex (op:field so :removal-hash)) (op:field so :deciding-block-height)))
                       (list (u:bytes->hex (up:content-hash u)) (+ h2 3)))
          (check "the keys left agree on the seat" (fr-agree-p w rest)))))))

;;; DEP-23 §5 check 1: a key signs no removal on a lapsed spend proof below the end of the window
;;; the proof states, its challenge's signed height plus the spent ledger's window.
(with-gate ("a key signs no removal on a lapsed spend proof before the window the proof states has ended")
  (let* ((*height* 16000) (bus (bus:make-mock-bus)) (n (nd:make-node :priv (tk 41414141414141) :bus bus :height-fn (lambda () *height*)))
         (v (w:parse-json (uiop:read-file-string (merge-pathnames "vectors/record_faults.json" (or *load-truename* *default-pathname-defaults*)))))
         (rec (lambda (start)
                (let ((c (find-if (lambda (c) (eql 0 (search start (w:jget c "name")))) (w:jget v "cases"))))
                  (up:decode-update (hx (w:jget c "update"))))))
         (at-end (funcall rec "a QuorumRemoval of key 3 on a proof that a challenge"))
         (early (funcall rec "the same signed at 371, a block before the window ends"))
         (window 72) (real (fdefinition 'nd::lapsed-spend-window)))
    (check-equal "the two removals are signed at 372 and 371" (list (up:update-block-height at-end) (up:update-block-height early)) '(372 371))
    (check-equal "the rule, with the window told: at 372 in time, at 371 early; untold, no answer"
                 (list (multiple-value-list (fr:removal-lapse-fault (op:update-op at-end) 372 (lambda (p) (declare (ignore p)) 72)))
                       (and (fr:removal-lapse-fault (op:update-op early) 371 (lambda (p) (declare (ignore p)) 72)) t)
                       (multiple-value-list (fr:removal-lapse-fault (op:update-op early) 371 nil)))
                 '((nil nil) t (nil t)))
    (unwind-protect
         (progn
           (setf (fdefinition 'nd::lapsed-spend-window) (lambda (node p) (declare (ignore node p)) window))
           (check-refused "a key asked to sign the one at 371 refuses: the window the proof states ends at 372" "window ends at 372"
             (nd::check-removal-proofs n nil (op:update-op early) :height (up:update-block-height early)))
           (check "the one at 372 is not refused for that"
                  (let ((why (handler-case (progn (nd::check-removal-proofs n nil (op:update-op at-end) :height (up:update-block-height at-end)) nil)
                               (error (e) (princ-to-string e)))))
                    (not (and why (search "window ends at" why)))))
           (setf window nil)
           (check-refused "a key that cannot tell the spent ledger's window signs neither" "the spent ledger's window is not known"
             (nd::check-removal-proofs n nil (op:update-op early) :height (up:update-block-height early))))
      (setf (fdefinition 'nd::lapsed-spend-window) real))))

(with-gate ("a restart with a seat held: our own ledger is the one we opened")
  (let* ((*height* 5000) (w (fr-world 7900000 "own")) (id (getf w :id))
         (d (getf w :deciding)) (winner (fr-drive-seats w (+ d 3))) (wrec (nd:find-record winner id)))
    (check "the winner operates the ledger it was drawn for" (and (nd:record-owned-p wrec) t))
    ;; a restart with the seat held: whichever of the two ledgers it operates is read first, its own
    ;; ledger is the one it opened, not the seat (which takes no QuorumJoin before its first rotation)
    (let* ((own-id (nd::node-member-ledger-hex winner)) (own (nd:find-record winner own-id))
           (dir (scratch "cl-deposits-own-ledger-~a/" (random 1000000000 (make-random-state t)))))
      (ensure-directories-exist dir)
      (setf (nd:node-data-dir winner) dir)
      (nd:save-record winner wrec) (nd:save-record winner own)
      (flet ((path (r) (or (first (directory (merge-pathnames (format nil "ledger_~a*.json" (subseq (nd:record-id-hex r) 0 16)) dir)))
                           (error "no file for ~a" (nd:record-id-hex r)))))
        (loop for order in (list (list wrec own) (list own wrec)) for label in '("the seat read first" "its own ledger read first")
              do (setf (nd::node-member-ledger-hex winner) nil)
                 (dolist (r order) (nd:load-record winner (path r) :owned-p (eq r own)))
                 (check-equal (format nil "after a restart, ~a: its own ledger is the one it opened" label)
                              (nd::node-member-ledger-hex winner) own-id)))
      (setf (nd::node-member-ledger-hex winner) own-id (nd:node-data-dir winner) nil))))

;;; §8.1: a winner's first rotation counts once a rung of it is on chain.  Recorded and kept, it holds no seat.
(defvar *fr-keep-rungs* nil "True while nobody publishes the rungs it has signed.")
(defmethod bus:bus-publish :around ((b bus:mock-bus) e)
  (if (and *fr-keep-rungs* (= (cl-nostr.event:event-kind e) w:+kind-rotation-tx+)) e (call-next-method)))

(defun fr-rotated (w seed)
  "Round 1's winner takes the seat of W's ledger, stages a quorum and records its first rotation, whose
   signed rungs it keeps; then a payment on it.  Adds :WINNER, :SEAT, :GOOD (the update before the
   rotation), :QB, :TOP (the payment), :RUNGS and :END, the height its window closes at."
  (let* ((d (getf w :deciding)) (w1 (fr-drive-seats w (+ d 3))) (wrec (nd:find-record w1 (getf w :id))) (splice (u:sha256 (u:int->be seed 8))))
    (fr-stage w w1 (fr-plan w w1))
    (funcall (getf w :fund) splice 0 20000 (nd::p2tr-spk (up:x-only (nd:node-pubkey w1)) (u:octets)))
    (nd::set-seat-splice w1 wrec splice 0 :collateral-msats 8000000)
    (incf *height* (+ ov:+key-notice-blocks+ 1))
    (let ((good (nd:tip wrec)))
      (let ((*fr-keep-rungs* t)) (nd::drive-first-rotations w1))
      (let* ((qb (or (nd::record-latest wrec :quorum-begin :test (lambda (u) (> (up:update-seq u) (up:update-seq good)))) (error "no rotation was recorded")))
             (held (getf (gethash (first (fr:rotation-rungs (op:update-op qb))) (nd::node-inflight-rotations w1)) :rungs)))
        (dolist (b held) (funcall (nd:node-broadcast-fn w1) b))      ; FR-WORLD's CONFIRM mines what was broadcast
        (incf *height* 5)
        (nd:credit-onchain w1 wrec (getf w :d1) 1000000 :txid (u:sha256 (u:int->be (+ seed 1) 8)))
        (list* :winner w1 :seat (nd::record-latest wrec :operator-seat) :good good :qb qb :top (nd:tip wrec)
               :rungs (mapcar (lambda (b) (btx:tx-txid (btx:parse-tx (cl-consensus.wire:make-reader b)))) held)
               :end (+ d (* 2 ov:+succession-blocks+) ov:+key-notice-blocks+) w)))))

(defun fr-tips (w nodes) "The distinct tips of NODES' replicas."
  (remove-duplicates (mapcar (lambda (n) (u:bytes->hex (lg:ledger-chain-tip (fr-ledger w n)))) nodes) :test #'equal))
(defun fr-tip= (u) (list (u:bytes->hex (up:chain-hash u))))
(defun fr-watch (w height) "The watch's removal and seat steps at HEIGHT, on every key's node and the removed operator's."
  (setf *height* height)
  (dolist (n (cons (getf w :a) (getf w :keys))) (nd::drive-removals n) (nd::drive-seats n)))
(defun fr-chain-view (w f)
  "Every node of W reads the chain through F, a function of its chain-fn, txid, vout and the mempool switch."
  (dolist (n (cons (getf w :a) (getf w :keys)))
    (let ((cf (nd:node-chain-fn n))) (setf (nd:node-chain-fn n) (lambda (txid vout &optional (mempool t)) (funcall f cf txid vout mempool))))))

(loop for (by-request label) in '((nil "its watch runs") (t "its watch never runs"))
      do (with-gate ((format nil "first rotation never sent: the winner is passed over when its window closes (~a)" label))
           (let* ((*height* 12000) (w (fr-rotated (fr-world (if by-request 8100000 8000000) (if by-request "r" "q")) (if by-request 8100001 8000001)))
                  (keys (getf w :keys)) (all (cons (getf w :a) keys)) (w1 (getf w :winner)) (end (getf w :end)) (other (find w1 keys :test-not #'eq)))
             (check-equal "the rotation is final, and every copy runs through it and the payment on it" (fr-tips w all) (fr-tip= (getf w :top)))
             (check "its winner is the operator, on its own ledger's word" (and (null (lg:ledger-seated (fr-ledger w other))) (nd:record-owned-p (nd:find-record w1 (getf w :id)))))
             (unless by-request
               (fr-watch w (1- end))
               (check-equal "to the last block of the window the ledger is the winner's" (fr-tips w all) (fr-tip= (getf w :top)))
               (check "and it operates it" (nd:record-owned-p (nd:find-record w1 (getf w :id)))))
             (setf *height* end)
             (dolist (n (if by-request (remove w1 keys) all)) (nd::drive-seats n))
             (check-equal "with no rung on chain when it closes, every copy is back before the rotation" (fr-tips w (if by-request (remove w1 keys) all)) (fr-tip= (getf w :good)))
             (check "the passed-over winner's rungs are sent no more"
                    (notany (lambda (n) (gethash (first (getf w :rungs)) (nd::node-inflight-rotations n))) (if by-request (remove w1 keys) all)))
             (dolist (n (remove w1 keys)) (nd::catch-up n (nd:find-record n (getf w :id))))
             (check-equal "and the relays' copy of the rotation is taken by nobody" (fr-tips w (remove w1 keys)) (fr-tip= (getf w :good)))
             (fr-check-next-round w w1 end "D + 2s + w, a rotation recorded" :by-request by-request)
             (check "the rotation is in no copy" (notany (lambda (n) (find (up:chain-hash (getf w :qb)) (nd:record-history (nd:find-record n (getf w :id))) :key #'up:chain-hash :test #'equalp)) all))
             ;; a node that reads the ledger for the first time now finds both branches on the relays
             (let* ((new (nd:make-node :priv (tk (if by-request 8100777 8000777)) :bus (getf w :bus) :height-fn (lambda () *height*) :chain-fn (nd:node-chain-fn other)
                                       :tx-height-fn (nd::node-tx-height-fn other) :block-hash-fn (getf w :bh)))
                    (rec (nd:follow-ledger new (getf w :id))))
               (incf *height*) (nd::drive-seats new) (incf *height*) (nd::drive-seats new)
               (check "a node that follows the ledger from now on ends where the others are" (and rec (equal (fr-tips w (list new)) (fr-tips w keys))))))))

(with-gate ("first rotation sent in time: one confirmation in the window, and it stands")
  (let* ((*height* 12000) (w (fr-rotated (fr-world 8200000 "s") 8200001)) (keys (getf w :keys)) (all (cons (getf w :a) keys)) (w1 (getf w :winner)) (end (getf w :end)))
    (funcall (getf w :confirm) (second (getf w :rungs)) (1- end))
    (fr-watch w end) (fr-watch w (+ end 3)) (fr-watch w (+ end 200))
    (check-equal "past the window every copy is the winner's" (fr-tips w all) (fr-tip= (getf w :top)))
    (check "nobody is in a succession" (notany (lambda (n) (nd:succession-round n (nd:find-record n (getf w :id)))) keys))
    (let ((wrec (nd:find-record w1 (getf w :id))))
      (check "the winner operates the ledger, and records on it"
             (and (nd:record-owned-p wrec) (nd:credit-onchain w1 wrec (getf w :d1) 1000000 :txid (u:sha256 (hx "8200002"))))))
    (check-equal "with its keys" (length (fr-tips w all)) 1)))

(with-gate ("first rotation in the mempool when the window closes: passed over, until it confirms")
  (let* ((*height* 12000) (w (fr-rotated (fr-world 8300000 "t") 8300001)) (id (getf w :id)) (keys (getf w :keys)) (all (cons (getf w :a) keys))
         (w1 (getf w :winner)) (end (getf w :end)) (seen t) (other (find w1 keys :test-not #'eq)) (rung (first (getf w :rungs))) (old (op:field (op:update-op (getf w :removal)) :new-outpoint-txid)))
    (fr-chain-view w (lambda (cf txid vout mempool)
                       (cond ((not (and seen mempool)) (funcall cf txid vout))
                             ((equalp txid rung) (and (zerop vout) (list :value-sats 1 :confirmations 0)))
                             ((equalp txid old) nil)
                             (t (funcall cf txid vout)))))
    (fr-watch w (1- end))
    (check-equal "while the window runs the rotation is the ledger's" (fr-tips w all) (fr-tip= (getf w :top)))
    (check "one sent and not confirmed is not unsent, for a removal" (null (nd::unsent-from other (nd:find-record other id))))
    (fr-watch w end)
    (check-equal "in the mempool only when the window closes: back before it" (fr-tips w all) (fr-tip= (getf w :good)))
    (check-equal "and the next round's deciding block is the height it closed at" (subseq (multiple-value-list (nd:succession-round other (nd:find-record other id))) 0 2) (list 2 end))
    (check "the winner operates it no more" (not (nd:record-owned-p (nd:find-record w1 id))))
    ;; a block takes it while that deciding block deepens
    (setf seen nil)
    (funcall (getf w :confirm) rung (+ end 2))
    (fr-watch w (+ end 3))
    (check-equal "it confirmed before the next seat was taken: it stands, on every copy" (fr-tips w all) (fr-tip= (getf w :top)))
    (check "nobody took the next seat" (every (lambda (n) (equalp (up:chain-hash (nd::record-latest (nd:find-record n id) :operator-seat)) (up:chain-hash (getf w :seat)))) all))
    (check "and its winner operates the ledger again" (nd:record-owned-p (nd:find-record w1 id)))))

(with-gate ("first rotation and a reorganisation: the verdict is the chain's at each look")
  (let* ((*height* 12000) (w (fr-rotated (fr-world 8400000 "u") 8400001)) (id (getf w :id)) (keys (getf w :keys)) (all (cons (getf w :a) keys))
         (end (getf w :end)) (rung (first (getf w :rungs))) (gone nil) (old (op:field (op:update-op (getf w :removal)) :new-outpoint-txid))
         (heights (mapcar (lambda (n) (nd::node-tx-height-fn n)) all)) (before (funcall (nd:node-chain-fn (first keys)) old 0)))
    (fr-chain-view w (lambda (cf txid vout mempool) (declare (ignore mempool))
                       (cond ((not gone) (funcall cf txid vout)) ((equalp txid rung) nil) ((equalp txid old) before) (t (funcall cf txid vout)))))
    (loop for n in all for h in heights do (let ((h h)) (setf (nd::node-tx-height-fn n) (lambda (txid) (and (not (and gone (equalp txid rung))) (funcall h txid))))))
    (funcall (getf w :confirm) rung (1- end))
    (fr-watch w end)
    (check-equal "confirmed in the window's last block: it stands" (fr-tips w all) (fr-tip= (getf w :top)))
    (setf gone t)
    (fr-watch w (1+ end))
    (check-equal "the block is gone, and the rung with it: the winner was passed over" (fr-tips w all) (fr-tip= (getf w :good)))
    (setf gone nil)
    (fr-watch w (+ end 2))
    (check-equal "another block takes it: the rotation stands again" (fr-tips w all) (fr-tip= (getf w :top)))
    (fr-watch w (+ end 3))
    (check "and no seat was taken meanwhile" (every (lambda (n) (equalp (up:chain-hash (nd::record-latest (nd:find-record n id) :operator-seat)) (up:chain-hash (getf w :seat)))) all))))

(with-gate ("first rotation: a rung that confirms after the next seat was taken is the ledger's move all the same")
  (let* ((*height* 12000) (w (fr-rotated (fr-world 8500000 "v") 8500001)) (id (getf w :id)) (keys (getf w :keys)) (all (cons (getf w :a) keys)) (end (getf w :end)))
    (fr-watch w end) (fr-watch w (+ end 3))
    (let ((seat (nd::record-latest (nd:find-record (first keys) id) :operator-seat)))
      (check-equal "round 2's winner took the seat" (op:field (op:update-op seat) :deciding-block-height) end)
      (check-equal "on every copy" (fr-tips w all) (fr-tip= seat))
      (funcall (getf w :confirm) (first (getf w :rungs)) (+ end 5))
      (fr-watch w (+ end 5))
      (check-equal "the vault it was taken on is spent by the first rotation: every copy follows the chain" (fr-tips w all) (fr-tip= (getf w :top)))
      (check-equal "and only its winner operates the ledger" (remove-if-not (lambda (n) (nd:record-owned-p (nd:find-record n id))) all) (list (getf w :winner))))))

(with-gate ("first rotation never sent: nobody is passed over by a node without a chain view, and a winner that cheats is removed from before it")
  (let* ((*height* 12000) (w (fr-rotated (fr-world 8600000 "x") 8600001)) (id (getf w :id)) (keys (getf w :keys)) (w1 (getf w :winner)) (rest (remove w1 keys))
         (blind (first rest)) (rec (nd:find-record blind id)) (cf (nd:node-chain-fn blind)) (tip (getf w :top)))
    (let ((*height* (getf w :end)))
      (setf (nd:node-chain-fn blind) nil)
      (nd::drive-seats blind)
      (check-equal "without a chain view the rotation counts as recorded" (fr-tips w (list blind)) (fr-tip= tip))
      (setf (nd:node-chain-fn blind) cf))
    (let* ((mk (lambda (tag) (let ((u (up:make-signed-update :operator-id (nd:node-pubkey w1) :ledger-id (u:hex->bytes id) :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip)
                                                             :block-height *height* :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
                               (up:sign-operator u (nd::node-priv w1)) u)))
           (proof (fr:make-equivocation-proof (nd:node-pubkey w1) (u:hex->bytes id) (funcall mk "01") (funcall mk "02"))))
      ;; nothing in the vault is free: a removal's fee comes from its recorder
      (loop for n in rest for i from 1 for splice = (u:sha256 (u:int->be (+ 8600100 i) 8))
            do (funcall (getf w :fund) splice 0 2000 (nd::p2tr-spk (up:x-only (nd:node-pubkey n)) (u:octets)))
               (nd::set-removal-splice n (nd:find-record n id) splice 0))
      (dolist (n rest) (nd::handle-operator-fraud n proof))
      (loop repeat 12 until (eq :quorum-removal (nd::%op-type (nd:tip rec))) do (incf *height* 2) (dolist (n rest) (nd::drive-removals n)))
      (let ((rm (nd::latest-vault-record rec)))
        (check "before the window closes its keys remove it" (and (< *height* (getf w :end)) (eq (nd::%op-type rm) :quorum-removal) (not (equalp (up:chain-hash rm) (up:chain-hash (getf w :removal))))))
        (check-bytes "extending the update before the rotation" (up:update-prev-hash rm) (up:chain-hash (getf w :good)))
        (check-equal "for fraud, its key among the removed" (list (op:field (op:update-op rm) :vacate-reason) (mapcar #'u:bytes->hex (op:field (op:update-op rm) :removed-keys)))
                     (list 1 (list (nd:node-pubkey-hex w1))))
        (check-equal "every copy ends on it" (fr-tips w keys) (fr-tip= rm))))))

(sb-int:unencapsulate 'nd:succession-round 'fresh-too)
(check "rounds remembered as ended read as rounds worked out afresh, every time" (null *rounds-differ*)
       (format nil "~a of ~a readings differ: ~s" (length *rounds-differ*) *rounds-read* (first *rounds-differ*)))
(check "and remembered rounds were read from" (plusp *rounds-resumed*)
       (format nil "~a of ~a readings began past round 1" *rounds-resumed* *rounds-read*))
(format t "   ~a readings of a round, ~a from remembered rounds~%" *rounds-read* *rounds-resumed*)

(report)
