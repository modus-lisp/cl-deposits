;;;; inspect/equivocation-fork-test.lisp — DEP-06 §Acting on a proof: where a ledger continues from
;;;; after its operator signed two updates at one sequence.  The cosignatures decide: the version
;;;; that was built on (cosigned, and followed by a cosigned update) stands with its branch; with
;;;; none or two built on, the ledger continues from the update before the fault.  Whole nodes over
;;;; a mock bus; every scenario's updates are real ones, and the twins are signed with the keys of
;;;; the nodes that would have signed them.

(load (merge-pathnames "removal-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(in-package #:cl-deposits.test)

(defun ef-removal (rec) (nd::record-latest rec :quorum-removal))

(defun ef-open-op (tag)
  (let ((desc (format nil "pk(~a)" (u:bytes->hex (up:compressed-pubkey (tk (+ 93000000 tag)))))))
    (list :type :deposit-open :deposit-id (op:deposit-id desc) :descriptor desc :receive-requires-sig nil)))

(defun ef-signed (a id like prev op cosigners &key (seq (up:update-seq like)) ledger)
  "An update by A's key at SEQ under LIKE's header, following PREV, over the cosignatures of
   COSIGNERS (nodes: their own keys).  LEDGER: as it stood after PREV, for OP's commitments."
  (let* ((op (if ledger (lg:fill-balance-commitments ledger op (up:update-block-height like) seq) op))
         (u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (hx id) :seq seq :prev-hash (up:chain-hash prev)
                                   :block-height (up:update-block-height like) :block-hash (up:update-block-hash like)
                                   :message (op:encode-operation op))))
    (dolist (n cosigners)
      (push (up:sign-cosignature u (nd::node-priv n) (nd:node-pubkey n) (nd::member-ledger-hash n)) (up:update-cosignatures u)))
    (up:sign-operator u (nd::node-priv a))
    u))

(defun ef-balances (keys id d)
  "D's balance on each of KEYS' copies of ID; NIL where the copy holds no such deposit."
  (mapcar (lambda (k) (let ((x (ignore-errors (lg:find-deposit (nd:record-ledger (nd:find-record k id)) d)))) (and x (lg:deposit-balance x)))) keys))

(defun ef-tips (keys id) (mapcar (lambda (k) (lg:ledger-chain-tip (nd:record-ledger (nd:find-record k id)))) keys))

(defun ef-move (keys rm)
  "The first rung of the removal RM's move, as some key holds it signed."
  (let ((e (some (lambda (k) (gethash (op:field (op:update-op rm) :new-outpoint-txid) (nd::node-inflight-rotations k))) keys)))
    (and e (first (getf e :rungs)) (btx:parse-tx (cl-consensus.wire:make-reader (first (getf e :rungs)))))))

(defun ef-paid (tx nodes)
  "Which of NODES the move TX pays at its own key."
  (remove-if-not (lambda (n) (find (ov:pay-to-key-spk (nd:node-pubkey n)) (btx:tx-outputs tx) :key #'btx:txout-script :test #'equalp)) nodes))

(defun ef-tell (nodes proof) (dolist (k nodes) (nd::handle-operator-fraud k proof)))

(defun ef-hold (nodes on) (dolist (k nodes) (setf (getf (nd:node-adversary k) :hold-removals) on)))

(defun ef-put (node id history)
  "NODE's copy of ledger ID becomes HISTORY (newest first): what a key shown another branch holds."
  (setf (gethash id (nd:node-ledgers node)) (nd::make-record :id-hex id :ledger (lg:replay (reverse history)) :history history))
  (clrhash (nd::node-sought node)))

(defun ef-below (node id seq)
  "NODE's history of ID through sequence SEQ, newest first."
  (member seq (nd:record-history (nd:find-record node id)) :key #'up:update-seq))

(defmacro with-rule ((decide) &body body)
  "BODY under the rule DECIDE: T the cosignatures decide, NIL the rule before it."
  `(let ((was fr:*cosignatures-decide*))
     (setf fr:*cosignatures-decide* ,decide)
     (unwind-protect (progn ,@body) (setf fr:*cosignatures-decide* was))))

;;; The world every scenario starts from: the removal world, two wallets with a deposit each, the
;;; payer's holding 10000000.  GOOD is the tip then and N the next sequence: where the fault will be.
(defmacro with-fork-world (() &body body)
  `(with-removal-world ()
     (let* ((keys (list m0 m1 m2 s0 s1))
            (w1 (nd:make-wallet :priv (tk 55555555555555558866) :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666668877) :bus bus))
            (d1 (nd:wallet-open-deposit w1 id)) (d2 (nd:wallet-open-deposit w2 id)))
       (nd:credit-onchain a la d1 10000000 :txid (u:sha256 (hx "ef01")))
       (let* ((good (nd:tip la)) (n (1+ (up:update-seq good))))
         (declare (ignorable n))
         (flet ((pay ()
                  ;; a transfer to the payee, completed, a payment in from the chain, and one more update
                  (multiple-value-bind (tid pre) (nd:wallet-transfer w1 id d1 d2 4000000 :height *height*)
                    (nd:wallet-complete-transfer w1 id tid pre))
                  (nd:credit-onchain a la d2 3000000 :txid (u:sha256 (hx "ef02")))
                  (rw-open a la))
                (twin (like prev tag cosigners &rest more &key on &allow-other-keys)
                  ;; ON: the twin this one follows, when PREV is no update of the operator's own chain
                  (let ((ledger (if on
                                    (let ((l (nd::ledger-at la (1- (up:update-seq on))))) (lg:apply-update l on) l)
                                    (nd::ledger-at la (up:update-seq prev)))))
                    (remf more :on)
                    (apply #'ef-signed a id like prev (ef-open-op tag) cosigners :ledger ledger more)))
                (proof (x y) (fr:make-equivocation-proof (nd:node-pubkey a) (hx id) x y))
                (replica (k) (nd:find-record k id))
                (drive (&optional (who keys))
                  (rw-drive who (lambda () (every (lambda (k) (ef-removal (nd:find-record k id))) who)))))
           (declare (ignorable #'pay #'twin #'proof #'replica #'drive))
           ,@body)))))

;;; ---------------------------------------------------------------------------
;;; a. THE ATTACK.  A transfer completes, cosigned, after sequence n.  Later the operator signs a
;;; twin of its update at n, with no cosignature.

(defun ef-attack (decide)
  (with-rule (decide)
    (with-fork-world ()
      (let ((ua (rw-open a la)))
        (pay)
        (let* ((tip (nd:tip la)) (ub (twin ua good 1 '())) (p (proof ua ub)))
          (ef-tell keys p)
          (drive)
          (let ((rm (ef-removal (replica m0))))
            (list :n n :good (up:chain-hash good) :tip tip :rm rm :verified (nd::verify-received-proof s0 p)
                  :tips (ef-tips (cons a keys) id) :b1 (ef-balances keys id d1) :b2 (ef-balances keys id d2)
                  :owed (lg:total-obligations (nd:record-ledger (replica m0)))
                  :vacant (every (lambda (k) (lg:ledger-vacant (nd:record-ledger (replica k)))) keys)
                  :move (and rm (ef-move keys rm)) :paid (and rm (ef-move keys rm) (ef-paid (ef-move keys rm) keys)))))))))

(with-gate ("a. the attack, under the rule before: a twin of an old update erases the transfer")
  (let* ((r (ef-attack nil)) (rm (getf r :rm)))
    (check "the proof verifies" (getf r :verified))
    (check "a removal is recorded" (and rm t))
    (when rm
      (check-equal "at the sequence of the twin" (up:update-seq rm) (getf r :n))
      (check-bytes "extending the update before it" (up:update-prev-hash rm) (getf r :good))
      (check-equal "the payee holds nothing on any key's copy: the transfer and the payment in are gone" (getf r :b2) (make-list 5 :initial-element 0))
      (check-equal "and the payer holds it all again" (getf r :b1) (make-list 5 :initial-element 10000000))
      (check-equal "the vault that the move makes owes 10000000, not 13000000" (getf r :owed) 10000000))))

(with-gate ("a. the attack, the cosignatures deciding: the cosigned branch stands and the transfer survives")
  (let* ((r (ef-attack t)) (rm (getf r :rm)) (tx (getf r :move)))
    (check "the proof verifies" (getf r :verified))
    (check "a removal is recorded" (and rm t))
    (when rm
      (check-equal "for fraud" (op:field (op:update-op rm) :vacate-reason) 1)
      (check-equal "at the tip, not at the twin's sequence" (up:update-seq rm) (1+ (up:update-seq (getf r :tip))))
      (check-bytes "extending the last cosigned update" (up:update-prev-hash rm) (up:chain-hash (getf r :tip)))
      (check "every key's copy, and the removed operator's, ends on it"
             (every (lambda (h) (equalp h (up:chain-hash rm))) (getf r :tips)))
      (check-equal "the payee holds the transfer and the payment in on every copy" (getf r :b2) (make-list 5 :initial-element 7000000))
      (check-equal "the payer holds the rest, less the transfer's fee of 8002" (getf r :b1) (make-list 5 :initial-element 5991998))
      (check "the ledger is vacant" (getf r :vacant))
      (check "the removal convicts the operator alone" (null (op:field (op:update-op rm) :removed-keys)))
      (check "its move is signed" (and tx t))
      (when tx
        (check-equal "the next vault holds what is owed, to the sat above, the payee's 7000000 in it"
                     (list (* 1000 (btx:txout-value (first (btx:tx-outputs tx)))) (getf r :owed)) (list 12992000 12991998))
        (check-equal "the operator's stake is split among all five keys" (length (getf r :paid)) 5)))))

;;; ---------------------------------------------------------------------------
;;; b. A twin cosigned by a minority, and a twin cosigned to the threshold that nobody built on.

(with-gate ("b. a twin cosigned by a minority: the built-on branch stands, its cosigner is not convicted")
  (with-fork-world ()
    (let ((ua (rw-open a la)))
      (pay)
      (let* ((tip (nd:tip la))
             (ub (twin ua good 2 (list m2)))
             ;; and an update the same member signed on top of it
             (ub1 (twin (nd::record-update-at la (1+ n)) ub 3 (list m2) :seq (1+ n) :on ub))
             (p (proof ua ub)))
        (bus:bus-publish bus (w:update-event (nd::node-keypair a) ub1))
        (check "the twin carries one member's cosignature, short of the two it needs"
               (and (= (length (up:update-cosignatures ub)) 1) (up:authentic-p ub)))
        (ef-tell keys p)
        (drive)
        (let* ((rm (ef-removal (replica m0))) (tx (and rm (ef-move keys rm))))
          (check "a removal is recorded" (and rm t))
          (when rm
            (check-bytes "extending the tip of the cosigned branch" (up:update-prev-hash rm) (up:chain-hash tip))
            (check "all copies end on it" (every (lambda (h) (equalp h (up:chain-hash rm))) (ef-tips (cons a keys) id)))
            (check "the twin's cosigner is not removed" (null (op:field (op:update-op rm) :removed-keys)))
            (check "and is a key of the next vault" (member (nd:node-pubkey m2) (lg:vault-keys (nd:record-ledger (replica m0))) :test #'equalp))
            (check "and takes its share of the stake" (and tx (member m2 (ef-paid tx keys))))
            (check-equal "the transfer stands" (ef-balances keys id d2) (make-list 5 :initial-element 7000000))))))))

;;; The operator alone: it asks the members for two drafts at one sequence, as a re-stamped draft
;;; is asked for, and signs both.  The members are honest; each signed what chained onto its tip.
(with-gate ("b. two versions each cosigned to the threshold by honest members: nobody is convicted, the built-on one stands")
  (with-fork-world ()
    (let* ((ledger (nd:record-ledger la))
           (spare (let* ((op (lg:fill-balance-commitments ledger (ef-open-op 4) *height* n))
                         (u (nd::new-update a la op :height *height*)))
                    (multiple-value-bind (required signers) (lg:cosign-requirement ledger op *height*)
                      (nd::solicit-cosignatures a la u signers required))
                    (up:sign-operator u (nd::node-priv a))
                    u))
           (ua (rw-open a la)))
      (check "the members' own nodes cosigned a draft at n to the threshold" (>= (length (up:update-cosignatures spare)) 2))
      (check "and then the update the operator published at n" (and (>= (length (up:update-cosignatures ua)) 2) (= (up:update-seq ua) (up:update-seq spare) n)))
      (pay)
      ;; one key was shown the spare and nothing since
      (ef-put s1 id (cons spare (ef-below s1 id (1- n))))
      (let* ((tip (nd:tip la)) (p (proof ua spare))
             (both (intersection (mapcar #'up:cosig-pubkey (up:update-cosignatures ua)) (mapcar #'up:cosig-pubkey (up:update-cosignatures spare)) :test #'equalp)))
        (check "some member's cosignature is on both" (and both t))
        (check-equal "the proof convicts the operator alone" (fr:proof-accused-keys p) (list (up:x-only (nd:node-pubkey a))))
        (check "by the rule before, it convicted the members that signed both: honest keys"
               (with-rule (nil) (> (length (fr:proof-accused-keys p)) 1)))
        (check-equal "a key holds the spare as its tip" (lg:ledger-sequence (nd:record-ledger (replica s1))) n)
        (ef-tell keys p)
        (drive)
        (let ((rm (ef-removal (replica m0))))
          (check "a removal is recorded" (and rm t))
          (when rm
            (check-bytes "extending the tip of the branch that was built on" (up:update-prev-hash rm) (up:chain-hash tip))
            (check "no key is removed" (null (op:field (op:update-op rm) :removed-keys)))
            (check "every copy ends on it, the one that held the spare too"
                   (every (lambda (h) (equalp h (up:chain-hash rm))) (ef-tips (cons a keys) id)))
            (check-equal "the transfer stands on every copy" (ef-balances keys id d2) (make-list 5 :initial-element 7000000))))))))

;;; ---------------------------------------------------------------------------
;;; c. Both versions built on.  One member cosigned on top of both; an honest one was kept on the
;;; second branch.  (Also the deliberate case: the operator and one member.)

(with-gate ("c. both versions built on: the key that cosigned on top of both is convicted, the ledger continues from before the fault")
  (with-fork-world ()
    (let ((ua (rw-open a la)))
      (rw-without (m0) (pay))                                    ; M0 sees none of this branch
      (let* ((ua1 (nd::record-update-at la (1+ n)))
             (ub (twin ua good 5 (list m0 m2)))
             (ub1 (twin ua1 ub 6 (list m0 m2) :seq (1+ n) :on ub))
             (p (proof ua ub)))
        (check "the update after n on the first branch is cosigned by M1 and M2" (and (rw-cosigned-by-p ua1 m1) (rw-cosigned-by-p ua1 m2) (not (rw-cosigned-by-p ua1 m0))))
        (ef-put m0 id (list* ub1 ub (ef-below m0 id (1- n))))    ; M0's copy: the second branch
        (check-equal "before the proof the payee holds 7000000 on four copies" (ef-balances (list m1 m2 s0 s1) id d2) (make-list 4 :initial-element 7000000))
        (ef-tell keys p)
        (drive)
        (let* ((rm (ef-removal (replica m0))) (o (and rm (op:update-op rm))) (tx (and rm (ef-move keys rm)))
               (second (find-if (lambda (q) (= (getf (getf q :evidence) :sequence) (1+ n))) (rw-published bus :equivocation))))
          (check "the key on the second branch published the proof of the two updates at n + 1" (and second t))
          (when second
            (check "it convicts the operator and M2, and no one else"
                   (null (set-exclusive-or (fr:proof-accused-keys second) (mapcar #'up:x-only (list (nd:node-pubkey a) (nd:node-pubkey m2))) :test #'equalp))))
          (check "a removal is recorded" (and rm t))
          (when rm
            (check-equal "for fraud" (op:field o :vacate-reason) 1)
            (check-equal "at the sequence of the fault" (up:update-seq rm) n)
            (check-bytes "extending the update before it" (up:update-prev-hash rm) (up:chain-hash good))
            (check-equal "it removes M2 with the operator" (mapcar #'u:bytes->hex (op:field o :removed-keys)) (list (nd:node-pubkey-hex m2)))
            (check "it carries both proofs" (and (search (fr::e p :update-b-hex) (op:field o :removal-proofs))
                                                 second (search (fr::e second :update-a-hex) (op:field o :removal-proofs)) t))
            (check "every copy ends on it: both branches' holders, the convicted key's node and the operator's"
                   (every (lambda (h) (equalp h (up:chain-hash rm))) (ef-tips (cons a keys) id)))
            (check "M2 is no key of the next vault" (not (member (nd:node-pubkey m2) (lg:vault-keys (nd:record-ledger (replica m0))) :test #'equalp)))
            (check "the move is signed" (and tx t))
            (when tx
              (check "the stake is split among the four keys not convicted; M2 gets none"
                     (null (set-exclusive-or (ef-paid tx keys) (list m0 m1 s0 s1)))))
            (check-equal "neither branch's updates stand: the payee holds nothing" (ef-balances keys id d2) (make-list 5 :initial-element 0))))))))

;;; ---------------------------------------------------------------------------
;;; d. Neither version cosigned to the threshold.  g. The fault at the tip, one version cosigned.

(with-gate ("d. neither version cosigned to the threshold: the ledger continues from the update before")
  (with-fork-world ()
    (rw-open a la) (pay)
    (let* ((tip (nd:tip la))
           (x (twin tip tip 7 (list m2) :seq (1+ (up:update-seq tip))))
           (y (twin tip tip 8 '() :seq (1+ (up:update-seq tip)))))
      (ef-tell keys (proof x y))
      (drive)
      (let ((rm (ef-removal (replica m0))))
        (check "a removal is recorded" (and rm t))
        (when rm
          (check-bytes "extending the last update that was cosigned" (up:update-prev-hash rm) (up:chain-hash tip))
          (check "no key is removed" (null (op:field (op:update-op rm) :removed-keys)))
          (check "every copy ends on it" (every (lambda (h) (equalp h (up:chain-hash rm))) (ef-tips (cons a keys) id)))
          (check-equal "nothing before it is lost" (ef-balances keys id d2) (make-list 5 :initial-element 7000000)))))))

(with-gate ("g. the fault at the tip: the cosigned version was not built on, and the ledger continues from the update before it")
  (with-fork-world ()
    (rw-open a la) (pay)
    (let* ((before (nd:tip la))
           (ua (nd:credit-onchain a la d2 500000 :txid (u:sha256 (hx "ef09"))))        ; the tip: cosigned, nothing after it
           (ub (twin ua before 9 '())))
      (check-equal "the payee's last credit is on every copy" (ef-balances keys id d2) (make-list 5 :initial-element 7500000))
      (ef-tell keys (proof ua ub))
      (drive)
      (let ((rm (ef-removal (replica m0))))
        (check "a removal is recorded" (and rm t))
        (when rm
          (check-equal "at the sequence of the fault" (up:update-seq rm) (up:update-seq ua))
          (check-bytes "extending the update before it, as before" (up:update-prev-hash rm) (up:chain-hash before))
          (check "every copy ends on it" (every (lambda (h) (equalp h (up:chain-hash rm))) (ef-tips (cons a keys) id)))
          (check-equal "the update at the tip is not the ledger's; all before it is" (ef-balances keys id d2) (make-list 5 :initial-element 7000000)))))))

;;; ---------------------------------------------------------------------------
;;; e. What the operator signs after the keys hold the proof.

(with-gate ("e. updates signed after the keys hold the proof do not extend the standing branch")
  (with-fork-world ()
    (let ((ua (rw-open a la)))
      (pay)
      (let* ((tip (nd:tip la)) (ub (twin ua good 10 '())) (honest (list m0 m1 s0 s1)))
        (ef-hold keys t)                                             ; nobody records yet
        (ef-tell keys (proof ua ub))
        (check "every key holds grounds" (every (lambda (k) (gethash id (nd::node-pending-removals k))) keys))
        (check "no copy moved: the branch they hold stands" (every (lambda (h) (equalp h (up:chain-hash tip))) (ef-tips keys id)))
        (check-signals "the operator's next update finds no cosigner" error (nd:credit-onchain a la d1 1000 :txid (u:sha256 (hx "ef0a"))))
        (let* ((under (twin tip tip 11 (list m2) :seq (1+ (up:update-seq tip))))
               ;; two members that sign for the operator all the same
               (over (twin tip tip 12 (list m1 m2) :seq (1+ (up:update-seq tip)))))
          (bus:bus-publish bus (w:update-event (nd::node-keypair a) under))
          (bus:bus-publish bus (w:update-event (nd::node-keypair a) over))
          (check "an update with one cosignature moves no copy" (every (lambda (h) (equalp h (up:chain-hash tip))) (ef-tips keys id)))
          (check "nor one two members cosigned after the proof: a key that holds it applies nothing more of the operator's"
                 (every (lambda (h) (equalp h (up:chain-hash tip))) (ef-tips honest id)))
          (check "it is kept beside the ledger" (find (up:chain-hash over) (gethash id (nd::node-beside m0)) :key #'up:chain-hash :test #'equalp))
          (dolist (k honest) (nd::settle-equivocation k (replica k)))
          (check "and judging the fork again takes none of it" (every (lambda (h) (equalp h (up:chain-hash tip))) (ef-tips honest id)))
          (ef-hold keys nil)
          (drive)
          (let ((rm (ef-removal (replica m0))))
            (check "a removal is recorded" (and rm t))
            (when rm
              (check-bytes "extending the tip the keys held when they took the proof" (up:update-prev-hash rm) (up:chain-hash tip))
              (check "every copy ends on it" (every (lambda (h) (equalp h (up:chain-hash rm))) (ef-tips (cons a keys) id))))))))))

;;; One member takes the proof an update before the others: they cosign one more, not knowing.
(with-gate ("e. keys that took the proof at different tips end on the furthest cosigned update")
  (with-fork-world ()
    (let ((ua (rw-open a la)))
      (pay)
      (let* ((early (nd:tip la)) (ub (twin ua good 23 '())) (p (proof ua ub)))
        (ef-hold keys t)
        (ef-tell (list m0) p)
        (let ((late (rw-open a la)))
          (check "the member that holds the proof did not cosign the next update; the other two did"
                 (and (not (rw-cosigned-by-p late m0)) (rw-cosigned-by-p late m1) (rw-cosigned-by-p late m2)))
          (check-bytes "its copy stays where it took the proof" (lg:ledger-chain-tip (nd:record-ledger (replica m0))) (up:chain-hash early))
          (ef-tell (list m1 m2 s0 s1) p)
          (check "the others' copies hold the later update" (every (lambda (h) (equalp h (up:chain-hash late))) (ef-tips (list m1 m2 s0 s1) id)))
          (ef-hold keys nil)
          (drive)
          (let ((rm (ef-removal (replica m1))))
            (check "a removal is recorded" (and rm t))
            (when rm
              (check-bytes "extending the furthest cosigned update" (up:update-prev-hash rm) (up:chain-hash late))
              (check "every copy ends on it, the earlier key's too: it took the update between"
                     (every (lambda (h) (equalp h (up:chain-hash rm))) (ef-tips (cons a keys) id)))
              (check-equal "nothing cosigned is lost" (ef-balances keys id d2) (make-list 5 :initial-element 7000000)))))))))

;;; ---------------------------------------------------------------------------
;;; f. Keys that learn of the versions and their cosignatures in different orders.

(with-gate ("f. keys that learn the evidence in different orders, or from the removal, or after it, end on one ledger")
  (with-fork-world ()
    (let ((ua (rw-open a la)))
      (rw-without (m0) (pay))
      (let* ((tip (nd:tip la)) (ua1 (nd::record-update-at la (1+ n)))
             (ub (twin ua good 13 (list m0 m2)))
             (ub1 (twin ua1 ub 14 (list m0 m2) :seq (1+ n) :on ub))
             (p1 (proof ua ub)) (p2 (proof ua1 ub1)))
        (ef-hold keys t)
        ;; M1: what was built on the versions first, which it cannot read without the fork
        (ef-tell (list m1) p2)
        (check-equal "M1 cannot judge the second proof before the first: nothing moves" (lg:ledger-sequence (nd:record-ledger (replica m1))) (up:update-seq tip))
        ;; S0: the fork only, and it hears no more until it is asked to sign.  S1: nothing, and away.
        (ef-tell (list s0) p1)
        (check-equal "S0, with the fork alone, keeps the cosigned branch" (lg:ledger-sequence (nd:record-ledger (replica s0))) (up:update-seq tip))
        (setf (getf (nd:node-adversary s0) :ignore-fraud) t)
        (setf (getf (nd:node-adversary s1) :ignore-fraud) t (getf (nd:node-adversary s1) :refuse-cosign) t)
        ;; M0: the fork, then what was built on it
        (ef-tell (list m0) p1)
        (check-equal "M0, with the fork alone, keeps the branch it holds" (lg:ledger-sequence (nd:record-ledger (replica m0))) (up:update-seq tip))
        (ef-tell (list m0) p2)
        (check-equal "and with both built on, steps back to the update before the fault" (lg:ledger-sequence (nd:record-ledger (replica m0))) (1- n))
        (check-equal "M1, given the fork by that, judges the proof it had kept: it is where M0 is"
                     (lg:ledger-sequence (nd:record-ledger (replica m1))) (1- n))
        (check-equal "S0 heard none of it" (lg:ledger-sequence (nd:record-ledger (replica s0))) (up:update-seq tip))
        (setf (getf (nd:node-adversary s0) :ignore-fraud) nil)
        (ef-hold keys nil)
        (rw-drive (list m0 m1 s0) (lambda () (ef-removal (replica m0))))
        (let* ((rm (ef-removal (replica m0))) (o (and rm (op:update-op rm))))
          (check "a removal is recorded" (and rm t))
          (when rm
            (check-bytes "extending the update before the fault" (up:update-prev-hash rm) (up:chain-hash good))
            (check-equal "removing M2" (mapcar #'u:bytes->hex (op:field o :removed-keys)) (list (nd:node-pubkey-hex m2)))
            (check "S0 learned what was built on the second version from the removal it was asked to sign, and signed"
                   (rw-cosigned-by-p rm s0))
            (check "S1, away, took it on the vault's signatures" (and (not (rw-cosigned-by-p rm s1))
                                                                      (equalp (lg:ledger-chain-tip (nd:record-ledger (replica s1))) (up:chain-hash rm))))
            (check "every copy ends on it" (every (lambda (h) (equalp h (up:chain-hash rm))) (ef-tips (cons a keys) id)))
            ;; the evidence reaches S1 after all
            (setf (getf (nd:node-adversary s1) :ignore-fraud) nil (getf (nd:node-adversary s1) :refuse-cosign) nil)
            (ef-tell (list s1) p1) (ef-tell (list s1) p2)
            (dolist (k keys) (nd::drive-removals k))
            (check "evidence that arrives after the removal moves nothing" (every (lambda (h) (equalp h (up:chain-hash rm))) (ef-tips (cons a keys) id)))))))))

;;; The late evidence: every key saw one version built on, the removal is recorded and its move
;;; mined.  Then what was built on the other version surfaces.
(with-gate ("f. late evidence: the recorded removal stands, and the key it convicts is owed a further removal")
  (with-fork-world ()
    (let ((ua (rw-open a la)))
      (rw-without (m0) (pay))
      (let* ((tip (nd:tip la)) (ua1 (nd::record-update-at la (1+ n)))
             (ub (twin ua good 15 (list m0 m2)))
             (ub1 (twin ua1 ub 16 (list m0 m2) :seq (1+ n) :on ub))
             (p1 (proof ua ub)) (p2 (proof ua1 ub1)))
        (ef-tell keys p1)
        (drive)
        (let* ((rm (ef-removal (replica m0))) (txid (and rm (op:field (op:update-op rm) :new-outpoint-txid))))
          (check "the removal is recorded at the tip of the cosigned branch, removing no key"
                 (and rm (equalp (up:update-prev-hash rm) (up:chain-hash tip)) (null (op:field (op:update-op rm) :removed-keys))))
          (when rm
            (check "its move is signed" (and (ef-move keys rm) t))
            (setf (gethash txid confirmed) (+ *height* 1))                     ; mined
            (incf *height* 10)
            (ef-tell keys p2)
            (check "the second proof verifies on a key that holds the first" (nd::verify-received-proof s0 p2))
            (check "no copy steps back below the recorded removal"
                   (every (lambda (k) (let ((u (nd::record-update-at (replica k) (up:update-seq rm)))) (and u (equalp (up:chain-hash u) (up:chain-hash rm))))) keys))
            (check-equal "the transfer stands" (ef-balances keys id d2) (make-list 5 :initial-element 7000000))
            (check "the keys not convicted hold grounds against M2"
                   (every (lambda (k) (gethash id (nd::node-pending-removals k))) (list m0 m1 s0 s1)))
            (check-equal "they ask for M2 to leave the vault, and for nothing else: the seat is vacant already"
                         (multiple-value-bind (removed reason) (nd::pending-removal-terms m0 (replica m0) (gethash id (nd::node-pending-removals m0)))
                           (list (mapcar #'u:bytes->hex removed) reason))
                         (list (list (nd:node-pubkey-hex m2)) nil))
            (rw-drive keys (lambda () (not (eq (ef-removal (replica m0)) rm))) :passes 4)
            ;; The first removal's move split the operator's stake, M2's share included: nothing is
            ;; left on the ledger to pay a second move's fee (DEP-23 Limits).
            (check "the further removal is theirs to record, and waits for a splice-in to pay its fee"
                   (and (eq (ef-removal (replica m0)) rm)
                        (some (lambda (k) (some (lambda (line) (search "nothing pays the fee; it needs a splice-in" line)) (nd::node-log k)))
                              (list m0 m1 s0 s1))))
            (check "every copy still ends on the first removal" (every (lambda (h) (equalp h (up:chain-hash rm))) (ef-tips (cons a keys) id)))
            (check-equal "the transfer still stands" (ef-balances keys id d2) (make-list 5 :initial-element 7000000))))))))

;;; ---------------------------------------------------------------------------
;;; h. The floor.

(defun ef-floor (decide)
  (with-rule (decide)
    (with-fork-world ()
      (rw-open a la) (pay)
      (let* ((tip (nd:tip la)) (qb (nd::latest-vault-record la))
             (ub (ef-signed a id qb (nd::record-update-at la (1- (up:update-seq qb))) (ef-open-op 17) '())))
        (ef-tell keys (proof qb ub))
        (drive)
        (list :tip tip :qb qb :rm (ef-removal (replica m0)) :tips (ef-tips (cons a keys) id) :b2 (ef-balances keys id d2))))))

(with-gate ("h. the floor: a twin of the record that made the vault changes nothing below the tip")
  (let* ((r (ef-floor t)) (rm (getf r :rm)))
    (check "the operator is removed" (and rm (eql (op:field (op:update-op rm) :vacate-reason) 1)))
    (when rm
      (check-bytes "at the tip" (up:update-prev-hash rm) (up:chain-hash (getf r :tip)))
      (check "every copy ends on it" (every (lambda (h) (equalp h (up:chain-hash rm))) (getf r :tips)))
      (check-equal "the transfer stands" (getf r :b2) (make-list 5 :initial-element 7000000))))
  (let* ((r (ef-floor nil)) (rm (getf r :rm)))
    (check "under the rule before, the ledger went back to that record, and the transfer with it"
           (and rm (equalp (up:update-prev-hash rm) (up:chain-hash (getf r :qb))) (equal (getf r :b2) (make-list 5 :initial-element nil)))
           (format nil "~s" (list (and rm (up:update-seq rm)) (getf r :b2))))))

;;; ---------------------------------------------------------------------------
;;; Attacks on the rule.

;;; Later, the operator and ONE member: they can cosign a twin and its child between them, but not
;;; to the threshold; and a draft an honest member once cosigned at n gives the twin its threshold
;;; but not its child.
(with-gate ("attack: later, the operator and one member cannot make a second version that was built on")
  (with-fork-world ()
    (let ((ua (rw-open a la)))
      (pay)
      (let* ((tip (nd:tip la)) (ua1 (nd::record-update-at la (1+ n)))
             (ub (twin ua good 18 (list m0 m2)))              ; M0's cosignature: a draft it signed at n, honestly
             (ub1 (twin ua1 ub 19 (list m2) :seq (1+ n) :on ub)))
        (bus:bus-publish bus (w:update-event (nd::node-keypair a) ub1))
        (ef-tell keys (proof ua ub))
        (drive)
        (let ((rm (ef-removal (replica m0))))
          (check "the removal extends the tip of the cosigned branch" (and rm (equalp (up:update-prev-hash rm) (up:chain-hash tip))))
          (check-equal "the transfer stands" (ef-balances keys id d2) (make-list 5 :initial-element 7000000)))))))

;;; Later, the operator and a MAJORITY of the members (two of three).
(with-gate ("attack: later, the operator and two of three members build a second version: the transfer is erased, one of the two is convicted")
  (with-fork-world ()
    (let ((ua (rw-open a la)))
      (rw-without (m2) (pay))                                 ; M2 keeps off the first branch from n + 1 on
      (let* ((ua1 (nd::record-update-at la (1+ n)))
             (ub (twin ua good 20 (list m1 m2)))
             (ub1 (twin ua1 ub 21 (list m1 m2) :seq (1+ n) :on ub)))
        (bus:bus-publish bus (w:update-event (nd::node-keypair a) ub1))
        (ef-tell keys (proof ua ub))
        (drive)
        (let* ((rm (ef-removal (replica m0))) (o (and rm (op:update-op rm))))
          (check "a removal is recorded" (and rm t))
          (when rm
            (check-bytes "the ledger goes back to the update before the fault" (up:update-prev-hash rm) (up:chain-hash good))
            (check-equal "the transfer is erased" (ef-balances (list m0 s0 s1) id d2) (make-list 3 :initial-element 0))
            (check-equal "M1, which cosigned on top of both versions, is removed; M2, which kept off the first, is not"
                         (mapcar #'u:bytes->hex (op:field o :removed-keys)) (list (nd:node-pubkey-hex m1)))))))))

;;; The same erasure by another proof type: an update signed today onto an old update.  It needs no
;;; cosignature to be a NonConformingUpdate.
(defun ef-rewind (decide)
  (with-rule (decide)
    (with-fork-world ()
      (let ((ua (rw-open a la)))
        (pay)
        (let* ((tip (nd:tip la))
               (stray (twin ua (nd::record-update-at la (- n 2)) 22 '()))       ; sequence n, following n - 2
               (p (fr:make-non-conforming-update-proof (nd:node-pubkey a) (hx id) stray)))
          (ef-tell keys p)
          (drive)
          (list :tip tip :good (up:chain-hash good) :rm (ef-removal (replica m0)) :verified (nd::verify-received-proof s0 p)
                :b2 (ef-balances keys id d2)))))))

(with-gate ("attack: an uncosigned update signed onto an old update (a NonConformingUpdate) erases nothing either")
  (let* ((r (ef-rewind nil)) (rm (getf r :rm)))
    (check "under the rule before: the proof verifies, the ledger goes back to the update before its sequence, the transfer is erased"
           (and rm (equalp (up:update-prev-hash rm) (getf r :good)) (equal (getf r :b2) (make-list 5 :initial-element 0)))
           (format nil "~s" (list (and rm (up:update-seq rm)) (getf r :b2)))))
  (let* ((r (ef-rewind t)) (rm (getf r :rm)))
    (check "the operator is removed for it" (and rm (eql (op:field (op:update-op rm) :vacate-reason) 1)))
    (when rm
      (check-bytes "at the tip: a copy that never took the faulty update undoes nothing for it" (up:update-prev-hash rm) (up:chain-hash (getf r :tip)))
      (check-equal "the transfer stands" (getf r :b2) (make-list 5 :initial-element 7000000)))))

(report)
