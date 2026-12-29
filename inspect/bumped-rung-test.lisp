;;;; inspect/bumped-rung-test.lisp — DEP-03 §Fee ladder, DEP-23 §6: a vault that a higher rung made.
;;;;
;;;; A move is signed at four fees and the chain takes one of them.  When it is not rung 0 the vault
;;;; holds less than its record says, by that rung's extra fee, which the collateral bears.  Every
;;;; later move is built from what the vault holds: the next rotation, a removal with the operator
;;;; in place, a removal of the operator.  And a higher rung goes out only after the one below it
;;;; has been out six blocks, whatever the age of the record.

(in-package #:cl-deposits.test)

(defvar *height* 1000)

(defun br-world (seed tag)
  "An operator and five keys (3 + 2) on one relay and one chain they can read, the first vault
   funded and a deposit credited.  Returns a plist."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (utxos (make-hash-table :test #'equal))                      ; "txid:vout" -> chain-fn's plist
         (confirmed (make-hash-table :test #'equalp))                 ; txid -> the height it confirmed at
         (sent '())                                                   ; (node-key . txid), newest first
         (key (lambda (txid vout) (format nil "~a:~a" (u:bytes->hex txid) vout)))
         (cf (lambda (txid vout &optional mempool) (declare (ignore mempool)) (gethash (funcall key txid vout) utxos)))
         (txh (lambda (txid) (gethash txid confirmed)))
         (bh (lambda (h) (u:sha256 (u:int->be (+ seed h) 8))))
         (fund (lambda (txid vout sats &optional spk)
                 (setf (gethash (funcall key txid vout) utxos) (list* :value-sats sats :confirmations 6 (and spk (list :spk spk))))))
         (nodes '()))
    (flet ((node (k)
             (let ((n nil))
               (setf n (nd:make-node :priv (tk k) :bus bus :height-fn hf :chain-fn cf :tx-height-fn txh :block-hash-fn bh
                                     :broadcast-fn (lambda (bytes)
                                                     (push (cons n (btx:tx-txid (btx:parse-tx (cl-consensus.wire:make-reader bytes)))) sent)
                                                     t)))
               (push n nodes)
               n)))
      (let* ((a (node (+ seed 11111111111111116001)))
             (keys (loop for i from 1 to 5 collect (node (+ seed 22222222222222226002 (* i 1111)))))
             (la (nd:open-ledger a :reserves-id (format nil "genesis:bumped-rung-~a" tag) :reserves 15600000 :collateral 23400000))
             (id (nd:record-id-hex la))
             (funding (u:sha256 (u:int->be seed 8))))
        (dolist (m keys) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
        (flet ((stage ()
                 (loop for m in keys for i from 0
                       do (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                                 :role (if (< i 3) 0 1) :succession-max 100000000000))))
          (stage)
          (funcall fund funding 1 39000)
          (nd:begin-quorum a la :funding-txid funding :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000 :ruleset "one-vault-v10")
          (let* ((w1 (nd:make-wallet :priv (tk (+ seed 55555555555555559978)) :bus bus)) (d1 (nd:wallet-open-deposit w1 id)))
            (nd:credit-onchain a la d1 10000000 :txid (u:sha256 (hx "b0c0ffee")))
            (list :bus bus :a a :keys keys :la la :id id :d1 d1 :stage #'stage :fund fund :utxos utxos :key key
                  :sent (lambda () sent) :forget (lambda () (setf sent '()))
                  :held (lambda (rung0)                               ; the signed rungs of a move, as transactions
                          (let ((e (some (lambda (n) (gethash rung0 (nd::node-inflight-rotations n))) (cons a keys))))
                            (and e (mapcar (lambda (b) (and b (btx:parse-tx (cl-consensus.wire:make-reader b)))) (getf e :rungs)))))
                  :mine (lambda (tx height)                           ; the chain takes TX at HEIGHT
                          (dolist (in (btx:tx-inputs tx)) (remhash (funcall key (btx:txin-prev-hash in) (btx:txin-prev-index in)) utxos))
                          (loop for out in (btx:tx-outputs tx) for i from 0
                                do (setf (gethash (funcall key (btx:tx-txid tx) i) utxos)
                                         (list :value-sats (btx:txout-value out) :confirmations 6 :spk (btx:txout-script out))))
                          (setf (gethash (btx:tx-txid tx) confirmed) height)
                          tx))))))))

(defun br-books (n id)
  "(reserves collateral rung-fees) of ledger ID on node N's replica."
  (let ((l (nd:record-ledger (nd:find-record n id))))
    (list (lg:ledger-reserves-amount l) (lg:ledger-collateral-amount l) (lg:ledger-vault-rung-fees l))))

(defun br-vault (n id)
  "(txid sats) of the vault ledger ID names, as node N's chain shows it."
  (multiple-value-bind (r txid vout sats) (nd::named-reserves n (nd:find-record n id))
    (declare (ignore r vout))
    (list (u:bytes->hex txid) sats)))

(defun br-out0 (tx) (btx:txout-value (first (btx:tx-outputs tx))))

(with-gate ("a vault a higher rung made: the next rotation, a removal with the operator in place, the operator's removal")
  (let* ((w (br-world 880000 "moves")) (a (getf w :a)) (keys (getf w :keys)) (la (getf w :la)) (id (getf w :id))
         (m0 (first keys)) (m1 (second keys)) (m2 (third keys)) (s0 (fourth keys)) (s1 (fifth keys))
         (all (cons a keys)) (reserves 15600000))
    (flet ((mine (tx) (incf *height* 1) (funcall (getf w :mine) tx *height*))
           (agree (what expected)
             (check-equal (format nil "every node's books after ~a" what)
                          (remove-duplicates (mapcar (lambda (n) (br-books n id)) all) :test #'equal)
                          (list expected)))
           (proofs (&rest ps) (format nil "[~{~a~^,~}]" (mapcar (lambda (p) (w:json (fr:proof->json p))) ps)))
           (equivocation (cosigners)
             ;; the operator signs two updates at the sequence after its tip, COSIGNERS both: one onto
             ;; the tip and one onto the update before it
             (let* ((tip (first (nd:record-history la)))
                    (mk (lambda (tag)
                          (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                          :seq (1+ (up:update-seq tip))
                                                          :prev-hash (if (or (string= tag "01") (null cosigners)) (up:chain-hash tip) (up:update-prev-hash tip))
                                                          :block-height *height*
                                                          :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
                            (dolist (c cosigners)
                              (push (up:sign-cosignature u (nd::node-priv c) (nd:node-pubkey c) (nd::member-ledger-hash c)) (up:update-cosignatures u)))
                            (up:sign-operator u (nd::node-priv a))
                            u))))
               (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) (funcall mk "01") (funcall mk "02")))))
      ;; ---- a rotation whose rung 0 never confirms: rung 2 does
      (funcall (getf w :stage))
      (nd:rotate-vault a la :timeout 20 :ruleset "one-vault-v10")
      (let* ((u1 (nd:begin-quorum a la :ruleset "one-vault-v10"))
             (o1 (op:update-op u1))
             (rungs1 (funcall (getf w :held) (op:field o1 :new-outpoint-txid)))
             (fee1 (* 2 (rot:rotation-vsize 5 '(34 34) nil)))
             (v0 (- 39000 fee1)) (v2 (- 39000 (* 4 fee1))))
        (check-equal "the rotation is signed at four rungs" (length rungs1) 4)
        (check-equal "rung 0's vault is what the record says" (* 1000 (br-out0 (first rungs1))) (+ (op:field o1 :amount) (op:field o1 :collateral-amount)))
        (check-equal "the fold keeps what each rung pays above rung 0: 0, f, 3f and 7f"
                     (third (br-books a id)) (list 0 fee1 (* 3 fee1) (* 7 fee1)))
        (check-equal "which is what the rungs' own vaults differ by"
                     (third (br-books a id)) (mapcar (lambda (tx) (- (br-out0 (first rungs1)) (br-out0 tx))) rungs1))
        (agree "the rotation's record" (list reserves (- (* 1000 v0) reserves) (list 0 fee1 (* 3 fee1) (* 7 fee1))))
        (incf *height* 13)
        (mine (third rungs1))
        (check-equal "rung 2 confirmed: every node's chain shows the vault it made, 3 x fee_0 below the record"
                     (remove-duplicates (mapcar (lambda (n) (br-vault n id)) all) :test #'equal)
                     (list (list (u:bytes->hex (btx:tx-txid (third rungs1))) v2)))
        (check-equal "the books are rung 0's still" (subseq (br-books m0 id) 0 2) (list reserves (- (* 1000 v0) reserves)))
        ;; ---- (b) the next ordinary rotation, from the vault rung 2 made
        (funcall (getf w :stage))
        (multiple-value-bind (txid sats) (nd:rotate-vault a la :timeout 20 :ruleset "one-vault-v10")
          (declare (ignore txid))
          (check-equal "the next rotation moves what the vault holds, less its own fee" sats (- v2 fee1)))
        (let* ((u2 (nd:begin-quorum a la :ruleset "one-vault-v10"))
               (o2 (op:update-op u2))
               (rungs2 (funcall (getf w :held) (op:field o2 :new-outpoint-txid)))
               (w0 (- v2 fee1)) (w1 (- v2 (* 2 fee1))))
          (check "the next rotation is recorded and signed" (and rungs2 (= (length rungs2) 4)))
          (check-bytes "it spends the rung that confirmed" (btx:txin-prev-hash (first (btx:tx-inputs (first rungs2)))) (btx:tx-txid (third rungs1)))
          (check-equal "its reserves are unchanged, and its collateral has borne the higher rung's fee and its own"
                       (list (op:field o2 :amount) (op:field o2 :collateral-amount)) (list reserves (- (* 1000 w0) reserves)))
          (agree "the next rotation" (list reserves (- (* 1000 w0) reserves) (list 0 fee1 (* 3 fee1) (* 7 fee1))))
          (check "every rung spends the vault at the value the chain holds"
                 (every (lambda (tx) (rot:verify-spend tx 0 (vector (cons v2 (btx:txout-script (first (btx:tx-outputs (third rungs1)))))))) rungs2))
          (incf *height* 7)
          (mine (second rungs2))
          (check-equal "its rung 1 confirmed" (br-vault m1 id) (list (u:bytes->hex (btx:tx-txid (second rungs2))) w1))
          ;; ---- (a1) a key is removed from the vault rung 1 made; the operator stays
          (let* ((r0 (nd:find-record m0 id)) (before (lg:ledger-sequence (nd:record-ledger la)))
                 (old-spk (btx:txout-script (first (btx:tx-outputs (second rungs2)))))
                 (rfee (funcall (ov:removal-fee-fn 5 2 nil) 0 0)))
            (multiple-value-bind (u3 txid3)
                (handler-case (nd:record-removal m0 r0 :removed (list (nd:node-pubkey m2)) :proofs (proofs (equivocation (list m2))))
                  (error (e) (check "a key is removed from the vault a higher rung made" nil (princ-to-string e)) (values nil nil)))
              (when u3
                (let* ((o3 (op:update-op u3)) (rungs3 (funcall (getf w :held) txid3)) (x0 (- w1 rfee)))
                  (check "a key is removed from the vault a higher rung made" t)
                  (check-equal "every node took the removal" (mapcar (lambda (n) (lg:ledger-sequence (nd:record-ledger (nd:find-record n id)))) all)
                               (make-list 6 :initial-element (1+ before)))
                  (check-equal "its reserves are unchanged and its collateral is what the vault holds past them, less the fee (§6)"
                               (list (op:field o3 :amount) (op:field o3 :collateral-amount)) (list reserves (- (* 1000 x0) reserves)))
                  (check-equal "four rungs, the collateral paying for each" (length rungs3) 4)
                  (check-equal "rung 0's vault is what the record says" (* 1000 (br-out0 (first rungs3))) (+ (op:field o3 :amount) (op:field o3 :collateral-amount)))
                  (check "every rung spends the vault at the value the chain holds, under cl-consensus"
                         (every (lambda (tx) (rot:verify-spend tx 0 (vector (cons w1 old-spk)))) rungs3))
                  (agree "the removal" (list reserves (- (* 1000 x0) reserves) (list 0 rfee (* 3 rfee) (* 7 rfee))))
                  (incf *height* 7)
                  (mine (second rungs3))
                  (check-equal "the removal's rung 1 confirmed: the vault of the four keys left holds a fee less than its record"
                               (br-vault s0 id) (list (u:bytes->hex (btx:tx-txid (second rungs3))) (- x0 rfee)))
                  ;; a judge that never saw which rung confirmed reads it from the spend it judges
                  (clrhash nd::*vault-rungs*)
                  (check "every key's node finds the removal's move answered by its record, the spent vault read from the spend"
                         (every (lambda (n)
                                  (multiple-value-bind (vault rs vout) (fr:spent-vault (nd::spent-vault-updates (nd:find-record n id)) (up:update-seq u2))
                                    (declare (ignore rs vout))
                                    (nd::spend-answered-p n id (second rungs3) (up:update-seq u2) vault :prevouts (vector (cons w1 old-spk)))))
                                keys))
                  (check "and the rotation before it, which spent the vault rung 2 made"
                         (every (lambda (n)
                                  (multiple-value-bind (vault rs vout) (fr:spent-vault (nd::spent-vault-updates (nd:find-record n id)) (up:update-seq u1))
                                    (declare (ignore rs vout))
                                    (nd::spend-answered-p n id (second rungs2) (up:update-seq u1) vault
                                                          :prevouts (vector (cons v2 (btx:txout-script (first (btx:tx-outputs (third rungs1)))))))))
                                keys))
                  ;; ---- (a2) the operator is removed for fraud from the vault the removal's rung 1 made
                  (let* ((left (list m0 m1 s0 s1)) (proof (equivocation '()))
                         (owed (lg:total-obligations (nd:record-ledger la)))
                         (held (- x0 rfee))
                         (first-key (find 0 left :key (lambda (n) (nd::removal-turn n (nd:find-record n id) '()))))
                         (before (lg:ledger-sequence (nd:record-ledger la))))
                    (dolist (n (remove first-key left)) (nd::handle-operator-fraud n proof))
                    (nd::handle-operator-fraud first-key proof)
                    (let* ((u4 (nd::latest-vault-record (nd:find-record m0 id))) (o4 (op:update-op u4))
                           (recorded (and (eq (op:operation-type o4) :quorum-removal) (eql (op:field o4 :vacate-reason) 1))))
                      (check "the operator is removed from the vault a higher rung made" recorded
                             (format nil "the vault record is at seq ~a, a ~a" (up:update-seq u4) (op:operation-type o4)))
                      (when recorded
                        (let* ((rungs4 (funcall (getf w :held) (op:field o4 :new-outpoint-txid))) (tx (first rungs4))
                               (ffee (funcall (ov:removal-fee-fn 4 2 nil) 0 4))
                               (spk3 (btx:txout-script (first (btx:tx-outputs (second rungs3))))))
                          (check-equal "every node took it" (mapcar (lambda (n) (lg:ledger-sequence (nd:record-ledger (nd:find-record n id)))) all)
                                       (make-list 6 :initial-element (1+ before)))
                          (check "its move is signed" (and tx t))
                          (when tx
                            (check-equal "the next vault holds what is owed" (* 1000 (br-out0 tx)) owed)
                            (check-equal "the four shares are the stake: what the vault holds, less the fee and what is owed"
                                         (reduce #'+ (subseq (btx:tx-outputs tx) 1 5) :key #'btx:txout-value)
                                         (- held ffee (floor owed 1000)))
                            (check "every rung spends the vault at the value the chain holds, under cl-consensus"
                                   (every (lambda (r) (rot:verify-spend r 0 (vector (cons held spk3)))) rungs4))
                            (agree "the operator's removal" (list owed 0 (list 0 0 0 0)))
                            (check "the ledger is vacant on every node"
                                   (every (lambda (n) (lg:ledger-vacant (nd:record-ledger (nd:find-record n id)))) all))
                            (incf *height* 2)
                            (mine tx)
                            (clrhash nd::*vault-rungs*)
                            (check "and every key's node finds its move answered by its record"
                                   (every (lambda (n)
                                            (multiple-value-bind (vault rs vout) (fr:spent-vault (nd::spent-vault-updates (nd:find-record n id)) (up:update-seq u3))
                                              (declare (ignore rs vout))
                                              (nd::spend-answered-p n id tx (up:update-seq u3) vault :prevouts (vector (cons held spk3)))))
                                          left))))))))))))))))

(with-gate ("a removal's amounts are read from the rung that made the vault, by a replica with no chain")
  ;; the fold alone: the ledger after a rotation of four rungs takes a removal whose amounts are §6's for
  ;; the vault of any of them, and no other
  (let* ((w (br-world 881000 "fold")) (a (getf w :a)) (keys (getf w :keys)) (la (getf w :la)) (id (getf w :id)))
    (funcall (getf w :stage))
    (nd:rotate-vault a la :timeout 20 :ruleset "one-vault-v10")
    (nd:begin-quorum a la :ruleset "one-vault-v10")
    (let* ((l (nd:record-ledger (nd:find-record (first keys) id)))
           (fees (lg:ledger-vault-rung-fees l))
           (books (floor (+ (lg:ledger-reserves-amount l) (lg:ledger-collateral-amount l)) 1000))
           (rfee (funcall (ov:removal-fee-fn 5 2 nil) 0 0))
           (removed (list (nd:node-pubkey (third keys))))
           (anchor (lg:ledger-chain-tip l)))
      (multiple-value-bind (members standbys)
          (lg:keys-left (mapcar #'lg:member-pubkey (lg:ledger-quorum-members l)) (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys l)) removed)
        (flet ((removal (collateral)
                 (list :type :quorum-removal :reserves-id "x" :spending-txid (u:sha256 (hx "01")) :new-outpoint-txid (u:sha256 (hx "01"))
                       :new-outpoint-vout 0 :amount (lg:ledger-reserves-amount l) :collateral-amount collateral
                       :ledger-hash anchor :quorum-members members :quorum-standbys standbys :removed-keys removed :removal-proofs "[]"))
               (folds (o)
                 (let ((lg:*removal-proof-checker* nil) (lg::*update-operator* (nd:node-pubkey (first keys))))
                   (handler-case (lg:ledger-vault-rung-fees (lg:speculate l o *height* (1+ (lg:ledger-sequence l))))
                     (error (e) (princ-to-string e))))))
          (check-equal "four rungs made the vault" (length fees) 4)
          (loop for short in fees for i from 0
                do (check-equal (format nil "the amounts of a removal from rung ~a's vault are folded" i)
                                (folds (removal (- (* 1000 (- books short rfee)) (lg:ledger-reserves-amount l))))
                                (list 0 rfee (* 3 rfee) (* 7 rfee))))
          (check "amounts that are no rung's are refused, as before"
                 (stringp (folds (removal (- (* 1000 (- books 1 rfee)) (lg:ledger-reserves-amount l))))))
          (check "and so are amounts for more than the highest rung took"
                 (stringp (folds (removal (- (* 1000 (- books (* 15 (second fees)) rfee)) (lg:ledger-reserves-amount l)))))))))))

(with-gate ("the bump clock: a rung goes out only after the one below it has been out six blocks")
  (let* ((w (br-world 882000 "clock")) (a (getf w :a)) (keys (getf w :keys)) (la (getf w :la)) (id (getf w :id)))
    (flet ((sent-by (n) (reverse (loop for (who . txid) in (funcall (getf w :sent)) when (eq who n) collect txid)))
           (pass (&rest nodes) (dolist (n nodes) (nd::drive-rotation-rebroadcast n))))
      ;; ---- the signatures come late: no key signs the rungs for twenty blocks
      (funcall (getf w :stage))
      (nd:rotate-vault a la :timeout 20 :ruleset "one-vault-v10")
      (dolist (k keys) (setf (getf (nd:node-adversary k) :withhold-rungs) id))
      (let* ((nd::*rung-sign-timeout* 1)
             (u (nd:begin-quorum a la :ruleset "one-vault-v10"))
             (rungs (fr:rotation-rungs (op:update-op u))))
        (check "the rotation is recorded, and nothing of it is signed or sent" (and (= (length rungs) 4) (null (funcall (getf w :sent)))))
        (incf *height* 20)
        (dolist (k keys) (setf (getf (nd:node-adversary k) :withhold-rungs) nil))
        (pass a)
        (check-equal "twenty blocks after its record, signed at last: rung 0 is what the operator broadcasts"
                     (mapcar #'u:bytes->hex (remove-duplicates (sent-by a) :test #'equalp)) (list (u:bytes->hex (first rungs))))
        (pass a) (pass a)
        (check-equal "and goes on broadcasting, pass after pass"
                     (mapcar #'u:bytes->hex (remove-duplicates (sent-by a) :test #'equalp)) (list (u:bytes->hex (first rungs))))
        (incf *height* 5)
        (pass a)
        (check-equal "five blocks later, unconfirmed: rung 0 still"
                     (mapcar #'u:bytes->hex (remove-duplicates (sent-by a) :test #'equalp)) (list (u:bytes->hex (first rungs))))
        (incf *height* 1)
        (pass a)
        (check-equal "six blocks after rung 0 went out: rung 1"
                     (mapcar #'u:bytes->hex (remove-duplicates (sent-by a) :test #'equalp)) (mapcar #'u:bytes->hex (subseq rungs 0 2)))
        (incf *height* 5)
        (pass a)
        (check-equal "rung 2 waits on rung 1's six blocks, not on the record's age"
                     (mapcar #'u:bytes->hex (remove-duplicates (sent-by a) :test #'equalp)) (mapcar #'u:bytes->hex (subseq rungs 0 2)))
        (incf *height* 1)
        (pass a)
        (check-equal "and goes out after them"
                     (mapcar #'u:bytes->hex (remove-duplicates (sent-by a) :test #'equalp)) (mapcar #'u:bytes->hex (subseq rungs 0 3)))
        ;; ---- a key that holds the rungs (Kind 9107) and has sent none: it starts at rung 0 too
        (let ((k (first keys)))
          (check "a key's node holds every signed rung" (= 4 (count-if-not #'null (getf (gethash (first rungs) (nd::node-inflight-rotations k)) :rungs))))
          (pass k)
          (check-equal "a holder that has broadcast nothing and sees nothing in its mempool broadcasts rung 0"
                       (mapcar #'u:bytes->hex (sent-by k)) (list (u:bytes->hex (first rungs)))))
        ;; ---- a holder whose mempool shows a rung another sent takes its clock from there
        (let ((k (second keys)))
          (funcall (getf w :fund) (third rungs) 0 1)      ; rung 2's vault, as a mempool shows it
          (setf (getf (gethash (funcall (getf w :key) (third rungs) 0) (getf w :utxos)) :confirmations) 0)
          (pass k)
          (check-equal "a holder whose mempool shows rung 2 broadcasts rung 2, and nothing above it"
                       (mapcar #'u:bytes->hex (remove-duplicates (sent-by k) :test #'equalp)) (list (u:bytes->hex (third rungs))))
          (incf *height* 6)
          (pass k)
          (check-equal "and rung 3 six blocks after it first saw rung 2"
                       (mapcar #'u:bytes->hex (remove-duplicates (sent-by k) :test #'equalp)) (mapcar #'u:bytes->hex (subseq rungs 2 4))))))))

(report)
