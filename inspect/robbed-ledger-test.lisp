;;;; inspect/robbed-ledger-test.lisp — a ledger whose vault was taken, between whole nodes over a chain of
;;;; blocks they can read: T of the vault's keys spend it with a transaction no record authorises, and the
;;;; honest operator and the honest members stop signing ordinary updates on it (DEP-06 §Spend challenge,
;;;; DEP-23 §4).  The spend challenge, the proofs and the records still go; a move of a record stops nothing,
;;;; not even when the record reaches a node after its move; the stop is kept over a restart, and lifts when
;;;; the spend leaves the chain.  A record that only claims to answer, one that follows nothing we hold or one
;;;; whose rungs are not the spend, holds no stop off; what falls due on a stopped ledger is not held against its
;;;; operator.

(in-package #:cl-deposits.test)

(defvar *height* 1000)

(defun rl-world (seed)
  "An operator A and five keys (3 members, 2 standbys) on one relay, and a chain of blocks.  A plist:
   :MINE (txid) puts a broadcast transaction in the next block, or an empty one; :DROP (height) replaces the
   blocks from HEIGHT up with empty ones."
  (let* ((bus (bus:make-mock-bus)) (*height* 1000)
         (sent (make-hash-table :test #'equalp))                     ; txid -> transaction
         (blocks (make-hash-table))                                  ; height -> transactions
         (forks (make-hash-table))                                   ; height -> how often the block was replaced
         (outputs (make-hash-table :test #'equalp))                  ; (txid vout) -> (sats . spk)
         (top 1000)
         (hash-at (lambda (h) (and (<= h top) (u:sha256 (u:cat (u:int->be (+ seed h) 8) (u:octets (gethash h forks 0)))))))
         (height-of (lambda (b) (loop for h from top downto 900 when (equalp b (funcall hash-at h)) return h)))
         (in-chain (lambda (f) (loop for h from top downto 900 when (some f (gethash h blocks)) return h)))
         (spends (lambda (tx txid vout) (find-if (lambda (in) (and (equalp (btx:txin-prev-hash in) txid) (= (btx:txin-prev-index in) vout))) (btx:tx-inputs tx))))
         (tx-height (lambda (txid) (funcall in-chain (lambda (tx) (equalp (btx:tx-txid tx) txid)))))
         (chain-fn (lambda (txid vout &optional mempool)
                     (declare (ignore mempool))
                     (let ((o (gethash (list txid vout) outputs)) (h (or (funcall tx-height txid) (and (not (gethash txid sent)) 950))))
                       (and o h (not (funcall in-chain (lambda (tx) (funcall spends tx txid vout))))
                            (list* :value-sats (car o) :confirmations (- top h -1) (and (cdr o) (list :spk (cdr o))))))))
         (spender-fn (lambda (from to outpoints)
                       (loop for h from from to (min to top)
                             append (loop for tx in (gethash h blocks)
                                          append (loop for (txid . vout) in outpoints
                                                       when (funcall spends tx txid vout)
                                                         collect (list :txid txid :vout vout :tx (u:bytes->hex (btx:serialize-tx tx)) :height h
                                                                       :block-hash (funcall hash-at h)
                                                                       :prevouts (map 'list (lambda (in) (gethash (list (btx:txin-prev-hash in) (btx:txin-prev-index in)) outputs))
                                                                                      (btx:tx-inputs tx))))))))
         (broadcast (lambda (bytes)
                      (let ((tx (btx:parse-tx (cl-consensus.wire:make-reader bytes))))
                        (setf (gethash (btx:tx-txid tx) sent) tx)
                        (loop for out in (btx:tx-outputs tx) for i from 0
                              do (setf (gethash (list (btx:tx-txid tx) i) outputs) (cons (btx:txout-value out) (btx:txout-script out))))
                        t))))
    (flet ((node (k &optional dir)
             (nd:make-node :priv (tk k) :bus bus :height-fn (lambda () top) :chain-fn chain-fn :spender-fn spender-fn
                           :tx-height-fn tx-height :block-hash-fn hash-at :height-of-block height-of :broadcast-fn broadcast :data-dir dir
                           :block-outputs-fn
                           (lambda (h)
                             (when (<= h top)
                               (values (funcall hash-at h) (funcall hash-at (1- h))
                                       (loop for tx in (gethash h blocks)
                                             append (loop for o in (btx:tx-outputs tx) for i from 0
                                                          collect (list (btx:tx-txid tx) i (btx:txout-value o) (btx:txout-script o)))))))
                           :output-in-block
                           (lambda (txid vout block)
                             (let* ((h (if block (funcall height-of block) (or (funcall tx-height txid) -1))) (o (gethash (list txid vout) outputs)))
                               (cond ((null h) (values :no-block top))
                                     ((and o (eql (funcall tx-height txid) h)) (values :paid h (cdr o) (car o)))
                                     (t :absent)))))))
      (let* ((a-dir (uiop:ensure-directory-pathname (scratch "robbed-a-~a" (scratch-id)))) (a-key (+ seed 11111111111111116001))
             (m-dir (uiop:ensure-directory-pathname (scratch "robbed-m-~a" (scratch-id)))) (m-key (+ seed 22222222222222226002 2222))
             (a (node a-key a-dir))
             (keys (loop for i from 1 to 5 collect (node (+ seed 22222222222222226002 (* i 1111)) (and (= i 2) m-dir))))
             (la nil) (funding (u:sha256 (u:int->be seed 8))))
        (dolist (n (list a (second keys))) (setf (nd::node-loading n) nil))
        (setf la (nd:open-ledger a :reserves-id (format nil "genesis:robbed-~a" seed) :reserves 15600000 :collateral 23400000))
        (dolist (m keys) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
        (flet ((stage ()
                 (loop for m in keys for i from 0
                       do (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                                 :role (if (< i 3) 0 1) :succession-max 100000000000))))
          (stage)
          (setf (gethash (list funding 1) outputs) (list 39000))      ; its script is known once the vault is
          (multiple-value-bind (u reserves)
              (nd:begin-quorum a la :funding-txid funding :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000 :ruleset "one-vault-v10")
            (declare (ignore u))
            (setf (gethash (list funding 1) outputs) (cons 39000 (rs:reserves-spk reserves))))
          (let* ((w1 (nd:make-wallet :priv (tk (+ seed 55555555555555559966)) :bus bus)) (d1 (nd:wallet-open-deposit w1 (nd:record-id-hex la))))
            (list :bus bus :a a :la la :id (nd:record-id-hex la) :keys keys :wallet w1 :d1 d1 :sent sent :stage #'stage :funding funding
                  :again (lambda (which)
                           (let ((n (if (eq which :operator) (node a-key a-dir) (node m-key m-dir)))) (nd:load-data-dir n) n))
                  :height (lambda () top) :hash-at hash-at :broadcast broadcast
                  :mine (lambda (&optional txid)
                          (incf top)
                          (setf (gethash top blocks) (and txid (list (or (gethash txid sent) (error "not broadcast")))))
                          top)
                  :drop (lambda (from) (loop for h from from to top do (setf (gethash h blocks) '()) (incf (gethash h forks 0)))))))))))

(defun rl-mine (w n &optional txid)
  "N blocks, TXID in the first of them."
  (funcall (getf w :mine) txid)
  (loop repeat (1- n) do (funcall (getf w :mine))))

(defun rl-watch (w &optional (nodes (cons (getf w :a) (getf w :keys))))
  "One pass of each node's vault watch."
  (declare (ignore w))
  (dolist (n nodes) (nd::vault-watch-pass n)))

(defun rl-why (thunk) (handler-case (progn (funcall thunk) nil) (error (e) (princ-to-string e))))
(defun rl-credit (w tag) (rl-why (lambda () (nd:credit-onchain (getf w :a) (getf w :la) (getf w :d1) 1000000 :txid (u:sha256 (u:ascii->bytes tag))))))
(defun rl-says-p (why) (and why (search "the vault was spent by a transaction no record authorises" why) t))
(defun rl-seq (n id) (lg:ledger-sequence (nd:record-ledger (nd:find-record n id))))
(defun rl-stopped-p (n id) (and (nd::robbed-refusal n (nd:find-record n id)) t))
(defun rl-logged-p (n needle) (and (find-if (lambda (line) (search needle line)) (nd:node-log n)) t))
(defun rl-log (n) "The newest of N's log." (let ((l (nd:node-log n))) (format nil "~{~a~%~}" (subseq l 0 (min 8 (length l))))))
(defun rl-recorded (n id type) (nd::record-updates-of (nd:find-record n id) type))

(defun rl-steal (w &key anchor)
  "Three of the five keys, one member and both standbys, take the vault.  Returns the theft's txid."
  (let* ((keys (getf w :keys)) (thieves (list (first keys) (fourth keys) (fifth keys))))
    (dolist (n thieves) (setf (getf (nd:node-adversary n) :theft-sign) t))
    (btx:tx-txid (nd:vault-spend (first thieves) (getf w :id) (nd::our-target-address (first thieves)) :anchor anchor))))

(defun rl-ask (w n)
  "Ask the member N alone to cosign an ordinary update, in its operator's name.  Its answer: T or its refusal."
  (let* ((a (getf w :a)) (la (getf w :la)) (bus (getf w :bus)) (answer nil)
         (descriptor (format nil "pk(~a)" (nd:node-pubkey-hex a)))
         (height (funcall (getf w :height)))
         (op (list :type :deposit-open :deposit-id (op:deposit-id descriptor) :descriptor descriptor
                   :fees (op:make-fees :annualized-msats 0 :annualized-bps 0 :frequency-blocks 2016)))
         (update (nd::new-update a la (lg:fill-balance-commitments (nd:record-ledger la) op height (1+ (lg:ledger-sequence (nd:record-ledger la))))
                                 :height height))
         (sub (bus:bus-subscribe bus (cl-nostr.filter:make-filter)
                                 (lambda (e)
                                   (let ((p (ignore-errors (w:parse-json (cl-nostr.event:event-content e)))))
                                     (when (and (hash-table-p p) (string= (cl-nostr.event:event-pubkey e) (u:bytes->hex (up:x-only (nd:node-pubkey n)))))
                                       (cond ((eq (w:jget p "success") t) (setf answer t))
                                             ((stringp (w:jget p "error")) (setf answer (w:jget p "error"))))))))))
    (unwind-protect (ignore-errors (nd::solicit-cosignatures a la update (remove (nd:node-pubkey n) (lg:ledger-quorum-members (nd:record-ledger la))
                                                                                 :key #'lg:member-pubkey :test-not #'equalp)
                                                             1))
      (bus:bus-unsubscribe bus sub))
    answer))

;;; what the thieves say of it

(defun rl-thieves (w) (let ((keys (getf w :keys))) (list (first keys) (fourth keys) (fifth keys))))

(defun rl-forge (w txid anchor seq &key (how :both))
  "The three that took the vault sign a QuorumRemoval at SEQ that follows ANCHOR and names TXID for its move, and
   publish it: among the ledger's updates, as the answer to a challenge, or (HOW :BOTH) both."
  (let* ((thieves (rl-thieves w)) (id (getf w :id)) (bus (getf w :bus)) (keys (mapcar #'nd:node-pubkey (getf w :keys)))
         (u (up:make-signed-update
             :operator-id (nd:node-pubkey (first thieves)) :ledger-id (u:hex->bytes id) :seq seq :prev-hash anchor
             :block-height (funcall (getf w :height))
             :message (op:encode-operation
                       (list :type :quorum-removal :reserves-id "elsewhere" :spending-txid txid :new-outpoint-txid txid :new-outpoint-vout 0
                             :amount 15600000 :collateral-amount 23400000 :ledger-hash anchor :quorum-members (subseq keys 0 3)
                             :quorum-standbys (subseq keys 3) :vacate-reason 2 :vacate-height 1000)))))
    (dolist (n thieves)
      (push (up:sign-cosignature u (nd::node-priv n) (nd:node-pubkey n) (nd::member-ledger-hash n)) (up:update-cosignatures u)))
    (up:sign-operator u (nd::node-priv (first thieves)))
    (let ((pair (nd::node-keypair (first thieves))))
      (unless (eq how :answer) (bus:bus-publish bus (w:update-event pair u)))
      (unless (eq how :update)
        (bus:bus-publish bus (w:challenge-answer-event pair id (u:bytes->hex txid) (u:bytes->hex anchor)
                                                       (list (u:base64-encode (up:encode-update u)))))))
    u))

(with-gate ("a vault taken by three of its keys: the honest operator and the honest members sign no ordinary update")
  (let* ((w (rl-world 8100000)) (id (getf w :id)) (a (getf w :a)) (la (getf w :la)) (keys (getf w :keys))
         (m1 (second keys)) (m2 (third keys)) (honest (list a m1 m2)))
    (rl-watch w)
    (check-equal "before it, a credit is recorded" (rl-credit w "before") nil)
    (let* ((theft (rl-steal w :anchor (u:sha256 (hx "f0")))) (before (rl-seq a id)) (at (1+ (funcall (getf w :height)))))
      (rl-watch w)
      (check-equal "a theft in the mempool stops nobody" (rl-credit w "mempool") nil)
      (rl-mine w 3 theft) (rl-watch w)
      (check-equal "nor does one two blocks below the tip" (rl-credit w "shallow") nil)
      (setf before (rl-seq a id))
      (rl-mine w 1)
      (check "three blocks below the tip it is judged" (= (funcall (getf w :height)) (+ at 3)))
      (rl-watch w)
      (check "the operator and the honest members have stopped the ledger" (every (lambda (n) (rl-stopped-p n id)) honest))
      (check "and their logs say so" (every (lambda (n) (rl-logged-p n "VAULT TAKEN")) honest))
      (check "a thief's node accuses itself of nothing" (notany (lambda (n) (rl-stopped-p n id)) (list (first keys) (fourth keys) (fifth keys))))
      ;; the operator
      (let ((why (rl-credit w "after")))
        (check "the operator records no credit, and says why" (rl-says-p why) why)
        (check "it names the spend and its block" (and why (search (nd::txid-hex theft) why) (search (format nil "block ~a" at) why) t) why))
      (let ((why (rl-why (lambda () (nd::make-offer a la (lg:deposit-descriptor (lg:find-deposit (nd:record-ledger la) (getf w :d1))) 2000 1000 100)))))
        (check "it makes no funding offer" (rl-says-p why) why))
      (let ((why (rl-why (lambda () (nd:wallet-open-deposit (nd:make-wallet :priv (tk 8155555555555559967) :bus (getf w :bus)) id)))))
        (check "a wallet's request is refused with the reason" (rl-says-p why) why))
      (let ((why (rl-why (lambda () (funcall (getf w :stage))))))
        (check "nor does it stage a quorum" (rl-says-p why) why))
      (check "and no ordinary update is on the ledger"
             (loop for s from (1+ before) to (rl-seq a id)
                   always (member (op:operation-type (op:update-op (nd::record-update-at la s))) '(:quorum-challenge :dispute-enter))))
      ;; the members, asked by an operator that does not see it
      (loop for n in (list m1 m2) for name in '("one honest member" "the other")
            do (let ((answer (rl-ask w n)))
                 (check (format nil "~a refuses to cosign, with the reason" name) (and (stringp answer) (rl-says-p answer)) answer)))
      ;; what the protocol asks for after such a spend (DEP-06 §Spend challenge)
      (check "the operator's challenge of the spend is on the robbed ledger, its only one: its members cosigned it"
             (let ((u (first (rl-recorded a id :quorum-challenge))))
               (and u (>= (length (up:update-cosignatures u)) 2)
                    (equalp (op:field (op:update-op u) :challenged-txid) theft))))
      (check "and so are the honest members' on their own"
             (every (lambda (n) (find-if (lambda (u) (equalp (op:field (op:update-op u) :challenged-txid) theft))
                                         (rl-recorded n (nd::node-member-ledger-hex n) :quorum-challenge)))
                    (list m1 m2)))
      ;; a restart keeps it
      (loop for which in '(:operator :member) for name in '("the operator's" "a member's")
            do (let ((n (funcall (getf w :again) which)))
                 (check (format nil "~a node, started again, has it stopped before its watch has run" name) (rl-stopped-p n id))
                 (rl-watch w (list n))
                 (check "and after" (rl-stopped-p n id))
                 (bus:bus-unsubscribe (getf w :bus) (nd::node-subscription n))))
      ;; the lapse: nobody answers
      (loop repeat 14 until (find w:+kind-fraud-proof+ (bus:mock-bus-events (getf w :bus)) :key #'cl-nostr.event:event-kind)
            do (rl-mine w 30) (rl-watch w))
      (let* ((proofs (loop for e in (bus:mock-bus-events (getf w :bus)) when (= (cl-nostr.event:event-kind e) w:+kind-fraud-proof+)
                           collect (fr:json->broadcast (w:parse-json (cl-nostr.event:event-content e)))))
             (accused (remove-duplicates (mapcar (lambda (p) (getf p :accused)) proofs) :test #'string=)))
        (check-equal "once the challenge lapses the three that signed are proven, and nobody else"
                     (sort accused #'string<) (sort (mapcar #'nd:node-pubkey-hex (list (first keys) (fourth keys) (fifth keys))) #'string<))
        ;; (a key records one where it serves a ledger of the accused's: here it is told to)
        (nd::note-disclosure a (first proofs))
        (check "the operator's DisputeEnter of a proof goes on the robbed ledger too, cosigned by its members"
               (let ((u (first (rl-recorded a id :dispute-enter)))) (and u (>= (length (up:update-cosignatures u)) 2)))
               (rl-log a)))
      (check "a member's own ledger, whose vault nobody took, goes on"
             (null (rl-why (lambda () (nd:wallet-open-deposit (getf w :wallet) (nd::node-member-ledger-hex m1))))))
      (check "the ledger stays stopped" (and (every (lambda (n) (rl-stopped-p n id)) honest) (rl-says-p (rl-credit w "late")))))))

(with-gate ("an unanchored theft stops the ledger; a reorganisation that drops it lets the ledger go on")
  (let* ((w (rl-world 8200000)) (id (getf w :id)) (a (getf w :a)) (keys (getf w :keys)) (honest (list a (second keys) (third keys))))
    (rl-watch w)
    (let ((theft (rl-steal w)) (at (1+ (funcall (getf w :height)))))
      (rl-mine w 4 theft) (rl-watch w)
      (check "an unanchored theft stops it" (every (lambda (n) (rl-stopped-p n id)) honest))
      (check "a credit is refused" (rl-says-p (rl-credit w "u1")))
      (funcall (getf w :drop) at) (rl-mine w 1) (rl-watch w)
      (check "its block gone, nobody has it stopped" (notany (lambda (n) (rl-stopped-p n id)) honest))
      (check-equal "and a credit is recorded, cosigned by the members" (rl-credit w "u2") nil)
      (rl-mine w 4 theft) (rl-watch w)
      (check "the theft confirmed again stops it again" (every (lambda (n) (rl-stopped-p n id)) honest))
      ;; long after, when its proofs are out and the entry is done, the block goes
      (let ((at2 (- (funcall (getf w :height)) 3)))
        (rl-mine w 200) (rl-watch w) (rl-watch w)
        (check "200 blocks on it still is" (and (every (lambda (n) (rl-stopped-p n id)) honest) (rl-says-p (rl-credit w "u3"))))
        (funcall (getf w :drop) at2) (rl-mine w 1) (rl-watch w)
        (check "and a reorganisation that deep lifts it all the same" (notany (lambda (n) (rl-stopped-p n id)) honest))))))

(with-gate ("the move of a record stops nothing, whichever rung confirms and whenever the record arrives")
  (let* ((w (rl-world 8300000)) (id (getf w :id)) (a (getf w :a)) (la (getf w :la)) (keys (getf w :keys)) (bus (getf w :bus))
         (deaf (second keys)) (lost '()))
    (rl-watch w)
    (funcall (getf w :stage))
    ;; the record of the rotation reaches no relay for now; DEAF signs none of its rungs
    (setf (getf (nd:node-adversary deaf) :withhold-rungs) id
          (getf (nd:node-adversary deaf) :refuse-cosign) t
          (bus:mock-bus-rule bus)
          (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                        ;; (its signers publish it as the answer to a challenge, too)
                        (when (or (and u (eq (ignore-errors (op:update-type u)) :quorum-begin))
                                  (= (cl-nostr.event:event-kind e) w:+kind-challenge-answer+))
                          (push e lost) :lose))))
    (nd:rotate-vault a la :timeout 20 :ruleset "one-vault-v10")
    (let* ((u (nd:begin-quorum a la :ruleset "one-vault-v10")) (o (op:update-op u)) (rungs (fr:rotation-rungs o))
           (held (some (lambda (n) (gethash (first rungs) (nd::node-inflight-rotations n))) (cons a keys)))
           (rung (btx:parse-tx (cl-consensus.wire:make-reader (third (getf held :rungs))))))
      (check "DEAF does not hold the rotation's record" (and lost (< (rl-seq deaf id) (up:update-seq u))))
      (check-bytes "the rung that confirms is rung 2" (btx:tx-txid rung) (third rungs))
      (funcall (nd::node-broadcast-fn a) (btx:serialize-tx rung))
      (rl-mine w 4 (btx:tx-txid rung)) (rl-watch w)
      (check "whoever holds the record takes the move for the record's" (not (rl-stopped-p a id)))
      (check "the one it has not reached, nor any relay, stops: it cannot tell it from a theft" (rl-stopped-p deaf id)
             (format nil "~{~a~^ / ~}" (subseq (nd:node-log deaf) 0 6)))
      (setf (bus:mock-bus-rule bus) nil)
      (remf (nd:node-adversary deaf) :refuse-cosign)
      (dolist (e (reverse lost)) (bus:bus-publish bus e))
      (rl-mine w 1) (rl-watch w)
      (check "once the record is on a relay the same node goes on, and so does every other" (notany (lambda (n) (rl-stopped-p n id)) (cons a keys)))
      (check "its log says so" (rl-logged-p deaf "moved by a record after all"))
      (check-equal "and a credit is recorded" (rl-credit w "r1") nil)
      (check "nobody was accused" (notany (lambda (e) (= (cl-nostr.event:event-kind e) w:+kind-fraud-proof+)) (bus:mock-bus-events bus)))
      ;; asked alone, DEAF signs
      (let ((answer (rl-ask w deaf)))
        (check "it cosigns again" (or (eq answer t) (and (stringp answer) (not (rl-says-p answer)))) answer)))))

(with-gate ("the move of a removal stops nothing")
  (let* ((w (rl-world 8400000)) (id (getf w :id)) (a (getf w :a)) (la (getf w :la)) (keys (getf w :keys)))
    (rl-watch w)
    (let* ((tip (first (nd:record-history la)))
           (mk (lambda (tag)
                 (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                 :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip) :block-height (funcall (getf w :height))
                                                 :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
                   (up:sign-operator u (nd::node-priv a))
                   u)))
           (proof (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) (funcall mk "01") (funcall mk "02")))
           (recorder (find 0 keys :key (lambda (n) (nd::removal-turn n (nd:find-record n id) '())))))
      (dolist (n (remove recorder keys)) (nd::handle-operator-fraud n proof))
      (nd::handle-operator-fraud recorder proof)
      (let* ((removal (first (rl-recorded recorder id :quorum-removal)))
             (move (and removal (op:field (op:update-op removal) :new-outpoint-txid))))
        (check "the operator is removed, and the removal's move broadcast" (and move (gethash move (getf w :sent)) t))
        (rl-mine w 5 move) (rl-watch w)
        (check "nobody takes its move for a theft" (notany (lambda (n) (rl-stopped-p n id)) (cons a keys)))
        (check "the watch has read it" (rl-logged-p recorder "is answered by its anchor"))
        ;; the vault the removal made is watched as any other
        (let ((theft (rl-steal w)))
          (rl-mine w 4 theft) (rl-watch w)
          (check "and the theft of the vault it made stops the ledger" (every (lambda (n) (rl-stopped-p n id)) (list a (second keys) (third keys)))))))))

;;; A claim to have answered it

(with-gate ("a record the thieves made up holds no stop off: what follows nothing we hold, and what does not rebuild the spend")
  (loop for (seed what connected how) in '((8500000 "one that follows an update nobody holds" nil :both)
                                           (8510000 "the same, only as the challenge's answer" nil :answer)
                                           (8520000 "one that follows the ledger, and whose move is another" t :both))
        do (let* ((w (rl-world seed)) (id (getf w :id)) (a (getf w :a)) (la (getf w :la)) (keys (getf w :keys))
                  (honest (list a (second keys) (third keys))) (anchor nil) (seq 0))
             (rl-watch w)
             (setf anchor (if connected (up:chain-hash (first (nd:record-history la))) (u:sha256 (hx "f1")))
                   seq (+ (rl-seq a id) (if connected 1 3)))
             (let ((theft (rl-steal w :anchor anchor)))
               (rl-forge w theft anchor seq :how how)
               (rl-mine w 4 theft) (rl-watch w)
               (check (format nil "~a: the honest nodes stop the ledger" what) (every (lambda (n) (rl-stopped-p n id)) honest)
                      (rl-log a))
               (check "and no credit is recorded on it" (rl-says-p (rl-credit w "forged")))
               (rl-mine w 1) (rl-watch w)
               (check "nor does it lift the stop afterwards" (every (lambda (n) (rl-stopped-p n id)) honest))))))

(with-gate ("a node that could not read the relays says nothing of the vault until it can")
  (let* ((w (rl-world 8550000)) (id (getf w :id)) (m (second (getf w :keys))))
    (rl-watch w)
    (let ((theft (rl-steal w :anchor (u:sha256 (hx "f2")))))
      (rl-forge w theft (u:sha256 (hx "f2")) (+ (rl-seq m id) 3))
      (setf (getf (nd:node-adversary m) :blind-relay) id)
      (rl-mine w 4 theft) (rl-watch w (list m))
      (check "not looked: no verdict" (not (rl-stopped-p m id)))
      (remf (nd:node-adversary m) :blind-relay)
      (rl-mine w 1) (rl-watch w (list m))
      (check "looked, and nothing rebuilds the spend: stopped" (rl-stopped-p m id) (rl-log m)))))

(with-gate ("a record the thieves made up does not hide the genuine one")
  (let* ((w (rl-world 8600000)) (id (getf w :id)) (a (getf w :a)) (la (getf w :la)) (keys (getf w :keys)) (bus (getf w :bus))
         (deaf (second keys)) (lost '()))
    (rl-watch w)
    (funcall (getf w :stage))
    (setf (getf (nd:node-adversary deaf) :withhold-rungs) id
          (getf (nd:node-adversary deaf) :refuse-cosign) t
          (bus:mock-bus-rule bus)
          (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                        (when (or (and u (eq (ignore-errors (op:update-type u)) :quorum-begin))
                                  (= (cl-nostr.event:event-kind e) w:+kind-challenge-answer+))
                          (push e lost) :lose))))
    (nd:rotate-vault a la :timeout 20 :ruleset "one-vault-v10")
    (let* ((u (nd:begin-quorum a la :ruleset "one-vault-v10")) (rungs (fr:rotation-rungs (op:update-op u)))
           (held (some (lambda (n) (gethash (first rungs) (nd::node-inflight-rotations n))) (cons a keys)))
           (rung (btx:parse-tx (cl-consensus.wire:make-reader (third (getf held :rungs))))))
      (funcall (nd::node-broadcast-fn a) (btx:serialize-tx rung))
      (setf (bus:mock-bus-rule bus) nil)
      (rl-forge w (btx:tx-txid rung) (up:update-prev-hash u) (up:update-seq u))
      (rl-mine w 4 (btx:tx-txid rung)) (rl-watch w (list deaf))
      (check "with only the thieves' at hand, the member stops" (rl-stopped-p deaf id)
             (rl-log deaf))
      (remf (nd:node-adversary deaf) :refuse-cosign)
      (dolist (e (reverse lost)) (bus:bus-publish bus e))
      (rl-mine w 1) (rl-watch w)
      (check "the genuine record lifts it, beside the thieves' of the same sequence" (notany (lambda (n) (rl-stopped-p n id)) (cons a keys))
             (rl-log deaf))
      (check-equal "and a credit is recorded" (rl-credit w "r2") nil))))

;;; What falls due on a stopped ledger

(defun rl-offer (w sats)
  "An offer of the operator's for SATS, and a payment of it in the next block: (list offer txid height)."
  (let* ((offer (nd:wallet-make-offer (getf w :wallet) (getf w :id) sats))
         (tx (btx:make-tx :version 2 :locktime 0 :segwit-p t :witnesses (list nil)
                          :inputs (list (btx:make-txin :prev-hash (u:sha256 (u:int->be sats 8)) :prev-index 0 :script (u:octets) :sequence #xfffffffd))
                          :outputs (list (btx:make-txout :value sats :script (nd:address->spk (w:jget offer "funding_address"))))))
         (tx (btx:parse-tx (cl-consensus.wire:make-reader (btx:serialize-tx tx :witness nil)))))
    (funcall (getf w :broadcast) (btx:serialize-tx tx))
    (rl-mine w 1 (btx:tx-txid tx))
    (list offer (btx:tx-txid tx) (funcall (getf w :height)))))

(defun rl-uncredited (w paid update &optional (sats 4000))
  "The payer's evidence that UPDATE of the operator's leaves the payment PAID (RL-OFFER) out."
  (destructuring-bind (offer txid height) paid
    (fr:make-uncredited-offer-proof (getf w :id) offer (nd::wallet-descriptor (getf w :wallet) (getf w :id)) txid 0 sats
                                    (funcall (getf w :hash-at) height) 6 update)))

(defun rl-acted-p (n id proof)
  "N holds PROOF as grounds against the ledger's operator, or has entered it on its own ledger."
  (or (nd::holds-proof-against-operator-p n (nd:find-record n id))
      (some (lambda (u) (equalp (op:field (op:update-op u) :fraud-proof-hash) (fr:proof-hash proof)))
            (rl-recorded n (nd::node-member-ledger-hex n) :dispute-enter))))

(defun rl-signs-removal-p (n id proof)
  "Whether N, asked to cosign a removal that carries PROOF, takes it: T or why not."
  (handler-case (progn (nd::check-removal-proofs n (nd:find-record n id)
                                                 (list :type :quorum-removal :removal-proofs (format nil "[~a]" (w:json (fr:proof->json proof)))))
                       t)
    (error (e) (princ-to-string e))))

(with-gate ("what falls due on a ledger after its vault was taken is not held against its operator")
  (let* ((w (rl-world 8700000)) (id (getf w :id)) (a (getf w :a)) (keys (getf w :keys)) (m1 (second keys)) (m2 (third keys)))
    (rl-watch w)
    (let* ((paid (rl-offer w 4000)) (theft (rl-steal w :anchor (u:sha256 (hx "f0")))) (at (1+ (funcall (getf w :height)))))
      ;; nobody looks until the credit is overdue
      (rl-mine w 100 theft)
      (check "the payment's credit fell due after the theft" (and (<= at (nd::offer-sign-limit a (getf w :la))) (< (nd::offer-sign-limit a (getf w :la)) (funcall (getf w :height)))))
      (rl-watch w)
      (check "the ledger is stopped" (every (lambda (n) (rl-stopped-p n id)) (list a m1 m2)))
      (check "the credit cannot be recorded" (progn (nd::drive-offer-watch a :again t) (null (rl-recorded a id :onchain-credit))))
      (check "the operator's challenge of the theft is, for all that, cosigned by its members"
             (let ((u (first (rl-recorded a id :quorum-challenge)))) (and u (>= (length (up:update-cosignatures u)) 2)))
             (rl-log a))
      (loop repeat 8 until (find w:+kind-fraud-proof+ (bus:mock-bus-events (getf w :bus)) :key #'cl-nostr.event:event-kind)
            do (rl-mine w 30) (rl-watch w))
      (let ((e (find w:+kind-fraud-proof+ (bus:mock-bus-events (getf w :bus)) :key #'cl-nostr.event:event-kind)))
        (check "the theft is proven once the challenge lapses" e)
        (when e (nd::note-disclosure a (fr:json->broadcast (w:parse-json (cl-nostr.event:event-content e)))))
        (check "and its DisputeEnter of a thief's proof is"
               (let ((u (first (rl-recorded a id :dispute-enter)))) (and u (>= (length (up:update-cosignatures u)) 2)))
               (rl-log a)))
      (let ((why (rl-credit w "late")))
        (check "an ordinary update is refused as before" (rl-says-p why) why))
      (let ((late (first (rl-recorded a id :quorum-challenge))))
        (when late
          (let ((proof (rl-uncredited w paid late)))
            (check "the payer's evidence of the missing credit verifies, as evidence"
                   (multiple-value-bind (ok why) (nd::verify-received-proof m1 proof) (or ok (format t "~&~a~%" why)) ok))
            (nd::broadcast-fraud (first keys) proof)
            (loop for n in (list m1 m2)
                  do (nd::handle-operator-fraud n proof) (rl-watch w (list n))
                     (check "an honest key that has the ledger stopped takes it for no grounds" (not (rl-acted-p n id proof))
                            (rl-log n))
                     (let ((answer (rl-signs-removal-p n id proof)))
                       (check "nor signs a removal that carries it" (and (stringp answer) (search "fell due" answer) t) answer)))))))))

(with-gate ("what was overdue before the theft is held against the operator as before")
  (let* ((w (rl-world 8800000)) (id (getf w :id)) (a (getf w :a)) (la (getf w :la)) (keys (getf w :keys)) (m1 (second keys)) (m2 (third keys)))
    (rl-watch w)
    (setf (getf (nd:node-adversary a) :withhold-credit) t)
    (let ((paid (rl-offer w 4000)))
      (rl-mine w 100)
      (check-equal "an operator signs on, a payment left out" (rl-credit w "over it") nil)
      (let ((proof (rl-uncredited w paid (first (nd:record-history la)))) (theft (rl-steal w :anchor (u:sha256 (hx "f0")))))
        (rl-mine w 4 theft) (rl-watch w)
        (check "its vault is then taken, and the ledger stopped" (every (lambda (n) (rl-stopped-p n id)) (list a m1 m2)))
        (loop for n in (list m1 m2)
              do (nd::handle-operator-fraud n proof)
                 (check "an honest key takes the evidence for grounds" (rl-acted-p n id proof) (rl-log n))
                 (check-equal "and would sign a removal that carries it" (rl-signs-removal-p n id proof) t))))))
