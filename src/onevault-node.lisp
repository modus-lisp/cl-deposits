;;;; src/onevault-node.lisp — DEP-23 between nodes: removal.
;;;;
;;;; A QuorumRemoval is not the operator's to record: a key of the vault writes it, the vault's keys
;;;; sign it, and then sign the move it names.  Every node that signs rebuilds the move from its own
;;;; replica (§6) and signs nothing else.  The proofs a removal carries are judged by the node's
;;;; own verifier (the last section).

(in-package #:cl-deposits.node)

(defun removal-case (ledger o)
  "Which of §6's four cases the QuorumRemoval O is on LEDGER, as the ledger's fold reads it."
  (let ((reason (op:field o :vacate-reason)))
    (cond ((eql reason 1) :fraud)
          (reason :absent)
          ((and (lg:ledger-operator-key ledger) (not (lg:ledger-seated ledger))) :stays)
          (t :vacant))))

(defun removal-uncredited (o)
  "O's uncredited entries as ((deposit-id . msats) ...)."
  (let ((b (op:field o :uncredited)))
    (loop for i from 0 below (length b) by 24
          collect (cons (subseq b i (+ i 16)) (be->int b :start (+ i 16) :end (+ i 24))))))

(defun removal-return-spk (rec)
  "Where an absent operator's stake returns: the collateral_return its last QuorumBegin named, or
   its own key."
  (let* ((qb (record-latest rec :quorum-begin))
         (named (and qb (op:field (op:update-op qb) :collateral-return))))
    (or named
        (cl-deposits.onevault:pay-to-key-spk (or (lg:ledger-operator-key (record-ledger rec))
                                                 (fail "no operator to return a stake to"))))))

(defun removal-ladder (node rec o anchor)
  "DEP-23 §6: the rungs of the move the QuorumRemoval O records, unsigned, built from REC as it
   stood before O and anchored at ANCHOR (the chain hash O extends).  (values rungs prevouts
   spent-vault next-vault plan)."
  (multiple-value-bind (cur txid vout sats) (named-reserves node rec)
    (let* ((ledger (record-ledger rec))
           (case (removal-case ledger o))
           (removed (op:field o :removed-keys))
           (left (remove-if (lambda (k) (member k removed :test #'equalp)) (lg:vault-keys ledger)))
           (books (floor (+ (lg:ledger-reserves-amount ledger) (lg:ledger-collateral-amount ledger)) 1000)))
      (when (op:field o :splice-in-outpoint) (fail "a removal with a splice-in is not implemented"))
      ;; A vault made by a higher rung holds less than its record says; §6's amounts start from the
      ;; record.  Not handled yet: refuse rather than build a move that cannot be mined.
      (unless (= sats books)
        (fail "the vault holds ~a sats and the ledger says ~a (a bumped rung?): removal from it is not implemented" sats books))
      (let* ((return-spk (and (eq case :absent) (removal-return-spk rec)))
             (plan (cl-deposits.onevault:ledger-removal-plan ledger case (mapcar #'cdr (removal-uncredited o)) (length left) 0
                                                             :return-spk return-spk))
             (next (rs:build-reserves :operator (lg:ledger-operator-key ledger)
                                      :members (op:field o :quorum-members) :standbys (op:field o :quorum-standbys)
                                      :ledger-hash (op:field o :ledger-hash) :quorum-expiry (lg:ledger-quorum-expiry ledger)
                                      :ruleset (lg:ledger-active-ruleset ledger)
                                      :network (intern (string-upcase (node-network node)) :keyword)))
             (stake-spks (ecase case
                           (:fraud (mapcar #'cl-deposits.onevault:pay-to-key-spk (sort (copy-list left) #'bytes< :key #'up:x-only)))
                           (:absent (list return-spk))
                           ((:stays :vacant) '())))
             (rungs (loop for r in (cl-deposits.onevault:plan-rungs plan)
                          collect (cl-deposits.onevault:build-removal
                                   :vault-txid txid :vault-vout vout :next-vault-spk (rs:reserves-spk next)
                                   :stake-spks (and (cl-deposits.onevault:rung-stakes r) stake-spks) :rung r :anchor anchor))))
        (values rungs (vector (cons sats (rs:reserves-spk cur))) cur next plan)))))

(defun check-removal-move (node rec o)
  "What a key checks before it signs the QuorumRemoval O onto REC's tip: the move O names is, txid
   for txid, the one §6 builds; its vault is the vault of the keys left; and the vault it spends is
   there to spend."
  (let ((tip (lg:ledger-chain-tip (record-ledger rec))))
    (unless (equalp (op:field o :ledger-hash) tip) (fail "a removal's ledger_hash is the chain hash it extends"))
    (multiple-value-bind (rungs prevouts cur next) (removal-ladder node rec o tip)
      (declare (ignore prevouts cur))
      (unless rungs (fail "the removal leaves nothing to build"))
      (unless (equal (mapcar #'bytes->hex (mapcar #'btx:tx-txid rungs)) (mapcar #'bytes->hex (fr:rotation-rungs o)))
        (fail "rotation_rungs is not the move DEP-23 §6 builds"))
      (unless (and (equalp (op:field o :new-outpoint-txid) (btx:tx-txid (first rungs))) (eql (op:field o :new-outpoint-vout) 0)
                   (equalp (op:field o :spending-txid) (op:field o :new-outpoint-txid)))
        (fail "rung 0 is not the removal's new outpoint"))
      (unless (equalp (ignore-errors (address-spk node (op:field o :reserves-id))) (rs:reserves-spk next))
        (fail "reserves_id is not the vault of the keys left"))
      (dolist (tx rungs) (check-relayable tx))
      (let ((in (first (btx:tx-inputs (first rungs)))))
        (when (and (node-chain-fn node) (null (funcall (node-chain-fn node) (btx:txin-prev-hash in) (btx:txin-prev-index in))))
          (fail "the vault is spent or unknown")))
      t)))

(defun sign-removal-move (node rec update &key (timeout 90))
  "The move of the QuorumRemoval UPDATE (final, published): gather the spent vault's signatures on
   every rung (rotation_sign, carrying UPDATE as its record), assemble, verify, broadcast rung 0 and publish every
   rung.  Returns rung 0's txid; signals when too few keys sign (call again)."
  (let* ((o (op:update-op update))
         (view (pre-update-view rec (up:update-seq update))))
    (multiple-value-bind (rungs prevouts cur) (removal-ladder node view o (up:update-prev-hash update))
      (let* ((tier (first (rs:reserves-tiers cur))) (leaf (first (rs:reserves-leaves cur)))
             (keys (rs:tier-keys tier)) (need (rs:tier-threshold tier))
             (hashes (mapcar (lambda (tx) (rot:tier-sighash tx 0 prevouts leaf)) rungs))
             (me (up:x-only (node-pubkey node)))
             (sigs (and (member me keys :test #'equalp)
                        (list (list me (mapcar (lambda (h) (schnorr:schnorr-sign (node-priv node) h (random-aux))) hashes))))))
        (when (< (length sigs) need)
          (dolist (resp (send-request node (record-id-hex rec) "rotation_sign"
                                      (w:json-object "quorum_begin" (base64-encode (up:encode-update update)))
                                      :want (- need (length sigs)) :timeout timeout :successes-only t))
            (let ((res (w:jget resp "result")))
              (when (and (w:jget resp "success") res)
                (let* ((res (if (stringp res) (w:parse-json res) res))
                       (pk (up:x-only (hex->bytes (w:jget res "signer"))))
                       (ss (mapcar #'hex->bytes (coerce (or (w:jget res "signatures") #()) 'list))))
                  (when (and (member pk keys :test #'equalp) (not (assoc pk sigs :test #'equalp))
                             (= (length ss) (length hashes)) (every (lambda (h sg) (schnorr:schnorr-verify pk h sg)) hashes ss))
                    (push (list pk ss) sigs)))))))
        (when (< (length sigs) need) (fail "removal: only ~a of ~a signatures on its move" (length sigs) need))
        (let* ((signed (loop for tx in rungs for i from 0
                             collect (rot:attach-tier-witness
                                      tx 0 cur 0 (mapcar (lambda (k) (let ((e (assoc k sigs :test #'equalp))) (and e (nth i (second e))))) keys))))
               (bytes (mapcar #'btx:serialize-tx signed)))
          (dolist (s signed) (unless (rot:verify-spend s 0 prevouts) (fail "the assembled removal does not verify")))
          (note-rotation-rungs node (btx:tx-txid (first signed)) bytes (up:update-block-height update))
          (when (node-broadcast-fn node)
            (handler-case (funcall (node-broadcast-fn node) (first bytes))
              (error (c) (log! node "removal ~a broadcast failed: ~a" (subseq (bytes->hex (btx:tx-txid (first signed))) 0 16) c))))
          (loop for b in bytes for i from 0
                do (bus:bus-publish (node-bus node) (w:rotation-tx-event (node-keypair node) (record-id-hex rec)
                                                                         (up:update-seq update) (bytes->hex b) i)))
          (log! node "removal on ~a (seq ~a): its move is signed by ~a keys and broadcast"
                (subseq (record-id-hex rec) 0 8) (up:update-seq update) (length sigs))
          (btx:tx-txid (first signed)))))))

(defun commit-vault-record (node rec op height)
  "Chain OP, a record a vault key writes (§4), onto REC with our key: checked against our replica,
   signed by us and by the vault's keys to its requirement, applied and published.  The caller
   holds REC's append lock."
  (let* ((ledger (record-ledger rec))
         (update (new-update node rec op :height height)))
    (let ((lg::*update-operator* (node-pubkey node)))
      (lg:speculate ledger op (up:update-block-height update) (1+ (lg:ledger-sequence ledger))))
    (multiple-value-bind (required signers) (lg:cosign-requirement ledger op (up:update-block-height update))
      ;; §4: the recorder's own signature counts
      (push (up:sign-cosignature update (node-priv node) (node-pubkey node) (member-ledger-hash node))
            (up:update-cosignatures update))
      (let ((*extra-cosign-params* (list "recorder" (node-pubkey-hex node))))
        (solicit-cosignatures node rec update signers required)))
    (commit-update node rec update)
    (settle-ownership node rec)
    update))

(defun record-removal (node rec &key removed reason proofs uncredited)
  "DEP-23 §5: record a QuorumRemoval on REC's ledger with our key, which must be one of its vault's
   and not among REMOVED.  REASON (1 fraud, 2 inactive, 3 expired) vacates the operator's seat;
   PROOFS is what convicts (a string); UNCREDITED ((deposit-id . msats) ...) the payments a
   removal for fraud credits.  The vault's keys sign the record, then its move.  Returns (values
   update rung-0-txid), the txid NIL while the move awaits signatures (SIGN-REMOVAL-MOVE)."
  (when (record-fork-p rec) (fail "not a base ledger"))
  (unless (member (node-pubkey node) (lg:vault-keys (record-ledger rec)) :test #'equalp) (fail "we hold no key of this vault"))
  (let ((update
          (bt:with-lock-held ((record-append-lock rec))
            (let* ((ledger (record-ledger rec))
                   (height (max (height node) (up:update-block-height (tip rec))))
                   (anchor (up:chain-hash (tip rec))))
              (multiple-value-bind (members standbys)
                  (lg:keys-left (mapcar #'lg:member-pubkey (lg:ledger-quorum-members ledger))
                                (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys ledger)) removed)
                (let* ((terms (%strip-nil-fields
                               (list :ledger-hash anchor :quorum-members members :quorum-standbys standbys
                                     :removed-keys removed :removal-proofs proofs :vacate-reason reason
                                     :vacate-height (case reason (2 (lg:ledger-last-height ledger)) (3 (lg:ledger-quorum-expiry ledger)))
                                     :uncredited (and uncredited
                                                      (apply #'cat (loop for (id . msats) in uncredited collect (cat id (int->be msats 8))))))))
                       (draft (list* :type :quorum-removal terms)))
                  (multiple-value-bind (rungs prevouts cur next plan) (removal-ladder node rec draft anchor)
                    (declare (ignore prevouts cur))
                    (unless rungs (fail "the removal leaves nothing to build"))
                    (let* ((txid (btx:tx-txid (first rungs)))
                           (op (list* :type :quorum-removal
                                      :reserves-id (rs:reserves-address next) :spending-txid txid :new-outpoint-txid txid
                                      :new-outpoint-vout 0
                                      :amount (cl-deposits.onevault:plan-reserves-msats plan)
                                      :collateral-amount (cl-deposits.onevault:plan-collateral-msats plan)
                                      :rotation-rungs (apply #'cat (mapcar #'btx:tx-txid rungs))
                                      terms))
                           (update (commit-vault-record node rec op height)))
                      (log! node "removal recorded on ~a at seq ~a: ~a key(s) removed~@[, the operator for reason ~a~]"
                            (subseq (record-id-hex rec) 0 8) (up:update-seq update) (length removed) reason)
                      update))))))))
    (values update
            (handler-case (sign-removal-move node rec update)
              (error (c) (log! node "removal on ~a recorded at seq ~a; its move awaits signatures: ~a"
                               (subseq (record-id-hex rec) 0 8) (up:update-seq update) c)
                nil)))))

(defun handle-removal-sign (node event params)
  "Sign the rungs of the move a FINAL QuorumRemoval names, and no other spend of the vault.  The
   record (carried) must be signed by a key of the vault it spends and by the vault's keys to its
   requirement, extend our replica, and name the move we build from the ledger as it stood."
  (let* ((id (w:event-ledger-id event)) (rec (find-record node id)))
    (unless rec (return-from handle-removal-sign nil))
    (handler-case
        (let* ((u (up:decode-update (base64-decode (or (w:jget params "quorum_begin") (fail "no record")))))
               (o (op:decode-operation (up:update-message u))))
          (when (record-fork-p rec) (fail "not a base ledger"))
          (unless (eq (op:operation-type o) :quorum-removal) (fail "not a QuorumRemoval"))
          (unless (and (equalp (up:update-ledger-id u) (hex->bytes id)) (up:verify-operator-signature u))
            (fail "the QuorumRemoval is not signed by its recorder"))
          (when (and (< (lg:ledger-sequence (record-ledger rec)) (1- (up:update-seq u))) (not (record-owned-p rec))) (catch-up node rec))
          (let* ((view (pre-update-view rec (up:update-seq u))) (vtip (tip view)))
            (unless (and vtip (equalp (up:chain-hash vtip) (up:update-prev-hash u)) (= (up:update-seq u) (1+ (up:update-seq vtip))))
              (fail "the QuorumRemoval does not extend our replica"))
            (unless (vault-record-p view u) (fail "the QuorumRemoval is not recorded by a key of the vault"))
            (unless (member (node-pubkey node) (lg:vault-keys (record-ledger view)) :test #'equalp)
              (fail "we hold no key of the spent vault"))
            (multiple-value-bind (required signers) (lg:cosign-requirement (record-ledger view) o (up:update-block-height u))
              (multiple-value-bind (ok why) (up:verify-cosignatures u :quorum (mapcar #'lg:member-pubkey signers) :threshold required)
                (unless ok (fail "the QuorumRemoval is not final: ~a" why))))
            ;; the ledger's own rules, on the replica it extends
            (let ((lg::*update-operator* (up:update-operator-id u)))
              (lg:speculate (record-ledger view) o (up:update-block-height u) (up:update-seq u)))
            (multiple-value-bind (ours prevouts cur) (removal-ladder node view o (up:update-prev-hash u))
              (unless (and ours (equal (mapcar #'bytes->hex (mapcar #'btx:tx-txid ours)) (mapcar #'bytes->hex (fr:rotation-rungs o))))
                (fail "the rungs are not the move the QuorumRemoval names"))
              (let ((in (first (btx:tx-inputs (first ours)))))
                (when (and (node-chain-fn node) (null (funcall (node-chain-fn node) (btx:txin-prev-hash in) (btx:txin-prev-index in))))
                  (fail "the vault is spent or unknown")))
              (dolist (tx ours) (check-relayable tx))
              (let ((leaf (first (rs:reserves-leaves cur))))
                (log! node "signing the ~a rungs of the removal on ~a (seq ~a)" (length ours) (subseq id 0 8) (up:update-seq u))
                (respond node event t
                         :result (w:json-object
                                  "signer" (node-pubkey-hex node)
                                  "signatures" (coerce (mapcar (lambda (tx) (bytes->hex (schnorr:schnorr-sign (node-priv node) (rot:tier-sighash tx 0 prevouts leaf) (random-aux)))) ours)
                                                       'vector)))))))
      (error (e) (log! node "refused rotation_sign for the removal on ~a: ~a" (subseq id 0 8) e)
        (respond node event nil :error (princ-to-string e))))))

;;; ---------------------------------------------------------------------------
;;; §8: succession.  Nothing is sent to decide it: every node reads the same block of its own
;;; chain, and signs the seat only for the key that block draws.

(defun vacating-removal (rec)
  "The QuorumRemoval that vacated REC's ledger, or NIL if it has an operator and no seat pending."
  (let* ((l (record-ledger rec))
         (seq (or (getf (lg:ledger-vacant l) :seq)
                  ;; a seated winner that has not rotated: the vacancy is the one it was drawn in
                  (and (lg:ledger-seated l)
                       (let ((u (record-latest rec :quorum-removal :test (lambda (u) (op:field (op:update-op u) :vacate-reason)))))
                         (and u (up:update-seq u)))))))
    (and seq (record-update-at rec seq))))

(defun move-confirmed-height (node update)
  "The height at which the move UPDATE names confirmed (whichever rung), by our chain; else NIL."
  (and (node-tx-height-fn node)
       (some (lambda (txid) (ignore-errors (funcall (node-tx-height-fn node) txid))) (fr:rotation-rungs (op:update-op update)))))

(defun seq-below-height (rec height)
  "The sequence of REC's newest update signed below HEIGHT."
  (do-history (u rec) (when (< (up:update-block-height u) height) (return (up:update-seq u)))))

(defun succession-floor-msats (ledger)
  "The collateral DEP-05's floor asks of whoever takes LEDGER's vault: the least c with
   c / (reserves + c) at the members' floor."
  (let ((bps (lg::collateral-floor-bps (lg:ledger-quorum-members ledger))) (r (lg:ledger-reserves-amount ledger)))
    (ceiling (* bps r) (- 10000 bps))))

(defun round-progress (rec winner deciding-height)
  "What REC holds of WINNER's round: (values seated-and-staged rotated), read at the heights the
   updates were signed at (§8.1)."
  (let* ((s cl-deposits.onevault:+succession-blocks+)
         (seat (record-latest rec :operator-seat
                              :test (lambda (u) (and (equalp (up:update-operator-id u) winner)
                                                     (eql (op:field (op:update-op u) :deciding-block-height) deciding-height)
                                                     (< (up:update-block-height u) (+ deciding-height s))))))
         (at (and seat (seq-below-height rec (+ deciding-height s))))
         (staged (and at (>= at (up:update-seq seat))
                      (let ((l (ledger-at rec at)))
                        (multiple-value-bind (ms ss) (staged-seats (lg:ledger-next-quorum-members l))
                          (and (lg:one-vault-shape-p (length ms) (length ss))
                               (not (member winner (append ms ss) :test #'equalp)))))))
         (rotated (and seat (record-latest rec :quorum-begin
                                           :test (lambda (u) (and (> (up:update-seq u) (up:update-seq seat))
                                                                  (equalp (up:update-operator-id u) winner)))))))
    (values (and staged t) (and rotated t))))

(defun succession-round (node rec &optional (height (height node)))
  "§8.1-8.3 on our own chain and replica: (values round deciding-height winner), WINNER NIL while
   the round's deciding block is not yet final_depth deep or when no key can be drawn.  NIL when
   REC's ledger is in no succession, or the vacating removal's move has not confirmed."
  (let* ((removal (vacating-removal rec))
         (h (and removal (move-confirmed-height node removal))))
    (when h
      (let ((d (cl-deposits.onevault:final-depth (intern (string-upcase (node-network node)) :keyword)))
            (id (hex->bytes (record-id-hex rec)))
            (drawn '()))
        (loop for round from 1
              for deciding = (+ h d) then end
              for end = nil
              do (when (< height (+ deciding d)) (return (values round deciding nil)))
                 (let* ((l (ledger-at rec (max (up:update-seq removal) (or (seq-below-height rec deciding) 0))))
                        (keys (lg:vault-key-members l))
                        (candidates (cl-deposits.onevault:succession-candidates
                                     :members (mapcar #'lg:member-pubkey (lg:ledger-quorum-members l))
                                     :standbys (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys l))
                                     :drawn drawn
                                     :caps (mapcar (lambda (m) (cons (lg:member-pubkey m) (or (lg:member-succession-max m) 0))) keys)
                                     :floor-msats (succession-floor-msats l)))
                        (hash (or (and (node-block-hash-fn node) (funcall (node-block-hash-fn node) deciding))
                                  (fail "no block at height ~a in our chain view" deciding)))
                        (winner (cl-deposits.onevault:draw-winner id hash candidates)))
                   (multiple-value-bind (staged rotated) (if winner (round-progress rec winner deciding) (values nil nil))
                     (setf end (cl-deposits.onevault:round-end deciding :winner winner :seated-and-staged staged :rotated rotated))
                     (when (or (null end) (< height end))
                       (return (values round deciding winner)))
                     (when winner (push winner drawn)))))))))

(defun check-operator-seat (node rec o recorder)
  "§8.4: what a key verifies, on its own chain and replica, before it signs the OperatorSeat O that
   RECORDER asks for."
  (let ((removal (or (vacating-removal rec) (fail "the ledger is in no succession"))))
    (unless (equalp (op:field o :removal-hash) (up:content-hash removal))
      (fail "removal_hash is not the removal that vacated the ledger"))
    (multiple-value-bind (round deciding winner) (succession-round node rec)
      (unless round (fail "the removal's move is not confirmed on our chain"))
      (unless (eql (op:field o :deciding-block-height) deciding)
        (fail "deciding_block_height ~a is not round ~a's ~a" (op:field o :deciding-block-height) round deciding))
      (unless winner (fail "round ~a's deciding block is not final yet, or draws no key" round))
      (unless (equalp (op:field o :deciding-block-hash) (funcall (node-block-hash-fn node) deciding))
        (fail "deciding_block_hash is not our block at height ~a" deciding))
      (unless (equalp recorder winner)
        (fail "round ~a draws ~a, not ~a" round (subseq (bytes->hex winner) 0 16) (subseq (bytes->hex recorder) 0 16)))
      t)))

(defun take-seat (node rec)
  "§8.4: if the current round of REC's succession draws our key, record our OperatorSeat.  From
   it we operate the ledger.  Returns the update; signals when the seat is not ours to take."
  (when (record-fork-p rec) (fail "not a base ledger"))
  (bt:with-lock-held ((record-append-lock rec))
    (multiple-value-bind (round deciding winner) (succession-round node rec)
      (unless round (fail "no succession to take a seat in (or the removal's move is not confirmed)"))
      (unless winner (fail "round ~a's deciding block (height ~a) is not final yet, or draws no key" round deciding))
      (unless (equalp winner (node-pubkey node)) (fail "round ~a draws ~a, not us" round (subseq (bytes->hex winner) 0 16)))
      (let ((update (commit-vault-record
                     node rec
                     (list :type :operator-seat :removal-hash (up:content-hash (vacating-removal rec))
                           :deciding-block-hash (funcall (node-block-hash-fn node) deciding) :deciding-block-height deciding)
                     (max (height node) (up:update-block-height (tip rec))))))
        (log! node "we took the seat of ~a in round ~a (deciding block ~a)" (subseq (record-id-hex rec) 0 8) round deciding)
        update))))

;;; ---------------------------------------------------------------------------
;;; §5 on the node's existing fraud machinery.  The node already finds faults, publishes their
;;; proofs and judges the proofs of others; every path that ended in a dispute fork
;;; (ENTER-DISPUTE) ends, on a one-vault ledger, in NOTE-REMOVAL-GROUNDS.  The proofs a removal
;;; carries are judged by the same verifier a broadcast proof is (VERIFY-RECEIVED-PROOF).

(defparameter *removal-turn-blocks* 2
  "Blocks each vault key waits on the key before it, in the order REMOVAL-TURN gives, before it
   records the removal itself.  One recorder at a time: two removals at one sequence split the
   vault's signatures.")

(defun removal-proofs-of (text)
  "The proofs in a removal_proofs TEXT (a JSON array of DEP-06 proofs); signals when it is not one."
  (let ((j (handler-case (w:parse-json text) (error () (fail "removal_proofs is not JSON")))))
    (unless (and (vectorp j) (not (stringp j))) (fail "removal_proofs is not a JSON array"))
    (map 'list (lambda (p) (let ((proof (ignore-errors (fr:json->proof p))))
                             (unless (and proof (getf proof :type)) (fail "removal_proofs holds something that is not a proof"))
                             proof))
         j)))

(defun proof-accuses-operator-p (proof ledger)
  "PROOF accuses LEDGER's operator, on LEDGER."
  (let ((op (lg:ledger-operator-key ledger)))
    (and op (stringp (getf proof :accused)) (string-equal (getf proof :accused) (bytes->hex op))
         (stringp (getf proof :ledger-id)) (string-equal (getf proof :ledger-id) (bytes->hex (lg:ledger-id ledger))))))

(defun removal-proofs-convict (ledger text removed operator-accused-p uncredited)
  "LG:*REMOVAL-PROOF-CHECKER*, DEP-23 §5 check 1 as far as the proofs alone say it: TEXT holds a
   proof whose evidence convicts each of REMOVED, one accusing LEDGER's operator on LEDGER when
   OPERATOR-ACCUSED-P, and one of an uncredited payment when UNCREDITED.  Whether each proof's
   evidence holds is judged against a history, which the fold has not: the node's part
   (CHECK-REMOVAL-PROOFS)."
  (let* ((proofs (removal-proofs-of text))
         (convicted (loop for p in proofs append (fr:proof-accused-keys p))))
    (dolist (k removed)
      (unless (member (up:x-only k) convicted :test #'equalp)
        (lg::fail :removal-proofs (format nil "no proof convicts the removed key ~a" (subseq (bytes->hex k) 0 16)))))
    (when (and operator-accused-p (notany (lambda (p) (proof-accuses-operator-p p ledger)) proofs))
      (lg::fail :removal-proofs "no proof accuses the operator"))
    (when (and uncredited (notany (lambda (p) (member (getf p :type) '(:uncredited-onchain-payment :uncredited-lightning-payment))) proofs))
      (lg::fail :removal-proofs "uncredited payments, and no proof of one"))
    t))

(setf lg:*removal-proof-checker* 'removal-proofs-convict)

(defun check-removal-proofs (node rec o &key unknown-ok)
  "§5 check 1, the evidence: every proof the QuorumRemoval O carries verifies on our own replicas
   and chain, by the verifier a broadcast proof meets.  A proof we cannot judge yet is refused
   unless UNKNOWN-OK (a replica taking a record the vault's keys already signed)."
  (declare (ignorable rec))
  (let ((text (op:field o :removal-proofs)))
    (when text
      (dolist (proof (removal-proofs-of text) t)
        (multiple-value-bind (ok why unknown) (verify-received-proof node proof)
          (unless (or ok (and unknown unknown-ok))
            (fail "a removal's ~(~a~) proof ~:[does not verify~;cannot be judged here yet~]: ~a" (getf proof :type) unknown why)))))))

(defun note-removal-grounds (node rec &key reason proof)
  "We hold verified grounds against REC's operator or a key of its vault (every caller of
   ENTER-DISPUTE has judged them): keep them and, when it is our turn, record the removal."
  (let ((id (record-id-hex rec)))
    (cond ((not (member (node-pubkey node) (lg:vault-keys (record-ledger rec)) :test #'equalp)) nil)
          ((and (null proof) (not (expiry-reason-p reason)))
           (note-dispute node id "grounds (~a) with no proof to carry: no removal" reason))
          (t
           (sb-ext:with-locked-hash-table ((node-pending-removals node))
             (let ((e (or (gethash id (node-pending-removals node)) (list :since (height node) :proofs '() :expired nil))))
               (if (and proof (not (eq (getf proof :type) :quorum-expired)))
                   (pushnew (w:json (fr:proof->json proof)) (getf e :proofs) :test #'string=)
                   (setf (getf e :expired) t))
               (setf (gethash id (node-pending-removals node)) e)))
           (drive-removal node rec)))
    nil))

(defun pending-removal-terms (node rec entry)
  "What the grounds in ENTRY ask of REC's ledger as it stands: (values removed-keys vacate-reason
   proofs-text), all NIL when they ask nothing more (the removal is recorded, or the operator
   rotated the keys out)."
  (let* ((ledger (record-ledger rec))
         (seat (and (lg:ledger-operator-key ledger) (not (lg:ledger-vacant ledger)) (not (lg:ledger-seated ledger))))
         (proofs (loop for s in (getf entry :proofs)
                       for p = (ignore-errors (fr:json->proof (w:parse-json s)))
                       when p collect (cons s p)))
         (vault (lg:vault-keys ledger))
         (reason (cond ((and seat (some (lambda (sp) (proof-accuses-operator-p (cdr sp) ledger)) proofs)) 1)
                       ((and seat (getf entry :expired) (lg:ledger-quorum-expiry ledger)
                             (>= (height node) (lg:ledger-quorum-expiry ledger)))
                        3)))
         (removed (remove-if-not (lambda (k) (some (lambda (sp) (member (up:x-only k) (fr:proof-accused-keys (cdr sp)) :test #'equalp)) proofs))
                                 vault))
         ;; carry what convicts: every proof against a key removed, and (reason 1) against the operator
         (carried (remove-if-not (lambda (sp)
                                   (or (and (eql reason 1) (proof-accuses-operator-p (cdr sp) ledger))
                                       (intersection (mapcar #'up:x-only removed) (fr:proof-accused-keys (cdr sp)) :test #'equalp)))
                                 proofs)))
    (values removed reason (and carried (format nil "[~{~a~^,~}]" (mapcar #'car carried))))))

(defun removal-turn (node rec removed)
  "Our place among the keys that may record a removal of REMOVED on REC's tip: 0 records now,
   each later place waits *REMOVAL-TURN-BLOCKS* more.  Every node orders the keys alike from the
   tip they share."
  (let* ((ledger (record-ledger rec)) (tip (lg:ledger-chain-tip ledger))
         (keys (remove-if (lambda (k) (member k removed :test #'equalp)) (lg:vault-keys ledger)))
         (order (sort (copy-list keys) #'bytes< :key (lambda (k) (sha256 (cat tip k))))))
    (position (node-pubkey node) order :test #'equalp)))

(defun holds-proof-against-operator-p (node rec)
  "We hold verified grounds that convict REC's sitting operator of fraud."
  (let ((entry (gethash (record-id-hex rec) (node-pending-removals node))))
    (and entry (eql (nth-value 1 (pending-removal-terms node rec entry)) 1))))

(defun drive-removal (node rec)
  "Record the removal REC's pending grounds ask for, if it is ours to record now.  Returns the
   update, or NIL."
  (let* ((id (record-id-hex rec)) (entry (gethash id (node-pending-removals node))))
    (when (and entry (not (record-fork-p rec)))
      (handler-case
          (multiple-value-bind (removed reason proofs) (pending-removal-terms node rec entry)
            (let ((turn (removal-turn node rec removed))
                  (waited (- (height node) (getf entry :since)))
                  (ledger (record-ledger rec)))
              (cond ((and (null removed) (null reason)) (remhash id (node-pending-removals node)) nil)
                    ((null turn) (remhash id (node-pending-removals node)) nil)   ; we are convicted, or left the vault
                    ;; §5 check 2: the operator acts first on a key of its vault
                    ((and (null reason) (lg:ledger-operator-key ledger) (not (lg:ledger-vacant ledger))
                          (< waited fr::+default-dispute-response-blocks+))
                     nil)
                    ((< waited (* turn *removal-turn-blocks*)) nil)
                    (t (note-dispute node id "recording a removal: ~a key(s)~@[, the operator for reason ~a~]" (length removed) reason)
                       (values (record-removal node rec :removed removed :reason reason :proofs proofs))))))
        (error (c) (log! node "removal on ~a not recorded: ~a" (subseq id 0 8) c) nil)))))

(defun drive-removals (node)
  "The watch's step: every pending removal whose turn has come, and every move of a removal we
   recorded that still lacks signatures."
  (dolist (id (loop for k being the hash-keys of (node-pending-removals node) collect k))
    (let ((rec (find-record node id)))
      (if rec (drive-removal node rec) (remhash id (node-pending-removals node)))))
  (loop for rec being the hash-values of (node-ledgers node)
        do (ignore-errors
            (when (and (not (record-fork-p rec)) (lg:one-vault-p (record-ledger rec)))
              (let ((u (latest-vault-record rec)))
                (when (and u (eq (%op-type u) :quorum-removal) (equalp (up:update-operator-id u) (node-pubkey node))
                           (let ((e (gethash (op:field (op:update-op u) :new-outpoint-txid) (node-inflight-rotations node))))
                             (not (and e (first (getf e :rungs))))))
                  (sign-removal-move node rec u)))))))

(defun drive-seats (node)
  "The watch's step (§8.4): take the seat of every vacant ledger whose current round draws our key."
  (loop for rec being the hash-values of (node-ledgers node)
        do (let ((l (record-ledger rec)))
             (when (and (not (record-fork-p rec)) (lg:one-vault-p l) (lg:ledger-vacant l) (not (lg:ledger-seated l))
                        (member (node-pubkey node) (lg:vault-keys l) :test #'equalp))
               (handler-case
                   (multiple-value-bind (round deciding winner) (succession-round node rec)
                     (declare (ignore round deciding))
                     (when (and winner (equalp winner (node-pubkey node))) (take-seat node rec)))
                 (error (c) (log! node "seat of ~a not taken: ~a" (subseq (record-id-hex rec) 0 8) c)))))))
