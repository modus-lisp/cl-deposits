;;;; src/onevault-node.lisp — DEP-23 between nodes: removal.
;;;;
;;;; A QuorumRemoval is not the operator's to record: a key of the vault writes it, the vault's keys
;;;; sign it, and then sign the move it names.  Every node that signs rebuilds the move from its own
;;;; replica (§6) and signs nothing else.  The proofs a removal carries are judged by the node's
;;;; own verifier (the last section).

(in-package #:cl-deposits.node)

(defun removal-case (ledger o)
  "Which of §6's four cases the QuorumRemoval O is on LEDGER, as the ledger's fold reads it."
  (lg:removal-case ledger (op:field o :vacate-reason)))

(defun removal-uncredited (o)
  "O's uncredited entries as ((deposit-id . msats) ...)."
  (let ((b (op:field o :uncredited)))
    (loop for i from 0 below (length b) by 24
          collect (cons (subseq b i (+ i 16)) (be->int b :start (+ i 16) :end (+ i 24))))))

(defun removal-return-spk (node rec)
  "Where an absent operator's stake returns: the collateral_return its last QuorumBegin named, or
   its own key."
  (let* ((qb (record-latest rec :quorum-begin))
         (named (and qb (op:field (op:update-op qb) :collateral-return))))
    (or named
        (chain:pay-to-key (node-chain node) (record-ledger rec)
                          (or (lg:ledger-operator-key (record-ledger rec))
                              (fail "no operator to return a stake to"))))))

;;; §6: a removal that cannot pay its way takes a splice-in, which the record names.  The move's
;;; bytes need the outpoint and its value, and the record gives both: a ladder is rebuilt from it
;;; after the outpoint is spent.  Whoever signs looks the outpoint up first (DEP-20 §4).

(defun removal-splice (node rec o recorder &key check)
  "The splice-in the QuorumRemoval O names, as (txid vout sats destination), or NIL.  With CHECK the
   outpoint is confirmed and unspent on our chain and holds what O says.  The destination is what
   our chain shows, or RECORDER's own key where it shows nothing."
  (let ((sp (op:field o :splice-in-outpoint)) (msats (op:field o :splice-in-amount)))
    (when (or sp msats)
      (unless (and sp msats (= (length sp) 36) (plusp msats) (zerop (mod msats 1000)))
        (fail "splice_in_outpoint and splice_in_amount_msats do not name a splice-in"))
      (let* ((txid (subseq sp 0 32)) (vout (be->int sp :start 32))
             (own (and recorder (chain:pay-to-key (node-chain node) (record-ledger rec) recorder))))
        (multiple-value-bind (sats dest)
            (if check
                (splice-prevout node txid vout (or recorder (node-pubkey node)))
                (let ((info (and (node-chain-fn node) (ignore-errors (funcall (node-chain-fn node) txid vout)))))
                  (values (floor msats 1000) (getf info :spk))))
          (unless (eql msats (* 1000 sats)) (fail "splice_in_amount_msats is not the outpoint's value"))
          (list txid vout sats (or dest own (fail "the splice-in's destination is unknown"))))))))

(defun removal-ladder (node rec o anchor &key recorder check-splice)
  "DEP-23 §6: the rungs of the move the QuorumRemoval O records, unsigned, built from REC as it
   stood before O and anchored at ANCHOR (the chain hash O extends).  RECORDER is the key that
   records O; CHECK-SPLICE looks a splice-in up on our chain (a signer's check).  (values rungs
   prevouts spent-vault next-vault plan)."
  (multiple-value-bind (cur txid vout sats) (named-reserves node rec)
    (let* ((ledger (record-ledger rec)) (c (node-chain node))
           (case (removal-case ledger o))
           (removed (op:field o :removed-keys))
           (left (remove-if (lambda (k) (member k removed :test #'same-party-p)) (lg:vault-keys ledger)))
           (books (floor (+ (lg:ledger-reserves-amount ledger) (lg:ledger-collateral-amount ledger)) 1000))
           (splice (removal-splice node rec o recorder :check check-splice)))
      ;; DEP-03 §Fee ladder, DEP-23 §6: a vault made by a higher rung holds less than its record
      ;; says, by that rung's extra fee, and §6's V is what it holds.  A value no rung of the record
      ;; leaves is not this ledger's vault.
      (unless (member (- books sats) (lg:ledger-vault-rung-fees ledger))
        (fail "the vault holds ~a sats and the ledger says ~a: no rung of the record that made it leaves that" sats books))
      (let* ((return-spk (and (eq case :absent) (removal-return-spk node rec)))
             (uncredited (mapcar #'cdr (removal-uncredited o)))
             (x (if splice (* 1000 (third splice)) 0))
             (plan (chain:removal-plan c ledger case uncredited (length left) x
                                       :return-to return-spk :splice (op:field o :splice-in-outpoint) :short (- books sats)))
             (next (vault-of node ledger :operator (lg:ledger-operator-key ledger)
                             :members (op:field o :quorum-members) :standbys (op:field o :quorum-standbys)
                             :ledger-hash (op:field o :ledger-hash) :quorum-expiry (lg:ledger-quorum-expiry ledger)
                             :ruleset (lg:ledger-active-ruleset ledger)))
             (stake-spks (ecase case
                           ;; §6: the shares in the order of the keys on chain
                           (:fraud (mapcar (lambda (k) (chain:pay-to-key c ledger k))
                                           (sort (copy-list left) #'bytes< :key (lambda (k) (chain:chain-key c ledger k)))))
                           (:absent (list return-spk))
                           ((:stays :vacant) '())))
             (rungs (chain:removal-rungs c plan :vault-txid txid :vault-vout vout :next next :stakes stake-spks :anchor anchor
                                                :splice (and splice (subseq splice 0 3)))))
        ;; A replica that reads no chain takes the lowest rung whose amounts are the record's (the
        ;; fold).  Where that rung would credit otherwise than the one our chain holds, the record
        ;; would be folded two ways: it is not built.
        (let ((read (loop for short in (lg:ledger-vault-rung-fees ledger)
                          for p = (ignore-errors (chain:removal-plan c ledger case uncredited (length left) x :short short))
                          when (and p (= (cl-deposits.onevault:plan-reserves-msats p) (cl-deposits.onevault:plan-reserves-msats plan))
                                    (= (cl-deposits.onevault:plan-collateral-msats p) (cl-deposits.onevault:plan-collateral-msats plan)))
                            return p)))
          (unless (and read (equal (cl-deposits.onevault:plan-credits read) (cl-deposits.onevault:plan-credits plan)))
            ;; §6: such a removal needs a splice-in, which its recorder supplies
            (error 'cl-deposits.onevault:removal-short :what "its amounts do not tell which rung made the vault")))
        (values rungs (chain:spent-outputs c cur txid sats splice) cur next plan)))))

(defun check-removal-move (node rec o recorder &optional params)
  "What a key checks before it signs the QuorumRemoval O, which RECORDER records, onto REC's tip:
   the move O names is, txid for txid, the one §6 builds; its vault is the vault of the keys left;
   the vault it spends, and any splice-in, are there to spend; and a splice-in is RECORDER's own,
   signed by it for every rung in PARAMS, the request (CHECK-SPLICE-WITNESSES)."
  (let ((tip (lg:ledger-chain-tip (record-ledger rec))))
    (unless (equalp (op:field o :ledger-hash) tip) (fail "a removal's ledger_hash is the chain hash it extends"))
    (multiple-value-bind (rungs prevouts cur next) (removal-ladder node rec o tip :recorder recorder :check-splice t)
      (declare (ignore cur))
      (unless rungs (fail "the removal leaves nothing to build"))
      (unless (equal (mapcar #'bytes->hex (rung-ids node rungs)) (mapcar #'bytes->hex (fr:rotation-rungs o)))
        (fail "rotation_rungs is not the move DEP-23 §6 builds"))
      ;; §6: we are bound by the record once we sign it (§4), so input 1 is signed first
      (when (op:field o :splice-in-outpoint)
        (check-splice-witnesses node (record-ledger rec) rungs prevouts recorder (and params (w:jget params "splice_witnesses"))))
      (unless (and (equalp (op:field o :new-outpoint-txid) (chain:tx-id (node-chain node) (first rungs)))
                   (eql (op:field o :new-outpoint-vout) (chain:vault-vout (node-chain node) (first rungs) next))
                   (equalp (op:field o :spending-txid) (op:field o :new-outpoint-txid)))
        (fail "rung 0 is not the removal's new outpoint"))
      (unless (ignore-errors (chain:vault-named-p (node-chain node) next (op:field o :reserves-id)))
        (fail "reserves_id is not the vault of the keys left"))
      (dolist (tx rungs) (check-relayable node tx))
      (when (removal-vault-gone-p node rec) (fail "the vault is spent or unknown"))
      t)))

;;; §6: the recorder signs input 1 of every rung before any key signs the record, and its
;;; witnesses ride in the request to cosign it (splice_witnesses).  A key that signs the record is
;;; bound to it (§4), so it signs only a record whose move the vault's keys can finish alone.

(defvar *removal-splice-witnesses* (make-hash-table :test #'equal :synchronized t)
  "Rung 0's txid (hex) of a removal we recorded -> input 1's witness for each rung, as the request
   to cosign the record carried them.  Held in memory only: after a restart we sign again.")

(defun own-splice-witnesses (node rungs prevouts)
  "Our witness for input 1, the splice-in at our own key, of each of RUNGS, in rung order."
  ;; ADVERSARY :splice-witnesses — a recorder that would bind the vault's keys to a move it never
  ;; completes: :withheld sends none, :forged signatures that are not ours.
  (let ((how (getf (node-adversary node) :splice-witnesses)))
    (unless (eq how :withheld)
      (let ((ws (mapcar (lambda (tx) (list (key-path-signature node tx 1 prevouts))) rungs)))
        (case how
          (:forged (mapcar (lambda (w) (let ((sig (copy-seq (first w)))) (setf (aref sig 40) (logxor 1 (aref sig 40))) (list sig))) ws))
          (t ws))))))

(defun splice-witnesses-param (witnesses)
  "splice_witnesses: for each rung, input 1's witness as an array of hex stack items."
  (and witnesses (coerce (mapcar (lambda (w) (coerce (mapcar #'bytes->hex w) 'vector)) witnesses) 'vector)))

(defun check-splice-witnesses (node ledger rungs prevouts recorder param &key (what "removal") (who "recorder"))
  "DEP-23 §6, DEP-20 §4: what a key checks of a splice-in before it signs the record that names it
   (WHAT, written by WHO).  The outpoint pays RECORDER's own key, and PARAM, the request's
   splice_witnesses, holds for every one of RUNGS (the move we rebuilt) a witness that spends it as
   input 1.  PREVOUTS is what our own chain shows the rungs spend."
  (let ((c (node-chain node)))
    (unless (and recorder (chain:own-output-p c ledger recorder (cdr (aref prevouts 1))))
      (fail "the splice-in is not an output of the ~a's own key" who))
    (let ((ws (and (vectorp param) (not (stringp param)) (coerce param 'list))))
      (unless ws (fail "a ~a with a splice-in is asked for with its ~a's signatures on it (splice_witnesses), and none came" what who))
      (unless (= (length ws) (length rungs))
        (fail "splice_witnesses holds ~a witnesses for the move's ~a rungs" (length ws) (length rungs)))
      (loop for tx in rungs for w in ws for i from 0
            do (let ((items (and (vectorp w) (not (stringp w)) (plusp (length w)) (every #'stringp w)
                                 (ignore-errors (map 'list #'hex->bytes w)))))
                 (unless (and items (ignore-errors (chain:verify-own-input c (chain:with-input-witness c tx 1 items) 1 prevouts)))
                   (fail "the ~a's signature on the splice-in does not verify for rung ~a" who i)))))
    t))

(defun removal-vault-gone-p (node rec)
  "The vault REC names, which a removal's move spends, is not unspent in our chain view."
  (multiple-value-bind (cur txid vout) (named-reserves node rec)
    (declare (ignore cur))
    (and (node-chain-fn node) (null (funcall (node-chain-fn node) txid vout)))))

(defun sign-removal-move (node rec update &key (timeout *rung-sign-timeout*))
  "The move of the QuorumRemoval UPDATE (final, published): gather the spent vault's signatures on
   every rung (rotation_sign, carrying UPDATE as its record), assemble, verify, broadcast rung 0 and publish every
   rung.  Returns rung 0's txid; signals when too few keys sign (call again)."
  (let* ((o (op:update-op update))
         (view (pre-update-view rec (up:update-seq update))))
    (multiple-value-bind (rungs prevouts cur)
        (removal-ladder node view o (up:update-prev-hash update) :recorder (up:update-operator-id update))
      (let* ((c (node-chain node)) (ledger (record-ledger view))
             (keys (rs:reserves-keys cur)) (need (rs:reserves-threshold cur))
             (me (our-chain-key node ledger))
             (sent (and rungs (gethash (bytes->hex (chain:tx-id c (first rungs))) *removal-splice-witnesses*)))
             (sigs (and (member me keys :test #'equalp)
                        (list (list me (mapcar (lambda (tx) (chain:sign-rung c tx 0 prevouts cur (chain-secret node))) rungs))))))
        (when (< (length sigs) need)
          (dolist (resp (send-request node (record-id-hex rec) "rotation_sign"
                                      (w:json-object "quorum_begin" (base64-encode (up:encode-update update)))
                                      :want (- need (length sigs)) :timeout timeout :successes-only t
                                      ;; every other key has said yes or no: nothing more is coming
                                      :settled (let ((others (mapcar #'bytes->hex (mapcar #'up:x-only (remove (node-pubkey node) (rs:reserves-voters cur) :test #'same-party-p)))))
                                                 (lambda (rs) (subsetp others (mapcar (lambda (r) (gethash "responder" r)) rs) :test #'equal)))))
            (let ((res (w:jget resp "result")))
              (when (and (w:jget resp "success") res)
                (let* ((res (if (stringp res) (w:parse-json res) res))
                       (pk (chain:chain-key c ledger (hex->bytes (w:jget res "signer"))))
                       (ss (mapcar #'hex->bytes (coerce (or (w:jget res "signatures") #()) 'list))))
                  (when (and (member pk keys :test #'equalp) (not (assoc pk sigs :test #'equalp))
                             (= (length ss) (length rungs)) (every (lambda (tx sg) (chain:verify-rung c tx 0 prevouts cur pk sg)) rungs ss))
                    (push (list pk ss) sigs)))))))
        ;; §4 duty to sign: who signed is kept while the move waits (REPORT-REFUSALS)
        (note-rung-signers node rec update (mapcar #'first sigs) (>= (length sigs) need))
        (when (< (length sigs) need) (fail "removal: only ~a of ~a signatures on its move" (length sigs) need))
        (let* ((signed (loop for tx in rungs for i from 0
                             collect (let ((s (chain:assemble c tx 0 cur (mapcar (lambda (e) (cons (first e) (nth i (second e))))
                                                                                 ;; the threshold and no more
                                                                                 (last sigs need)))))
                                       ;; a splice-in is the recorder's own (§6): the witnesses the
                                       ;; keys verified before they signed the record
                                       (if (op:field o :splice-in-outpoint)
                                           (chain:with-input-witness c s 1 (or (nth i sent) (list (key-path-signature node s 1 prevouts))))
                                           s))))
               (bytes (chain:rung-bytes c signed))
               (txid0 (chain:tx-id c (first signed))))
          (dolist (s signed) (unless (chain:verify-move c s prevouts) (fail "the assembled removal does not verify")))
          (note-rotation-rungs node txid0 bytes (up:update-block-height update))
          (handler-case (broadcast-rung node txid0 0)
            (error (e) (log! node "removal ~a broadcast failed: ~a" (subseq (bytes->hex txid0) 0 16) e)))
          (loop for b in bytes for i from 0
                do (bus:bus-publish (node-bus node) (w:rotation-tx-event (node-keypair node) (record-id-hex rec)
                                                                         (up:update-seq update) (bytes->hex b) i)))
          (log! node "removal on ~a (seq ~a): its move is signed by ~a keys and broadcast"
                (subseq (record-id-hex rec) 0 8) (up:update-seq update) (length sigs))
          txid0)))))

(defun commit-vault-record (node rec op height &key extra)
  "Chain OP, a record a vault key writes (§4), onto REC with our key: checked against our replica,
   signed by us and by the vault's keys to its requirement, applied and published.  EXTRA is more
   (name value ...) for the request that asks them.  The caller holds REC's append lock."
  (let* ((ledger (record-ledger rec))
         ;; our key as the vault's record writes it (merge9 7032f1e: we know ourselves by x, and write our key
         ;; as the ledger names it), which is what the fold and every counter of signatures compare
         (me (or (seat-key node ledger) (node-pubkey node)))
         (update (new-update node rec op :height height)))
    (setf (up:update-operator-id update) me)
    (let ((lg::*update-operator* me))
      (lg:speculate ledger op (up:update-block-height update) (1+ (lg:ledger-sequence ledger))))
    (multiple-value-bind (required signers) (lg:cosign-requirement ledger op (up:update-block-height update))
      (when (eq (op:operation-type op) :quorum-removal) (note-removal-signed node rec))
      ;; §4: the recorder's own signature counts
      (push (up:sign-cosignature update (node-priv node) me (member-ledger-hash node rec))
            (up:update-cosignatures update))
      (let ((*extra-cosign-params* (list* "recorder" (bytes->hex me) extra)))
        ;; our own signature is in: we are not among those still to answer (a round that falls
        ;; short is then settled when the others have answered, not when the response time is out)
        (solicit-cosignatures node rec update (remove (node-pubkey node) signers :key #'lg:member-pubkey :test #'same-party-p) required)))
    (commit-update node rec update)
    (settle-ownership node rec)
    update))

(defvar *removal-splices* (make-hash-table :test #'equal :synchronized t)
  "\"our key:ledger id\" -> (txid vout): the outpoint of ours a removal we record on that ledger may
   splice in when its amounts fall short (SET-REMOVAL-SPLICE).  Kept across a restart (SAVE-ONEVAULT).")

;;; An outpoint named for a splice-in is looked at when it is named: one mistyped was found only when its
;;; move was due, with one window less to name another (one-vault devnet, 2026-12-30).
(defun check-named-splice (node rec txid vout)
  "TXID:VOUT, named for a splice-in on REC, as our chain shows it now: (values sats confirmations).
   Fails on one our chain does not show unspent, and on one that pays another script than our own key's.
   Its depth is not asked here (it may be named before it is deep) and its size cannot be: what a move
   needs is known when the move is built.  A node with no view of the chain checks nothing."
  (when (node-chain-fn node)
    (let ((info (funcall (node-chain-fn node) txid vout)))
      (unless info
        (fail "the outpoint ~a:~a is not an unspent output our chain or mempool shows: nothing is named" (bytes->hex txid) vout))
      (when (and (getf info :spk)
                 (not (chain:own-output-p (node-chain node) (record-ledger rec) (node-pubkey node) (getf info :spk))))
        (fail "the outpoint ~a:~a does not pay our own key: nothing is named" (bytes->hex txid) vout))
      (values (getf info :value-sats) (or (getf info :confirmations) 0)))))

(defun set-removal-splice (node rec txid vout)
  "Name the outpoint (ours, confirmed: DEP-20 §4) a removal we record on REC may take as its
   splice-in.  It is used only by a removal that §6 says needs one, and then whole."
  (setf (gethash (seat-table-key node rec) *removal-splices*) (list txid vout))
  (save-onevault node))

(defun log-removal-splice (node rec o)
  "Say what the splice-in of the removal O, just recorded on REC as it stood, brought beyond the
   least that would do (§6 SHOULD): an outpoint is spent whole, and §6's amounts leave the rest in
   the move."
  (let* ((ledger (record-ledger rec)) (case (removal-case ledger o))
         (x (floor (op:field o :splice-in-amount) 1000))
         (left (- (length (lg:vault-keys ledger)) (length (op:field o :removed-keys))))
         (return-spk (and (eq case :absent) (removal-return-spk node rec)))
         ;; what the vault holds below its books (a higher rung made it, DEP-03 §Fee ladder)
         (short (- (floor (+ (lg:ledger-reserves-amount ledger) (lg:ledger-collateral-amount ledger)) 1000)
                   (nth-value 3 (named-reserves node rec))))
         (least (let ((lo 1) (hi x))        ; the plan takes any amount at or above the shortfall
                  (loop while (< lo hi)
                        do (let ((mid (floor (+ lo hi) 2)))
                             (if (ignore-errors (chain:removal-plan (node-chain node) ledger case (mapcar #'cdr (removal-uncredited o)) left
                                                                    (* 1000 mid) :return-to return-spk :splice (op:field o :splice-in-outpoint)
                                                                    :short short))
                                 (setf hi mid)
                                 (setf lo (1+ mid)))))
                  lo)))
    (log! node "removal on ~a takes a splice-in of ~a: ~a covers the shortfall, and the ~a beyond it stays in the move's outputs (§6)"
          (subseq (record-id-hex rec) 0 8) x least (- x least))))

(defun record-removal (node rec &key removed reason proofs uncredited on)
  "DEP-23 §5: record a QuorumRemoval on REC's ledger with our key, which must be one of its vault's
   and not among REMOVED.  REASON (1 fraud, 2 inactive, 3 expired) vacates the operator's seat;
   PROOFS is what convicts (a string); UNCREDITED ((deposit-id . msats) ...) the payments a
   removal for fraud credits.  ON, when given, is the tip the caller took its turn on: a ledger
   that has moved since records nothing.  The vault's keys sign the record, then its move.
   Returns (values update rung-0-txid), the txid NIL while the move awaits signatures
   (SIGN-REMOVAL-MOVE)."
  (when (record-fork-p rec) (fail "not a base ledger"))
  (unless (member (node-pubkey node) (lg:vault-keys (record-ledger rec)) :test #'same-party-p) (fail "we hold no key of this vault"))
  (let ((update
          (with-appends (rec)
            (let* ((ledger (record-ledger rec))
                   (height (max (height node) (up:update-block-height (tip rec))))
                   (anchor (up:chain-hash (tip rec))))
              (when (and on (not (equalp on anchor)))
                (fail "the ledger moved since our turn was taken (seq ~a now)" (lg:ledger-sequence ledger)))
              (multiple-value-bind (members standbys)
                  (lg:keys-left (mapcar #'lg:member-pubkey (lg:ledger-quorum-members ledger))
                                (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys ledger)) removed)
                (let* ((terms (%strip-nil-fields
                               (list :ledger-hash anchor :quorum-members members :quorum-standbys standbys
                                     ;; §5: the ledgers of the keys left, members then standbys
                                     :quorum-member-ledger-ids
                                     (let ((seated (append (lg:ledger-quorum-members ledger) (lg:ledger-quorum-standbys ledger))))
                                       (mapcar (lambda (k) (lg:member-ledger-id (find k seated :key #'lg:member-pubkey :test #'same-party-p)))
                                               (append members standbys)))
                                     :removed-keys removed :removal-proofs proofs :vacate-reason reason
                                     :vacate-height (case reason (2 (lg:ledger-last-height ledger)) (3 (lg:ledger-quorum-expiry ledger)))
                                     :uncredited (and uncredited
                                                      (apply #'cat (loop for (id . msats) in uncredited collect (cat id (int->be msats 8))))))))
                       (splice nil))
                  (multiple-value-bind (rungs prevouts cur next plan)
                      (flet ((ladder () (removal-ladder node rec (list* :type :quorum-removal terms) anchor
                                                        :recorder (node-pubkey node) :check-splice t)))
                        (handler-case (ladder)
                          ;; §6: a removal that cannot meet a MUST takes the splice-in we were given
                          (cl-deposits.onevault:removal-short (short)
                            (let ((sp (or (gethash (seat-table-key node rec) *removal-splices*)
                                          (fail "~a, and we were named no outpoint to splice in (SET-REMOVAL-SPLICE)" short))))
                              (setf splice sp
                                    terms (list* :splice-in-outpoint (splice-outpoint-bytes (first sp) (second sp))
                                                 :splice-in-amount (* 1000 (splice-prevout node (first sp) (second sp)))
                                                 terms))
                              (ladder)))))
                    (declare (ignore cur))
                    (unless rungs (fail "the removal leaves nothing to build"))
                    (let* ((txid (chain:tx-id (node-chain node) (first rungs)))
                           ;; §6: input 1 is ours to sign, for every rung, before any key signs the record
                           (witnesses (and splice (own-splice-witnesses node rungs prevouts)))
                           (op (list* :type :quorum-removal
                                      :reserves-id (rs:reserves-address next) :spending-txid txid :new-outpoint-txid txid
                                      :new-outpoint-vout (chain:vault-vout (node-chain node) (first rungs) next)
                                      :amount (cl-deposits.onevault:plan-reserves-msats plan)
                                      :collateral-amount (cl-deposits.onevault:plan-collateral-msats plan)
                                      :rotation-rungs (apply #'cat (rung-ids node rungs))
                                      terms))
                           (said (and splice (ignore-errors (log-removal-splice node rec op))))
                           (update (progn
                                     (when (and splice (not (getf (node-adversary node) :splice-witnesses)))
                                       (unless (ignore-errors (check-splice-witnesses node ledger rungs prevouts (node-pubkey node)
                                                                                      (splice-witnesses-param witnesses)))
                                         (fail "the outpoint named for the splice-in is not one our key spends alone: we record no removal that names it"))
                                       (setf (gethash (bytes->hex txid) *removal-splice-witnesses*) witnesses))
                                     (commit-vault-record node rec op height
                                                          :extra (and witnesses (list "splice_witnesses" (splice-witnesses-param witnesses)))))))
                      (declare (ignore said))
                      (log! node "removal recorded on ~a at seq ~a: ~a key(s) removed~@[, the operator for reason ~a~]"
                            (subseq (record-id-hex rec) 0 8) (up:update-seq update) (length removed) reason)
                      (when splice
                        (remhash (seat-table-key node rec) *removal-splices*)
                        (save-onevault node))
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
            (unless (member (node-pubkey node) (lg:vault-keys (record-ledger view)) :test #'same-party-p)
              (fail "we hold no key of the spent vault"))
            (multiple-value-bind (required signers) (lg:cosign-requirement (record-ledger view) o (up:update-block-height u))
              (multiple-value-bind (ok why) (up:verify-cosignatures u :quorum (mapcar #'lg:member-pubkey signers) :threshold required)
                (unless ok (fail "the QuorumRemoval is not final: ~a" why))))
            ;; the ledger's own rules, on the replica it extends
            (let ((lg::*update-operator* (up:update-operator-id u)))
              (lg:speculate (record-ledger view) o (up:update-block-height u) (up:update-seq u)))
            (multiple-value-bind (ours prevouts cur)
                (removal-ladder node view o (up:update-prev-hash u) :recorder (up:update-operator-id u) :check-splice t)
              (unless (and ours (equal (mapcar #'bytes->hex (rung-ids node ours)) (mapcar #'bytes->hex (fr:rotation-rungs o))))
                (fail "the rungs are not the move the QuorumRemoval names"))
              (when (removal-vault-gone-p node view) (fail "the vault is spent or unknown"))
              (dolist (tx ours) (check-relayable node tx))
              (progn
                (log! node "signing the ~a rungs of the removal on ~a (seq ~a)" (length ours) (subseq id 0 8) (up:update-seq u))
                (respond node event t
                         :result (w:json-object
                                  "signer" (bytes->hex (self-key node (w:event-ledger-id event)))
                                  "signatures" (coerce (mapcar (lambda (tx) (bytes->hex (chain:sign-rung (node-chain node) tx 0 prevouts cur (chain-secret node)))) ours)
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

(defun full-staging-p (ledger winner)
  "§8.4: LEDGER's staged keys are a quorum of one of §2's shapes without WINNER's key."
  (lg:staged-full-p (lg:ledger-next-quorum-members ledger) winner))

(defvar *cosigned-staging* (make-hash-table :test #'equal :synchronized t)
  "\"our key:ledger id\" -> (winner deciding-height): we cosigned an update of that round's winner
   that completed its staging in time (§8.4).  Our replica may not hold the update yet, or ever;
   we still sign no OperatorSeat that reads the round as ended at D + s.  Written to disk before
   the cosignature leaves (SAVE-ONEVAULT): a restart does not forget what we signed.")

(defun seat-table-key (node rec) (concatenate 'string (node-pubkey-hex node) ":" (record-id-hex rec)))

(defun note-cosigned-staging (node rec o height seq)
  "We are about to cosign O, an update of REC's operator at HEIGHT.  When that operator was drawn
   and has not rotated, keep whether its staging stands complete, before D + s, after O."
  (let* ((l (record-ledger rec)) (seated (lg:ledger-seated l)))
    (when (and seated (< height (+ (getf seated :height) (chain:succession-blocks (node-chain node)))))
      (let ((after (ignore-errors (lg:speculate l o height seq))))
        (when after
          (let* ((key (seat-table-key node rec)) (was (gethash key *cosigned-staging*))
                 (now (and (full-staging-p after (getf seated :key)) (list (getf seated :key) (getf seated :height)))))
            (if now (setf (gethash key *cosigned-staging*) now) (remhash key *cosigned-staging*))
            (unless (equalp was now) (let ((*durable* t)) (save-onevault node)))))))))

(defun round-progress (rec winner deciding-height &optional node)
  "What REC holds of WINNER's round: (values seated-and-staged rotated), read at the heights the
   updates were signed at (§8.1).  With NODE, a staging we cosigned complete counts as held."
  (let* ((s (if node (chain:succession-blocks (node-chain node)) cl-deposits.onevault:+succession-blocks+))
         (seat (record-latest rec :operator-seat
                              :test (lambda (u) (and (same-party-p (up:update-operator-id u) winner)
                                                     (eql (op:field (op:update-op u) :deciding-block-height) deciding-height)
                                                     (< (up:update-block-height u) (+ deciding-height s))))))
         (at (and seat (seq-below-height rec (+ deciding-height s))))
         (staged (and seat
                      (or (and at (>= at (up:update-seq seat)) (full-staging-p (ledger-at rec at) winner))
                          (and node (equalp (gethash (seat-table-key node rec) *cosigned-staging*) (list winner deciding-height))))))
         (rotated (and seat (record-latest rec :quorum-begin
                                           :test (lambda (u) (and (> (up:update-seq u) (up:update-seq seat))
                                                                  (same-party-p (up:update-operator-id u) winner)))))))
    (values (and staged t) (and rotated t))))

(defvar *settled-rounds* (make-hash-table :test #'equal :synchronized t)
  "\"our key:ledger id\" -> (stamp . rounds): the rounds of that ledger's succession that have ended,
   oldest first, each (deciding-height end winner).  A round that has ended reads the same ever
   after from the same record and the same confirmed move, and working one out replays the ledger
   twice; a ledger nobody takes gains a round every succession window, and each watch pass worked
   them all out again.  STAMP is what the rounds were read from: the record's chain tip, the
   height the removal's move confirmed at, what we cosigned as a complete staging, and the
   chain's windows.  A different stamp and the rounds are worked out afresh.")

(defun succession-round (node rec &optional (height (height node)))
  "§8.1-8.3 on our own chain and replica: (values round deciding-height winner), WINNER NIL while
   the round's deciding block is not yet final_depth deep or when no key can be drawn.  NIL when
   REC's ledger is in no succession, or the vacating removal's move has not confirmed."
  (let* ((removal (vacating-removal rec))
         (h (and removal (move-confirmed-height node removal))))
    (when h
      (let* ((d (chain:final-depth (node-chain node))) (s (chain:succession-blocks (node-chain node)))
             (w (chain:key-notice-blocks (node-chain node)))
             (id (hex->bytes (record-id-hex rec)))
             (key (seat-table-key node rec))
             (stamp (list (lg:ledger-chain-tip (record-ledger rec)) h (gethash key *cosigned-staging*) d s w))
             (kept (let ((e (gethash key *settled-rounds*))) (and e (equalp (car e) stamp) (cdr e))))
             ;; a round has ended for HEIGHT when HEIGHT has reached its end: the ones before it too
             (ended (loop for r in kept while (<= (second r) height) collect r))
             (settled (reverse ended))
             (drawn (reverse (remove nil (mapcar #'third ended)))))
        (loop for round from (1+ (length ended))
              for deciding = (if ended (second (first settled)) (+ h d)) then end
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
                   (multiple-value-bind (staged rotated) (if winner (round-progress rec winner deciding node) (values nil nil))
                     (setf end (cl-deposits.onevault:round-end deciding :winner winner :seated-and-staged staged :rotated rotated
                                                                :succession s :notice w))
                     (when (or (null end) (< height end))
                       (return (values round deciding winner)))
                     (push (list deciding end winner) settled)
                     (when (> (length settled) (length kept))
                       (setf (gethash key *settled-rounds*) (cons stamp (reverse settled))))
                     (when winner (push winner drawn)))))))))

(defvar *seat-splices* (make-hash-table :test #'equal :synchronized t)
  "\"our key:ledger id\" -> (txid vout collateral-msats): the splice-in we named for the first
   rotation of a ledger we were drawn to operate (SET-SEAT-SPLICE).  Kept across a restart
   (SAVE-ONEVAULT).")

(defparameter *standing-reach* 64 "Sequences past our tip the relays are asked for, to follow a branch that stands.")

(defvar *hearing-removal* nil
  "True while we judge the proofs of a removal another key recorded: the grounds are noted and the
   replica stepped back, but we record no removal of our own from inside that request.")

;;; ---------------------------------------------------------------------------
;;; A vault record that never took effect (§4, §5).  A QuorumBegin or a QuorumRemoval can be final
;;; while no rung of its move is ever sent: its operator withholds them, or spends the splice-in
;;; they need.  The vault such a record names does not exist, and the one before it stands unspent.
;;; A removal goes against the vault that is on chain, so it extends the ledger from before the
;;; records that never took effect: they are set aside, with what was recorded on them.  Whichever
;;; move confirms is the ledger's (§4, *Two records for one vault*): when a rung of a record set
;;; aside does after all, SETTLE-BY-CHAIN takes its branch back.  Without a chain view nothing is
;;; known to be unsent, and every record counts.

(defun vault-there-p (node u)
  "The vault that U, a QuorumBegin or a QuorumRemoval, made is unspent on our chain or in our mempool,
   by whichever rung.  Signals where the chain does not answer."
  (let ((o (op:update-op u)))
    (some (lambda (txid) (vault-unspent-p node txid (op:field o :new-outpoint-vout)))
          (or (fr:rotation-rungs o) (list (op:field o :new-outpoint-txid))))))

(defun move-on-chain-p (node u &key confirmed)
  "A rung of the move that U names is on our chain: its vault is unspent there (or, without CONFIRMED,
   in our mempool), or the rung confirmed and its vault was spent since."
  (let ((o (op:update-op u)))
    (or (some (lambda (txid)
                (let ((info (funcall (node-chain-fn node) txid (op:field o :new-outpoint-vout))))
                  (and info (or (not confirmed) (plusp (or (getf info :confirmations) 0))))))
              (or (fr:rotation-rungs o) (list (op:field o :new-outpoint-txid))))
        (and (move-confirmed-height node u) t))))

(defun unsent-from (node rec &optional removal)
  "The sequence of the oldest of REC's newest vault records that never took effect: no rung of them is
   on our chain or in our mempool, and the vault of the record before them is unspent.  NIL when the
   newest one counts: its vault exists, or none before it does, or an operator took its seat since, or
   our chain view does not say.  A seated winner's first rotation (FIRST-ROTATION) is the one record that
   is unsent across a seat: the vault before it is the one the seat was taken on.  REMOVAL, a QuorumRemoval below them whose own move is on chain, spent
   the vault they would have: they never will take effect."
  (when (and (node-chain-fn node) (record-ledger rec) (lg:one-vault-p (record-ledger rec)))
    (handler-case
        (let ((seat (record-latest rec :operator-seat)) (above nil)
              (spent-by (and removal (move-on-chain-p node removal) (up:update-seq removal))))
          (loop for u = (latest-vault-record rec) then (latest-vault-record rec :below (up:update-seq u))
                repeat (1+ *vault-walk-max*)
                for crossed = (and u seat (> (up:update-seq seat) (up:update-seq u)))
                while (and u (or (not crossed) (and above (eq (%op-type (record-update-at rec above)) :quorum-begin))))
                do (cond ((and spent-by (< (up:update-seq u) spent-by)) (return above))
                         ((vault-there-p node u) (return above))
                         (crossed (return nil)))
                   (setf above (up:update-seq u))))
      (error (c)
        (log! node "ledger ~a: our chain view does not say whether its newest move was sent: ~a" (subseq (record-id-hex rec) 0 8) c)
        nil))))

(defvar *set-aside* (make-hash-table :test #'equal :synchronized t)
  "SEAT-TABLE-KEY -> (sequence chain-hash height signed): the oldest vault record our copy stepped back
   past that had not taken effect, the signed height of the newest update we held on its branch, and
   whether we signed a removal that passes over it.  Kept across a restart (SAVE-ONEVAULT).")

(defun set-aside-entry (node rec) (values (gethash (seat-table-key node rec) *set-aside*)))

(defun forget-set-aside (node rec)
  (when (remhash (seat-table-key node rec) *set-aside*) (save-onevault node)))

(defun set-aside-p (node rec update)
  "UPDATE is the vault record we set aside on REC, and no rung of it is on our chain yet: the relays'
   showing it again makes it no more the ledger's than it was.  On a ledger whose seat is taken it is a
   winner's first rotation, which counts once a rung has confirmed (§8.1): one in our mempool does not."
  (let ((e (set-aside-entry node rec)))
    (and e (equalp (up:chain-hash update) (second e))
         (not (ignore-errors (move-on-chain-p node update :confirmed (and (lg:ledger-seated (record-ledger rec)) t)))))))

(defun last-signed-height (node rec)
  "The signed height of the newest update we know REC's operator recorded, on a branch set aside too."
  (let ((e (set-aside-entry node rec)) (l (record-ledger rec)))
    (max (lg:ledger-last-height l) (or (and e (lg:ledger-operator-key l) (third e)) 0))))

(defun step-record-back (node rec seq)
  "REWIND-RECORD REC to SEQ, what it drops kept beside it, and the oldest vault record dropped set aside."
  (let ((height (last-signed-height node rec)) (was (set-aside-entry node rec))
        (made (loop for u = (latest-vault-record rec) then (latest-vault-record rec :below (up:update-seq u))
                    while (and u (> (up:update-seq u) seq)) for oldest = u finally (return oldest)))
        (dropped (rewind-record node rec seq)))
    (keep-beside node rec dropped)
    (when (and made dropped)
      (setf (gethash (seat-table-key node rec) *set-aside*)
            (list (up:update-seq made) (up:chain-hash made) height
                  (and was (equalp (second was) (up:chain-hash made)) (fourth was))))
      (save-onevault node)
      (log! node "ledger ~a: the move of its record at seq ~a never took effect: that record and ~a update(s) on it are set aside, unless a rung of it confirms"
            (subseq (record-id-hex rec) 0 8) (up:update-seq made) (count-if (lambda (u) (> (up:update-seq u) (up:update-seq made))) dropped)))
    dropped))

(defun note-removal-signed (node rec)
  "We are about to sign a removal of REC that passes over the record set aside: §4 binds us to it, and we
   cosign nothing on that record until another move of the vault is on chain."
  (let ((e (set-aside-entry node rec)))
    (when (and e (not (fourth e)) (< (lg:ledger-sequence (record-ledger rec)) (first e)))
      (setf (gethash (seat-table-key node rec) *set-aside*) (list (first e) (second e) (third e) t))
      (save-onevault node))))

(defun signed-removal-from-p (node rec seq)
  "We signed, or recorded, a removal REC holds at SEQ or past it: §4, we sign no other for the same vault."
  (some (lambda (u) (and (>= (up:update-seq u) seq)
                         (or (same-party-p (up:update-operator-id u) (node-pubkey node))
                             (find (node-pubkey node) (up:update-cosignatures u) :key #'up:cosig-pubkey :test #'same-party-p))))
        (record-updates-of rec :quorum-removal)))

(defun operator-resumes (node rec height)
  "REC's operator signs again, at HEIGHT, past every update of its we hold.  When all we had against it was
   its absence, and we signed no removal, the record set aside is the ledger's as before: our copy may
   take it again.  True when one was let go."
  (let ((e (set-aside-entry node rec)) (l (record-ledger rec)))
    (when (and e (not (fourth e)) (lg:ledger-operator-key l) (not (lg:ledger-seated l)) (< (lg:ledger-sequence l) (first e)) (> height (third e))
               (not (holds-proof-against-operator-p node rec)))
      (log! node "ledger ~a: its operator records again: the record at seq ~a is no longer set aside" (subseq (record-id-hex rec) 0 8) (first e))
      (forget-set-aside node rec)
      (sb-ext:with-locked-hash-table ((node-pending-removals node))
        (let ((g (gethash (record-id-hex rec) (node-pending-removals node))))
          (when g (setf (getf g :inactive) nil (gethash (record-id-hex rec) (node-pending-removals node)) g))))
      t)))

(defun passing-over-refusal (node rec reason seq height)
  "Why no removal of REC's operator for REASON, signed at HEIGHT, may pass over the vault records from SEQ
   on, which never took effect; or NIL.  Asked while our copy still holds them."
  (cond ((signed-removal-from-p node rec seq) "we signed a removal that it would pass over")
        ((null reason) "only the operator's removal passes over a move that was never sent")
        ((eql reason 1) (unless (holds-proof-against-operator-p node rec) "we hold no proof against its operator"))
        ((eql reason 2)
         (cond ((< height (+ (last-signed-height node rec) (lg:inactivity-blocks (lg:ledger-active-ruleset (record-ledger rec)))))
                "its operator recorded within the inactivity period, on the record passed over")
               ((not (eq (absence-currency node rec) :current)) "the relays do not show our replica current")))
        ;; §5: the expiry that governs is that of the vault on chain, however late the record passed over sets it
        ((eql reason 3)
         (let ((expiry (governing-expiry node rec)))
           (unless (and expiry (>= height expiry)) "the quorum_expiry of the vault on chain has not come")))))

(defun expiry-below (rec seq)
  "The quorum_expiry of REC's ledger as it stood before its update at SEQ, or NIL if its seat was not an
   operator's then, and no expiry removes anyone."
  (let ((l (ledger-at rec (1- seq))))
    (and (lg:ledger-operator-key l) (not (lg:ledger-vacant l)) (not (lg:ledger-seated l)) (lg:ledger-quorum-expiry l))))

(defun governing-expiry (node rec)
  "The quorum_expiry that removes REC's operator (§5, reason 3): that of the vault on chain.  While the
   newest vault records are unsent (UNSENT-FROM), the one the ledger had before them."
  (let* ((ledger (record-ledger rec)) (live (lg:ledger-quorum-expiry ledger)) (newest (latest-vault-record rec)))
    (if (and live newest (lg:one-vault-p ledger) (node-chain-fn node)
             ;; a move that confirmed for good is asked about once
             (not (ignore-errors (rotation-height node (fr:rotation-rungs (op:update-op newest))))))
        (let ((unsent (unsent-from node rec))) (if unsent (expiry-below rec unsent) live))
        live)))

(defun step-back-for-removal (node rec o seq prev height)
  "We are asked to sign the QuorumRemoval O at SEQ, extending PREV.  When that is the update before the
   vault records of REC that never took effect, on our own chain, and O's grounds hold on our copy as
   it runs now: step it back there."
  (let ((unsent (and (eql seq (ignore-errors (unsent-from node rec))) seq)))
    (when (and unsent (not (record-owned-p rec)) (not (record-fork-p rec)))
      (let ((before (record-update-at rec (1- unsent))))
        (when (and before (equalp prev (up:chain-hash before)))
          (let ((why (passing-over-refusal node rec (op:field o :vacate-reason) unsent height)))
            (if why
                (log! node "a removal on ~a that passes over seq ~a: ~a" (subseq (record-id-hex rec) 0 8) unsent why)
                (step-record-back node rec (1- unsent)))))))))

;;; §8.1: a seated winner's first rotation counts once a rung of it is on chain.  Recorded and not sent
;;; it ends nothing: when the winner's window closes at D + 2s + w and no rung has confirmed, the winner
;;; was passed over, its rotation is set aside with what was recorded on it, and the round after it goes
;;; on from the seat.  Confirmed is one block, as for the move of a removal (MOVE-CONFIRMED-HEIGHT); a
;;; rung in the mempool is none.  The next seat can be taken once that round's deciding block, D + 2s + w,
;;; is final_depth deep: a rung that confirms before that, or after it, makes the rotation the ledger's
;;; again (SETTLE-BY-CHAIN).  The verdict is read off the chain as it is at each look: a reorganisation
;;; that takes the rung back takes the rotation back with it.

(defvar *first-rotations-final* (make-hash-table :test #'equalp :synchronized t)
  "The chain hash of each first rotation a rung of which is final_depth deep on our chain -> T.")

(defun first-rotation (rec)
  "The QuorumBegin by which the winner of REC's newest OperatorSeat ended its succession, and that
   OperatorSeat.  NIL where the seat was never taken, or its winner has not rotated."
  (let ((seat (record-latest rec :operator-seat)))
    (when seat
      (let ((qb (loop for u in (record-updates-of rec :quorum-begin)
                      while (> (up:update-seq u) (up:update-seq seat)) for oldest = u finally (return oldest))))
        (and qb (values qb seat))))))

(defun vault-confirmed-there-p (node u)
  "The vault that the record U made is unspent by any block of our chain (a spend in the mempool leaves it)."
  (let ((o (op:update-op u)))
    (some (lambda (txid)
            (let ((vout (op:field o :new-outpoint-vout)))
              (handler-case (funcall (node-chain-fn node) txid vout nil)
                (program-error () (funcall (node-chain-fn node) txid vout)))))
          (or (fr:rotation-rungs o) (list (op:field o :new-outpoint-txid))))))

(defun vault-below (node rec seq)
  "What our chain shows of the vault that REC's vault record at SEQ spends: :UNSPENT, :SPENT by a block, or
   NIL where it shows neither.  A record whose own move never confirmed made no vault: the one below it did."
  (loop for u = (latest-vault-record rec :below seq) then (latest-vault-record rec :below (up:update-seq u))
        repeat (1+ *vault-walk-max*) while u
        do (cond ((vault-confirmed-there-p node u) (return :unspent))
                 ((move-confirmed-height node u) (return :spent)))))

(defun unconfirmed-first-rotation (node rec)
  "FIRST-ROTATION of REC while no rung of it is on our chain: (values quorum-begin operator-seat).  NIL
   once one is, and where there is no chain view or it does not answer: the rotation counts as recorded."
  (when (and (node-chain-fn node) (not (record-fork-p rec)) (not (record-fork-base rec)) (record-ledger rec) (lg:one-vault-p (record-ledger rec)))
    (multiple-value-bind (qb seat) (first-rotation rec)
      (when (and qb (not (gethash (up:chain-hash qb) *first-rotations-final*)))
        (handler-case
            (if (eq (vault-below node rec (up:update-seq qb)) :unspent)
                (values qb seat)
                (let ((h (move-confirmed-height node qb)))
                  (when (and h (>= (1+ (- (height node) h)) (chain:final-depth (node-chain node))))
                    (setf (gethash (up:chain-hash qb) *first-rotations-final*) t))
                  nil))
          (error (c)
            (log! node "ledger ~a: our chain view does not say whether its winner's first rotation confirmed: ~a" (subseq (record-id-hex rec) 0 8) c)
            nil))))))

(defun lapsed-first-rotation (node rec &optional (height (height node)))
  "The first rotation of REC's seated winner when its window closed by HEIGHT (§8.1: D + 2s + w) and no rung
   of it is on our chain: the winner was passed over.  Else NIL."
  (multiple-value-bind (qb seat) (unconfirmed-first-rotation node rec)
    (and qb
         (>= height (+ (op:field (op:update-op seat) :deciding-block-height)
                       (* 2 (chain:succession-blocks (node-chain node))) (chain:key-notice-blocks (node-chain node))))
         qb)))

(defun pass-over-unsent-rotation (node rec)
  "§8.1: the winner of REC's seat recorded its first rotation, and its window closed with no rung of it on
   our chain.  Our copy goes back to the update before it, and the rungs we hold of it are sent no more.
   The rotation is set aside, as any record that never took effect.  True when our copy moved."
  (unless (record-owned-p rec)                   ; LOST-SEAT-P first: our own seat is ours to give up
    (own:with-owner-lock ((enter-lock node (record-id-hex rec)))
      (let ((qb (lapsed-first-rotation node rec)))
        (when qb
          (log! node "ledger ~a: the drawn operator's first rotation (seq ~a) is on no chain at the end of its window: it was passed over"
                (subseq (record-id-hex rec) 0 8) (up:update-seq qb))
          (remhash (first (fr:rotation-rungs (op:update-op qb))) (node-inflight-rotations node))
          (step-record-back node rec (1- (up:update-seq qb)))
          t)))))

(defun follow-succession (node rec)
  "Bring our copy of REC to what our chain says of its succession: the record whose move confirmed
   (SETTLE-BY-CHAIN), and no first rotation that came too late.  Before a seat is taken or signed."
  (when (and (not (record-fork-p rec)) (record-ledger rec) (lg:one-vault-p (record-ledger rec)) (record-latest rec :operator-seat))
    (handler-case
        (progn (settle-by-chain node rec) (lost-seat-p node rec) (pass-over-unsent-rotation node rec))
      (error (c) (log! node "the succession of ~a not read by the chain: ~a" (subseq (record-id-hex rec) 0 8) c) nil))))

(defun check-vault-unmoved (node rec)
  "No seat is taken on a vault that a block has spent: a first rotation confirmed, and it stands, or another
   move did (§8.1)."
  (when (and (node-chain-fn node) (eq (ignore-errors (vault-below node rec (1+ (lg:ledger-sequence (record-ledger rec))))) :spent))
    (fail "the vault of ~a was spent on our chain since its seat fell vacant: no seat is taken on it" (subseq (record-id-hex rec) 0 8))))

(defvar *settled-at* (make-hash-table :test #'equal :synchronized t)
  "SEAT-TABLE-KEY -> (chain tip . height) that SETTLE-BY-CHAIN last looked at a ledger with.")

(defun settle-by-chain (node rec)
  "§4, *Two records for one vault*: another record's move spent the vault that our copy's newest record
   would have, or that our copy stepped back to.  Find the record, beside our copy and on the relays, and
   take its branch: each update of it cosigned and conforming on the one before.  A removal of ours that
   lost is dropped, and the proofs it carried are judged again on the ledger as it stands then.  Once the
   move that our copy names is final_depth deep, nothing is set aside any more.  Looks once a block.
   True when our copy moved."
  (let ((key (seat-table-key node rec)) (stamp (cons (lg:ledger-chain-tip (record-ledger rec)) (height node))) (id (record-id-hex rec)))
    (unless (or (null (node-chain-fn node)) (record-fork-p rec) (record-fork-base rec) (not (lg:one-vault-p (record-ledger rec)))
                (lagging-p node id) (equalp stamp (gethash key *settled-at*)))
      (own:with-owner-lock ((enter-lock node id))
        (setf (gethash key *settled-at*) stamp)
        (let ((e (set-aside-entry node rec)) (made (latest-vault-record rec)))
          (when (and e made (>= (up:update-seq made) (first e)))
            (let ((h (move-confirmed-height node made)))
              (when (and h (>= (1+ (- (height node) h)) (chain:final-depth (node-chain node)))) (forget-set-aside node rec)))))
        (let* ((made (latest-vault-record rec)) (seat (record-latest rec :operator-seat)) (e (set-aside-entry node rec))
               ;; the record whose vault the other move spent: the one we stepped back to, or else the one below
               ;; ours, when ours is not on chain
               (base (cond ((null made) nil)
                           ((and e (< (up:update-seq made) (first e))) made)
                           ;; no operator, or a winner that has not rotated: the record its seat stands on
                           ((and (or (lg:ledger-vacant (record-ledger rec)) (lg:ledger-seated (record-ledger rec))) (move-confirmed-height node made)) made)
                           ((or (move-on-chain-p node made) (and seat (> (up:update-seq seat) (up:update-seq made)))) nil)
                           ;; (the one under the newest seat too: a winner's first rotation spends it)
                           (t (let ((below (loop for u = (latest-vault-record rec :below (up:update-seq made)) then (latest-vault-record rec :below (up:update-seq u))
                                                 while u repeat *vault-walk-max* collect u
                                                 until (and seat (> (up:update-seq seat) (up:update-seq u))))))
                                (or (find-if (lambda (u) (move-on-chain-p node u)) below) (first below)))))))
          (when (and base (not (vault-there-p node base)))
            (let* ((floor (up:update-seq base)) (tip (lg:ledger-sequence (record-ledger rec)))
                   (pool (append (copy-list (gethash id (node-beside node)))
                                 (ledger-updates-from-relays node id :from (1+ floor) :to (+ tip *standing-reach*))))
                   (own (record-by-hash (ensure-indexed rec)))
                   (won (find-if (lambda (u) (and (member (ignore-errors (%op-type u)) '(:quorum-begin :quorum-removal))
                                                  (> (up:update-seq u) floor) (not (gethash (up:chain-hash u) own))
                                                  (up:authentic-p u) (ignore-errors (move-on-chain-p node u :confirmed t))))
                                 (sort pool #'< :key #'up:update-seq)))
                   (path (and won (list won))) (root nil))
              (when won
                (loop (let ((hash (up:update-prev-hash (first path))))
                        (when (setf root (gethash hash own)) (return))
                        (push (or (find hash pool :key #'up:chain-hash :test #'equalp) (return)) path))))
              (when (and root (>= root floor)
                         (let ((ledger (ledger-at rec root)) (before (record-update-at rec root)))
                           (every (lambda (u) (prog1 (if (member (%op-type u) '(:quorum-removal :operator-seat)) (removal-stands-on ledger u) (update-stands-on ledger before u))
                                                (setf before u)))
                                  path)))
                (take-confirmed-branch node rec root path)
                t))))))))

(defun take-confirmed-branch (node rec root path)
  "PATH, updates that follow REC's at ROOT, ends in the vault record whose move confirmed: our copy takes it
   and what the operator recorded on it.  The grounds we held, and those a removal dropped here carried, are
   judged again on it."
  (let* ((id (record-id-hex rec)) (won (car (last path))) (grounds (gethash id (node-pending-removals node))) (proofs '()))
    (log! node "ledger ~a: the move of the record at seq ~a confirmed: the ledger continues from it (our copy ran from seq ~a to ~a on another)"
          (subseq id 0 8) (up:update-seq won) (1+ root) (lg:ledger-sequence (record-ledger rec)))
    (with-replica-writer (rec)
      (let ((dropped (and (< root (lg:ledger-sequence (record-ledger rec))) (rewind-record node rec root))))
        (keep-beside node rec dropped)
        (dolist (u dropped)
          (when (eq (ignore-errors (%op-type u)) :quorum-removal)
            (setf proofs (append proofs (ignore-errors (removal-proofs-of (op:field (op:update-op u) :removal-proofs))))))))
      (forget-set-aside node rec)
      (remhash id (node-refused node))
      ;; what stands of the operator's branch is taken before the grounds against it are judged on it
      (remhash id (node-pending-removals node))
      (setf (record-owned-p rec) nil)
      (dolist (u path) (accept-update node rec u))
      (catch-up node rec)
      (settle-ownership node rec))
    (let ((*hearing-removal* t))         ; noted here; the watch records
      (dolist (p (proofs-in-order (append proofs (loop for s in (getf grounds :proofs)
                                                       for p = (ignore-errors (fr:json->proof (w:parse-json s))) when p collect p))))
        (handler-case (dispatch-fraud node p)
          (error (c) (log! node "a ~(~a~) proof not judged on the branch that confirmed: ~a" (getf p :type) c)))))))

;;; What these tables hold of ours is kept beside the node's ledgers, in onevault.sexp,
;;; and read back when the node starts (LOAD-DATA-DIR).  Without it a winner that had named its
;;; collateral and restarted during the key notice rotated nothing and was passed over; a key
;;; named a splice-in recorded no removal that needed one; and a key that had cosigned a winner's
;;; staging complete could, restarted before its replica held that update, sign the next round's
;;; OperatorSeat.  (*REMOVAL-SPLICE-WITNESSES* is not kept: a recorder signs its input again.)

(defun onevault-file (node) (and (node-data-dir node) (merge-pathnames "onevault.sexp" (node-data-dir node))))

(defvar *onevault-file-lock* (bt:make-lock "onevault-file"))

(defun onevault-tables ()
  (list (list :seat-splices *seat-splices*) (list :removal-splices *removal-splices*) (list :cosigned-staging *cosigned-staging*)
        (list :set-aside *set-aside*)))

(defun onevault-entries (node table)
  "TABLE's entries under NODE's key as ((ledger-id . value) ...), the byte vectors in a value as hex."
  (let ((prefix (concatenate 'string (node-pubkey-hex node) ":")))
    (sort (loop for k being the hash-keys of table using (hash-value v)
                when (and (> (length k) (length prefix)) (string= prefix k :end1 (length prefix) :end2 (length prefix)))
                  collect (cons (subseq k (length prefix))
                                (mapcar (lambda (x) (if (and (vectorp x) (not (stringp x))) (bytes->hex x) x)) v)))
          #'string< :key #'car)))

(defun save-onevault (node)
  "Write what the tables hold under NODE's key (beside, then renamed over)."
  (let ((f (onevault-file node)))
    (when f
      (bt:with-lock-held (*onevault-file-lock*)
        (ensure-directories-exist f)
        (let ((tmp (make-pathname :type "tmp" :defaults f))
              (plist (loop for (name table) in (onevault-tables) append (list name (onevault-entries node table)))))
          (with-open-file (out tmp :direction :output :if-exists :supersede)
            (with-standard-io-syntax (let ((*print-readably* nil)) (prin1 plist out)))
            (when *durable* (fsync-stream out)))
          (uiop:rename-file-overwriting-target tmp f)
          (when *durable* (fsync-dir (node-data-dir node))))))))

(defun load-onevault (node)
  "Read back what SAVE-ONEVAULT wrote for NODE's key."
  (let* ((f (onevault-file node))
         (plist (and f (probe-file f)
                     (ignore-errors (with-open-file (in f) (with-standard-io-syntax (let ((*read-eval* nil)) (read in))))))))
    (loop for (name table) in (onevault-tables)
          do (loop for entry in (getf plist name)
                   do (when (and (consp entry) (stringp (car entry)) (listp (cdr entry)))
                        (setf (gethash (concatenate 'string (node-pubkey-hex node) ":" (car entry)) table)
                              (mapcar (lambda (x) (if (stringp x) (hex->bytes x) x)) (cdr entry))))))))

(defun passed-over-p (node rec &optional (height (height node)))
  "§8.1: the winner seated on REC's ledger was passed over by HEIGHT, on our chain and replica: the
   succession is in a later round than the one its OperatorSeat names, or the winner's first rotation was
   on no chain when its window closed.  NIL where we cannot tell."
  (let ((seated (lg:ledger-seated (record-ledger rec))))
    (if seated
        (and (not (record-fork-p rec))
             ;; the ledger's own rule first (LG:SEAT-LAPSE): what the fold refuses at HEIGHT, we do
             (or (and (lg:seat-lapse (record-ledger rec) height) t)
                 (multiple-value-bind (round deciding) (ignore-errors (succession-round node rec height))
                   (and round (> deciding (getf seated :height))))))
        (and (lapsed-first-rotation node rec height) t))))

(defun lost-seat-p (node rec)
  "We operate REC from a seat we were passed over in (§8.1, §8.5): we stop operating it, and what
   we prepared for its rotation is dropped.  Our key stays in the vault.  True when the seat is lost."
  ;; ADVERSARY :keep-seat — a winner that goes on operating after it was passed over (red team)
  (when (and (record-owned-p rec) (not (getf (node-adversary node) :keep-seat)) (passed-over-p node rec))
    (setf (record-owned-p rec) nil (record-pinned rec) nil)
    (clear-rotation node rec)
    (when (gethash (seat-table-key node rec) *seat-splices*)
      (remhash (seat-table-key node rec) *seat-splices*)
      (save-onevault node))
    (log! node "we were passed over on ~a: its seat is the next round's, and we operate it no more" (subseq (record-id-hex rec) 0 8))
    t))

(defun check-operator-seat (node rec o recorder)
  "§8.4: what a key verifies, on its own chain and replica, before it signs the OperatorSeat O that
   RECORDER asks for."
  (let ((removal (or (vacating-removal rec) (fail "the ledger is in no succession"))))
    (check-vault-unmoved node rec)
    (unless (equalp (op:field o :removal-hash) (up:content-hash removal))
      (fail "removal_hash is not the removal that vacated the ledger"))
    (multiple-value-bind (round deciding winner) (succession-round node rec)
      (unless round (fail "the removal's move is not confirmed on our chain"))
      (unless (eql (op:field o :deciding-block-height) deciding)
        (fail "deciding_block_height ~a is not round ~a's ~a" (op:field o :deciding-block-height) round deciding))
      (unless winner (fail "round ~a's deciding block is not final yet, or draws no key" round))
      (unless (equalp (op:field o :deciding-block-hash) (funcall (node-block-hash-fn node) deciding))
        (fail "deciding_block_hash is not our block at height ~a" deciding))
      (unless (same-party-p recorder winner)
        (fail "round ~a draws ~a, not ~a" round (subseq (bytes->hex winner) 0 16) (subseq (bytes->hex recorder) 0 16)))
      t)))

(defun take-seat (node rec)
  "§8.4: if the current round of REC's succession draws our key, record our OperatorSeat.  From
   it we operate the ledger.  Returns the update; signals when the seat is not ours to take."
  (when (record-fork-p rec) (fail "not a base ledger"))
  (with-appends (rec)
    (check-vault-unmoved node rec)
    (multiple-value-bind (round deciding winner) (succession-round node rec)
      (unless round (fail "no succession to take a seat in (or the removal's move is not confirmed)"))
      (unless winner (fail "round ~a's deciding block (height ~a) is not final yet, or draws no key" round deciding))
      (unless (same-party-p winner (node-pubkey node)) (fail "round ~a draws ~a, not us" round (subseq (bytes->hex winner) 0 16)))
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
  "PROOF accuses LEDGER's operator, on LEDGER.  A VaultSignatureRefusal names the ledger whose vault
   the key froze, and convicts it as operator of every ledger of its own (§5)."
  (let ((op (lg:ledger-operator-key ledger)))
    ;; the accused by x (DEP-06, as merge9 9ad3f8a reads a proof's accused); the ledger by its one spelling
    (and op (stringp (getf proof :accused)) (same-party-p (ignore-errors (hex->bytes (getf proof :accused))) op)
         (or (eq (getf proof :type) :vault-signature-refusal)
             (and (stringp (getf proof :ledger-id)) (string= (getf proof :ledger-id) (bytes->hex (lg:ledger-id ledger))))))))

(defun removal-proofs-convict (ledger text removed operator-accused-p uncredited)
  "LG:*REMOVAL-PROOF-CHECKER*, DEP-23 §5 check 1 as far as the proofs alone say it: TEXT holds a
   proof whose evidence convicts each of REMOVED, one accusing LEDGER's operator on LEDGER when
   OPERATOR-ACCUSED-P, and one of an uncredited payment when UNCREDITED.  Whether each proof's
   evidence holds is judged against a history, which the fold has not: the node's part
   (CHECK-REMOVAL-PROOFS)."
  (let* ((proofs (handler-case (removal-proofs-of text)
                   ;; not something we read as proofs: refused, and (FR:+RECORD-RULES+) no verdict on its signers
                   (error (c) (lg::fail :removal-proofs-unread (princ-to-string c)))))
         (convicted (loop for p in proofs append (fr:proof-accused-keys p)))
         ;; DEP-06: two forms of one proof (one same_fault) are one proof, and show a payment once
         (payments (remove-duplicates
                    (loop for p in proofs
                          when (member (getf p :type) '(:uncredited-onchain-payment :uncredited-lightning-payment))
                            collect (fr:same-fault-key p))
                    :test #'equalp)))
    (dolist (k removed)
      (unless (member (up:x-only k) convicted :test #'equalp)
        (lg::fail :removal-proofs (format nil "no proof convicts the removed key ~a" (subseq (bytes->hex k) 0 16)))))
    (when (and operator-accused-p (notany (lambda (p) (proof-accuses-operator-p p ledger)) proofs))
      (lg::fail :removal-proofs "no proof accuses the operator"))
    (when (and uncredited (null payments))
      (lg::fail :removal-proofs "uncredited payments, and no proof of one"))
    (when (> (length uncredited) (length payments))
      (lg::fail :removal-proofs (format nil "~a uncredited payments, and proofs of ~a" (length uncredited) (length payments))))
    t))

(setf lg:*removal-proof-checker* 'removal-proofs-convict)

(defun check-removal-proofs (node rec o &key unknown-ok standing height)
  "§5 check 1, the evidence: every proof the QuorumRemoval O carries verifies on our own replicas
   and chain, by the verifier a broadcast proof meets.  A proof we cannot judge yet is refused
   unless UNKNOWN-OK (a replica taking a record the vault's keys already signed).  STANDING: the
   removal is final, it carries the signatures of its vault's keys.  What was published after they
   signed does not undo it: a proof that a spend challenge lapsed is then judged without asking
   whether the challenge has been answered since (*STANDING-REMOVAL*).  A key asked to sign the
   record itself judges the proof as it stands now, answers included.  HEIGHT: the removal's signed
   block_height.  A removal that carries a proof that a spend challenge lapsed is not signed below
   the end of the window that proof states (FR:REMOVAL-LAPSE-FAULT); where we cannot tell the spent
   ledger's window, it is a proof we cannot judge yet."
  (declare (ignorable rec))
  (let ((text (op:field o :removal-proofs)) (*standing-removal* standing))
    (when (and text height)
      (multiple-value-bind (early unknown) (fr:removal-lapse-fault o height (lambda (p) (lapsed-spend-window node p)))
        (when early (fail "~a" early))
        (when (and unknown (not unknown-ok)) (fail "a removal's lapsed spend proof cannot be judged here yet: the spent ledger's window is not known"))))
    (when text
      (dolist (proof (proofs-in-order (removal-proofs-of text)) t)
        (multiple-value-bind (ok why unknown) (verify-received-proof node proof)
          (unless (or ok (and unknown unknown-ok))
            (fail "a removal's ~(~a~) proof ~:[does not verify~;cannot be judged here yet~]: ~a" (getf proof :type) unknown why))
          ;; we sign none for a debt the ledger's stop excuses (DEP-23 §4); what others signed stands
          (let ((excuse (and ok (not unknown-ok) (not standing) (no-grounds-now node proof))))
            (when excuse (fail "a removal's ~(~a~) proof is no ground now: ~a" (getf proof :type) excuse)))
          ;; the next proof may show what was signed on top of what this one shows
          (when ok (keep-proof-evidence node rec proof)))))))

;;; An equivocation: the cosignatures decide (DEP-06 §Acting on a proof).  The operator signed two
;;; updates at one sequence.  A version counts when it was BUILT ON: it is cosigned to the ledger's
;;; requirement and conforms, and so does an update that follows it.  A member cosigns an update
;;; only onto the tip of its own copy, and its copy holds one update at a sequence, so a version
;;; that was built on is one a majority of the members took.  (Cosignatures on the version itself
;;; do not say that: a member signs every draft that chains onto its tip, and the operator may ask
;;; for two.)  Exactly one version built on: its branch stands, as far as it is cosigned and
;;; conforms.  None, or two: the ledger continues from the update before the fault, and with two,
;;; whoever cosigned on top of both is convicted with the operator.

(defun proof-order (proof)
  "Where PROOF is read among a removal's: an equivocation after everything else, lowest sequence first."
  (if (eq (getf proof :type) :equivocation) (1+ (or (ignore-errors (getf (getf proof :evidence) :sequence)) 0)) 0))

(defun proofs-in-order (proofs) (stable-sort (copy-list proofs) #'< :key #'proof-order))

(defun proof-updates (proof)
  "The two updates of an Equivocation PROOF, or NIL."
  (when (eq (getf proof :type) :equivocation)
    (ignore-errors (list (up:decode-update (hex->bytes (getf (getf proof :evidence) :update-a-hex)))
                         (up:decode-update (hex->bytes (getf (getf proof :evidence) :update-b-hex)))))))

(defun proof-under-p (under over)
  "UNDER and OVER are Equivocations, and an update of OVER extends an update of UNDER."
  (let ((us (proof-updates under)) (os (proof-updates over)))
    (and us os (not (eq under over))
         (some (lambda (o) (some (lambda (u) (equalp (up:update-prev-hash o) (up:chain-hash u))) us)) os))))

(defparameter *beside-limit* 512 "Updates kept beside one ledger (KEEP-EVIDENCE, KEEP-BESIDE): the newest.")

(defun keep-evidence (node rec updates)
  "UPDATES, signed for REC's ledger and no part of our copy of it: kept beside it, as evidence."
  (let ((id (record-id-hex rec)))
    ;; a parity copy is the update it copies: each in the forms our record seats its keys in
    (dolist (u (mapcar (lambda (u) (restored-in node id u)) updates))
      (unless (or (find (up:chain-hash u) (gethash id (node-beside node)) :key #'up:chain-hash :test #'equalp)
                  (let ((ours (ignore-errors (record-update-at rec (up:update-seq u)))))
                    (and ours (equalp (up:chain-hash ours) (up:chain-hash u))))
                  (member (ignore-errors (op:update-type u)) '(:quorum-removal :operator-seat))
                  (not (ignore-errors (up:authentic-p u))))
        (push u (gethash id (node-beside node)))))
    (let ((held (gethash id (node-beside node))))
      (when (> (length held) *beside-limit*) (setf (gethash id (node-beside node)) (subseq held 0 *beside-limit*))))))

(defvar *unbound-proofs* (make-hash-table :test #'equal :synchronized t)
  "SEAT-TABLE-KEY -> the Equivocations that did not verify on our copy as it stood: an update of theirs
   may follow one that another proof, not here yet, shows.  The newest few.")

(defun park-unbound-proof (node rec proof)
  "PROOF, an Equivocation, did not verify.  Keep it until another does (RETRY-UNBOUND-PROOFS)."
  (when (and fr:*cosignatures-decide* (eq (getf proof :type) :equivocation) (not (record-fork-p rec)))
    (sb-ext:with-locked-hash-table (*unbound-proofs*)
      (let ((held (remove proof (gethash (seat-table-key node rec) *unbound-proofs*) :test #'equalp)))
        (setf (gethash (seat-table-key node rec) *unbound-proofs*) (subseq (cons proof held) 0 (min 16 (1+ (length held)))))))))

(defun retry-unbound-proofs (node rec)
  (let ((held (sb-ext:with-locked-hash-table (*unbound-proofs*)
                (prog1 (gethash (seat-table-key node rec) *unbound-proofs*) (remhash (seat-table-key node rec) *unbound-proofs*)))))
    (dolist (proof (proofs-in-order held))
      (handler-case (dispatch-fraud node proof)
        (error (c) (log! node "a kept ~(~a~) proof not judged: ~a" (getf proof :type) c))))))

(defun keep-proof-evidence (node rec proof)
  "PROOF is verified: what an Equivocation shows the operator signed is evidence for the next,
   and for one that came before it and could not be read."
  (when (and fr:*cosignatures-decide* (eq (getf proof :type) :equivocation) (not (record-fork-p rec)))
    (keep-evidence node rec (proof-updates proof))
    (retry-unbound-proofs node rec)))

(defun bound-beside (node rec)
  "What we hold beside REC that follows, link by link, an update of REC's own chain."
  (let ((own (record-by-hash (ensure-indexed rec))) (extra (make-hash-table :test #'equalp)) (out '()))
    (dolist (u (sort (copy-list (gethash (record-id-hex rec) (node-beside node))) #'< :key #'up:update-seq) (nreverse out))
      (let ((at (or (gethash (up:update-prev-hash u) own) (gethash (up:update-prev-hash u) extra))))
        (when (eql at (1- (up:update-seq u)))
          (setf (gethash (up:chain-hash u) extra) (up:update-seq u))
          (push u out))))))

(defun proof-history-args (node rec proof)
  "The :HISTORY, :PREFIX-LEDGER-FN and :BESIDE that PROOF, against REC's ledger, is verified with.
   An Equivocation above a fork is read along the branch its updates extend: our chain below the
   fork, then what we hold beside it.  So is any proof, while a branch is set aside (*SET-ASIDE*): its
   evidence may lie there."
  (let ((history (reverse (record-history rec))) (fn (prefix-ledger-fn rec)))
    (if (and fr:*cosignatures-decide* (not (record-fork-p rec))
             (or (eq (getf proof :type) :equivocation) (set-aside-entry node rec))
             (gethash (record-id-hex rec) (node-beside node)))
        (let* ((beside (bound-beside node rec))
               (path (some (lambda (u)                        ; the off-chain ancestors of one side, oldest first
                             (let ((acc '()))
                               (loop for p = (find (up:update-prev-hash u) beside :key #'up:chain-hash :test #'equalp)
                                     while p do (push p acc) (setf u p))
                               acc))
                           (if (eq (getf proof :type) :equivocation) (proof-updates proof) (set-aside-ends node rec proof beside)))))
          (if (null path)
              (list :history history :prefix-ledger-fn fn :beside beside)
              (let ((d (up:update-seq (first path))))         ; the first sequence off our chain
                (list :history (append (remove-if (lambda (u) (>= (up:update-seq u) d)) history) path)
                      :prefix-ledger-fn
                      (if (eq (getf proof :type) :equivocation)
                          ;; nothing beside the chain seats an operator: who operates is read at the fork
                          (lambda (prefix) (funcall fn (subseq prefix 0 (min d (length prefix)))))
                          (lambda (prefix)
                            (let ((l (funcall fn (subseq prefix 0 (min d (length prefix))))))
                              (when (> (length prefix) d)
                                (setf l (lg:copy-ledger l))
                                (dolist (u (nthcdr d prefix)) (lg:apply-update l u)))
                              l)))
                      :beside (append beside (remove-if (lambda (u) (< (up:update-seq u) d)) history))))))
        (list :history history :prefix-ledger-fn fn))))

(defun set-aside-ends (node rec proof beside)
  "What ends the branch set aside that PROOF, no Equivocation, is read along, as PROOF-HISTORY-ARGS follows
   it back: the faulty update it carries, or else an update after the newest of BESIDE that follows the
   record set aside."
  (let* ((e (set-aside-entry node rec)) (hash (second e)) (end nil))
    (or (and (eq (getf proof :type) :non-conforming-update)
             (ignore-errors (list (up:decode-update (hex->bytes (getf (getf proof :evidence) :fault-update-hex))))))
        (progn
          (loop for u = (find hash beside :key (if end #'up:update-prev-hash #'up:chain-hash) :test #'equalp)
                while u do (setf end u hash (up:chain-hash u)))
          (and end (list (up:make-signed-update :operator-id (up:update-operator-id end) :ledger-id (up:update-ledger-id end)
                                                :seq (1+ (up:update-seq end)) :prev-hash hash :message (octets))))))))

(defun update-stands-on (ledger before u)
  "U is the next update of LEDGER (a scratch copy, as it stood after BEFORE) by its operator:
   cosigned to its requirement, conforming.  LEDGER then holds it.  NIL otherwise."
  (handler-case
      (let ((o (op:update-op u)))
        (and (same-party-p (up:update-operator-id u) (lg:ledger-operator-key ledger))
             (= (up:update-seq u) (1+ (lg:ledger-sequence ledger)))
             (equalp (up:update-prev-hash u) (up:chain-hash before))
             (up:authentic-p u)
             (multiple-value-bind (required signers allowed) (lg:cosign-requirement ledger o (up:update-block-height u))
               (and allowed (plusp required)
                    (values (up:verify-cosignatures u :quorum (mapcar #'lg:member-pubkey signers) :threshold required))))
             (null (up:header-violation before u (lg:signed-header-applies-p ledger u)))
             (null (cf:violation ledger o (up:update-block-height u)))
             (progn (lg:apply-update ledger u) t)))
    (error () nil)))

(defun versions-at (node rec seq before)
  "Every update we hold at SEQ that follows BEFORE: our copy's and what is beside it."
  (let ((out '()) (ours (and (<= seq (lg:ledger-sequence (record-ledger rec))) (record-update-at rec seq))))
    (dolist (u (append (and ours (list ours)) (gethash (record-id-hex rec) (node-beside node))) (nreverse out))
      (when (and (= (up:update-seq u) seq) (equalp (up:update-prev-hash u) (up:chain-hash before))
                 (not (find (up:chain-hash u) out :key #'up:chain-hash :test #'equalp)))
        (push u out)))))

(defun standing-chain (node rec from)
  "What stands of REC's ledger from sequence FROM on, by all we hold (DEP-06 §Acting on a proof):
   (values chain double).  CHAIN, oldest first: each update cosigned and conforming on the one
   before; where the operator signed two, the one that was built on, if exactly one was.  DOUBLE,
   when the chain ends at two that were: ((version . updates that follow it) ...)."
  (let ((before (record-update-at rec (1- from))) (ledger (ledger-at rec (1- from))) (chain '()))
    (loop
      (let* ((seq (1+ (lg:ledger-sequence ledger)))
             (versions (versions-at node rec seq before))
             (standing (loop for v in versions for l = (lg:copy-ledger ledger)
                             when (update-stands-on l before v) collect (cons v l)))
             (two (cdr (remove-duplicates versions :key #'up:operator-digest :test #'equalp))))
        (flet ((take (vl) (push (car vl) chain) (setf before (car vl) ledger (cdr vl))))
          (cond ((null standing) (return (values (nreverse chain) nil)))
                ((not two) (take (first standing)))
                (t (let ((built (loop for (v . l) in standing
                                      for kids = (loop for c in (versions-at node rec (1+ seq) v)
                                                       when (update-stands-on (lg:copy-ledger l) v c) collect c)
                                      when kids collect (list* v l kids))))
                     (if (and built (null (cdr built)))
                         (take (cons (first (first built)) (second (first built))))
                         (return (values (nreverse chain)
                                         (and (cdr built) (mapcar (lambda (b) (cons (first b) (cddr b))) built)))))))))))))

(defun record-floor (node rec &optional removal)
  "The sequence nothing steps REC back below: the record that made its vault, or seated its operator.  A
   record whose move was never sent made none (UNSENT-FROM, REMOVAL as there)."
  (let* ((unsent (unsent-from node rec removal)) (seat (record-latest rec :operator-seat))
         (vault (if unsent (latest-vault-record rec :below unsent) (latest-vault-record rec))))
    (max (if vault (up:update-seq vault) 0) (if seat (up:update-seq seat) 0))))

(defun operator-equivocations (node rec)
  "The Equivocations we hold against REC's sitting operator, above REC's floor."
  (let ((entry (gethash (record-id-hex rec) (node-pending-removals node))) (floor (record-floor node rec)))
    (loop for s in (getf entry :proofs)
          for p = (ignore-errors (fr:json->proof (w:parse-json s)))
          when (and p (eq (getf p :type) :equivocation) (proof-accuses-operator-p p (record-ledger rec))
                    (integerp (getf (getf p :evidence) :sequence)) (> (getf (getf p :evidence) :sequence) floor))
            collect p)))

(defun fetch-evidence (node rec from to)
  "What the relays hold of REC's ledger at FROM..TO that our copy does not: kept beside it.  True
   when the read was whole (or none is ours to make): a read cut short or failed sets *CUT-READ*
   (RELAY-READ), and what it did give is kept all the same, for it can only add."
  (or (lagging-p node (record-id-hex rec)) (relay-blind-p node (record-id-hex rec)) (> from to)
      (let* ((cut nil)
             (updates (let ((*cut-read* nil))
                        (prog1 (handler-case (ledger-updates-from-relays node (record-id-hex rec) :from from :to to)
                                 (error () (setf *cut-read* t) '()))
                          (setf cut *cut-read*)))))
        (keep-evidence node rec updates)
        (when cut (setf *cut-read* t))
        (not cut))))

(defvar *unsettled* (make-hash-table :test #'equal :synchronized t)
  "SEAT-TABLE-KEY of the ledgers whose equivocation we could not settle: the relays were not read
   whole, so which version was built on is not known.  No removal is recorded or signed on one
   (DRIVE-REMOVAL settles it again each pass).")

(defun unsettled-p (node rec) (values (gethash (seat-table-key node rec) *unsettled*)))

(defun pair-proof (rec operator a b)
  "The Equivocation of A and B, in one order whoever builds it."
  (let ((ha (bytes->hex (up:encode-update a))) (hb (bytes->hex (up:encode-update b))))
    (when (string> ha hb) (rotatef a b))
    (fr:make-equivocation-proof operator (hex->bytes (record-id-hex rec)) a b)))

(defvar *doubles-published* (make-hash-table :test #'equal :synchronized t)
  "SEAT-TABLE-KEY:fault (FR:SAME-FAULT-KEY) of the proofs NOTE-DOUBLE-SIGNERS has published.")

(defun note-double-signers (node rec double)
  "DOUBLE (STANDING-CHAIN): the operator signed two versions at one sequence and both were built
   on.  The proof of the two that follow them convicts whoever cosigned both: kept with our
   grounds, and published."
  (let ((id (record-id-hex rec)) (operator (lg:ledger-operator-key (record-ledger rec))) (new '()) (all '()))
    (loop for (x . more) on double
          do (dolist (y more)
               (dolist (proof (list (pair-proof rec operator (cadr x) (cadr y)) (pair-proof rec operator (car x) (car y))))
                 (let ((text (w:json (fr:proof->json proof))) (fault (fr:same-fault-key proof)))
                   (push proof all)
                   (sb-ext:with-locked-hash-table ((node-pending-removals node))
                     (let ((e (gethash id (node-pending-removals node))))
                       (when (and e (notany (lambda (s) (equalp fault (ignore-errors (fr:same-fault-key (fr:json->proof (w:parse-json s))))))
                                            (getf e :proofs)))
                         (push text (getf e :proofs))
                         (setf (gethash id (node-pending-removals node)) e)
                         (push proof new))))))))
    ;; What follows the two versions first: a key that cannot read it yet keeps it, and judges
    ;; both when the proof of the versions arrives.  The other way round it could act on half.
    (dolist (proof (reverse new))
      (log! node "ledger ~a: two versions at seq ~a were both built on; its proof kept and published"
            (subseq id 0 8) (getf (getf proof :evidence) :sequence))
      (ignore-errors (note-disclosure node proof)))
    ;; published once each, whether or not we held it already: every key must be able to read both
    (dolist (proof (reverse all))
      (let ((key (concatenate 'string (seat-table-key node rec) ":" (bytes->hex (fr:same-fault-key proof)))))
        (unless (sb-ext:with-locked-hash-table (*doubles-published*)
                  (prog1 (gethash key *doubles-published*) (setf (gethash key *doubles-published*) t)))
          (ignore-errors (broadcast-fraud node proof)))))))

(defun settle-equivocation (node rec)
  "We hold an Equivocation against REC's operator.  Bring our copy to what stands by all we hold:
   back to the last update that does, and onto the branch that was built on.  A copy already on
   that branch takes nothing more the operator signed (§4), but for the updates up to the one a
   removal we are asked to sign extends."
  (unless (or (record-owned-p rec) (record-fork-p rec))
    (let ((proofs (operator-equivocations node rec)))
      (unless proofs (remhash (seat-table-key node rec) *unsettled*))    ; the operator is gone, or the proofs are
      (when proofs
        (handler-case
            (let* ((tip (lg:ledger-sequence (record-ledger rec)))
                   (n (reduce #'min proofs :key (lambda (p) (getf (getf p :evidence) :sequence))))
                   (from (max (1+ (record-floor node rec)) (min n (1+ tip)))))
              (dolist (p proofs) (keep-evidence node rec (proof-updates p)))
              ;; what was built on is read off the relays: of half a read, a version that stands
              ;; looks like one nobody took, and stepping back would erase it.  No verdict yet.
              (unless (fetch-evidence node rec from (+ (max tip n) *standing-reach*))
                (setf (gethash (seat-table-key node rec) *unsettled*) t)
                (log! node "ledger ~a: the operator signed twice at seq ~a, and the relays could not be read whole: what stands is not settled yet"
                      (subseq (record-id-hex rec) 0 8) n)
                (return-from settle-equivocation nil))
              (remhash (seat-table-key node rec) *unsettled*)
              (multiple-value-bind (chain double) (standing-chain node rec from)
                ;; a record set aside is not taken back for having been built on
                (setf chain (ldiff chain (member-if (lambda (u) (set-aside-p node rec u)) chain)))
                (let* ((end (if chain (up:update-seq (car (last chain))) (1- from)))
                       ;; the first sequence at which our copy is not what stands
                       (d (or (loop for u in chain
                                    for ours = (and (<= (up:update-seq u) tip) (record-update-at rec (up:update-seq u)))
                                    unless (and ours (equalp (up:chain-hash ours) (up:chain-hash u))) return (up:update-seq u))
                              (1+ end))))
                  (when (< (1- d) tip) (step-record-back node rec (1- d)))
                  (let ((reach (cond ((or (<= d tip) (< tip n)) end)          ; we were off the branch, or short of the fault
                                     ((and *removal-anchor*
                                           (find (cdr *removal-anchor*) chain :key #'up:chain-hash :test #'equalp))
                                      (car *removal-anchor*))
                                     (t tip))))
                    (dolist (u chain)
                      (when (and (<= (up:update-seq u) reach) (= (up:update-seq u) (1+ (lg:ledger-sequence (record-ledger rec)))))
                        (accept-update node rec u))))
                  (unless (= (lg:ledger-sequence (record-ledger rec)) tip)
                    (log! node "ledger ~a: the operator signed twice at seq ~a; what stands ends at seq ~a (we held ~a)"
                          (subseq (record-id-hex rec) 0 8) n (lg:ledger-sequence (record-ledger rec)) tip))
                  (when double (note-double-signers node rec double)))))
          (error (c) (log! node "ledger ~a not settled on what stands: ~a" (subseq (record-id-hex rec) 0 8) c)))))))

(defun step-back (node rec proof)
  "PROOF is verified, and kept with our grounds.  End our replica at the last conforming update."
  (unless (and fr:*cosignatures-decide* (eq (getf proof :type) :equivocation) (proof-accuses-operator-p proof (record-ledger rec)))
    (step-back-to-conforming node rec proof))
  (when fr:*cosignatures-decide* (settle-equivocation node rec)))

(defun removal-stands-on (ledger removal)
  "REMOVAL, a QuorumRemoval (or an OperatorSeat, a vault key's record too), is valid on LEDGER (a scratch copy, as it stood after the update REMOVAL
   extends): recorded by a key of its vault, signed by its threshold, conforming.  LEDGER then holds it."
  (handler-case
      (let ((o (op:update-op removal)))
        (and (up:authentic-p removal)
             (equalp (up:update-prev-hash removal) (lg:ledger-chain-tip ledger))
             (member (up:update-operator-id removal) (lg:vault-keys ledger) :test #'same-party-p)
             (multiple-value-bind (required signers allowed) (lg:cosign-requirement ledger o (up:update-block-height removal))
               (and allowed (plusp required)
                    (values (up:verify-cosignatures removal :quorum (mapcar #'lg:member-pubkey signers) :threshold required))))
             (null (cf:violation ledger o (up:update-block-height removal)))
             (progn (lg:apply-update ledger removal) t)))
    (error () nil)))

(defun adopt-removal-anchor (node rec update)
  "UPDATE: a QuorumRemoval that extends an update we do not hold where it would be.  When what we
   hold beside our copy and what the relays hold lead, cosigned and conforming link by link, from
   an update of ours (never below the floor) to the one it extends, and the removal is valid
   there (recorded by a key of that vault, signed by its threshold): our copy takes that branch,
   and the caller the removal.  Returns true when it did."
  (handler-case
      (let* ((z (1- (up:update-seq update))) (floor (record-floor node rec update)))
        (when (> z floor)
          (fetch-evidence node rec (1+ floor) z)
          (let* ((beside (gethash (record-id-hex rec) (node-beside node))) (own (record-by-hash (ensure-indexed rec)))
                 (path '()) (hash (up:update-prev-hash update)) (root nil))
            (loop (let ((at (gethash hash own)))
                    (when at (setf root at) (return))
                    (let ((p (find hash beside :key #'up:chain-hash :test #'equalp)))
                      (unless p (return))
                      (push p path) (setf hash (up:update-prev-hash p)))))
            (when (and root path (>= root floor) (= (up:update-seq (first path)) (1+ root)))
              (let ((ledger (ledger-at rec root)) (before (record-update-at rec root)))
                (when (and (every (lambda (u) (prog1 (update-stands-on ledger before u) (setf before u))) path)
                           (removal-stands-on ledger update))
                  (log! node "ledger ~a: a removal stands at seq ~a on a branch we did not hold past seq ~a: taking it"
                        (subseq (record-id-hex rec) 0 8) (up:update-seq update) root)
                  (when (< root (lg:ledger-sequence (record-ledger rec))) (step-record-back node rec root))
                  (dolist (u path) (accept-update node rec u))
                  t))))))
    (error (c) (log! node "ledger ~a: the branch a removal extends not taken: ~a" (subseq (record-id-hex rec) 0 8) c) nil)))

;;; A removal extends the ledger's last conforming update (§5).  A replica that holds a verified
;;; proof of a faulty update by the operator therefore ends at the update before the fault: what the
;;; operator signed from the fault on is no part of the ledger, whichever branch a replica took.

(defun rewind-record (node rec seq)
  "Step REC, a base record, back to its update at SEQ: later updates leave its history and
   indexes, and its ledger is as it stood after SEQ.  Returns the updates dropped, oldest first."
  (with-replica-writer (rec)
    (let ((tip (lg:ledger-sequence (record-ledger rec))) (dropped '()))
      (when (< seq tip)
        (when (or (record-fork-base rec) (record-fork-p rec)) (fail "only a base record steps back"))
        (ensure-indexed rec)
        (unless (and (record-hot rec) (<= (up:update-seq (car (last (record-hot rec)))) (1+ seq)))
          (fail "ledger ~a: update ~a is older than what we hold in memory" (subseq (record-id-hex rec) 0 8) seq))
        (let ((ledger (ledger-at rec seq)))
          (loop while (and (record-hot rec) (> (up:update-seq (car (record-hot rec))) seq))
                do (let ((u (pop (record-hot rec))))
                     (push u dropped)
                     (decf (record-count rec))
                     (setf (gethash (op:update-type u) (record-index rec))
                           (remove u (gethash (op:update-type u) (record-index rec)) :test #'eq))
                     (remhash (up:update-seq u) (record-by-seq rec))
                     (remhash (up:chain-hash u) (record-by-hash rec))))
          (setf (record-ledger rec) ledger
                (record-checkpoints rec) (remove-if (lambda (c) (> (car c) seq)) (record-checkpoints rec))
                (record-rung-cache rec) (remove-if (lambda (c) (> (car c) seq)) (record-rung-cache rec))
                (record-ckpt-repair rec) nil)
          (when (> (record-ckpt-persisted rec) seq) (setf (record-ckpt-persisted rec) -1))
          (dolist (s (remove-if-not (lambda (s) (> s seq)) (record-ladder rec)))
            (setf (record-ladder rec) (remove s (record-ladder rec)))
            (ignore-errors (delete-file (rung-path rec s))))
          (save-record node rec)                      ; the file holds more than the record: rewritten whole
          (log! node "ledger ~a stepped back from seq ~a to ~a: ~a update(s) past the last conforming one dropped"
                (subseq (record-id-hex rec) 0 8) tip seq (length dropped))))
      dropped)))

;;; What an accused operator signed past its last conforming update is not the ledger's (§5), but
;;; it is evidence: a co-key that cosigned it after it was shown the proof is derelict (DEP-06), and
;;; the proof of that cites one of these.  Kept beside the replica, in memory.
(defun keep-beside (node rec updates)
  "UPDATES (oldest first), signed by REC's operator and not part of REC: kept as evidence."
  (let ((id (record-id-hex rec)) (key (lg:ledger-operator-key (record-ledger rec))))
    (dolist (u updates)
      (when (and (same-party-p (up:update-operator-id u) key) (up:verify-operator-signature u)
                 (not (find (up:chain-hash u) (gethash id (node-beside node)) :key #'up:chain-hash :test #'equalp)))
        (push u (gethash id (node-beside node)))))
    (let ((held (gethash id (node-beside node))))
      (when (> (length held) *beside-limit*) (setf (gethash id (node-beside node)) (subseq held 0 *beside-limit*))))))

(defun defrauded-updates (node rec)
  "REC's history and what its accused operator signed beside it, newest first."
  (append (gethash (record-id-hex rec) (node-beside node)) (record-history rec)))

(defun conforming-seq (node rec proof)
  "The sequence of REC's last conforming update by PROOF (DEP-06 \"What a removal extends\"): the
   update before a fault of the operator's on this ledger, never below RECORD-FLOOR; the tip for
   anything else."
  (let* ((ledger (record-ledger rec)) (tip (lg:ledger-sequence ledger)))
    (if (proof-accuses-operator-p proof ledger)
        (progn
          (max (min tip (let ((ev (getf proof :evidence)))
                          (case (getf proof :type)
                            (:equivocation (1- (getf ev :sequence)))
                            ;; a faulty update our copy never took (signed onto an old update, or
                            ;; over a gap: provable with no cosignature) is no part of it to undo
                            (:non-conforming-update
                             (if (and fr:*cosignatures-decide*
                                      (let ((ours (and (<= (getf ev :fault-sequence) tip) (record-update-at rec (getf ev :fault-sequence))))
                                            (fault (ignore-errors (up:decode-update (hex->bytes (getf ev :fault-update-hex))))))
                                        (not (and ours fault (equalp (up:operator-digest ours) (up:operator-digest fault))))))
                                 tip
                                 (1- (getf ev :fault-sequence))))
                            (t tip))))
               (record-floor node rec)))
        tip)))

(defun step-back-to-conforming (node rec proof)
  "PROOF is verified.  If it shows a fault of the operator's below REC's tip, step our replica back."
  (unless (or (record-owned-p rec) (record-fork-p rec))
    (let ((seq (conforming-seq node rec proof)))
      (when (< seq (lg:ledger-sequence (record-ledger rec)))
        (handler-case (step-record-back node rec seq)
          (error (c) (log! node "ledger ~a not stepped back to ~a: ~a" (subseq (record-id-hex rec) 0 8) seq c)))))))

(defun hear-removal-proofs (node rec o)
  "A QuorumRemoval O, recorded by another key, that does not extend our tip: judge the proofs it
   carries as any proof we receive.  Those that verify become our grounds, and step our replica
   back to the update the removal extends."
  (declare (ignorable rec))
  ;; ADVERSARY :ignore-fraud — a key that drops every proof drops these too (see HANDLE-FRAUD)
  (let ((text (op:field o :removal-proofs)) (*hearing-removal* t))
    (when (and text (not (getf (node-adversary node) :ignore-fraud)))
      (dolist (proof (proofs-in-order (ignore-errors (removal-proofs-of text))))
        (handler-case (dispatch-fraud node proof)
          (error (c) (log! node "a removal's ~(~a~) proof not judged: ~a" (getf proof :type) c)))))))

(defun inactivity-reason-p (reason)
  (and (stringp reason) (string= (substitute #\_ #\- reason) "operator_inactive")))

(defun note-removal-grounds (node rec &key reason proof)
  "We hold verified grounds against REC's operator or a key of its vault (every caller of
   ENTER-DISPUTE has judged them): keep them and, when it is our turn, record the removal."
  (let ((id (record-id-hex rec)))
    (when proof (keep-proof-evidence node rec proof))
    (cond ((not (member (node-pubkey node) (lg:vault-keys (record-ledger rec)) :test #'same-party-p)) nil)
          ((and (null proof) (not (expiry-reason-p reason)) (not (inactivity-reason-p reason)))
           (note-dispute node id "grounds (~a) with no proof to carry: no removal" reason))
          (t
           (sb-ext:with-locked-hash-table ((node-pending-removals node))
             (let ((e (or (gethash id (node-pending-removals node)) (list :since (height node) :proofs '() :expired nil))))
               (cond ((and proof (not (eq (getf proof :type) :quorum-expired)))
                      ;; one proof for a fault: a second form of it (the accused's other parity) adds none
                      (let ((fault (fr:same-fault-key proof)))
                        (unless (find fault (getf e :proofs) :test #'equalp
                                      :key (lambda (s) (ignore-errors (fr:same-fault-key (fr:json->proof (w:parse-json s))))))
                          (push (w:json (fr:proof->json proof)) (getf e :proofs)))))
                     ((inactivity-reason-p reason) (setf (getf e :inactive) t))
                     (t (setf (getf e :expired) t)))
               (setf (gethash id (node-pending-removals node)) e)))
           ;; §5: a removal extends the last conforming update, so our replica ends there
           (when proof (step-back node rec proof))
           ;; §5 "Where a proof is entered": our DisputeEnter, on our own ledger
           (when (and proof (not (eq (getf proof :type) :quorum-expired))) (note-disclosure node proof))
           (unless *hearing-removal* (drive-removal node rec))))
    nil))

(defun pending-removal-terms (node rec entry)
  "What the grounds in ENTRY ask of REC's ledger as it stands: (values removed-keys vacate-reason
   proofs-text), all NIL when they ask nothing more (the removal is recorded, or the operator
   rotated the keys out)."
  (let* ((ledger (record-ledger rec))
         (seat (and (lg:ledger-operator-key ledger) (not (lg:ledger-vacant ledger)) (not (lg:ledger-seated ledger))))
         (proofs (loop for s in (getf entry :proofs)
                       for p = (ignore-errors (fr:json->proof (w:parse-json s)))
                       ;; DEP-23 §4: not one the ledger's stop excuses, for as long as it is stopped
                       when (and p (not (no-grounds-now node p))) collect (cons s p)))
         (vault (lg:vault-keys ledger))
         (removed (remove-if-not (lambda (k) (some (lambda (sp) (member (up:x-only k) (fr:proof-accused-keys (cdr sp)) :test #'equalp)) proofs))
                                 vault))
         ;; §5: a winner seated and not yet passed over (by the height a removal of ours would carry)
         (winner (let ((seated (lg:ledger-seated ledger)))
                   (and seated (not (lg:seat-lapse ledger (max (height node) (lg:ledger-last-height ledger))))
                        (getf seated :key))))
         (reason (cond ((and seat (some (lambda (sp) (proof-accuses-operator-p (cdr sp) ledger)) proofs)) 1)
                       ;; ...whose key a proof convicts is removed as the operator it is: reason 1,
                       ;; and the succession starts again
                       ((and winner (member winner removed :test #'same-party-p)) 1)
                       ((and seat (getf entry :expired) (lg:ledger-quorum-expiry ledger)
                             (>= (height node) (lg:ledger-quorum-expiry ledger)))
                        3)
                       ;; §5 check 3: still nothing above the last update's height, a period on
                       ((and seat (getf entry :inactive)
                             (>= (height node) (+ (last-signed-height node rec) (lg:inactivity-blocks (lg:ledger-active-ruleset ledger)))))
                        2)))
         ;; carry what convicts: every proof against a key removed, and (reason 1) against the operator
         (carried (remove-if-not (lambda (sp)
                                   (or (and (eql reason 1) (proof-accuses-operator-p (cdr sp) ledger))
                                       (intersection (mapcar #'up:x-only removed) (fr:proof-accused-keys (cdr sp)) :test #'equalp)))
                                 proofs))
         ;; ...and the fork under each: a proof of two updates that extend different updates is
         ;; read against the proof of those two
         (carried (sort (union carried (remove-if-not (lambda (sp) (some (lambda (c) (proof-under-p (cdr sp) (cdr c))) carried)) proofs))
                        #'< :key (lambda (sp) (proof-order (cdr sp))))))
    (values removed reason (and carried (format nil "[~{~a~^,~}]" (mapcar #'car carried))))))

(defun removal-turn (node rec removed)
  "Our place among the keys that may record a removal of REMOVED on REC's tip: 0 records now,
   each later place waits *REMOVAL-TURN-BLOCKS* more.  Every node orders the keys alike from the
   tip they share."
  (let* ((ledger (record-ledger rec)) (tip (lg:ledger-chain-tip ledger))
         (keys (remove-if (lambda (k) (member k removed :test #'same-party-p)) (lg:vault-keys ledger)))
         (order (sort (copy-list keys) #'bytes< :key (lambda (k) (sha256 (cat tip k))))))
    (position (node-pubkey node) order :test #'same-party-p)))

(defun holds-proof-against-operator-p (node rec)
  "We hold verified grounds that convict REC's sitting operator of fraud."
  (let ((entry (gethash (record-id-hex rec) (node-pending-removals node))))
    (and entry (eql (nth-value 1 (pending-removal-terms node rec entry)) 1))))

(defun drive-removal (node rec)
  "Record the removal REC's pending grounds ask for, if it is ours to record now.  Returns the
   update, or NIL.  The turn is taken under the ledger's ENTER-LOCK: NOTE-REMOVAL-GROUNDS keeps
   the grounds and then steps the replica back under it, and the watch drives from a thread of
   its own.  A pass that fell between the two took its place from the tip about to be dropped,
   an order no other key computes (§5: every node orders the keys from the last conforming
   update), and built on that tip.  The removal is recorded on the tip the turn was taken on, or
   not at all."
  (let ((id (record-id-hex rec)) (on nil) (removed nil) (reason nil) (proofs nil))
    (own:with-owner-lock ((enter-lock node id))
      (let ((entry (gethash id (node-pending-removals node))))
        (when (and entry (not (record-fork-p rec)) (unsettled-p node rec))
          (settle-equivocation node rec)
          (when (unsettled-p node rec)
            (note-dispute node id "grounds for a removal, but the relays do not show what was built on the operator's two updates: not recording yet")
            (return-from drive-removal nil)))
        (when (and entry (not (record-fork-p rec)))
          (handler-case
              ;; §5: the removal goes against the vault on chain.  Where the newest records never took
              ;; effect, its terms, its turn and its vault are those of the ledger before them (STAND);
              ;; whether it is due is read on all we hold.
              ;; (but for the expiry, which is that of the vault on chain: it may come before the newest record's)
              (let* ((unsent (and (or (getf entry :expired) (nth-value 1 (pending-removal-terms node rec entry))) (unsent-from node rec)))
                     (stand (if unsent (pre-update-view rec unsent) rec)))
               (multiple-value-bind (out why carried) (pending-removal-terms node stand entry)
                ;; ADVERSARY :hold-removals — a vault key that records no removal (see HANDLE-COSIGN)
                (when (getf (node-adversary node) :hold-removals) (return-from drive-removal nil))
                (let ((turn (removal-turn node stand out))
                      (waited (- (height node) (getf entry :since)))
                      (ledger (record-ledger stand)) (refusal nil))
                  (cond ((and (null why) unsent)
                         (note-dispute node id "grounds for a removal, but none is asked of the ledger as it stood before the move that was never sent: not recording"))
                        ((and (null out) (null why))
                         ;; what the ledger's stop excuses is kept: the stop may lift
                         (unless (some (lambda (s) (no-grounds-now node (fr:json->proof (w:parse-json s)))) (getf entry :proofs))
                           (remhash id (node-pending-removals node))))
                        ((null turn) (remhash id (node-pending-removals node)))   ; we are convicted, or left the vault
                        ;; §5 check 2: the operator acts first on a key of its vault
                        ((and (null why) (lg:ledger-operator-key ledger) (not (lg:ledger-vacant ledger))
                              ;; §7: a seated winner that was passed over left the ledger vacant
                              (not (passed-over-p node rec))
                              (< waited (lg:dispute-response-blocks (lg:ledger-active-ruleset ledger)))))
                        ((< waited (* turn *removal-turn-blocks*)))
                        ;; No move can be built from a vault that is gone (taken, DEP-23 Limits: "T
                        ;; colluding keys take the vault"), and no key would sign the record.
                        ((vault-gone-p node stand)
                         (note-dispute node id "grounds for a removal, but the vault is spent or unknown on our chain: no move can be built"))
                        ;; §5 check 3, DEP-19 §3: absence is said only of a replica the relays show whole
                        ((and (eql why 2) (not (eq (absence-currency node rec) :current)))
                         (note-dispute node id "the operator looks inactive, but the relays do not show our replica current: not judging"))
                        ((and unsent (setf refusal (passing-over-refusal node rec why unsent (height node))))
                         (note-dispute node id "grounds for a removal that passes over seq ~a, whose move was never sent: not recording: ~a" unsent refusal))
                        (t (note-dispute node id "recording a removal: ~a key(s)~@[, the operator for reason ~a~]" (length out) why)
                           (when unsent (step-record-back node rec (1- unsent)))
                           (setf on (lg:ledger-chain-tip (record-ledger rec)) removed out reason why proofs carried))))))
            (error (c) (log! node "removal on ~a not recorded: ~a" (subseq id 0 8) c))))))
    ;; outside the lock: the record waits for the other keys' signatures, and theirs for ours
    (when on
      (handler-case (values (record-removal node rec :removed removed :reason reason :proofs proofs :on on))
        (error (c) (log! node "removal on ~a not recorded: ~a" (subseq id 0 8) c) nil)))))

(defun vault-gone-p (node rec)
  "Our chain view says the vault REC's ledger names is not there to spend.  NIL with no chain view."
  (and (node-chain-fn node)
       (multiple-value-bind (cur txid vout) (ignore-errors (named-reserves node rec))
         (and cur txid (null (ignore-errors (funcall (node-chain-fn node) txid vout)))))))

;;; §5 reason 2, DEP-19 §§1-4: the operator recorded nothing for inactivity_blocks.  Absence is
;;; attested, not proven: each signer says its replica holds nothing above vacate_height, and says
;;; so only of a replica the relays show whole.  Time is the signed block_height of the ledger's
;;; last update against the height the removal is signed at; no clock is read.

(defun absence-currency (node rec)
  "Whether the relays show our replica REC whole: :CURRENT when they hold our tip and nothing
   signed by the ledger's operator or a key of its vault past it, :BEHIND when they hold such an
   update, :UNKNOWN otherwise (a read failed or did not finish, or they do not hold our tip).
   DEP-23 §10, DEP-04 \"A read that must be whole is by name\": each of those keys is asked for by
   its own name, and every one of those reads must finish; what anyone published under the ledger's
   tag is read as far as it comes, and can only show us behind.  What follows our copy on a record set
   aside (*SET-ASIDE*) shows nothing we lack, unless it was signed within the inactivity period."
  (handler-case
      (let* ((*cut-read* nil) (id (record-id-hex rec)) (ledger (record-ledger rec)) (ours (lg:ledger-sequence ledger)) (mine (tip rec))
             (signers (remove nil (cons (lg:ledger-operator-key ledger) (lg:vault-keys ledger))))
             (tags (list (cons "d" (list (subseq id 0 16)))
                         (cons "n" (loop for i from ours to (+ ours *currency-probe-window*) collect (princ-to-string i)))))
             (near '()) (whole t)
             (take (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                                 (when (and u (string= (bytes->hex (up:update-ledger-id u)) id)
                                            (member (up:update-operator-id u) signers :test #'same-party-p)
                                            (authentic-memo-p u))
                                   (push u near))))))
        (dolist (k (remove-duplicates (mapcar (lambda (k) (bytes->hex (up:x-only k))) signers) :test #'string=))
          (unless (read-by-name node id k w:+kind-update+ tags take) (setf whole nil)))
        (let ((*cut-read* nil))
          (dolist (u (ignore-errors (ledger-updates-from-relays node id :from ours :to (+ ours *currency-probe-window*))))
            (when (and (member (up:update-operator-id u) signers :test #'same-party-p) (up:verify-operator-signature u))
              (push u near))))
        ;; a read that did not finish is no answer (as merge9's REPLICA-CURRENCY, 0cd7eef)
        (cond ((let ((e (set-aside-entry node rec)) (aside '()))
                 (some (lambda (u)
                         (when (and e (or (equalp (up:chain-hash u) (second e)) (member (up:update-prev-hash u) aside :test #'equalp)))
                           (push (up:chain-hash u) aside))
                         (and (> (up:update-seq u) ours)
                              (not (and (member (up:chain-hash u) aside :test #'equalp)
                                        (<= (+ (up:update-block-height u) (lg:inactivity-blocks (lg:ledger-active-ruleset ledger))) (height node))))))
                       (sort (copy-list near) #'< :key #'up:update-seq)))
               :behind)
              ((and whole mine (find (up:content-hash mine) near :key #'up:content-hash :test #'equalp)) :current)
              (t :unknown)))
    (error () :unknown)))

(defun inactive-operator-p (node rec h)
  "REC is a one-vault ledger we hold a key of whose operator sits and has recorded nothing for
   inactivity_blocks at height H, by the signed height of the ledger's last update."
  (let ((l (record-ledger rec)))
    (and l (not (record-owned-p rec)) (not (record-fork-p rec)) (lg:one-vault-p l)
         (lg:ledger-operator-key l) (not (lg:ledger-vacant l)) (not (lg:ledger-seated l))
         (serves-p node rec)
         (>= h (+ (last-signed-height node rec) (lg:inactivity-blocks (lg:ledger-active-ruleset l)))))))

(defun note-inactive-operators (node)
  "The watch's step: every ledger we hold a vault key of whose operator has been silent for the
   inactivity period becomes grounds for a removal (reason 2), recorded in the turn order of any
   removal.  Returns the ledger ids."
  ;; ADVERSARY :ignore-fraud — a derelict key lets a silent operator lie too (DISPUTE-EXPIRED-QUORUMS)
  (unless (getf (node-adversary node) :ignore-fraud)
    (let ((h (height node)))
      (when (plusp h)
        (loop for rec in (held-records node)
              when (and (inactive-operator-p node rec h)
                        (not (getf (gethash (record-id-hex rec) (node-pending-removals node)) :inactive)))
                do (enter-dispute node rec (lg:ledger-sequence (record-ledger rec)) :reason "operator_inactive")
                and collect (record-id-hex rec))))))

(defun check-removal-absence (node rec o &optional height)
  "§5 check 3, a signer's part (DEP-19 §3): we say an operator is absent only when the relays show
   our replica whole, and, of a removal signed at HEIGHT, when no update of its operator's that we hold
   beside our copy falls within the period.  The heights on our copy are the fold's to check."
  (when (and height (eql (op:field o :vacate-reason) 2))
    (let* ((l (record-ledger rec)) (tip (lg:ledger-sequence l)) (from (- height (lg:inactivity-blocks (lg:ledger-active-ruleset l)))))
      (when (or (> (last-signed-height node rec) from)
                (some (lambda (u) (and (> (up:update-seq u) tip) (> (up:update-block-height u) from)
                                       (same-party-p (up:update-operator-id u) (lg:ledger-operator-key l))))
                      (gethash (record-id-hex rec) (node-beside node))))
        (fail "the operator of ~a signed an update within the inactivity period: we do not attest it absent" (subseq (record-id-hex rec) 0 8)))))
  (when (and (eql (op:field o :vacate-reason) 2) (not (eq (absence-currency node rec) :current)))
    (fail "the relays do not show our replica of ~a current: we do not attest its operator absent" (subseq (record-id-hex rec) 0 8)))
  t)

(defun drive-removals (node)
  "The watch's step: every pending removal whose turn has come, and every move of a removal we
   recorded that still lacks signatures."
  ;; first whose move the chain shows: what a removal extends follows from it
  (dolist (rec (held-records node))
    (handler-case (settle-by-chain node rec)
      (error (c) (log! node "ledger ~a not settled by the chain: ~a" (subseq (record-id-hex rec) 0 8) c)))
    (follow-succession node rec))
  (dolist (id (loop for k being the hash-keys of (node-pending-removals node) collect k))
    (let ((rec (find-record node id)))
      (if rec (drive-removal node rec) (remhash id (node-pending-removals node)))))
  (loop for rec in (held-records node)
        do (ignore-errors
            (when (and (not (record-fork-p rec)) (lg:one-vault-p (record-ledger rec)))
              (let ((u (latest-vault-record rec)))
                (when (and u (eq (%op-type u) :quorum-removal) (same-party-p (up:update-operator-id u) (node-pubkey node))
                           (let ((e (gethash (op:field (op:update-op u) :new-outpoint-txid) (node-inflight-rotations node))))
                             (not (and e (first (getf e :rungs)))))
                           ;; a confirmed move leaves the in-flight table, and its vault is spent
                           (not (move-confirmed-height node u)))
                  (sign-removal-move node rec u)))))))

(defun drive-seats (node)
  "The watch's step (§8.1, §8.4): take the seat of every ledger whose current round draws our key,
   vacant or left with a winner that was passed over; and give up a seat we were passed over in."
  (loop for rec in (held-records node)
        ;; a seat after the one we stepped back to may be recorded already
        do (when (follow-succession node rec) (ignore-errors (catch-up node rec)))
        do (let* ((l (record-ledger rec)) (seated (lg:ledger-seated l)))
             (when (and (not (record-fork-p rec)) (lg:one-vault-p l) (or (lg:ledger-vacant l) seated)
                        (member (node-pubkey node) (lg:vault-keys l) :test #'same-party-p))
               (handler-case
                   (progn
                     (lost-seat-p node rec)
                     (multiple-value-bind (round deciding winner) (succession-round node rec)
                       (declare (ignore round))
                       (when (and winner (same-party-p winner (node-pubkey node))
                                  ;; not the seat we hold already
                                  (not (and seated (same-party-p (getf seated :key) winner) (eql (getf seated :height) deciding))))
                         (take-seat node rec))))
                 (error (c) (log! node "seat of ~a not taken: ~a" (subseq (record-id-hex rec) 0 8) c)))))))

;;; §8.5: the first rotation.  Which keys to stage is the operator's to decide (ADD-MEMBER), and so
;;; is the collateral it brings; with both given, the watch records the rotation when it can.

(defun set-seat-splice (node rec txid vout &key collateral-msats)
  "Name the outpoint (ours, confirmed: DEP-20 §4) that brings REC's collateral at our first rotation
   of it; COLLATERAL-MSATS of its value goes to collateral and the rest to reserves (default: all)."
  (setf (gethash (seat-table-key node rec) *seat-splices*) (list txid vout collateral-msats))
  (save-onevault node))

(defun first-rotation-due-p (node rec)
  "§8.5: we hold REC's seat, have staged a full quorum without our key, and every key of it new to
   the vault has had its notice (§4) by the cutoff a rotation recorded now would name."
  (let* ((l (record-ledger rec)) (seated (lg:ledger-seated l)) (vault (lg:vault-keys l)))
    (and (record-owned-p rec) seated (same-party-p (getf seated :key) (node-pubkey node))
         (full-staging-p l (node-pubkey node))
         (every (lambda (m) (or (member (lg:member-pubkey m) vault :test #'same-party-p)
                                (and (lg:member-added-height m)
                                     (<= (+ (lg:member-added-height m) (chain:key-notice-blocks (node-chain node))) (height node)))))
                (lg:ledger-next-quorum-members l)))))

(defun drive-first-rotations (node)
  "The watch's step (§8.5): rotate every ledger whose seat we hold once FIRST-ROTATION-DUE-P, with
   the splice-in named for it.  Without one named, nothing: the collateral is ours to choose."
  (loop for rec in (held-records node)
        do (let ((sp (gethash (seat-table-key node rec) *seat-splices*)))
             (when (and sp (not (record-fork-p rec)))
               (handler-case
                   (cond ((lost-seat-p node rec))
                         ((not (lg:ledger-seated (record-ledger rec)))
                          (remhash (seat-table-key node rec) *seat-splices*)
                          (save-onevault node))
                         ((first-rotation-due-p node rec)
                          (rotate-vault node rec :splice (list (first sp) (second sp)))
                          (begin-quorum node rec :splice-collateral-msats (third sp))))
                 (error (c) (log! node "first rotation of ~a not recorded: ~a" (subseq (record-id-hex rec) 0 8) c)))))))

;;; ---------------------------------------------------------------------------
;;; §5 "Where a proof is entered", and DEP-06 DisputeDereliction (§10).  A key that holds verified
;;; grounds with a proof records a DisputeEnter carrying it on its own declared ledger, once per
;;; proof.  Every cosignature it gives from then on cites that ledger at or past the record, so
;;; whoever signs over one has been shown the proof: a node takes a cosignature only when it holds
;;; what it cites (COSIGNATURE-RESOLVES-P), and judges the proofs it finds recorded up to there as
;;; it would a broadcast (HEAR-DISCLOSURES).  The discloser watches the co-keys its cosignatures
;;; reached: one that then cosigned the accused operator again and stayed active past its window
;;; with no DisputeEnter of its own is reported (REPORT-DERELICTS).  The reach is one hop.

(defun proof-text (proof)
  "The broadcast text a DisputeEnter carries for PROOF (DEP-02 TLV 345): the one we received, when
   it is this proof's."
  (let* ((got *received-broadcast*)
         (same (and (stringp got)
                    (ignore-errors (equalp (fr:proof-hash (fr:json->broadcast (w:parse-json got))) (fr:proof-hash proof))))))
    (if same got (w:json (fr:broadcast->json proof)))))

(defun own-disclosure (node own fault)
  "Our DisputeEnter on OWN that carries a proof of FAULT (FR:SAME-FAULT-KEY) in whichever form, or NIL."
  (find-if (lambda (u) (and (same-party-p (up:update-operator-id u) (node-pubkey node))
                            (let ((p (fr:disclosed-proof u))) (and p (equalp (fr:same-fault-key p) fault)))))
           (record-updates-of own :dispute-enter)))

(defun proof-last-valid-sequence (node proof)
  "The last sequence of the accused ledger PROOF leaves standing, as far as its evidence says."
  (let ((ev (getf proof :evidence)))
    (max 0 (or (case (getf proof :type)
                 (:equivocation (and (integerp (getf ev :sequence)) (1- (getf ev :sequence))))
                 (:non-conforming-update (and (integerp (getf ev :fault-sequence)) (1- (getf ev :fault-sequence)))))
               (replica-tip node (getf proof :ledger-id))
               0))))

(defun note-disclosure (node proof)
  "We hold verified grounds with PROOF: it is owed a DisputeEnter of our own ledger (§5).  Never
   for a proof that accuses us."
  (unless (ignore-errors (equalp (hex->bytes (getf proof :accused)) (node-pubkey node)))
    ;; one fault, one entry, in whichever forms its proof comes (DEP-06)
    (let ((entry (list (fr:proof-hash proof) (proof-text proof) (getf proof :type) (proof-last-valid-sequence node proof)
                       (fr:same-fault-key proof))))
      (bt:with-lock-held ((node-disclosure-lock node))
        (pushnew entry (node-pending-disclosures node) :key #'fifth :test #'equalp)))
    (record-disclosures node)))

(defun record-disclosures (node)
  "Record a DisputeEnter on our own ledger for every proof noted and not yet there, once per
   proof.  Not from under that ledger's own append (a cosign round of ours showed us the proof):
   the append's end, a cosign request and the watch come back here.  Returns what was recorded."
  (let ((own (own-ledger node)) (done '()) (kept '()))
    (when (and own (record-owned-p own) (not (record-fork-p own)) (node-pending-disclosures node)
               (not (own:owner-lock-held-p (append-key own))))
      (own:with-owner-lock ((list :disclosures (bytes->hex (node-pubkey node))) :busy nil)
        (loop
          (let ((entry (bt:with-lock-held ((node-disclosure-lock node)) (pop (node-pending-disclosures node)))))
            (unless entry (return))
            (destructuring-bind (hash text type last-valid fault) entry
              (handler-case
                  (unless (or (own-disclosure node own fault)
                              ;; no ground of ours while the accused's ledger is stopped (DEP-23 §4): kept for after
                              (let ((why (let ((p (ignore-errors (fr:json->broadcast (w:parse-json text))))) (and p (no-grounds-now node p)))))
                                (when why
                                  (note-dispute node (record-id-hex own) "proof ~a not entered: ~a" (subseq (bytes->hex hash) 0 8) why)
                                  (push entry kept))))
                    (push (append-operation node own (list :type :dispute-enter :last-valid-sequence last-valid
                                                           :reason (substitute #\_ #\- (string-downcase (symbol-name type)))
                                                           :fraud-proof-hash hash :fraud-proof text))
                          done)
                    (log! node "DisputeEnter recorded on our ledger ~a at seq ~a: it carries the ~(~a~) proof ~a"
                          (subseq (record-id-hex own) 0 8) (up:update-seq (first done)) type (subseq (bytes->hex hash) 0 8)))
                (error (c)
                  (note-dispute node (record-id-hex own) "DisputeEnter for proof ~a not recorded yet: ~a" (subseq (bytes->hex hash) 0 8) c)
                  (bt:with-lock-held ((node-disclosure-lock node))
                    (pushnew entry (node-pending-disclosures node) :key #'fifth :test #'equalp))
                  (return))
                (own:owner-busy ()
                  (bt:with-lock-held ((node-disclosure-lock node))
                    (pushnew entry (node-pending-disclosures node) :key #'fifth :test #'equalp))
                  (return))))))
        (bt:with-lock-held ((node-disclosure-lock node))
          (dolist (entry kept) (pushnew entry (node-pending-disclosures node) :key #'fifth :test #'equalp)))))
    (nreverse done)))

(defun hear-disclosures (node r cited)
  "R is a co-key's declared ledger and CITED its update that a cosignature we are taking cites.
   Every DisputeEnter R records up to there has now been shown to us: queue the proofs they carry,
   each once, to be judged as a broadcast is (DRAIN-DISCLOSURES).  Our caller may hold a ledger's
   append lock, so nothing is judged here."
  (unless (or (getf (node-adversary node) :ignore-fraud) (record-owned-p r))
    (dolist (u (record-updates-of r :dispute-enter))
      (when (and (<= (up:update-seq u) (up:update-seq cited)) (not (same-party-p (up:update-operator-id u) (node-pubkey node))))
        (let ((key (up:content-hash u)) (heard (node-heard-disclosures node)))
          (unless (sb-ext:with-locked-hash-table (heard) (prog1 (gethash key heard) (setf (gethash key heard) t)))
            (multiple-value-bind (proof text) (fr:disclosed-proof u)
              (when proof
                (log! node "~a's ledger ~a records a ~(~a~) proof against ~a at seq ~a; its cosignature showed it to us"
                      (subseq (bytes->hex (up:update-operator-id u)) 0 8) (subseq (record-id-hex r) 0 8) (getf proof :type)
                      (subseq (or (getf proof :accused) "????????") 0 8) (up:update-seq u))
                (bt:with-lock-held ((node-disclosure-lock node))
                  (setf (node-disclosure-queue node) (append (node-disclosure-queue node) (list (cons proof text)))))))))))))

(defvar *draining-disclosures* nil)

(defun drain-disclosures (node)
  "Judge every proof a cosignature showed us, as a received broadcast, and record the DisputeEnters
   we owe.  Called where no append lock of ours is held."
  (when (and (node-disclosure-queue node) (not *draining-disclosures*))
    (let ((*draining-disclosures* t))
      (loop
        (let ((entry (bt:with-lock-held ((node-disclosure-lock node)) (pop (node-disclosure-queue node)))))
          (unless entry (return))
          (unless (getf (node-adversary node) :ignore-fraud)
            (let ((*received-broadcast* (cdr entry)))
              (handler-case (dispatch-fraud node (car entry))
                (error (c) (log! node "a recorded proof was not judged: ~a" c))
                ;; a task suspended below us is at that ledger: judged at the next call, first.  (Our caller may
                ;; have appended just now, and is not to be run again for this.)
                (own:owner-busy ()
                  (bt:with-lock-held ((node-disclosure-lock node)) (push entry (node-disclosure-queue node)))
                  (return)))))))))
  (when (node-pending-disclosures node) (record-disclosures node))
  nil)

(defun lapsed-spend-window (node proof)
  "w for the spend the lapsed vault-spend PROOF is about: the spent ledger's window at the record the
   proof names (FR:SPEND-WINDOW), read from our copy of that ledger and the relays', as the proof's
   own verdict reads it.  NIL when neither reaches that record."
  (let* ((ev (getf proof :evidence)) (id (getf ev :spent-ledger-id)) (gseq (getf ev :governing-quorumbegin-seq))
         (srec (and (stringp id) (find-record node id)))
         (relay (and (stringp id) (ignore-errors (relay-chain node id))))
         (history (if (and srec (not (record-fork-p srec))) (append (record-history srec) relay) relay)))
    (and (integerp gseq) (some (lambda (u) (>= (up:update-seq u) gseq)) history)
         (fr:spend-window history gseq))))

(defun verify-dereliction-here (node proof)
  "PROOF, a DisputeDereliction, on our own copies of the three ledgers it names (DEP-06: the
   verifier's own copy).  (values ok why unknown)."
  (let* ((ev (getf proof :evidence)) (original (getf ev :original-proof)) (declared (getf ev :member-ledger-id))
         (rec (find-record node (getf proof :ledger-id)))
         (d (and original (stringp (getf original :ledger-id)) (find-record node (getf original :ledger-id))))
         (m (and (stringp declared) (find-record node declared))))
    (cond ((null original) (values nil "no original proof"))
          ((null rec) (values nil "the ledger the accused is convicted on is not held" :unknown))
          ((null d) (values nil "the defrauded ledger is not held" :unknown))
          ((null m) (values nil "the accused's declared ledger is not held" :unknown))
          (t (fr:verify-dispute-dereliction proof (record-history rec)
                                            :declared-updates (if (eq m rec) (record-history rec) (record-history m))
                                            :defrauded-updates (defrauded-updates node d)
                                            ;; an original whose fault is on another ledger, or on chain
                                            :verify-original (lambda (o) (verify-received-proof node o))
                                            ;; a lapsed spend the accused challenged itself: its window opens when that one ends
                                            :spend-window (lambda (o) (lapsed-spend-window node o))
                                            :output-in-block (chain-outputs node)
                                            :prefix-ledger-fn (prefix-ledger-fn d))))))

(defun handle-dereliction-fraud (node proof)
  "A received DisputeDereliction (DEP-06): it convicts a key on a ledger it operates.  Verified on
   our copies, it is grounds on every ledger we serve that the key operates (the one the proof
   names: its seat is vacated for fraud) or whose vault it sits in (the key is removed)."
  (let ((accused (ignore-errors (hex->bytes (getf proof :accused)))) (id (getf proof :ledger-id)))
    (when (and accused (stringp id) (not (same-party-p accused (node-pubkey node))))
      (let ((targets (loop for rec in (held-records node)
                           when (and (record-p rec) (not (record-fork-p rec)) (not (record-owned-p rec)) (record-ledger rec)
                                     (serves-p node rec)
                                     (let ((l (record-ledger rec)))
                                       (or (and (string-equal (record-id-hex rec) id) (same-party-p (lg:ledger-operator-key l) accused)
                                                (not (lg:ledger-vacant l)))
                                           (member accused (lg:vault-keys l) :test #'same-party-p))))
                             collect rec)))
        (when targets
          (multiple-value-bind (ok why unknown) (verify-received-proof node proof)
            (unless unknown (settle-parked-proof node proof))
            (cond (ok (log! node "fraud proof ~a against ~a verified" (getf proof :type) (subseq (getf proof :accused) 0 8))
                      ;; The proof it carries verified with it: we hold that one too, by whatever road.
                      ;; After our grounds against the key: the removal that proof asks for on the
                      ;; defrauded ledger, if it is ours to record at once, then names the key too.
                      (let ((*hearing-removal* t))
                        (dolist (rec targets)
                          (enter-dispute node rec (lg:ledger-sequence (record-ledger rec)) :reason "dispute_dereliction" :fraud-proof proof)))
                      (let ((original (getf (getf proof :evidence) :original-proof)))
                        (when original (handler-case (dispatch-fraud node original) (error () nil))))
                      (unless *hearing-removal* (dolist (rec targets) (drive-removal node rec))))
                  ((judge-later-p node proof why unknown))
                  (t (log! node "fraud proof rejected: ~a" why)))))))))

(defun updates-from (rec seq)
  "REC's updates from sequence SEQ on, oldest first."
  (let ((out '())) (do-history (u rec) (when (< (up:update-seq u) seq) (return)) (push u out)) out))

(defun updates-since (rec height)
  "REC's updates signed at block HEIGHT or later, oldest first (heights never fall along a chain)."
  (let ((out '())) (do-history (u rec) (when (< (up:update-block-height u) height) (return)) (push u out)) out))

(defparameter *disclosure-height-slack* 12
  "How far below our DisputeEnter's signed height a co-key's update that took our cosignature may be dated.")

(defun vault-seat-ledger (record-update key33)
  "The ledger the vault record RECORD-UPDATE (a QuorumBegin or QuorumRemoval) lists for KEY33, or NIL
   when it does not seat it."
  (let* ((o (op:update-op record-update))
         (keys (append (op:field o :quorum-members) (op:field o :quorum-standbys)))
         (ids (op:field o :quorum-member-ledger-ids))
         (at (position key33 keys :test #'same-party-p)))
    (and at (< at (length ids)) (let ((id (elt ids at))) (and (stringp id) (= (length id) 64) id)))))

(defun report-derelicts-of (node own disc proof)
  "DISC is our DisputeEnter on OWN carrying PROOF, against the operator of a ledger D we hold.
   Report every co-key of D's vault that signed over a cosignature of ours citing OWN at or past
   DISC (the link), then cosigned that operator on D citing its own ledger at or past there
   (visibility), and stayed active past its window with no DisputeEnter of its own."
  (let* ((us (node-pubkey node)) (h-hex (bytes->hex (fr:proof-hash proof))) (fault (fr:same-fault-key proof))
         (d (find-record node (getf proof :ledger-id)))
         (operator (ignore-errors (hex->bytes (getf proof :accused)))))
    (when (and d operator (not (record-fork-p d)))
      (let* ((floor (- (up:update-block-height disc) *disclosure-height-slack*))
             (ours (updates-from own (up:update-seq disc)))
             (cited (fr:content-hashes ours))
             (d-updates (remove-if-not (lambda (u) (same-party-p (up:update-operator-id u) operator))
                                       (append (updates-since d floor)
                                               (sort (remove-if (lambda (u) (< (up:update-block-height u) floor))
                                                                (copy-list (gethash (record-id-hex d) (node-beside node))))
                                                     #'< :key #'up:update-seq))))
             (first-record (and d-updates (latest-vault-record d :below (up:update-seq (first d-updates)))))
             ;; the vault records that govern any of those updates
             (records (and d-updates
                           (remove-if (lambda (u) (and first-record (< (up:update-seq u) (up:update-seq first-record))))
                                      (append (record-updates-of d :quorum-begin) (record-updates-of d :quorum-removal)))))
             (seats (remove-duplicates
                     (loop for r in records
                           append (let ((o (op:update-op r)))
                                    (loop for k in (append (op:field o :quorum-members) (op:field o :quorum-standbys))
                                          for lb = (vault-seat-ledger r k)
                                          when (and lb (not (same-party-p k us))) collect (cons k lb))))
                     :test #'equalp)))
        (loop for (mk . lb) in seats
              for key = (format nil "~a:~a" (bytes->hex mk) h-hex)
              for mrec = (find-record node lb)
              when (and mrec (not (record-fork-p mrec)) (not (eq (gethash key (node-reported-derelict node)) t))
                        (same-party-p (lg:ledger-operator-key (record-ledger mrec)) mk) (not (lg:ledger-vacant (record-ledger mrec))))
                do (let* ((state (list (lg:ledger-sequence (record-ledger mrec)) (lg:ledger-sequence (record-ledger d))
                                       (length (gethash (record-id-hex d) (node-beside node))))))
                     ;; nothing moved since we last looked: nothing new to find
                     (unless (equal state (gethash key (node-reported-derelict node)))
                       (setf (gethash key (node-reported-derelict node)) state)
                       (let* ((theirs (remove-if-not (lambda (u) (same-party-p (up:update-operator-id u) mk)) (updates-since mrec floor)))
                              (link (find-if (lambda (u) (fr:member-link-in u us cited)) theirs))
                              (after (and link (fr:content-hashes (member link theirs))))
                              (vis (and link (find-if (lambda (u) (fr:member-link-in u mk after)) d-updates)))
                              (gov (and vis (latest-vault-record d :below (up:update-seq vis))))
                              (seated (and gov (equal (vault-seat-ledger gov mk) lb) (vault-seat-ledger gov us)))
                              (seen (and seated (fr:member-link-in vis mk after)))
                              (window (and seen (fr:member-response-blocks (record-updates-of d :quorum-add-member) mk (up:update-seq gov)
                                                                         (lg:ledger-active-ruleset (record-ledger d)))))
                              (carries (lambda (u) (let ((p (fr:disclosed-proof u))) (and p (equalp (fr:same-fault-key p) fault)))))
                              (past (lambda (opens) (find-if (lambda (u) (and (> (up:update-seq u) seen)
                                                                              (>= (up:update-block-height u) (+ opens window))
                                                                              (not (lg:establishment-p (op:update-op u)))))
                                                             theirs)))
                              (active (and seen (funcall past (up:update-block-height vis))))
                              ;; a lapsed spend the key challenged itself, before that activity: it could
                              ;; enter the proof nowhere until its own challenge's window ended, and its
                              ;; window opens then (FR:DERELICTION-OPENS, as the verifier counts it)
                              (active (if (and active (fr:lapsed-spend-p proof))
                                          (let ((opens (fr:dereliction-opens proof vis (record-updates-of mrec :quorum-challenge) mk (up:update-seq active)
                                                                             (lambda (o) (lapsed-spend-window node o)))))
                                            (and opens (funcall past opens)))
                                          active)))
                         (cond ((null active))
                               ;; its answer, recorded before the activity that would convict it
                               ((find-if (lambda (u) (and (< seen (up:update-seq u)) (<= (up:update-seq u) (up:update-seq active)) (funcall carries u)))
                                         theirs)
                                (setf (gethash key (node-reported-derelict node)) t))
                               (t
                                (let ((upto (fr:member-link-in link us cited)) (reported t) (any nil))
                                  (dolist (target (ledgers-operated-by node mk))
                                    (let ((trec (find-record node target)))
                                      (when (and trec (not (record-fork-p trec)) (same-party-p (lg:ledger-operator-key (record-ledger trec)) mk)
                                                 (not (lg:ledger-vacant (record-ledger trec))))
                                        (let ((dp (fr:make-dispute-dereliction-proof
                                                   mk (hex->bytes target) (hex->bytes lb) proof disc
                                                   (remove-if-not (lambda (u) (< (up:update-seq disc) (up:update-seq u) (1+ upto))) ours)
                                                   link gov vis active)))
                                          ;; as any verifier would judge it, before anyone else is asked to
                                          (multiple-value-bind (ok why) (verify-dereliction-here node dp)
                                            (cond (ok (setf any t)
                                                      (log! node "DERELICTION: ~a signed over our record of ~a's fraud at seq ~a of its ledger ~a, cosigned ~a again at seq ~a, and went on past its ~a blocks with no DisputeEnter"
                                                            (subseq (bytes->hex mk) 0 8) (subseq (getf proof :accused) 0 8) (up:update-seq link) (subseq lb 0 8)
                                                            (subseq (record-id-hex d) 0 8) (up:update-seq vis) window)
                                                      (broadcast-fraud node dp)
                                                      (handler-case (dispatch-fraud node dp)
                                                        (error (c) (log! node "our dereliction proof against ~a: ~a" (subseq (bytes->hex mk) 0 8) c))))
                                                  (t (setf reported nil)
                                                     (log! node "not reporting ~a on ~a: ~a" (subseq (bytes->hex mk) 0 8) (subseq target 0 8) why))))))))
                                  (when (and reported any) (setf (gethash key (node-reported-derelict node)) t)))))))))))))

(defun report-derelicts (node)
  "The watch: for every proof we disclosed, the co-keys that saw it and did nothing (once per key and proof)."
  (let ((own (own-ledger node)))
    (when (and own (record-owned-p own) (not (record-fork-p own)) (not (getf (node-adversary node) :ignore-fraud)))
      (dolist (disc (record-updates-of own :dispute-enter))
        (when (same-party-p (up:update-operator-id disc) (node-pubkey node))
          (let ((proof (fr:disclosed-proof disc)))
            ;; (who enters no proof of a debt the ledger's stop excuses is not derelict either)
            (when (and proof (not (eq (getf proof :type) :dispute-dereliction)) (not (no-grounds-now node proof)))
              (handler-case (report-derelicts-of node own disc proof)
                (error (c) (log! node "dereliction watch on proof ~a: ~a" (subseq (bytes->hex (fr:proof-hash proof)) 0 8) c))))))))))

(defun drive-disclosures (node)
  "The watch's step: judge what cosignatures showed us, record the DisputeEnters we owe, and
   report the co-keys our disclosures reached that did nothing."
  (drain-disclosures node)
  (record-disclosures node)
  (report-derelicts node))

;;; ---------------------------------------------------------------------------
;;; §4 "Duty to sign", §10 VaultSignatureRefusal.  Whoever gathers a move's signatures (a removal's
;;; recorder, a rotation's operator) keeps which keys gave theirs.  While the move lacks its
;;; number, a key that gave none and whose own signatures show it saw the record and went on
;;; signing past its window is proven (REPORT-REFUSALS).  The proof is grounds to remove that key
;;; from every other vault it sits in; the vault it froze stays frozen (§Limits: "A freeze is
;;; punished, not undone").  A key that signs nothing anywhere leaves no evidence to build from.

(defun note-rung-signers (node rec update signers complete)
  "We asked the keys of the vault the record UPDATE's move spends for their rung signatures, and
   SIGNERS (chain keys) gave valid ones.  COMPLETE: the move has its number, and nobody is owed more."
  (let ((key (bytes->hex (up:content-hash update))) (asks (node-rung-asks node)))
    (sb-ext:with-locked-hash-table (asks)
      (if complete
          (remhash key asks)
          (let ((e (or (gethash key asks) (list :id (record-id-hex rec) :seq (up:update-seq update) :signed '() :reported '()))))
            (dolist (k signers) (pushnew k (getf e :signed) :test #'equalp))
            (setf (gethash key asks) e))))))

(defun record-move-ladder (node rec update)
  "The move the record UPDATE (a QuorumBegin or QuorumRemoval) names, rebuilt from REC as it stood
   before UPDATE: (values rungs prevouts spent-vault).  Signals when REC does not hold that."
  (let ((seq (up:update-seq update)) (anchor (up:update-prev-hash update)) (o (op:update-op update)))
    (unless (and (record-ledger rec) (>= (lg:ledger-sequence (record-ledger rec)) (1- seq)))
      (fail "we do not hold ~a up to seq ~a: its move cannot be rebuilt" (subseq (record-id-hex rec) 0 8) (1- seq)))
    (let ((view (pre-update-view rec seq)))
      (unless (equalp (lg:ledger-chain-tip (record-ledger view)) anchor) (fail "the record does not extend our replica"))
      (multiple-value-bind (rungs prevouts cur)
          (ecase (op:update-type update)
            (:quorum-removal (check-removal-proofs node view o :standing (not (fr:record-draft-p (record-ledger view) update))
                                                           :height (up:update-block-height update))
             (removal-ladder node view o anchor :recorder (up:update-operator-id update)))
            (:quorum-begin (expected-ladder node view o (up:update-block-height update) anchor)))
        (unless (and rungs (equal (mapcar #'bytes->hex (rung-ids node rungs)) (mapcar #'bytes->hex (fr:rotation-rungs o))))
          (fail "the rungs are not the move the record names"))
        (values rungs prevouts cur)))))

(defun rung-signature-held-p (node update key33 prevouts)
  "We hold KEY33's signature on a rung of the record UPDATE's move: it gave it to us, or it is in
   the witness of a signed rung we keep (ours, or one published, Kind 9107)."
  (let ((x (let ((rec (find-record node (bytes->hex (up:update-ledger-id update)))))
             (chain:chain-key (node-chain node) (and rec (record-ledger rec)) key33)))
        (ask (gethash (bytes->hex (up:content-hash update)) (node-rung-asks node)))
        (held (gethash (first (fr:rotation-rungs (op:update-op update))) (node-inflight-rotations node))))
    (or (and (member x (getf ask :signed) :test #'equalp) t)
        (loop for b in (getf held :rungs)
              thereis (and b (member x (ignore-errors (chain:spend-signers (node-chain node) (chain:parse-tx (node-chain node) b) prevouts))
                                     :test #'equalp)
                           t)))))

(defun verify-refusal-here (node proof)
  "PROOF, a VaultSignatureRefusal, on our own copy of the ledger it names and our own chain:
   (values ok why unknown).  The record's move is the one we rebuild, as when we are asked to sign it."
  (let ((rec (find-record node (getf proof :ledger-id))) (ladder nil))
    (cond ((or (null rec) (record-fork-p rec)) (values nil "the ledger the record is on is not held" :unknown))
          ((null (node-tx-height-fn node)) (values nil "no chain view: whether the record's move confirmed cannot be said" :unknown))
          (t (flet ((ladder (r) (or ladder (setf ladder (multiple-value-list (record-move-ladder node rec r))))))
               (fr:verify-vault-signature-refusal
                proof (defrauded-updates node rec)
                :prefix-ledger-fn (prefix-ledger-fn rec)
                :signable-fn (lambda (r) (handler-case (progn (ladder r) nil) (error (c) (princ-to-string c))))
                :answered-fn (lambda (r key33) (rung-signature-held-p node r key33 (second (ladder r))))
                :confirmed-fn (lambda (txid)
                                (handler-case (funcall (node-tx-height-fn node) txid)
                                  (error (c) (return-from verify-refusal-here
                                               (values nil (format nil "our chain did not answer: ~a" c) :unknown)))))))))))

(defun handle-refusal-fraud (node proof)
  "A received VaultSignatureRefusal (§10): it convicts a key.  Verified on our copies, it is
   grounds on every ledger we hold a vault key of: where the key sits in the vault it is removed,
   the operator staying, and where it operates its seat is vacated for fraud (§5 \"wherever it
   sits\").  Not on the ledger whose vault the record spends: nothing extends a record whose move
   is not on chain, and once it is the proof has lapsed."
  (let ((accused (ignore-errors (hex->bytes (getf proof :accused)))) (id (getf proof :ledger-id)))
    (when (and accused (stringp id) (not (same-party-p accused (node-pubkey node))))
      (let ((targets (loop for rec in (held-records node)
                           when (and (record-p rec) (not (record-fork-p rec)) (not (record-owned-p rec)) (record-ledger rec)
                                     (not (string-equal (record-id-hex rec) id))
                                     (lg:one-vault-p (record-ledger rec)) (serves-p node rec)
                                     (let ((l (record-ledger rec)))
                                       (or (member accused (lg:vault-keys l) :test #'same-party-p)
                                           (and (same-party-p (lg:ledger-operator-key l) accused) (not (lg:ledger-vacant l))))))
                             collect rec))
            (frozen (let ((rec (find-record node id))) (and rec (record-p rec) (not (record-fork-p rec)) (serves-p node rec)))))
        (when (or targets frozen)
          (multiple-value-bind (ok why unknown) (verify-received-proof node proof)
            (unless unknown (settle-parked-proof node proof))
            (cond (ok (log! node "fraud proof ~a against ~a verified" (getf proof :type) (subseq (getf proof :accused) 0 8))
                      ;; §5 "Where a proof is entered": a proof against a key of a ledger we serve
                      (when frozen (note-disclosure node proof))
                      (dolist (rec targets)
                        (enter-dispute node rec (lg:ledger-sequence (record-ledger rec)) :reason "vault_signature_refusal" :fraud-proof proof)))
                  ((judge-later-p node proof why unknown))
                  (t (log! node "fraud proof rejected: ~a" why)))))))))

(defparameter *refusal-reach-hops* 2
  "How many cosignature links REFUSAL-VISIBILITY follows from the record's ledger: 0 finds what
   the accused signed there, each hop the ledgers whose updates cite what was reached.")

(defun refusal-visibility (node rec update key33)
  "An update KEY33 signed whose causal chain reaches the record UPDATE of REC (DEP-19 §8), from
   the ledgers we hold: (values visibility-update causal-path), the path the updates between the
   two, oldest first.  UPDATE itself when KEY33 signed it.  NIL when we hold none."
  (let ((floor (up:update-block-height update)) (seen (make-hash-table :test #'equalp)))
    (labels ((along (r chain)                     ; CHAIN (newest first, ending at UPDATE) and what extends it on R
               (let ((head (first chain)) (out (list chain)))
                 (when (let ((ours (record-update-at r (up:update-seq head)))) (and ours (equalp (up:chain-hash ours) (up:chain-hash head))))
                   (dolist (u (updates-from r (1+ (up:update-seq head))))
                     (push (setf chain (cons u chain)) out)))
                 (nreverse out)))
             (signed-p (chain)
               (let ((u (first chain)))
                 (multiple-value-bind (signed cosig) (fr:update-signed-by-p u key33)
                   ;; as a cosigner it signed over the link only if the link is the chain's, or its own
                   (and signed (or (null (rest chain)) (null cosig)
                                   (eq (fr::causal-step-p (second chain) u) :extends)
                                   (fr::causal-step-p (second chain) u key33))))))
             (answer (chain) (values (first chain) (reverse (rest (butlast chain))))))
      (let ((level (along rec (list update))))
        (dotimes (hop (1+ *refusal-reach-hops*))
          (let ((hit (find-if #'signed-p level)))
            (when hit (return-from refusal-visibility (answer hit))))
          (let ((cited (make-hash-table :test #'equalp)) (next '()))
            (dolist (c level)
              (unless (gethash (up:chain-hash (first c)) seen)
                (setf (gethash (up:chain-hash (first c)) seen) t (gethash (up:content-hash (first c)) cited) c)))
            (loop for r in (held-records node)
                  when (and (record-p r) (not (record-fork-p r)) (record-ledger r))
                    do (dolist (u (updates-since r floor))
                         (unless (gethash (up:chain-hash u) seen)
                           (let ((from (loop for c in (up:update-cosignatures u)
                                             for chain = (gethash (up:cosig-member-ledger-hash c) cited)
                                             when (and chain (ignore-errors (up:verify-cosignature u c))) return chain)))
                             (when from (setf next (append next (along r (cons u from)))))))))
            (setf level next)
            (unless level (return nil))))))))

(defun build-refusal-proof (node rec update key33)
  "The VaultSignatureRefusal against KEY33 for the record UPDATE of REC, from what we hold, or NIL:
   an update it signed that reaches UPDATE, and one it signed past its window from there."
  (multiple-value-bind (vis path) (refusal-visibility node rec update key33)
    (when vis
      (let* ((gov (latest-vault-record rec :below (up:update-seq update)))
             (window (fr:member-response-blocks (record-updates-of rec :quorum-add-member) key33 (if gov (up:update-seq gov) 0)
                                                (lg:ledger-active-ruleset (record-ledger rec))))
             (from (+ (up:update-block-height vis) window))
             (active (loop for r in (held-records node)
                           thereis (and (record-p r) (not (record-fork-p r)) (record-ledger r)
                                        (find-if (lambda (u) (fr:update-signed-by-p u key33)) (updates-since r from))))))
        (when active (fr:make-vault-signature-refusal-proof key33 update vis active path))))))

(defun report-refusals (node)
  "The watch's step: for every record whose move we asked the vault's keys to sign and that still
   lacks its number, prove each key that gave no signature and went on signing (once per key and
   record).  Returns the proofs published."
  (let ((out '()))
    (unless (getf (node-adversary node) :ignore-fraud)
      (dolist (key (loop for k being the hash-keys of (node-rung-asks node) collect k))
        (let* ((e (gethash key (node-rung-asks node)))
               (rec (and e (find-record node (getf e :id))))
               (update (and rec (not (record-fork-p rec)) (record-update-at rec (getf e :seq)))))
          (handler-case
              (cond ((not (and update (string= (bytes->hex (up:content-hash update)) key)))
                     (remhash key (node-rung-asks node)))           ; the record left our replica
                    ((move-confirmed-height node update) (remhash key (node-rung-asks node)))
                    (t
                     (dolist (k (lg:vault-keys (record-ledger (pre-update-view rec (up:update-seq update)))))
                       (unless (or (same-party-p k (node-pubkey node))
                                   (member (chain:chain-key (node-chain node) (record-ledger rec) k) (getf e :signed) :test #'equalp)
                                   (member k (getf e :reported) :test #'same-party-p))
                         (let ((proof (build-refusal-proof node rec update k)))
                           (when proof
                             ;; as any verifier would judge it, before anyone else is asked to
                             (multiple-value-bind (ok why) (verify-received-proof node proof)
                               (cond (ok (log! node "REFUSAL: ~a holds a key of ~a's vault, saw the record at seq ~a, signed none of its rungs and went on signing past its window"
                                               (subseq (bytes->hex k) 0 8) (subseq (record-id-hex rec) 0 8) (up:update-seq update))
                                         (push k (getf e :reported))
                                         (push proof out)
                                         (broadcast-fraud node proof)
                                         (handler-case (dispatch-fraud node proof)
                                           (error (c) (log! node "our refusal proof against ~a: ~a" (subseq (bytes->hex k) 0 8) c))))
                                     (t (note-dispute node (record-id-hex rec) "not reporting ~a for refusing seq ~a's move: ~a"
                                                      (subseq (bytes->hex k) 0 8) (up:update-seq update) why))))))))))
            (error (c) (log! node "refusal watch on ~a: ~a" (subseq key 0 8) c))))))
    (nreverse out)))

;;; What a request, a pass or a load binds for its own duration (OWN:PER-TASK).
(own:per-task '*committed* '*removal-anchor* '*cut-read* '*replaying* '*known-chain-hashes* '*cold-cursor* '*durable* '*deferred-saves*
              '*extra-cosign-params* '*crediting-offers* '*judged-spend* '*received-broadcast* '*standing-removal*
              '*hearing-removal* '*draining-disclosures*)
