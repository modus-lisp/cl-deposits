;;;; inspect/rule-break-test.lisp — a ledger whose operator, with a colluding majority, commits an
;;;; update that breaks a rule, taken through its dispute to the confiscation, on a mock chain.
;;;; What is confiscated is judged from the state BEFORE that update, whatever the operator built
;;;; on it and whatever a replica did with it (deposits-rust applies it, cl-deposits refuses it).
;;;; The vectors inspect/vectors/confiscation_rule_break_{pending,later}.txt are written from here
;;;; (CL_DEPOSITS_WRITE_RULE_BREAK_VECTORS=1) and checked by inspect/lottery-test.lisp and by
;;;; deposits-rust (confiscation_rebuild): both rebuild the same confiscation, byte for byte.
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(in-package #:cl-deposits.test)

(defun rule-break-world (name &key later)
  "Node 0's ledger with three members, two funded deposits and a transfer between them left
   pending.  Then the fault: a second transfer, signed by its depositor, that the operator commits
   with a balance commitment 1 msat off, cosigned blind by two of the three members.  With LATER
   the operator builds two more updates on it.  Returns (values world honest-member fault-seq
   vault-txid)."
  (let* ((w (make-world :name name :bus (bus:make-mock-bus)))
         (nodes (loop for i below 4 collect (w-node w (gen-priv w i))))
         (a (first nodes)) (ms (rest nodes)) (honest (third ms)) (vault nil))
    (setf (w-nodes w) nodes *height* 1000)
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (w-fund w (nd:node-pubkey m) *pledge* (lot:key-path-spk (up:x-only (nd:node-pubkey m)))))
    (let* ((la (nd:open-ledger a :reserves-id (format nil "genesis:~a" name) :reserves *res* :collateral *col*)) (id (nd:record-id-hex la)))
      (setf (w-id w) id (w-la w) la)
      (dolist (m ms) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 400))
      (let* ((r (nd:prepare-quorum a la :expiry-blocks 400)) (txid (w-fund w (hx "aa") (floor (+ *res* *col*) 1000) (rs:reserves-spk r))))
        (setf vault txid)
        (nd:begin-quorum a la :funding-txid txid :funding-vout 0 :amount-msats *res* :collateral-msats *col*))
      (let* ((w1 (nd:make-wallet :priv (tk (gen-priv w 98)) :bus (w-bus w))) (w2 (nd:make-wallet :priv (tk (gen-priv w 99)) :bus (w-bus w)))
             (d1 (nd:wallet-open-deposit w1 id)) (d2 (nd:wallet-open-deposit w2 id)))
        (setf (w-wallet w) w1 (w-dep w) d1)
        (nd:credit-onchain a la d1 *credit* :txid (u:sha256 (hx "c0")))
        (nd:credit-onchain a la d2 200000 :txid (u:sha256 (hx "c1")))
        ;; a transfer that is pending, and stays so: part of what the ledger owes at the fork point
        (nd:wallet-transfer w1 id d1 d2 400000 :height *height*)
        (let ((before (lg:ledger-sequence (nd:record-ledger la))))
          (setf (getf (nd:node-adversary a) :sign-invalid) t (getf (nd:node-adversary a) :falsify-commitments) t)
          (dolist (m (subseq ms 0 2)) (setf (getf (nd:node-adversary m) :cosign-blind) t))
          (ignore-errors (nd:wallet-transfer w1 id d1 d2 700000 :height *height*))
          (setf (getf (nd:node-adversary a) :falsify-commitments) nil)
          (unless (= (lg:ledger-sequence (nd:record-ledger la)) (1+ before)) (error "the fault was not committed"))
          (dolist (m (subseq ms 0 2)) (setf (getf (nd:node-adversary m) :cosign-blind) nil))
          (when later
            ;; No replica of ours follows the chain past the fault, so no member of ours can be
            ;; asked to cosign on it (its own tip is before the fault).  The colluders' keys sign
            ;; here without their nodes, as a member whose replica applied the fault would.
            (flet ((built-on-it (op)
                     (let* ((ledger (nd:record-ledger la))
                            (u (nd::new-update a la (lg:fill-balance-commitments ledger op *height* (1+ (lg:ledger-sequence ledger))))))
                       (setf (up:update-cosignatures u)
                             (loop for m in (subseq ms 0 2)
                                   collect (up:sign-cosignature u (nd::node-priv m) (nd:node-pubkey m) (u:sha256 (nd:node-pubkey m)))))
                       (nd::commit-update a la u))))
              (built-on-it (list :type :onchain-credit :txid (u:sha256 (hx "c2")) :vout 0 :deposit-id d2 :amount 50000 :funding-address ""))
              (built-on-it (list :type :onchain-credit :txid (u:sha256 (hx "c3")) :vout 0 :deposit-id d1 :amount 60000 :funding-address ""))))
          (values w honest (1+ before) vault))))))

(defun confiscate-world (w vault-txid)
  "Drive W's dispute until a spend of its vault confirms: (values tx height)."
  (let* ((ms (rest (w-nodes w))) (id (w-id w)) (vault (list vault-txid 0)))
    (dolist (m ms) (nd:drive-disputes m))
    (mine w 1)
    (setf *height* (max *height* (1+ (nd:dispute-arm-closes (first ms) (nd:find-record (first ms) id)))))
    (loop repeat 12
          do (let ((by (gethash (okey (first vault) (second vault)) (w-spent w))))
               (when (and by (second (gethash by (w-txs w))))
                 (return-from confiscate-world (values (first (gethash by (w-txs w))) (second (gethash by (w-txs w)))))))
             (dolist (m ms) (nd:drive-disputes m)) (mine w 1))
    (error "no confiscation confirmed")))

(defun write-rule-break-vector (file w tx height what)
  (let* ((d (fourth (w-nodes w))) (id (w-id w))
         (ups (nd::ledger-updates-from-relays d id))
         (out (lambda (tx) (u:bytes->hex (nd::unsigned-bytes tx))))
         (first-out (first (btx:tx-outputs tx))))
    (with-open-file (o (vector-path file) :direction :output :if-exists :supersede)
      (format o "# DEP-06 \"Authorised confiscation\" of a ledger with a cosigned update that breaks a rule (shared~%")
      (format o "# cl-deposits / deposits-rust), generated by cl-deposits (inspect/rule-break-test.lisp): ~a.~%" what)
      (format o "# The fault is a depositor-signed TransferLock whose balance commitment is 1 msat off, cosigned~%")
      (format o "# by a colluding majority. What the ledger owes is its state BEFORE the fault, the transfer~%")
      (format o "# pending there included, whatever a replica did with the fault. Same format as~%")
      (format o "# authorised_confiscation.txt: every update the relay holds, the vault and each armer's pledge~%")
      (format o "# (txid vout sats height), then candidate spends; 1 = excused.~%")
      (format o "network ~a~%ledger ~a~%spend_height ~a~%" (nd::node-network d) id height)
      (dolist (u ups) (format o "update ~a~%" (u:bytes->hex (up:encode-update u))))
      (let ((seen (make-hash-table :test #'equalp)))
        (flet ((pledge (txid)
                 (let ((e (gethash txid (w-txs w))))
                   (when (and e (not (gethash txid seen)))
                     (setf (gethash txid seen) t)
                     (loop for o2 in (btx:tx-outputs (first e)) for i from 0
                           do (format o "pledge ~a ~a ~a ~a~%" (u:bytes->hex txid) i (btx:txout-value o2) (second e)))))))
          (dolist (in (btx:tx-inputs tx)) (pledge (btx:txin-prev-hash in)))
          (dolist (u ups)
            (let ((o2 (ignore-errors (op:decode-operation (up:update-message u)))))
              (when (and o2 (eq (op:operation-type o2) :dispute-armed) (op:field o2 :replacement-collateral-txid))
                (pledge (op:field o2 :replacement-collateral-txid)))))))
      (format o "case confirmed 1 ~a~%" (funcall out tx))
      (format o "case amount 0 ~a~%"
              (funcall out (btx:make-tx :version (btx:tx-version tx) :locktime (btx:tx-locktime tx) :segwit-p t
                                        :inputs (btx:tx-inputs tx) :witnesses (list nil)
                                        :outputs (cons (btx:make-txout :value (1- (btx:txout-value first-out)) :script (btx:txout-script first-out))
                                                       (rest (btx:tx-outputs tx)))))))))

(dolist (later '(nil t))
  (with-gate ((format nil "a cosigned rule break~:[, a transfer pending before it~;, and two updates built on it~]: the confiscation is of the state before it" later))
    (multiple-value-bind (w honest fault-seq vault) (rule-break-world (if later "rb-later" "rb-pending") :later later)
      (let* ((id (w-id w)) (ms (rest (w-nodes w))) (rec (nd:find-record honest id))
             (clean (lg:encode-state (nd::%replay-at rec (1- fault-seq)))))
        (check-equal "every member's replica stopped before the fault"
                     (mapcar (lambda (m) (lg:ledger-sequence (nd:record-ledger (nd:find-record m id)))) ms)
                     (list (1- fault-seq) (1- fault-seq) (1- fault-seq)))
        (check "and holds exactly the state before it (the refused lock left no pending transfer behind)"
               (every (lambda (m) (string= clean (lg:encode-state (nd:record-ledger (nd:find-record m id))))) ms))
        (check-equal "one transfer is pending there" (hash-table-count (lg:ledger-pending-transfers (nd:record-ledger rec))) 1)
        (check "the operator's chain went on past it"
               (= (lg:ledger-sequence (nd:record-ledger (w-la w))) (+ fault-seq (if later 2 0))))
        (check "every member disputed, from the sequence before the fault"
               (every (lambda (m) (let ((f (nd:find-fork m id (nd:node-pubkey m))))
                                    (and f (= (nd::record-fork-seq f) (1- fault-seq)))))
                      ms))
        (multiple-value-bind (tx height) (confiscate-world w vault)
          (check "the vault is confiscated" (and tx t))
          (let* ((ups (nd::ledger-updates-from-relays honest id))
                 (view (nd::dispute-view honest id ups :confiscated-at height))
                 (nd::*judged-spend* nil))
            (check "a judge with only the relay's updates rebuilds that confiscation, byte for byte"
                   (nd::rebuild-matches-p view id tx)))
          (when (uiop:getenv "CL_DEPOSITS_WRITE_RULE_BREAK_VECTORS")
            (write-rule-break-vector (if later "confiscation_rule_break_later.txt" "confiscation_rule_break_pending.txt") w tx height
                                     (if later "a transfer pending before it, and two updates the operator built on it"
                                         "a transfer pending before it"))))))))

;;; inspect/vectors/replica_state.json: what a replica holds, as a summary both implementations
;;; compute (sequence, tip, operator, each deposit's balance and locked balance, the pending
;;; transfers, the seated members), at three moments: before the rule break; after it and what the
;;; operator built on it arrived (nothing has changed); and on the chain of the custodian that won
;;; the dispute, which leaves from the sequence before the fault.  Written from the world below
;;; (CL_DEPOSITS_WRITE_RULE_BREAK_VECTORS=1); deposits-rust checks the same file
;;; (rule_break_tests::replica_state_vector).
(defun state-summary (l)
  (flet ((hex (b) (u:bytes->hex b))
         (sorted (rows) (sort rows #'string< :key (lambda (r) (aref r 0)))))
    (w:json-object
     "sequence" (lg:ledger-sequence l)
     "chain_tip" (hex (lg:ledger-chain-tip l))
     "operator" (hex (lg:ledger-operator-key l))
     "deposits" (coerce (sorted (loop for d being the hash-values of (lg:ledger-deposits l)
                                      collect (vector (hex (lg:deposit-id d)) (lg:deposit-balance d) (lg:deposit-locked-balance d))))
                        'vector)
     "pending_transfers" (coerce (sorted (loop for tid being the hash-keys of (lg:ledger-pending-transfers l) using (hash-value p)
                                               collect (vector (hex tid) (hex (getf p :source)) (hex (getf p :destination))
                                                               (getf p :amount) (getf p :timeout-height))))
                                 'vector)
     "quorum_members" (coerce (sort (mapcar (lambda (m) (hex (lg:member-pubkey m))) (lg:ledger-quorum-members l)) #'string<) 'vector))))

(defun summary= (a b) (string= (w:json a) (w:json b)))

(with-gate ("a replica's state before the rule break, after refusing it, and on the custodian's chain: the world")
  (multiple-value-bind (w honest fault-seq vault) (rule-break-world "rb-state" :later t)
    (let* ((id (w-id w)) (ms (rest (w-nodes w))) (rec (nd:find-record honest id))
           (before-ups (loop for s from 0 below fault-seq collect (nd::record-update-at rec s)))
           (stopped (state-summary (nd:record-ledger rec)))
           (clean (state-summary (nd::%replay-at rec (1- fault-seq)))))
      (check "stopped before the fault, the replica's state is the replay to there" (summary= stopped clean))
      (confiscate-world w vault)
      (loop repeat 10 until (winner w) do (dolist (m ms) (nd:drive-disputes m)) (mine w 1))
      (mine w 1)
      (loop repeat 2 do (dolist (m ms) (nd:drive-disputes m)))
      (let* ((win (or (winner w) (error "no winner")))
             (ups (nd::ledger-updates-from-relays honest id))
             (theirs (remove-if-not (lambda (u) (and (equalp (up:update-operator-id u) (nd:node-pubkey (first (w-nodes w))))
                                                     (>= (up:update-seq u) fault-seq)))
                                    ups))
             (fork (nd:find-fork honest id (nd:node-pubkey win)))
             (custody (state-summary (nd:record-ledger (or fork (error "the replica holds no fork of the winner's")))))
             (read (nd:verified-ledger ups id)))
        (check "the replica holds the winner's fork through its DisputeAcquire" (nd::fork-op fork :dispute-acquire))
        (check "a reader of the relay's updates reaches the same state as the replica that follows the custodian"
               (and read (summary= (state-summary read) custody)))
        (check "the base replica is still where it stopped" (summary= (state-summary (nd:record-ledger rec)) stopped))
        (when (uiop:getenv "CL_DEPOSITS_WRITE_RULE_BREAK_VECTORS")
          (flet ((hexes (us) (coerce (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) us) 'vector)))
            (with-open-file (o (vector-path "replica_state.json") :direction :output :if-exists :supersede)
              (write-string
               (w:json
                (w:json-object
                 "description" "DEP-02 §Co-signing, An update that breaks a rule: what a replica holds (shared cl-deposits / deposits-rust; generated by cl-deposits, inspect/rule-break-test.lisp). before: the chain to the sequence before the fault. built_on_fault: the fault (a cosigned TransferLock whose balance commitment is 1 msat off) and two updates the operator built on it; a replica that is handed them holds exactly the state it held before. relay: every update the relay holds once a member has won the dispute, its fork leaving from the sequence before the fault; the chain a replica or a reader follows ends with the custodian's, and its state is custody."
                 "ledger_id" id "fault_sequence" fault-seq
                 "before" (hexes before-ups) "state_before" stopped
                 "built_on_fault" (hexes (sort (copy-list theirs) #'< :key #'up:update-seq)) "state_after_refusal" stopped
                 "relay" (hexes ups) "state_custody" custody))
               o))))))))

;;; The committed vector, as any replica and any reader take it.
(with-gate ("replica_state.json: before, after the refusal, on the custodian's chain")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "replica_state.json"))))
         (id (gethash "ledger_id" v))
         (ups (lambda (k) (map 'list (lambda (h) (up:decode-update (hx h))) (gethash k v))))
         (d (nd:make-node :priv (tk 77777777777777777771) :bus (bus:make-mock-bus) :height-fn (lambda () *height*)))
         (rec (nd::make-record :id-hex id :ledger (lg:make-ledger))))
    (setf (gethash id (nd:node-ledgers d)) rec)
    (let ((nd::*replaying* t)) (dolist (u (funcall ups "before")) (nd::accept-update d rec u)))
    (check "before the fault" (summary= (state-summary (nd:record-ledger rec)) (gethash "state_before" v)))
    (dolist (u (funcall ups "built_on_fault"))
      (ignore-errors (nd::handle-update d (w:update-event (nd::node-keypair d) u))))
    (check-equal "handed the fault and what is built on it, the replica is at the sequence before it"
                 (lg:ledger-sequence (nd:record-ledger rec)) (1- (gethash "fault_sequence" v)))
    (check "and its state is the vector's, which is the state before" (summary= (state-summary (nd:record-ledger rec)) (gethash "state_after_refusal" v)))
    (check "the two states of the vector are one" (summary= (gethash "state_before" v) (gethash "state_after_refusal" v)))
    (let ((read (nd:verified-ledger (funcall ups "relay") id)))
      (check "the chain the relay's updates prove ends with the custodian's: its state" (and read (summary= (state-summary read) (gethash "state_custody" v)))))))

;;; The refusal probe (inspect/harness.lisp) reaches an operation type when some gate folds it.
;;; Three types no gate's node folds are folded here, on a copy of a ledger with deposits and a
;;; quorum, so that every operation type of the fold is covered across the suite.
(with-gate ("a refused update leaves no trace: the operation types no node folds in these gates")
  (let* ((w (rule-break-world "rb-types")) (l (lg:copy-ledger (nd:record-ledger (w-la w)))) (dep (w-dep w))
         (lg:*block-height* *height*))
    (flet ((folds (o)
             (let ((before (lg:encode-state l)))
               (handler-case (progn (lg:apply-operation l o) (not (string= before (lg:encode-state l))))
                 (lg:ledger-error () :refused)))))
      (check "DepositKeyRotate folds" (eq t (folds (list :type :deposit-key-rotate :deposit-id dep :new-descriptor "pk(02ab)"
                                                         :nonce 77 :expiry (+ *height* 100)))))
      (check-equal "QuorumUpgrade to an unknown ruleset is refused" (folds (list :type :quorum-upgrade :new-protocol-version "no-such-ruleset")) :refused)
      (check "LedgerClose folds (it changes nothing)" (null (folds (list :type :ledger-close)))))))

(report)
