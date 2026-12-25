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

;;; The refusal probe (inspect/harness.lisp) reaches an operation type when some gate folds it.
;;; Three types no gate's node folds are folded here, on a copy of a ledger with deposits and a
;;; quorum, so that every operation type of the fold is covered across the suite.
;;; The fault delivered only as its parity copy (review 2026-12-23).  The relay puts the operator-flipped copy in
;;; the place of every update (or of those whose sha256(chain-hash) is odd, or even).  The honest member must still
;;; see the rule break, prove it with a proof that verifies, and dispute; the vault is confiscated as on the plain
;;; relay.  (Before the ingest restored a copy to its update, the copy of the operator's update was nobody's chain:
;;; the member never judged it, and the fault went undisputed.)
;;; The LedgerOpen is a copy in every world: a wallet asks for a ledger's newest updates by the keys known to send its
;;; updates, and one that sent none but payments is not known (fails safe: nothing is sent).
(defvar *copy-pick* (constantly t))
(defclass copies-bus (bus:mock-bus) ())
(defmethod bus:bus-publish :around ((bus copies-bus) event)
  (let* ((u (and (= (cl-nostr.event:event-kind event) w:+kind-update+) (ignore-errors (w:event->update event))))
         (c (and u (funcall *copy-pick* u)
                 (let ((c (up:decode-update (up:encode-update u))))
                   (setf (aref (up:update-operator-id c) 0) (logxor 1 (aref (up:update-operator-id c) 0)))
                   (ignore-errors (up:decode-update (up:encode-update c)))))))
    (if (and c (up:authentic-p c))
        (call-next-method bus (w:update-event (w:nostr-keypair (tk 424242424242424241)) c :created-at (cl-nostr.event:event-created-at event)))
        (call-next-method))))

(loop for (name pick) in (list (list "every update" (constantly t))
                               (list "the odd half" (lambda (u) (or (zerop (up:update-seq u)) (oddp (aref (u:sha256 (up:chain-hash u)) 0)))))
                               (list "the other half" (lambda (u) (or (zerop (up:update-seq u)) (evenp (aref (u:sha256 (up:chain-hash u)) 0))))))
      do (with-gate ((format nil "a cosigned rule break on a relay that holds the parity copy in place of ~a: the honest member reports and disputes it" name))
           (let ((plain (fdefinition 'bus:make-mock-bus)) (*copy-pick* pick) w honest seq vault)
             (unwind-protect
                  (progn (setf (fdefinition 'bus:make-mock-bus) (lambda () (make-instance 'copies-bus)))
                         (multiple-value-setq (w honest seq vault) (rule-break-world (format nil "rb-copies-~a" (subseq name 4 7))))
                         (check "the honest member saw the rule break" (last-log honest "NON-CONFORMING"))
                         (check "and reported it: its own proof verified" (not (last-log honest "NOT REPORTED")))
                         (check "a NonConformingUpdate proof is on the relay"
                                (find :non-conforming-update
                                      (mapcar (lambda (e) (getf (ignore-errors (fr:json->broadcast (w:parse-json (cl-nostr.event:event-content e)))) :type))
                                              (bus:bus-fetch (w-bus w) (cl-nostr.filter:make-filter :kinds (list w:+kind-fraud-proof+))))))
                         (check "it disputes from the sequence before the fault"
                                (let ((f (nd:find-fork honest (w-id w) (nd:node-pubkey honest))))
                                  (and f (= (nd::record-fork-seq f) (1- seq)))))
                         (check "the vault is confiscated" (ignore-errors (confiscate-world w vault))))
               (setf (fdefinition 'bus:make-mock-bus) plain)))))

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
