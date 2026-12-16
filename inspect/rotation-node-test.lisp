;;;; inspect/rotation-node-test.lisp — DEP-05 §When a rotation takes effect (confirmed-vault-v10) at the
;;;; node: which QuorumBegin governs a confiscation while a rotation is pending, the C3 hold, the
;;;; member's RotationConfirm check and the operator's.  Loads rotation-effect.lisp for its builders.
(in-package #:cl-deposits.test)
(load (merge-pathnames "rotation-effect.lisp" (or *load-truename* *default-pathname-defaults*)))

(defun rn-record (case-name n)
  "A record holding the first N updates the vector case CASE-NAME folds (all applied)."
  (destructuring-bind (name ruleset steps) (find case-name (re-cases) :key #'first :test #'string=)
    (declare (ignore name))
    (let* ((ok (loop for (u verdict) in (re-fold ruleset steps) when (string= verdict "ok") collect u))
           (us (subseq ok 0 n)))
      (nd::make-record :id-hex (u:bytes->hex (re-lid)) :ledger (lg:replay us) :history (reverse us)))))

(defun rn-node (&key chain tx-heights blocks (height 1320) (min-confs 1))
  "A member node on a mock bus: CHAIN the outpoints its chain view holds unspent ((txid . vout) ...),
   TX-HEIGHTS ((txid . height) ...) the blocks transactions confirmed in, BLOCKS ((height . hash) ...)."
  (nd:make-node :priv (re-priv 1) :bus (bus:make-mock-bus) :height-fn (lambda () height) :min-confs min-confs
                :chain-fn (lambda (txid vout)
                            (and (find-if (lambda (c) (and (equalp (car c) txid) (= (cdr c) vout))) chain)
                                 (list :value-sats 1300000 :confirmations 10)))
                :tx-height-fn (lambda (txid) (cdr (assoc txid tx-heights :test #'equalp)))
                :block-hash-fn (lambda (h) (cdr (assoc h blocks)))))

(defun rn-fund () (re-txid (format nil "re fund ~a" '(1 2 3))))

(with-gate ("DEP-05 §When a rotation takes effect: what governs while a rotation is pending")
  (let ((v10 (rn-record "confirm" 14)) (v9 (rn-record "v9_contrast" 14)))
    (check-equal "v10: the effective QuorumBegin is the first (seq 4), not the pending one"
                 (up:update-seq (nd::effective-quorum-begin v10)) 4)
    (check-equal "v9: the rotation took effect when recorded (seq 13)"
                 (up:update-seq (nd::effective-quorum-begin v9)) 13)
    (check-equal "v10: governing at the fork point 13 is still seq 4" (nd::governing-quorum-begin-seq v10 13) 4)
    (check-equal "v10: the recovery voters are the effective quorum's (members 1-3)"
                 (sort (mapcar #'u:bytes->hex (nd::%recovery-voters v10 13)) #'string<)
                 (sort (mapcar (lambda (i) (u:bytes->hex (up:x-only (re-pub i)))) '(1 2 3)) #'string<))
    (check-equal "v9 (control): the recovery voters are the rotation's (members 4-6)"
                 (sort (mapcar #'u:bytes->hex (nd::%recovery-voters v9 13)) #'string<)
                 (sort (mapcar (lambda (i) (u:bytes->hex (up:x-only (re-pub i)))) '(4 5 6)) #'string<))
    ;; The withheld rotation: its rungs never reach the chain, the old vault is unspent.
    (let ((node (rn-node :chain (list (cons (rn-fund) 0)))))
      (multiple-value-bind (qbu status) (nd::live-vault-quorum-begin node v10)
        (check-equal "v10: the vault that exists is the effective one's" (up:update-seq qbu) 4)
        (check-equal "v10: it is named, not never-confirmed" status :named))
      (multiple-value-bind (qbu status) (nd::live-vault-quorum-begin node v9)
        (check-equal "v9 (control): the vault that exists is the earlier QuorumBegin's" (up:update-seq qbu) 4)
        (check-equal "v9 (control): the governing one never confirmed" status :never-confirmed)))
    ;; A pending rung that did confirm (the race, or a freeze): the dispute follows it.
    (let* ((r1 (second (re-rungs "qb2")))
           (node (rn-node :chain (list (cons r1 0)))))
      (multiple-value-bind (qbu status) (nd::live-vault-quorum-begin node v10)
        (check-equal "v10: a pending rotation's confirmed rung is followed" (up:update-seq qbu) 13)
        (check-equal "v10: and is named" status :named)))))

(with-gate ("DEP-05 §When a rotation takes effect: the member's and the operator's RotationConfirm")
  (let* ((rec (rn-record "confirm" 14))
         (r1 (second (re-rungs "qb2"))) (bh (re-txid "rn block 1310"))
         (qb-hash (up:content-hash (nd::record-update-at rec 13)))
         (o (list :type :rotation-confirm :confirmed-quorum-begin qb-hash :confirmed-rung-txid r1
                  :confirmed-block-height 1310 :confirmed-block-hash bh)))
    (flet ((verdict (node) (handler-case (progn (nd::check-rotation-confirm node rec o) "sign")
                             (error (e) (if (search "not yet" (princ-to-string e)) "retry" "refuse")))))
      (check-equal "the rung confirmed at our depth: signed"
                   (verdict (rn-node :tx-heights (list (cons r1 1310)) :blocks (list (cons 1310 bh)) :height 1312 :min-confs 3)) "sign")
      (check-equal "one block short of our depth: not yet"
                   (verdict (rn-node :tx-heights (list (cons r1 1310)) :blocks (list (cons 1310 bh)) :height 1311 :min-confs 3)) "retry")
      (check-equal "our chain has not seen it: not yet" (verdict (rn-node :height 1312)) "retry")
      (check-equal "our chain holds it in another block: refused"
                   (verdict (rn-node :tx-heights (list (cons r1 1310)) :blocks (list (cons 1310 (re-txid "other"))) :height 1312)) "refuse"))
    (let ((owed (nd::confirmable-rotation
                 (rn-node :tx-heights (list (cons r1 1310)) :blocks (list (cons 1310 bh)) :height 1312 :min-confs 3) rec)))
      (check "the operator is owed a RotationConfirm once a rung is at its depth" owed)
      (check-bytes "it names the pending rotation" (op:field owed :confirmed-quorum-begin) qb-hash)
      (check-bytes "and the rung that confirmed" (op:field owed :confirmed-rung-txid) r1))
    (check "nothing is owed before any rung confirms"
           (null (nd::confirmable-rotation (rn-node :height 1312) rec)))
    (check "no rotation supersedes a pending one before its ladder's window"
           (not (nd::pending-rotation-window-open-p (rn-node :height 1305) rec)))
    (check "one may once the window passed (h + 6 x rungs) with no rung confirmed"
           (nd::pending-rotation-window-open-p (rn-node :height 1320) rec))
    (check "never once a rung of it confirmed"
           (not (nd::pending-rotation-window-open-p
                 (rn-node :tx-heights (list (cons r1 1310)) :blocks (list (cons 1310 bh)) :height 1400) rec)))))

(with-gate ("DEP-03 §Rotation ordering: a holder pushes the latest pending rotation alone")
  (flet ((rung (n) (let ((tx (btx:make-tx :version 2 :locktime n :segwit-p nil
                                          :inputs (list (btx:make-txin :prev-hash (rn-fund) :prev-index 0 :script (u:octets) :sequence 0))
                                          :outputs (list (btx:make-txout :value 1000 :script (u:octets 81))))))
                     (btx:serialize-tx tx))))
    (let* ((rec (rn-record "supersede" 18)) (node (rn-node)) (sent '()) (old (rung 1)) (new (rung 2)))
      (check-equal "two rotations are pending" (length (lg:ledger-pending-rotations (nd::record-ledger rec))) 2)
      (setf (gethash (nd:record-id-hex rec) (nd::node-ledgers node)) rec
            (nd::node-broadcast-fn node) (lambda (b) (push b sent)))
      (nd::note-rotation-rungs node (first (re-rungs "qb2")) (list old) 1300)
      (nd::note-rotation-rungs node (first (re-rungs "qb3")) (list new) 1330)
      (nd::drive-rotation-rebroadcast node)
      (check-equal "only the later one's rung is broadcast" (mapcar #'u:bytes->hex sent) (list (u:bytes->hex new))))))
