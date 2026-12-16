;;;; inspect/followed-rung-node-test.lisp — DEP-05 §When a rotation takes effect, "Disputes"
;;;; (confirmed-vault-v10), at whole nodes: an operator records a rotation, broadcasts its rung and
;;;; commits fraud before the rung confirms.  Its members confiscate from whichever vault holds the
;;;; reserves.  Loaded after rotation-node-test.lisp (RE-TXID).  Mirrors deposits-rust's
;;;; followed_rung_tests.rs.
(in-package #:cl-deposits.test)

(defvar *height* 1500)

(defstruct (fw (:conc-name fw-)) a b c d e la id chain mempool first floor)

(defun fw-key (txid vout) (cons (coerce txid 'list) vout))
(defun fw-coin (node) (u:sha256 (nd:node-pubkey node)))

(defun fw-confirm (fw tx)
  "TX into a block, if what it spends is unspent."
  (let ((chain (fw-chain fw)))
    (when (every (lambda (in) (gethash (fw-key (btx:txin-prev-hash in) (btx:txin-prev-index in)) chain)) (btx:tx-inputs tx))
      (loop for in across (coerce (btx:tx-inputs tx) 'vector)
            do (setf (gethash (list :spent (fw-key (btx:txin-prev-hash in) (btx:txin-prev-index in))) chain) tx)
               (remhash (fw-key (btx:txin-prev-hash in) (btx:txin-prev-index in)) chain))
      (setf (gethash (list :height (btx:tx-txid tx)) chain) *height*)
      (loop for o in (coerce (btx:tx-outputs tx) 'list) for i from 0
            do (setf (gethash (fw-key (btx:tx-txid tx) i) chain) (cons (btx:txout-value o) (btx:txout-script o)))))))

(defun fw-net (tag &optional (ruleset "confirmed-vault-v10"))
  "Operator A's ledger with members B, C and D, rotated to B, C and E: recorded, its rungs signed and
   broadcast, nothing mined."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (chain (make-hash-table :test #'equalp)) (fw (make-fw :chain chain))
         (cf (lambda (txid vout &optional mempool) (declare (ignore mempool))
               (let ((v (gethash (fw-key txid vout) chain))) (and v (list :value-sats (car v) :confirmations 1 :script (cdr v))))))
         (pf (lambda (txid vout from) (declare (ignore from))
               (let ((v (gethash (fw-key txid vout) chain))) (and v (list :created 1 :value-sats (car v) :spend :unspent)))))
         (bf (lambda (bytes) (let ((tx (btx:parse-tx (cl-consensus.wire:make-reader bytes)))) (pushnew tx (fw-mempool fw) :key #'btx:tx-txid :test #'equalp) (btx:tx-txid tx))))
         (mk (lambda (priv) (nd:make-node :priv (tk priv) :bus bus :height-fn hf :chain-fn cf :pledge-fn pf :broadcast-fn bf
                                          :tx-height-fn (lambda (txid) (values (gethash (list :height txid) chain))))))
         (a (funcall mk 11111111111111111111)) (b (funcall mk 22222222222222222222)) (c (funcall mk 33333333333333333333))
         (d (funcall mk 44444444444444444444)) (e (funcall mk 66666666666666666666))
         (la (nd:open-ledger a :reserves-id (format nil "genesis:fw-~a" tag) :reserves 15600000 :collateral 23400000))
         (fund (re-txid (format nil "fw ~a" tag))))
    (flet ((seat (&rest ms) (dolist (m ms) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))))
      (dolist (m (list b c d e)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
      (seat b c d)
      (setf (gethash (fw-key fund 0) chain) (cons 39000 nil))
      (nd:begin-quorum a la :funding-txid fund :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 1000 :ruleset ruleset)
      (incf *height* 80)
      (seat b c e)
      (nd:rotate-vault a la :timeout 20)
      (nd:begin-quorum a la))
    (let ((floor (nd:collateral-floor-sats la)))
      (dolist (m (list b c d e)) (setf (gethash (fw-key (fw-coin m) 0) chain) (cons (+ floor 1000) nil)))
      (setf (fw-a fw) a (fw-b fw) b (fw-c fw) c (fw-d fw) d (fw-e fw) e (fw-la fw) la (fw-id fw) (nd:record-id-hex la)
            (fw-first fw) fund (fw-floor fw) floor)
      fw)))

(defun fw-members (fw) (list (fw-b fw) (fw-c fw) (fw-d fw) (fw-e fw)))

(defun fw-betray (fw)
  "The operator signs two updates after its rotation; every member enters on them, and arms."
  (let* ((a (fw-a fw)) (la (fw-la fw)) (tip (nd::tip la)) (nd::*drive-dispute-on-enter* nil))
    (dolist (n '(1 2))
      (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes (fw-id fw)) :seq (1+ (up:update-seq tip))
                                      :prev-hash (up:chain-hash tip) :block-height *height* :block-hash (nd::block-hash-at a *height*)
                                      :message (op:encode-operation (list :type :deposit-open :deposit-id (subseq (re-txid (format nil "fw ~a" n)) 0 16)
                                                                          :descriptor (format nil "pk(~a)" (u:bytes->hex (nd:node-pubkey a))))))))
        (up:sign-operator u (nd::node-priv a))
        (bus:bus-publish (nd::node-bus a) (w:update-event (nd::node-keypair a) u))))
    (dolist (m (fw-members fw))
      (let ((rec (nd:find-record m (fw-id fw))))
        (unless (nd:find-fork m (fw-id fw) (nd:node-pubkey m))
          (nd:enter-dispute m rec (up:update-seq tip) :reason "equivocation"))
        (nd:arm-dispute m (nd:find-fork m (fw-id fw) (nd:node-pubkey m)) :replacement (list (fw-coin m) 0 (+ (fw-floor fw) 1000)))))))

(defun fw-mine (fw)
  (incf *height*)
  (let ((txs (shiftf (fw-mempool fw) '()))) (dolist (tx (reverse txs)) (fw-confirm fw tx))))

(defun fw-spend (fw txid) (gethash (list :spent (fw-key txid 0)) (fw-chain fw)))

(defun fw-drive (fw vault max)
  "The members drive the dispute, a block at a time, until VAULT is spent: the spend, or NIL."
  (setf *height* (max *height* (nd:dispute-arm-closes (fw-b fw) (nd:find-record (fw-b fw) (fw-id fw)))))
  (loop repeat max
        do (dolist (m (fw-members fw)) (handler-case (nd:drive-disputes m) (error (e) (format t "    drive: ~a~%" e))))
           (fw-mine fw)
        thereis (fw-spend fw vault)))

(defun fw-updates (fw)
  (remove-duplicates (append (nd:record-history (fw-la fw))
                             (loop for m in (fw-members fw) append (nd:record-history (nd:find-fork m (fw-id fw) (nd:node-pubkey m)))))
                     :test #'equalp :key #'up:chain-hash))

(defun fw-judged (fw tx)
  "A node that followed nothing, on everyone's updates: is TX a confiscation the rules build?"
  (let* ((b (fw-b fw))
         (judge (nd:make-node :priv (tk 99999999999999999999) :bus (nd::node-bus b) :height-fn (nd::node-height-fn b) :chain-fn (nd::node-chain-fn b)
                              :pledge-fn (nd::node-pledge-fn b) :tx-height-fn (nd::node-tx-height-fn b))))
    (nd::rebuilt-confiscation-p judge (fw-id fw) tx :updates (fw-updates fw))))

(defun fw-hex (nodes) (sort (mapcar (lambda (n) (u:bytes->hex (up:x-only (nd:node-pubkey n)))) nodes) #'string<))

(with-gate ("a rung confirms after the fraud: the confiscation follows it, with the new quorum")
  (let* ((*height* 1500) (lg:+current-ruleset+ "confirmed-vault-v10") (fw (fw-net "follows")) (id (fw-id fw))
         (rung (btx:tx-txid (first (fw-mempool fw)))) (seq (lg:ledger-sequence (nd:record-ledger (fw-la fw)))))
    (check "the rung is broadcast, not mined" (and rung (null (fw-spend fw (fw-first fw)))))
    (fw-betray fw)
    (check-equal "every member holds the four forks, the new one's among them"
                 (remove-duplicates (mapcar (lambda (m) (length (nd::dispute-forks m id))) (fw-members fw))) '(4))
    (check-equal "while it is in the mempool the old quorum votes" (re-sorted-hex (nd::dispute-voters (fw-b fw) id))
                 (fw-hex (list (fw-b fw) (fw-c fw) (fw-d fw))))
    (fw-mine fw)
    (check "the rung spent the old vault" (fw-spend fw (fw-first fw)))
    (check-equal "each follows it" (remove-duplicates (mapcar (lambda (m) (nd::followed-rotation m id)) (fw-members fw))) (list seq))
    (check-equal "the new quorum votes" (re-sorted-hex (nd::dispute-voters (fw-b fw) id)) (fw-hex (list (fw-b fw) (fw-c fw) (fw-e fw))))
    (let ((tx (fw-drive fw rung 6)))
      (check "the confiscation takes the new vault" tx)
      (when tx
        (check "a judge that followed nothing rebuilds it" (fw-judged fw tx))
        (dolist (m (fw-members fw)) (nd:drive-disputes m))
        (check-equal "and each member knows it for one" (mapcar (lambda (m) (length (nd::current-confiscations m id))) (fw-members fw)) '(1 1 1 1))))))

(with-gate ("no rung confirms: the confiscation takes the vault in effect")
  (let* ((*height* 1500) (lg:+current-ruleset+ "confirmed-vault-v10") (fw (fw-net "stays")))
    (setf (fw-mempool fw) '())
    (fw-betray fw)
    (let ((tx (fw-drive fw (fw-first fw) 6)))
      (check "the confiscation takes the old vault" (and tx (equalp (btx:txin-prev-hash (elt (btx:tx-inputs tx) 0)) (fw-first fw))))
      (when tx
        (check-equal "and nothing is followed" (nd::followed-rotation (fw-b fw) (fw-id fw)) nil)
        (check "a judge that followed nothing rebuilds it" (fw-judged fw tx))))))

;;; Signet 5effb9e8, 2026-11-20: a proof of a fault older than the ledger's latest QuorumBegin drew another
;;; DisputeEnter and another arm, at the same sequence, from each member for every copy of it that arrived.
(with-gate ("DEP-06 §Enter: a proof that arrives again draws no second DisputeEnter at its fork point")
  (let* ((*height* 1500) (rs "yield-evidence-v9") (lg:+current-ruleset+ rs) (fw (fw-net "again" rs)) (nd::*drive-dispute-on-enter* nil)
         (a (fw-a fw)) (b (fw-b fw)) (la (fw-la fw)) (id (fw-id fw)) (qb2 (lg:ledger-sequence (nd:record-ledger la)))
         (lvs (- qb2 3)) (old (nd::record-update-at la (1+ lvs)))
         (u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id) :seq (1+ lvs)
                                   :prev-hash (up:update-prev-hash old) :block-height (up:update-block-height old) :block-hash (up:update-block-hash old)
                                   :message (op:encode-operation (list :type :deposit-open :deposit-id (subseq (re-txid "fw again") 0 16)
                                                                       :descriptor (format nil "pk(~a)" (u:bytes->hex (nd:node-pubkey a))))))))
    (up:sign-operator u (nd::node-priv a))
    (check-equal "the rotation took effect after the fault" (nd::latest-quorum-begin-seq la) qb2)
    (let ((proof (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) old u)) (entries '()))
      (dotimes (i 5)
        (incf *height*)
        (nd::handle-operator-fraud b proof)
        (pushnew (up:chain-hash (nd::fork-op (nd:find-fork b id (nd:node-pubkey b)) :dispute-enter)) entries :test #'equalp))
      (check-equal "five copies, one entry" (length entries) 1))))
