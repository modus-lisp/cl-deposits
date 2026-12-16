;;;; inspect/acquire-test.lisp — the acquisition rotation (DEP-06 §Phase 4): a dispute's winner spends
;;;; its claim into a fresh quorum's vault by itself, and the ledger is an ordinary one again.
;;;; Whole nodes over a mock bus and a mock chain that mines: an output confirms in the block after
;;;; its broadcast (none while *MINING* is nil), and double spends and unpaid bumps are refused.
(in-package #:cl-deposits.test)
(defvar *height* 1000)
(defvar *mining* t "Whether broadcast transactions confirm in the next block.")
(defvar *acq-run* (random 1000000000 (make-random-state t)))

(defstruct (world (:conc-name w-)) bus (utxos (make-hash-table :test #'equalp)) (txs (make-hash-table :test #'equalp))
  (spent (make-hash-table :test #'equalp)) (dead '()) nodes id la wallet dep exit-addr (epoch 0) name expiry)

(defun okey (txid vout) (cons (coerce txid 'list) vout))
(defun tx-of (bytes) (btx:parse-tx (cl-consensus.wire:make-reader bytes)))
(defun fee-of (w tx)
  (- (loop for in in (btx:tx-inputs tx) sum (second (gethash (okey (btx:txin-prev-hash in) (btx:txin-prev-index in)) (w-utxos w))))
     (loop for o in (btx:tx-outputs tx) sum (btx:txout-value o))))

(defun confs (w txid) (let ((e (gethash txid (w-txs w)))) (and e (if (second e) (max 0 (1+ (- *height* (second e)))) 0))))

(defun mine (w &optional (n 1))
  "N blocks: what waits in the mempool confirms in the first."
  (dotimes (i n)
    (incf *height*)
    (clrhash nd::*unconfirmed-claims*)   ; asked again after a minute of real time; a block passes in none here
    (when *mining*
      (loop for e being the hash-values of (w-txs w) unless (second e) do (setf (second e) *height*)))))

(defun w-broadcast (w bytes)
  (let* ((tx (tx-of bytes)) (txid (btx:tx-txid tx)))
    (unless (gethash txid (w-txs w))
      (dolist (in (btx:tx-inputs tx))
        (let* ((k (okey (btx:txin-prev-hash in) (btx:txin-prev-index in))) (by (gethash k (w-spent w))))
          (unless (gethash k (w-utxos w)) (error "missing input"))
          (when by
            (let ((old (first (gethash by (w-txs w)))))
              (when (second (gethash by (w-txs w))) (error "input spent in a block"))
              (unless (> (fee-of w tx) (fee-of w old)) (error "insufficient fee, rejecting replacement"))
              (loop for o in (btx:tx-outputs old) for i from 0 do (remhash (okey by i) (w-utxos w)))
              (remhash by (w-txs w))))))
      (dolist (in (btx:tx-inputs tx)) (setf (gethash (okey (btx:txin-prev-hash in) (btx:txin-prev-index in)) (w-spent w)) txid))
      (loop for o in (btx:tx-outputs tx) for i from 0
            do (setf (gethash (okey txid i) (w-utxos w)) (list txid (btx:txout-value o) (btx:txout-script o))))
      (setf (gethash txid (w-txs w)) (list tx nil)))
    txid))

(defun w-utxo (w txid vout)
  (let* ((k (okey txid vout)) (u (gethash k (w-utxos w))))
    (and u (not (gethash k (w-spent w))) (list :value-sats (second u) :spk (third u) :confirmations (confs w txid)))))

(defun w-fund (w txid-seed sats spk)
  "A confirmed coin from nowhere: (values txid sats)."
  (let* ((tx (btx:make-tx :version 2 :locktime 0 :segwit-p t :witnesses (list nil)
                          :inputs (list (btx:make-txin :prev-hash (u:sha256 txid-seed) :prev-index 0
                                                       :script (make-array 0 :element-type '(unsigned-byte 8)) :sequence #xfffffffd))
                          :outputs (list (btx:make-txout :value sats :script spk))))
         (tx (tx-of (btx:serialize-tx tx :witness nil))) (txid (btx:tx-txid tx)))
    (setf (gethash txid (w-txs w)) (list tx (- *height* 10)) (gethash (okey txid 0) (w-utxos w)) (list txid sats spk))
    txid))

(defun w-node (w priv &key dir)
  (let* ((spk (lot:key-path-spk (up:x-only (up:compressed-pubkey (tk (w:even-y-privkey (tk priv)))))))
         (n (nd:make-node :priv (tk priv) :bus (w-bus w) :height-fn (lambda () *height*)
                          :data-dir (and dir (format nil "/tmp/cl-deposits-acquire-~a/~a-~a/" *acq-run* (w-name w) priv))
                          :chain-fn (lambda (txid vout &optional (mempool t)) (declare (ignore mempool)) (w-utxo w txid vout))
                          :tx-fn (lambda (txid) (let ((e (gethash txid (w-txs w)))) (and e (values (first e) (confs w txid)))))
                          :tx-confs-fn (lambda (txid) (confs w txid))
                          :broadcast-fn (lambda (b) (w-broadcast w b))
                          :utxos-fn (lambda (addr) (declare (ignore addr))
                                      (loop for k being the hash-keys of (w-utxos w) using (hash-value u)
                                            when (and (equalp (third u) spk) (not (gethash k (w-spent w))))
                                              collect (list :txid (first u) :vout (cdr k) :sats (second u) :confirmations (confs w (first u))))))))
    (when dir (nd:load-data-dir n))
    n))

(defun w-restart (w n priv)
  "NODE N's process dies; a fresh one loads its data dir."
  (nd:stop-node n)
  (let ((m (w-node w priv :dir t)))
    (setf (w-nodes w) (substitute m n (w-nodes w)))
    ;; what a new process does not remember
    (maphash (lambda (k v) (declare (ignore v)) (when (equalp (car k) (nd:node-pubkey m)) (remhash k nd::*acquisition-plans*))) nd::*acquisition-plans*)
    (maphash (lambda (k v) (declare (ignore v)) (when (equalp (car k) (nd:node-pubkey m)) (remhash k nd::*acquisition-asked*))) nd::*acquisition-asked*)
    m))

(defun gen-priv (w i) (+ 10000000000000000000 (* 1000 (sxhash (w-name w))) (* 7919 i)))
(defun base (n w) (nd:find-record n (w-id w)))
(defun winner-fork (w n) (loop for f in (nd::forks-of n (w-id w)) when (nd::fork-op f :dispute-acquire) return f))
(defun winner (w) (find-if (lambda (n) (let ((f (nd:find-fork n (w-id w) (nd:node-pubkey n)))) (and f (nd::fork-op f :dispute-acquire)))) (w-nodes w)))
(defun last-log (n text) (find-if (lambda (l) (search text l)) (nd::node-log n)))

(defun add-outsider (w i &key (advertise t) dir)
  "A node that operates a ledger of its own and has nothing to do with W's."
  (let* ((n (w-node w (gen-priv w i) :dir dir)) (l (nd:open-ledger n :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex n)))))
    (when advertise
      (bus:bus-publish (w-bus w) (w:advertisement-event (nd::node-keypair n) (w:json-object "ledger_id" (nd:record-id-hex l) "operator_pubkey" (nd:node-pubkey-hex n))
                                                        :network (nd::node-network n))))
    n))

(defun acquired-world (name &key dirs exit members (membership 100))
  "A ledger of node 0's with MEMBERS (3) others in its quorum, a funded deposit (and, with EXIT, an
   unpaid exit request), let lapse, confiscated by its members and claimed by one of them.  Every
   node then holds the winner's DisputeAcquire on a confirmed claim and nobody has done anything more."
  (let* ((w (make-world :name name :bus (bus:make-mock-bus))) (n (1+ (or members 3)))
         (nodes (loop for i below n collect (w-node w (gen-priv w i) :dir dirs)))
         (a (first nodes)) (ms (rest nodes)))
    (setf (w-nodes w) nodes *height* 1000)
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (w-fund w (nd:node-pubkey m) 50000 (lot:key-path-spk (up:x-only (nd:node-pubkey m)))))
    (let* ((la (nd:open-ledger a :reserves-id (format nil "genesis:~a" name) :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
      (setf (w-id w) id (w-la w) la)
      (dolist (m ms) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks membership))
      (let* ((r (nd:prepare-quorum a la :expiry-blocks membership)) (txid (w-fund w (hx "aa") 39000 (rs:reserves-spk r))))
        (nd:begin-quorum a la :funding-txid txid :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000))
      (setf (w-wallet w) (nd:make-wallet :priv (tk (gen-priv w 99)) :bus (w-bus w)) (w-dep w) (nd:wallet-open-deposit (w-wallet w) id))
      (nd:credit-onchain a la (w-dep w) 3000000 :txid (u:sha256 (hx "c0")))
      (when exit
        (setf (w-exit-addr w) (nd::our-target-address a))
        (nd:wallet-exit (w-wallet w) id (w-dep w) 1000000 (w-exit-addr w) :height *height*))
      (setf (w-expiry w) (lg:ledger-quorum-expiry (nd:record-ledger la)))
      (setf *height* (+ (w-expiry w) 4))
      (dolist (m ms) (nd:dispute-expired-quorums m :grace 3))
      (dolist (m ms) (nd:drive-disputes m))
      (mine w 1)
      (setf *height* (max *height* (1+ (nd:dispute-arm-closes (first ms) (nd:find-record (first ms) id)))))
      (loop repeat 8 until (winner w) do (dolist (m ms) (nd:drive-disputes m)) (mine w 1))
      (mine w 1)
      (loop repeat 2 do (dolist (m ms) (nd:drive-disputes m)))
      (unless (winner w) (error "no winner")))
    w))

(defun drive-all (w &optional (rounds 1)) (loop repeat rounds do (dolist (n (w-nodes w)) (nd::drive-acquisition-rotations n)) (mine w 1)))

(defun followers-agree-p (w &optional (nodes (w-nodes w)))
  (let ((tips (mapcar (lambda (n) (lg:ledger-chain-tip (nd:record-ledger (base n w)))) nodes)))
    (every (lambda (x) (equalp x (first tips))) tips)))

;;; The exact states a pass logs depend on the draw; everything checked below does not.
(defvar *w* nil)

(with-gate ("acquisition: the winner rotates its claim into a fresh quorum by itself; every node follows")
  (let* ((w (acquired-world "basic")) (out (add-outsider w 50)) (win (winner w)) (id (w-id w)) (us (nd:node-pubkey win))
         (claim (op:field (nth-value 1 (nd::fork-op (winner-fork w win) :dispute-acquire)) :claim-txid))
         (acq-height (up:update-block-height (nd::fork-op (winner-fork w win) :dispute-acquire))))
    (check "before: the ledger has no quorum" (null (lg:ledger-quorum-members (nd:record-ledger (winner-fork w win)))))
    (check-equal "its rotation is due 72 blocks after the DisputeAcquire (service_response_blocks, none declared)"
                 (nd::acquisition-deadline (winner-fork w win)) (+ acq-height 72))
    (check "before: a wallet's request is answered, not left to time out"
           (handler-case (progn (nd:wallet-balance (w-wallet w) id (w-dep w)) nil) (nd:node-error (e) (search "custody" (princ-to-string e)))))
    (nd::drive-acquisition-rotations win)
    (check "the claim output is spent into the new vault" (null (w-utxo w claim 0)))
    (check "and nothing is recorded while that is unconfirmed: no phantom" (and (winner-fork w win) (null (nd::rotated-acquire-p (winner-fork w win)))))
    (mine w 1)
    (nd::drive-acquisition-rotations win)
    (check "nor at fewer confirmations than a cosigner asks" (and (winner-fork w win) (null (nd::rotated-acquire-p (winner-fork w win)))))
    (drive-all w 4)
    (let* ((b (base win w)) (l (nd:record-ledger b)) (qu (nd::record-latest b :quorum-begin)) (qo (op:update-op qu)))
      (check "the winner's fork is the ledger now, owned" (and (null (winner-fork w win)) (nd:record-owned-p b) (not (nd:record-fork-p b))))
      (check-equal "operated by the winner, its quorum active" (list (equalp (lg:ledger-operator-key l) us) (lg:ledger-quorum-state l)) '(t :active))
      (check "the vault it names exists, at the amounts it records"
             (let ((i (w-utxo w (op:field qo :new-outpoint-txid) 0)))
               (and i (= (getf i :value-sats) (floor (+ (op:field qo :amount) (op:field qo :collateral-amount)) 1000)))))
      (check "recorded inside the deadline" (<= (up:update-block-height qu) (+ acq-height 72)))
      (check "reserves cover what is owed" (>= (lg:ledger-reserves-amount l) (lg:total-obligations l)))
      (check "collateral meets the floor" (lg:collateral-meets-floor-p (lg:ledger-reserves-amount l) (lg:ledger-collateral-amount l) 2000))
      (check "a majority of the new quorum cosigned it" (>= (length (up:update-cosignatures qu)) (lg:majority-threshold (length (lg:ledger-quorum-members l)))))
      (check "the deposed operator is not seated" (not (member (nd:node-pubkey (first (w-nodes w))) (op:field qo :quorum-members) :test #'equalp)))
      (check "the winner is not a member of its own quorum" (not (member us (op:field qo :quorum-members) :test #'equalp))))
    (check "a quorum of three leaves the winner two: the third is an operator the relays advertise"
           (member (nd:node-pubkey out) (lg:ledger-quorum-members (nd:record-ledger (base win w))) :key #'lg:member-pubkey :test #'equalp))
    (push out (w-nodes w))   ; it held nothing of this ledger until it was asked
    (check "every node's base is the winner's chain, at its tip" (followers-agree-p w))
    (check "the deposed operator no longer operates it" (not (nd:record-owned-p (base (second (w-nodes w)) w))))
    ;; normal service
    (check-equal "the wallet reads its balance from the new operator" (nd:wallet-balance (w-wallet w) id (w-dep w)) 3000000)
    (let ((d2 (nd:wallet-open-deposit (nd:make-wallet :priv (tk (gen-priv w 98)) :bus (w-bus w)) id)))
      (multiple-value-bind (tid pre) (nd:wallet-transfer (w-wallet w) id (w-dep w) d2 50000 :height *height*)
        (nd:wallet-complete-transfer (w-wallet w) id tid pre))
      (check-equal "a transfer settles, cosigned by the new quorum"
                   (lg:deposit-balance (lg:find-deposit (nd:record-ledger (base win w)) d2)) 50000))
    (check "and every replica follows it" (followers-agree-p w))
    (check "a replay of the whole chain gives the live state"
           (string= (lg:encode-state (nd::%replay-at (base win w) (lg:ledger-sequence (nd:record-ledger (base win w))) :below t))
                    (lg:encode-state (nd:record-ledger (base win w)))))
    (setf *w* w)))
