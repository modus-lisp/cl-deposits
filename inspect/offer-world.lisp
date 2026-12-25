;;;; inspect/offer-world.lisp — whole nodes over a mock bus and a mock chain that mines, and a live
;;;; ledger whose wallet pays the operator's offers (OFFER-WORLD).  For inspect/offer-evidence-test.lisp.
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

(defvar *forks* (make-hash-table) "height -> two hex digits: the block there was replaced by another.")
(defun w-block (height) (u:sha256 (hx (format nil "~8,'0x~@[~a~]" height (gethash height *forks*)))))

(defvar *block-reads* 0 "How many blocks a node's chain was asked to read whole.")
(defvar *utxo-scans* 0 "How many UTXO-set scans a node's chain was asked for.")
(defun w-block-outputs (w height)
  "ND:NODE-BLOCK-OUTPUTS-FN over W's chain: the block at HEIGHT, its parent, every output in it."
  (when (<= height *height*)
    (incf *block-reads*)
    (values (w-block height) (w-block (1- height))
            (loop for e being the hash-values of (w-txs w) using (hash-key txid)
                  when (eql (second e) height)
                    append (loop for o in (btx:tx-outputs (first e)) for i from 0
                                 collect (list txid i (btx:txout-value o) (btx:txout-script o)))))))


(defvar *chain-read* t "Whether a node's chain answers what it holds at an output.")

(defun w-output (w)
  "FR:NO-CHAIN-VIEW's contract over W's chain, whose block at each height is W-BLOCK of it."
  (lambda (txid vout block)
    (let* ((e (gethash txid (w-txs w)))
           (h (if block
                  (position block (loop for h to *height* collect (w-block h)) :test #'equalp)
                  (or (and e (second e) (<= (second e) *height*) (second e)) -1))))   ; of no block: whichever holds it
      (cond ((not *chain-read*) (values :unread "the chain is down"))
            ((null h) (values :no-block *height*))
            ((and e (eql (second e) h) (nth vout (btx:tx-outputs (first e))))
             (let ((o (nth vout (btx:tx-outputs (first e))))) (values :paid h (btx:txout-script o) (btx:txout-value o))))
            (t :absent)))))

(defun w-node (w priv &key dir)
  (let* ((spk (nd::p2tr-spk (up:x-only (up:compressed-pubkey (tk (w:even-y-privkey (tk priv))))) (u:octets)))
         (n (nd:make-node :priv (tk priv) :bus (w-bus w) :height-fn (lambda () *height*)
                          :data-dir (and dir (scratch "cl-deposits-offer-~a/~a-~a/" *acq-run* (w-name w) priv))
                          :chain-fn (lambda (txid vout &optional (mempool t)) (declare (ignore mempool)) (w-utxo w txid vout))
                          :tx-fn (lambda (txid) (let ((e (gethash txid (w-txs w)))) (and e (values (first e) (confs w txid)))))
                          :tx-confs-fn (lambda (txid) (confs w txid)) :output-in-block (w-output w)
                          :broadcast-fn (lambda (b) (w-broadcast w b))
                          :block-outputs-fn (lambda (h) (w-block-outputs w h))
                          ;; the coins at ADDR; our own when it is no address this world can read
                          :utxos-fn (lambda (addr)
                                      (incf *utxo-scans*)
                                      (loop with spk = (or (ignore-errors (nd:address->spk addr)) spk)
                                            for k being the hash-keys of (w-utxos w) using (hash-value u)
                                            when (and (equalp (third u) spk) (not (gethash k (w-spent w))))
                                              collect (list :txid (first u) :vout (cdr k) :sats (second u) :confirmations (confs w (first u))))))))
    (when dir (nd:load-data-dir n))
    n))

(defun w-restart (w n priv)
  "NODE N's process dies; a fresh one loads its data dir."
  (nd:stop-node n)
  (let ((m (w-node w priv :dir t)))
    (setf (w-nodes w) (substitute m n (w-nodes w)))
    m))

(defun gen-priv (w i) (+ 10000000000000000000 (* 1000 (sxhash (w-name w))) (* 7919 i)))

(defun base (n w) (nd:find-record n (w-id w)))

(defun last-log (n text) (find-if (lambda (l) (search text l)) (nd::node-log n)))

(defvar *res* 15600000 "msats of reserves the ledger opens with")

(defvar *res* 15600000 "msats of reserves the ledger opens with") (defvar *col* 23400000 "its collateral")
(defvar *credit* 3000000 "what it owes its depositor") (defvar *pledge* 50000 "sats a member is funded with")

(defun offer-world (name &key (members 3) dirs)
  "A live ledger of node 0's with MEMBERS others in its quorum for 1000 blocks: (values world operator
   its members its record), the wallet W-WALLET a depositor of it."
  (let* ((w (make-world :name name :bus (bus:make-mock-bus)))
         (nodes (loop for i to members collect (w-node w (gen-priv w i) :dir dirs))) (a (first nodes)) (ms (rest nodes)))
    (setf (w-nodes w) nodes *height* 1000)
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (let* ((la (nd:open-ledger a :reserves-id (format nil "genesis:~a" name) :reserves *res* :collateral *col*)))
      (setf (w-id w) (nd:record-id-hex la) (w-la w) la)
      (dolist (m ms) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 1000))
      (let* ((r (nd:prepare-quorum a la :expiry-blocks 1000)) (txid (w-fund w (hx "aa") (floor (+ *res* *col*) 1000) (rs:reserves-spk r))))
        (nd:begin-quorum a la :funding-txid txid :funding-vout 0 :amount-msats *res* :collateral-msats *col*))
      (setf (w-wallet w) (nd:make-wallet :priv (tk (gen-priv w 99)) :bus (w-bus w)) (w-dep w) (nd:wallet-open-deposit (w-wallet w) (w-id w)))
      (values w a ms la))))

(defun pay-offer (w offer sats &key (seed "a1"))
  "SATS to OFFER's address, confirmed in the next block: (values txid block)."
  (let ((txid (w-fund w (hx seed) sats (nd:address->spk (w:jget offer "funding_address")))))
    (incf *height*)
    (setf (second (gethash txid (w-txs w))) *height*)
    (values txid (w-block *height*))))

(defun offer-proof (w offer desc txid block sats &optional (vout 0))
  "The wallet's evidence that the operator's latest update leaves the payment uncredited."
  (fr:make-uncredited-offer-proof (w-id w) offer desc txid vout sats block 6 (first (nd:record-history (w-la w)))))

(defun owe (w sats seed &key (wallet (w-wallet w)))
  "A wallet pays SATS to an offer W's operator never credits: (list offer descriptor txid block sats)."
  ;; an honest operator credits what is owed before it signs anything that would prove it was left out
  (setf (getf (nd::node-adversary (first (w-nodes w))) :withhold-credit) t)
  (let ((offer (nd:wallet-make-offer wallet (w-id w) sats)))
    (multiple-value-bind (txid block) (pay-offer w offer sats :seed seed) (list offer (nd::wallet-descriptor wallet (w-id w)) txid block sats))))

(defun made-up-offer (w a signer address &key operator-key (id "01") (wallet (w-wallet w)) (min 1) (max 100000) (deadline 1500) (signed-address address))
  "An offer in A's name that A never made, with the cosignature of SIGNER (a private key).  It carries no
   operator's signature, or OPERATOR-KEY's, over SIGNED-ADDRESS."
  (let* ((zero (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)) (dep (op:deposit-id (nd::wallet-descriptor wallet (w-id w))))
         (oid (u:sha256 (hx id))) (mlh (u:sha256 (hx "02"))) (key (w:even-y-privkey signer)) (op33 (nd:node-pubkey a))
         (terms (lambda (address) (lg:offer-digest (w-id w) oid dep address deadline min max)))
         (signed (and operator-key (secp:schnorr-sign operator-key (funcall terms signed-address) zero)))
         (cosigned (secp:schnorr-sign key (if signed (lg:signed-offer-cosign-digest (funcall terms address) op33 signed mlh)
                                                                (lg:offer-cosign-digest (w-id w) oid dep op33 address deadline mlh))
                                                        zero)))
    (apply #'w:json-object "offer_id" (u:bytes->hex oid) "deposit_id" (u:bytes->hex dep) "operator_id" (u:bytes->hex op33)
           "funding_address" address "deadline_block" deadline "min_sats" min "max_sats" max "cosigner_pubkey" (u:bytes->hex (up:compressed-pubkey key))
           "cosigner_ledger_hash" (u:bytes->hex mlh) "cosign_signature" (u:bytes->hex cosigned)
           (and signed (list "operator_signature" (u:bytes->hex signed))))))

(defun spoiled (proof)
  "Copies of PROOF that anybody can make: each with its hash, and one thing the hash leaves out spoiled."
  (remove-if-not (lambda (c) (equalp (fr:proof-hash c) (fr:proof-hash proof)))
                 (append (loop for (k v) on (getf proof :evidence) by #'cddr
                               unless (eq k :source-chain)
                                 collect (let ((c (copy-list proof)) (ev (copy-list (getf proof :evidence))))
                                           (setf (getf ev k) (typecase v (string "00") (integer (1+ v)) (t (make-array 32 :element-type '(unsigned-byte 8) :initial-element 9)))
                                                 (getf c :evidence) ev)
                                           c))
                         (when (fr:migration-proof-p proof)
                           (loop for chain in '("00" #("zz") #("00")) collect (let ((c (copy-list proof))) (setf (getf c :evidence) (append (list :source-chain chain) (getf proof :evidence))) c))))))
