;;;; inspect/bumped-rung-world.lisp — the world of the bumped-rung gate and of the vector
;;;; removal_bumped_rung.json: an operator and five keys over a mock bus, on a chain that takes
;;;; whichever rung of a move it is handed.

(in-package #:cl-deposits.test)

(defvar *height* 1000)

(defun br-world (seed tag &key (expiry-blocks 4320))
  "An operator and five keys (3 + 2) on one relay and one chain they can read, the first vault
   funded, for EXPIRY-BLOCKS, and a deposit credited.  Returns a plist."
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
          (nd:begin-quorum a la :funding-txid funding :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000 :ruleset "one-vault-v10"
                                 :expiry-blocks expiry-blocks)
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

(defun br-equivocation (a la id cosigners)
  "The operator A signs two updates of LA at the sequence after its tip, COSIGNERS both: one onto
   the tip and one onto the update before it (both onto the tip when nobody cosigns)."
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
    (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) (funcall mk "01") (funcall mk "02"))))
