;;;; inspect/first-rotation-world.lisp — the world of the succession gates and of the removal with
;;;; a splice-in: a one-vault ledger on a chain the nodes can read, left vacant by a removal for fraud.

(in-package #:cl-deposits.test)

(defvar *height* 1000)

(defun fr-world (seed tag)
  "An operator, five keys (3 + 2) and two nodes new to the vault on one relay and one chain; the
   operator is removed for fraud and the removal's move confirmed.  Returns a plist."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (utxos (make-hash-table :test #'equal))                      ; "txid:vout" -> chain-fn's plist
         (confirmed (make-hash-table :test #'equalp))                 ; txid -> the height it confirmed at
         (sent (make-hash-table :test #'equalp))                      ; txid -> bytes broadcast
         (key (lambda (txid vout) (format nil "~a:~a" (u:bytes->hex txid) vout)))
         (cf (lambda (txid vout &optional mempool) (declare (ignore mempool)) (gethash (funcall key txid vout) utxos)))
         (txh (lambda (txid) (gethash txid confirmed)))
         (bh (lambda (h) (u:sha256 (u:int->be (+ seed h) 8))))
         (bf (lambda (bytes) (setf (gethash (btx:tx-txid (btx:parse-tx (cl-consensus.wire:make-reader bytes))) sent) bytes) t))
         (fund (lambda (txid vout sats &optional spk)
                 (setf (gethash (funcall key txid vout) utxos) (list* :value-sats sats :confirmations 6 (and spk (list :spk spk))))))
         (confirm (lambda (txid height)          ; mine a broadcast transaction
                    (let ((tx (btx:parse-tx (cl-consensus.wire:make-reader (or (gethash txid sent) (error "~a was not broadcast" (u:bytes->hex txid)))))))
                      (dolist (in (btx:tx-inputs tx)) (remhash (funcall key (btx:txin-prev-hash in) (btx:txin-prev-index in)) utxos))
                      (loop for out in (btx:tx-outputs tx) for i from 0
                            do (setf (gethash (funcall key txid i) utxos)
                                     (list :value-sats (btx:txout-value out) :confirmations 6 :spk (btx:txout-script out))))
                      (setf (gethash txid confirmed) height)
                      tx))))
    (flet ((node (k) (nd:make-node :priv (tk k) :bus bus :height-fn hf :chain-fn cf :tx-height-fn txh :block-hash-fn bh :broadcast-fn bf)))
      (let* ((a (node (+ seed 11111111111111115001)))
             (keys (loop for i from 1 to 5 collect (node (+ seed 22222222222222225002 (* i 1111)))))
             (fresh (loop for i from 1 to 2 collect (node (+ seed 33333333333333335003 (* i 1111)))))
             (la (nd:open-ledger a :reserves-id (format nil "genesis:first-rotation-~a" tag) :reserves 15600000 :collateral 23400000))
             (id (nd:record-id-hex la))
             (funding (u:sha256 (u:int->be seed 8))))
        (dolist (m (append keys fresh)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
        (loop for m in keys for i from 0
              do (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                        :role (if (< i 3) 0 1) :succession-max 100000000000))
        (funcall fund funding 1 39000)
        (nd:begin-quorum a la :funding-txid funding :funding-vout 1 :amount-msats 15600000 :collateral-msats 23400000 :ruleset "one-vault-v10")
        (let* ((w1 (nd:make-wallet :priv (tk (+ seed 55555555555555559977)) :bus bus)) (d1 (nd:wallet-open-deposit w1 id)))
          (nd:credit-onchain a la d1 10000000 :txid (u:sha256 (hx "f1c0ffee")))
          ;; the operator signs two updates onto its tip; each key's node judges the proof, and the
          ;; one whose turn it is records the removal
          (let* ((tip (first (nd:record-history la)))
                 (mk (lambda (tag)
                       (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                       :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip) :block-height *height*
                                                       :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
                         (up:sign-operator u (nd::node-priv a))
                         u)))
                 (proof (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) (funcall mk "01") (funcall mk "02")))
                 (first-key (find 0 keys :key (lambda (n) (nd::removal-turn n (nd:find-record n id) '())))))
            (dolist (n (remove first-key keys)) (nd::handle-operator-fraud n proof))
            (nd::handle-operator-fraud first-key proof)
            (let* ((removal (or (nd::record-latest (nd:find-record first-key id) :quorum-removal) (error "no removal was recorded")))
                   (txid (op:field (op:update-op removal) :new-outpoint-txid))
                   (h (+ *height* 2)))
              (funcall confirm txid h)
              (list :bus bus :a a :keys keys :fresh fresh :la la :id id :d1 d1 :removal removal :h h
                    :deciding (+ h 3)                                  ; signet: final_depth 3
                    :fund fund :confirm confirm :sent sent :bh bh))))))))

(defun fr-cosigned-twice (w bad)
  "A fault found during the vacancy of W's ledger: the operator since removed signed two updates
   at the sequence after its last tip, one onto that tip and one onto the update before it, and
   the key BAD cosigned both.  The proof, which convicts BAD: it cosigned on top of two updates."
  (let* ((a (getf w :a)) (vacating (getf w :removal))
         (before (nd::record-update-at (getf w :la) (1- (up:update-seq vacating)))))
    (flet ((mk (tag)
             (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes (getf w :id))
                                             :seq (up:update-seq vacating)
                                             :prev-hash (if (string= tag "03") (up:update-prev-hash vacating) (up:update-prev-hash before))
                                             :block-height (up:update-block-height vacating)
                                             :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
               (push (up:sign-cosignature u (nd::node-priv bad) (nd:node-pubkey bad) (nd::member-ledger-hash bad)) (up:update-cosignatures u))
               (up:sign-operator u (nd::node-priv a))
               u)))
      (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes (getf w :id)) (mk "03") (mk "04")))))
