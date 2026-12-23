;;;; inspect/seat-run6.lisp -- RUN 6 (not a gate): a lottery winner that never rotates.  It claims (output 0 to its
;;;; own key), spends the claim output to an address of its own, and seats nobody.  What every other party sees and
;;;; can do, block by block, and the thief's net.  Decision 62's "bigger hole".
(load (merge-pathnames "inspect/seat-world.lisp" (uiop:getcwd)))
(in-package #:cl-deposits.test)

(defun r6-val (w txid vout) (second (gethash (okey txid vout) (w-utxos w))))
(defun r6-logs (n since) (subseq (nd::node-log n) 0 (max 0 (- (length (nd::node-log n)) since))))
(defun r6-pass (w)
  (dolist (n (w-nodes w))
    (ignore-errors (nd:drive-disputes n)) (ignore-errors (nd::drive-acquisition-rotations n))
    (ignore-errors (nd:dispute-expired-quorums n :grace 3)) (ignore-errors (nd::watch-pass n))))

(with-gate ("RUN 6: a winner that never rotates and spends its claim output")
  (let* ((w (acquired-world "never-rotates" :exit t)) (win (winner w)) (id (w-id w)) (f (nd:find-fork win id (nd:node-pubkey win)))
         (acq (nd::record-latest f :dispute-acquire)) (claim (op:field (op:update-op acq) :claim-txid))
         (ctx (first (gethash claim (w-txs w)))) (ins (btx:tx-inputs ctx))
         (v (btx:txout-value (first (btx:tx-outputs ctx))))
         (in-vals (mapcar (lambda (i) (r6-val w (btx:txin-prev-hash i) (btx:txin-prev-index i))) ins))
         (deadline (nd::acquisition-deadline f))
         (members (remove win (rest (w-nodes w)))) (marks (mapcar (lambda (n) (length (nd::node-log n))) (w-nodes w))))
    (setf (getf (nd:node-adversary win) :withhold-acquisition-rotation) t)
    (format t "~&  ledger ~a: the deposed operator's vault held ~a + ~a msat; the depositor is owed ~a msat, ~a of it asked out~%"
            (subseq id 0 8) *res* *col* *credit* 1000000)
    (format t "~&  winner ~a; former members ~a~%" (h8 (nd:node-pubkey win)) (mapcar (lambda (n) (h8 (nd:node-pubkey n))) members))
    (format t "~&  claim ~a at height ~a: inputs ~a sats (lottery output, then the winner's pledge), output 0 = V = ~a sats~%"
            (subseq (u:bytes->hex (reverse claim)) 0 12) (second (gethash claim (w-txs w))) in-vals v)
    (format t "~&  output 0 pays the winner's key path alone: ~a~%"
            (equalp (btx:txout-script (first (btx:tx-outputs ctx))) (lot:key-path-spk (up:x-only (nd:node-pubkey win)))))
    (format t "~&  the acquire is at block ~a; the rotation is due by block ~a (service_response_blocks ~a)~%"
            (up:update-block-height acq) deadline (- deadline (up:update-block-height acq)))
    ;; the theft: one key, one input, to an address of its own
    (let* ((mine-spk (lot:key-path-spk (up:x-only (up:compressed-pubkey (gossamer:pooled-copy (u:sha256 (u:ascii->bytes "thief")))))))
           (tx (btx:make-tx :version 2 :locktime 0 :segwit-p t :witnesses (list nil)
                            :inputs (list (btx:make-txin :prev-hash claim :prev-index 0 :script (make-array 0 :element-type '(unsigned-byte 8)) :sequence #xfffffffd))
                            :outputs (list (btx:make-txout :value (- v 500) :script mine-spk))))
           (txid (w-broadcast w (btx:serialize-tx tx :witness nil))))
      (mine w 1)
      (format t "~&  block ~a: the winner spends output 0 to its own address (~a sats); confirmations ~a~%" *height* (- v 500) (confs w txid))
      (check "the claim output is gone" (null (w-utxo w claim 0))))
    ;; then everybody runs, past the deadline and on
    (loop for target in (list (1- deadline) (+ deadline 1) (+ deadline 144) (+ deadline 1008) (+ deadline 4032))
          do (loop while (< *height* target) do (mine w (min 50 (- target *height*))) (r6-pass w))
             (format t "~&  block ~a (deadline ~@d): forks open ~a; winner's chain tip seq ~a; QuorumBegins after the acquire ~a~%"
                     *height* (- *height* deadline)
                     (loop for n in members sum (length (remove-if (lambda (x) (eq x (nd:find-fork n id (nd:node-pubkey win)))) (nd::forks-of n id))))
                     (up:update-seq (nd::tip (or (nd:find-fork win id (nd:node-pubkey win)) (base win w))))
                     (count-if (lambda (u) (> (up:update-seq u) (up:update-seq acq))) (nd::record-updates-of (or (nd:find-fork win id (nd:node-pubkey win)) (base win w)) :quorum-begin))))
    (dolist (n members)
      (let* ((r (or (nd:find-fork n id (nd:node-pubkey win)) (base n w))) (l (nd:record-ledger r)))
        (format t "~&  member ~a: holds the ledger under ~a, quorum ~a, state ~a; its own forks of it: ~a~%"
                (h8 (nd:node-pubkey n)) (h8 (lg:ledger-operator-key l)) (length (lg:ledger-quorum-members l)) (lg:ledger-quorum-state l)
                (mapcar (lambda (x) (op:field (op:update-op (nd::record-latest x :dispute-enter)) :reason))
                        (remove-if-not (lambda (x) (nd::record-latest x :dispute-enter)) (remove r (nd::forks-of n id)))))
        (format t "~&    its log since the theft, what mentions the ledger: ~{~a~^ | ~}~%"
                (let ((xs (remove-if-not (lambda (s) (search (subseq id 0 8) s)) (r6-logs n (nth (position n (w-nodes w)) marks)))))
                  (mapcar (lambda (s) (subseq s 0 (min 160 (length s)))) (subseq xs 0 (min 6 (length xs))))))))
    ;; the depositor's wallet, with no replica
    (let* ((chain (reverse (nd:record-history (or (nd:find-fork win id (nd:node-pubkey win)) (base win w))))))
      (multiple-value-bind (l verified) (nd::verified-ledger chain id)
        (format t "~&  a wallet's verified-ledger: ~a updates taken, operator ~a, quorum ~a, pending exits ~a, the deposit's balance ~a msat~%"
                (length verified) (and l (h8 (lg:ledger-operator-key l))) (and l (length (lg:ledger-quorum-members l)))
                (and l (hash-table-count (lg:ledger-pending-exits l)))
                (and l (ignore-errors (lg:deposit-balance (lg:find-deposit l (w-dep w))))))))
    (format t "~&  the wallet asks the winner its balance: ~a~%" (handler-case (nd:wallet-balance (w-wallet w) id (w-dep w)) (error (e) (princ-to-string e))))
    (check "ran" t)))
(report)
