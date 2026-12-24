;;;; inspect/acquire-author-test.lisp — a DisputeAcquire binds only when the claim it names is its
;;;; author's own (DEP-06 §Phase 4 "An acquire binds once its claim confirms").  Vector
;;;; inspect/vectors/acquire_author.json (gen-acquire-author.lisp), shared with deposits-rust; and
;;;; whole nodes a lottery's loser tries to take the ledger from.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defvar *av* (w:parse-json (uiop:read-file-string (vector-path "acquire_author.json"))))
(defun av-tx (hex) (btx:parse-tx (cl-consensus.wire:make-reader (hx hex))))
(defun av-rpc (txid) (reverse (hx txid)))

(with-gate ("whose claim it is: the shared vector")
  (loop for c across (w:jget *av* "cases")
        for name = (w:jget c "name")
        do (let* ((txs (map 'list (lambda (x) (cons (av-tx (w:jget x "hex")) (eq t (w:jget x "confirmed")))) (w:jget c "txs")))
                  (view (lambda (id) (let ((e (find id txs :key (lambda (e) (btx:tx-txid (car e))) :test #'equalp))) (and e (values (car e) (cdr e))))))
                  (claim (av-rpc (w:jget c "claim_txid"))) (tx (funcall view claim)))
             (multiple-value-bind (v round)
                 (nd::judge-own-acquire view (map 'list (lambda (o) (list (av-rpc (w:jget o "txid")) (w:jget o "vout"))) (w:jget c "vaults"))
                                        claim (hx (w:jget c "author")) (hx (w:jget c "new_custodian")))
               (check-equal name (string-downcase (symbol-name v)) (w:jget c "reason"))
               (check-equal (format nil "~a: its round" name) (or round 0) (w:jget c "round"))
               (check-equal (format nil "~a: custody moves" name) (and (eq v :binds) (>= round (w:jget c "min_round"))) (eq t (w:jget c "moves_custody")))
               (let ((who (w:jget c "claimant")) (w (first (btx:tx-witnesses tx))))
                 (check-equal (format nil "~a: the claimant" name) (let ((k (and w (lot:claim-claimant w)))) (if k (u:bytes->hex k) "")) who))))))

(with-gate ("a witness that is no claim's names nobody")
  (let* ((c (aref (w:jget *av* "cases") 0)) (tx (av-tx (w:jget (aref (w:jget c "txs") 1) "hex"))) (w (first (btx:tx-witnesses tx)))
         (n (length w)) (leaf (nth (- n 2) w)))
    (check "the claim's own does" (lot:claim-claimant w))
    (check "and with an annex after it" (lot:claim-claimant (append w (list (hx "5001")))))
    (check "its leaf with any one byte changed is no claim leaf, unless the byte is in a key or a hash"
           (loop for i below (length leaf)
                 for bad = (let ((l (copy-seq leaf))) (setf (aref l i) (logxor 1 (aref l i))) l)
                 for who = (lot:claim-claimant (append (subseq w 0 (- n 2)) (list bad (car (last w)))))
                 count who into named
                 finally (return (= named (* 3 (+ 20 32))))))
    (check "nor cut short, nor empty"
           (and (loop for i below (length leaf) never (lot:claim-claimant (append (subseq w 0 (- n 2)) (list (subseq leaf 0 i) (car (last w))))))
                (null (lot:claim-claimant '())) (null (lot:claim-claimant (list (hx "00"))))))))

(defun relay-custodian (updates txs)
  "The custodian a stranger reads off UPDATES (SETTLED-UPDATES' judge on its own chain view)."
  (let ((node (nd:make-node :priv (tk 424242424242424242) :bus (bus:make-mock-bus) :height-fn (lambda () 1000000)
                            :tx-fn (lambda (txid) (let ((e (find txid txs :key #'btx:tx-txid :test #'equalp))) (and e (values e 6)))))))
    (u:bytes->hex (nd::custody-operator (nd::custody-of updates :binds (nd::acquire-judge node))))))

(with-gate ("the ledger, read off the relays: false updates move nothing")
  (flet ((ups (k) (map 'list (lambda (h) (up:decode-update (hx h))) (w:jget *av* "ledger" k))))
    (let ((txs (map 'list (lambda (e) (av-tx (w:jget e "hex"))) (w:jget *av* "ledger" "txs"))) (held (ups "updates")) (false (ups "false_updates")) (id (w:jget *av* "ledger" "custodian")))
      (check-equal "the winner's" (relay-custodian held txs) id)
      (check-equal "with the thief's after them" (relay-custodian (append held false) txs) id)
      (check-equal "or before" (relay-custodian (append false held) txs) id))))

;;; ---------------------------------------------------------------------------
;;; Whole nodes.  The loser has yielded; its fork takes its own acquire all the same (the advantage
;;; rule's fold).

(defun false-acquire (w thief)
  "THIEF appends to its own fork a DisputeAcquire naming the winner's claim, as the winner's does."
  (let* ((id (w-id w)) (win (winner w)) (o (op:update-op (nd::fork-op (nd:find-fork win id (nd:node-pubkey win)) :dispute-acquire)))
         (tf (nd:find-fork thief id (nd:node-pubkey thief))))
    (nd::commit-update thief tf (nd::new-update thief tf (append (list :type :dispute-acquire :new-custodian (nd:node-pubkey thief))
                                                                (loop for k in '(:claim-txid :new-reserves-address :confiscation-txid) append (list k (op:field o k))))))
    (clrhash nd::*unconfirmed-claims*)
    tf))

(defun kept-p (w win)
  "WIN operates W's ledger under a quorum begun since its DisputeAcquire."
  (let ((b (base win w)))
    (and (nd:record-owned-p b) (equalp (lg:ledger-operator-key (nd:record-ledger b)) (nd:node-pubkey win)) (nd::record-latest b :dispute-acquire)
         (eq (lg:ledger-quorum-state (nd:record-ledger b)) :active) (not (nd::custody-acquired-p b)))))

(dolist (which '(0 1))   ; whichever of them the tables list first
  (with-gate ((format nil "loser ~a names the winner's claim: the winner keeps the ledger" which))
    (let* ((w (acquired-world (format nil "false~a" which))) (id (w-id w)) (win (winner w)) (thief (nth which (remove win (rest (w-nodes w))))))
      (check-equal "the loser has yielded" (lg:ledger-dispute-state (nd:record-ledger (nd:find-fork thief id (nd:node-pubkey thief)))) :tombstoned)
      (progn
        (check "its fork takes the acquire" (nd::fork-op (false-acquire w thief) :dispute-acquire))
        (dolist (n (w-nodes w))
          (check-equal (format nil "node ~a: only the winner's fork binds" (position n (w-nodes w)))
                       (loop for f in (nd::forks-of n id) when (nd::acquire-binds-p n f) collect (u:bytes->hex (nd::record-fork-operator f)))
                       (list (nd:node-pubkey-hex win))))
        (check "the winner reads no custody moved from it" (null (nd::custody-moved-to win (base win w))))
        )
      (let ((out (add-outsider w 50))) (drive-all w 6) (push out (w-nodes w)))
      (check "the winner's quorum begins" (kept-p w win))
      (check "and the thief's fork is history: it stands in for no later dispute"
             (notany (lambda (n) (nd:live-fork n id (nd:node-pubkey thief))) (remove thief (w-nodes w))))
      (check "and every node follows it" (every (lambda (n) (equalp (lg:ledger-operator-key (nd:record-ledger (base n w))) (nd:node-pubkey win))) (w-nodes w))))))

(with-gate ("the thief seats a quorum of its own over a coin of its own: no honest member joins or cosigns it")
  (let* ((w (acquired-world "seated")) (id (w-id w)) (win (winner w)) (thief (first (remove win (rest (w-nodes w))))) (tf (false-acquire w thief)) (out (add-outsider w 50)))
    (remhash (nd::fork-key id (nd:node-pubkey win)) (nd::node-ledgers thief))   ; its own node would not do this
    (let ((joined (loop for m in (list win (find-if (lambda (m) (not (member m (list win thief (first (w-nodes w)))))) (w-nodes w)) out)
                        count (handler-case (nd:add-member thief tf (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100)
                                (nd:node-error () nil)))))
      (check-equal "none consents" joined 0))
    (push out (w-nodes w))
    (drive-all w 6)
    (check "the winner's quorum begins and the ledger is its" (kept-p w win))))

(report)
