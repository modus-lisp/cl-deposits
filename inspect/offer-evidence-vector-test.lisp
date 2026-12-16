;;;; inspect/offer-evidence-vector-test.lisp — inspect/vectors/offer_evidence.json (gen-offer-evidence.lisp),
;;;; shared with deposits-rust: the verdict on an uncredited payment's evidence (DEP-06 §The payment,
;;;; §The cosigner) against one history and one chain view.
(in-package #:cl-deposits.test)

(defun vector-chain (c)
  "The chain view C (a case's \"chain\") gives, to whoever asks; of a migration, output 0 is the source's vault."
  (let ((answer (and c (w:jget c "answer"))))
    (lambda (txid vout block)
      (declare (ignore txid block))
      (cond ((null c) (error "nothing to ask the chain"))
            ((and (string= answer "paid") (eql vout 0) (stringp (w:jget c "vault"))) (values :paid (w:jget c "height") (hx (w:jget c "vault")) 39000))
            ((string= answer "paid") (values :paid (w:jget c "height") (hx (w:jget c "script")) (w:jget c "sats")))
            ((string= answer "absent") :absent)
            ((string= answer "no_block") (values :no-block (w:jget c "tip")))
            (t (values :unread "down"))))))

(with-gate ("DEP-06 offer evidence: the shared vector")
  (let* ((v (w:parse-json (uiop:read-file-string (vector-path "offer_evidence.json")))) (n 0)
         (histories (loop for k being the hash-keys of (w:jget v "histories") using (hash-value us)
                          collect (cons k (map 'list (lambda (u) (up:decode-update (hx u))) us)))))
    (loop for c across (w:jget v "cases")
          for proof = (fr:json->proof (w:jget c "proof"))
          for chain = (let ((x (w:jget c "chain"))) (and (hash-table-p x) x))
          do (incf n)
             (check-equal (format nil "~a: its hash" (w:jget c "name")) (u:bytes->hex (fr:proof-hash proof)) (w:jget c "hash"))
             (multiple-value-bind (ok why unknown)
                 (fr:verify-proof proof :history (cdr (assoc (w:jget c "history") histories :test #'string=)) :output-in-block (vector-chain chain)
                                   ;; the source ledger's chain, as verified
                                   :source-chains (lambda (id carried) (declare (ignore id carried))
                                                    (list (list (up:decode-update (hx (fr::e proof :source-notice-update))) (up:decode-update (hx (fr::e proof :source-qb-update)))))))
               (check-equal (format nil "~a~@[ (~a)~]" (w:jget c "name") why)
                            (list (cond (ok "proven") (unknown "no verdict") (t "invalid")) (and (integerp ok) ok))
                            (list (w:jget c "verdict") (let ((s (w:jget c "sats"))) (and (integerp s) s))))))
    (check-equal "every case" n 63)))
;;; offer_confiscation.json (gen-offer-confiscation.lisp): the bytes that pay those debts, rebuilt by a
;;; stranger to the ledger from what the relays and its own chain hold.
(defvar *oc* (w:parse-json (uiop:read-file-string (vector-path "offer_confiscation.json"))))
(defun oc (&rest keys) (let ((v *oc*)) (dolist (k keys v) (setf v (w:jget v k)))))

(defun oc-node (height &key (answer (lambda (a) a)))
  "A stranger whose chain is the vector's at HEIGHT; ANSWER edits what it says of a payment."
  (let ((txs (map 'list (lambda (e) (cons (btx:parse-tx (cl-consensus.wire:make-reader (hx (w:jget e "hex")))) (w:jget e "height"))) (oc "txs"))))
    (labels ((tx-at (txid) (find-if (lambda (e) (and (<= (cdr e) height) (equalp (btx:tx-txid (car e)) txid))) txs))
             (spent (txid vout) (some (lambda (e) (and (<= (cdr e) height) (some (lambda (i) (and (equalp (btx:txin-prev-hash i) txid) (= (btx:txin-prev-index i) vout)))
                                                                                  (coerce (btx:tx-inputs (car e)) 'list))))
                                      txs)))
      (nd:make-node :priv (tk 424242424242424242) :bus (bus:make-mock-bus) :height-fn (lambda () height)
                    :chain-fn (lambda (txid vout &optional mempool) (declare (ignore mempool))
                                (let ((e (tx-at txid)))
                                  (when (and e (not (spent txid vout)))
                                    (let ((o (elt (btx:tx-outputs (car e)) vout)))
                                      (list :value-sats (btx:txout-value o) :spk (btx:txout-script o) :confirmations (1+ (- height (cdr e))))))))
                    :tx-fn (lambda (txid) (let ((e (tx-at txid))) (and e (values (car e) (1+ (- height (cdr e)))))))
                    :tx-confs-fn (lambda (txid) (let ((e (tx-at txid))) (if e (1+ (- height (cdr e))) 0)))
                    :output-in-block
                    (lambda (txid vout block)
                      (let ((p (find (u:bytes->hex block) (oc "payments") :key (lambda (p) (w:jget p "block")) :test #'string=)) (e (tx-at txid)))
                        (values-list (funcall answer (cond ((null p) (list :no-block height))
                                                           ((or (null e) (/= (cdr e) (w:jget p "height"))) (list :absent))
                                                           (t (let ((o (elt (btx:tx-outputs (car e)) vout))) (list :paid (cdr e) (btx:txout-script o) (btx:txout-value o)))))))))))))

(with-gate ("DEP-06 confiscation obligations from offer evidence: the shared vector")
  (let* ((id (oc "ledger_id")) (updates (map 'list (lambda (u) (up:decode-update (hx u))) (oc "updates")))
         (then (subseq updates 0 (oc "dispute" "updates"))) (landed-at (oc "dispute" "landed" "height")))
    (flet ((built (node) (clrhash nd::*obligations-memo*)
             (let ((view (nd::dispute-view node id then)))
               (nd::unsigned-tx-hex (nd::build-confiscation view id :respectful (nd::view-respectful-p view id))))))
      (check-equal "the confiscation" (built (oc-node (oc "dispute" "height"))) (oc "dispute" "confiscation"))
      (check-signals "none while the chain is silent" nd:node-error (built (oc-node (oc "dispute" "height") :answer (constantly (list :unread "down")))))
      (check "another one where the chain holds none of the payments"
             (not (equal (handler-case (built (oc-node (oc "dispute" "height") :answer (constantly (list :absent)))) (nd:node-error () nil)) (oc "dispute" "confiscation")))))
    (let ((landed (find (oc "dispute" "landed" "txid") (map 'list (lambda (e) (btx:parse-tx (cl-consensus.wire:make-reader (hx (w:jget e "hex"))))) (oc "txs"))
                        :key (lambda (tx) (u:bytes->hex (reverse (btx:tx-txid tx)))) :test #'string=)))
      (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*) (clrhash nd::*obligations-memo*)
      (check "the spend that landed is it" (nd::rebuilt-confiscation-p (oc-node landed-at) id landed :spend-height landed-at :updates updates)))))

(report)
