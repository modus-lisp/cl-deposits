;;;; inspect/gen-offer-confiscation.lisp — writes inspect/vectors/offer_confiscation.json, shared with
;;;; deposits-rust: the confiscation of a ledger whose operator left three payments uncredited, two of
;;;; them to one deposit, on a ledger that never accepted a migration (DEP-06 §Confiscation
;;;; obligations).  One member's fork has a fourth on record, between strangers, under an offer the operator
;;;; never signed: it is owed nothing.  Whole nodes make it (inspect/acquire-world.lisp).  Run after harness.lisp.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(defvar *drawn* 0)
(defun nd::random-aux () (u:sha256 (hx (format nil "~8,'0x" (incf *drawn*)))))   ; a vector, not a wallet

(multiple-value-bind (w ms proofs) (owed-world "owed" :lie t)
  (let* ((id (w-id w)) (m (first ms)) (b (base m w)) (hex #'u:bytes->hex) (txid (lambda (x) (u:bytes->hex (reverse x))))
         (updates (map 'vector (lambda (u) (funcall hex (up:encode-update u))) (nd::ledger-updates-from-relays (first (w-nodes w)) id))))
    (multiple-value-bind (tx lottery prevouts reserves tier rungs) (nd::build-confiscation m id :respectful (nd::dispute-respectful-p m id))
      (declare (ignore prevouts reserves tier))
      (multiple-value-bind (r vtxid vout) (nd::disputed-reserves m b)
        (declare (ignore r))
        (let ((facts (list "updates" (length updates) "height" *height* "vault" (w:json-object "txid" (funcall txid vtxid) "vout" vout)
                           "fork_point" (nd::dispute-last-valid-seq m id)
                           "armers" (coerce (sort (mapcar (lambda (p) (funcall hex (lot:participant-pubkey p))) (lot:lottery-participants lottery)) #'string<) 'vector)
                           "confiscation" (nd::unsigned-tx-hex tx)
                           "confiscation_txids" (map 'vector (lambda (x) (funcall txid (btx:tx-txid x))) rungs))))
          (unless (second-winner w ms) (error "no winner"))
          (let* ((spend (gethash (okey vtxid vout) (w-spent w))) (landed (second (gethash spend (w-txs w))))
                 (paid (mapcar (lambda (p) (hx (fr::e p :txid))) proofs))
                 (txs (sort (loop for e being the hash-values of (w-txs w) when (and (second e) (<= (second e) landed)) collect e)
                            (lambda (a b) (or (< (second a) (second b)) (and (= (second a) (second b)) (u:bytes< (btx:tx-txid (first a)) (btx:tx-txid (first b)))))))))
            (with-open-file (o (vector-path "offer_confiscation.json") :direction :output :if-exists :supersede)
              (write-string
               (w:json (w:json-object "ledger_id" id "updates" updates
                                      "txs" (map 'vector (lambda (e) (w:json-object "height" (second e) "hex" (funcall hex (btx:serialize-tx (first e))))) txs)
                                      "payments" (map 'vector (lambda (p) (w:json-object "txid" (funcall txid p) "block" (funcall hex (w-block (second (gethash p (w-txs w))))) "height" (second (gethash p (w-txs w))))) paid)
                                      "dispute" (apply #'w:json-object (append facts (list "landed" (w:json-object "txid" (funcall txid spend) "height" landed))))))
               o)
              (terpri o))))))))
