;;;; inspect/offer-evidence-vector-test.lisp — inspect/vectors/offer_evidence.json (gen-offer-evidence.lisp),
;;;; shared with deposits-rust: the verdict on an uncredited payment's evidence (DEP-06 §The payment,
;;;; §The cosigner) against one history and one chain view.
(in-package #:cl-deposits.test)

(defun vector-chain (c)
  "The chain view C (a case's \"chain\") gives, to whoever asks."
  (let ((answer (and c (w:jget c "answer"))))
    (lambda (txid vout block)
      (declare (ignore txid vout block))
      (cond ((null c) (error "nothing to ask the chain"))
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
                 (fr:verify-proof proof :history (cdr (assoc (w:jget c "history") histories :test #'string=)) :output-in-block (vector-chain chain))
               (check-equal (format nil "~a~@[ (~a)~]" (w:jget c "name") why)
                            (list (cond (ok "proven") (unknown "no verdict") (t "invalid")) (and (integerp ok) ok))
                            (list (w:jget c "verdict") (let ((s (w:jget c "sats"))) (and (integerp s) s))))))
    (check-equal "every case" n 57)))
(report)
