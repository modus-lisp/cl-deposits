;;;; inspect/witness-cases.lisp — how inspect/vectors/witness_binding.json and the random cases of
;;;; compare-witness.sh are written: an operation with a witness in it, under a descriptor.
(in-package #:cl-deposits.test)
(defvar *cases* '())
(defun k (n) (u:bytes->hex (up:compressed-pubkey (tk n))))
(defun bytes (n b) (make-array n :element-type '(unsigned-byte 8) :initial-element b))
(defparameter *dep* (bytes 16 17)) (defparameter *tid* (bytes 32 34))
(defun exit-op (w) (list :type :exit-request :deposit-id *dep* :amount 1000000 :exit-address (u:cat (u:octets 0 20) (bytes 20 5)) :nonce 7 :expiry 5000 :witness w))
(defun rel-op (w) (list :type :transfer-complete :transfer-id *tid* :script-witness w))
(defun sig (n) (first (d17:sign-operation (exit-op '()) (tk n))))
(defun rsig (n) (first (d17::%sign-preimage (tk n) (d17:operation-preimage *tid* "transfer_release" `(("transfer_id" . (:bytes ,*tid*))) 0 #xffffffff))))
(defun high (s) (u:cat (subseq s 0 32) (u:int->be (- secp256k1-fast:*secp256k1-n* (u:be->int s :start 32)) 32)))
(defun h (b) (u:bytes->hex (u:sha256 b)))
(defun out (name kind d w ok &rest more)
  (push (apply #'w:json-object "name" name "kind" kind "descriptor" d
               "operation" (u:bytes->hex (op:encode-operation (if (string= kind "deposit") (exit-op w) (rel-op w)))) "authorized" (case ok ((nil) :false) (:unjudged "unjudged") (t t)) more) *cases*))
(defmacro dep (name d w ok) `(out ,name "deposit" ,d ,w ,ok))
(defmacro rel (name d w ok) `(out ,name "release" ,d ,w ,ok))
;; What a descriptor reads (DEP-16 §Value functions): of the deposit before the operation, at the height.
;; A case without one: nothing in the deposit, at height 100.  OK is T, NIL or :UNJUDGED.
(defun state (&key (balance 0) (last-signed-activity 0) (opened-at-block 0) (height 100))
  (w:json-object "balance" balance "last_signed_activity" last-signed-activity "opened_at_block" opened-at-block "height" height))
(defun state-of (c)
  "A case's state, read from the vector, as a plist."
  (let ((s (gethash "state" c)))
    (if s
        (list :balance (gethash "balance" s) :last-signed-activity (gethash "last_signed_activity" s)
              :opened-at-block (gethash "opened_at_block" s) :height (gethash "height" s))
        (list :balance 0 :last-signed-activity 0 :opened-at-block 0 :height 100))))
(defun judge-case (kind d o st)
  "T, NIL or :UNJUDGED: what the ledger rules make of operation O under D, of KIND deposit or release, in state ST."
  (if (string= kind "deposit")
      (multiple-value-bind (ok unread)
          (cl-deposits.conformance:authorized-p o (lg::make-deposit :id (op:field o :deposit-id) :descriptor d :balance (getf st :balance)
                                                                    :last-signed-activity (getf st :last-signed-activity)
                                                                    :opened-at-block (getf st :opened-at-block))
                                                (getf st :height))
        (cond (unread :unjudged) (ok t) (t nil)))
      (and (lg::completion-satisfied-p d (op:field o :script-witness) :transfer-id (op:field o :transfer-id) :height (getf st :height)) t)))
(defun write-cases (file head)
  "HEAD, then the cases, to FILE."
  (with-open-file (s file :direction :output :if-exists :supersede)
    (format s "{~a \"cases\": [~%~{  ~a~^,~%~}~% ]}~%" head
            (mapcar (lambda (c) (let ((text (w:json c)) (no "\"authorized\":\"FALSE\""))   ; W:JSON has no false
                                  (let ((at (search no text))) (if at (concatenate 'string (subseq text 0 at) "\"authorized\":false" (subseq text (+ at (length no)))) text))))
                    (reverse *cases*)))))
