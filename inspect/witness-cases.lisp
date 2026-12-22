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
               "operation" (u:bytes->hex (op:encode-operation (if (string= kind "deposit") (exit-op w) (rel-op w)))) "authorized" (if ok t :false) more) *cases*))
(defmacro dep (name d w ok) `(out ,name "deposit" ,d ,w ,ok))
(defmacro rel (name d w ok) `(out ,name "release" ,d ,w ,ok))
(defun write-cases (file head)
  "HEAD, then the cases, to FILE."
  (with-open-file (s file :direction :output :if-exists :supersede)
    (format s "{~a \"cases\": [~%~{  ~a~^,~%~}~% ]}~%" head
            (mapcar (lambda (c) (let ((text (w:json c)) (no "\"authorized\":\"FALSE\""))   ; W:JSON has no false
                                  (let ((at (search no text))) (if at (concatenate 'string (subseq text 0 at) "\"authorized\":false" (subseq text (+ at (length no)))) text))))
                    (reverse *cases*)))))
