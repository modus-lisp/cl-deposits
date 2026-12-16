;;;; inspect/gen-operation-preimage-v2.lisp — writes inspect/vectors/operation_preimage_v2.json (shared
;;;; with deposits-rust and the spec): DEP-17 "the ledger-bound preimage".  Every operation type a
;;;; depositor signs, for one deposit held under one key on two ledgers: the 0x01 preimage, the 0x02
;;;; preimage for each ledger, their sighashes and a signature over each; and which signature each
;;;; ledger takes under each ruleset.
;;;;   sbcl --eval '(asdf:load-system "cl-deposits")' --load inspect/harness.lisp --load inspect/gen-operation-preimage-v2.lisp
;;;; then, for a file one can read: python3 -m json.tool --indent 1 FILE FILE
(in-package #:cl-deposits.test)

(defun gen-octets (byte n) (make-array n :element-type '(unsigned-byte 8) :initial-element byte))

(let* ((priv (tk 5555555)) (pub (up:compressed-pubkey priv)) (descriptor (format nil "pk(~a)" (u:bytes->hex pub)))
       (id (op:deposit-id descriptor)) (a (gen-octets #xa1 32)) (b (gen-octets #xb2 32))
       (forms (list (cons "v1" nil) (cons "ledger_a" a) (cons "ledger_b" b)))
       (cases '()))
  (labels ((form-object (form preimage-of sign)
             (let ((p (funcall preimage-of form)))
               (w:json-object "preimage" (u:bytes->hex p) "sighash" (u:bytes->hex (d17:operation-sighash p))
                              "signature" (u:bytes->hex (first (funcall sign p))))))
           (add (name key value preimage-of)
             (let ((c (w:json-object "name" name key value)))
               (loop for (n . form) in forms
                     do (setf (gethash n c) (form-object form preimage-of (lambda (p) (d17::%sign-preimage priv p)))))
               (push c cases)))
           (op (name &rest o)
             (add name "operation" (u:bytes->hex (op:encode-operation o))
                  (lambda (form) (multiple-value-bind (d type args nonce expiry) (d17:operation->dep16 o)
                                   (d17:operation-preimage form d type args nonce expiry)))))
           (receive (name nonce expiry transfer-id)
             (add name "receive" (let ((r (w:json-object "nonce" nonce "expiry" expiry)))
                                   (when transfer-id (setf (gethash "transfer_id" r) (u:bytes->hex transfer-id)))
                                   r)
                  (lambda (form) (d17:operation-preimage form (d17:pad-deposit-id id) "receive"
                                                         (when transfer-id `(("transfer_id" . (:bytes ,transfer-id)))) nonce expiry)))))
    (op "InvoiceLock" :type :invoice-lock :deposit-id id :amount 100000 :payment-id (gen-octets #xaa 32) :sequence-number 7
                      :nonce 42 :expiry 1144 :witness '())
    (op "InvoiceLock with a fee budget" :type :invoice-lock :deposit-id id :amount 100000 :payment-id (gen-octets #xaa 32) :sequence-number 7
                                        :nonce 43 :expiry 1144 :fee 250 :witness '())
    (op "OnchainLock" :type :onchain-lock :deposit-id id :amount 5000000 :fee-sats 500
                      :destination-address "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080" :withdrawal-id (gen-octets #xbb 32)
                      :nonce 44 :expiry 1144 :witness '())
    (op "TransferLock" :type :transfer-lock :transfer-nonce (gen-octets #xc1 32) :source-deposit-id id :destination-deposit-id (gen-octets #xd1 16)
                       :amount 40000 :fee 82 :completion-script (format nil "sha256(~a)" (u:bytes->hex (gen-octets #xe1 32)))
                       :timeout-height 1100 :transfer-id (gen-octets #xc2 32) :nonce 45 :expiry 1144 :witness '())
    (op "TransferComplete" :type :transfer-complete :transfer-id (gen-octets #xc2 32) :script-witness '())
    (op "DepositKeyRotate" :type :deposit-key-rotate :deposit-id id :new-descriptor (format nil "pk(~a)" (u:bytes->hex (up:compressed-pubkey (tk 6666666))))
                           :nonce 46 :expiry 1144 :witness '())
    (op "ExitRequest" :type :exit-request :deposit-id id :amount 20000000 :exit-address (nd::address->spk "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080")
                      :expires-at-height 1300 :nonce 47 :expiry 1144 :witness '())
    (op "ExitCancel" :type :exit-cancel :deposit-id id :exit-request-id (gen-octets #xf1 32) :nonce 48 :expiry 1144 :witness '())
    (receive "receive, for an invoice or an offer" 49 1144 nil)
    (receive "receive, for a transfer" 50 1144 (gen-octets #xc2 32))
    (let ((out (w:json-object
                "description" "DEP-17 the ledger-bound preimage (confirmed-vault-v10): version 0x02 = 0x02 || ledger_id || version 0x01 without its version byte. One deposit (one descriptor, so one deposit_id) on two ledgers. `operation` is the DEP-02 TLV encoding with an empty witness; `receive` is the node-local receive authorization. `signature` is ECDSA (compact) by the deposit's key over `sighash`. `verdicts` hold for every case: the signature made in form `signed`, judged on ledger `on` while `ruleset` is active."
                "descriptor" descriptor "deposit_id" (u:bytes->hex id) "ledger_a" (u:bytes->hex a) "ledger_b" (u:bytes->hex b)
                "cases" (coerce (reverse cases) 'vector)
                "verdicts" (coerce (loop for (ruleset good-a good-b) in '(("yield-evidence-v9" "v1" "v1") ("confirmed-vault-v10" "ledger_a" "ledger_b"))
                                         append (loop for (on good) in `(("ledger_a" ,good-a) ("ledger_b" ,good-b))
                                                      append (loop for (signed) in forms
                                                                   collect (w:json-object "ruleset" ruleset "on" on "signed" signed
                                                                                          "verdict" (if (string= signed good) "accept" "refuse")))))
                                   'vector))))
      (with-open-file (s (vector-path "operation_preimage_v2.json") :direction :output :if-exists :supersede)
        (write-string (w:json out) s) (terpri s)))))
