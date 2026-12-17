;;;; inspect/gen-dereliction-open.lisp — writes inspect/vectors/dereliction_open.json, read beside
;;;; dereliction.json and shared with deposits-rust.  Run after harness.lisp.
(in-package #:cl-deposits.test)
(let* ((v (w:parse-json (uiop:read-file-string (vector-path "dereliction.json")))) (zero (make-array 32 :element-type '(unsigned-byte 8)))
       (d (w:even-y-privkey (tk 44444444444444444414))) (stranger (w:even-y-privkey (tk 12345))) (proof (w:jget (elt (w:jget v "cases") 0) "proof"))
       (id (u:hex->bytes (w:jget (w:jget (w:jget (w:jget proof "evidence") "DisputeDereliction") "original_proof") "ledger_id"))))
  (flet ((signed (key seq &rest op)
           (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey key) :ledger-id id :seq seq :prev-hash zero :block-height 1000 :block-hash zero :message (op:encode-operation op))))
             (up:sign-operator u key) (u:bytes->hex (up:encode-update u)))))
    (with-open-file (s (vector-path "dereliction_open.json") :direction :output :if-exists :supersede)
      (format s "~a~%" (w:json (w:json-object
                                "description" "With dereliction.json's `valid` case: the accused entered a dispute of the ledger earlier, at a sequence below the QuorumBegin (early_act), which rebuts it. An update at sequence 0 that somebody else signed (stranger_open) does not open the ledger, so it is no sign that the ledger changed hands, and the act still rebuts."
                                "early_act" (signed d 1 :type :dispute-enter :last-valid-sequence 0 :reason "equivocation")
                                "stranger_open" (signed stranger 0 :type :dispute-enter :last-valid-sequence 0 :reason "equivocation")))))))
