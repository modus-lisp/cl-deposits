;;;; inspect/gen-dereliction-late.lisp — writes inspect/vectors/dereliction_late.json, read beside
;;;; dereliction.json and shared with deposits-rust.  Run after harness.lisp.
(in-package #:cl-deposits.test)
(let* ((v (w:parse-json (uiop:read-file-string (vector-path "dereliction.json")))) (zero (make-array 32 :element-type '(unsigned-byte 8)))
       (d (w:even-y-privkey (tk 44444444444444444414))) (proof (w:jget (elt (w:jget v "cases") 0) "proof"))
       (id (u:hex->bytes (w:jget (w:jget (w:jget (w:jget proof "evidence") "DisputeDereliction") "original_proof") "ledger_id"))))
  (flet ((signed (key seq height &rest op)
           (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey key) :ledger-id id :seq seq :prev-hash zero :block-height height :block-hash zero :message (op:encode-operation op))))
             (up:sign-operator u key) (u:bytes->hex (up:encode-update u)))))
    (with-open-file (s (vector-path "dereliction_late.json") :direction :output :if-exists :supersede)
      (format s "~a~%" (w:json (w:json-object
                                "description" "With dereliction.json's `valid` case (DEP-19 §6, \"The window is the judge's own\"): the accused's entry in the dispute, signed long after its window (late_entry) or an arm as late (late_arm), answers the proof, whatever height it is at. One that is a quorum-expiry entry (late_expiry) does not."
                                "late_entry" (signed d 40 5000 :type :dispute-enter :last-valid-sequence 3 :reason "non_conforming_update")
                                "late_arm" (signed d 41 5001 :type :dispute-armed :armed-block 5001 :commitment-hash (subseq (u:sha256 (hx "a1")) 0 20) :target-reserves "genesis:late")
                                "late_expiry" (signed d 40 5000 :type :dispute-enter :last-valid-sequence 3 :reason "quorum_expired")))))))
