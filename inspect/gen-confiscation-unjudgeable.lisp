;;;; inspect/gen-confiscation-unjudgeable.lisp: writes inspect/vectors/confiscation_unjudgeable.txt, shared
;;;; with deposits-rust: confiscation_newcomer.txt's dispute, then a DisputeEnter on a proof about a ledger
;;;; nobody holds, by a stranger.  Run after harness.lisp.
(in-package #:cl-deposits.test)

(let* ((lines (remove-if (lambda (l) (or (zerop (length l)) (char= (char l 0) #\#) (uiop:string-prefix-p "entry " l) (uiop:string-prefix-p "open " l)))
                         (uiop:read-file-lines (vector-path "confiscation_newcomer.txt"))))
       (ups (loop for l in lines when (uiop:string-prefix-p "update " l) collect (up:decode-update (hx (subseq l 7)))))
       (operator (up:update-operator-id (find 0 ups :key #'up:update-seq)))
       (enter (find :dispute-enter ups :key #'op:update-type)) (lvs (op:field (op:update-op enter) :last-valid-sequence))
       (proof (list :type :uncredited-onchain-payment :accused (u:bytes->hex operator) :ledger-id (u:bytes->hex (u:sha256 (hx "0bad")))
                    :evidence (list :source-notice-update "" :source-qb-update "00" :proof-update "" :confirmed-at-block-hash (u:sha256 (hx "0b")))))
       (op (list :type :dispute-enter :last-valid-sequence lvs :reason "uncredited_onchain_payment" :fraud-proof-hash (fr:proof-hash proof)
                 :fraud-proof (w:json (w:json-object "proof" (fr:proof->json proof))))))
  (flet ((enters (key)
           (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey key) :ledger-id (up:update-ledger-id enter) :seq (1+ lvs) :prev-hash (up:update-prev-hash enter)
                                           :block-height (up:update-block-height enter) :block-hash (up:update-block-hash enter) :message (op:encode-operation op))))
             (up:sign-operator u key) (u:bytes->hex (up:encode-update u)))))
    (with-open-file (out (vector-path "confiscation_unjudgeable.txt") :direction :output :if-exists :supersede)
      (format out "# DEP-06 \"Authorised confiscation\" (shared cl-deposits / deposits-rust), written by cl-deposits'~%# inspect/gen-confiscation-unjudgeable.lisp: confiscation_newcomer.txt's dispute and its confiscation, and a~%# DisputeEnter on a proof about a ledger nobody holds, so that no judge ever has a verdict on it.~%# `entry <name> <n> <m> <update>` as there: with it added, every case holds, by its manifest and without one.~%#   stranger: by a key the quorum does not seat (DEP-03 \"Only a member's entry counts\").~%")
      (dolist (l lines) (write-line l out))
      (format out "entry stranger ~a ~a ~a~%" lvs lvs (enters (w:even-y-privkey (tk 909090909090909091)))))))
