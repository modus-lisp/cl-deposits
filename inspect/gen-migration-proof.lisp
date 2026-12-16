;;;; inspect/gen-migration-proof.lisp — rewrites inspect/vectors/migration_proof.txt, shared with
;;;; deposits-rust (DEP-06 migration evidence).  The operations, heights and blocks are the file's own; the
;;;; accept names its source (docs/RULINGS.md 15) and everything from it on is signed again, by keys
;;;; known here.  Writing it twice changes nothing.  Run after harness.lisp; gen-offer-evidence.lisp, which
;;;; reads the file, after this.  And inspect/vectors/migration_dereliction.json, over the same ledgers.
(in-package #:cl-deposits.test)

(defparameter *mp-source* (w:even-y-privkey (tk 40))) (defparameter *mp-receiver* (w:even-y-privkey (tk 41)))

(defun migration-fixture (&key (sourced t) members)
  "The file's ledgers, signed by *MP-SOURCE* and *MP-RECEIVER*: (values notice qb history), the accept
   naming its source if SOURCED; MEMBERS, if any, seated by the receiver's QuorumBegin."
  (let* ((ls (uiop:read-file-lines (vector-path "migration_proof.txt")))
         (dec (lambda (pre) (loop for l in ls when (eql 0 (search pre l)) collect (up:decode-update (hx (subseq l (length pre)))))))
         (me (up:compressed-pubkey *mp-receiver*)) (notice (first (funcall dec "notice "))) (qb (first (funcall dec "qb "))) (hist '()) accept)
    (labels ((with (o &rest kv) (loop for (k v) on kv by #'cddr do (setf o (if v (lg::op-with o k v) (loop for (a b) on o by #'cddr unless (eq a k) append (list a b))))) o)
             (sign (u priv o prev)
               (let ((n (up:make-signed-update :operator-id (up:compressed-pubkey priv) :ledger-id (up:update-ledger-id u) :seq (up:update-seq u)
                                               :prev-hash prev :message (op:encode-operation o) :block-height (up:update-block-height u) :block-hash (up:update-block-hash u))))
                 (up:sign-operator n priv) n))
             (next (u o) (let ((n (sign u *mp-receiver* o (if hist (up:chain-hash (car (last hist))) (up:update-prev-hash u))))) (setf hist (append hist (list n))) n)))
      (dolist (u (funcall dec "update "))
        (let ((o (op:update-op u)))
          (case (op:operation-type o)
            (:dormancy-accept
             (setf accept (next u (with o :source-ledger-id (and sourced (up:update-ledger-id notice))))
                   notice (sign notice *mp-source* (with (op:update-op notice) :dormancy-accept (up:encode-update accept) :migration-receiver me) (up:update-prev-hash notice))
                   qb (sign qb *mp-source* (with (op:update-op qb) :consumed-notice (u:sha256 (up:update-message notice)) :migration-receiver me) (up:update-prev-hash qb))))
            (:migration-credit (next u (with o :source-notice-update (up:encode-update notice) :source-qb-update (up:encode-update qb))))
            (:quorum-begin (next u (if members (lg::op-with o :quorum-members members) o)))
            (t (next u o)))))
      (values notice qb hist))))

(defun migration-fixture-proof (notice qb history seq &key (block (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))
  (list :type :uncredited-onchain-payment :accused (u:bytes->hex (up:compressed-pubkey *mp-receiver*)) :ledger-id (u:bytes->hex (up:update-ledger-id (first history)))
        :evidence (list :source-notice-update (u:bytes->hex (up:encode-update notice)) :source-qb-update (u:bytes->hex (up:encode-update qb))
                        :proof-update (u:bytes->hex (up:encode-update (find seq history :key #'up:update-seq))) :confirmed-at-block-hash block)))

(defun write-migration-proof ()
  (let* ((file (vector-path "migration_proof.txt")) (ls (uiop:read-file-lines file)) (*print-pretty* nil)
         (keep (lambda (out &rest pres) (dolist (l ls) (when (some (lambda (p) (eql 0 (search p l))) pres) (write-line l out)))))
         (blocks (loop for l in ls when (eql 0 (search "block " l)) collect (let ((w (uiop:split-string l :separator " "))) (cons (hx (second w)) (parse-integer (third w))))))
         (outs (loop for l in ls when (eql 0 (search "output " l)) collect (uiop:split-string l :separator " "))) (at (car (rassoc 150 blocks))))
    (multiple-value-bind (notice qb history) (migration-fixture)
      ;; output 0 is the vault the QuorumBegin declares under the key that signs it
      (setf (fifth (second outs)) (u:bytes->hex (fr::migration-vault-spk qb (op:update-op qb))))
      (let ((chain (let ((c nil)) (dolist (o outs c) (setf c (output-line o (lambda (b) (cdr (assoc b blocks :test #'equalp))) c)))))
            (sources (lambda (id c) (declare (ignore id c)) (list (list notice qb)))))
        (flet ((proof (seq) (migration-fixture-proof notice qb history seq :block at))
               (upto (n) (remove-if (lambda (u) (> (up:update-seq u) n)) history))
               (broadcast (p) (w:json (w:json-object "proof" (fr:proof->json p) "causal_chain" (vector)))))
          (with-open-file (out file :direction :output :if-exists :supersede)
            (format out "# DEP-20 §8.3 UncreditedOnchainPayment migration evidence (shared cl-deposits / deposits-rust), written by~%# inspect/gen-migration-proof.lisp.  The deadline is the receiver's own terms (72, from its seated member),~%# never a carried value.  A MigrationCredit at any time answers the proof; \"through N\" is the verdict on an~%# entry that forked from the receiver's chain at N, which nothing signed after it answers.~%")
            (format out "accused ~a~%ledger ~a~%notice ~a~%qb ~a~%" (u:bytes->hex (up:compressed-pubkey *mp-receiver*)) (u:bytes->hex (up:update-ledger-id (first history))) (u:bytes->hex (up:encode-update notice)) (u:bytes->hex (up:encode-update qb)))
            (dolist (u history) (format out "update ~a~%" (u:bytes->hex (up:encode-update u))))
            (funcall keep out "block ")
            (format out "# The migration output and the vault the source's QuorumBegin declares, of one transaction, as the verifier's own chain holds it: output txid vout block_hash script sats.~%~{~{~a~^ ~}~%~}" outs)
            (format out "terms ~a~%" (fr::governing-service-response-blocks history 5))
            (dolist (n '(11 10 12))
              (let ((p (fr:uncredited-migration-proof (list notice qb) (upto n) at 150)))
                (format out "produce ~a ~a~%" n (if p (up:update-seq (up:decode-update (hx (fr::e p :proof-update)))) "none"))))
            (format out "json ~a~%" (broadcast (proof 11)))
            (flet ((judge (seq &optional through)
                     (format out "proof ~a verdict ~a hash ~a~@[ through ~a~]~%" seq
                             (if (let ((fr:*answers-through* through)) (fr:verify-proof (proof seq) :history history :output-in-block chain :source-chains sources)) 1 0)
                             (u:bytes->hex (fr:proof-hash (proof seq))) through)))
              (judge 11 11) (judge 11) (judge 12)
            (let* ((js (fr:proof->json (proof 10))))
              ;; a deadline carried beside the evidence: ignored
              (setf (gethash "service_response_blocks" (w:jget js "evidence" "UncreditedMigration")) 0)
              (format out "forged ~a verdict 0~%" (w:json (w:json-object "proof" js "causal_chain" (vector))))
              (judge 10)))))))))

(defun write-migration-dereliction ()
  "inspect/vectors/migration_dereliction.json: member 5 of the receiver's quorum entered on the proof, and
   member 3 cosigned the receiver on and entered nothing.  Its duty runs from the accused's 72 blocks later
   (docs/RULINGS.md 16)."
  (let* ((three (up:compressed-pubkey (tk 3))) (five (up:compressed-pubkey (tk 5))) (own (u:sha256 (hx "03"))) (*print-pretty* nil)
         (ls (uiop:read-file-lines (vector-path "migration_proof.txt")))
         (blocks (loop for l in ls when (eql 0 (search "block " l)) collect (uiop:split-string l :separator " ")))
         (outs (loop for l in ls when (eql 0 (search "output " l)) collect (uiop:split-string l :separator " ")))
         (at (second (find "150" blocks :key #'third :test #'equal))))
    (multiple-value-bind (notice qb all) (migration-fixture :members (list three five))
      (setf (fifth (second outs)) (u:bytes->hex (fr::migration-vault-spk qb (op:update-op qb))))
      (let* ((history (remove-if (lambda (u) (> (up:update-seq u) 11)) all)) (tip (car (last history))) (id (up:update-ledger-id tip))
             (original (migration-fixture-proof notice qb history 11 :block (hx at)))
             (signed (lambda (key ledger seq prev op height cosigner)
                       (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey key) :ledger-id ledger :seq seq :prev-hash prev
                                                       :message (op:encode-operation op) :block-height height :block-hash (u:sha256 (u:int->le height 4)))))
                         (when cosigner (push (up:sign-cosignature u cosigner (up:compressed-pubkey cosigner) own) (up:update-cosignatures u)))
                         (up:sign-operator u key) u)))
             (join (list :type :quorum-join :operator-id five :ledger-id "x" :membership-expires 5000))
             (enter (funcall signed (tk 5) id 12 (up:chain-hash tip)
                             (list :type :dispute-enter :last-valid-sequence 11 :reason "uncredited_onchain_payment" :fraud-proof-hash (fr:proof-hash original)) 305 nil))
             (seen (funcall signed *mp-receiver* id 12 (up:chain-hash tip) join 310 (tk 3)))
             (sources (lambda (i c) (declare (ignore i c)) (list (list notice qb)))) (chain (let ((c nil)) (dolist (o outs c) (setf c (output-line o (lambda (b) (parse-integer (third (find (u:bytes->hex b) blocks :key #'second :test #'equal)))) c))))))
        (with-open-file (out (vector-path "migration_dereliction.json") :direction :output :if-exists :supersede)
          (write-line
           (w:json (w:json-object
                    "description" "DEP-19 §6 on an uncredited migration: whoever judges it leaves the accused its own service_response_blocks (72) to answer, so a member's duty runs from that much later. Written by cl-deposits inspect/gen-migration-proof.lisp."
                    "blocks" (map 'vector (lambda (b) (format nil "~{~a~^ ~}" b)) blocks) "outputs" (map 'vector (lambda (o) (format nil "~{~a~^ ~}" o)) outs)
                    "source" (map 'vector (lambda (u) (u:bytes->hex (up:encode-update u))) (list notice qb))
                    "defrauded_updates" (map 'vector (lambda (u) (u:bytes->hex (up:encode-update u))) (append history (list enter seen)))
                    "cases" (map 'vector
                                 (lambda (c)
                                   (destructuring-bind (name past expect) c
                                     (let* ((mine (funcall signed (tk 3) own 1 (u:sha256 (hx "00")) (list :type :quorum-join :operator-id three :ledger-id "x" :membership-expires 5000) (+ 310 past) nil))
                                            (p (fr:make-dispute-dereliction-proof three own original enter (find :quorum-begin history :key (lambda (u) (op:operation-type (op:update-op u)))) seen mine)))
                                       (multiple-value-bind (ok why) (fr:verify-dispute-dereliction p (list mine) (constantly 1) :defrauded-updates (append history (list enter seen)) :output-in-block chain :source-chains sources)
                                         (format t "~&~a: ~a ~a~%" name ok why)
                                         (assert (eq expect (and ok t))))
                                       (w:json-object "name" name "expect" (if expect "ok" "not derelict") "proof" (fr:proof->json p) "proof_hash" (u:bytes->hex (fr:proof-hash p)) "member_ledger" (vector (u:bytes->hex (up:encode-update mine)))))))
                                 '(("its own 144 blocks past" 144 nil) ("a block before the accused's 72 after them" 215 nil) ("both past" 216 t)))))
           out))))))

(write-migration-proof)
(write-migration-dereliction)
