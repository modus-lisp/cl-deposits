;;;; inspect/gen-entry-chains.lisp: writes inspect/vectors/entry_chains.txt, shared with deposits-rust:
;;;; authorised_confiscation.txt's chain and a second QuorumBegin at 7 that its quorum cosigned, then
;;;; entries of the quorum's members that stand on it, beside it, or nowhere.  Run after harness.lisp.
(in-package #:cl-deposits.test)

(let* ((lines (uiop:read-file-lines (vector-path "authorised_confiscation.txt")))
       (op-key (tk 11111111111111111111)) (op (up:compressed-pubkey op-key))
       (seats (mapcar (lambda (k) (w:even-y-privkey (tk k))) '(22222222222222222222 33333333333333333333 44444444444444444444)))
       (chain (remove-duplicates
               (remove-if-not (lambda (u) (and (equalp (up:update-operator-id u) op) (plusp (up:update-block-height u))))
                              (loop for l in lines when (uiop:string-prefix-p "update " l) collect (up:decode-update (hx (subseq l 7)))))
               :key #'up:update-seq))
       (at (lambda (seq) (find seq chain :key #'up:update-seq)))
       (first-qb (op:update-op (funcall at 4))) (height (up:update-block-height (funcall at 6))) (id (up:update-ledger-id (first chain))))
  (assert (and (eq (op:operation-type first-qb) :quorum-begin) (= (length chain) 7)
               (every (lambda (s) (member (up:x-only (up:compressed-pubkey s)) (op:field first-qb :quorum-members) :key #'up:x-only :test #'equalp)) seats)
               (= (length (op:field first-qb :quorum-members)) 3)))
  (labels ((sign (key seq prev op &key by)
             (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey key) :ledger-id id :seq seq :prev-hash prev :block-height height
                                             :block-hash (u:sha256 (hx "01")) :message (op:encode-operation op))))
               (dolist (c by) (setf (up:update-cosignatures u)
                                    (append (up:update-cosignatures u)
                                            (list (up:sign-cosignature u c (up:compressed-pubkey c) (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))))))
               (up:sign-operator u key) u))
           (seat (i) (nth i seats))
           (other-vault (tag) (lg::op-with first-qb :new-outpoint-txid (u:sha256 (hx tag))))
           (update (tag) (list :type :deposit-close :deposit-id (op:deposit-id (format nil "pk(~a)" tag))))
           ;; an entry of seat I naming LVS, at SEQ, its previous_hash PREV
           (entry (i lvs seq prev) (sign (seat i) seq prev (list :type :dispute-enter :last-valid-sequence lvs :reason "quorum_expired")))
           (enters (i u) (entry i (up:update-seq u) (1+ (up:update-seq u)) (up:chain-hash u)))
           (copy (u) (up:decode-update (up:encode-update u))))
    (let* ((two (list (seat 0) (seat 1)))
           (again (sign op-key 7 (up:chain-hash (funcall at 6)) (other-vault "5a") :by two))
           (bare (sign op-key 7 (up:chain-hash (funcall at 6)) (update "bare")))
           (rival (sign op-key 7 (up:chain-hash (funcall at 6)) (update "rival") :by two))
           (forged (let ((u (sign op-key 7 (up:chain-hash (funcall at 6)) (update "forged") :by two))) ; its operator never signed it
                     (setf (up:update-operator-sig u) (make-array 64 :element-type '(unsigned-byte 8) :initial-element 7)) u))
           (own (sign (seat 2) 7 (up:chain-hash (funcall at 6)) (update "own") :by two))
           (low (sign op-key 6 (up:chain-hash (funcall at 5)) (update "low")))
           (low-7 (sign op-key 7 (up:chain-hash low) (update "low 7")))
           (early (enters 0 (funcall at 4)))
           (nowhere (u:sha256 (hx "5b"))))
      (with-open-file (out (vector-path "entry_chains.txt") :direction :output :if-exists :supersede)
        (format out "# DEP-03 \"Which QuorumBegin governs\", rule 2 (shared cl-deposits / deposits-rust), written by~%# cl-deposits' inspect/gen-entry-chains.lisp.  `update`: a ledger whose second QuorumBegin, at 7, its~%# quorum cosigned.  `case NAME GOVERNS UPDATES`: with those added, in any order, the sequence of the~%# QuorumBegin governing at 7: 7, or 4 where more members stand beside the second than on it.~%")
        (dolist (u (append chain (list again))) (format out "update ~a~%" (u:bytes->hex (up:encode-update u))))
        (flet ((line (name governs &rest us) (format out "case ~a ~a ~{~a~^,~}~%" name governs (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) us))))
          ;; what entries that chain to the update they name say
          (line "entered_on_it" 7 (enters 0 again))
          (line "entered_beside_it" 4 rival (enters 0 rival))
          (line "one_each" 7 rival (enters 0 rival) (enters 1 again))
          (line "two_beside_one_on" 4 rival (enters 0 rival) (enters 1 rival) (enters 2 again))
          ;; an entry that does not says nothing, for it or against it
          (line "appended_to_its_own_fork" 7 early (entry 0 7 6 (up:chain-hash early)))
          (line "from_a_member_behind" 7 (entry 0 7 6 (up:chain-hash (funcall at 5))))
          (line "chained_below_what_it_names" 7 (entry 0 7 8 (up:chain-hash (funcall at 6))))
          (line "chained_to_nothing_held" 7 (entry 0 7 8 nowhere) (entry 1 7 8 nowhere))
          (line "appended_for_it_against_one_beside" 4 rival (enters 0 rival) early (entry 1 7 6 (up:chain-hash early)))
          ;; its earlier entry that does chain still counts
          (line "appended_after_one_beside" 4 rival (enters 0 rival) (entry 0 7 9 (up:chain-hash (enters 0 rival))))
          ;; nothing to stand on but an update the operator signed and its quorum cosigned
          (line "beside_on_one_nobody_cosigned" 7 bare (enters 0 bare) (enters 1 bare) (enters 2 bare))
          (line "beside_on_one_its_operator_did_not_sign" 7 forged (enters 0 forged) (enters 1 forged))
          (line "beside_on_a_members_own" 7 own (enters 2 own))
          (line "beside_below_it" 7 low low-7 (enters 0 low-7) (enters 1 low-7) (enters 2 again))
          (line "entered_on_a_sibling_below_it" 7 low (enters 0 low) (enters 1 low) (enters 2 again))
          ;; one member, one voice
          (line "one_member_twice" 7 rival (enters 0 rival)
                (let ((c (copy (enters 0 rival)))) (setf (aref (up:update-operator-id c) 0) (logxor 1 (aref (up:update-operator-id c) 0))) (assert (up:authentic-p c)) c)
                (enters 1 again))
          (line "a_stranger_beside_it" 7 rival
                (let ((k (w:even-y-privkey (tk 66666666666666666666)))) (sign k 8 (up:chain-hash rival) (list :type :dispute-enter :last-valid-sequence 7 :reason "quorum_expired")))))))))
