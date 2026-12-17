;;;; inspect/gen-confiscation-strange-quorum.lisp: writes inspect/vectors/confiscation_strange_quorum.txt,
;;;; shared with deposits-rust: authorised_confiscation.txt's dispute, then QuorumBegins the accused
;;;; operator signed beside its chain and the entries made on them.  Run after harness.lisp.
(in-package #:cl-deposits.test)

(let* ((lines (remove-if (lambda (l) (or (zerop (length l)) (char= (char l 0) #\#))) (uiop:read-file-lines (vector-path "authorised_confiscation.txt"))))
       (ups (loop for l in lines when (uiop:string-prefix-p "update " l) collect (up:decode-update (hx (subseq l 7)))))
       (op-key (tk 11111111111111111111)) (op (up:compressed-pubkey op-key))
       (seats (mapcar (lambda (k) (w:even-y-privkey (tk k))) '(22222222222222222222 33333333333333333333 44444444444444444444)))
       (socks (loop for i from 1 to 3 collect (w:even-y-privkey (tk (+ 55555555555555555550 i))))) (keys (mapcar #'up:compressed-pubkey socks))
       (at (lambda (seq) (find-if (lambda (u) (and (= (up:update-seq u) seq) (equalp (up:update-operator-id u) op)
                                                           (plusp (up:update-block-height u))))   ; the file holds a stray of the operator's at 4
                                  ups)))
       (qb (let ((o (op:update-op (funcall at 4)))) (assert (eq (op:operation-type o) :quorum-begin)) o)) (height (up:update-block-height (funcall at 6))) (id (up:update-ledger-id (first ups)))
       (strange (u:sha256 (hx "5a"))) (nothing (u:sha256 (hx "5b"))))
  (labels ((sign (key seq prev op &key (h height) by)
             (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey key) :ledger-id id :seq seq :prev-hash prev :block-height h :block-hash (u:sha256 (hx "01"))
                                             :message (op:encode-operation op))))
               (dolist (c by) (setf (up:update-cosignatures u) (append (up:update-cosignatures u) (list (up:sign-cosignature u c (up:compressed-pubkey c) (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0) :aux (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))))))
               (up:sign-operator u key) u))
           (hash (seq) (up:chain-hash (funcall at seq)))
           (with (&rest kv) (let ((o qb)) (loop for (k v) on kv by #'cddr do (setf o (lg::op-with o k v))) o))
           (enters (key u &optional (h height)) (sign key (1+ (up:update-seq u)) (up:chain-hash u) (list :type :dispute-enter :last-valid-sequence (up:update-seq u) :reason "quorum_expired") :h h))
           (line (out name us) (format out "sibling ~a ~{~a~^,~}~%" name (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) us))))
    (let* ((mine (with :quorum-members keys)) (other (with :quorum-members keys :new-outpoint-txid strange)) (close (list :type :deposit-close :deposit-id (op:deposit-id "pk(strange)")))
           (at-fork (sign op-key 6 (hash 5) other)) (same (sign op-key 6 (hash 5) mine)) (loose (sign op-key 6 nothing other)) (past (sign op-key 7 (hash 6) other))
           (rescue (sign op-key 6 (hash 5) other :h 900000)) (update (sign op-key 7 (hash 6) close))
           (self (sign op-key 6 (hash 5) other :by socks)) (cosigned (sign op-key 6 (hash 5) (with :new-outpoint-txid strange) :by seats)))
      (with-open-file (out (vector-path "confiscation_strange_quorum.txt") :direction :output :if-exists :supersede)
        (format out "# DEP-06 \"Authorised confiscation\" (shared cl-deposits / deposits-rust), written by cl-deposits'~%# inspect/gen-confiscation-strange-quorum.lisp: authorised_confiscation.txt's dispute (the QuorumBegin at 4, fork~%# point 6), then what the accused operator and others signed afterwards, dated before the confiscation.~%# `sibling <name> <update,...>`: every case holds with them added.  Which QuorumBegin governs is read off the~%# ledger's chain: past one, an update of the operator's counts if the quorum in force cosigned it.~%")
        (dolist (l lines) (write-line l out))
        (line out "quorum_alone" (list at-fork))
        (line out "quorum_entered" (cons at-fork (mapcar (lambda (k) (enters k at-fork)) socks)))
        (line out "quorum_entered_by_one" (list at-fork (enters (first socks) at-fork)))
        (line out "quorum_of_the_same_vault" (list same (enters (first socks) same)))
        (line out "quorum_chained_to_nothing" (list loose (enters (first socks) loose)))
        (line out "quorum_past_the_fork_point" (list past (enters (first socks) past)))
        (line out "quorum_cosigned_by_its_own" (list self (enters (first socks) self)))
        (line out "quorum_dated_past_every_tier" (list rescue (enters (first socks) rescue 900000)))
        ;; a stranger on an update nobody cosigned, beside the chain
        (let ((aside (sign op-key 6 (hash 5) close)))
          (line out "stranger_on_an_update" (list aside (enters (first socks) aside)))
          (line out "strangers_on_an_update" (cons aside (mapcar (lambda (k) (enters k aside)) socks)))
          (line out "member_on_an_update" (list aside (enters (first seats) aside))))
        ;; anyone's copies of the chain's own updates with a cosigner's parity byte flipped: same hashes,
        ;; every signature still verifies
        (line out "parity_copies"
              (loop for seq from 4 to 6
                    collect (let ((c (up:decode-update (up:encode-update (funcall at seq)))))
                              (dolist (x (up:update-cosignatures c)) (setf (up:cosig-pubkey x) (let ((k (copy-seq (up:cosig-pubkey x)))) (setf (aref k 0) (logxor 1 (aref k 0))) k)))
                              (assert (and (up:update-cosignatures c) (up:authentic-p c) (equalp (up:chain-hash c) (up:chain-hash (funcall at seq)))))
                              c)))
        ;; and of the disputants' updates, with their author's
        (line out "parity_copies_of_the_entries"
              (loop for u in ups unless (equalp (up:update-operator-id u) op)
                    collect (let ((c (up:decode-update (up:encode-update u)))) (setf (aref (up:update-operator-id c) 0) (logxor 1 (aref (up:update-operator-id c) 0)))
                              (assert (and (up:authentic-p c) (equalp (up:chain-hash c) (up:chain-hash u))))
                              c)))
        (line out "member_on_an_update_past" (list update (enters (first seats) update)))
        (line out "member_on_a_quorum_past" (list past (enters (first seats) past)))
        (line out "member_on_a_quorum" (list at-fork (enters (first seats) at-fork)))
        (line out "quorum_cosigned_alone" (list cosigned))
        (line out "quorum_cosigned_entered_by_one" (list cosigned (enters (first seats) cosigned)))
        ;; a second chain from the LedgerOpen, with a first quorum of its own
        (let* ((a (sign op-key 1 (hash 0) close)) (b (sign op-key 2 (up:chain-hash a) close)) (c (sign op-key 3 (up:chain-hash b) close)) (d (sign op-key 4 (up:chain-hash c) close))
               (e (sign op-key 5 (up:chain-hash d) other :by socks)))
          (line out "second_chain" (list* a b c d e (mapcar (lambda (k) (enters k e)) socks))))))))
