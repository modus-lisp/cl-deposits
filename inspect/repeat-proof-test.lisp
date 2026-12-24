;;;; inspect/repeat-proof-test.lisp — DEP-06 §Enter: a member enters on a proof at most once at one fork
;;;; point, however often anyone sends the proof, before and after a restart.  Signet 5effb9e8, 2026-11-20:
;;;; a proof of a fault older than the ledger's latest QuorumBegin drew another DisputeEnter and another
;;;; arm from each of four members for every copy of it.  Whole nodes (inspect/acquire-world.lisp); the
;;;; rule's cases are expiry_dispute_ends.json's punitive_fork_reuse, shared with deposits-rust.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defun rp-rival (w a seq n)
  "Another update A signed at SEQ of W's ledger, published to nobody."
  (let* ((old (nd::record-update-at (w-la w) seq))
         (u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (hx (w-id w)) :seq seq :prev-hash (up:update-prev-hash old)
                                   :block-height (up:update-block-height old) :block-hash (up:update-block-hash old)
                                   :message (op:encode-operation (list :type :onchain-credit :txid (u:sha256 (u:cat (hx "e0") (list n))) :vout 0
                                                                       :deposit-id (w-dep w) :amount 1 :funding-address "rival")))))
    (up:sign-operator u (nd::node-priv a))
    u))
(defun rp-proof (w a seq n)
  (fr:make-equivocation-proof (nd:node-pubkey a) (hx (w-id w)) (nd::record-update-at (w-la w) seq) (rp-rival w a seq n)))

(defun rp-signed (w m type)
  "What M published on W's ledger of TYPE, one for each different update."
  (remove-duplicates
   (loop for e in (bus:bus-fetch (w-bus w) (cl-nostr.filter:make-filter :kinds (list w:+kind-update+)))
         for u = (ignore-errors (w:event->update e))
         when (and u (nd::same-party-p (up:update-operator-id u) (nd:node-pubkey m)) (string= (u:bytes->hex (up:update-ledger-id u)) (w-id w))
                   (eq (op:operation-type (op:decode-operation (up:update-message u))) type))
           collect u)
   :key #'up:chain-hash :test #'equalp))
(defun rp-counts (w m) (list (length (rp-signed w m :dispute-enter)) (length (rp-signed w m :dispute-armed))))

(defun rp-send (w m proof)
  "A key that is nobody's sends PROOF to M; a block passes, and M does its passes."
  (nd::handle-fraud m (w:fraud-event (w:nostr-keypair (w:even-y-privkey (tk 987654321987654321))) (w-id w) (getf proof :accused) (fr:broadcast->json proof)))
  (nd:drive-disputes m) (mine w 1) (nd:drive-disputes m))

(defun rp-world (name)
  "A ledger that credited twice and then rotated: (values world operator members seqs), SEQS the credits'."
  (multiple-value-bind (w a ms la) (offer-world name :dirs t)
    (let ((seqs (loop for s in '("d1" "d2")
                      do (nd:credit-onchain a la (w-dep w) 1000000 :txid (u:sha256 (hx s)))
                      collect (lg:ledger-sequence (nd:record-ledger la)))))
      (mine w 80)
      (rotate-again w a)
      (mine w 10)
      (values w a ms seqs))))

;; One member is sent the proofs and nobody joins it: its confiscation would wait 20 s of real time, every
;; pass, for signatures that never come.
(sb-int:encapsulate 'nd:confiscate 'alone (lambda (f &rest args) (declare (ignore f args)) (error "alone in this dispute")))
(let ((lg:+current-ruleset+ "yield-evidence-v9"))
  (with-gate ("a proof sent again and again draws one DisputeEnter and one arm, across a restart")
    (multiple-value-bind (w a ms seqs) (rp-world "repeat")
      (let* ((m (first ms)) (seq (first seqs)) (proof (rp-proof w a seq 1)) (other (rp-proof w a seq 2)))
        (check-equal "under v9" (lg:ledger-active-ruleset (nd:record-ledger (base m w))) "yield-evidence-v9")
        (check "the fault is older than the latest QuorumBegin" (< seq (nd::latest-quorum-begin-seq (base m w))))
        (rp-send w m proof)
        (check-equal "the first copy: entered and armed" (rp-counts w m) '(1 1))
        (dotimes (i 8) (rp-send w m proof))
        (check-equal "eight more copies: nothing more" (rp-counts w m) '(1 1))
        (let ((m (w-restart w m (gen-priv w 1))))
          (dotimes (i 4) (rp-send w m proof))
          (check-equal "four more after a restart" (rp-counts w m) '(1 1))
          (check "two proofs of one fault differ" (not (equalp (fr:proof-hash proof) (fr:proof-hash other))))
          (dotimes (i 3) (rp-send w m other) (rp-send w m proof))
          (check-equal "another proof of the same fault, and the two in turn" (rp-counts w m) '(1 1))))))

  (with-gate ("proofs of two old faults, sent in turn, draw one DisputeEnter; a new fault draws another")
    (multiple-value-bind (w a ms seqs) (rp-world "in-turn")
      (let* ((m (second ms)) (one (rp-proof w a (first seqs) 1)) (two (rp-proof w a (second seqs) 1)))
        (dotimes (i 4) (rp-send w m two) (rp-send w m one))
        (check-equal "in turn: one entry, one arm" (rp-counts w m) '(1 1))
        (let ((m (w-restart w m (gen-priv w 2))))
          (dotimes (i 3) (rp-send w m one) (rp-send w m two))
          (check-equal "nor more after a restart" (rp-counts w m) '(1 1))
          ;; that fork is from the tip of a cosigned chain, under the vault in effect, so it answers what
          ;; the operator signs twice under the same vault too; under another QuorumBegin it does not
          (nd:credit-onchain a (w-la w) (w-dep w) 1000000 :txid (u:sha256 (hx "d3")))
          (let* ((seq (lg:ledger-sequence (nd:record-ledger (w-la w)))) (three (rp-proof w a seq 1)))
            (check "the new fault is after the latest QuorumBegin" (> seq (nd::latest-quorum-begin-seq (base m w))))
            (rp-send w m three)
            (check-equal "the same fork answers it" (rp-counts w m) '(1 1))
            (mine w 80) (rotate-again w a) (mine w 10)
            (nd:credit-onchain a (w-la w) (w-dep w) 1000000 :txid (u:sha256 (hx "d4")))
            (rp-send w m (rp-proof w a (lg:ledger-sequence (nd:record-ledger (w-la w))) 1))
            (check-equal "a fault after another rotation draws an entry of its own" (first (rp-counts w m)) 2)
            (let ((after (rp-counts w m)))
              (dotimes (i 3) (rp-send w m one) (rp-send w m three) (rp-send w m two))
              (check-equal "and all three in turn nothing more" (rp-counts w m) after))))))))

(let ((lg:+current-ruleset+ "yield-evidence-v9"))
  ;; DEP-02 "Keys are compared by x" (review 2026-12-23): a proof that names its accused in the other parity form,
  ;; or carries the faulty updates as parity copies, is a proof of the same fault against the same party.  It has
  ;; another hash, and for every other purpose it is the same proof: either form alone draws the one entry and the
  ;; one arm, and the two together, in either order, draw no more.
  (flet ((other-form (proof)
           (let ((q (copy-tree proof)))
             (setf (getf q :accused) (format nil "~a~a" (if (string= (subseq (getf proof :accused) 0 2) "02") "03" "02") (subseq (getf proof :accused) 2)))
             q))
         (copies-carried (proof)
           (let ((q (copy-tree proof)))
             (dolist (k '(:update-a-hex :update-b-hex) q)
               (let ((c (up:decode-update (hx (getf (getf q :evidence) k)))))
                 (setf (aref (up:update-operator-id c) 0) (logxor 1 (aref (up:update-operator-id c) 0)))
                 (assert (up:authentic-p (up:decode-update (up:encode-update c))))
                 (setf (getf (getf q :evidence) k) (u:bytes->hex (up:encode-update c))))))))
    (loop for (name order) in '(("the named form first" (:plain :other :copies :both)) ("the other form first" (:other :plain :both :copies))
                                ("the copies first" (:both :copies :other :plain)))
          for i from 0
          do (with-gate ((format nil "one fault proven under both forms of the accused's key draws one DisputeEnter and one arm: ~a" name))
               (multiple-value-bind (w a ms seqs) (rp-world (format nil "forms-~a" i))
                 (let* ((m (first ms)) (proof (rp-proof w a (first seqs) 1))
                        (forms (list :plain proof :other (other-form proof) :copies (copies-carried proof) :both (copies-carried (other-form proof)))))
                   (check-equal "four proofs of one fault, four hashes"
                                (length (remove-duplicates (loop for (nil p) on forms by #'cddr collect (fr:proof-hash p)) :test #'equalp)) 4)
                   (check-equal "one fault" (length (remove-duplicates (loop for (nil p) on forms by #'cddr collect (fr:same-fault-key p)) :test #'equalp)) 1)
                   (check "another fault has another key"
                          (not (equalp (fr:same-fault-key proof) (fr:same-fault-key (rp-proof w a (second seqs) 1)))))
                   (rp-send w m (getf forms (first order)))
                   (check-equal (format nil "~(~a~) alone: entered and armed" (first order)) (rp-counts w m) '(1 1))
                   ;; and its entry stands on that proof, in everyone's reading: the proof accuses the operator at
                   ;; the fork point, by x (GROUNDS-CLASS compared the two as text)
                   (check-equal (format nil "~(~a~) alone: the entry is grounded" (first order))
                                (ignore-errors (nd::arm-grounds m (w-id w) (nd:find-fork m (w-id w) (nd:node-pubkey m)))) :grounded)
                   (dolist (k (rest order)) (rp-send w m (getf forms k)))
                   (dotimes (j 2) (dolist (k order) (rp-send w m (getf forms k))))
                   (check-equal "all four, and again: nothing more" (rp-counts w m) '(1 1))
                   ;; DEP-19 §6: the watch on co-members is what our dereliction proofs are made of, and such a proof
                   ;; cites its original by hash, as our DisputeEnter does: whatever form is heard later, by anyone,
                   ;; the watch keeps the proof our entry cites
                   (check "the watch on co-members holds the proof our DisputeEnter cites"
                          (let ((watch (gethash (w-id w) (nd::node-derelict-watch m))))
                            (and watch (equalp (fr:proof-hash (getf watch :proof))
                                               (op:field (op:decode-operation (up:update-message (getf watch :disclosure))) :fraud-proof-hash)))))
                   (let ((m (w-restart w m (gen-priv w 1))))
                     (dolist (k (reverse order)) (rp-send w m (getf forms k)))
                     (check-equal "nor after a restart" (rp-counts w m) '(1 1)))
                   ;; among the proofs that wait for a replica to catch up, the forms of one proof take one place
                   ;; together: with room for one fault, the second form joins the first and puts nothing out
                   (let ((nd::*parked-proofs-per-ledger* 1) (far (rp-proof w a (second seqs) 7)))
                     (remhash (w-id w) (nd::node-parked-proofs m))
                     (check-equal "a proof waits" (nd::park-proof m far '()) :parked)
                     (check-equal "its other form waits beside it" (nd::park-proof m (other-form far) '()) :parked)
                     (check-equal "and its copies" (list (nd::park-proof m (copies-carried far) '()) (nd::park-proof m (copies-carried (other-form far)) '()))
                                  '(:parked :parked))
                     (check-equal "one fault waits" (length (remove-duplicates (mapcar (lambda (p) (getf p :fault)) (gethash (w-id w) (nd::node-parked-proofs m))) :test #'equalp)) 1)
                     (check-equal "a fifth writing of it finds the place full, and another fault no room"
                                  (list (nd::park-proof m (let ((q (copy-tree far))) (setf (getf q :accused) (string-upcase (getf q :accused))) q) '())
                                        (nd::park-proof m (rp-proof w a (first seqs) 9) '()))
                                  '(:full :full))
                     (remhash (w-id w) (nd::node-parked-proofs m)))))))))
(sb-int:unencapsulate 'nd:confiscate 'alone)
