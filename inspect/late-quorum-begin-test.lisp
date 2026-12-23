;;;; inspect/late-quorum-begin-test.lisp: a false theft (the watch stack, 2026-12-23).  An honest rotation
;;;; confirms, and its QuorumBegin reaches a member late.  The member's vault watch reads the spend first.
;;;;
;;;; With an anchor, as every authorised spend has: the spend is challenged, never proven on sight; a
;;;; QuorumBegin that comes within the challenge's window answers it, and nobody is accused; one that comes
;;;; after the window finds its signers accused already (the rule: w blocks to answer in), and a judge that
;;;; holds the QuorumBegin refuses that proof (vault_spend_anchor.txt: lapsed_but_answered).
;;;; Without an anchor: theft on its face, proven at once, whatever QuorumBegin names it later.  An honest
;;;; rotation is never without one.
;;;;
;;;; The ledger, its vault and the spends are those of inspect/vectors/vault_spend_anchor.txt (shared with
;;;; deposits-rust, whose an_honest_rotation_whose_quorum_begin_comes_late runs the same).
(in-package #:cl-deposits.test)

(defun late-qb-vector ()
  "(values updates spends answers prevout): the vector's updates, its spends by name, (name anchor answer-hash)."
  (let ((updates '()) (spends (make-hash-table :test #'equal)) (answers '()) (prevout nil))
    (with-open-file (in (vector-path "vault_spend_anchor.txt"))
      (loop for line = (read-line in nil) while line
            unless (or (zerop (length line)) (char= (char line 0) #\#))
              do (let ((w (uiop:split-string line :separator " ")))
                   (cond ((string= (first w) "update") (push (up:decode-update (u:hex->bytes (second w))) updates))
                         ((string= (first w) "prevout") (setf prevout (second w)))
                         ((string= (first w) "spend") (setf (gethash (second w) spends) (third w)))
                         ((string= (first w) "answer") (push (rest w) answers))))))
    (values updates spends answers prevout)))

(defun late-qb-world (spend-name when)
  "The member's watch reads SPEND-NAME at 1000 holding the ledger without the rotation's QuorumBegin, which
   reaches it WHEN: :in-window, :after-lapse or :never.  (list form-recorded accused-before accused-at-the-end
   answered-p)."
  (multiple-value-bind (updates spends answers prevout) (late-qb-vector)
    (let* ((answer-hash (third (find "rotation_rung0" answers :key #'first :test #'string=)))
           (u3 (find answer-hash updates :key (lambda (u) (u:bytes->hex (up:chain-hash u))) :test #'string=))
           (by-hash (lambda (h) (find h updates :key (function up:chain-hash) :test (function equalp))))
           (u2 (funcall by-hash (up:update-prev-hash u3))) (u1 (funcall by-hash (up:update-prev-hash u2)))
           (u0 (funcall by-hash (up:update-prev-hash u1)))
           (id (u:bytes->hex (up:update-ledger-id u0)))
           (height 1003) (accused '())
           (block (lambda (h) (u:sha256 (u:ascii->bytes (format nil "block ~a" h)))))
           (n (nd:make-node :priv (tk (+ 77000000 (sxhash (list spend-name when)))) :bus (bus:make-mock-bus)
                            :height-fn (lambda () height) :block-hash-fn block
                            :height-of-block (lambda (b) (loop for h from 0 to (+ height 10) when (equalp (funcall block h) b) return h))))
           (hex (gethash spend-name spends))
           (tx (btx:parse-tx (cl-consensus.wire:make-reader (u:hex->bytes hex))))
           (spend (list :txid (u:sha256 (u:ascii->bytes "vault")) :vout 0 :tx hex :height 1000 :block-hash (funcall block 1000)
                        :prevouts (coerce (fr::parse-prevouts (list prevout)) 'list)))
           (key (nd::vault-spend-key id (btx:tx-txid tx))))
      (nd:open-ledger n :reserves-id (format nil "genesis:late-~a-~a" spend-name when))
      (flet ((hold (chain)
               ;; as it reaches us: on the relay, by its operator, and in our replica
               (dolist (u chain)
                 (bus:bus-publish (nd::node-bus n) (w:update-event (w:nostr-keypair (w:even-y-privkey (tk 424242))) u)))
               (setf (gethash id (nd::node-ledgers n))
                     (nd::index-record (nd::make-record :id-hex id :ledger (lg:replay chain) :history (reverse chain)))))
             (pass () (handler-bind ((warning #'muffle-warning)) (nd::publish-owed-vault-spends n)))
             (entry () (gethash key (nd::node-reported-vault-spend n))))
        (sb-int:encapsulate 'nd::broadcast-fraud 'late (lambda (f node p &rest r) (declare (ignore f node r)) (push (getf p :accused) accused) t))
        (sb-int:encapsulate 'nd::ledgers-operated-by 'late
                            (lambda (f node k &rest r) (declare (ignore f node r)) (values (list (u:bytes->hex (u:sha256 k))) t)))
        (unwind-protect
             (let ((nd::*require-chain-view* nil) form before)
               (hold (list u0 u1 u2))
               (nd::note-vault-spend n (nd:find-record n id) spend 1)
               (setf form (getf (entry) :form))
               (pass) (incf height 10) (pass)
               (setf before (length accused))
               (when (eq when :in-window) (hold (list u0 u1 u2 u3)) (pass))
               (incf height 300) (pass) (incf height) (pass)      ; past any window (w is 72 where nobody declared one)
               (when (eq when :after-lapse) (hold (list u0 u1 u2 u3)) (incf height) (pass))
               (list form before (length (remove-duplicates accused :test #'equal)) (and (getf (entry) :answered) t)))
          (sb-int:unencapsulate 'nd::broadcast-fraud 'late)
          (sb-int:unencapsulate 'nd::ledgers-operated-by 'late))))))

(with-gate ("an honest rotation whose QuorumBegin comes late: challenged, answered in its window; unanchored it is theft whatever names it")
  (let ((in (late-qb-world "rotation_rung0" :in-window)) (after (late-qb-world "rotation_rung0" :after-lapse))
        (never (late-qb-world "rotation_rung0" :never)))
    (format t "LATE anchored: in the window ~s, after the lapse ~s, never ~s~%" in after never)
    (check-equal "anchored: it is challenged, and nobody is accused on sight" (subseq in 0 2) '(:challenge 0))
    (check-equal "the QuorumBegin comes within the window: answered, and nobody is ever accused" (cddr in) '(0 t))
    (check "it never comes: the challenge lapses, and its signers are accused (the control: the world can accuse)"
           (and (eq (first never) :challenge) (zerop (second never)) (plusp (third never)) (not (fourth never))))
    (check "it comes after the lapse: its signers were accused already, as the rule has it (w blocks to answer in)"
           (and (zerop (second after)) (= (third after) (third never)))))
  (let ((in (late-qb-world "bare" :in-window)) (never (late-qb-world "bare" :never)))
    (format t "LATE unanchored: in the window ~s, never ~s~%" in never)
    (check "no anchor: theft on its face, its signers accused on sight"
           (and (eq (first never) :unanchored) (plusp (second never))))
    (check-equal "and a QuorumBegin after it changes nothing: none answers an unanchored spend" (list (first in) (second in) (fourth in))
                 (list :unanchored (second never) nil))))
