;;;; inspect/confiscation-vote-test.lisp: a confiscation proposed by one implementation and voted on
;;;; by the other, and what a late entry and a flood of arm manifests do to one that confirmed
;;;; (DEP-03 §Arm manifests).  The proposal is deposits-rust's own, recorded with the state it was
;;;; built from by its named_dispute_tests.rs.
(in-package #:cl-deposits.test)
(setf nd::*drive-dispute-on-enter* nil)

(defun cv-hex (s) (u:hex->bytes s))

(defun cv-node (v member bus)
  "Member MEMBER of the dispute V holds, a node of ours on V's chain: the ledger and every fork."
  (let* ((txs (loop for c across (gethash "transactions" v)
                    for tx = (btx:parse-tx (cl-consensus.wire:make-reader (cv-hex (gethash "tx" c))))
                    collect (list (btx:tx-txid tx) tx (gethash "height" c))))
         (tip (gethash "height" v)) (id (gethash "ledger" v))
         (out (lambda (txid vout) (let ((e (assoc txid txs :test #'equalp)))
                                    (and e (values (nth vout (btx:tx-outputs (second e))) (third e))))))
         (node (nd:make-node :priv (tk (parse-integer (aref (gethash "member_keys" v) member) :radix 16)) :bus bus :network "regtest"
                             :height-fn (lambda () tip)
                             :chain-fn (lambda (txid vout &rest r) (declare (ignore r))
                                         (multiple-value-bind (o h) (funcall out txid vout)
                                           (and o (list :value-sats (btx:txout-value o) :script (btx:txout-script o) :confirmations (1+ (- tip h))))))
                             :tx-fn (lambda (txid) (let ((e (assoc txid txs :test #'equalp))) (and e (values (second e) (1+ (- tip (third e)))))))
                             :pledge-fn (lambda (txid vout from) (declare (ignore from))
                                          (multiple-value-bind (o h) (funcall out txid vout)
                                            (and o (list :created h :value-sats (btx:txout-value o) :spend :unspent))))))
         (ups (map 'list (lambda (x) (up:decode-update (cv-hex x))) (gethash "updates" v)))
         (view (nd::dispute-view node id ups)))
    (loop for k being the hash-keys of (nd::node-ledgers view) using (hash-value r) do (setf (gethash k (nd::node-ledgers node)) r))
    (dolist (x ups) (bus:bus-publish bus (w:update-event (nd::node-keypair node) x)))
    node))

(with-gate ("DEP-03 arm manifests: a confiscation deposits-rust proposed, over entries naming 6, 8 and 8, the first again at 8")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "confiscation_proposal.json")))) (id (gethash "ledger" v))
         (req (gethash "request" v)) (heard '()))
    ;; each member that did not propose it signs it
    (dolist (m '(0 2))
      (let* ((bus (bus:make-mock-bus)) (n (cv-node v m bus)) (answer nil))
        (sb-int:encapsulate 'nd::respond 'ear (lambda (f node request success &key result error)
                                                (declare (ignore f node request)) (setf answer (list success result error))))
        (unwind-protect (nd::handle-confiscation-sign n (w:request-event (nd::node-keypair n) id "confiscation_sign" req) req)
          (sb-int:unencapsulate 'nd::respond 'ear))
        (check (format nil "member ~a, entered at 8~:[~; after 6~], signs it" m (zerop m)) (first answer) (third answer))
        (when (first answer)
          (check "its signature is over the proposer's own sighash"
                 (secp:schnorr-verify (up:x-only (nd:node-pubkey n)) (cv-hex (gethash "sighash" req))
                                                      (cv-hex (w:jget (second answer) "signature"))))
          (check-equal "a signature for each rung" (length (w:jget (second answer) "rung_signatures")) (length (gethash "unsigned_rungs" req)))
          (check "and it publishes the proposer's manifest" (= 4 (count w:+kind-challenge-answer+ (bus:mock-bus-events bus) :key #'cl-nostr.event:event-kind))))))
    ;; the same request without an armer is refused
    (let* ((n (cv-node v 0 (bus:make-mock-bus))) (m (w:manifest-arms-of (gethash "arms" req))))
      (check "a proposal that leaves out an armer we count is refused"
             (handler-case (progn (nd::dispute-proposed n id (rest m)) nil)
               (error (e) (search "leaves out" (princ-to-string e))))))
    ;; and ours, from the same state, is the same request
    (let ((n (cv-node v 1 (bus:make-mock-bus))))
      (sb-int:encapsulate 'nd::send-request 'ear (lambda (f node id-hex action params &rest r)
                                                   (declare (ignore f node id-hex r)) (push (cons action params) heard) nil))
      (unwind-protect (ignore-errors (nd::confiscate n id :respectful t))
        (sb-int:unencapsulate 'nd::send-request 'ear))
      (let ((ours (cdr (assoc "confiscation_sign" heard :test #'string=))))
        (check "we propose it too" ours)
        (when (and ours (uiop:getenv "WRITE_PROPOSAL"))     ; the same with our request, for deposits-rust to vote on
          (setf (gethash "note" v) "confiscation_proposal.json, with the request a cl-deposits member made of the same state (inspect/confiscation-vote-test.lisp)."
                (gethash "request" v) ours)
          (with-open-file (o (uiop:getenv "WRITE_PROPOSAL") :direction :output :if-exists :supersede) (format o "~a~%" (w:json v)))
          (setf (gethash "request" v) req))
        (when ours
          (dolist (k '("sighash" "unsigned_tx" "unsigned_rungs" "tier_index"))
            (check-equal (format nil "the same ~a" k) (w:jget ours k) (gethash k req)))
          (check-equal "the same arms, by digest" (w:manifest-arms-of (w:jget ours "arms")) (w:manifest-arms-of (gethash "arms" req))))))))

;;; What a node from before 2026-12-16 proposes, over entries naming 6, 8 and 8, at the lowest.
(with-gate ("DEP-03 where a dispute starts: a proposal from before the rule is excused but not signed")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "confiscation_proposal_before.json")))) (id (gethash "ledger" v))
         (req (gethash "request" v)) (arms (w:manifest-arms-of (gethash "arms" req))) (h (gethash "height" v))
         (ups (map 'list (lambda (x) (up:decode-update (cv-hex x))) (gethash "updates" v)))
         (n (cv-node v 2 (bus:make-mock-bus))))
    (check "a member that entered at 8 does not sign it"
           (handler-case (progn (nd::dispute-proposed n id arms) nil) (error (e) (search "participants" (princ-to-string e)))))
    (let ((views (nd::named-views n id ups arms :closes h)))
      (loop for rung across (gethash "unsigned_rungs" req)
            for tx = (btx:parse-tx (cl-consensus.wire:make-reader (cv-hex rung)))
            do (check-equal "only the reading before the rule rebuilds it"
                            (loop for view in views when (nd::rebuild-matches-p view id tx :manifest arms)
                                  collect (nd::reading-supported-p (gethash :reading (nd::node-dispute-notes view))))
                            '(nil))))))

;;; A relay that answers with its newest LIMIT events, and never more than CAP.
(defclass capped-bus (bus:mock-bus) ())
(defmethod bus:bus-fetch ((b capped-bus) filter)
  (let ((all (call-next-method)))
    (last all (min 100 (or (cl-nostr.filter::filter-limit filter) 100)))))

(with-gate ("DEP-03 arm manifests: a flood of manifests pushes no honest signer's out")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "confiscation_proposal.json")))) (id (gethash "ledger" v))
         (req (gethash "request" v)) (bus (make-instance 'capped-bus)) (honest (w:manifest-arms-of (gethash "arms" req)))
         (txid (u:sha256 (u:ascii->bytes "spend")))
         (signer (cv-node v 1 bus)) (hostile (cv-node v 0 bus)) (judge (cv-node v 2 bus))
         (stranger (nd:make-node :priv (tk 9191919191) :bus bus :network "regtest"))
         (stale (nd:make-node :priv (tk 9292929292) :bus bus :network "regtest"))     ; holds nothing of the ledger
         (ups (map 'list (lambda (x) (up:decode-update (cv-hex x))) (gethash "updates" v)))
         (say (lambda (n arms) (bus:bus-publish bus (w:challenge-answer-event (nd::node-keypair n) id (u:bytes->hex txid) "" '() :arms arms)))))
    (funcall say signer honest)
    (dolist (n (list hostile stranger))
      (dotimes (i 300) (funcall say n (mapcar (lambda (a) (list (first a) (+ 1000 i))) honest))))
    (check "a member that heard them all still holds the signer's" (member honest (nd::arm-manifests-of judge id 1) :test #'equalp))
    (clrhash (nd::node-arm-manifests judge))
    (check "and reads it again after a restart" (member honest (nd::arm-manifests-of judge id 1 :refresh t) :test #'equalp))
    (check "a judge that never followed the ledger reads it, from the updates' own quorum"
           (member honest (nd::arm-manifests-of stale id 1 :refresh t :updates ups) :test #'equalp))
    (check "each sender within its bound"
           (<= (length (gethash id (nd::node-arm-manifests judge))) (+ (* 4 nd::*answers-per-member*) nd::*answers-of-others*)))
    ;; another's manifest for our txid is not ours: we publish all the same
    (let ((tx (btx:parse-tx (cl-consensus.wire:make-reader (cv-hex (aref (gethash "unsigned_rungs" req) 0)))))
          (n0 (length (bus:mock-bus-events bus))))
      (bus:bus-publish bus (w:challenge-answer-event (nd::node-keypair hostile) id (u:bytes->hex (btx:tx-txid tx)) "" '() :arms (list (list (nd:node-pubkey hostile) 1))))
      (nd::publish-arm-manifest signer id tx nil :arms honest)
      (check-equal "an attacker naming the spend first does not stop a signer publishing" (length (bus:mock-bus-events bus)) (+ n0 2)))))

(report)
