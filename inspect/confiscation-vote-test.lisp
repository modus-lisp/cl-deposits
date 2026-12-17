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

;;; An entry dated below the update it follows: our replica refuses it, a judge reads it, and so do
;;; deposits-rust's builders and voters.  So do ours, or a colluder's one entry would have the two
;;; implementations start the dispute at different updates and sign nothing of each other's (found
;;; 2026-12-17).  deposits-rust's request over one, our vote on it, and ours of the same state.
(with-gate ("DEP-03 an entry our replica refuses counts for us as it does for a judge (a request of deposits-rust's)")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "confiscation_backdated_entry.json")))) (id (gethash "ledger" v)) (req (gethash "request" v))
         (all (map 'list (lambda (x) (up:decode-update (cv-hex x))) (gethash "updates" v))) (stranger (cl-nostr.keys:generate-keypair))
         (bad (find-if (lambda (u) (let ((p (find (up:update-prev-hash u) all :key #'up:chain-hash :test #'equalp))) (and p (< (up:update-block-height u) (up:update-block-height p))))) all))
         (who (up:update-operator-id bad)))
    (flet ((member-node (i updates)     ; what the third member signed reaches it from the relay alone
             (let* ((bus (bus:make-mock-bus)) (theirs (remove who updates :key #'up:update-operator-id :test-not #'equalp))
                    (n (progn (setf (gethash "updates" v) (map 'vector (lambda (u) (u:bytes->hex (up:encode-update u))) updates)) (cv-node v i bus))))
               (remhash (nd::fork-key id who) (nd::node-ledgers n))
               (dolist (u theirs) (bus:bus-publish bus (w:update-event stranger u)))
               (check-equal "it holds the ledger up to 8" (lg:ledger-sequence (nd::record-ledger (nd:find-record n id))) 8)
               (check "the dispute is read whole" (nd:read-dispute n id))
               (check "and its replica refused the entry" (null (let ((f (nd:find-fork n id who))) (and f (nd::record-latest f :dispute-enter)))))
               n)))
      ;; before the two that entered at 6 enter again, at sequences 9 and 10
      (let* ((n (member-node 0 (remove-if (lambda (u) (and (not (eq u bad)) (> (up:update-seq u) 8))) all))) (r (nth-value 1 (nd::dispute-in-force n id))))
        (check-equal "the dispute starts at 8" (nd::reading-seq r) 8)
        (check "and we, entered at 6, enter again there" (nd::entry-outrun n id)))
      (let ((n (member-node 0 all)) (answer nil))
        (sb-int:encapsulate 'nd::respond 'ear (lambda (f node request success &key result error) (declare (ignore f node request)) (setf answer (list success result error))))
        (unwind-protect (nd::handle-confiscation-sign n (w:request-event (nd::node-keypair n) id "confiscation_sign" req) req) (sb-int:unencapsulate 'nd::respond 'ear))
        (check "a member that entered at 6 and again at 8 signs deposits-rust's" (first answer) (third answer)))
      (let ((n (member-node 1 all)) (heard '()))
        (sb-int:encapsulate 'nd::send-request 'ear (lambda (f node id-hex action params &rest r) (declare (ignore f node id-hex r)) (push (cons action params) heard) nil))
        (unwind-protect (ignore-errors (nd::confiscate n id :respectful t)) (sb-int:unencapsulate 'nd::send-request 'ear))
        (let ((ours (cdr (assoc "confiscation_sign" heard :test #'string=))))
          (check "we propose it too" ours)
          (when ours
            (dolist (k '("sighash" "unsigned_tx" "unsigned_rungs" "tier_index")) (check-equal (format nil "the same ~a" k) (w:jget ours k) (gethash k req)))
            (when (uiop:getenv "WRITE_BACKDATED")
              (setf (gethash "note" v) "confiscation_backdated_entry.json, with the request a cl-deposits member made of the same state (inspect/confiscation-vote-test.lisp)."
                    (gethash "updates" v) (map 'vector (lambda (u) (u:bytes->hex (up:encode-update u))) all) (gethash "request" v) ours)
              (with-open-file (o (uiop:getenv "WRITE_BACKDATED") :direction :output :if-exists :supersede) (format o "~a~%" (w:json v))))))))))

;;; The block a spend confirms in lies above the tip it is built at, and a judge counts the entries up to it.
;;; Those of this dispute are dated 1011: while they are at most six blocks ahead and change what is read,
;;; nobody builds or signs.  The same five tips in deposits-rust's named_dispute_tests.rs.
(with-gate ("DEP-03 an entry dated a few blocks above our tip is waited for, and one further ahead is not")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "confiscation_proposal.json")))) (id (gethash "ledger" v)))
    (loop for (tip waits) in '((1004 nil) (1005 t) (1010 t) (1011 nil) (1013 nil))
          do (setf (gethash "height" v) tip)
             (let ((n (cv-node v 0 (bus:make-mock-bus))) (m (w:manifest-arms-of (gethash "arms" (gethash "request" v)))))
               (check-equal (format nil "at ~a" tip) (and (nd::entry-ahead n id) t) waits)
               (when waits
                 (dolist (f (list (lambda () (nd::dispute-to-confiscate n id)) (lambda () (nd::dispute-proposed n id m))))
                   (check "neither builds nor signs" (handler-case (progn (funcall f) nil) (error (e) (search "not yet" (princ-to-string e)))))))))))

;;; inspect/vectors/entry_ahead.json, written by deposits-rust's fork_support_tests.rs: which entries
;;; dated above the tip are waited for.  Only a member's first, or it could renew the wait for good.
(with-gate ("DEP-03 only a member's first entry is waited for, and no stranger's (shared vector)")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "entry_ahead.json")))))
    (check-equal "every case is read" (length (gethash "cases" v)) 9)
    (loop for c across (gethash "cases" v)
          do (dolist (k '("ledger" "member_keys" "transactions")) (setf (gethash k c) (gethash k v)))
             (check-equal (gethash "name" c) (and (nd::entry-ahead (cv-node c 0 (bus:make-mock-bus)) (gethash "ledger" v)) t) (and (gethash "waits" c) t)))))

;;; A builder's anchor and the sum it pays are read at one sequence.  Over a member's older entry with no
;;; proof, naming 6, and two at 8, a deposits-rust build of November took the anchor at 6 and the sum at
;;; 8, which no judge rebuilds (regtest c25946c6, 8f85e70f).
(with-gate ("DEP-03 where a dispute starts: an unproved lower entry moves neither the anchor nor the sum")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "confiscation_unproved_entry.json")))) (id (gethash "ledger" v))
         (req (gethash "request" v)) (heard '()) (answer nil)
         (n (cv-node v 1 (bus:make-mock-bus))) (voter (cv-node v 2 (bus:make-mock-bus)))
         (ups (map 'list (lambda (x) (up:decode-update (cv-hex x))) (gethash "updates" v)))
         (opener (up:update-operator-id (find 0 ups :key #'up:update-seq)))
         (anchor (lambda (seq) (nd::fork-point-anchor (find-if (lambda (u) (and (= seq (up:update-seq u)) (equalp opener (up:update-operator-id u)))) ups)))))
    (sb-int:encapsulate 'nd::send-request 'ear (lambda (f node id-hex action params &rest r)
                                                 (declare (ignore f node id-hex r)) (push (cons action params) heard) nil))
    (unwind-protect (ignore-errors (nd::confiscate n id :respectful t))
      (sb-int:unencapsulate 'nd::send-request 'ear))
    (let* ((ours (cdr (assoc "confiscation_sign" heard :test #'string=)))
           (tx (and ours (btx:parse-tx (cl-consensus.wire:make-reader (cv-hex (elt (w:jget ours "unsigned_rungs") 0)))))))
      (check "we propose it" ours)
      (when tx
        (check-equal "the anchor is 8's, not 6's" (list (equalp (cl-deposits.rotation:anchor-of tx) (funcall anchor 8)) (equalp (cl-deposits.rotation:anchor-of tx) (funcall anchor 6))) '(t nil))
        (check-equal "and so is the sum" (btx:txout-value (elt (btx:tx-outputs tx) 0)) 8000)
        (check-equal "over the two with grounds" (length (w:jget ours "arms")) 2)
        (dolist (k '("sighash" "unsigned_tx" "unsigned_rungs" "tier_index"))
          (check-equal (format nil "deposits-rust's ~a" k) (w:jget ours k) (gethash k req)))
        (check-equal "its arms" (w:manifest-arms-of (w:jget ours "arms")) (w:manifest-arms-of (gethash "arms" req)))))
    (sb-int:encapsulate 'nd::respond 'ear (lambda (f node request success &key result error)
                                            (declare (ignore f node request)) (setf answer (list success result error))))
    (unwind-protect (nd::handle-confiscation-sign voter (w:request-event (nd::node-keypair voter) id "confiscation_sign" req) req)
      (sb-int:unencapsulate 'nd::respond 'ear))
    (check "a voter signs it" (first answer) (third answer))))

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

;;; A confiscation from before arms were named by digest: the only manifest published for it has none.
;;; Challenged, a member publishes the arms again by digest, and an armer that then signs another arm
;;; at the sequence named takes nothing from it.  Without the answer that arm convicts the signers.
(with-gate ("DEP-03 arm manifests: a challenge brings an old manifest back by digest")
  (dolist (answered '(t nil))
    (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "confiscation_proposal.json")))) (id (gethash "ledger" v))
           (h (1+ (gethash "height" v))) (bus (bus:make-mock-bus)) (member (cv-node v 1 bus)) (judge (cv-node v 0 bus))
           (ups (map 'list (lambda (x) (up:decode-update (cv-hex x))) (gethash "updates" v)))
           (tx (btx:parse-tx (cl-consensus.wire:make-reader (cv-hex (aref (gethash "unsigned_rungs" (gethash "request" v)) 0)))))
           (txid (u:bytes->hex (btx:tx-txid tx))) (arms (w:manifest-arms-of (gethash "arms" (gethash "request" v))))
           (anchor (make-string 64 :initial-element #\a)) (guilty (tk (parse-integer (aref (gethash "member_keys" v) 2) :radix 16)))
           (arm (find-if (lambda (u) (and (equalp (up:update-operator-id u) (up:compressed-pubkey guilty)) (eq :dispute-armed (op:update-type u)))) ups))
           (late (loop for n from 0 below 256
                       for op = (let ((o (copy-list (op:update-op arm)))) (setf (getf o :commitment-hash) (make-array 20 :element-type '(unsigned-byte 8) :initial-element n)) o)
                       for u = (up:make-signed-update :operator-id (up:compressed-pubkey guilty) :ledger-id (u:hex->bytes id) :seq (up:update-seq arm)
                                                      :prev-hash (up:update-prev-hash arm) :block-height (up:update-block-height arm)
                                                      :block-hash (up:update-block-hash arm) :message (op:encode-operation op))
                       do (up:sign-operator u guilty)
                       when (u:bytes< (up:operator-digest u) (up:operator-digest arm)) return u)))
      (setf (nd::node-tx-fn member) (lambda (x) (and (equalp x (btx:tx-txid tx)) (values tx 1))))
      (bus:bus-publish bus (w:challenge-answer-event (nd::node-keypair member) id txid anchor '() :arms (mapcar (lambda (a) (subseq a 0 2)) arms)))
      (when answered
        (nd::handle-spend-challenge member (w:spend-challenge-event (nd::node-keypair judge) id txid anchor "")))
      (check-equal (format nil "the arms ~:[are not~;are~] published by digest" answered)
                   (and (member arms (nd::arm-manifests-of judge id 1 :refresh t) :test #'equalp) t) answered)
      (check "the third member signs another arm at the sequence named" (and late (= (up:update-seq late) (up:update-seq arm))))
      ;; a relay returns the two arms in either order; with no digest the verdict may hang on it
      (check-equal (format nil "a judge ~:[no longer ~;~]excuses the spend" answered)
                   (loop for updates in (list (append ups (list late)) (cons late ups))
                         always
                     (loop for m in (nd::arm-manifests-of judge id 1 :refresh t)
                           thereis (loop for view in (ignore-errors (nd::named-views judge id updates m :closes h))
                                         thereis (and (ignore-errors (nd::rebuild-matches-p view id tx :manifest m)) t))))
                   answered))))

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
