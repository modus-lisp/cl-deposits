;;;; inspect/gen-seat-consent.lisp -- writes inspect/vectors/seat_consent.json (decisions 59, 60, 62), shared with
;;;; deposits-rust and the spec.  sbcl --load bin/load.lisp --load inspect/harness.lisp --load inspect/gen-seat-consent.lisp
(load (merge-pathnames "inspect/seat-world.lisp" (uiop:getcwd)))
(in-package #:cl-deposits.test)

(defun gsc-case (name decision rec refused-at why)
  (let* ((chain (reverse (nd:record-history rec)))
         (id (nd:record-id-hex rec)))
    (multiple-value-bind (ledger verified) (nd::verified-ledger chain id)
      (w:json-object "name" name "decision" decision "ledger_id" id
                     "updates" (coerce (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) chain) 'vector)
                     "today" (w:json-object "verified" (and ledger t) "chain_length" (length verified))
                     "ruled" (w:json-object "refused_at_or_before" refused-at "why" why)))))

(defun seq-of (rec type &key (by nil)) (let ((u (find-if (lambda (u) (and (eq (ignore-errors (op:update-type u)) type) (or (null by) (equalp by (op:field (op:update-op u) :quorum-member))))) (reverse (nd:record-history rec))))) (and u (up:update-seq u))))

(let ((cases '()))
  (multiple-value-bind (w a ms la) (seated-world "gsc-stranger" :stranger)
    (declare (ignore w a ms))
    (let ((qam (find-if (lambda (u) (and (eq (ignore-errors (op:update-type u)) :quorum-add-member) (every #'zerop (op:field (op:update-op u) :quorum-member-signature)))) (reverse (nd:record-history la)))))
      (push (gsc-case "a seat whose consent verifies under nothing, then a first QuorumBegin over it" "59" la (up:update-seq qam)
                      "the QuorumAddMember's consent (and blob) does not verify under the seated key") cases)))
  (multiple-value-bind (w a ms la) (seated-world "gsc-twin" :twin)
    (declare (ignore w a ms))
    (push (gsc-case "one party in two seats (02x and 03x), then a first QuorumBegin over both" "60" la (seq-of la :quorum-begin)
                    "seats are one per x-only key: the QuorumBegin names one party twice") cases))
  (multiple-value-bind (w win) (sock-winner-world "gsc-sock")
    (let ((b (base win w)))
      (push (gsc-case "a dispute winner seats its own second key and two strangers it holds, cosigned by them" "62" b
                      (up:update-seq (nd::record-latest b :quorum-begin))
                      "a winner's first QuorumBegin seats only the quorum at the fork point and parties whose consent verifies") cases)))
  (with-open-file (o (merge-pathnames "inspect/vectors/seat_consent.json" (uiop:getcwd)) :direction :output :if-exists :supersede)
    (write-string (w:json (w:json-object
      "_doc" "DEP-05 §Joining, DEP-02 §Co-signing, DEP-06 §Phase 4: seats nobody consented to (decision 59), one party seated twice (60), whom a dispute winner may seat (62). AWAITS THE USER'S RULINGS. Shared cl-deposits / deposits-rust / spec vector, written by cl inspect/gen-seat-consent.lisp. `updates`: a ledger's chain as a relay returns it, oldest first. `today`: what a reader with no replica (cl verified-ledger, Rust chain::verified_ledger) takes now: both programs must agree. `ruled`: what it must take once the decision is ruled: no update at `refused_at_or_before` or later."
      "cases" (coerce (reverse cases) 'vector)))
     o))
  (format t "~&wrote ~a cases~%" (length cases)))
