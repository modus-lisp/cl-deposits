;;;; inspect/gen-seat-warnings.lisp -- writes inspect/vectors/seat_warnings.json, shared with deposits-rust and the
;;;; spec: what a wallet warns of in the quorums a ledger's chain seats (DEP-04 "What a wallet warns of in a
;;;; quorum").  Each case's warnings are written here from what its world did, not by the code under test.
;;;; sbcl --load bin/load.lisp --load inspect/harness.lisp --load inspect/gen-seat-warnings.lisp
(load (merge-pathnames "inspect/seat-world.lisp" (uiop:getcwd)))
(in-package #:cl-deposits.test)

(defun gsw-case (name rec warnings)
  (w:json-object "name" name "ledger_id" (nd:record-id-hex rec)
                 "updates" (coerce (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) (reverse (nd:record-history rec))) 'vector)
                 "warnings" (coerce (loop for (kind seq keys block) in warnings
                                          collect (apply #'w:json-object "kind" kind "seq" seq "keys" (coerce (mapcar #'u:bytes->hex keys) 'vector)
                                                         (and block (list "block" block))))
                                    'vector)))

(defun gsw-qb (rec) (nd::record-latest rec :quorum-begin))
(defun gsw-members (qb) (op:field (op:update-op qb) :quorum-members))
(defun gsw-x= (a b) (equalp (up:x-only a) (up:x-only b)))

(let ((cases '()))
  ;; a first QuorumBegin over three members, each asked and consenting: nothing to warn of
  (multiple-value-bind (w a ms la) (base-world "gsw-honest" :members 3)
    (declare (ignore ms))
    (begin w a la)
    (assert (gsw-qb la))
    (push (gsw-case "a first QuorumBegin over three members who consented" la '()) cases))
  ;; decision 59's world: a stranger seated with a zero consent and a blob nobody signed
  (multiple-value-bind (w a ms la) (seated-world "gsw-stranger" :stranger)
    (declare (ignore a))
    (let* ((qb (gsw-qb la)) (them (mapcar #'nd:node-pubkey ms))
           (stranger (remove-if (lambda (k) (member k them :test #'equalp)) (gsw-members qb))))
      (assert (= 1 (length stranger)))
      (push (gsw-case "a stranger seated with a consent that verifies under nothing" la
                      (list (list "unconsented" (up:update-seq qb) stranger)))
            cases))
    (setf w nil))
  ;; decision 60's world: the first member seated twice, 02x and 03x, the second seat unasked
  (multiple-value-bind (w a ms la) (seated-world "gsw-twin" :twin)
    (declare (ignore w a))
    (let* ((qb (gsw-qb la)) (m1 (nd:node-pubkey (first ms))) (members (gsw-members qb)))
      (push (gsw-case "one party seated twice, 02x and 03x, the second seat never asked" la
                      (list (list "seated_twice" (up:update-seq qb) (remove-if-not (lambda (k) (gsw-x= k m1)) members))
                            (list "unconsented" (up:update-seq qb) (remove-if-not (lambda (k) (and (gsw-x= k m1) (not (equalp k m1)))) members))))
            cases)))
  ;; RUN 4b: an honest winner whose chain staged a stranger with collateral, never asked
  (let* ((w (acquired-world "gsw-4b")) (win (winner w)) (f (nd:find-fork win (w-id w) (nd:node-pubkey win)))
         (s (add-outsider w 31 :advertise nil)))
    (nd:append-operation win f (list :type :quorum-add-member :quorum-member (nd:node-pubkey s) :quorum-member-signature (zero64)
                                     :member-ledger-id (nd::node-member-ledger-hex s) :membership-until (+ *height* 5000)
                                     :member-response (nd::member-response-blob s (nd:node-pubkey win) (w-id w) nil (+ *height* 5000) (w:json-object) (nd::node-member-ledger-hex s))
                                     :member-signature (zero64)))
    (drive-all w 12)
    (let* ((b (base win w)) (qb (gsw-qb b)))
      (assert (member (nd:node-pubkey s) (gsw-members qb) :test #'equalp))
      (push (gsw-case "a dispute winner seats a stranger its chain staged without consent, beside former members" b
                      (list (list "unconsented" (up:update-seq qb) (list (nd:node-pubkey s)))))
            cases)))
  ;; an honest winner that asked an outsider with collateral, which consented
  (let* ((w (acquired-world "gsw-outsider")) (win (winner w)) (o (add-outsider w 32)))
    (drive-all w 12)
    (let* ((b (base win w)) (qb (gsw-qb b)))
      (assert (and qb (> (up:update-seq qb) (up:update-seq (nd::record-latest b :dispute-acquire)))
                   (member (nd:node-pubkey o) (gsw-members qb) :test #'equalp)))
      (push (gsw-case "a dispute winner seats former members and an outsider that consented" b '()) cases)))
  ;; decision 62's world, RUN 5: the winner seats its own key in the other parity and two strangers it holds
  (multiple-value-bind (w win socks seats) (sock-winner-world "gsw-sock")
    (declare (ignore socks))
    (let* ((b (base win w)) (qb (gsw-qb b)) (members (gsw-members qb)) (seq (up:update-seq qb)))
      (assert (null (set-difference members seats :test #'equalp)))
      (push (gsw-case "a dispute winner seats its own second key and two strangers it holds" b
                      (list (list "custodian_seated" seq (remove-if-not (lambda (k) (gsw-x= k (nd:node-pubkey win))) members))
                            ;; the twin's x-only key is the winner's, a member of the quorum before: only
                            ;; custodian_seated names it
                            (list "unconsented" seq (remove-if (lambda (k) (gsw-x= k (nd:node-pubkey win))) members))
                            (list "winner_strangers" seq (remove-if (lambda (k) (gsw-x= k (nd:node-pubkey win))) members))))
            cases)))
  ;; decision 62's option (g), RUN 6: a winner that seats nobody after its acquire (here: nobody to seat)
  (let* ((w (acquired-world "gsw-alone")) (win (winner w)))
    (drive-all w 12)
    (let* ((b (or (nd:find-fork win (w-id w) (nd:node-pubkey win)) (base win w))) (acq (nd::record-latest b :dispute-acquire)))
      (assert (and acq (equalp (lg:ledger-operator-key (nd:record-ledger b)) (nd:node-pubkey win))
                   (notany (lambda (u) (> (up:update-seq u) (up:update-seq acq))) (nd::record-updates-of b :quorum-begin))))
      (push (gsw-case "a dispute winner that has seated no quorum since its acquire" b
                      (list (list "custodian_alone" (up:update-seq acq) (list (nd:node-pubkey win)) (up:update-block-height acq))))
            cases)))
  (with-open-file (o (merge-pathnames "inspect/vectors/seat_warnings.json" (uiop:getcwd)) :direction :output :if-exists :supersede)
    (write-string (w:json (w:json-object
      "_doc" "DEP-04 \"What a wallet warns of in a quorum\" (SHOULD; no rule of validity). Shared cl-deposits / deposits-rust / spec vector, written by cl inspect/gen-seat-warnings.lisp. `updates`: a ledger's chain, oldest first, as a relay may return it (a reader must reach the same warnings in any order, and from its custody reading alone). `warnings`: for each QuorumBegin on the chain, in sequence order, and in this order of kinds: `seated_twice`, the members two or more of which share an x-only key; `custodian_seated`, the members whose x-only key is the QuorumBegin's author's; `unconsented`, the members not of the quorum before it (by x-only key) whose latest QuorumAddMember since that quorum, by the same author, lacks a consent and a member-response that verify for that author and this ledger (seat_consent_check.json, consented_with_member_response); `winner_strangers`, on a custodian's first QuorumBegin after a DisputeAcquire, the members no earlier QuorumBegin seated and no operator of the ledger held (by x-only key), when they are more than half. `keys` in the QuorumBegin's order. Last, when the chain ends in a DisputeAcquire that no QuorumBegin followed, `custodian_alone`: `seq` the acquire's, `keys` its new custodian, `block` the acquire's block height: the custodian holds the vault's worth under one key since then."
      "cases" (coerce (reverse cases) 'vector)))
     o))
  (format t "~&wrote ~a cases~%" (length cases)))
