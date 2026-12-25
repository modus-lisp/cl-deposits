;;;; inspect/custody-agrees.lisp — the custody reading (src/custody-read.lisp, DEP-04 §"Reading a long ledger")
;;;; against the whole-chain reading, on whatever a gate's relay holds.  Loaded by the one-vault gates, which
;;;; call CUSTODY-AGREES where their ledger has just changed hands.
(in-package #:cl-deposits.test)

(defun relay-updates (bus id-hex)
  "Every authentic update of the ledger ID-HEX that BUS holds."
  (let ((id (u:hex->bytes id-hex)))
    (loop for e in (bus:mock-bus-events bus)
          for u = (and (= (cl-nostr.event:event-kind e) w:+kind-update+) (ignore-errors (w:event->update e)))
          when (and u (equalp (up:update-ledger-id u) id) (up:authentic-p u)) collect u)))

(defun custody-summary (l)
  (flet ((keys (ms) (mapcar (lambda (m) (u:bytes->hex (lg:member-pubkey m))) ms)))
    (list :operator (and (lg:ledger-operator-key l) (u:bytes->hex (lg:ledger-operator-key l)))
          :members (keys (lg:ledger-quorum-members l)) :standbys (keys (lg:ledger-quorum-standbys l))
          :expiry (lg:ledger-quorum-expiry l) :vacant (and (lg:ledger-vacant l) t) :seated (and (lg:ledger-seated l) t)
          :sequence (lg:ledger-sequence l))))

(defun custody-agrees (what bus id-hex &key (custody-only t))
  "Check that the custody reading of what BUS holds of ID-HEX names the operator, vault and tip the whole chain
   does, in either order of arrival; and, CUSTODY-ONLY, that it does so from the custody updates, the operator's
   newest and whatever it asks for by sequence, without the payments."
  (let* ((all (relay-updates bus id-hex)) (whole (nd:verified-ledger all id-hex)))
    (check (format nil "~a: the whole chain reads" what) whole)
    (when whole
      (dolist (order (list all (reverse all)))
        (multiple-value-bind (read why) (nd::custody-of-ledger order id-hex)
          (check-equal (format nil "~a: the custody reading of everything~:[, reversed~;~]~@[ (~a)~]" what (eq order all) why)
                       (and read (custody-summary (nd::cr-ledger read))) (custody-summary whole))))
      (when custody-only
        (let* ((custody (remove-if-not (lambda (u) (member (nd::%update-kind u) nd::+custody-read-ops+)) all))
               (operator (lg:ledger-operator-key whole))
               (newest (and operator (last (sort (remove-if-not (lambda (u) (nd::same-party-p (up:update-operator-id u) operator)) (copy-list all))
                                                 #'< :key #'up:update-seq)
                                           nd::+custody-newest+)))
               (given (remove-duplicates (append custody newest) :test #'eq)) (asked '()))
          (loop repeat 8
                do (multiple-value-bind (read why wants) (nd::custody-of-ledger given id-hex :asked asked)
                     (cond (wants (setf asked (append wants asked)
                                        given (append given (remove-if-not (lambda (u) (member (up:update-seq u) wants)) all))))
                           (t (check-equal (format nil "~a: the custody reading of the custody updates~@[ (~a)~]" what why)
                                           (and read (custody-summary (nd::cr-ledger read))) (custody-summary whole))
                              (return))))))))))
