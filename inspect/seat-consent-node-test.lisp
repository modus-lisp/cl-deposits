;;;; inspect/seat-consent-node-test.lisp -- node behaviour (DEP-06 §Phase 4, "Whom it seats"; lands with decision 62):
;;;; a winner takes as consent only a stage that carries the member's own, verified; a member asked to cosign a
;;;; winner's first QuorumBegin refuses one that seats a party neither of the quorum at the fork point nor consenting.
(load (merge-pathnames "inspect/seat-world.lisp" (uiop:getcwd)))
(in-package #:cl-deposits.test)

(defun scn-forge-stage (win f s id)
  "WIN's chain F carries a stage of S with a membership far ahead and no consent of S's."
  (nd:append-operation win f (list :type :quorum-add-member :quorum-member (nd:node-pubkey s) :quorum-member-signature (zero64)
                                   :member-ledger-id (nd::node-member-ledger-hex s) :membership-until (+ *height* 5000)
                                   :member-response (nd::member-response-blob s (nd:node-pubkey win) id nil (+ *height* 5000) (w:json-object) (nd::node-member-ledger-hex s))
                                   :member-signature (zero64))))

(with-gate ("seat consent: a winner seats no stage that carries no consent of its member's")
  (let* ((w (acquired-world "scn-winner")) (win (winner w)) (id (w-id w)) (f (nd:find-fork win id (nd:node-pubkey win)))
         (s (add-outsider w 31 :advertise nil)))
    ;; a stranger with collateral that refuses whoever asks: its stage is all there is
    (sb-int:encapsulate 'nd::handle-consent 'scn
      (lambda (fn node event params) (if (eq node s) (nd::respond node event nil :error "we do not join this quorum") (funcall fn node event params))))
    (scn-forge-stage win f s id)
    (unwind-protect (drive-all w 8) (sb-int:unencapsulate 'nd::handle-consent 'scn))
    (let* ((b (or (nd:find-fork win id (nd:node-pubkey win)) (base win w))) (l (nd:record-ledger b)))
      (check "the stranger that was never asked is not seated"
             (not (member (nd:node-pubkey s) (lg:ledger-quorum-members l) :key #'lg:member-pubkey :test #'equalp)))
      (check "nor counted among the consents" (not (member (nd:node-pubkey s) (nd::live-consents win b 0) :test #'equalp))))))

(with-gate ("seat consent: an honest rotation over several passes still seats its consents")
  (let* ((w (acquired-world "scn-honest")) (win (winner w)) (id (w-id w)))
    (add-outsider w 32)
    (drive-all w 12)
    (check "the winner's quorum began, over consents it took in earlier passes" (settled-p w win))
    (let ((l (nd:record-ledger (base win w))))
      (check-equal "three seated" (length (lg:ledger-quorum-members l)) 3))))

(with-gate ("seat consent: a member refuses to cosign a winner's QuorumBegin that seats a party without consent")
  (let* ((w (acquired-world "scn-cosign")) (win (winner w)) (id (w-id w)) (f (nd:find-fork win id (nd:node-pubkey win)))
         (s (add-outsider w 33 :advertise nil)) (fm (find-if (lambda (n) (not (eq n win))) (rest (w-nodes w)))))
    (scn-forge-stage win f s id)
    (loop repeat 3 do (dolist (n (w-nodes w)) (ignore-errors (nd:drive-disputes n))) (mine w 1))
    (let* ((r (or (nd:find-fork fm id (nd:node-pubkey win)) (base fm w)))
           (acq (nd::record-latest r :dispute-acquire))
           (former (remove win (rest (w-nodes w))))
           (o (list :type :quorum-begin :quorum-members (append (mapcar #'nd:node-pubkey former) (list (nd:node-pubkey s)))))
           (why (handler-case (progn (nd::check-reserves-outpoint fm r (list* :reserves-id "bcrt1qnothing" :amount 0 :collateral-amount 0 :ledger-hash (u:sha256 (hx "01")) :quorum-expiry 9000 o)) nil)
                  (error (e) (princ-to-string e)))))
      (check "the member holds the winner's acquire and its stage of the stranger" (and acq (nd::latest-stage r (nd:node-pubkey s) (up:update-seq acq)) t))
      (check (format nil "a QuorumBegin seating the stranger is refused before its vault is read: ~a" why) (and why (search "not of the quorum at the fork point" why)))
      (let ((twin (copy-seq (nd:node-pubkey win))))
        (setf (aref twin 0) (logxor (aref twin 0) 1))
        (check "one seating the custodian's own 03 twin is refused, though the custodian sat in the quorum at the fork point"
               (let ((why (nd::acquired-begin-seat-refusal r acq (list :type :quorum-begin :quorum-members (cons twin (rest (mapcar #'nd:node-pubkey former)))))))
                 (and why (search "the custodian's own key" why)))))
      (check "one over the quorum at the fork point alone is not"
             (null (and acq (nd::acquired-begin-seat-refusal r acq (list :type :quorum-begin :quorum-members (mapcar #'nd:node-pubkey former)))))))))
(report)
