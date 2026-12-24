;;;; inspect/offer-term-test.lisp -- DEP-10 §Offers: no funding offer is given, cosigned or taken once the offering
;;;; quorum's term is over or its ledger is in dispute.  Until 2026-12-23 an operator whose quorum had ended gave
;;;; one, cosigned by a member of that quorum, and the wallet took it (wallet-seat-check RUN, honest dispute): a
;;;; payment to it is credited by nobody until a quorum sits, and the cosignature commits nobody.  Vector
;;;; offer_term.json, shared with deposits-rust.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(with-gate ("offer_term.json: when an offer is refused for its quorum")
  (loop for c across (gethash "cases" (json-simple:parse (uiop:read-file-string (vector-path "offer_term.json"))))
        do (flet ((g (k) (let ((x (gethash k c))) (if (and x (symbolp x) (string= (symbol-name x) "NULL")) nil x))))
             (check-equal (g "name")
                          (let ((r (nd::offer-term-refusal (if (string= (g "quorum_state") "pre-quorum") :pre-quorum :active)
                                                           (g "members") (g "quorum_expiry") (g "height") (eq (g "in_dispute") t))))
                            (and r (string-downcase (substitute #\_ #\- (symbol-name r)))))
                          (g "refusal")))))

(defun ot-refused (thunk)
  "The error THUNK signals, as text, or NIL."
  (handler-case (progn (funcall thunk) nil) (error (e) (princ-to-string e))))

(with-gate ("no offer is given, cosigned or taken once its quorum's term is over")
  (multiple-value-bind (w a ms la) (offer-world "offer-term")
    (declare (ignore la))
    (let* ((wal (w-wallet w)) (id (w-id w)) (expiry (lg:ledger-quorum-expiry (nd:record-ledger (w-la w))))
           (kept nil))
      (setf *height* (- expiry 10))
      (setf kept (ignore-errors (nd:wallet-make-offer wal id 4000 :blocks-valid 1000)))
      (check "within the term an offer is given and cosigned" (and kept (w:jget kept "cosigner_pubkey")))
      (setf *height* expiry)
      (let ((why (ot-refused (lambda () (nd:wallet-make-offer wal id 3000)))))
        (check "at its expiry block the operator gives none" (and why (search "term" why)) why))
      (when kept
        (let ((asked (nd::send-request a id "cosign_offer" kept :want 9 :timeout 0.5)))
          (check "nor does a member cosign one" (and asked (notany (lambda (r) (w:jget r "success")) asked)) asked)
          (check "and each says why" (every (lambda (r) (search "term" (or (w:jget r "error") ""))) asked)))
        (let ((why (ot-refused (lambda () (nd::wallet-check-offer wal id kept :deposit-id nil)))))
          (check "nor does the wallet take one given before" (and why (search "term" why)) why)))
      (check "the members were asked" (= (length ms) 3)))))

(with-gate ("no offer is given while the ledger is in dispute, within its term")
  (multiple-value-bind (w a ms la) (offer-world "offer-dispute")
    (let* ((wal (w-wallet w)) (id (w-id w)) (m (second ms)))
      (setf *height* 1100)
      (check "before the dispute an offer is given" (ignore-errors (nd:wallet-make-offer wal id 4000)))
      (nd::enter-dispute m (base m w) (lg:ledger-sequence (nd:record-ledger (base m w))) :reason "operator_unresponsive")
      (loop repeat 3 do (dolist (x (w-nodes w)) (ignore-errors (nd:drive-disputes x))))
      (check "the operator sees the dispute" (nd::ledger-in-dispute-p a la))
      (let ((why (ot-refused (lambda () (nd:wallet-make-offer wal id 3000)))))
        (check "then it gives none" (and why (search "dispute" why)) why)))))
