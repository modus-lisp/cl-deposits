;;;; inspect/offer-term-test.lisp -- DEP-10 §Offers: no funding offer is given, cosigned or taken once the offering
;;;; quorum's term is over or its ledger has no operator that may take a payment.  Until 2026-12-23 an operator whose
;;;; quorum had ended gave one, cosigned by a member of that quorum, and the wallet took it (wallet-seat-check RUN):
;;;; a payment to it is credited by nobody until a quorum sits, and the cosignature commits nobody.  Vector
;;;; offer_term.json, shared with deposits-rust; its cases "in dispute" and "no quorum" are the previous design's
;;;; (a dispute fork, a custodian alone), and are not read here.
(in-package #:cl-deposits.test)
(load (merge-pathnames "offer-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(with-gate ("offer_term.json: when an offer is refused for its quorum")
  (let ((read 0))
    (loop for c across (gethash "cases" (json-simple:parse (uiop:read-file-string (vector-path "offer_term.json"))))
          do (flet ((g (k) (let ((x (gethash k c))) (if (and x (symbolp x) (string= (symbol-name x) "NULL")) nil x))))
               (unless (or (eq (g "in_dispute") t) (member (g "refusal") '("in_dispute" "no_quorum") :test #'equal)
                           (and (string= (g "quorum_state") "active") (eql (g "members") 0)))
                 (incf read)
                 (check-equal (g "name")
                              (let ((r (nd::offer-term-refusal (if (string= (g "quorum_state") "pre-quorum") :pre-quorum :active)
                                                               (g "quorum_expiry") (g "height") nil)))
                                (and r (string-downcase (substitute #\_ #\- (symbol-name r)))))
                              (g "refusal")))))
    (check "some cases are this design's" (>= read 4) read))
  (check-equal "a vacant ledger gives none, within its term" (nd::offer-term-refusal :active 2000 1500 t) :vacant)
  (check-equal "nor past it, and says the first" (nd::offer-term-refusal :active 2000 2400 t) :vacant)
  (check-equal "before any quorum an offer is given" (nd::offer-term-refusal :pre-quorum nil 1500 nil) nil))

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

(with-gate ("no offer is given while the ledger is vacant, within its term")
  (multiple-value-bind (w a ms la) (offer-world "offer-vacant")
    (let* ((wal (w-wallet w)) (id (w-id w)) (kept nil))
      (setf *height* 1100)
      (setf kept (ignore-errors (nd:wallet-make-offer wal id 4000)))
      (check "while it has its operator an offer is given" kept)
      ;; the operator signs a second update at its tip: its vault's keys remove it (DEP-23 §5)
      (nd:equivocate a la)
      (loop repeat 4 until (lg:ledger-vacant (nd:record-ledger la))
            do (dolist (m ms) (nd::drive-removals m)) (incf *height* 3))
      (check "the ledger is vacant" (lg:ledger-vacant (nd:record-ledger la)))
      (let ((why (ot-refused (lambda () (nd::check-offer-term a la)))))
        (check "the removed operator gives none" (and why (search "no operator" why)) why))
      (dolist (m ms)
        (let ((why (ot-refused (lambda () (nd::check-offer-term m (base m w))))))
          (check "nor does a key of its vault cosign one" (and why (search "no operator" why)) why)))
      (check "nobody answers the wallet for one" (ot-refused (lambda () (nd:wallet-make-offer wal id 3000))))
      (when kept
        (check "nor does the wallet take one given before" (ot-refused (lambda () (nd::wallet-check-offer wal id kept :deposit-id nil))))))))
