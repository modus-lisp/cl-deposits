;;;; inspect/ledger-bound-test.lisp — DEP-17 "the ledger-bound preimage" (confirmed-vault-v10) on whole
;;;; nodes: what a depositor signed for one ledger is worth nothing on another, and wallets keep
;;;; working when a ledger moves to the other form.  Under yield-evidence-v9 the replay still works:
;;;; the negative control.
(in-package #:cl-deposits.test)

(defvar *height* 1000)
(defparameter +v9+ "yield-evidence-v9")
(defparameter +v10+ "confirmed-vault-v10")

(defstruct (lb-world (:conc-name lw-)) bus a b la lb alice bob da ea requests)
(defun lw-ia (w) (nd:record-id-hex (lw-la w)))
(defun lw-ib (w) (nd:record-id-hex (lw-lb w)))

(defun lb-world (ruleset-a ruleset-b)
  "Two operators' ledgers on which Alice and Bob each hold a deposit under one key (so one deposit id);
   Alice has 100000 on both.  REQUESTS: what went over the relay, newest first."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 22222222222222222222) :bus bus :height-fn hf))
         (la (nd:open-ledger a :reserves-id "genesis:xa" :reserves 15600000 :collateral 0 :ruleset ruleset-a))
         (lb (nd:open-ledger b :reserves-id "genesis:xb" :reserves 15600000 :collateral 0 :ruleset ruleset-b))
         (alice (nd:make-wallet :priv (tk 5555555) :bus bus)) (bob (nd:make-wallet :priv (tk 6666666) :bus bus))
         (w (make-lb-world :bus bus :a a :b b :la la :lb lb :alice alice :bob bob)))
    (setf (lw-da w) (nd:wallet-open-deposit alice (lw-ia w)) (lw-ea w) (nd:wallet-open-deposit bob (lw-ia w)))
    (assert (equalp (lw-da w) (nd:wallet-open-deposit alice (lw-ib w))))
    (assert (equalp (lw-ea w) (nd:wallet-open-deposit bob (lw-ib w))))
    (nd:credit-onchain a la (lw-da w) 100000 :txid (u:sha256 (hx "e1")))
    (nd:credit-onchain b lb (lw-da w) 100000 :txid (u:sha256 (hx "e2")))
    (bus:bus-subscribe bus (cl-nostr.filter:make-filter :kinds (list w:+kind-request+))
                       (lambda (e) (push (cons (w:event-action e) (w:parse-json (cl-nostr.event:event-content e)))
                                         (lw-requests w))))
    w))

(defun last-request (w action) (cdr (assoc action (lw-requests w) :test #'string=)))
(defun requests-of (w action) (count action (lw-requests w) :key #'car :test #'string=))
(defun lb-locks (l) (hash-table-count (lg:ledger-pending-transfers (nd:record-ledger l))))

;;; The cross-ledger replay

(dolist (ruleset (list +v9+ +v10+))
  (with-gate ((format nil "one ledger's transfer_lock, sent to another (~a)" ruleset))
    (let* ((w (lb-world ruleset ruleset)) (v10 (string= ruleset +v10+)) (pre (u:sha256 (hx "77")))
           (ia (lw-ia w)) (ib (lw-ib w)) (alice (lw-alice w)) (bob (lw-bob w))
           (tid (nd:wallet-lock-to alice ia (lw-da w) (lw-ea w) 40000 (u:sha256 pre) :timeout-blocks 100 :height *height*)))
      (nd:wallet-complete-transfer bob ia tid pre)
      (check-equal "bob is paid 40000 on A" (nd:wallet-balance bob ia (lw-ea w)) 40000)
      ;; bob sends what he saw on the relay to B
      (multiple-value-bind (ok res err) (nd::wallet-request bob ib "transfer_lock" (last-request w "transfer_lock"))
        (declare (ignore res))
        (check-equal "B's answer" (and ok t) (not v10))
        (when v10
          (check "B names no other form: the signature is for neither" (and (search "does not authorize" err) (null (cl-deposits.conformance:resign-ruleset err))) err)))
      (ignore-errors (nd:wallet-complete-transfer bob ib tid pre))
      (check-equal "bob on B" (nd:wallet-balance bob ib (lw-ea w)) (if v10 0 40000))
      (check-equal "alice on B" (nd:wallet-balance alice ib (lw-da w)) (if v10 100000 60000))
      ;; an operator that appends it all the same: its own validator refuses, and so does a replica
      (let* ((o (op:decode-operation (u:base64-decode (w:jget (last-request w "transfer_lock") "operation"))))
             (b2 (lb-world ruleset ruleset)) (seq (lg:ledger-sequence (nd:record-ledger (lw-lb b2)))))
        (check-equal "B's operator will not append it"
                     (handler-case (progn (nd::append-operation (lw-b b2) (lw-lb b2) o) :appended) (error () :refused))
                     (if v10 :refused :appended))
        (let ((c (nd:make-node :priv (tk 33333333333333333333) :bus (lw-bus b2) :height-fn (lambda () *height*))))
          (nd::follow-ledger c (lw-ib b2))
          (when v10
            (setf (getf (nd::node-adversary (lw-b b2)) :sign-invalid) t)
            (ignore-errors (nd::append-operation (lw-b b2) (lw-lb b2) o)))
          (check-equal "a replica's ledger after the operator signed it"
                       (lg:ledger-sequence (nd:record-ledger (nd:find-record c (lw-ib b2))))
                       (if v10 seq (1+ seq))))))))

(with-gate ("every depositor-signed request, sent to another ledger under the rule")
  (let* ((w (lb-world +v10+ +v10+)) (ia (lw-ia w)) (ib (lw-ib w)) (alice (lw-alice w)) (d (lw-da w))
         (address "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"))
    (let ((id (nd::wallet-exit alice ia d 20000 address :height *height*)))
      (nd::wallet-exit-cancel alice ia d (hx id) :height *height*))
    (nd:wallet-transfer alice ia d (lw-ea w) 10000 :height *height*)
    (let ((seq (lg:ledger-sequence (nd:record-ledger (lw-lb w)))))
      (dolist (action '("exit_request" "exit_cancel" "transfer_lock"))
        (check (format nil "~a: refused" action) (not (nd::wallet-request alice ib action (last-request w action)))))
      (check-equal "B's ledger has not moved" (lg:ledger-sequence (nd:record-ledger (lw-lb w))) seq))
    ;; a rotation has no request of its own in cl: judge it as a cosigner does
    (let* ((o (list :type :deposit-key-rotate :deposit-id d :new-descriptor (nd::wallet-descriptor (lw-bob w)) :nonce 900 :expiry (+ *height* 100)))
           (signed (append o (list :witness (d17:sign-operation (lg:ledger-id (nd:record-ledger (lw-la w))) o (nd::wallet-priv alice))))))
      (check "deposit-key-rotate: good on A" (null (cl-deposits.conformance:violation (nd:record-ledger (lw-la w)) signed *height*)))
      (check "deposit-key-rotate: not on B" (cl-deposits.conformance:violation (nd:record-ledger (lw-lb w)) signed *height*)))))

;;; Across the switch

(defun move-ruleset (node rec ruleset)
  (nd::append-operation node rec (list :type :quorum-upgrade :new-protocol-version ruleset)))

(defun lb-advertise (w at)
  (bus:bus-publish (lw-bus w)
                   (cl-nostr.event:build-event (nd::node-keypair (lw-a w)) w:+kind-advertisement+
                                               (w:json (w:json-object "ledger_id" (lw-ia w) "operator_pubkey" (nd:node-pubkey-hex (lw-a w))
                                                                      "ruleset" (lg:ledger-active-ruleset (nd:record-ledger (lw-la w)))))
                                               :tags (list (list "d" (lw-ia w))) :created-at at)))

(with-gate ("a wallet signs again when its ledger moves to the other form")
  (let* ((w (lb-world +v9+ +v9+)) (ia (lw-ia w)) (alice (lw-alice w)) (a (lw-a w)) (la (lw-la w))
         (id (lg:ledger-id (nd:record-ledger la))))
    (flet ((pay () (let ((n (requests-of w "transfer_lock")))
                     (nd:wallet-transfer alice ia (lw-da w) (lw-ea w) 1000 :height *height*)
                     (- (requests-of w "transfer_lock") n))))
      (check-equal "v9: signed once" (pay) 1)
      (check "version 0x01" (null (nd::wallet-form alice ia)))
      (let ((old (last-request w "transfer_lock")) (locks (lb-locks la)))
        (move-ruleset a la +v10+)
        (multiple-value-bind (ok res err) (nd::wallet-request alice ia "transfer_lock" old)
          (declare (ignore res))
          (check "the old form is refused, naming the ledger's ruleset" (and (not ok) (equal (cl-deposits.conformance:resign-ruleset err) +v10+)) err))
        ;; what the operator already served has another id in the new form (DEP-09: the hash of its terms): it is
        ;; not the same operation, and its nonce keeps it from being locked twice
        (let* ((o (op:decode-operation (u:base64-decode (w:jget old "operation")))) (seq (lg:ledger-sequence (nd:record-ledger la))))
          (multiple-value-bind (ok res err) (nd::wallet-send-signed alice ia "transfer_lock" o #'nd::operation-params)
            (declare (ignore res))
            (check "served before the move, signed again after it: refused as a replay" (and (not ok) (search "nonce replayed" err)) err))
          (check-equal "and not appended again" (lg:ledger-sequence (nd:record-ledger la)) seq)
          (check-equal "one lock still" (lb-locks la) locks)))
      (check-equal "v10, and the wallet knows: signed once" (pay) 1)
      (check-equal "version 0x02" (nd::wallet-form alice ia) id)
      ;; a stranger's advertisement, however new, is not the ledger's: the verified chain says v10
      (nd::wallet-note-ruleset alice ia +v9+ (- (get-universal-time) 2208988800))
      (check-equal "told v9 by someone else: still signed once" (pay) 1)
      (check-equal "and in version 0x02" (nd::wallet-form alice ia) id)
      ;; back again: the ledger may return to v9 (a member that does not declare v10), while the wallet's
      ;; relays still show it the chain from before
      (let ((read (fdefinition 'nd::wallet-ledger)) (before (lg:copy-ledger (nd:record-ledger la))))
        (move-ruleset a la +v9+)
        (unwind-protect
             (progn (setf (fdefinition 'nd::wallet-ledger)
                          (lambda (&rest args) (multiple-value-bind (ledger chain responders) (apply read args)
                                                 (declare (ignore ledger)) (values before chain responders))))
                    (check-equal "back on v9: signed twice" (pay) 2))
          (setf (fdefinition 'nd::wallet-ledger) read)))
      (check "version 0x01 again" (null (nd::wallet-form alice ia)))
      ;; told by the advertisement, the first signature is the right one
      (move-ruleset a la +v10+)
      (let ((now (- (get-universal-time) 2208988800)))
        (lb-advertise w (- now 1000))
        (check "an advertisement older than the last refusal changes nothing" (null (nd::wallet-form alice ia)))
        (lb-advertise w (+ now 10)))
      (check-equal "advertised: signed once" (pay) 1)
      (let ((fresh (nd:make-wallet :priv (tk 5555555) :bus (lw-bus w))))
        (check-equal "a wallet made later reads the advertisement too" (nd::wallet-form fresh ia) id)))))

(with-gate ("an operator that judged a request just before the move does not append it after")
  (let* ((w (lb-world +v9+ +v9+)) (la (lw-la w)) (a (lw-a w)) (pre (u:sha256 (hx "78"))))
    (nd:wallet-lock-to (lw-alice w) (lw-ib w) (lw-da w) (lw-ea w) 5000 (u:sha256 pre) :height *height*)
    (let ((o (op:decode-operation (u:base64-decode (w:jget (last-request w "transfer_lock") "operation")))))
      (check "it conforms now" (null (cl-deposits.conformance:violation (nd:record-ledger la) o *height*)))
      (move-ruleset a la +v10+)
      (check-equal "refused, and the wallet can tell why"
                   (handler-case (progn (nd::append-operation a la o) :appended) (error (e) (cl-deposits.conformance:resign-ruleset (princ-to-string e))))
                   +v10+))))

;;; Escalated (DEP-19)

(with-gate ("a request escalated in the old form is not due once the ledger has moved")
  (let* ((w (lb-world +v9+ +v10+)) (la (lw-la w)) (a (lw-a w)) (alice (lw-alice w)) (id (lg:ledger-id (nd:record-ledger la)))
         (o (list :type :transfer-lock :transfer-nonce (u:sha256 (hx "a1")) :source-deposit-id (lw-da w) :destination-deposit-id (lw-ea w)
                  :amount 1000 :fee 0 :completion-script "sha256(00)" :timeout-height (+ *height* 400) :transfer-id (u:sha256 (hx "a2"))
                  :nonce 9001 :expiry (+ *height* 400))))
    (flet ((due-p (form)
             (let* ((o (if form (lg::op-with o :transfer-id (d17:lock-id form o)) o))
                    (signed (append o (list :witness (d17:sign-operation form o (nd::wallet-priv alice))))))
               (null (fr::unservable-at (w:json (nd::operation-params signed)) (reverse (nd:record-history la)) (first (nd:record-history la)))))))
      (nd:credit-onchain a la (lw-da w) 1 :txid (u:sha256 (hx "e3")))
      (check "v9: due in the old form" (due-p nil))
      (check "v9: not in the new" (not (due-p id)))
      (move-ruleset a la +v10+)
      (nd:credit-onchain a la (lw-da w) 1 :txid (u:sha256 (hx "e4")))
      (check "moved: not due in the old form" (not (due-p nil)))
      (check "nor when it names the ledger that carried the escalation" (not (due-p (lg:ledger-id (nd:record-ledger (lw-lb w))))))
      (check "due once escalated again in the new" (due-p id)))))

(report)
