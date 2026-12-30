;;;; inspect/seat-warnings-test.lisp -- what a wallet warns of in the quorums a ledger seats (DEP-04 "What a
;;;; wallet warns of in a quorum"; SHOULD, no rule of validity).  Vectors seat_warnings.json and
;;;; seat_consent_check.json (seat-consent's), shared with deposits-rust.
(in-package #:cl-deposits.test)

(defun sw-vector (name) (json-simple:parse (uiop:read-file-string (vector-path name))))
(defun sw-plain (warnings)
  "WARNINGS as the vector writes them: (kind seq (key-hex ...))."
  (mapcar (lambda (x) (list* (string-downcase (substitute #\_ #\- (symbol-name (first x)))) (second x) (mapcar #'u:bytes->hex (third x)) (nthcdr 3 x))) warnings))
(defun sw-expected (c)
  (map 'list (lambda (x) (list* (gethash "kind" x) (gethash "seq" x) (coerce (gethash "keys" x) 'list) (and (gethash "block" x) (list (gethash "block" x))))) (gethash "warnings" c)))

(with-gate ("seat_consent_check.json: whose stage carries its member's consent and member-response")
  (loop for c across (gethash "consents" (sw-vector "seat_consent_check.json"))
        do (let ((s (gethash "stage" c)) (h (lambda (k) (let ((x (gethash k (gethash "stage" c)))) (and x (hx x))))))
             (declare (ignorable s))
             (check-equal (gethash "name" c)
                          (and (nd::seat-stage-consented-p (hx (gethash "operator" c)) (gethash "ledger_id" c) (funcall h "member")
                                                           (funcall h "consent") (funcall h "member_response") (funcall h "member_signature"))
                               t)
                          (gethash "consented_with_member_response" c)))))

;; The vector's ledgers are of the previous design's rulesets: what is read of them is the one warning that is
;; still one, a seat nobody can show was agreed to.  (One party twice and the operator's own key are refusals of
;; validity under DEP-23; a winner's strangers and a custodian alone do not exist.)
(with-gate ("seat_warnings.json: a seat nobody can show was agreed to")
  (loop for c across (gethash "cases" (sw-vector "seat_warnings.json"))
        do (let* ((id (gethash "ledger_id" c)) (us (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c)))
                  (want (remove "unconsented" (sw-expected c) :key #'first :test-not #'string=)) (name (gethash "name" c)))
             (check-equal name (sw-plain (nd:seat-warnings us id)) want)
             (check-equal (format nil "~a, read in the other order" name) (sw-plain (nd:seat-warnings (reverse us) id)) want))))

(defvar *height* 1000)
(defun sw-ledger (name &key stranger)
  "A one-vault ledger of 3 + 2 on a relay: (values bus id sequence-of-its-QuorumBegin).  STRANGER: its second
   standby is a key that was never asked (a zero consent, a member-response nobody signed)."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (seed (* 1000 (sxhash name)))
         (a (nd:make-node :priv (tk (+ 11111111111111115000 seed)) :bus bus :height-fn hf))
         (keys (loop for i from 1 to 5 collect (nd:make-node :priv (tk (+ 22222222222222225000 seed (* i 1111))) :bus bus :height-fn hf)))
         (la (nd:open-ledger a :reserves-id (format nil "genesis:~a" name) :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m keys) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (loop for m in keys for i from 0
          do (if (and stranger (= i 4))
                 (nd:append-operation a la (list :type :quorum-add-member :quorum-member (nd:node-pubkey m) :role 1 :succession-max 100000000000
                                                 :quorum-member-signature (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0)
                                                 :member-ledger-id (nd::node-member-ledger-hex m) :min-fee-bps 0 :min-fee-fixed 0 :max-fee-period 2016
                                                 :membership-until (+ *height* 4320)
                                                 ;; a blob nobody signed: what the operator says the key declared
                                                 :member-response (nd::member-response-blob m (nd:node-pubkey a) id "one-vault-v10" (+ *height* 4320)
                                                                                            (w:json-object) (nd::node-member-ledger-hex m))
                                                 :member-signature (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0)))
                 (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                        :role (if (< i 3) 0 1) :succession-max 100000000000)))
    (let ((u (nd:begin-quorum a la :funding-txid (u:sha256 (hx "70f5")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000
                                   :ruleset "one-vault-v10")))
      (values bus id (up:update-seq u) (nd:node-pubkey (fifth keys))))))

(with-gate ("a wallet warns of a quorum before it pays, off the relays")
  (multiple-value-bind (bus id seq stranger) (sw-ledger "sw-stranger" :stranger t)
    (let* ((wal (nd:make-wallet :priv (tk 5151515151515151) :bus bus)) (lines (nd:wallet-seat-warnings wal id)))
      (check-equal "one warning" (length lines) 1)
      (check "it says what it is about, and whom" (and lines (search "nobody can show agreed" (first lines)) (search (subseq (u:bytes->hex stranger) 0 16) (first lines))) lines)
      (check "and names the QuorumBegin" (and lines (search (format nil "seq ~d" seq) (first lines))))
      ;; the runner says them before what moves or shows money, not before a key is shown
      (check-equal "before a balance, a payment, an exit or a deposit" (mapcar (lambda (a) (length (nd::wallet-action-seat-warnings wal id a)))
                                                                             '("balance" "transfer" "pay" "invoice" "exit" "migrate" "open" "offer"))
                   '(1 1 1 1 1 1 1 1))
      (check-equal "not before pubkey" (nd::wallet-action-seat-warnings wal id "pubkey") '())
      (check-equal "the custody reading gives the same" (nd:wallet-seat-warnings (let ((nd::*wallet-whole-chain* nil)) (nd:make-wallet :priv (tk 5151515151515152) :bus bus)) id)
                   lines)))
  ;; and a ledger with nothing to warn of
  (multiple-value-bind (bus id) (sw-ledger "sw-honest")
    (check-equal "a quorum whose every key consented, nothing" (nd:wallet-seat-warnings (nd:make-wallet :priv (tk 5151515151515151) :bus bus) id) '())))

(with-gate ("a wallet that goes on from the chain it kept warns as it did, however many updates came since")
  (let ((dir (scratch "seat-kept-~a/" (random 1000000000 (make-random-state t)))) (nd::+custody-newest+ 3))
    (flet ((wallet (bus) (let ((w (nd:make-wallet :priv (tk 5151515151515151) :bus bus))) (setf (nd::wallet-store w) (uiop:ensure-directory-pathname dir)) w)))
      (multiple-value-bind (bus id) (sw-ledger "sw-kept-stranger" :stranger t)
        (let ((first (nd:wallet-seat-warnings (wallet bus) id)))
          (check-equal "one warning on the first reading" (length first) 1)
          (check "the chain is kept" (nd::%kept-chain (wallet bus) id))
          (dotimes (i 3) (check-equal "and the same one by each wallet that goes on from it" (nd:wallet-seat-warnings (wallet bus) id) first))))
      (multiple-value-bind (bus id) (sw-ledger "sw-kept-honest")
        (dotimes (i 3) (check-equal "nothing of a quorum whose every key consented" (nd:wallet-seat-warnings (wallet bus) id) '()))))))

;; Not ruled: a wallet that refuses to pay into a quorum seating a key nobody can show agreed to sit, and still
;; signs exits out of it.  Built behind the warning as a switch, *REFUSE-FLAGGED-QUORUM*
;; (CLD_REFUSE_FLAGGED_QUORUM=1), off until ruled.
(with-gate ("a flagged quorum is refused to pay into only when the switch is on, and exits are never refused")
  (check-equal "off unless asked" nd::*refuse-flagged-quorum* nil)
  (multiple-value-bind (bus id seq) (sw-ledger "sw-flagged" :stranger t)
    (let ((wal (nd:make-wallet :priv (tk 5151515151515151) :bus bus)))
      (check-equal "off: nothing refused" (mapcar (lambda (what) (nd::flagged-quorum-refusal wal id what)) '(:deposit :offer :invoice :exit)) '(nil nil nil nil))
      (let ((nd::*refuse-flagged-quorum* t))
        (let ((why (mapcar (lambda (what) (nd::flagged-quorum-refusal wal id what)) '(:deposit :offer :invoice :exit))))
          (check "on: no deposit, offer or invoice" (every (lambda (s) (and s (search (format nil "seq ~d" seq) s))) (subseq why 0 3)) why)
          (check-equal "and an exit still" (fourth why) nil))
        (let ((e (handler-case (progn (nd:wallet-open-deposit wal id) nil) (error (e) (princ-to-string e)))))
          (check "wallet-open-deposit says so before it asks anyone" (and e (search "nobody can show agreed" e)) e)))))
  (multiple-value-bind (bus id) (sw-ledger "sw-unflagged")
    (let ((nd::*refuse-flagged-quorum* t))
      (check-equal "on: a quorum whose every key consented is not refused"
                   (nd::flagged-quorum-refusal (nd:make-wallet :priv (tk 5151515151515151) :bus bus) id :deposit) nil))))
