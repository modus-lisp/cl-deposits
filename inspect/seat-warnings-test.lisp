;;;; inspect/seat-warnings-test.lisp -- what a wallet warns of in the quorums a ledger seats (DEP-04 "What a
;;;; wallet warns of in a quorum"; SHOULD, no rule of validity).  Vectors seat_warnings.json (written by
;;;; inspect/gen-seat-warnings.lisp) and seat_consent_check.json (seat-consent's), shared with deposits-rust.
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

(with-gate ("seat_warnings.json: what a wallet warns of in the quorums a chain seats")
  (loop for c across (gethash "cases" (sw-vector "seat_warnings.json"))
        do (let* ((id (gethash "ledger_id" c)) (us (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c)))
                  (want (sw-expected c)) (name (gethash "name" c)))
             (check-equal name (sw-plain (nd:seat-warnings us id)) want)
             (check-equal (format nil "~a, read in the other order" name) (sw-plain (nd:seat-warnings (reverse us) id)) want)
             ;; what a wallet holds: the custody reading of the set
             (let ((cr (nd::custody-of-ledger us id)))
               (check (format nil "~a: it has a custody reading" name) cr)
               (when cr
                 (check-equal (format nil "~a, from its custody reading" name)
                              (sw-plain (nd:seat-warnings (append (nd::cr-rows cr) (nd::cr-newest cr)) id)) want))))))

(with-gate ("a wallet warns of a quorum before it pays, off the relays")
  (let* ((v (sw-vector "seat_warnings.json"))
         (c (find "a dispute winner seats its own second key and two strangers it holds" (gethash "cases" v) :key (lambda (c) (gethash "name" c)) :test #'string=))
         (id (gethash "ledger_id" c)) (bus (bus:make-mock-bus)) (pub (w:nostr-keypair (tk 4242424242424242))))
    (loop for h across (gethash "updates" c) do (bus:bus-publish bus (w:update-event pub (up:decode-update (hx h)) :created-at 1000)))
    (let* ((wal (nd:make-wallet :priv (tk 5151515151515151) :bus bus)) (lines (nd:wallet-seat-warnings wal id)))
      (check-equal "three warnings, one of each kind the chain gives" (length lines) 3)
      (check "each says what it is about"
             (and (search "its own key" (first lines)) (search "nobody can show agreed" (second lines)) (search "never seated" (third lines))))
      (check "and names the QuorumBegin" (every (lambda (l) (search "seq 13" l)) lines))
      ;; the runner says them before what moves or shows money, not before a key is shown
      (check-equal "before a balance, a payment, an exit or a deposit" (mapcar (lambda (a) (length (nd::wallet-action-seat-warnings wal id a)))
                                                                             '("balance" "transfer" "pay" "invoice" "exit" "migrate" "open" "offer"))
                   '(3 3 3 3 3 3 3 3))
      (check-equal "not before pubkey" (nd::wallet-action-seat-warnings wal id "pubkey") '()))
    ;; and a ledger with nothing to warn of
    (let* ((c (find "a dispute winner seats former members and an outsider that consented" (gethash "cases" v) :key (lambda (c) (gethash "name" c)) :test #'string=))
           (id (gethash "ledger_id" c)) (bus (bus:make-mock-bus)))
      (loop for h across (gethash "updates" c) do (bus:bus-publish bus (w:update-event pub (up:decode-update (hx h)) :created-at 1000)))
      (check-equal "an honest winner's quorum, nothing" (nd:wallet-seat-warnings (nd:make-wallet :priv (tk 5151515151515151) :bus bus) id) '()))
    ;; a winner that has seated no quorum: whose key holds the balance, since when, and how long that is
    (let* ((c (find "a dispute winner that has seated no quorum since its acquire" (gethash "cases" v) :key (lambda (c) (gethash "name" c)) :test #'string=))
           (id (gethash "ledger_id" c)) (bus (bus:make-mock-bus)) (block (gethash "block" (aref (gethash "warnings" c) 0))))
      (loop for h across (gethash "updates" c) do (bus:bus-publish bus (w:update-event pub (up:decode-update (hx h)) :created-at 1000)))
      (let ((lines (nd:wallet-seat-warnings (nd:make-wallet :priv (tk 5151515151515151) :bus bus) id :height (+ block 300))))
        (check-equal "one warning" (length lines) 1)
        (check "it says the balance is held by one key, since the acquire's block, and how long ago"
               (and lines (search "has not formed a quorum since block" (first lines)) (search (format nil "~d" block) (first lines))
                    (search "300 blocks ago" (first lines)) (search "your balance is held by one key" (first lines))))))))

;; Decisions 1 and 2 (the user's): a wallet that refuses to pay into a quorum seating one party twice, the
;; custodian's own key, or a seat nobody consented to, and still signs exits out of it.  Built behind the
;; warnings as a switch, *REFUSE-FLAGGED-QUORUM* (CLD_REFUSE_FLAGGED_QUORUM=1), off until ruled.
(with-gate ("a flagged quorum is refused to pay into only when the switch is on, and exits are never refused")
  (let* ((v (sw-vector "seat_warnings.json")) (pub (w:nostr-keypair (tk 4242424242424242))))
    (flet ((wallet-of (name)
             (let* ((c (find name (gethash "cases" v) :key (lambda (c) (gethash "name" c)) :test #'string=)) (bus (bus:make-mock-bus)))
               (loop for h across (gethash "updates" c) do (bus:bus-publish bus (w:update-event pub (up:decode-update (hx h)) :created-at 1000)))
               (values (nd:make-wallet :priv (tk 5151515151515151) :bus bus) (gethash "ledger_id" c)))))
      (check-equal "off unless asked" nd::*refuse-flagged-quorum* nil)
      (multiple-value-bind (wal id) (wallet-of "a dispute winner seats its own second key and two strangers it holds")
        (check-equal "off: nothing refused" (mapcar (lambda (what) (nd::flagged-quorum-refusal wal id what)) '(:deposit :offer :invoice :exit)) '(nil nil nil nil))
        (let ((nd::*refuse-flagged-quorum* t))
          (let ((why (mapcar (lambda (what) (nd::flagged-quorum-refusal wal id what)) '(:deposit :offer :invoice :exit))))
            (check "on: no deposit, offer or invoice" (every (lambda (s) (and s (search "seq 13" s))) (subseq why 0 3)) why)
            (check-equal "and an exit still" (fourth why) nil))
          (let ((e (handler-case (progn (nd:wallet-open-deposit wal id) nil) (error (e) (princ-to-string e)))))
            (check "wallet-open-deposit says so before it asks anyone" (and e (search "its own key" e)) e))))
      (multiple-value-bind (wal id) (wallet-of "one party seated twice, 02x and 03x, the second seat never asked")
        (let ((nd::*refuse-flagged-quorum* t)) (check "on: one party twice" (nd::flagged-quorum-refusal wal id :deposit))))
      (multiple-value-bind (wal id) (wallet-of "a dispute winner seats a stranger its chain staged without consent, beside former members")
        (let ((nd::*refuse-flagged-quorum* t)) (check "on: a seat nobody consented to" (nd::flagged-quorum-refusal wal id :offer))))
      (multiple-value-bind (wal id) (wallet-of "a dispute winner seats former members and an outsider that consented")
        (let ((nd::*refuse-flagged-quorum* t)) (check-equal "on: an honest winner's quorum is not refused" (nd::flagged-quorum-refusal wal id :deposit) nil))))))
