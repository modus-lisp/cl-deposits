;;;; inspect/receive-witness-test.lisp — DEP-08 §Receive authorization: the shared vector judged directly
;;;; (CF:RECEIVE-REFUSAL), then a deposit opened with receive_requires_sig through the operator, and each of
;;;; the three credits an operator makes on request (an offer, an invoice, an incoming transfer) refused
;;;; without a receive_witness and made with one.

(in-package #:cl-deposits.test)

(defun vector-request (r)
  "A receive request of the vector as CF:RECEIVE-ARGS takes it."
  (let ((kind (w:jget r "kind")))
    (cond ((equal kind "invoice") (list :invoice (w:jget r "amount_msats")))
          ((equal kind "offer") (list :offer (w:jget r "max_sats") (w:jget r "min_sats") (w:jget r "blocks_valid") (w:jget r "descriptor")))
          ((equal kind "transfer") (list :transfer (u:hex->bytes (w:jget r "transfer_id"))))
          (t (error "no request kind ~a" kind)))))

(defun vector-deposit (c)
  (let ((r (w:jget c "readings")))
    (lg::make-deposit :id (u:hex->bytes (w:jget c "deposit_id")) :descriptor (w:jget c "descriptor")
                      :balance (w:jget r "balance") :last-signed-activity (w:jget r "last_signed_activity")
                      :opened-at-block (w:jget r "opened_at_block") :receive-requires-sig t)))

(defun vector-refusal (c d witness height request)
  (cl-deposits.conformance:receive-refusal d witness height :ledger-id (u:hex->bytes (w:jget c "ledger_id"))
                                           :network (w:jget c "network") :request (vector-request request)
                                           :window (w:jget c "window")))

(defvar *vector* (w:parse-json (uiop:read-file-string (asdf:system-relative-pathname "cl-deposits" "inspect/vectors/receive_witness.json"))))

(with-gate ("receive witness: the shared vector, judged directly (DEP-08)")
  (check "the vector has its cases" (> (length (w:jget *vector* "cases")) 50))
  (map nil (lambda (c)
             (let ((why (vector-refusal c (vector-deposit c) (w:jget c "receive_witness") (w:jget c "height") (w:jget c "request"))))
               (check-equal (w:jget c "name") (null why) (eq t (w:jget c "accepted")))))
       (w:jget *vector* "cases")))

(with-gate ("receive witness: the vector's sequences, one operator spending nonces, restarted from disk (DEP-08)")
  (check "the vector has its sequences" (>= (length (w:jget *vector* "sequences")) 10))
  (map nil (lambda (c)
             (let* ((dir (uiop:ensure-directory-pathname
                          (format nil "/tmp/claude-1001/s/878738905803/scratchpad/rnonce-~a-~a/" (sb-posix:getpid) (random 1000000000))))
                    (height 1000)
                    (node-of (lambda () (nd:make-node :priv (tk 11111111111111111111) :bus (bus:make-mock-bus) :data-dir dir
                                                      :height-fn (lambda () height))))
                    (nodes (vector (funcall node-of) (funcall node-of))) (d (vector-deposit c)) (i 0)
                    ;; every spend rewrites the file with the live entries only: the pruning is what is judged
                    (nd::*receive-nonce-compact-after* -1))
               (unwind-protect
                    (map nil (lambda (st)
                               (incf i)
                               (setf height (w:jget st "height"))
                               (when (eq t (w:jget st "restart_before")) (setf nodes (vector (funcall node-of) (funcall node-of))))
                               (let* ((witness (w:jget st "receive_witness")) (node (aref nodes (w:jget st "instance")))
                                      (ok (and (null (vector-refusal c d witness height (w:jget st "request")))
                                               (handler-case
                                                   (progn (nd::spend-receive-nonce node (w:jget c "ledger_id") (w:jget c "deposit_id")
                                                                                   (w:jget witness "nonce") (w:jget witness "expiry"))
                                                          t)
                                                 (error () nil)))))
                                 (check-equal (format nil "~a, step ~a" (w:jget c "name") i) ok (eq t (w:jget st "accepted")))))
                         (w:jget c "steps"))
                 (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore))))
       (w:jget *vector* "sequences")))

(with-gate ("offer terms: the shared vector, judged directly (DEP-10)")
  (let ((v (w:parse-json (uiop:read-file-string (asdf:system-relative-pathname "cl-deposits" "inspect/vectors/offer_terms.json")))))
    (check "the vector has its cases" (>= (length (w:jget v "cases")) 25))
    (map nil (lambda (c)
               (let ((why (cl-deposits.conformance:offer-terms-refusal (w:jget c "max_sats") (w:jget c "min_sats") (w:jget c "blocks_valid"))))
                 (check-equal (format nil "~a (~a)" (w:jget c "name") why) (null why) (eq t (w:jget c "accepted")))))
         (w:jget v "cases"))))

(defun scratch-dir (what)
  (uiop:ensure-directory-pathname
   (format nil "/tmp/claude-1001/s/878738905803/scratchpad/~a-~a-~a/" what (sb-posix:getpid) (random 1000000000))))

(with-gate ("one operator process per data dir, and a nonce file a crash cut short (DEP-08)")
  (let ((dir (scratch-dir "lockdir")))
    (unwind-protect
         (progn
           (nd::lock-data-dir dir)
           (let ((fd (sb-posix:open (namestring (merge-pathnames "cld.lock" dir)) sb-posix:o-rdwr)))
             (unwind-protect
                  (check "another process cannot take the data dir"
                         (minusp (nd::flock-fd fd (logior nd::+flock-ex+ nd::+flock-nb+))))
               (sb-posix:close fd)))
           (let ((f (merge-pathnames "receive-nonces.sexp" dir)))
             (with-open-file (o f :direction :output :if-exists :supersede)
               (format o "(\"aa\" \"bb\" 1 1010)~%(\"aa\" \"bb\" 2 10"))
             (check-equal "a last line cut short is dropped" (length (nd::read-receive-nonces f)) 1)
             (with-open-file (o f :direction :output :if-exists :supersede)
               (format o "(\"aa\" \"bb\" 1 1010)~%garbage~%(\"aa\" \"bb\" 2 1010)~%"))
             (check-signals "a line that does not read, not the last, is an error" error (nd::read-receive-nonces f))))
      (let ((fd (gethash (namestring (merge-pathnames "cld.lock" dir)) nd::*data-dir-locks*)))
        (when fd (sb-posix:close fd) (remhash (namestring (merge-pathnames "cld.lock" dir)) nd::*data-dir-locks*)))
      (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore))))

(defvar *height* 1000)

(defun recv-base ()
  "Operator A, members B C D on a ledger, one plain deposit of a wallet's: (values a b id deposit wallet bus)."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (mk (lambda (n) (nd:make-node :priv (tk n) :bus bus :height-fn hf :ln (ln:make-mock-ln))))
         (a (funcall mk 11111111111111111111)) (b (funcall mk 22222222222222222222))
         (c (funcall mk 33333333333333333333)) (d (funcall mk 44444444444444444444))
         (la (nd:open-ledger a :reserves-id "genesis:receive-witness" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d))
      (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "6a92")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (dep (nd:wallet-open-deposit w id)))
      (values a b id dep w bus))))

(defun recv-world ()
  "Operator A with members, a wallet W with one deposit it opened plain and one it opened asking for receive
   authorization: (values a id plain flagged w bus)."
  (multiple-value-bind (a b id plain w bus) (recv-base)
    (declare (ignore b))
    (let* ((desc (format nil "and(pk(~a),balance_at_least(0))" (u:bytes->hex (up:compressed-pubkey (tk 55555555555555555555)))))
           (flagged (multiple-value-bind (ok res err)
                        (nd::wallet-request w id "deposit_open" (w:json-object "descriptor" desc "receive_requires_sig" t))
                      (unless ok (error "deposit_open: ~a" err))
                      (u:hex->bytes (w:jget res "deposit_id")))))
      (values a id plain flagged w bus desc))))

(with-gate ("receive witness: deposit_open keeps the owner's receive_requires_sig (DEP-08)")
  (multiple-value-bind (a id plain flagged) (recv-world)
    (let ((l (nd:record-ledger (nd:find-record a id))))
      (check "the deposit opened asking for it requires a receive witness"
             (lg::deposit-receive-requires-sig (lg:find-deposit l flagged)))
      (check "the one opened without it does not" (not (lg::deposit-receive-requires-sig (lg:find-deposit l plain)))))))

(with-gate ("receive witness: an operator credits a flagged deposit on request only with its witness (DEP-08)")
  (multiple-value-bind (a id plain flagged w bus desc) (recv-world)
    (declare (ignore bus))
    (let* ((rec (nd:find-record a id)) (l (nd:record-ledger rec)) (owner (tk 55555555555555555555))
           (later (+ *height* 10))
           (offer-req (list :offer 2000 1000 144 desc)) (inv-req '(:invoice 1000))
           (wit (lambda (priv request &key (expiry later) (nonce 1) (ledger id) (network "signet"))
                  (nd::receive-witness flagged priv :ledger-id ledger :network network :request request :expiry expiry :nonce nonce)))
           (offer-wit (funcall wit owner offer-req))
           (inv-wit (funcall wit owner inv-req :nonce 2))
           (stranger (funcall wit (tk 66666666666666666666) offer-req))
           (stale (funcall wit owner offer-req :expiry (1- *height*)))
           (for-transfer (funcall wit owner (list :transfer (make-array 32 :element-type '(unsigned-byte 8) :initial-element 1)))))
      (labels ((ask (action params) (multiple-value-list (nd::wallet-request w id action params)))
               (refused (r) (and (null (first r)) (stringp (third r)) (search "receive_witness" (third r)) t))
               (offer (&rest extra) (ask "make_offer" (apply #'w:json-object "descriptor" desc "max_sats" 2000 "min_sats" 1000 "blocks_valid" 144 extra)))
               (invoice (dep &rest extra) (ask "make_invoice" (apply #'w:json-object "deposit_id" (u:bytes->hex dep) "amount_msats" 1000 extra)))
               (lock (&rest extra)
                 (handler-case (progn (apply #'nd::wallet-transfer w id plain flagged 1000 :height *height* extra) t)
                   (error (e) (values nil (princ-to-string e)))))
               (lock-refused (&rest extra)
                 (multiple-value-bind (ok why) (apply #'lock extra) (and (not ok) (search "receive_witness" why) t))))
        (check "an offer to it without a witness is refused" (refused (offer)))
        (check "nor with a stranger's" (refused (offer "receive_witness" stranger)))
        (check "nor with an expired one" (refused (offer "receive_witness" stale)))
        (check "nor with one signed for a transfer" (refused (offer "receive_witness" for-transfer)))
        (check "nor with one signed for an invoice" (refused (offer "receive_witness" inv-wit)))
        (check "nor with one signed for another ledger"
               (refused (offer "receive_witness" (funcall wit owner offer-req :ledger (u:bytes->hex (make-array 32 :element-type '(unsigned-byte 8) :initial-element 9)) :nonce 7))))
        (check "nor with one signed for another network"
               (refused (offer "receive_witness" (funcall wit owner offer-req :network "regtest" :nonce 8))))
        (check "nor with one signed for an offer of other terms"
               (refused (offer "receive_witness" (funcall wit owner (list :offer 3000 1000 144 desc) :nonce 9))))
        (check "nor with one whose expiry is past the window"
               (refused (offer "receive_witness" (funcall wit owner offer-req :expiry #xffffffff :nonce 10))))
        (check "with the owner's for this offer it is made" (first (offer "receive_witness" offer-wit)))
        (check "and not again with the same witness" (refused (offer "receive_witness" offer-wit)))
        (check "an invoice to it without a witness is refused" (refused (invoice flagged)))
        (check "nor with a stranger's" (refused (invoice flagged "receive_witness" (funcall wit (tk 66666666666666666666) inv-req :nonce 2))))
        (check "nor with the offer's" (refused (invoice flagged "receive_witness" offer-wit)))
        (check "nor with one signed for another amount" (refused (invoice flagged "receive_witness" (funcall wit owner '(:invoice 999) :nonce 11))))
        (check "with the owner's for this amount it is made" (first (invoice flagged "receive_witness" inv-wit)))
        (check "and not again with the same witness" (refused (invoice flagged "receive_witness" inv-wit)))
        (check "a plain deposit takes an invoice without one" (first (invoice plain)))
        (nd:credit-onchain a rec plain 500000 :txid (u:sha256 (hx "c0")))
        (check "a transfer into it without a witness is refused" (lock-refused))
        (check "and nothing was locked" (zerop (hash-table-count (lg:ledger-pending-transfers l))))
        (check "nor with a stranger's" (lock-refused :receive-key (tk 66666666666666666666)))
        (check "with the owner's it is locked" (lock :receive-key owner))
        (check "and one transfer is pending" (= 1 (hash-table-count (lg:ledger-pending-transfers l))))))))

(report)
