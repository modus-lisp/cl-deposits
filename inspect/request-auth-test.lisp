;;;; inspect/request-auth-test.lisp — who may ask a node for what (DEP-04 §Who may ask): the table
;;;; +REQUEST-RULES+ against the dispatcher, the shared vector, and strangers and legitimate callers
;;;; through the handlers.

(in-package #:cl-deposits.test)

(defvar *height* 1000)

(defun node-source () (uiop:read-file-string (asdf:system-relative-pathname "cl-deposits" "src/node.lisp")))

(defun defun-text (source name)
  (let* ((i (search (format nil "~%(defun ~a " name) source)) (e (search (format nil "~%(def") source :start2 (1+ i))))
    (subseq source i e)))

(defun strings-after (text marker)
  "The string literal after each MARKER in TEXT."
  (loop for at = (search marker text) then (search marker text :start2 (1+ at)) while at
        collect (let* ((i (position #\" text :start at)) (e (position #\" text :start (1+ i)))) (subseq text (1+ i) e))))

(with-gate ("request auth: every action has one row, every row an action")
  (let* ((src (node-source))
         (wallet (defun-text src "handle-wallet-request"))
         (arms (append (strings-after (defun-text src "dispatch-request") "(string= action ")
                       (strings-after wallet "((string= action ") (list "exit_request" "exit_cancel")))
         (rows (mapcar #'first nd::+request-rules+)))
    (check "both exit actions share one arm" (search "(member action '(\"exit_request\" \"exit_cancel\")" wallet))
    (check "and it is the only arm of that shape" (= 1 (count-if (constantly t) (strings-after wallet "(member action '("))))
    (check "the dispatcher was read" (> (length arms) 20))
    (check-equal "no action without a row" (set-difference arms rows :test #'string=) nil)
    (check-equal "no row without an action" (set-difference rows arms :test #'string=) nil)
    (check "one row each" (= (length rows) (length (remove-duplicates rows :test #'string=))))
    (check-signals "a role cannot answer an action nobody classified" error
      (nd::register-action (nd:make-node :priv (tk 77) :bus (bus:make-mock-bus)) "new_action" #'list))))

(with-gate ("request auth: whose word a request is (shared vector)")
  (let* ((v (w:parse-json (uiop:read-file-string (asdf:system-relative-pathname "cl-deposits" "inspect/vectors/request_auth.json"))))
         (op (u:hex->bytes (w:jget v "operator"))))
    (map nil (lambda (c)
               (flet ((s (k) (let ((x (w:jget c k))) (and (stringp x) x))))
                 (check-equal (s "name") (and (nd::speaks-for-p op (s "sender") (s "v") (s "va")) t)
                              (eq t (w:jget c "operators")))))
         (w:jget v "cases"))))

(defun auth-world ()
  "Operator A, members B C D on ledger ID, one deposit of a wallet's: (values a b id deposit wallet bus)."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (mk (lambda (n) (nd:make-node :priv (tk n) :bus bus :height-fn hf :ln (ln:make-mock-ln))))
         (a (funcall mk 11111111111111111111)) (b (funcall mk 22222222222222222222))
         (c (funcall mk 33333333333333333333)) (d (funcall mk 44444444444444444444))
         (la (nd:open-ledger a :reserves-id "genesis:request-auth" :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d))
      (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "6a91")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (dep (nd:wallet-open-deposit w id)))
      (values a b id dep w bus))))

(defun asked (n id action params &key tags (timeout 0.5))
  "Every answer to N's request: (values successes errors)."
  (let ((rs (nd::send-request n id action params :want 9 :timeout timeout :extra-tags tags)))
    (values (remove-if-not (lambda (r) (w:jget r "success")) rs)
            (mapcar (lambda (r) (w:jget r "error")) (remove-if (lambda (r) (w:jget r "success")) rs)))))

(with-gate ("request auth: a member signs an offer or an invoice for the ledger's operator only (DEP-10)")
  (multiple-value-bind (a b id dep w bus) (auth-world)
    (declare (ignorable w))
    (let* ((delegate (nd:make-node :priv (tk 88888888888888888888) :bus bus :height-fn (lambda () *height*)))
           (x (cl-nostr.keys:public-hex (nd::node-keypair delegate)))
           (zero (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))
           (vouch (lambda (by) (list (list "v" (nd::x-hex (nd:node-pubkey by)))
                                     (list "va" (u:bytes->hex (secp:schnorr-sign (nd::node-priv by)
                                                                                    (u:sha256 (u:ascii->bytes (concatenate 'string "nostr301:" x))) zero))))))
           (offer (lambda (op &key (key (nd::node-priv a)) (min 1) (max 1000) (shown max))
                    (let* ((oid (make-string 64 :initial-element #\2))
                           (sig (secp:schnorr-sign key (lg:offer-digest id (u:hex->bytes oid) dep "tb1qmine" 1100 min max) zero)))
                      (w:json-object "offer_id" oid "deposit_id" (u:bytes->hex dep) "operator_id" (nd:node-pubkey-hex op) "funding_address" "tb1qmine"
                                     "deadline_block" 1100 "min_sats" min "max_sats" shown "operator_signature" (u:bytes->hex sig)))))
           (invoice (lambda (&key (key (nd::node-priv a)) (amount 1000))
                      (w:json-object "payment_hash" (make-string 64 :initial-element #\3) "deposit_id" (u:bytes->hex dep) "amount_msat" amount "invoice" "lnbc1"
                                     "operator_signature" (u:bytes->hex (secp:schnorr-sign key (ln:invoice-digest id (make-array 32 :element-type '(unsigned-byte 8) :initial-element #x33) dep 1000) zero))))))
      (loop for (action params) in (list (list "cosign_offer" (funcall offer a)) (list "cosign_invoice" (funcall invoice)))
            do (multiple-value-bind (ok why) (asked delegate id action params)
                 (check (format nil "~a: no member signs for a stranger" action) (null ok))
                 (check "and each says why" (and why (every (lambda (e) (search "for this ledger's operator" e)) why)) why))
               (check (format nil "~a: nor for another member" action) (null (asked b id action params)))
               (check "nor for a key another operator attests" (null (asked delegate id action params :tags (funcall vouch b))))
               (check (format nil "~a: they do for the operator" action) (asked a id action params))
               (check "and for the Nostr key it attests" (asked delegate id action params :tags (funcall vouch a))))
      (check "an offer in another operator's name is refused" (null (asked a id "cosign_offer" (funcall offer b))))
      ;; DEP-10: a key the operator attests may ask, and a leaked one does.  It cannot make an offer.
      (flet ((refused (label why params &optional (action "cosign_offer"))
               (multiple-value-bind (ok errors) (asked delegate id action params :tags (funcall vouch a))
                 (check label (and (null ok) errors (every (lambda (e) (search why e)) errors)) errors))))
        (refused "the operator's delegate gets no cosignature on an offer it signed itself" "signature on the offer does not verify" (funcall offer a :key (nd::node-priv delegate)))
        (refused "nor on one whose maximum it raised" "signature on the offer does not verify" (funcall offer a :shown 100000))
        (refused "nor on one with no signature" "no operator_signature" (let ((o (funcall offer a))) (remhash "operator_signature" o) o))
        (refused "nor on one that credits nothing" "minimum is above" (funcall offer a :min 1001))
        (refused "nor on an invoice it signed itself" "signature on the invoice" (funcall invoice :key (nd::node-priv delegate)) "cosign_invoice")
        (refused "nor on one whose amount it raised" "signature on the invoice" (funcall invoice :amount 1001) "cosign_invoice")
        (refused "nor on one with no signature" "signature on the invoice" (let ((i (funcall invoice))) (remhash "operator_signature" i) i) "cosign_invoice"))
      ;; end to end
      (let ((rec (nd:find-record a id)))
        (check "make_offer still gets its cosignature"
               (w:jget (nd::make-offer a rec (nd::wallet-descriptor w) 2000 1000 100) "cosign_signature"))
        (multiple-value-bind (ok res why) (nd::wallet-request w id "make_invoice" (w:json-object "deposit_id" (u:bytes->hex dep) "amount_msats" 1000))
          (check "and so does make_invoice, asked by a wallet" (and ok (w:jget res "cosign_signature")) why))))))

(with-gate ("request auth: an action that is not in the table is refused")
  (multiple-value-bind (a b id) (auth-world)
    (let ((before (lg:ledger-sequence (nd:record-ledger (nd:find-record a id)))))
      (dolist (action '("deposit_credit" "quorum_add" "custody_transfer_sign" "credit" "no_such_action"))
        (multiple-value-bind (ok why) (asked b id action (w:json-object "amount_msats" 1000))
          (check (format nil "~a" action) (and (null ok) (equal why (list (format nil "unknown action ~a" action)))) why)))
      (check "theft_sign is answered by no honest node" (multiple-value-bind (ok why) (asked b id "theft_sign" (w:json-object)) (not (or ok why))))
      (check-equal "nothing was recorded" (lg:ledger-sequence (nd:record-ledger (nd:find-record a id))) before))))

(with-gate ("request auth: the control socket hangs up on what is not a command")
  ;; A page in a browser on this host can POST to the port; its body is not a command line.
  (let* ((a (nd:make-node :priv (tk 11111111111111111111) :bus (bus:make-mock-bus) :height-fn (lambda () *height*)))
         ;; a port nobody on this host listens on: one picked blind collided on a host running a devnet
         (port (loop with rs = (make-random-state t) for p = (+ 20000 (random 20000 rs))
                     when (handler-case (progn (cl-deposits.daemon:start-control-server a p) t)
                            (usocket:address-in-use-error () nil))
                       return p)))
    (flet ((say (&rest lines)
             (let* ((s (usocket:socket-connect "127.0.0.1" port)) (st (usocket:socket-stream s)))
               (unwind-protect
                    (progn (ignore-errors (dolist (l lines) (write-line l st)) (finish-output st))
                           (loop repeat (length lines) for r = (ignore-errors (read-line st nil nil)) while r collect r))
                 (ignore-errors (usocket:socket-close s))))))
      (check "a client's commands are answered, one a line" (= 2 (count-if (lambda (r) (search ":OK" r)) (say "(:adversary)" "(:adversary)"))))
      (say "POST / HTTP/1.1" "Host: 127.0.0.1" "" "(:adversary :set :mute t)")
      (sleep 0.3)
      (check "a web page's are not read" (not (getf (nd:node-adversary a) :mute))))))

(with-gate ("request auth: a courier's route is not redirected by a second request for its hash")
  (multiple-value-bind (a b id dep) (auth-world)
    (let* ((k (cl-deposits.courier:make-courier b)) (h (make-string 64 :initial-element #\4)) (other (make-string 32 :initial-element #\5))
           (to-b (list (list "p" (nd::x-hex (nd:node-pubkey b)))))
           (payer (nd:make-node :priv (tk 98) :bus (nd::node-bus b) :height-fn (lambda () *height*)))
           (thief (nd:make-node :priv (tk 99) :bus (nd::node-bus b) :height-fn (lambda () *height*)))
           (route (lambda (n to) (asked n id "request_route" (w:json-object "source_ledger" id "dest_ledger" id "dest_deposit_id" to
                                                                            "amount_msats" 1000 "hash" h)
                                        :tags to-b)))
           (mine (make-string 32 :initial-element #\6)))
      (setf (gethash id (cl-deposits.courier::courier-ledgers k))
            (list :deposit-id dep :wallet nil :fee-in-fixed 0 :fee-in-bps 0 :fee-out-fixed 0 :fee-out-bps 0))
      (nd:credit-onchain a (nd:find-record a id) dep 500000 :txid (u:sha256 (hx "c9")))
      (check "the payer's request is answered" (funcall route payer mine))
      (check "another destination for the same hash is not" (null (funcall route thief other)))
      (check "the payer's, asked again, is" (funcall route payer mine))
      (check "and the route still pays the payer's" (equalp (u:hex->bytes mine) (getf (gethash (u:hex->bytes h) (cl-deposits.courier::courier-routes k)) :dest-deposit))))))

(report)
