;;;; inspect/embed-limits-test.lisp — what a request anyone may send, or an answer anyone may give, can make an operator
;;;; do.  A delivery_embed with an empty target_ledger_id became a draft no member could read, asked for again and again on
;;;; the lane every request waits in (2026-12-17); and a cosign round took any answer that named a member's key.
;;;; With inspect/acquire-world.lisp.
(in-package #:cl-deposits.test)

(defclass slow-members-bus (bus:mock-bus)
  ((slow :initform '() :accessor slow) (delay :initform 1.5 :accessor delay))
  (:documentation "A relay on which the answers of SLOW keys arrive DELAY seconds late."))
(defmethod bus:bus-publish ((bus slow-members-bus) event)
  (if (and (= (cl-nostr.event:event-kind event) w:+kind-response+) (member (cl-nostr.event:event-pubkey event) (slow bus) :test #'string=))
      (progn (bt:make-thread (lambda () (sleep (delay bus)) (call-next-method)) :name "late answer") event)
      (call-next-method)))

(defun stranger-answers (w &key (sigs t) (refusals t))
  "A stranger who answers every cosign request at once: cosignatures under every member's key that do not verify, and
   refusals in its own name."
  (let* ((s (w-node w (gen-priv w 77))) (kp (nd::node-keypair s)) (ms (rest (w-nodes w))))
    (bus:bus-subscribe (w-bus w) (cl-nostr.filter:make-filter :kinds (list w:+kind-request+))
                       (lambda (e)
                         (when (equal (w:event-action e) "cosign_update")
                           (dolist (m ms)
                             (when sigs
                               (bus:bus-publish (w-bus w) (w:response-event kp (cl-nostr.event:event-id e) (w:event-ledger-id e) t
                                                                            :result (w:json-object "cosigner_pubkey" (nd:node-pubkey-hex m)
                                                                                                   "cosign_signature_hex" (make-string 128 :initial-element #\1)
                                                                                                   "member_ledger_hash_hex" (make-string 64 :initial-element #\2))))))
                           (when refusals
                             (dotimes (i 3) (bus:bus-publish (w-bus w) (w:response-event kp (cl-nostr.event:event-id e) (w:event-ledger-id e) nil :error "no")))))))
    s))

(defun embed-op (w &optional (n 1))
  (list :type :delivery-embed :request-hash (u:sha256 (u:int->be n 4)) :target-ledger-id (u:hex->bytes (w-id w))
        :target-operator (nd:node-pubkey (first (w-nodes w)))))

(defun seconds-of (fn)
  "(values what FN returned, or the error's text; seconds)."
  (let ((t0 (get-internal-real-time)))
    (values (handler-case (funcall fn) (error (e) (princ-to-string e))) (/ (- (get-internal-real-time) t0) 1.0 internal-time-units-per-second))))

(with-gate ("embed-limits: an answer counts only as its member's")
  (let ((bus (make-instance 'slow-members-bus)))
    (multiple-value-bind (w a ms la) (offer-world "forged-answers" :bus bus)
      (setf (slow bus) (mapcar (lambda (m) (subseq (nd:node-pubkey-hex m) 2)) ms))
      (stranger-answers w)
      (multiple-value-bind (u s) (seconds-of (lambda () (nd:append-operation a la (embed-op w))))
        (check "behind a stranger's forged cosignatures and refusals, the members' come in and are taken" (up:signed-update-p u) u)
        (check "it waited for them" (> s 1.4) s)
        (check "and every member applied it" (every (lambda (m) (= (lg:ledger-sequence (nd:record-ledger (nd:find-record m (w-id w))))
                                                                    (lg:ledger-sequence (nd:record-ledger la))))
                                                    ms))))))

(with-gate ("embed-limits: a draft its members refuse lets go of the ledger")
  (multiple-value-bind (w a ms la) (offer-world "refused")
    (setf (getf (nd::node-adversary a) :sign-invalid) t   ; asks for what its members must refuse
          (getf (nd::node-adversary (third ms)) :mute) t) ; and one member is gone
    (let ((nd:*cosign-response-seconds* 20))
      (multiple-value-bind (r s) (seconds-of (lambda () (nd:credit-onchain a la (w-dep w) 999999999999 :txid (u:sha256 (hx "e1")))))
        (check "two members refuse it" (search "cosignatures" (princ-to-string r)) r)
        (check "and the operator gives it up then, not 26 s later when the third has not answered" (< s 5) s)))
    (setf (getf (nd::node-adversary a) :sign-invalid) nil)
    (let ((nd:*cosign-response-seconds* 20))
      (multiple-value-bind (u s) (seconds-of (lambda () (nd:append-operation a la (embed-op w 2))))
        (check "the next one goes through" (up:signed-update-p u) u)
        (check "at once" (< s 5) s)))
    ;; a stranger's refusals end nothing
    (stranger-answers w :sigs nil)
    (setf (getf (nd::node-adversary (second ms)) :mute) t)
    (let ((nd:*cosign-response-seconds* 2))
      (multiple-value-bind (r s) (seconds-of (lambda () (nd:append-operation a la (embed-op w 3))))
        (check "two members gone, and a stranger's refusals: the round is not over before its time" (> s 1.9) (list r s))))))

;; The gates above and the next two use a stranger's delivery_embed for what it was: a cosigned update for nothing.
;; The members' policy below refuses most of them first; it is set aside here (handlers run on other threads).
(setf (symbol-value (intern "*EMBED-POLICY*" :cl-deposits.node)) nil)

(with-gate ("embed-limits: a delivery_embed no member could read is refused before anyone is asked")
  (multiple-value-bind (w a ms la) (offer-world "embed-fields")
    (declare (ignore ms))
    (let* ((n 0) (asked (lambda () n))     ; (a request is not kept on the bus: it is counted as it goes by)
           (seq (lg:ledger-sequence (nd:record-ledger la))))
      (bus:bus-subscribe (w-bus w) (cl-nostr.filter:make-filter :kinds (list w:+kind-request+))
                         (lambda (e) (when (equal (w:event-action e) "cosign_update") (incf n))))
      (loop for (name target operator) in `(("an empty target_ledger_id" "" ,(nd:node-pubkey-hex a))
                                            ("one of 31 bytes" ,(make-string 62 :initial-element #\a) ,(nd:node-pubkey-hex a))
                                            ("a target_operator off the curve" ,(w-id w) ,(format nil "02~a" (make-string 64 :initial-element #\f)))
                                            ("one of 32 bytes" ,(w-id w) ,(subseq (nd:node-pubkey-hex a) 2)))
            do (let ((before (funcall asked)))
                 (multiple-value-bind (ok res err)
                     (nd:wallet-request (w-wallet w) (w-id w) "delivery_embed"
                                        (w:json-object "request_hash" (make-string 64 :initial-element #\b) "target_ledger_id" target "target_operator" operator))
                   (declare (ignore res))
                   (check (format nil "~a is refused" name) (and (not ok) err) err)
                   (check (format nil "and nobody was asked to cosign it (~a)" name) (= before (funcall asked))))))
      (check-equal "nothing was recorded" (lg:ledger-sequence (nd:record-ledger la)) seq)
      (multiple-value-bind (ok res err)
          (nd:wallet-request (w-wallet w) (w-id w) "delivery_embed"
                             (w:json-object "request_hash" (make-string 64 :initial-element #\b) "target_ledger_id" (w-id w) "target_operator" (nd:node-pubkey-hex a)))
        (declare (ignore res))
        (check "a well-formed one is recorded" ok err)
        (check "its members were asked" (plusp (funcall asked)))))))

(defclass threaded-bus (bus:mock-bus) () (:documentation "Each node handles what it is sent on its own lanes, as on a relay."))
(defmethod bus:bus-async-p ((bus threaded-bus)) t)

(with-gate ("embed-limits: a balance is answered while the ledger waits for its members")
  (multiple-value-bind (w a ms la) (offer-world "questions" :bus (make-instance 'threaded-bus))
    (declare (ignore la))
    (nd:credit-onchain a (nd:find-record a (w-id w)) (w-dep w) 100000 :txid (u:sha256 (hx "e2")))
    (sleep 0.5)
    (dolist (m ms) (setf (getf (nd::node-adversary m) :mute) t))   ; the members are gone
    (let* ((nd:*cosign-response-seconds* 8)
           (stranger (nd:make-wallet :priv (tk (gen-priv w 78)) :bus (w-bus w)))
           (waiting (bt:make-thread (lambda ()
                                      (nd:wallet-request stranger (w-id w) "delivery_embed"
                                                         (w:json-object "request_hash" (make-string 64 :initial-element #\c) "target_ledger_id" (w-id w)
                                                                        "target_operator" (nd:node-pubkey-hex a))
                                                         :timeout 30)))))
      (sleep 1)
      (check "the operator is asking its members" (bt:thread-alive-p waiting))
      (multiple-value-bind (r s) (seconds-of (lambda () (multiple-value-list (nd:wallet-balance (w-wallet w) (w-id w) (w-dep w)))))
        (check-equal "a depositor's balance is answered" (if (listp r) (first r) r) 100000)
        (check "within a second, not after the 14 s that round may take" (< s 1) s))
      (bt:join-thread waiting))))

(setf (symbol-value (intern "*EMBED-POLICY*" :cl-deposits.node)) t)

;;; DEP-12 §What a member embeds: a depositor's signed request its operator could serve, once, within budgets.

(defun ignored-lock (w wallet from to amount n)
  "WALLET's signed TransferLock of AMOUNT from FROM to TO, sent to an operator that ignores it: the request event."
  (let ((o (list :type :transfer-lock :transfer-nonce (u:sha256 (u:int->be n 8)) :source-deposit-id from :destination-deposit-id to
                 :amount amount :fee 0 :completion-script "sha256(00)" :timeout-height (+ *height* 100)
                 :transfer-id (u:sha256 (u:cat (u:int->be n 8) from)) :nonce (+ 7000 n) :expiry (+ *height* 100) :witness '())))
    (setf (getf o :witness) (d17:sign-operation o (nd::wallet-priv wallet)))
    (multiple-value-bind (ok res err hash unverified sent)
        (nd:wallet-request wallet (w-id w) "transfer_lock" (w:json-object "operation" (u:base64-encode (op:encode-operation o))) :timeout 0.3)
      (declare (ignore ok res err hash unverified))
      (values sent o))))

(defun embed-asked (wallet member-rec w request &key hash)
  "What MEMBER-REC's node answers WALLET's delivery_embed of REQUEST about W's ledger: (values ok result error)."
  (nd:wallet-request wallet (nd:record-id-hex member-rec) "delivery_embed"
                     (w:json-object "request_hash" (u:bytes->hex (or hash (u:sha256 (u:ascii->bytes (cl-nostr.event:event-content request)))))
                                    "target_ledger_id" (w-id w) "target_operator" (nd:node-pubkey-hex (first (w-nodes w)))
                                    "request" (and request (w:parse-json (cl-nostr.event:event->json request))))))

(with-gate ("embed-limits: a member embeds a depositor's request its operator could serve, once and within budgets")
  (multiple-value-bind (w a ms la) (offer-world "embed-budgets")
    (let* ((m (first ms)) (lm (nd:own-ledger m)) (lm2 (nd:own-ledger (second ms))) (wal (w-wallet w)) (d1 (w-dep w))
           (wal2 (nd:make-wallet :priv (tk (gen-priv w 98)) :bus (w-bus w))) (d2 (nd:wallet-open-deposit wal2 (w-id w)))
           (to (nd:wallet-open-deposit (nd:make-wallet :priv (tk (gen-priv w 97)) :bus (w-bus w)) (w-id w)))
           (dir (merge-pathnames (format nil "embed-~a/" (random 1000000)) (uiop:temporary-directory))))
      (ensure-directories-exist dir)
      (setf (slot-value m 'nd::data-dir) dir)
      (nd:credit-onchain a la d1 500000 :txid (u:sha256 (hx "f1")))
      (nd:credit-onchain a la d2 500000 :txid (u:sha256 (hx "f2")))
      (setf (nd:node-ignore-actions a) '("transfer_lock"))
      (flet ((why (ok err) (and (not ok) err)))
        (let ((r1 (ignored-lock w wal d1 to 1000 1)))
          (multiple-value-bind (ok res err) (embed-asked wal lm w nil :hash (u:sha256 (hx "01")))
            (declare (ignore res)) (check "a bare hash is refused" (search "EmbedRequest" (or (why ok err) "")) err))
          (multiple-value-bind (ok res err) (embed-asked wal lm w r1 :hash (u:sha256 (hx "02")))
            (declare (ignore res)) (check "a hash that is not the request's is refused" (search "EmbedRequest" (or (why ok err) "")) err))
          (multiple-value-bind (ok res err)
              (nd:wallet-request wal (nd:record-id-hex lm) "delivery_embed"
                                 (w:json-object "request_hash" (u:bytes->hex (u:sha256 (u:ascii->bytes (cl-nostr.event:event-content r1))))
                                                "target_ledger_id" (nd:record-id-hex lm) "target_operator" (nd:node-pubkey-hex m)
                                                "request" (w:parse-json (cl-nostr.event:event->json r1))))
            (declare (ignore res)) (check "about a ledger it does not cosign, a member embeds nothing" (search "EmbedNotOurs" (or (why ok err) "")) err))
          (multiple-value-bind (ok res err) (embed-asked wal lm w r1)
            (declare (ignore res)) (check "the depositor's signed request is embedded" ok err))
          (multiple-value-bind (ok res err) (embed-asked wal lm w r1)
            (declare (ignore res)) (check "once" (search "EmbedAgain" (or (why ok err) "")) err))
          (let ((r2 (ignored-lock w wal d1 to 1000 2)) (r3 (ignored-lock w wal d1 to 1000 3)))
            (check "a second of the same deposit's" (embed-asked wal lm w r2))
            (multiple-value-bind (ok res err) (embed-asked wal lm w r3)
              (declare (ignore res))
              (check "a third of the same deposit's waits for room" (search "EmbedBudget" (or (why ok err) "")) err)
              (check "and says from which block" (search (format nil "room from block ~a" (+ *height* 144)) (or err "")) err))
            ;; the budget is on disk: a restart does not reset it
            (setf (slot-value m 'nd::embed-sources) nil)
            (multiple-value-bind (ok res err) (embed-asked wal lm w r3)
              (declare (ignore res)) (check "after a restart too" (search "EmbedBudget" (or (why ok err) "")) err))
            (check "the next member has room of its own" (nd:wallet-escalate wal (list (nd:record-id-hex lm) (nd:record-id-hex lm2)) r3 (w-id w) (nd:node-pubkey-hex a)))
            (check-equal "and embedded it" (op:operation-type (op:decode-operation (up:update-message (first (nd:record-history lm2))))) :delivery-embed)))
        ;; per ledger
        ;; lm holds two embeds about the ledger: with a budget of two, another depositor waits too
        (let ((r4 (ignored-lock w wal2 d2 to 1000 4)))
          (setf nd::*embeds-per-target* 2)
          (unwind-protect
               (multiple-value-bind (ok res err) (embed-asked wal2 lm w r4)
                 (declare (ignore res))
                 (check "beyond the budget for one ledger, another depositor waits too" (search "EmbedBudget: 2 embeds about ledger" (or (why ok err) "")) err))
            (setf nd::*embeds-per-target* 24)))
        ;; served meanwhile, or no longer servable as it stands
        (multiple-value-bind (r5 o5) (ignored-lock w wal2 d2 to 1000 5)
          (setf (nd:node-ignore-actions a) '())
          (nd:append-operation a la o5)
          (multiple-value-bind (ok res err) (embed-asked wal2 lm2 w r5)
            (declare (ignore res)) (check "a request its operator served is not embedded" (search "EmbedNotConforming" (or (why ok err) "")) err)))
        (let ((r6 (ignored-lock w wal2 d2 to 9999999 6)))
          (multiple-value-bind (ok res err) (embed-asked wal2 lm2 w r6)
            (declare (ignore res)) (check "nor one it could not serve" (search "EmbedNotConforming" (or (why ok err) "")) err)))))))

(with-gate ("embed-limits: deposits a request opens have a budget, and the refusal says when there is room")
  (multiple-value-bind (w a ms la) (offer-world "open-budget")
    (declare (ignore a ms))
    (setf nd::*deposit-opens* (+ 2 (length (nd::record-updates-of la :deposit-open))))
    (let ((opens (loop for i below 4 collect (nd:make-wallet :priv (tk (gen-priv w (+ 200 i))) :bus (w-bus w)))))
      (check "the first are opened" (nd:wallet-open-deposit (first opens) (w-id w)))
      (check "up to the budget" (nd:wallet-open-deposit (second opens) (w-id w)))
      (let ((err (handler-case (progn (nd:wallet-open-deposit (third opens) (w-id w)) nil) (error (e) (princ-to-string e)))))
        (check "then refused" (search "DepositOpenBudget" (or err "")) err)
        (check "until a block it names" (search "room from block" (or err "")) err))
      (incf *height* 145)
      (check "and opened once there is room" (nd:wallet-open-deposit (third opens) (w-id w))))
    (setf nd::*deposit-opens* 144)))

(with-gate ("embed-limits: the shared budget vector (request_budgets.json)")
  (loop for c across (gethash "cases" (json-simple:parse (uiop:read-file-string (vector-path "request_budgets.json")))) do
    (check-equal (gethash "name" c)
                 (nd::budget-room (coerce (gethash "heights" c) 'list) (gethash "limit" c) (gethash "window" c) (gethash "tip" c))
                 (let ((r (gethash "room_from" c))) (and (integerp r) r)))))

(report)
