;;;; src/courier.lisp — DEP-13 couriers: carrying a transfer between two ledgers.
;;;;
;;;; A courier holds a deposit on each ledger it serves.  Leg 1: the sender
;;;; locks to the courier's deposit on ledger A behind sha256(H).  Leg 2: the
;;;; courier locks the forward amount to the receiver's deposit on ledger B
;;;; behind the same hash, with a shorter timeout.  The receiver reveals the
;;;; preimage on B; the courier sees it and completes leg 1 on A.
;;;;
;;;; Leg 2 is the courier's own money, so it acts on its replicas of the two ledgers alone (every
;;;; update on them signed, cosigned and judged), never on an answer: an answer may be lost or
;;;; forged.  What a route is in the middle of is on disk before a lock is sent, so a courier that
;;;; is stopped anywhere goes on from there (COURIER-TICK), and leg 1 is claimed until its ledger
;;;; shows it completed or refunded.

(defpackage #:cl-deposits.courier
  (:use #:cl #:cl-deposits.util)
  (:local-nicknames (#:nd #:cl-deposits.node) (#:w #:cl-deposits.wire) (#:op #:cl-deposits.operation)
                    (#:lg #:cl-deposits.ledger) (#:ev #:cl-nostr.event) (#:bus #:cl-deposits.bus) (#:k #:cl-nostr.keys)
                    (#:up #:cl-deposits.update) (#:d17 #:cl-deposits.dep17) (#:secp #:secp256k1-fast) (#:own #:cl-deposits.owner))
  (:export #:courier #:make-courier #:courier-node #:courier-serve #:advertise-courier #:courier-routes #:courier-tick #:start-courier #:stop-courier
           #:route-fee #:courier-advertisement #:wallet-route #:*ptlc-routes* #:check-cost #:+kind-courier-ad+ #:+leg-delta+ #:point-add #:scalar-add))
(in-package #:cl-deposits.courier)

(defconstant +kind-courier-ad+ 39102)
(defconstant +leg-delta+ 36 "Leg 2 times out this many blocks before leg 1.")
(defconstant +min-leg2-blocks+ 12
  "Leg 2 is open at least this long when signed: a receiver reveals only against a lock with some
   blocks left, so a shorter one only ties our money up.")
(defconstant +leg2-lands-within+ 6
  "Leg 2 goes on its ledger within this many blocks of being signed or not at all: the sender waits
   a minute or two, and one that lands later is a lock nobody opens.")
(defconstant +route-valid-secs+ 600 "How long a route waits for its leg 1 (DEP-13).")
(defconstant +route-kept-secs+ (* 28 86400)
  "How long a finished route is kept to be looked at, and its hash not taken again: a sender must hear it before it
   locks leg 1.  Members refuse our leg 2 to a hash we have paid for 1008 blocks (DEP-09), and leg 2 may be claimed
   1008 after the request; this is twice as long as those take.")
(defconstant +max-requested+ 1000 "Routes waiting for a leg 1, at most: anyone may ask.")

(defstruct (courier (:constructor %make-courier))
  node
  (lock (bt:make-recursive-lock "courier"))
  thread
  (ledgers (make-hash-table :test #'equal))   ; ledger hex -> plist (:deposit-id :wallet :fee-in-fixed :fee-in-bps :fee-out-fixed :fee-out-bps)
  (routes (make-hash-table :test #'equalp)))  ; hash32 or P_b -> plist, see ROUTE STATES

;;; ROUTE STATES (:state of a route)
;;;   :requested   told to the sender; no leg 1 seen.
;;;   :forwarding  leg 2 is signed and may be out: :leg1, :leg2 (transfer ids), :leg2-op (what is
;;;                sent, again as it stands if need be), :leg2-expiry.
;;;   :claiming    leg 2 was opened with :preimage: leg 1 is owed to us for as long as it is there.
;;;   :done, :failed

(defun state-file (c)
  (let ((dir (nd::node-data-dir (courier-node c)))) (and dir (merge-pathnames "courier-routes.sexp" dir))))

(defun save-routes (c)
  "The routes on disk, synced.  A step that cannot be taken back is not taken before they are: an
   error here stops it.  A node with no data dir keeps nothing."
  (let ((f (state-file c)))
    (when f
      (ensure-directories-exist f)
      (let ((tmp (make-pathname :type "tmp" :defaults f)))
        (with-open-file (out tmp :direction :output :if-exists :supersede)
          (with-standard-io-syntax
            (prin1 (loop for r being the hash-values of (courier-routes c)
                         collect (loop for (k v) on r by #'cddr
                                       unless (member k '(:busy :again :sent))
                                         append (list k (if (typep v '(and vector (not string))) (list :hex (bytes->hex v)) v))))
                   out))
          (nd::fsync-stream out))
        (uiop:rename-file-overwriting-target tmp f)
        (nd::fsync-dir (nd::node-data-dir (courier-node c)))))))

(defun load-routes (c)
  "The routes we were in the middle of.  A file that does not read is an error, not a fresh start:
   without them we would never claim what they are owed."
  (let ((f (state-file c)))
    (when (and f (probe-file f))
      (dolist (saved (with-open-file (in f) (with-standard-io-syntax (let ((*read-eval* nil)) (read in)))))
        (let ((r (loop for (k v) on saved by #'cddr append (list k (if (and (consp v) (eq (first v) :hex)) (hex->bytes (second v)) v)))))
          (setf (gethash (route-key r) (courier-routes c)) r))))))

(defun make-courier (node)
  (let ((c (%make-courier :node node)))
    (load-routes c)
    (nd:add-hook node (lambda (rec update o) (courier-observe c rec update o)))
    (nd::register-action node "request_route" (lambda (event params) (handle-route-request c event params)))
    c))

(defun courier-serve (c ledger-hex deposit-id wallet &key (fee-in-fixed 100) (fee-in-bps 10) (fee-out-fixed 100) (fee-out-bps 30))
  "Serve LEDGER-HEX from DEPOSIT-ID, which WALLET controls.  The node follows the ledger."
  (nd:follow-ledger (courier-node c) ledger-hex)
  (setf (gethash ledger-hex (courier-ledgers c))
        (list :deposit-id deposit-id :wallet wallet :fee-in-fixed fee-in-fixed :fee-in-bps fee-in-bps
              :fee-out-fixed fee-out-fixed :fee-out-bps fee-out-bps)))

(defun route-fee (c source dest amount)
  (let ((a (gethash source (courier-ledgers c))) (b (gethash dest (courier-ledgers c))))
    (unless (and a b) (error "courier does not serve both ledgers"))
    (+ (getf a :fee-out-fixed) (floor (* amount (getf a :fee-out-bps)) 10000)
       (getf b :fee-in-fixed) (floor (* amount (getf b :fee-in-bps)) 10000))))

(defun courier-advertisement (c &key (network "signet"))
  (w:json-object "courier_pubkey" (nd:node-pubkey-hex (courier-node c)) "service" "htlc_routing" "network" network
                 "ledgers" (coerce (loop for id being the hash-keys of (courier-ledgers c) using (hash-value l)
                                         collect (w:json-object "ledger_id" id "deposit_id" (bytes->hex (getf l :deposit-id))
                                                                "balance_msats" (courier-balance c id)
                                                                "fee_in_fixed_msats" (getf l :fee-in-fixed) "fee_in_rate_bps" (getf l :fee-in-bps)
                                                                "fee_out_fixed_msats" (getf l :fee-out-fixed) "fee_out_rate_bps" (getf l :fee-out-bps)))
                                   'vector)))

(defun courier-balance (c ledger-hex)
  (let* ((rec (nd:find-record (courier-node c) ledger-hex)) (l (gethash ledger-hex (courier-ledgers c)))
         (d (and rec (gethash (getf l :deposit-id) (lg:ledger-deposits (nd:record-ledger rec))))))
    (if d (lg:deposit-available-balance d) 0)))

(defun advertise-courier (c &key (network "signet"))
  (let ((node (courier-node c)))
    (bus:bus-publish (nd::node-bus node)
                     (ev:build-event (nd::node-keypair node) +kind-courier-ad+ (w:json (courier-advertisement c :network network))
                                     :tags (list (list "d" (nd:node-pubkey-hex node)) (list "service" "htlc_routing") (list "n" network))))))

;;; Point arithmetic for PTLC legs

(defun point-add (p33 q33)
  "Compressed P + Q."
  (secp:secp-init)
  (let ((r (secp:secp-add-points (d17:parse-pubkey p33) (d17:parse-pubkey q33))))
    (cat (octets (if (evenp (secp:secp-y r)) 2 3)) (int->be (secp:secp-x r) 32))))

(defun scalar-add (a32 b32) (int->be (mod (+ (be->int a32) (be->int b32)) secp:*secp256k1-n*) 32))

(defun route-key (route) (or (getf route :point-b) (getf route :hash)))

;;; The route request (DEP-13 §Route Request Protocol)

(defun handle-route-request (c event params)
  (let ((node (courier-node c)))
    (handler-case
        (let* ((source (w:jget params "source_ledger")) (dest (w:jget params "dest_ledger"))
               (dest-deposit (hex->bytes (w:jget params "dest_deposit_id")))
               (amount (let ((a (w:jget params "amount_msats"))) (if (and (integerp a) (plusp a)) a (error "amount_msats must be a positive number"))))
               (lock-type (or (w:jget params "lock_type") "htlc"))
               (ptlc (string= lock-type "ptlc"))
               (hash (and (not ptlc) (hex->bytes (w:jget params "hash"))))
               (point-p (and ptlc (hex->bytes (w:jget params "point_p"))))
               (fee (route-fee c source dest amount)))
          (unless (member lock-type '("htlc" "ptlc") :test #'string=) (error "unknown lock_type"))
          (when (and hash (/= (length hash) 32)) (error "hash must be 32 bytes"))
          (when (and point-p (/= (length point-p) 33)) (error "point_p must be a 33-byte point"))
          (when (<= amount fee) (error "amount too small to cover fees"))
          (unless (= (length dest-deposit) 16) (error "dest_deposit_id must be 16 bytes"))
          (when (> (+ (- amount fee) (leg2-fee c dest (- amount fee))) (courier-balance c dest)) (error "insufficient courier liquidity on the destination ledger"))
          (let* ((t-scalar (and ptlc (nd::random-aux)))
                 (point-t (and ptlc (up:scalar-point t-scalar)))
                 (point-b (and ptlc (point-add point-p point-t)))     ; P_b = P + T: what leg 1 locks to
                 (route (list :source source :dest dest :dest-deposit dest-deposit :amount amount :fee fee :forward (- amount fee)
                              :hash hash :point-p point-p :point-b point-b :blinding t-scalar
                              :state :requested :created (unix-now))))
            (bt:with-recursive-lock-held ((courier-lock c))
              (forget-old-routes c)
              (let* ((same (lambda (r) (and (eq (getf r :state) :requested)
                                            (every (lambda (k) (equalp (getf r k) (getf route k)))
                                                   '(:source :dest :dest-deposit :amount :fee :hash :point-p)))))
                     ;; Asked again in the same terms (an answer lost on a relay), it is the same
                     ;; route, and for a point the same blinding.
                     (old (loop for r being the hash-values of (courier-routes c) when (funcall same r) return r)))
                (cond (old (setf route old point-t (and ptlc (up:scalar-point (getf old :blinding)))))
                      ;; The hash is public once asked for: a second request for it must not redirect
                      ;; the first, and one whose route has run is not locked behind again.
                      ((gethash (route-key route) (courier-routes c)) (error "a route for this hash already exists"))
                      ((>= (loop for r being the hash-values of (courier-routes c) count (eq (getf r :state) :requested)) +max-requested+)
                       (error "too many routes are waiting; try again later"))
                      (t (setf (gethash (route-key route) (courier-routes c)) route)
                         ;; Before the sender is told to lock: after a restart we must still know where it goes.
                         (handler-bind ((error (lambda (e) (declare (ignore e)) (remhash (route-key route) (courier-routes c)))))
                           (save-routes c))))))
            (nd::respond node event t
                         :result (apply #'w:json-object
                                        "courier_deposit_id" (bytes->hex (getf (gethash source (courier-ledgers c)) :deposit-id))
                                        "lock_type" lock-type "fee_msats" fee "forward_amount_msats" (- amount fee)
                                        (if ptlc (list "point_p" (bytes->hex point-p) "blinding_point" (bytes->hex point-t))
                                            (list "hash" (bytes->hex hash)))))))
      (error (e) (nd::respond node event nil :error (princ-to-string e))))))

;;; Carrying a route

(defun unix-now () (- (get-universal-time) 2208988800))
(defun route-age (r) (max 0 (- (unix-now) (getf r :created))))

(defun forget-old-routes (c)
  (loop for key being the hash-keys of (courier-routes c) using (hash-value r)
        when (case (getf r :state)
               (:requested (>= (route-age r) +route-valid-secs+))
               ((:done :failed) (>= (route-age r) +route-kept-secs+)))
          do (remhash key (courier-routes c))))

(defun transfer-fee (ledger deposit-id amount)
  "What LEDGER's operator takes for DEPOSIT-ID's sending AMOUNT: the deposit's schedule there, or the
   protocol's default if LEDGER cannot be read."
  (let* ((d (and ledger (gethash deposit-id (lg:ledger-deposits ledger))))
         (f (if d (lg:deposit-transfer-fees d) (lg::default-transfer-fees))))
    (+ (op:transfer-fees-fixed-msats f) (floor (* amount (op:transfer-fees-rate-bps f)) 10000))))

(defun leg2-fee (c dest amount)
  (let ((rec (nd:find-record (courier-node c) dest)))
    (transfer-fee (and rec (nd:record-ledger rec)) (getf (gethash dest (courier-ledgers c)) :deposit-id) amount)))

(defun leg-outcome (c ledger-hex tid)
  "Where transfer TID stands on our replica: :UNREAD (no replica), :ABSENT, :PENDING, :FAILED, or
   (values :COMPLETED what its witness revealed)."
  (let ((rec (nd:find-record (courier-node c) ledger-hex)))
    (flet ((ours (u) (equalp tid (op:field (op:decode-operation (up:update-message u)) :transfer-id))))
      (cond ((null rec) :unread)
            ((gethash tid (lg:ledger-pending-transfers (nd:record-ledger rec))) :pending)
            (t (let ((done (nd::record-latest rec :transfer-complete :test #'ours)))
                 (cond (done (values :completed (first (op:field (op:decode-operation (up:update-message done)) :script-witness))))
                       ((nd::record-latest rec :transfer-fail :test #'ours) :failed)
                       (t :absent))))))))

(defun find-leg1 (c route)
  "A transfer pending to us on the source ledger that is ROUTE's leg 1, and leaves room for leg 2:
   (values its id, leg 2's timeout), or NIL.  The hash is public, so a stranger may lock a little
   behind it too: any that will do."
  (let* ((node (courier-node c)) (source (getf route :source)) (rec (nd:find-record node source))
         (script (if (getf route :point-b) (format nil "pointlock(~a)" (bytes->hex (getf route :point-b)))
                     (format nil "sha256(~a)" (bytes->hex (getf route :hash)))))
         (first-height (+ (nd::known-height node) +min-leg2-blocks+)))
    (when rec
      (loop for tid being the hash-keys of (lg:ledger-pending-transfers (nd:record-ledger rec)) using (hash-value p)
            for timeout = (- (getf p :timeout-height) +leg-delta+)
            when (and (equalp (getf p :destination) (getf (gethash source (courier-ledgers c)) :deposit-id))
                      (string= (getf p :completion-script) script)
                      (>= (getf p :amount) (getf route :amount))
                      (>= timeout first-height))
              return (values tid timeout)))))

(defun leg1-opening (route revealed)
  "What opens leg 1 given what leg 2 REVEALED (HTLC: the preimage; PTLC: s + t), or NIL."
  (when (and revealed (= (length revealed) 32))
    (if (getf route :blinding)
        (let ((opening (scalar-add revealed (getf route :blinding))))
          (and (equalp (up:scalar-point opening) (getf route :point-b)) opening))
        (and (equalp (sha256 revealed) (getf route :hash)) revealed))))

(defun step-route (c route resend)
  "Take ROUTE as far as the two ledgers allow.  RESEND: send again what was sent and has not landed."
  (let* ((node (courier-node c)) (dest (getf route :dest)) (source (getf route :source)) (key (route-key route)) (unsaved nil))
    (labels ((note (&rest fields)                  ; the plist's head may move: put it back
               (loop for (k v) on fields by #'cddr do (setf (getf route k) v))
               (setf (gethash key (courier-routes c)) route))
             (keep (&rest fields)
               (apply #'note fields)
               (save-routes c))
             (wallet (id) (getf (gethash id (courier-ledgers c)) :wallet))
             (try-send (thunk)                      ; what came of it, the ledger says
               (when (or resend (not (getf route :sent)))
                 (setf (getf route :sent) t (gethash key (courier-routes c)) route)
                 (handler-case (funcall thunk)
                   (error (e) (nd::log! node "courier: ~a" e)))
                 (setf route (gethash key (courier-routes c))))))
      (when (and (eq (getf route :state) :requested) (< (route-age route) +route-valid-secs+))
        (multiple-value-bind (leg1 timeout) (find-leg1 c route)
          (when leg1
            (let* ((l (gethash dest (courier-ledgers c))) (height (nd::known-height node))
                   (o (nd::sign-lock (getf l :wallet) dest (getf l :deposit-id) (getf route :dest-deposit) (getf route :forward)
                                     (getf route :hash) :point (getf route :point-p)            ; leg 2 locks to P itself
                                     :fee (leg2-fee c dest (getf route :forward)) :timeout-height timeout
                                     :nonce (be->int (subseq (nd::random-aux) 0 7))              ; the wallet's counter restarts with us
                                     :expiry (min timeout (+ height +leg2-lands-within+)))))
              ;; On disk, then sent: a courier that forgets the lock it sent locks a second time.
              (handler-bind ((error (lambda (e) (declare (ignore e))
                                      (setf (getf route :state) :requested (gethash key (courier-routes c)) route))))
                (keep :state :forwarding :leg1 leg1 :leg2 (getf o :transfer-id) :leg2-op (op:encode-operation o)
                      :leg2-expiry (getf o :expiry) :sent nil))))))
      (when (eq (getf route :state) :forwarding)
        (when (and (eq (leg-outcome c dest (getf route :leg2)) :absent)
                   (nd::height-known-p node) (<= (nd:height node) (getf route :leg2-expiry)))
          (try-send (lambda () (nd::wallet-send-lock (wallet dest) dest (op:decode-operation (getf route :leg2-op))))))
        (multiple-value-bind (at revealed) (leg-outcome c dest (getf route :leg2))
          (case at
            (:completed
             (if (leg1-opening route revealed)
                 ;; The claim does not wait for the disk, which can take a minute, or be full: the
                 ;; chain keeps what was revealed.
                 (progn (note :state :claiming :preimage revealed :sent nil) (setf unsaved t))
                 (nd::log! node "courier: leg 2 ~a was completed by what does not open leg 1" (bytes->hex (getf route :leg2)))))
            (:failed (keep :state :failed))
            ;; Too late for it to land, unless its operator back-dates: watched while there is a leg 1.
            (:absent (when (member (leg-outcome c source (getf route :leg1)) '(:failed :completed)) (keep :state :failed))))))
      (when (eq (getf route :state) :claiming)
        (when (member (leg-outcome c source (getf route :leg1)) '(:pending :absent :unread))
          (try-send (lambda () (nd:wallet-complete-transfer (wallet source) source (getf route :leg1)
                                                            (leg1-opening route (getf route :preimage))))))
        (case (leg-outcome c source (getf route :leg1))
          (:completed (keep :state :done))
          (:failed (nd::log! node "courier: LOST ~a msat: leg 1 ~a was refunded while we claimed it"
                             (getf route :forward) (bytes->hex (getf route :leg1)))
           (keep :state :failed))
          (t (when unsaved (save-routes c))))))))

(defun carry (c key &key resend)
  "STEP-ROUTE on the route at KEY, one thread at a time.  What moves it while a step waits for an
   answer (that answer's own update, often) makes it step once more."
  (flet ((flag (name value)
           (let ((r (gethash key (courier-routes c))))
             (when r (setf (getf r name) value (gethash key (courier-routes c)) r)))))
    (loop
      (bt:with-recursive-lock-held ((courier-lock c))
        (let ((r (gethash key (courier-routes c))))
          (when (or (null r) (member (getf r :state) '(:done :failed))) (return))
          (when (getf r :busy) (flag :again t) (return))
          (flag :busy t) (flag :again nil)))
      (handler-case (step-route c (gethash key (courier-routes c)) resend)
        (error (e) (nd::log! (courier-node c) "courier: ~a" e))
        ;; a ledger this step appends to is held by a task suspended below us: this step again, a little later.
        ;; (Never on to our caller, whose own append has just been published: COURIER-OBSERVE.)
        (own:owner-busy () (own:after-seconds 0.2 (lambda () (carry c key :resend resend)) :name "courier")))
      (bt:with-recursive-lock-held ((courier-lock c))
        (flag :busy nil)
        (unless (getf (gethash key (courier-routes c)) :again) (return)))
      (setf resend nil))))

(defun routes-over (c &optional ledger-hex)
  (bt:with-recursive-lock-held ((courier-lock c))
    (loop for key being the hash-keys of (courier-routes c) using (hash-value r)
          when (and (or (null ledger-hex) (string= ledger-hex (getf r :source)) (string= ledger-hex (getf r :dest)))
                    (not (member (getf r :state) '(:done :failed))))
            collect key)))

(defun courier-observe (c rec update o)
  "A transfer moved on a ledger we serve: so may the routes over it."
  (declare (ignore update))
  (when (member (op:operation-type o) '(:transfer-lock :transfer-complete :transfer-fail))
    (dolist (key (routes-over c (nd:record-id-hex rec))) (carry c key))))

(defun courier-tick (c)
  "Every route one step on, sending again what has not landed.  To be called every so often, and
   once after a restart when the ledgers are served again (START-COURIER does)."
  (dolist (key (routes-over c)) (carry c key :resend t)))

(defun start-courier (c &key (interval 15))
  (setf (courier-thread c)
        (own:every-seconds interval (lambda () (handler-case (courier-tick c)
                                                 (error (e) (nd::log! (courier-node c) "courier: ~a" e))))
                           :name "courier" :first 0))
  c)
(defun stop-courier (c) (when (courier-thread c) (own:cancel-timer (courier-thread c))) (setf (courier-thread c) nil))
;;; The sender's side

(defun check-cost (payment leaves arrives asked &optional max-sats)
  "Refuse a PAYMENT that takes LEAVES from our deposit for ARRIVES (all msats), when the difference is past MAX-SATS,
   by default 5% of PAYMENT or 10 sats, whichever is more.  A courier names its own fee, and anyone can advertise one.
   ASKED: ((who . msats)...), for the refusal.  The reference wallet is held to the same table, fee_limit.json."
  (let ((most (if max-sats (* 1000 max-sats) (max (floor payment 20) 10000))) (cost (max 0 (- leaves arrives))))
    (when (> cost most)
      ;; a price nobody would want is not one to be told how to pay
      (error "nothing sent: to pay ~d sats would cost ~d sats (~{~d for ~a~^, ~}), and the most allowed is ~d. ~@?"
             (floor payment 1000) (ceiling cost 1000) (loop for (who . msats) in asked collect (ceiling msats 1000) collect who)
             (floor most 1000)
             (if (<= cost (floor payment 4))
                 ":max-fee ~d allows it."
                 "That is far too much: ~*~a asks for more than anybody should pay. Try another.")
             (ceiling cost 1000) (or (car (first (sort (copy-list asked) #'> :key #'cdr))) "what is asked")))))

(defparameter *ptlc-routes* nil
  "Whether WALLET-ROUTE offers :PTLC.  An operator that does not take the scalar refuses the receiver, who has shown
   it by then, and the courier takes the sender's lock with it: the reference operator does that (run 2026-12-17), and its
   advertisement says otherwise.  Not before a whole route has been run that way with operators of both kinds.")

(defun wallet-route (wal courier-pubkey-hex source dest from-deposit dest-deposit amount &key (height 0) preimage ptlc fee max-fee)
  "Request a route, lock leg 1 to the courier, if it costs no more than CHECK-COST allows (MAX-FEE, sats); FEE is
   the source ledger's, by its schedule unless given.  What is locked comes back at HEIGHT + 288 if the route fails,
   not sooner (DEP-09 TransferFail).  HTLC: returns (values leg1-id preimage forward).
   With the same PREIMAGE again it is the same route, and leg 1 the same lock.
   PTLC (*PTLC-ROUTES*): the secret is a scalar s; leg 1 locks to P_b = P + T, leg 2 to P = s*G.
   Returns (values leg1-id s forward point-p)."
  (when (and ptlc (not *ptlc-routes*))
    (error "nothing sent: routes locked to a point (:ptlc) are switched off. An operator that does not take the scalar would let the courier keep the money. Without :ptlc the route is locked to a hash."))
  (let* ((secret (or preimage (nd::random-aux)))
         (hash (and (not ptlc) (sha256 secret)))
         (point-p (and ptlc (up:scalar-point secret))))
    (multiple-value-bind (ok res err)
        (nd:wallet-request wal (make-string 64 :initial-element #\0) "request_route"
                           (apply #'w:json-object "source_ledger" source "dest_ledger" dest "dest_deposit_id" (bytes->hex dest-deposit)
                                  "amount_msats" amount "lock_type" (if ptlc "ptlc" "htlc")
                                  (if ptlc (list "point_p" (bytes->hex point-p)) (list "hash" (bytes->hex hash))))
                           :extra-tags (list (list "p" (subseq courier-pubkey-hex 2))))
      (unless ok (error "request_route: ~a" err))
      (when ptlc (unless (equalp (hex->bytes (w:jget res "point_p")) point-p) (error "courier substituted our point")))
      ;; Held against the lock about to be signed.  The courier's word for FORWARD is checked on the destination ledger
      ;; before the secret is given (WALLET-VERIFIED-LOCK).
      (let ((forward (w:jget res "forward_amount_msats")))
        (setf fee (or fee (transfer-fee (nd::wallet-ledger wal source) from-deposit amount)))
        (unless (typep forward '(integer 0)) (error "the courier does not say what it forwards"))
        (check-cost amount (+ amount fee) forward (list (cons "the courier" (- amount forward)) (cons "the ledger" fee)) max-fee))
      (let* ((point-b (and ptlc (point-add point-p (hex->bytes (w:jget res "blinding_point")))))
             (tid (nd:wallet-lock-to wal source from-deposit (hex->bytes (w:jget res "courier_deposit_id")) amount hash
                                     :point point-b :height height :timeout-blocks 288 :fee fee)))
        (values tid secret (w:jget res "forward_amount_msats") point-p)))))
