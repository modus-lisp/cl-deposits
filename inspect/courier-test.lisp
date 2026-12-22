;;;; inspect/courier-test.lisp — DEP-13: what a courier may lose.  Leg 2 is its own money, so it
;;;; locks it only against a leg 1 its replica of the source ledger holds, once, never past what
;;;; leg 1 leaves room for, and claims leg 1 until that ledger shows it: across lost answers and a
;;;; restart at any point.  (It kept its routes in memory and sent each lock and claim once.)

(in-package #:cl-deposits.test)

(defvar *courier-height* 100)

(defstruct cw bus a e la le ida ide w1 w2 d1 d2 ka ke kn dir k)

(defun courier-up (w)
  "The courier's process, started (again) on its data dir: node, wallets, replicas, routes."
  (let* ((bus (cw-bus w))
         (kn (nd:make-node :priv (tk 77777777777777777777) :bus bus :height-fn (lambda () *courier-height*) :data-dir (cw-dir w)))
         (wallet (lambda () (nd:make-wallet :priv (tk 77777777777777777777) :bus bus)))
         (k (cr:make-courier kn)))
    (setf (cw-kn w) kn (cw-k w) k)
    (unless (cw-ka w)
      (setf (cw-ka w) (nd:wallet-open-deposit (funcall wallet) (cw-ida w)) (cw-ke w) (nd:wallet-open-deposit (funcall wallet) (cw-ide w)))
      (nd:credit-onchain (cw-e w) (cw-le w) (cw-ke w) 80000000 :txid (u:sha256 (hx "c1"))))
    (cr:courier-serve k (cw-ida w) (cw-ka w) (funcall wallet))
    (cr:courier-serve k (cw-ide w) (cw-ke w) (funcall wallet))
    w))

(defun courier-down (w)
  "Killed: what it has subscribed to is gone with it."
  (setf (nd::node-hooks (cw-kn w)) '())
  (clrhash (nd::extra-actions (cw-kn w))))

(defun courier-world ()
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *courier-height*))
         (node (lambda (n) (nd:make-node :priv (tk n) :bus bus :height-fn hf)))
         (a (funcall node 11111111111111111177)) (e (funcall node 99999999999999999977))
         (members (mapcar node '(22222222222222222277 33333333333333333377 44444444444444444477)))
         (la (nd:open-ledger a :reserves-id "genesis:courier-a" :reserves 1560000000 :collateral 2340000000))
         (le (nd:open-ledger e :reserves-id "genesis:courier-e" :reserves 1560000000 :collateral 2340000000)))
    (dolist (m members) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (loop for (op rec) in (list (list a la) (list e le))
          do (dolist (m members) (nd:add-member op rec (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
             (nd:begin-quorum op rec :funding-txid (u:sha256 (u:cat (hx "c0") (nd:node-pubkey op))) :funding-vout 0
                                     :amount-msats 1560000000 :collateral-msats 2340000000))
    (let* ((ida (nd:record-id-hex la)) (ide (nd:record-id-hex le))
           (w1 (nd:make-wallet :priv (tk 55555555555555555577) :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666666677) :bus bus))
           (d1 (nd:wallet-open-deposit w1 ida)) (d2 (nd:wallet-open-deposit w2 ide)))
      (nd:credit-onchain a la d1 50000000 :txid (u:sha256 (hx "c2")))
      (courier-up (make-cw :bus bus :a a :e e :la la :le le :ida ida :ide ide :w1 w1 :w2 w2 :d1 d1 :d2 d2
                           :dir (uiop:ensure-directory-pathname (format nil "/tmp/cld-courier-test-~a" (scratch-id))))))))

(defmacro with-courier-world ((w) &body body)
  `(let* ((*courier-height* 100) (nd::*cosign-timeout* 1) (,w (courier-world)))
     (unwind-protect (progn ,@body)
       (uiop:delete-directory-tree (cw-dir ,w) :validate (lambda (p) (search "cld-courier-test" (namestring p))) :if-does-not-exist :ignore))))

(defun leg2s (w)
  "The courier's locks on E: (id amount timeout), oldest first."
  (reverse (loop for u in (nd:record-history (cw-le w))
                 for o = (op:decode-operation (up:update-message u))
                 when (and (eq (op:operation-type o) :transfer-lock) (equalp (op:field o :source-deposit-id) (cw-ke w)))
                   collect (list (op:field o :transfer-id) (op:field o :amount) (op:field o :timeout-height)))))

(defun courier-asked (w hash &key (to (cw-d2 w)) (amount 1000000))
  (nd:wallet-request (cw-w1 w) (make-string 64 :initial-element #\0) "request_route"
                     (w:json-object "source_ledger" (cw-ida w) "dest_ledger" (cw-ide w) "dest_deposit_id" (u:bytes->hex to)
                                    "amount_msats" amount "hash" (u:bytes->hex hash))
                     :extra-tags (list (list "p" (subseq (nd:node-pubkey-hex (cw-kn w)) 2)))))

(defun leg1 (w hash &key (amount 1000000) (blocks 144))
  (nd:wallet-lock-to (cw-w1 w) (cw-ida w) (cw-d1 w) (cw-ka w) amount hash :height *courier-height* :timeout-blocks blocks))

(defun past-the-wallet (w hash amount blocks)
  "LEG1 without the wallet's own rule, which locks nothing twice behind a hash."
  (nd::wallet-send-lock (cw-w1 w) (cw-ida w)
                        (nd::sign-lock (cw-w1 w) (cw-ida w) (cw-d1 w) (cw-ka w) amount hash :timeout-height (+ *courier-height* blocks)
                                                                                            :nonce amount :expiry (+ *courier-height* 100))))

(defun route-state (w hash) (getf (gethash hash (cr:courier-routes (cw-k w))) :state))
(defun courier-has (w) (nd:wallet-balance (nd:make-wallet :priv (tk 1) :bus (cw-bus w)) (cw-ida w) (cw-ka w)))

(with-gate ("courier: killed with leg 2 out, it claims leg 1 when it is back")
  (with-courier-world (w)
    (let* ((s (make-array 32 :element-type '(unsigned-byte 8) :initial-element 7)) (hash (u:sha256 s)))
      (check "the route is taken" (courier-asked w hash))
      (leg1 w hash)
      (check-equal "leg 2 is locked, 36 blocks inside leg 1" (mapcar #'third (leg2s w)) (list (+ 100 144 -36)))
      (courier-down w)
      (nd:wallet-complete-transfer (cw-w2 w) (cw-ide w) (first (first (leg2s w))) s)
      (check-equal "leg 1 is unclaimed while it is down" (courier-has w) 0)
      (courier-up w)
      (check-equal "it knows the route" (route-state w hash) :forwarding)
      (cr:courier-tick (cw-k w))
      (check-equal "and claims leg 1" (list (courier-has w) (route-state w hash)) '(1000000 :done))
      (check-equal "leg 2 was locked once" (length (leg2s w)) 1)
      (check "the hash is not routed again" (not (courier-asked w hash))))))

(with-gate ("courier: what is not answered is asked again, as it was signed")
  (with-courier-world (w)
    (let* ((s (make-array 32 :element-type '(unsigned-byte 8) :initial-element 8)) (hash (u:sha256 s)))
      (courier-asked w hash)
      ;; E takes no lock; then A no claim.
      (setf (nd:node-ignore-actions (cw-e w)) '("transfer_lock"))
      (leg1 w hash)
      (let ((signed (getf (gethash hash (cr:courier-routes (cw-k w))) :leg2)))
        (check-equal "leg 2 is signed, and not on its ledger" (list (and signed t) (leg2s w)) '(t ()))
        (courier-down w) (courier-up w)
        (setf (nd:node-ignore-actions (cw-e w)) '())
        (cr:courier-tick (cw-k w))
        (check "sent again after a restart, it is the same lock" (equalp (mapcar #'first (leg2s w)) (list signed))))
      (cr:courier-tick (cw-k w))
      (leg1 w hash)                        ; a second leg 1 behind the hash
      (check-equal "one leg 2" (length (leg2s w)) 1)
      (setf (nd:node-ignore-actions (cw-a w)) '("transfer_complete"))
      (nd:wallet-complete-transfer (cw-w2 w) (cw-ide w) (first (first (leg2s w))) s)
      (incf *courier-height* 500)          ; past every timeout: no one has refunded leg 1
      (cr:courier-tick (cw-k w))
      (check-equal "the claim is still owed" (list (courier-has w) (route-state w hash)) '(0 :claiming))
      (setf (nd:node-ignore-actions (cw-a w)) '())
      (cr:courier-tick (cw-k w))
      (check-equal "and lands" (list (courier-has w) (route-state w hash)) '(1000000 :done)))))

(with-gate ("courier: a claim does not wait for the disk")
  (with-courier-world (w)
    (let* ((s (u:sha256 (hx "79"))) (hash (u:sha256 s)) (save #'cr::save-routes) (owed '()))
      (courier-asked w hash) (leg1 w hash)
      (unwind-protect
           (progn
             (setf (fdefinition 'cr::save-routes)
                   (lambda (c)
                     (when (and (eq (route-state w hash) :claiming) (zerop (courier-has w))) (push :unclaimed owed))
                     (funcall save c)))
             (nd:wallet-complete-transfer (cw-w2 w) (cw-ide w) (first (first (leg2s w))) s)
             (cr:courier-tick (cw-k w)))
        (setf (fdefinition 'cr::save-routes) save))
      (check-equal "leg 1 is claimed before the route is written" (list (courier-has w) owed) '(1000000 ()))
      (check-equal "and the route is done" (route-state w hash) :done))))

(with-gate ("courier: a leg 1 that does not cover leg 2 is not forwarded")
  (with-courier-world (w)
    (flet ((h (n) (u:sha256 (u:int->be n 32))))
      (courier-asked w (h 1)) (leg1 w (h 1) :amount 999999)
      (courier-asked w (h 2)) (leg1 w (h 2) :blocks (+ 36 11))
      (leg1 w (h 3))                       ; no one asked for this route
      (courier-asked w (h 4) :amount 1000000)
      (past-the-wallet w (h 4) 1 144)
      (check-equal "too little, too short, unasked: no leg 2" (leg2s w) '())
      (past-the-wallet w (h 4) 1000000 (+ 36 12))
      (check-equal "a stranger's 1 msat behind the same hash does not stand in its way" (length (leg2s w)) 1)
      ;; Its leg 1 in time, but seen when the route is long over: the receiver has gone.
      (courier-asked w (h 5))
      (let ((r (gethash (h 5) (cr:courier-routes (cw-k w)))))
        (setf (getf r :created) 0 (gethash (h 5) (cr:courier-routes (cw-k w))) r))
      (leg1 w (h 5))
      (check-equal "nor is one for a route that has run out" (length (leg2s w)) 1)
      (check "a route it cannot pay is refused" (not (courier-asked w (h 6) :amount 90000000))))))

(with-gate ("courier: routes it cannot record or read")
  (with-courier-world (w)
    (let ((hash (u:sha256 (hx "77"))) (file (cr::state-file (cw-k w))))
      (courier-asked w hash)
      (let ((on-disk (uiop:read-file-string file)))
        ;; The disk goes away between the request and leg 1.
        (uiop:delete-directory-tree (cw-dir w) :validate (constantly t))
        (with-open-file (out (string-right-trim "/" (namestring (cw-dir w))) :direction :output) (write-string "x" out))
        (leg1 w hash)
        (check-equal "a leg 2 that is not on disk is not sent" (list (leg2s w) (route-state w hash)) '(() :requested))
        (delete-file (string-right-trim "/" (namestring (cw-dir w))))
        (ensure-directories-exist file)
        (with-open-file (out file :direction :output) (write-string on-disk out))
        (courier-down w) (courier-up w)
        (cr:courier-tick (cw-k w))
        (check-equal "back on its disk, it is" (length (leg2s w)) 1))
      (with-open-file (out file :direction :output :if-exists :supersede) (write-string "((:source" out))
      (courier-down w)
      (check "a courier whose routes do not read does not start" (handler-case (progn (courier-up w) nil) (error () t))))))

(with-gate ("courier: what the sender agrees to")
  (with-courier-world (w)
    (flet ((route (&rest keys)
             (handler-case (apply #'cr:wallet-route (cw-w1 w) (nd:node-pubkey-hex (cw-kn w)) (cw-ida w) (cw-ide w)
                                  (cw-d1 w) (cw-d2 w) 1000000 :height *courier-height* keys)
               (error (e) (princ-to-string e))))
           (leg1s () (loop for p being the hash-values of (lg:ledger-pending-transfers (nd:record-ledger (cw-la w)))
                           collect (list (getf p :amount) (getf p :fee) (getf p :timeout-height)))))
      (check "a fee above the sender's limit" (search "nothing sent" (route :max-fee 1)))
      (check-equal "locks nothing" (leg1s) '())
      (check "one within it is paid" (not (stringp (route))))
      (check-equal "behind a lock with the operator's fee and room for both legs" (leg1s) (list (list 1000000 2002 (+ 100 288)))))))

(report)
