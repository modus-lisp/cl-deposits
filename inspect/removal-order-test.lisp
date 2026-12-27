;;;; inspect/removal-order-test.lisp — DEP-23 §5: the keys take turns to record a removal, in an
;;;; order every node computes from the tip they share: the last conforming update.  A key that
;;;; holds a proof of the operator's fault below its tip steps its replica back first.  The watch
;;;; drives removals on a thread of its own, and its pass can fall while the replica is being
;;;; stepped back: it must not take the turn order from the tip that is about to go.

(in-package #:cl-deposits.test)

(defvar *height* 1000)

(defvar *turn-tips* '() "(node . tip) of every REMOVAL-TURN call, newest first.")
(defvar *turn-lock* (sb-thread:make-mutex :name "turn-tips"))
(defvar *raced* '() "(node . watch-thread): the watch passes started while NODE stepped back.")
(defparameter *watch-wait* 3 "Seconds a step back waits for the watch pass started beside it.")

(with-gate ("removal order: the watch's pass during a step back takes no turn from the tip being dropped")
  (setf *height* 3000)                                   ; set, not bound: the watch threads read it too
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111114701) :bus bus :height-fn hf))
         (keys (loop for i from 1 to 5 collect (nd:make-node :priv (tk (+ 22222222222222224802 (* i 1111))) :bus bus :height-fn hf)))
         (la (nd:open-ledger a :reserves-id "genesis:onevault-removal-order" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m keys) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (loop for m in keys for i from 0
          do (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                    :role (if (< i 3) 0 1) :succession-max 100000000000))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "70f7")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000
                          :ruleset "one-vault-v10")
    (let* ((w1 (nd:make-wallet :priv (tk 55555555555555558877) :bus bus)) (d1 (nd:wallet-open-deposit w1 id)))
      (nd:credit-onchain a la d1 1000000 :txid (u:sha256 (hx "5c01")))
      (let* ((good (first (nd:record-history la))))        ; the last conforming update
        (nd:credit-onchain a la d1 2000000 :txid (u:sha256 (hx "5c02")))
        (let* ((ua (first (nd:record-history la)))         ; every replica's tip, and the operator signs its slot again
               (ub (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id)
                                                   :seq (up:update-seq ua) :prev-hash (up:chain-hash good)
                                                   :block-height (up:update-block-height ua) :block-hash (up:update-block-hash ua)
                                                   :message (op:encode-operation
                                                             (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx "5cee")) 0 16))))))
                     (up:sign-operator u (nd::node-priv a))
                     u))
               (proof (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) ua ub))
               (replica (lambda (n) (nd:find-record n id)))
               (order (sort (copy-list keys) #'u:bytes<
                            :key (lambda (n) (u:sha256 (u:cat (up:chain-hash good) (nd:node-pubkey n)))))))
          (check "every key's replica ends on the update the operator signed twice"
                 (every (lambda (n) (equalp (lg:ledger-chain-tip (nd:record-ledger (funcall replica n))) (up:chain-hash ua))) keys))
          (check "the proof verifies on a replica"
                 (fr:verify-equivocation proof (reverse (nd:record-history (funcall replica (first keys))))))
          ;; The window: the grounds are kept, the replica not yet stepped back.  The watch's pass
          ;; is started there on a thread of its own, as the daemon's runs, and given time to end.
          (sb-int:encapsulate 'nd::removal-turn 'order-gate
                              (lambda (f node rec removed)
                                (sb-thread:with-mutex (*turn-lock*)
                                  (push (cons node (copy-seq (lg:ledger-chain-tip (nd:record-ledger rec)))) *turn-tips*))
                                (funcall f node rec removed)))
          (sb-int:encapsulate 'nd::step-back 'order-gate
                              (lambda (f node rec proof)
                                (when (and (string= (nd:record-id-hex rec) id) (not (assoc node *raced*)))
                                  (let ((th (sb-thread:make-thread (lambda () (nd::drive-removals node)) :name "watch")))
                                    (push (cons node th) *raced*)
                                    (sb-thread:join-thread th :timeout *watch-wait* :default nil)))
                                (funcall f node rec proof)))
          (unwind-protect
               ;; last in the order first: each key steps back with the watch beside it before the
               ;; key whose turn it is records
               (dolist (n (reverse order))
                 (nd::handle-operator-fraud n proof)
                 (let ((th (cdr (assoc n *raced*)))) (when th (sb-thread:join-thread th :default nil))))
            (sb-int:unencapsulate 'nd::step-back 'order-gate)
            (sb-int:unencapsulate 'nd::removal-turn 'order-gate))
          (check "a watch pass ran beside the step back of a key" (and *raced* t))
          (check "turns were taken" (and *turn-tips* t))
          (check "no turn order is computed from the tip being dropped"
                 (notany (lambda (e) (equalp (cdr e) (up:chain-hash ua))) *turn-tips*))
          (let* ((recs (mapcar replica keys))
                 (rms (mapcar (lambda (r) (nd::record-latest r :quorum-removal)) recs))
                 (rm (find-if-not #'null rms)))
            (check "a removal is recorded" (and rm t))
            (when rm
              (check-equal "for fraud" (op:field (op:update-op rm) :vacate-reason) 1)
              (check-bytes "it extends the last conforming update" (up:update-prev-hash rm) (up:chain-hash good))
              (check-bytes "the key first in the order of that update recorded it"
                           (up:update-operator-id rm) (nd:node-pubkey (first order)))
              ;; (a pass after the removal stood finds its grounds answered, on the removal's own tip)
              (check "every turn order was computed from the last conforming update, until the removal stood"
                     (every (lambda (e) (or (equalp (cdr e) (up:chain-hash good)) (equalp (cdr e) (up:chain-hash rm)))) *turn-tips*))
              (check "and a turn was taken there" (find (up:chain-hash good) *turn-tips* :key #'cdr :test #'equalp))
              (check "every key's replica ends on it"
                     (every (lambda (r u) (and u (equalp (up:chain-hash u) (up:chain-hash rm))
                                               (equalp (lg:ledger-chain-tip (nd:record-ledger r)) (up:chain-hash rm))))
                            recs rms))
              (check-equal "one removal was recorded, by one key"
                           (length (remove-duplicates (remove nil rms) :key #'up:chain-hash :test #'equalp)) 1))))))))

(report)
