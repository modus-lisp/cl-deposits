;;;; inspect/sign-window-test.lisp: DEP-03 §Signing, a voter signs a confiscation only after the arm window
;;;; closes, as it counts it.  Its builder waits for that in its own drive; a hostile one does not (found by
;;;; review 2026-12-22 on merge9: two honest members that had entered and not yet armed signed, five blocks
;;;; early, a lottery of the accomplice alone).
(in-package #:cl-deposits.test)
(setf nd::*drive-dispute-on-enter* nil)

(defun sw-world (name &key fund-all)
  "Three members of A's ledger, of which only the first (the accomplice) holds a coin to pledge (all of
   them, with FUND-ALL)."
  (let* ((w (make-world :name name :bus (bus:make-mock-bus)))
         (nodes (loop for i to 3 collect (w-node w (gen-priv w i)))) (a (first nodes)) (ms (rest nodes)))
    (setf (w-nodes w) nodes *height* 1000)
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (dolist (m (if fund-all ms (list (first ms))))
      (w-fund w (u:cat (nd:node-pubkey m) (hx "02")) 60000 (lot:key-path-spk (up:x-only (nd:node-pubkey m)))))
    (let ((la (nd:open-ledger a :reserves-id (format nil "genesis:~a" name) :reserves *res* :collateral *col*)))
      (setf (w-id w) (nd:record-id-hex la) (w-la w) la)
      (dolist (m ms) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 1000))
      (let* ((r (nd:prepare-quorum a la :expiry-blocks 1000)) (txid (w-fund w (hx "aa") (floor (+ *res* *col*) 1000) (rs:reserves-spk r))))
        (nd:begin-quorum a la :funding-txid txid :funding-vout 0 :amount-msats *res* :collateral-msats *col*))
      (setf (w-wallet w) (nd:make-wallet :priv (tk (gen-priv w 99)) :bus (w-bus w)) (w-dep w) (nd:wallet-open-deposit (w-wallet w) (w-id w)))
      (nd:credit-onchain a la (w-dep w) *credit* :txid (u:sha256 (hx "c0"))) (mine w 1)
      (values w a ms))))

(defun sw-drive (ms) (dolist (m ms) (ignore-errors (nd:drive-disputes m))))

(defun sw-propose (w acc hon)
  "The accomplice proposes now, whatever its own drive would wait for: (values tx why)."
  (dolist (m hon) (setf (nd::node-log m) '()))
  (handler-case (values (nd:confiscate acc (w-id w)) nil)
    (error (e) (values nil (princ-to-string e)))))

(defun sw-said (m) (or (last-log m "signed confiscation") (last-log m "refused confiscation") "nothing"))

(with-gate ("sign-after-window: entered members that have not armed sign no confiscation before the window closes")
  (multiple-value-bind (w a ms) (sw-world (format nil "sw-early-~a" *acq-run*))
    (let ((acc (first ms)) (hon (rest ms)) (id (w-id w)))
      (nd:equivocate a (base a w))
      (sw-drive ms) (mine w 1)
      (let ((closes (nd:dispute-arm-closes acc (nd:find-record acc id))))
        (check "the accomplice armed, the others entered only"
               (and (nd::fork-op (nd:find-fork acc id (nd:node-pubkey acc)) :dispute-armed)
                    (every (lambda (m) (let ((f (nd:find-fork m id (nd:node-pubkey m))))
                                         (and f (nd::fork-op f :dispute-enter) (not (nd::fork-op f :dispute-armed)))))
                           hon)))
        (setf *height* (- closes 5))
        (multiple-value-bind (tx why) (sw-propose w acc hon)
          (check "five blocks early, nothing is confiscated" (null tx) (format nil "confiscated: ~a" (and tx (nd::txid-hex (btx:tx-txid tx)))))
          (dolist (m hon)
            (check (format nil "and an honest member says why: ~a" (subseq (sw-said m) 0 (min 120 (length (sw-said m)))))
                   (search "arm window closes" (sw-said m)) (sw-said m)))
          (format t "~&    (the proposer: ~a)~%" why))
        (setf *height* (- closes 3))
        (check "three blocks early, still nothing" (null (sw-propose w acc hon)))
        (setf *height* closes)
        (check "once it has closed, the honest members sign (they hold no pledge: the accomplice wins fairly)"
               (sw-propose w acc hon) (mapcar #'sw-said hon))))))

(with-gate ("sign-after-window: a backdated entry closes no window before the voter's own entry has had its own")
  (multiple-value-bind (w a ms) (sw-world (format nil "sw-back-~a" *acq-run*))
    (let ((acc (first ms)) (hon (rest ms)) (id (w-id w)))
      ;; the accomplice's entry and arm are dated five blocks back (a signer chooses its entry's date,
      ;; down to its fork point); the honest members' at the tip
      (let ((back (- *height* 5)) (fn (nd::node-height-fn acc)))
        (setf *height* (+ *height* 5) (nd::node-height-fn acc) (lambda () back))
        (unwind-protect (progn (nd:equivocate a (base a w)) (sw-drive ms))
          (setf (nd::node-height-fn acc) fn)))
      (dolist (m ms)
        (let ((f (nd:find-fork m id (nd:node-pubkey m))))
          (format t "~&    (member entered at ~a)~%" (and f (nd::dispute-enter-of m id f) (up:update-block-height (nd::dispute-enter-of m id f))))))
      (let* ((closes (nd:dispute-arm-closes (first hon) (nd:find-record (first hon) id)))
             (own (+ (up:update-block-height (nd::dispute-enter-of (first hon) id (nd:find-fork (first hon) id (nd:node-pubkey (first hon)))))
                     (nd::arm-window-of (lg:ledger-quorum-members (nd::record-ledger (base (first hon) w)))))))
        (check (format nil "the entries we hold close the window at ~a, our own entry's at ~a" closes own) (< (+ closes 2) own))
        (setf *height* (max *height* (+ closes 3)))
        (check "past the backdated close, before our own: nothing is confiscated" (null (sw-propose w acc hon)) (mapcar #'sw-said hon))
        (check "and an honest member says why" (search "arm window closes" (sw-said (first hon))) (sw-said (first hon)))
        (setf *height* own)
        (check "after our own window, it is" (sw-propose w acc hon) (mapcar #'sw-said hon))))))

(with-gate ("sign-after-window: an honest proposer waits for the window as its voters count it, from its own entry")
  ;; Its voters refuse before their own entry's window has passed; a proposer that counted only from the
  ;; entries (a backdated one among them) proposed early and was refused (deposits-rust's waited two
  ;; minutes to ask again: three acquisition tests, batch 4, 2026-12-22).
  (multiple-value-bind (w a ms) (sw-world (format nil "sw-prop-~a" *acq-run*) :fund-all t)
    (let* ((acc (first ms)) (hon (rest ms)) (p (first hon)) (id (w-id w)))
      (let ((back (- *height* 5)) (fn (nd::node-height-fn acc)))
        (setf *height* (+ *height* 5) (nd::node-height-fn acc) (lambda () back))
        (unwind-protect (progn (nd:equivocate a (base a w)) (sw-drive ms))
          (setf (nd::node-height-fn acc) fn)))
      (mine w 1) (sw-drive hon)
      (let* ((closes (nd:dispute-arm-closes p (nd:find-record p id)))
             (own (+ (up:update-block-height (nd::dispute-enter-of p id (nd:find-fork p id (nd:node-pubkey p))))
                     (nd::arm-window-of (lg:ledger-quorum-members (nd::record-ledger (base p w)))))))
        (check "every member armed" (every (lambda (m) (nd::fork-op (nd:find-fork m id (nd:node-pubkey m)) :dispute-armed)) ms))
        (check (format nil "the entries close the window at ~a, the proposer's own entry at ~a" closes own)
               (>= (- own 3) (+ closes nd::*proposer-grace-blocks*)))
        (dolist (before '(3 1))
          (setf *height* (- own before) (nd::node-log p) '())
          (clrhash (nd::node-dispute-notes p))
          (ignore-errors (nd:drive-disputes p))
          (check (format nil "~a block~:p before its own window closes, it does not propose" before before)
                 (not (last-log p "proposed confiscation")) (last-log p "dispute")))
        ;; (a proposer not first among the armers leaves the first the grace blocks to go first)
        (setf *height* (+ own nd::*proposer-grace-blocks*) (nd::node-log p) '())
        (clrhash (nd::node-dispute-notes p))
        (ignore-errors (nd:drive-disputes p))
        (check "past the close (and the first armer's grace) it proposes, and its voters sign"
               (and (last-log p "proposed confiscation") (some (lambda (m) (last-log m "signed confiscation")) (remove p ms)))
               (list (last-log p "dispute") (mapcar #'sw-said (remove p ms))))))))
