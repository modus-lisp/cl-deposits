;;;; inspect/dispute-on-fault-test.lisp — a cosigned update the rules reject is disputed by an honest
;;;; member whichever way it reaches it: live, by a catch-up after it missed it, once a gap before it
;;;; closes, and after a restart between refusing it and disputing it (deposits-rust found the first
;;;; three missed there, 2026-12-22: the dispute was armed only where handle_ledger_update read the
;;;; ledger after the actor had been handed the update).

(in-package #:cl-deposits.test)

(defvar *dof-run* (scratch-id))
(defun dof-dir (tag) (format nil "/tmp/cl-deposits-dof-~a/~a/" *dof-run* tag))

(defun dof-boot (priv bus hf tag)
  (let ((n (nd:make-node :priv (tk priv) :bus bus :height-fn hf :data-dir (dof-dir tag))))
    (nd:load-data-dir n)
    n))

(defun dof-wait (f &optional (seconds 20))
  (loop repeat (* 10 seconds) until (funcall f) do (sleep 0.1))
  (funcall f))

(defvar *dof-height* 1000)

(defun dof-world (tag)
  "Operator A, colluders B and C, honest D (a node with a data dir, so it can be restarted): a ledger
   with a deposit of 100000 and a function that commits the theft, B and C cosigning blind."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *dof-height*))
         (a (nd:make-node :priv (tk 31111111111111111901) :bus bus :height-fn hf))
         (b (nd:make-node :priv (tk 32222222222222222902) :bus bus :height-fn hf))
         (c (nd:make-node :priv (tk 33333333333333333903) :bus bus :height-fn hf))
         (d (dof-boot 34444444444444444904 bus hf tag))
         (la (nd:open-ledger a :reserves-id (format nil "genesis:dof-~a" tag) :reserves 15600000 :collateral 23400000))
         (id (nd:record-id-hex la)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a-~a" tag (nd:node-pubkey-hex m))))
    (dolist (m (list b c d)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "ba7c")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000)
    (let* ((w (nd:make-wallet :priv (tk 35555555555555555905) :bus bus)) (dep (nd:wallet-open-deposit w id))
           (pre (u:sha256 (hx "5ec2e9"))))
      (nd:credit-onchain a la dep 100000 :txid (u:sha256 (hx "ba7c01")))
      (setf (getf (nd::node-adversary a) :sign-invalid) t)
      (list :bus bus :hf hf :a a :b b :c c :d d :la la :id id :dep dep
            :credit (lambda (n) (nd:credit-onchain a la dep 1000 :txid (u:sha256 (u:octets n))))
            :blind-credit (lambda (n)
                            (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) t))
                            (prog1 (handler-case (nd:credit-onchain a la dep 1000 :txid (u:sha256 (u:octets n))) (error (e) (format t "~&   blind credit: ~a~%" e) nil))
                              (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) nil))))
            :theft (lambda ()
                     (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) t))
                     (prog1 (nd:append-operation a la (%batch (list :type :invoice-lock :deposit-id dep :amount 60000 :payment-id (u:sha256 pre)
                                                                    :sequence-number 0 :nonce 2 :expiry 1144 :witness '())
                                                              (list :type :invoice-fulfill :deposit-id dep :amount 60000 :payment-id (u:sha256 pre)
                                                                    :sequence-number 0 :witness '() :preimage pre)))
                       (dolist (m (list b c)) (setf (getf (nd::node-adversary m) :cosign-blind) nil))))))))

(defun %batch (&rest ops) (list :type :batch :ops ops))

(defun dof-disputed (node id)
  (let ((fork (nd:find-fork node id (nd:node-pubkey node))))
    (and fork (equal (op:field (nth-value 1 (nd::fork-op fork :dispute-enter)) :reason) "non_conforming_update"))))

(with-gate ("dispute on fault: live")
  (let* ((w (dof-world "live")) (id (getf w :id)) (d (getf w :d)))
    (check "the colluding majority committed the theft" (funcall (getf w :theft)))
    (check "the honest member disputes it" (dof-wait (lambda () (dof-disputed d id))))
    (nd:stop-node d)))

(with-gate ("dispute on fault: by a catch-up, after missing it")
  (let* ((w (dof-world "catch-up")) (id (getf w :id)) (d (getf w :d)))
    (nd:stop-node d)
    (check "the theft is committed while D is away" (funcall (getf w :theft)))
    (let ((d2 (dof-boot 34444444444444444904 (getf w :bus) (getf w :hf) "catch-up")))
      (nd::catch-up-all d2)
      (check "D, back, disputes it" (dof-wait (lambda () (dof-disputed d2 id))))
      (nd:stop-node d2))))

(with-gate ("dispute on fault: once a gap before it closes")
  (let* ((w (dof-world "gap")) (id (getf w :id)) (d (getf w :d)))
    (nd:stop-node d)
    (funcall (getf w :credit) 1)
    (let ((d2 (dof-boot 34444444444444444904 (getf w :bus) (getf w :hf) "gap")))
      (check "D is behind" (< (lg:ledger-sequence (nd:record-ledger (nd:find-record d2 id)))
                              (lg:ledger-sequence (nd:record-ledger (getf w :la)))))
      (check "the theft is committed with D one behind" (funcall (getf w :theft)))
      (check "D disputes it" (dof-wait (lambda () (dof-disputed d2 id))))
      (nd:stop-node d2))))

(with-gate ("dispute on fault: after a restart between refusing it and disputing it")
  (let* ((w (dof-world "restart")) (id (getf w :id)) (d (getf w :d)))
    ;; :ignore-fraud refuses the update and takes no dispute action: as if D stopped right after
    (setf (getf (nd::node-adversary d) :ignore-fraud) t)
    (check "the theft is committed" (funcall (getf w :theft)))
    (sleep 1)
    (check "D refused it" (< (lg:ledger-sequence (nd:record-ledger (nd:find-record d id)))
                             (lg:ledger-sequence (nd:record-ledger (getf w :la)))))
    (check "and did not dispute" (not (dof-disputed d id)))
    (nd:stop-node d)
    (let ((d2 (dof-boot 34444444444444444904 (getf w :bus) (getf w :hf) "restart")))
      (nd::catch-up-all d2)
      (check "D, restarted, disputes it" (dof-wait (lambda () (dof-disputed d2 id))))
      (nd:stop-node d2))))

(with-gate ("dispute on fault: a header below its predecessor's")
  ;; DEP-02 §Block height and hash: as provable as a rule the operation breaks (deposits-rust only
  ;; noted it until 2026-12-22).
  (let* ((w (dof-world "header")) (id (getf w :id)) (d (getf w :d)) (la (getf w :la)))
    (funcall (getf w :credit) 7)
    (let ((top (lg:ledger-sequence (nd:record-ledger la))))
      ;; the operator's drafts dated below its tip, as a buggy or hostile one signs them
      (sb-int:encapsulate 'nd::new-update 'dof-low
                          (lambda (f node rec op &rest k)
                            (let ((u (apply f node rec op k)))
                              (when (eq node (getf w :a))
                                (setf (up:update-block-height u) 997
                                      (up:update-block-hash u) (nd::block-hash-at node 997 nil)))
                              u)))
      (unwind-protect (funcall (getf w :blind-credit) 8)
        (sb-int:unencapsulate 'nd::new-update 'dof-low))
      (check "the colluding majority committed an update signed below its predecessor's height"
             (and (> (lg:ledger-sequence (nd:record-ledger la)) top)
                  (< (up:update-block-height (nd::record-update-at la (lg:ledger-sequence (nd:record-ledger la)))) 1000)))
      (check "the honest member disputes it" (dof-wait (lambda () (dof-disputed d id))))
      (nd:stop-node d))))

(report)
