;;;; inspect/fork-point-world.lisp: a ledger owing more at its tip than where one member enters, for
;;;; fork-point-test.lisp and arms-exchange-test.lisp.  It reports nothing: a file that does ends the run.
(in-package #:cl-deposits.test)

(defvar *height* 1000)
(setf nd::*drive-dispute-on-enter* nil)

(defun fp-world (tag &key (expiry 100) data-dir)
  "(values members id operator low tip): a ledger owing 2,000 sats at LOW and 8,000 at TIP."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (a (nd:make-node :priv (tk 11111111111111111711) :bus bus :height-fn hf))
         (ms (loop for k in '(22222222222222222722 33333333333333333733 44444444444444444744)
                   collect (nd:make-node :priv (tk k) :bus bus :height-fn hf :data-dir data-dir)))
         (la (nd:open-ledger a :reserves-id tag :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)) (low nil))
    (dolist (m ms)
      (setf (nd::node-pledge-fn m) (lambda (&rest r) (declare (ignore r)) (list :created 900 :value-sats 60000000 :spend :unspent)))
      (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d71")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks expiry)
    (loop for (key sats) in '((5555555555 2000) (6666666666 6000))
          do (setf low (lg:ledger-sequence (nd:record-ledger la)))
             (nd:credit-onchain a la (nd:wallet-open-deposit (nd:make-wallet :priv (tk key) :bus bus) id) (* 1000 sats)
                                :txid (u:sha256 (u:ascii->bytes (princ-to-string key)))))
    (values ms id a low (lg:ledger-sequence (nd:record-ledger la)))))

(defun fp-base (m id) (nd:find-record m id))
(defun fp-fork (m id) (nd:find-fork m id (nd:node-pubkey m)))
(defun fp-would-win (m id)
  "Where M's entry forks from, and what the ledger owes there (sats)."
  (let* ((f (fp-fork m id)) (lvs (nd::dispute-fork-point-of f)))
    (list lvs (floor (lg:total-obligations (nd::ledger-at (fp-base m id) lvs)) 1000))))
(defun fp-arm (m id)
  (let ((f (fp-fork m id)))
    (nd::commit-update m f (nd::new-update m f (list :type :dispute-armed :armed-block *height* :commitment-hash (subseq (u:sha256 (nd:node-pubkey m)) 0 20)
                                                     :target-reserves "t" :replacement-collateral-txid (u:sha256 (nd:node-pubkey m))
                                                     :replacement-collateral-vout 0 :replacement-collateral-amount 60000000)))))
(defun reading-of (m id) (nd::reading-seq (nth-value 1 (nd::dispute-in-force m id))))
(defun fp-enter (m id lvs) (nd::enter-dispute m (fp-base m id) lvs :reason "quorum_expired") (fp-arm m id))
