;;;; inspect/custody-read-world.lisp — the ledger of the custody-read gate and of custody_read.json: a one-vault
;;;; ledger that changed hands (DEP-23), opened, its operator removed, a key of the vault seated, the vault
;;;; rotated to a quorum without it, a lock pending and payments since.  Loaded after harness.lisp.

(load (merge-pathnames "first-rotation-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(in-package #:cl-deposits.test)
(load (merge-pathnames "custody-agrees.lisp" (or *load-truename* *default-pathname-defaults*)))

(defun cr-members (l) (sort (mapcar (lambda (m) (u:bytes->hex (lg:member-pubkey m))) (lg:ledger-quorum-members l)) #'string<))

(defun cr-world ()
  "A ledger whose operator was removed, with the key that took its seat, the quorum it rotated the vault to, a
   lock pending and payments since.  The first-rotation world's plist, and :WINNER, :HASH, :D2, :TRANSFER."
  (let* ((w (fr-world 7900000 "custody-read")) (id (getf w :id)) (keys (getf w :keys)) (d (getf w :deciding)))
    (setf *height* (+ d 3))
    (dolist (n keys) (nd::drive-seats n))
    (let* ((winner (find (lg:ledger-operator-key (nd:record-ledger (nd:find-record (first keys) id))) keys :key #'nd:node-pubkey :test #'equalp))
           (wrec (nd:find-record winner id)) (l (nd:record-ledger wrec))
           (by-key (lambda (m) (find (lg:member-pubkey m) keys :key #'nd:node-pubkey :test #'equalp)))
           (splice (u:sha256 (hx "c5911ce0"))) (splice-spk (nd::p2tr-spk (up:x-only (nd:node-pubkey winner)) (u:octets))))
      (loop for (n . role) in (append (mapcar (lambda (n) (cons n 0)) (append (remove winner (mapcar by-key (lg:ledger-quorum-members l))) (list (first (getf w :fresh)))))
                                      (mapcar (lambda (n) (cons n 1)) (mapcar by-key (lg:ledger-quorum-standbys l))))
            do (nd:add-member winner wrec (nd:node-pubkey n) :member-ledger-id (nd::node-member-ledger-hex n) :ruleset "one-vault-v10"
                                                             :role role :succession-max 100000000000))
      (funcall (getf w :fund) splice 0 20000 splice-spk)
      (cl-deposits.daemon:handle-command winner (list :first-rotation :ledger id :collateral-sats 8000 :splice (format nil "~a:0" (u:bytes->hex (reverse splice)))))
      (incf *height* (1+ ov:+key-notice-blocks+))
      (nd::drive-first-rotations winner)
      (let ((begun (nd::record-latest wrec :quorum-begin)))
        (unless (equalp (up:update-operator-id begun) (nd:node-pubkey winner)) (error "the winner did not rotate"))
        (funcall (getf w :confirm) (first (fr:rotation-rungs (op:update-op begun))) (1+ *height*))
        (incf *height* 2))
      (let* ((bus (getf w :bus)) (w1 (nd:make-wallet :priv (tk (+ 7900000 55555555555555559977)) :bus bus)) (w2 (nd:make-wallet :priv (tk 5151515151515152) :bus bus))
             (d1 (getf w :d1)) (d2 (nd:wallet-open-deposit w2 id)) (hash (u:sha256 (hx "5ec7e7")))
             (transfer (nd:wallet-lock-to w1 id d1 d2 1000 hash :height *height*)))
        (dotimes (i 12) (nd:credit-onchain winner wrec d2 1000 :txid (u:sha256 (u:int->be (+ 500 i) 4))))
        (list* :winner winner :hash hash :d2 d2 :transfer transfer w)))))

(defvar *cr-w* (let ((*height* 5000)) (cr-world)))
(defvar *cr-id* (getf *cr-w* :id))
(defvar *cr-all* (sort (relay-updates (getf *cr-w* :bus) *cr-id*) #'< :key #'up:update-seq))
(defvar *cr-whole* (multiple-value-list (nd:verified-ledger *cr-all* *cr-id*)))
(defun cr-kind (u) (nd::%update-kind u))
(defun cr-by-winner-p (u) (equalp (up:update-operator-id u) (nd:node-pubkey (getf *cr-w* :winner))))


(defun cr-rotation () (find-if (lambda (u) (and (eql (cr-kind u) 12) (cr-by-winner-p u))) *cr-all*))
(defun cr-custody-p (u) (and (member (cr-kind u) nd::+custody-read-ops+) t))

(defun cr-subsets ()
  "What a relay may show of the ledger: ((name updates asked) ...), the cases of custody_read.json."
  (let* ((rotation (cr-rotation)) (removal (find 120 *cr-all* :key #'cr-kind)) (seat (find 121 *cr-all* :key #'cr-kind))
         (below (1- (up:update-seq removal)))
         (custody (remove-if-not #'cr-custody-p *cr-all*))
         (newest (last (remove-if-not #'cr-by-winner-p *cr-all*) 8)))
    (flet ((without (f) (remove-if f *cr-all*)) (upto (u) (remove-if (lambda (x) (> (up:update-seq x) (up:update-seq u))) *cr-all*)))
      (list (list "every update" *cr-all* '())
            (list "its custody updates, the operator's newest, and the update its removal extends"
                  (remove-duplicates (append custody newest (list (find below *cr-all* :key #'up:update-seq))) :test #'eq) '())
            (list "its custody updates and the operator's newest: the update its removal extends is wanted"
                  (remove-duplicates (append custody newest) :test #'eq) '())
            (list "the same, asked for and not shown: the removal is left out, and the seated key's quorum stands on nothing"
                  (remove-duplicates (append custody newest) :test #'eq) (list below))
            (list "up to its QuorumRemoval: vacant" (upto removal) '())
            (list "up to its OperatorSeat: a key seated, the vault not yet rotated" (upto seat) '())
            (list "without the seated key's rotation" (without (lambda (u) (eq u rotation))) '())
            (list "without its OperatorSeat" (without (lambda (u) (eql (cr-kind u) 121))) '())
            (list "without its QuorumRemoval" (without (lambda (u) (eql (cr-kind u) 120))) '())
            (list "without its first QuorumBegin" (without (lambda (u) (and (eql (cr-kind u) 12) (not (cr-by-winner-p u))))) '())
            (list "without its LedgerOpen" (without (lambda (u) (eql (cr-kind u) 1))) '())))))

(defun cr-result (updates asked)
  "What the custody reading of UPDATES gives, as custody_read.json writes it: an alist."
  (multiple-value-bind (read why wants) (nd::custody-of-ledger updates *cr-id* :asked asked)
    (declare (ignore why))
    (flet ((keys (ms) (sort (mapcar (lambda (m) (u:bytes->hex (lg:member-pubkey m))) ms) #'string<)))
      (cond (wants (list (cons "wants" wants)))
            ((null read) (list (cons "unread" t)))
            (t (let ((l (nd::cr-ledger read)))
                 (list (cons "operator" (and (lg:ledger-operator-key l) (u:bytes->hex (lg:ledger-operator-key l))))
                       (cons "members" (keys (lg:ledger-quorum-members l))) (cons "standbys" (keys (lg:ledger-quorum-standbys l)))
                       (cons "expiry" (lg:ledger-quorum-expiry l)) (cons "sequence" (lg:ledger-sequence l))
                       (cons "vacant" (if (lg:ledger-vacant l) t :false)) (cons "seated" (if (lg:ledger-seated l) t :false))
                       (cons "lock" (string-downcase (substitute #\Space #\- (symbol-name (nth-value 0 (nd::custody-lock read updates (getf *cr-w* :transfer))))))))))))))
