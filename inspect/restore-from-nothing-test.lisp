;;;; inspect/restore-from-nothing-test.lisp -- a member that entered a dispute and armed, then lost its data dir:
;;;; the new process with the same key must not sign a second DisputeEnter or DisputeArmed beside the first
;;;; (two updates of one key at one sequence are an equivocation anyone proves).
(load (merge-pathnames "inspect/acquire-world.lisp" (uiop:getcwd)))
(in-package #:cl-deposits.test)

(defun rfn-world (name)
  (let* ((w (make-world :name name :bus (bus:make-mock-bus)))
         (nodes (loop for i to 5 collect (w-node w (gen-priv w i)))) (a (first nodes)) (ms (rest nodes)))
    (setf (w-nodes w) nodes *height* 1000)
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (w-fund w (nd:node-pubkey m) *pledge* (lot:key-path-spk (up:x-only (nd:node-pubkey m)))))
    (let ((la (nd:open-ledger a :reserves-id (format nil "genesis:~a" name) :reserves *res* :collateral *col*)))
      (setf (w-id w) (nd:record-id-hex la) (w-la w) la)
      (dolist (m ms) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
      (let* ((r (nd:prepare-quorum a la :expiry-blocks 100)) (txid (w-fund w (hx "aa") (floor (+ *res* *col*) 1000) (rs:reserves-spk r))))
        (nd:begin-quorum a la :funding-txid txid :funding-vout 0 :amount-msats *res* :collateral-msats *col*))
      (dolist (m ms) (w-fund w (u:cat (nd:node-pubkey m) (hx "02")) 60000 (lot:key-path-spk (up:x-only (nd:node-pubkey m)))))
      (setf *height* (+ (lg:ledger-quorum-expiry (nd:record-ledger la)) 4))
      (dolist (m ms) (nd:dispute-expired-quorums m :grace 3))
      (dolist (m ms) (nd:drive-disputes m))
      (mine w 1)
      (values w a ms))))

(defun rfn-acts (node id x)
  "((type seq content-hash-hex) ...) of every DisputeEnter and DisputeArmed by X that NODE's relay holds for ID."
  (sort (loop for type in '(:dispute-enter :dispute-armed)
              append (loop for u in (nd::relay-updates-of-type node id type)
                           when (equalp (up:x-only (up:update-operator-id u)) x)
                             collect (list type (up:update-seq u) (subseq (u:bytes->hex (up:content-hash u)) 0 12))))
        #'< :key #'second))

(defun rfn-gate (label &key relay-keeps)
  (with-gate ((format nil "restore from nothing: ~a" label))
    (multiple-value-bind (w a ms) (rfn-world (format nil "rfn-~a" (scratch-id)))
      (declare (ignorable a))
      (let* ((id (w-id w)) (m1 (first ms)) (o (second ms)) (x (up:x-only (nd:node-pubkey m1)))
             (before (rfn-acts o id x)))
        (format t "~&  before the loss, on the relay: ~a~%" before)
        (check "m1 had entered and armed" (and (find :dispute-enter before :key #'first) (find :dispute-armed before :key #'first)))
        (nd:stop-node m1)
        (unless relay-keeps
          ;; the relay loses m1's fork too: nothing anywhere says what it signed, but the others' replicas
          (let ((bus (w-bus w)))
            (setf (bus::mock-bus-events bus)
                  (remove-if (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                                           (and u (equalp (up:x-only (up:update-operator-id u)) x)
                                                (member (ignore-errors (op:update-type u)) '(:dispute-enter :dispute-armed)))))
                             (bus::mock-bus-events bus)))))
        (let ((fresh (w-node w (gen-priv w 1))))
          (setf (w-nodes w) (substitute fresh m1 (w-nodes w)))
          (nd:open-ledger fresh :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex fresh)))   ; its own ledger, as at its first start
          (handler-case (nd::follow-ledger fresh id) (error (e) (format t "~&  follow: ~a~%" e)))
          (dotimes (i 2)
            (handler-case (nd:dispute-expired-quorums fresh :grace 3) (error (e) (format t "~&  dispute: ~a~%" e)))
            (handler-case (nd:drive-disputes fresh) (error (e) (format t "~&  drive: ~a~%" e)))
            (mine w 1))
          (let* ((after (rfn-acts o id x))
                 (pairs (loop for (e . rest) on after
                              append (loop for f in rest when (and (eq (first e) (first f)) (= (second e) (second f)) (string/= (third e) (third f))) collect (list e f)))))
            (format t "~&  after the new process ran: ~a~%" after)
            (format t "~&  the new process's log: ~{~%    ~a~}~%" (reverse (subseq (nd::node-log fresh) 0 (min 10 (length (nd::node-log fresh))))))
            (format t "~&  another member's log: ~{~%    ~a~}~%" (reverse (subseq (nd::node-log o) 0 (min 6 (length (nd::node-log o))))))
            ;; which arm the others count, and whether anyone can convict m1 of the pair
            (let* ((arms (remove-if-not (lambda (u) (equalp (up:x-only (up:update-operator-id u)) x)) (nd::relay-updates-of-type o id :dispute-armed)))
                   (enters (remove-if-not (lambda (u) (equalp (up:x-only (up:update-operator-id u)) x)) (nd::relay-updates-of-type o id :dispute-enter)))
                   (counted (find x (nd::armers-of o id) :key (lambda (e) (up:x-only (first e))) :test #'equalp))
                   (f (nd::own-fork fresh id)) (own-arm (and f (nd::fork-op f :dispute-armed))))
              (format t "~&  the others count the arm with commitment ~a; the new process's own arm commits ~a: ~a~%"
                      (and counted (subseq (u:bytes->hex (second counted)) 0 12))
                      (and own-arm (subseq (u:bytes->hex (op:field (op:update-op own-arm) :commitment-hash)) 0 12))
                      (if (and counted own-arm (equalp (second counted) (op:field (op:update-op own-arm) :commitment-hash))) "ITS OWN (it can reveal)" "NOT ITS OWN (the preimage is lost)"))
              (format t "~&  the entries (seq last-valid hash height): ~a; the new process's: ~a~%"
                      (mapcar (lambda (u) (list (up:update-seq u) (op:field (op:update-op u) :last-valid-sequence) (subseq (u:bytes->hex (up:content-hash u)) 0 8) (up:update-block-height u))) enters)
                      (let ((e (and f (nd::fork-op f :dispute-enter)))) (and e (subseq (u:bytes->hex (up:content-hash e)) 0 8))))
              (format t "~&  COUNTED-ENTRY of the two, as a set (DEP-03): ~a~%"
                      (let ((c (ignore-errors (nd::counted-entry enters (constantly nil))))) (and c (subseq (u:bytes->hex (up:content-hash c)) 0 8))))
              (format t "~&  the new process holds a preimage: ~a~%" (and f (nd::record-preimage f) t))
              (when (= 2 (length enters))
                (let ((proof (fr:make-equivocation-proof (up:update-operator-id (first enters)) (u:hex->bytes id) (first enters) (second enters))))
                  (format t "~&  an Equivocation proof of the two DisputeEnters, judged by another member: ~s~%"
                          (multiple-value-list (nd::verify-proof-here o proof :history (reverse (nd:record-history (nd:find-record o id))))))))
              (when (= 2 (length arms))
                (let ((proof (fr:make-equivocation-proof (up:update-operator-id (first arms)) (u:hex->bytes id) (first arms) (second arms))))
                  (format t "~&  an Equivocation proof of the two DisputeArmeds: ~s~%"
                          (multiple-value-list (nd::verify-proof-here o proof :history (reverse (nd:record-history (nd:find-record o id)))))))))
            (check "no two different updates of m1's at one sequence (an equivocation)" (null pairs))
            (check "m1 is one armer to another member"
                   (= 1 (count x (nd::armers-of o id) :key (lambda (e) (up:x-only (first e))) :test #'equalp)))
            (check "one arm of m1's in all" (= 1 (count x (nd::%all-arms o id) :key (lambda (e) (up:x-only (first e))) :test #'equalp)))
            (when relay-keeps
              (check "the new process holds the fork it signed before, entry and arm"
                     (let ((f (nd::own-fork fresh id))) (and f (nd::fork-op f :dispute-enter) (nd::fork-op f :dispute-armed) t)))
              (check "with the preimage of its arm (it can reveal)"
                     (let* ((f (nd::own-fork fresh id)) (arm (and f (nd::fork-op f :dispute-armed))))
                       (and arm (nd::record-preimage f)
                            (equalp (lot:commitment-of (nd::record-preimage f)) (op:field (op:update-op arm) :commitment-hash)))))
              (check "and signed nothing new" (equal before after)))))))))

(dotimes (i 2) (rfn-gate "the relay still holds what it signed" :relay-keeps t))
(rfn-gate "the relay lost it too" :relay-keeps nil)
(report)
