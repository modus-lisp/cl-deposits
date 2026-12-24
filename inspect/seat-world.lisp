;;;; inspect/seat-world.lisp -- worlds for the seat-consent runs and vectors (decisions 59, 60, 62).
(load (merge-pathnames "inspect/acquire-world.lisp" (uiop:getcwd)))
(in-package #:cl-deposits.test)
(defun zero64 () (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0))
(defun flip (k) (let ((c (copy-seq k))) (setf (aref c 0) (logxor 1 (aref c 0))) c))
(defun h8 (k) (subseq (u:bytes->hex k) 0 10))
(defun try (what thunk) (handler-case (let ((v (funcall thunk))) (format t "~&  ~a: ok~%" what) v) (error (e) (format t "~&  ~a: REFUSED ~a~%" what e) nil)))

(defun forged-blob (m a la)
  "A member-response blob the member never signed (it is carried with a zero signature)."
  (nd::member-response-blob m (nd:node-pubkey a) (nd:record-id-hex la) nil 2000 (w:json-object) (nd::node-member-ledger-hex m)))
(defun base-world (name &key (members 3))
  (let* ((w (make-world :name name :bus (bus:make-mock-bus)))
         (nodes (loop for i to members collect (w-node w (gen-priv w i)))) (a (first nodes)) (ms (rest nodes)))
    (setf (w-nodes w) nodes *height* 1000)
    (dolist (m ms) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (w-fund w (nd:node-pubkey m) *pledge* (lot:key-path-spk (up:x-only (nd:node-pubkey m)))))
    (let ((la (nd:open-ledger a :reserves-id (format nil "genesis:~a" name) :reserves *res* :collateral *col*)))
      (setf (w-id w) (nd:record-id-hex la) (w-la w) la)
      (dolist (m ms) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 1000))
      (values w a ms la))))

(defun begin (w a la)
  (let* ((r (nd:prepare-quorum a la :expiry-blocks 1000)) (txid (w-fund w (hx "aa") (floor (+ *res* *col*) 1000) (rs:reserves-spk r))))
    (format t "~&  vault: members ~a voters ~a; tiers ~{~a~^, ~}~%" (mapcar #'h8 (rs::reserves-members r)) (length (rs::reserves-voters r))
            (mapcar (lambda (tr) (format nil "~a of ~a keys" (rs::tier-threshold tr) (length (rs::tier-keys tr)))) (rs::reserves-tiers r)))
    (format t "~&  vault tier-0 keys, distinct by x: ~a of ~a~%"
            (length (remove-duplicates (mapcar (lambda (k) (if (= (length k) 33) (subseq k 1) k)) (rs::tier-keys (first (rs::reserves-tiers r)))) :test #'equalp))
            (length (rs::tier-keys (first (rs::reserves-tiers r)))))
    (try "QuorumBegin" (lambda () (nd:begin-quorum a la :funding-txid txid :funding-vout 0 :amount-msats *res* :collateral-msats *col*)))))

(defun show-qb (la ms)
  (let* ((l (nd:record-ledger la)) (qb (nd::record-latest la :quorum-begin)))
    (format t "~&  active quorum ~a keys (distinct x ~a): ~a~%" (length (lg:ledger-quorum-members l))
            (length (remove-duplicates (mapcar (lambda (m) (subseq (lg:member-pubkey m) 1)) (lg:ledger-quorum-members l)) :test #'equalp))
            (mapcar (lambda (m) (h8 (lg:member-pubkey m))) (lg:ledger-quorum-members l)))
    (when qb (format t "~&  QuorumBegin seq ~a cosigned by ~a~%" (up:update-seq qb) (mapcar (lambda (c) (h8 (up:cosig-pubkey c))) (up:update-cosignatures qb))))
    (dolist (m ms)
      (let ((r (ignore-errors (nd:find-record m (nd:record-id-hex la)))))
        (format t "~&  member ~a holds the ledger: ~a~@[ at seq ~a~]~%" (h8 (nd:node-pubkey m)) (and r t) (and r (up:update-seq (first (nd:record-history r)))))))))


(defun lapse (w la ms)
  "The quorum lapses; every member node is driven to dispute and arm; what each did, and the armers."
  (setf *height* (+ (lg:ledger-quorum-expiry (nd:record-ledger la)) 4))
  (dolist (m ms) (w-fund w (u:cat (nd:node-pubkey m) (hx "02")) 60000 (lot:key-path-spk (up:x-only (nd:node-pubkey m)))))
  (dolist (m ms) (ignore-errors (nd:dispute-expired-quorums m :grace 3)))
  (dolist (m ms) (ignore-errors (nd:drive-disputes m)))
  (mine w 1)
  (dolist (m ms)
    (let ((f (ignore-errors (nd:find-fork m (w-id w) (nd:node-pubkey m)))))
      (format t "~&  member ~a: fork ~a, entered ~a, armed ~a~%" (h8 (nd:node-pubkey m)) (and f t)
              (and f (nd::fork-op f :dispute-enter) t) (and f (nd::fork-op f :dispute-armed) t))))
  (let ((m (first ms)))
    (format t "~&  armers seen by ~a: ~a~%" (h8 (nd:node-pubkey m)) (mapcar (lambda (a) (h8 (first a))) (ignore-errors (nd::armers-of m (w-id w)))))))

(defun sock-winner-world (name)
  "An acquired world whose winner, for itself alone, seats its own key in the other parity and two strangers
   whose keys it holds (zero consents, blobs nobody signed), signs their cosignatures itself, and otherwise
   runs the honest rotation.  (values world winner strangers seats)."
  (let* ((w (acquired-world name)) (win (winner w)) (id (w-id w))
         (socks (loop for i from 40 below 42 collect (let ((n (w-node w (gen-priv w i)))) (nd:open-ledger n :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex n))) n)))
         (seats (cons (flip (nd:node-pubkey win)) (mapcar #'nd:node-pubkey socks)))
         (held (cons (cons (flip (nd:node-pubkey win)) win) (mapcar (lambda (n) (cons (nd:node-pubkey n) n)) socks))))
    (setf (w-nodes w) (append (w-nodes w) socks))
    (sb-int:encapsulate 'nd::stage-quorum 'sock
      (lambda (f node rec margin sats)
        (if (not (eq node win)) (funcall f node rec margin sats)
            (progn
              (dolist (k seats)
                (unless (member k (lg:ledger-next-quorum-members (nd:record-ledger rec)) :key #'lg:member-pubkey :test #'equalp)
                  (nd:append-operation node rec (list :type :quorum-add-member :quorum-member k :quorum-member-signature (zero64)
                                                      :member-ledger-id (nd:record-id-hex rec) :membership-until (+ *height* 5000)
                                                      :member-response (nd::member-response-blob win (nd:node-pubkey win) id nil (+ *height* 5000) (w:json-object) (nd:record-id-hex rec))
                                                      :member-signature (zero64)))))
              (nd::unstage-except node rec seats)
              seats))))
    (sb-int:encapsulate 'nd::solicit-cosignatures 'sock
      (lambda (f node rec update signers required &rest kw)
        (when (eq node win)
          (dolist (h held)
            (when (and (member (car h) signers :key #'lg:member-pubkey :test #'equalp)
                       (not (member (car h) (up:update-cosignatures update) :key #'up:cosig-pubkey :test #'equalp)))
              (let ((mlh (u:sha256 (u:cat (car h) (hx "77")))))
                (push (up:make-cosignature :pubkey (car h) :member-ledger-hash mlh
                                           :signature (secp256k1-fast.schnorr:schnorr-sign (nd::node-priv (cdr h)) (up:cosign-digest update mlh) (make-array 32 :element-type '(unsigned-byte 8) :initial-element 7)))
                      (up:update-cosignatures update))))))
        (apply f node rec update signers required kw)))
    (unwind-protect (drive-all w 12)
      (sb-int:unencapsulate 'nd::stage-quorum 'sock) (sb-int:unencapsulate 'nd::solicit-cosignatures 'sock))
    (values w win socks seats)))

(defun seated-world (name kind)
  "A first QuorumBegin over four honest members and one more seat taken without consent (zero consent, a blob
   nobody signed): KIND :twin, the first member's key in its other parity; :stranger, a node never asked.
   (values world operator members record)."
  (multiple-value-bind (w a ms la) (base-world name :members 4)
    (let* ((m1 (first ms))
           (s (and (eq kind :stranger) (let ((n (w-node w (gen-priv w 9)))) (nd:open-ledger n :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex n))) n)))
           (key (if s (nd:node-pubkey s) (flip (nd:node-pubkey m1)))) (who (or s m1)))
      (nd:append-operation a la (list :type :quorum-add-member :quorum-member key :quorum-member-signature (zero64)
                                      :member-ledger-id (nd::node-member-ledger-hex who) :membership-until 2000
                                      :member-response (forged-blob who a la) :member-signature (zero64)))
      (let* ((r (nd:prepare-quorum a la :expiry-blocks 1000)) (txid (w-fund w (hx "aa") (floor (+ *res* *col*) 1000) (rs:reserves-spk r))))
        (nd:begin-quorum a la :funding-txid txid :funding-vout 0 :amount-msats *res* :collateral-msats *col*))
      (values w a ms la))))
