;;;; inspect/self-by-x-test.lisp -- a node knows itself, and its seat, by the x-coordinate of its key
;;;; (DEP-02 "Keys are compared by x").  An operator may write a member's key into a QuorumAddMember in the
;;;; parity that member's node does not use; the vault's scripts are x-only, so the member's key IS in the
;;;; vault, and its node must act as the member it is.  Run as it is (every node's key 02) and with
;;;; CLD_TEST_ODD_Y=1 (nodes keep 03 keys; the seat is then the 02 form of a 03 node, or the reverse).
(load (merge-pathnames "inspect/offer-world.lisp" (uiop:getcwd)))
(in-package #:cl-deposits.test)
(defun sx-zero64 () (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0))
(defun sx-flip (k) (let ((c (copy-seq k))) (setf (aref c 0) (logxor 1 (aref c 0))) c))
(defun sx-call (name &rest args)
  "ND's function NAME on ARGS; NIL where this tree has none (the tests then fail, as they should)."
  (let ((f (find-symbol name '#:cl-deposits.node))) (and f (fboundp f) (ignore-errors (apply f args)))))
(defun sx-h8 (k) (subseq (u:bytes->hex k) 0 10))

(defun sx-index (w parity &optional (from 1))
  "The first key index from FROM whose node key in W starts with PARITY (2 or 3); FROM when PARITY is NIL."
  (if parity
      (loop for i from from when (= parity (aref (up:compressed-pubkey (tk (w:even-y-privkey (tk (gen-priv w i))))) 0)) return i)
      from))

(defun flipped-seat-world (name &key (honest 4) parity dirs)
  "Node 0's ledger with HONEST members seated as they name themselves and one more, M1, seated only in the
   other parity of its key (a QuorumAddMember the operator wrote itself).  M1 keeps a data dir.
   (values world operator m1 others record)."
  (let* ((w (make-world :name name :bus (bus:make-mock-bus)))
         (i1 (sx-index w parity))
         (a (w-node w (gen-priv w 0) :dir dirs)) (m1 (w-node w (gen-priv w i1) :dir t))
         (others (loop for i from (1+ i1) below (+ 1 i1 honest) collect (w-node w (gen-priv w i) :dir dirs))))
    (setf (w-nodes w) (list* a m1 others) *height* 1000)
    (dolist (m (cons m1 others))
      (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m))))
    (let ((la (nd:open-ledger a :reserves-id (format nil "genesis:~a" name) :reserves *res* :collateral *col*)))
      (setf (w-id w) (nd:record-id-hex la) (w-la w) la)
      (dolist (m others) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
      (nd:append-operation a la (list :type :quorum-add-member :quorum-member (sx-flip (nd:node-pubkey m1)) :quorum-member-signature (sx-zero64)
                                      :member-ledger-id (nd::node-member-ledger-hex m1) :membership-until 1100
                                      :member-response (nd::member-response-blob m1 (nd:node-pubkey a) (nd:record-id-hex la) nil 1100 (w:json-object) (nd::node-member-ledger-hex m1))
                                      :member-signature (sx-zero64)))
      (let* ((r (nd:prepare-quorum a la :expiry-blocks 100)) (txid (w-fund w (hx "aa") (floor (+ *res* *col*) 1000) (rs:reserves-spk r))))
        (nd:begin-quorum a la :funding-txid txid :funding-vout 0 :amount-msats *res* :collateral-msats *col*))
      (values w a m1 others la i1))))

(defun sx-seat (rec x) (find x (lg:ledger-quorum-members (nd:record-ledger rec)) :key (lambda (m) (up:x-only (lg:member-pubkey m))) :test #'equalp))

(with-gate ("self by x: the form a node writes its key in (self_key_form.json, shared with deposits-rust)")
  (let ((cases (w:parse-json (uiop:read-file-string (vector-path "self_key_form.json")))))
    (check "the vector has cases" (> (length cases) 10))
    (map nil (lambda (c)
               (flet ((keys (k) (map 'list #'u:hex->bytes (w:jget c k))))
                 (check (w:jget c "name")
                        (equalp (nd::self-key-form (u:hex->bytes (w:jget c "own_key"))
                                                   (let ((o (w:jget c "operator"))) (and (stringp o) (u:hex->bytes o)))
                                                   (keys "quorum_members") (keys "next_quorum_members"))
                                (u:hex->bytes (w:jget c "expect"))))))
         cases)))

;; every cl node's key is 02 unless CLD_TEST_ODD_Y=1; then both a 03 node seated as 02 and a 02 node seated as 03
;; every cl node's key is 02 unless CLD_TEST_ODD_Y=1; then both a 03 node seated as 02 and a 02 node seated as 03.
;; On a one-vault ledger (DEP-23): the member seated in the other form of its key knows its seat, cosigns under the
;; key the ledger names.
(defun sx-seated-gate (parity)
  (with-gate ((format nil "self by x: a member seated in the other form of its key~@[ (a 0~a node)~]" parity))
    (multiple-value-bind (w a m1 others la) (flipped-seat-world (format nil "sx-seat-~a" parity) :parity parity)
      (declare (ignorable a))
      ;; never asked for its consent, m1 holds no replica yet, and the cosign requests before the QuorumBegin made
      ;; it note the ledger as not its own for six hours.  That note gone, the next request makes it look.
      (remhash (w-id w) (nd::node-not-ours m1))
      (nd::refollow-if-member m1 (w-id w))
      (let* ((id (w-id w)) (x (up:x-only (nd:node-pubkey m1))) (seat (lg:member-pubkey (sx-seat la x))) (r (nd:find-record m1 id)))
        (check "the ledger seats m1 in the form its node does not use" (and seat (not (equalp seat (nd:node-pubkey m1)))))
        (check "(a) m1 holds the ledger it is seated on" (and r (plusp (up:update-seq (first (nd:record-history r))))))
        (check "(a) m1 knows that it is seated" (and r (sx-call "SEATED-P" m1 (nd:record-ledger r))))
        (check "(a) its seat is the key the ledger names" (and r (equalp (sx-call "SEAT-KEY" m1 (nd:record-ledger r)) seat)))
        (check "(a) and so is its answer to who it is on this ledger" (equalp (sx-call "SELF-KEY" m1 id) seat))
        (let* ((wallet (nd:make-wallet :priv (tk (gen-priv w 99)) :bus (w-bus w))) (dep (nd:wallet-open-deposit wallet id)))
          (handler-case (nd:credit-onchain a la dep 1000000 :txid (u:sha256 (hx "c0")))
            (error (e) (format t "~&  the credit: ~a~%" e)))
          (let* ((tip (first (nd:record-history la))) (cs (up:update-cosignatures tip))
                 (mine (find x cs :key (lambda (c) (up:x-only (up:cosig-pubkey c))) :test #'equalp)))
            (check "(b) m1 cosigned the credit" (and (eq (ignore-errors (op:update-type tip)) :onchain-credit) mine t))
            (check "(b) under the key the ledger names for it" (and mine (equalp (up:cosig-pubkey mine) seat)))
            (check "(b) and the update verifies whole" (and mine (up:authentic-p tip) t))))))))
(if w::*odd-y-keys* (progn (sx-seated-gate 3) (sx-seated-gate 2)) (sx-seated-gate nil))
(report)
