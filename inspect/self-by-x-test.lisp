;;;; inspect/self-by-x-test.lisp -- a node knows itself, and its seat, by the x-coordinate of its key
;;;; (DEP-02 "Keys are compared by x").  An operator may write a member's key into a QuorumAddMember in the
;;;; parity that member's node does not use; the vault's scripts are x-only, so the member's key IS in the
;;;; vault, and its node must act as the member it is.  Run as it is (every node's key 02) and with
;;;; CLD_TEST_ODD_Y=1 (nodes keep 03 keys; the seat is then the 02 form of a 03 node, or the reverse).
(load (merge-pathnames "inspect/acquire-world.lisp" (uiop:getcwd)))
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
      (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (w-fund w (nd:node-pubkey m) *pledge* (lot:key-path-spk (up:x-only (nd:node-pubkey m)))))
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

(defun sx-seated-gate (parity)
 (with-gate ((format nil "self by x: a member whose key is 0~a, seated as 0~a" (or parity 2) (if (eql parity 3) 2 3)))
  (multiple-value-bind (w a m1 others la i1) (flipped-seat-world (format nil "self-by-x-~a" (scratch-id)) :parity parity)
    (let* ((id (w-id w)) (own (nd:node-pubkey m1)) (seat (sx-flip own)) (x (up:x-only own)))
      (format t "~&  m1 is ~a, seated as ~a~%" (sx-h8 own) (sx-h8 seat))
      (check "the ledger seats m1's x once, in the other form"
             (and (sx-seat la x) (equalp (lg:member-pubkey (sx-seat la x)) seat)
                  (not (member own (lg:ledger-quorum-members (nd:record-ledger la)) :key #'lg:member-pubkey :test #'equalp))))
      ;; (a) it knows its seat.  It was never asked for its consent, so it holds no replica yet; the cosign
      ;; requests before the QuorumBegin made it note the ledger as not its own for six hours (whatever the
      ;; parity).  That note gone, the next request makes it look (REFOLLOW-IF-MEMBER).
      (remhash id (nd::node-not-ours m1))
      (nd::refollow-if-member m1 id)
      (let ((r (nd:find-record m1 id)))
        (check "(a) m1 holds the ledger it is seated on" (and r (plusp (up:update-seq (first (nd:record-history r))))))
        (check "(a) m1 knows that it is seated" (and r (sx-call "SEATED-P" m1 (nd:record-ledger r))))
        (check "(a) its seat is the key the ledger names" (and r (equalp (sx-call "SEAT-KEY" m1 (nd:record-ledger r)) seat))))
      ;; (b) it cosigns what a member should
      (let* ((wallet (nd:make-wallet :priv (tk (gen-priv w 99)) :bus (w-bus w))) (dep (nd:wallet-open-deposit wallet id)))
        (handler-case (nd:credit-onchain a la dep *credit* :txid (u:sha256 (hx "c0")))
          (error (e) (format t "~&  the credit: ~a~%" e)))
        (let* ((tip (first (nd:record-history la))) (cs (up:update-cosignatures tip))
               (mine (find x cs :key (lambda (c) (up:x-only (up:cosig-pubkey c))) :test #'equalp)))
          (format t "~&  m1's log: ~{~%    ~a~}~%" (reverse (subseq (nd::node-log m1) 0 (min 12 (length (nd::node-log m1))))))
          (format t "~&  the credit (~a) cosigned by ~a~%" (ignore-errors (op:update-type tip)) (mapcar (lambda (c) (sx-h8 (up:cosig-pubkey c))) cs))
          (check "(b) m1 cosigned the credit" (and (eq (ignore-errors (op:update-type tip)) :onchain-credit) mine t))
          (check "(b) under the key the ledger names for it" (and mine (equalp (up:cosig-pubkey mine) seat)))
          (check "(b) and the update verifies whole" (and mine (up:authentic-p tip) t))))
      ;; (c) at a lapse it enters a dispute for its ledger and arms
      (let ((ms (cons m1 others)))
        (dolist (m ms) (w-fund w (u:cat (nd:node-pubkey m) (hx "02")) 60000 (lot:key-path-spk (up:x-only (nd:node-pubkey m)))))
        (setf *height* (+ (lg:ledger-quorum-expiry (nd:record-ledger la)) 4))
        (dolist (m ms) (ignore-errors (nd:dispute-expired-quorums m :grace 3)))
        (dolist (m ms) (ignore-errors (nd:drive-disputes m)))
        (mine w 1)
        (let ((f (sx-call "OWN-FORK" m1 id)))
          (check "(c) m1 entered a dispute at the lapse" (and f (nd::fork-op f :dispute-enter) t))
          (check "(c) and armed" (and f (nd::fork-op f :dispute-armed) t))
          (check "(c) its fork is written under the key the ledger names" (and f (equalp (nd::record-fork-operator f) seat))))
        (dolist (o others)
          (check (format nil "(c) ~a sees m1 among the armers, once" (sx-h8 (nd:node-pubkey o)))
                 (= 1 (count x (ignore-errors (nd::armers-of o id)) :key (lambda (e) (up:x-only (first e))) :test #'equalp))))
        ;; (e) m1, another member and a judge name m1 alike
        (let* ((o (first others))
               (theirs (find x (ignore-errors (nd::armers-of o id)) :key (lambda (e) (up:x-only (first e))) :test #'equalp))
               (ours (find x (ignore-errors (nd::armers-of m1 id)) :key (lambda (e) (up:x-only (first e))) :test #'equalp)))
          (check "(e) m1 names itself among the armers as another member names it"
                 (and theirs ours (equalp (first theirs) (first ours)) (equalp (first ours) seat)))
          (check "(e) m1's answer to who it is on this ledger is the seat" (equalp (sx-call "SELF-KEY" m1 id) seat)))
        ;; (d) after a restart and a re-read it still knows its fork, its entry and its arm
        (let* ((m1b (w-restart w m1 (gen-priv w i1))) (f (sx-call "OWN-FORK" m1b id)))
          (check "(d) after a restart m1 finds its fork" (and f t))
          (check "(d) with its entry and its arm" (and f (nd::fork-op f :dispute-enter) (nd::fork-op f :dispute-armed) t))
          (ignore-errors (nd:drive-disputes m1b))
          (check "(d) and has not armed a second time"
                 (= 1 (count x (ignore-errors (nd::%all-arms m1b id)) :key (lambda (e) (up:x-only (first e))) :test #'equalp)))
          (check "(d) nor entered a second fork" (= 1 (count x (nd::forks-of m1b id) :key (lambda (r) (up:x-only (nd::record-fork-operator r))) :test #'equalp)))
          ;; a replica rebuilt from the relay alone (the readers restore each key to the ledger's form)
          (let* ((fresh (w-node w (gen-priv w i1))))
            (ignore-errors (nd::follow-ledger fresh id))
            (let ((r (ignore-errors (nd:find-record fresh id))))
              (check "(d) a fresh process of m1's key, reading the relay, knows that it is seated" (and r (sx-call "SEATED-P" fresh (nd:record-ledger r))))
              (handler-case (nd::fork-from-relays fresh r (nd:node-pubkey fresh)) (error (e) (format t "~&  the fork from the relay: ~a~%" e)))
              (let ((f (sx-call "OWN-FORK" fresh id)))
                (check "(d) and finds its fork there, as its own" (and f (nd:record-owned-p f)))
                (check "(d) with its entry and its arm" (and f (nd::fork-op f :dispute-enter) (nd::fork-op f :dispute-armed) t)))))))))))

(defun sx-acquired-gate (parity want)
  "The dispute through to its winner and the winner's rotation.  WANT :m1, a world where the flipped member wins;
   :other, one where another does."
  (with-gate ((format nil "self by x: through the lottery, ~a wins (m1's key 0~a)" want (or parity 2)))
    (loop for attempt from 1 to 40
          do (multiple-value-bind (w a m1 others la) (flipped-seat-world (format nil "self-by-x-acq-~a" (scratch-id)) :parity parity)
               (declare (ignorable a))
               (let* ((id (w-id w)) (x (up:x-only (nd:node-pubkey m1))) (ms (cons m1 others)))
                 (remhash id (nd::node-not-ours m1))
                 (nd::refollow-if-member m1 id)
                 (dolist (m ms) (w-fund w (u:cat (nd:node-pubkey m) (hx "02")) 60000 (lot:key-path-spk (up:x-only (nd:node-pubkey m)))))
                 (setf *height* (+ (lg:ledger-quorum-expiry (nd:record-ledger la)) 4))
                 (dolist (m ms) (nd:dispute-expired-quorums m :grace 3))
                 (dolist (m ms) (nd:drive-disputes m)) (mine w 1)
                 (setf *height* (max *height* (1+ (nd:dispute-arm-closes (first others) (nd:find-record (first others) id)))))
                 (loop repeat 8 until (winner w) do (dolist (m ms) (ignore-errors (nd:drive-disputes m))) (mine w 1))
                 (mine w 1)
                 (loop repeat 2 do (dolist (m ms) (ignore-errors (nd:drive-disputes m))))
                 (let* ((win (winner w)) (m1-won (eq win m1)))
                   (format t "~&  attempt ~a: winner ~a (m1 ~a)~%" attempt (and win (sx-h8 (nd:node-pubkey win))) (sx-h8 (nd:node-pubkey m1)))
                   (when (or (null win) (eq m1-won (eq want :m1)))
                     (check "the dispute has a winner" (and win t))
                     (when win
                       (let* ((f (winner-fork w win)) (acq (nd::fork-op f :dispute-acquire)))
                         (check "five armers by x, each once"
                                (let ((xs (mapcar (lambda (e) (up:x-only (first e))) (nd::armers-of (first others) id))))
                                  (and (= 5 (length xs)) (= 5 (length (remove-duplicates xs :test #'equalp))) (member x xs :test #'equalp) t)))
                         (when m1-won
                           (check "m1 names itself new_custodian as the ledger named it" (equalp (op:field (op:update-op acq) :new-custodian) (sx-flip (nd:node-pubkey m1))))
                           (check "m1 holds its winning fork as its own" (nd:record-owned-p f)))
                         (drive-all w 14)
                         (dolist (n (w-nodes w))
                           (check (format nil "~a holds the ledger under the winner's active quorum" (sx-h8 (nd:node-pubkey n))) (ignore-errors (settled-p w n))))
                         (unless (ignore-errors (settled-p w win))
                           (format t "~&  the winner's log: ~{~%    ~a~}~%" (reverse (subseq (nd::node-log win) 0 (min 16 (length (nd::node-log win))))))
                           (format t "~&  a member's log: ~{~%    ~a~}~%" (let ((o (find win others :test-not #'eq))) (reverse (subseq (nd::node-log o) 0 (min 10 (length (nd::node-log o))))))))
                         (check "every node at one tip" (ignore-errors (followers-agree-p w)))
                         (let* ((b (base win w)) (l (nd:record-ledger b)))
                           (format t "~&  operator ~a; quorum ~a~%" (sx-h8 (lg:ledger-operator-key l)) (mapcar (lambda (m) (sx-h8 (lg:member-pubkey m))) (lg:ledger-quorum-members l)))
                           (check "the winner operates it (owned)" (nd:record-owned-p b))
                           (check "the new quorum seats no party twice, and not its own operator"
                                  (let ((xs (mapcar (lambda (m) (up:x-only (lg:member-pubkey m))) (lg:ledger-quorum-members l))))
                                    (and (= (length xs) (length (remove-duplicates xs :test #'equalp)))
                                         (not (member (up:x-only (lg:ledger-operator-key l)) xs :test #'equalp)))))
                           (when m1-won
                             ;; (e) the custodian it is now: its replica, a wallet and the others name one key
                             (check "the ledger names m1 its operator in the form it was seated in" (equalp (lg:ledger-operator-key l) (sx-flip (nd:node-pubkey m1))))
                             (check "m1 signs as that key" (equalp (sx-call "WRITING-KEY" m1 b) (lg:ledger-operator-key l)))
                             (let* ((wallet (nd:make-wallet :priv (tk (gen-priv w 98)) :bus (w-bus w)))
                                    (dep (ignore-errors (nd:wallet-open-deposit wallet id))))
                               (check "a wallet opens a deposit with it" (and dep t))
                               (handler-case (nd:credit-onchain m1 b dep *credit* :txid (u:sha256 (hx "c1")))
                                 (error (e) (format t "~&  the custodian's credit: ~a~%" e)))
                               (let ((tip (first (nd:record-history b))))
                                 (check "it credits the deposit, cosigned by its quorum"
                                        (and (eq (ignore-errors (op:update-type tip)) :onchain-credit) (up:authentic-p tip)
                                             (equalp (up:update-operator-id tip) (lg:ledger-operator-key l))
                                             (>= (length (up:update-cosignatures tip)) 2)))
                                 (check "a wallet with no replica takes the whole ledger" (and (ignore-errors (nd::verified-ledger (reverse (nd:record-history b)) id)) t))
                                 (check "the others hold that credit" (every (lambda (n) (equalp (lg:ledger-chain-tip (nd:record-ledger (base n w))) (up:chain-hash tip))) (w-nodes w))))))
                           (unless m1-won
                             (let ((seat (sx-call "SEAT-KEY" m1 (nd:record-ledger (base m1 w)))))
                               (format t "~&  m1 in the winner's quorum: ~a~%" (and seat (sx-h8 seat))))))))
                     (return)))))
             finally (check (format nil "a world where ~a wins was found in 40" want) nil))))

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

;;; The change of a respectful confiscation of a ledger whose operator is named in the other parity of its key.
(with-gate ("self by x: the operator's change at P2WPKH of either form of its key is found and spent")
  (let* ((w (make-world :name (format nil "self-by-x-change-~a" (scratch-id)) :bus (bus:make-mock-bus)))
         (n (w-node w (gen-priv w 1))) (own (nd:node-pubkey n)) (other (sx-flip own))
         (lottery-spk (lot:key-path-spk (up:x-only (up:compressed-pubkey (tk 7))))))
    (setf *height* 1000)
    (flet ((change-of (operator33)
             (second (lot:confiscation-outputs lottery-spk 200000 1000 :respectful t :obligations-sats 50000 :operator-pubkey33 operator33))))
      (let* ((c-own (change-of own)) (c-other (change-of other)))
        (check "the change is paid to another script for each form" (not (equalp (car c-own) (car c-other))))
        (check "to P2WPKH of the 33 bytes the ledger names" (equalp (car c-other) (nd::own-change-spk other)))
        (let ((t-own (w-fund w (hx "c1") (cdr c-own) (car c-own))) (t-other (w-fund w (hx "c2") (cdr c-other) (car c-other))))
          (declare (ignorable t-own))
          (let ((coins (nd::own-change-coins n)))
            (check "the node finds both coins" (= 2 (length coins)))
            (check "one of them under the other parity" (= 1 (count t coins :key (lambda (c) (getf c :negate))))))
          ;; signed with the secret as it is, the other form's coin does not verify: the witness needs that key's own secret
          (let* ((tx (btx:make-tx :version 2 :locktime 0 :segwit-p t :witnesses (list nil)
                                  :inputs (list (btx:make-txin :prev-hash t-other :prev-index 0 :script (make-array 0 :element-type '(unsigned-byte 8)) :sequence #xfffffffd))
                                  :outputs (list (btx:make-txout :value (- (cdr c-other) 500) :script lottery-spk))))
                 (sighash (cl-consensus.script:bip143-sighash tx 0 (u:cat (u:octets #x76 #xa9 20) (lot::hash160 other) (u:octets #x88 #xac)) (cdr c-other) cl-consensus.script:+sighash-all+)))
            (multiple-value-bind (r s) (secp256k1-fast:ecdsa-sign-raw (nd::node-priv n) sighash)
              (setf (first (btx:tx-witnesses tx)) (list (u:cat (cl-consensus.wallet::der-encode-sig r s) (u:octets 1)) other)))
            (check "signed with our secret as it is, the other form's coin is not spent"
                   (not (ignore-errors (cl-consensus.script:verify-input tx 0 (car c-other) (cdr c-other)))))
            (nd::sign-own-change-input n tx 0 other (cdr c-other))
            (check "signed with our secret negated, it is" (ignore-errors (cl-consensus.script:verify-input tx 0 (car c-other) (cdr c-other)))))
          (let* ((before (loop for u in (nd::our-utxos n) sum (getf u :sats)))
                 (tx (nd::sweep-own-change n :fee-sats 500)))
            (check "the sweep spends both" (and tx (= 2 (length (btx:tx-inputs tx)))))
            (check "each input verifies"
                   (and tx (loop for c in (list c-own c-other) for i from 0
                                 always (ignore-errors (cl-consensus.script:verify-input tx i (car c) (cdr c))))))
            (mine w 1)
            (check "and the node holds the money at its own output"
                   (= (- (loop for u in (nd::our-utxos n) sum (getf u :sats)) before) (- (+ (cdr c-own) (cdr c-other)) 500)))
            (check "nothing is left at either" (null (nd::own-change-coins n)))))))))

;; every cl node's key is 02 unless CLD_TEST_ODD_Y=1; then both a 03 node seated as 02 and a 02 node seated as 03
(if w::*odd-y-keys* (progn (sx-seated-gate 3) (sx-seated-gate 2)) (sx-seated-gate nil))
(let ((p (and w::*odd-y-keys* 3))) (sx-acquired-gate p :m1) (sx-acquired-gate p :other))
(report)
