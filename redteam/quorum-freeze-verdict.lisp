;;;; redteam/quorum-freeze-verdict.lisp — is the chain a lottery winner left behind an ordinary ledger
;;;; again?  Judges a replica's file against bitcoind, not a node's answers: a quorum that cosigned a
;;;; vault it does not control reports itself ACTIVE like any other.  check-quorum-freeze.sh runs it as
;;;;   QFV_LEDGER=ledger_<id16>.json QFV_BCLI="bitcoin-cli ..." QFV_OWED=72 [QFV_DEPOSIT=hex QFV_MSAT=n] \
;;;;     [QFV_RESIDUE=txid:vout:msats] \
;;;;     sbcl --load redteam/quorum-freeze-verdict.lisp
;;;; and prints one "FAIL ..." line per thing that is wrong, or "OK vault=<txid>:0 ...".  With no
;;;; QFV_LEDGER it only defines QUORUM-FREEZE-PROBLEMS, which inspect/acquire-test.lisp exercises.
(require :asdf)
(unless (find-package :cl-deposits.node) (handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-deposits")))
(defpackage #:cl-deposits.quorum-freeze
  (:use #:cl)
  (:local-nicknames (#:nd #:cl-deposits.node) (#:lg #:cl-deposits.ledger) (#:up #:cl-deposits.update) (#:op #:cl-deposits.operation)
                    (#:rs #:cl-deposits.reserves) (#:u #:cl-deposits.util) (#:btx #:cl-consensus.tx) (#:w #:cl-deposits.wire))
  (:export #:quorum-freeze-problems))
(in-package #:cl-deposits.quorum-freeze)

(defun problems-of-vault (qb acquire ledger owed-msats tx-fn utxo-fn network)
  "What is wrong with the outpoint QB records, of the chain LEDGER (its state) after ACQUIRE."
  (let* ((out '()) (f (lambda (k) (op:field qb k)))
         (claim (op:field (up-op acquire) :claim-txid)) (funding (funcall f :new-outpoint-txid))
         (msats (+ (funcall f :amount) (funcall f :collateral-amount)))
         (spk (rs:reserves-spk (rs:build-reserves :operator (lg:ledger-operator-key ledger) :members (funcall f :quorum-members)
                                                  :ledger-hash (funcall f :ledger-hash) :quorum-expiry (funcall f :quorum-expiry)
                                                  :ruleset (or (funcall f :protocol-version) "cltv-offset-v2") :network network)))
         (coin (funcall utxo-fn funding (funcall f :new-outpoint-vout))) (claim-tx (funcall tx-fn claim)))
    (flet ((bad (fmt &rest args) (push (apply #'format nil fmt args) out)))
      (cond ((null coin) (bad "PHANTOM: the recorded vault ~a:~a is not an unspent output" (hex funding) (funcall f :new-outpoint-vout)))
            (t (unless (plusp (getf coin :confirmations)) (bad "the recorded vault is unconfirmed"))
               (unless (equalp (getf coin :spk) spk)
                 (bad "the vault pays another script than that of the quorum declared: its members do not control it"))
               (unless (= (* 1000 (getf coin :value-sats)) msats)
                 (bad "the vault holds ~a sats and ~a msats are recorded" (getf coin :value-sats) msats))))
      (when (< (funcall f :amount) owed-msats) (bad "reserves of ~a msats against obligations of ~a" (funcall f :amount) owed-msats))
      (when (funcall utxo-fn claim 0) (bad "the claim output ~a:0 is unspent: the winner still holds it alone" (hex claim)))
      (let ((hops (and claim-tx (nd::claim-descent tx-fn claim funding))))
        (cond ((null claim-tx) (bad "the claim ~a is on no chain" (hex claim)))
              ((not (integerp hops)) (bad "the vault was not funded by the claim ~a" (hex claim)))
              ((< msats (* 1000 (nd::least-moved-sats (btx:txout-value (elt (btx:tx-outputs claim-tx) 0)) hops)))
               (bad "the vault holds ~a msats of a claim of ~a sats" msats (btx:txout-value (elt (btx:tx-outputs claim-tx) 0)))))))
    out))

(defun up-op (u) (op:update-op u))
(defun hex (txid) (u:bytes->hex (reverse txid)))
(defun type-of-update (u) (op:update-type u))

(defun problems-of-residue (after qb acquire owed members txid vout msats records)
  "What is wrong with the credit of the payment TXID:VOUT of MSATS the confiscation left unpaid (DEP-06
   §Residue), given the updates AFTER the acquire.  RECORDS: the uncredited_proofs on the winner's chain."
  (let* ((out '()) (due (cl-deposits.fraud::residue-due (up:update-block-height acquire) owed (up:update-block-height qb)))
         (credits (remove-if-not (lambda (u) (and (eq (type-of-update u) :onchain-credit) (eql (op:field (up-op u) :vout) vout)
                                                  (equalp (op:field (up-op u) :txid) txid)))
                                 after))
         (c (first credits)) (last (car (last after))))
    (flet ((bad (fmt &rest args) (push (apply #'format nil fmt args) out)))
      (unless (some (lambda (j) (ignore-errors
                                 (let ((p (cl-deposits.fraud:json->proof (cl-deposits.wire:parse-json j))))
                                   (and (equalp (u:hex->bytes (cl-deposits.fraud::e p :txid)) txid) (eql (cl-deposits.fraud::e p :vout) vout)))))
                    records)
        (bad "NO RECORD of the residue payment before the DisputeAcquire"))
      (cond ((null c) (if (< (up:update-block-height last) due)
                          (bad "no OnchainCredit of the residue yet, due at ~a" due)
                          (bad "the residue, due at ~a, is uncredited at ~a" due (up:update-block-height last))))
            (t (when (rest credits) (bad "the residue was credited ~a times" (length credits)))
               (unless (= (op:field (up-op c) :amount) msats) (bad "the residue was credited ~a msats of ~a" (op:field (up-op c) :amount) msats))
               (when (< (up:update-seq c) (up:update-seq qb)) (bad "the residue was credited before the QuorumBegin, with no quorum to cosign it"))
               (when (> (up:update-block-height c) due) (bad "the residue was credited at ~a, due at ~a" (up:update-block-height c) due))
               (unless (up:verify-cosignatures c :quorum members :threshold 1) (bad "nobody of the new quorum cosigned the residue's credit")))))
    out))

(defun quorum-freeze-problems (updates &key tx-fn utxo-fn owed network deposit msats residue seated)
  "What is wrong with the rotation after the last DisputeAcquire of UPDATES (a ledger's chain from its
   open), as strings, and the vault's txid.  TX-FN: txid -> transaction; UTXO-FN: txid vout -> (:value-sats
   :spk :confirmations) or NIL when spent; OWED: service_response_blocks; DEPOSIT must hold MSATS;
   RESIDUE, (txid vout msats), a payment its deposed operator left unpaid and the confiscation did too."
  (let* ((updates (sort (copy-list updates) #'< :key #'up:update-seq))
         (acquire (find :dispute-acquire updates :key #'type-of-update :from-end t))
         (after (and acquire (rest (member acquire updates))))
         (qb (find :quorum-begin after :key #'type-of-update)) (out '()))
    (flet ((bad (fmt &rest args) (push (apply #'format nil fmt args) out)))
      (unless acquire (return-from quorum-freeze-problems (values (list "no DisputeAcquire on the chain") nil)))
      (unless qb (return-from quorum-freeze-problems (values (list "no QuorumBegin after the DisputeAcquire") nil)))
      (let* ((upto (lambda (stop) (lg:replay (loop for x in updates until (eq x stop) collect x))))
             (enter (find :dispute-enter updates :key #'type-of-update :from-end t))
             (then (funcall upto enter)) (ledger (funcall upto qb)) (o (up-op qb))
             (members (op:field o :quorum-members)) (need (1+ (floor (length members) 2))))
        (multiple-value-bind (ok why) (up:verify-cosignatures qb :quorum members :threshold need)
          (unless ok (bad "the QuorumBegin is not cosigned by a majority of the ~a it declares: ~a" (length members) why)))
        ;; SEATED: a key the new quorum must declare (the modes about seating one member)
        (when (and seated (not (member seated members :test #'equalp)))
          (bad "the QuorumBegin does not seat ~a" (subseq (hex seated) 0 16)))
        (let ((due (+ (up:update-block-height acquire) owed)))
          (when (> (up:update-block-height qb) due) (bad "recorded at block ~a, due by ~a" (up:update-block-height qb) due)))
        (dolist (x after)
          (when (eq x qb) (return))
          (unless (nd::before-quorum-op-p (type-of-update x))
            (bad "seq ~a, a ~a, was recorded with no quorum to cosign it" (up:update-seq x) (type-of-update x))))
        (setf out (append (problems-of-vault o acquire ledger (lg:total-obligations ledger) tx-fn utxo-fn network) out))
        (when residue
          (destructuring-bind (txid vout sum) residue
            (setf out (append (reverse (problems-of-residue after qb acquire owed members txid vout sum
                                                            (cl-deposits.fraud::recorded-payments updates (up:update-seq acquire))))
                              out))))
        (let ((now (lg:replay updates)))
          (flet ((balance (l id) (let ((d (lg:find-deposit l id))) (if d (lg:deposit-balance d) 0))))
            (when deposit
              (unless (= (balance now deposit) msats) (bad "the depositor holds ~a msats, not ~a" (balance now deposit) msats))
              (unless (= (balance then deposit) (balance ledger deposit))
                (bad "the depositor held ~a msats before the dispute and ~a at the QuorumBegin" (balance then deposit) (balance ledger deposit))))))
        (values (nreverse out) (hex (op:field o :new-outpoint-txid)) (length members)
                (- (up:update-block-height qb) (up:update-block-height acquire)))))))

(defun bcli (&rest args)
  (let ((cli (uiop:split-string (string-trim " " (uiop:getenv "QFV_BCLI")))))
    (string-trim '(#\Space #\Newline) (uiop:run-program (append cli args) :output :string :ignore-error-status t))))

(defun bitcoind-tx (txid)
  (let ((h (bcli "getrawtransaction" (hex txid))))
    (and (plusp (length h)) (btx:parse-tx (cl-consensus.wire:make-reader (u:hex->bytes h))))))

(defun bitcoind-utxo (txid vout)
  "From the chain only.  bitcoind prints the value in BTC with eight decimals: the digits are the sats."
  (let ((s (bcli "gettxout" (hex txid) (princ-to-string vout) "false")))
    (when (plusp (length s))
      (let* ((j (w:parse-json s)) (tx (bitcoind-tx txid)))
        (list :confirmations (w:jget j "confirmations") :value-sats (btx:txout-value (elt (btx:tx-outputs tx) vout))
              :spk (btx:txout-script (elt (btx:tx-outputs tx) vout)))))))

(defun main ()
  (let ((dep (uiop:getenv "QFV_DEPOSIT")) (residue (uiop:getenv "QFV_RESIDUE")) (seated (uiop:getenv "QFV_SEATED")))
    (multiple-value-bind (problems vault members blocks)
        (quorum-freeze-problems (loop for e in (nd::read-ledger-file (uiop:getenv "QFV_LEDGER")) when (aref e 0) collect (aref e 0))
                                :tx-fn #'bitcoind-tx :utxo-fn #'bitcoind-utxo :owed (parse-integer (or (uiop:getenv "QFV_OWED") "72"))
                                :network (intern (string-upcase (or (uiop:getenv "QFV_NETWORK") "regtest")) :keyword)
                                :deposit (and dep (plusp (length dep)) (u:hex->bytes dep))
                                :seated (and seated (plusp (length seated)) (u:hex->bytes seated))
                                :msats (parse-integer (or (uiop:getenv "QFV_MSAT") "0"))
                                :residue (and residue (plusp (length residue))
                                              (destructuring-bind (txid vout sum) (uiop:split-string residue :separator ":")
                                                (list (reverse (u:hex->bytes txid)) (parse-integer vout) (parse-integer sum)))))
      (dolist (p problems) (format t "FAIL ~a~%" p))
      (unless problems (format t "OK vault=~a:0 members=~a blocks=~a~%" vault members blocks)))))

(when (uiop:getenv "QFV_LEDGER")
  (handler-case (main) (error (e) (format t "ERROR ~a~%" e)))
  (uiop:quit 0))
