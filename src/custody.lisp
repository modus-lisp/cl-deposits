;;;; src/custody.lisp — who operates a ledger, and which of a mixed list of its updates are its own
;;;; chain, across custody changes (DEP-06 §Phase 4 "The acquirer's rotation").
;;;;
;;;; A ledger's chain starts with the updates of the operator its LedgerOpen names.  A lottery
;;;; winner's DisputeAcquire moves custody: the chain goes on along the winner's fork, from the
;;;; DisputeEnter at its fork point.  From the winner's first QuorumBegin every rule that names the
;;;; ledger's operator reads the custodian in force when the vault's quorum began.  A replica
;;;; (PROMOTE-FORK) holds that chain already and asks CHAIN-OPERATOR-AT; a judge that reads a
;;;; ledger from the relays holds everyone's updates and asks CUSTODY-OF.  With no custody change
;;;; CUSTODY-ON-CHAIN-P is exactly "signed by the author of sequence 0".
;;;;
;;;; An armer that did not win can append a DisputeAcquire and a QuorumBegin to its own fork.  Only
;;;; the chain says which acquire binds, so a judge drops the others first (SETTLED-UPDATES).
;;;; Mirrors deposits-rust's deposits-core/src/custody.rs; vector inspect/vectors/second_dispute.json.

(in-package #:cl-deposits.node)

(defstruct (span (:conc-name span-))
  "One custodian's part of the chain: ACQUIRED the sequence of the DisputeAcquire that gave custody
   (NIL: the first operator's), FORK the content hashes of the winner's fork from its DisputeEnter
   to that acquire, END the next winner's fork point (NIL: custody has not moved on)."
  custodian acquired (fork (make-hash-table :test #'equalp)) end)

(defun span-start (s) (or (span-acquired s) 0))

(defun span-holds-p (s u)
  (and (equalp (up:update-operator-id u) (span-custodian s))
       (or (null (span-end s)) (<= (up:update-seq u) (span-end s)))
       (or (null (span-acquired s)) (> (up:update-seq u) (span-acquired s))
           (and (gethash (up:content-hash u) (span-fork s)) t))))

;;; A custody is its spans, the first operator's first.

(defun custody-changed-p (custody) (and (rest custody) t))
(defun custody-operator (custody) "The operator in force." (span-custodian (car (last custody))))
(defun custody-start (custody) "The sequence of the latest acquire that moved custody, 0 with none." (span-start (car (last custody))))
(defun custody-on-chain-p (custody u) (some (lambda (s) (span-holds-p s u)) custody))
(defun custody-disputant-p (custody u)
  "U was signed by a disputant of the operator in force: not on the chain, nor another fork of the
   custodian's own (the disputes it lost before it won)."
  (and (not (equalp (up:update-operator-id u) (custody-operator custody))) (not (custody-on-chain-p custody u))))

(defun %enter-lvs (u) (and (eq (%op-type u) :dispute-enter) (op:field (op:update-op u) :last-valid-sequence)))

(defun custody-quorum-begin-at (custody updates seq)
  "The QuorumBegin governing at SEQ: the chain's latest at or below it, never one from before the
   custodian of SEQ acquired the ledger (the confiscation spent that vault).  NIL between a
   DisputeAcquire and the custodian's first QuorumBegin: there is no quorum-gated vault, so nothing
   to confiscate and no one to vote on it."
  (let ((span (or (find-if (lambda (s) (<= (span-start s) seq)) custody :from-end t) (first custody))) (best nil))
    (dolist (u updates best)
      (when (and (<= (up:update-seq u) seq) (or (null (span-acquired span)) (> (up:update-seq u) (span-acquired span)))
                 (eq (%op-type u) :quorum-begin) (span-holds-p span u)
                 (or (null best) (>= (up:update-seq u) (up:update-seq best))))
        (setf best u)))))

(defun custody-seated-p (custody updates u seq)
  "U's signer is a member of the QuorumBegin governing SEQ.  Anyone can sign a DisputeEnter (an
   outsider may enter, and acquire); the dispute's fork point and its Q are read from the seated
   members' entries, and from the others' only when no member has entered."
  (let* ((qb (custody-quorum-begin-at custody updates seq))
         (o (and qb (ignore-errors (op:update-op qb)))))
    (and o (member (up:update-operator-id u) (op:field o :quorum-members) :test #'equalp) t)))

(defun quorum-begin-vaults (qb)
  "The vault outpoint, (txid vout), of every rung of the QuorumBegin update QB (DEP-03 §Fee ladder)."
  (let ((o (op:update-op qb))) (mapcar (lambda (txid) (list txid (op:field o :new-outpoint-vout))) (fr:rotation-rungs o))))

(defun %fork-to-acquire (updates a)
  "(values updates lvs): the winner's fork up to its acquire A, oldest first, and its fork point:
   back by previous_hash to the author's DisputeEnter that opened it.  Where UPDATES lacks one
   between (a fetch by type), the author's latest DisputeEnter below A and its updates from there."
  (let* ((mine (sort (copy-list (remove-if-not (lambda (u) (and (equalp (up:update-operator-id u) (up:update-operator-id a)) (< (up:update-seq u) (up:update-seq a)))) updates))
                     #'> :key #'up:update-seq))
         (fork (list a)))
    (dolist (u mine)
      (when (and (< (up:update-seq u) (up:update-seq (first fork))) (equalp (up:chain-hash u) (up:update-prev-hash (first fork)))) (push u fork)))
    (let ((lvs (%enter-lvs (first fork))))
      (if (and lvs (= (up:update-seq (first fork)) (1+ lvs)))
          (values fork lvs)
          (let ((enter (find-if #'%enter-lvs mine)))
            (when enter
              (values (append (reverse (remove-if (lambda (u) (< (up:update-seq u) (up:update-seq enter))) mine)) (list a)) (%enter-lvs enter))))))))

(defun %completes-p (updates a u)
  "U completes the custody change of the acquire A: its author's QuorumBegin past it, or another's
   DisputeEnter forking off the author's chain at or past it (a dispute of a custodian that has
   seated no quorum)."
  (and (> (up:update-seq u) (up:update-seq a))
       (if (equalp (up:update-operator-id u) (up:update-operator-id a))
           (eq (%op-type u) :quorum-begin)
           (let ((lvs (%enter-lvs u)))
             (and lvs (>= lvs (up:update-seq a))
                  (some (lambda (p) (and (= (up:update-seq p) lvs) (equalp (up:update-operator-id p) (up:update-operator-id a))
                                         (equalp (up:chain-hash p) (up:update-prev-hash u))))
                        updates))))))

(defvar *synthetic-origin* nil
  "For gates only, and never set outside them: shared vectors written before 2026-12-16 are chains
   built with made-up keys and ledger ids, whose first update does not derive the id it carries.
   With this set, a list that holds NO LedgerOpen deriving its id is read as it used to be, from
   its first update at sequence 0; a list that holds one is always read from that one.  To be
   removed with those vectors.")

(defun ledger-open-in (updates)
  "The update of UPDATES that opens their ledger: a LedgerOpen at sequence 0 by the operator it
   names, whose fields derive the ledger id it carries.  Nobody else can be named by one under
   that id (a copy of it with a forged signature names the same operator, so the signature is
   not asked for here; who needs authentic updates filters them, CHAIN-OF).  NIL when UPDATES
   holds none."
  (or (find-if (lambda (u) (and (zerop (up:update-seq u)) (fr:update-opens-ledger-p u (up:update-ledger-id u)))) updates)
      (and *synthetic-origin* (find-if (lambda (u) (zerop (up:update-seq u))) updates))))

(defun custody-of (updates &key (binds (constantly t)))
  "The custody of the ledger UPDATES (any order, every signer's) belong to; NIL without
   its LedgerOpen.  A custody change counts once it is complete (%COMPLETES-P); before that the
   dispute the acquire ends is still the current one.  BINDS, of (acquire vaults claim-txid), judges
   each acquire that would move custody.
   The first operator is the signer of the LedgerOpen the ledger id derives from, and of nothing
   else: anyone can sign an update at sequence 0 under any ledger's id and publish it, and taking
   the first operator from that one judged honest confiscation signers by a stranger's chain
   (found by review 2026-12-16; inspect/reader-poison-test.lisp)."
  (let ((open (ledger-open-in updates)))
    (when open
      (let ((custody (list (make-span :custodian (up:update-operator-id open))))
            (acquires (sort (copy-list (remove-duplicates (remove-if-not (lambda (u) (eq (%op-type u) :dispute-acquire)) updates) :test #'equalp :key #'up:content-hash))
                            (lambda (a b) (or (< (up:update-seq a) (up:update-seq b))
                                              (and (= (up:update-seq a) (up:update-seq b)) (bytes< (up:content-hash a) (up:content-hash b))))))))
        (loop
          (let* ((cur (car (last custody)))
                 (next (dolist (a acquires)
                         (when (and (> (up:update-seq a) (span-start cur)) (not (equalp (up:update-operator-id a) (span-custodian cur))))
                           (multiple-value-bind (fork lvs) (%fork-to-acquire updates a)
                             (when (and fork (>= lvs (span-start cur))
                                        ;; off this chain: onto its update there, or UPDATES lacks that one
                                        (let ((at (remove-if-not (lambda (u) (and (= (up:update-seq u) lvs) (custody-on-chain-p custody u))) updates)))
                                          (or (null at) (find (up:update-prev-hash (first fork)) at :key #'up:chain-hash :test #'equalp))))
                               (let ((qb (custody-quorum-begin-at custody updates lvs)) (o (op:update-op a)))
                                 (when (and qb (equalp (op:field o :new-custodian) (up:update-operator-id a))
                                            (some (lambda (u) (%completes-p updates a u)) updates)
                                            (funcall binds a (quorum-begin-vaults qb) (op:field o :claim-txid)))
                                   (return (list a fork lvs))))))))))
            (unless next (return custody))
            (destructuring-bind (a fork lvs) next
              (setf (span-end cur) lvs)
              (let ((s (make-span :custodian (up:update-operator-id a) :acquired (up:update-seq a))))
                (dolist (u fork) (setf (gethash (up:content-hash u) (span-fork s)) t))
                (setf custody (append custody (list s))
                      acquires (remove-if-not (lambda (x) (> (up:update-seq x) (up:update-seq a))) acquires))))))))))

(defvar *authentic-memo* (make-hash-table :test #'equalp :synchronized t)
  "Whole encodings of updates found authentic (never a hash: PARITY-COPIES).")

(defun authentic-memo-p (u)
  "UP:AUTHENTIC-P, remembered: a whole history read off a relay is judged more than once."
  (let ((k (up:encode-update u)))
    (or (gethash k *authentic-memo*)
        (when (up:authentic-p u)
          (when (> (hash-table-count *authentic-memo*) 200000) (clrhash *authentic-memo*))
          (setf (gethash k *authentic-memo*) t)))))

(defun chain-of (updates)
  "The updates of UPDATES (a relay's, every signer's, authentic or not) that are their ledger's own
   chain: signed by the custodian of their part of it (CUSTODY-OF, from the LedgerOpen the id
   derives from), and authentic.  What reads a ledger's operator, vault or quorum out of a set
   anyone can add to reads it from this, never from the set."
  (let ((custody (custody-of updates)))
    (and custody (remove-if-not (lambda (u) (and (custody-on-chain-p custody u) (authentic-memo-p u))) updates))))

(defun settled-updates (updates binds)
  "UPDATES without what follows a DisputeAcquire that moved no custody (BINDS refused it, or another
   ended that dispute): the change it claims, its author's QuorumBegins past it and the disputes
   forking off them, never happened.  The acquire itself stays, for the rules that read it."
  (let* ((custody (custody-of updates :binds binds))
         (void (and custody (remove-if-not (lambda (u) (and (eq (%op-type u) :dispute-acquire) (not (custody-on-chain-p custody u)))) updates))))
    (if (null void)
        updates
        (remove-if (lambda (u) (and (not (custody-on-chain-p custody u)) (some (lambda (a) (%completes-p updates a u)) void))) updates))))

(defun acquire-judge (node)
  "SETTLED-UPDATES' judge on NODE's chain view (JUDGE-OWN-ACQUIRE): the claim confirmed, spends that
   dispute's lottery, and is the acquirer's own.  With no view, every acquire as published."
  (let ((tx-fn (lambda (txid) (multiple-value-bind (tx confs) (funcall (node-tx-fn node) txid)
                                (and tx (values tx (and confs (plusp confs))))))))
    (lambda (a vaults claim)
      (or (null (node-tx-fn node))
          (eq :binds (ignore-errors (judge-own-acquire tx-fn vaults claim (up:update-operator-id a) (op:field (op:update-op a) :new-custodian))))))))

(defun %custody-as-of (updates custody k)
  "UPDATES as they stood before custody left the Kth custodian: without the next one's updates past
   its acquire, any later one's, and the disputes of those (a DisputeEnter off their part of the
   chain, and what its author signed on from it)."
  (let ((next (nth (1+ k) custody)) (beyond (nthcdr (+ k 2) custody)))
    (if (null next)
        updates
        (let ((acquired (span-start next)) (tips (make-hash-table :test #'equalp)) (known (make-hash-table :test #'equalp))
              (gone (make-hash-table :test #'equalp)))
          (flet ((later-p (u) (or (and (> (up:update-seq u) acquired) (equalp (up:update-operator-id u) (span-custodian next)))
                                  (some (lambda (s) (span-holds-p s u)) beyond))))
            (dolist (u updates)
              (when (>= (up:update-seq u) acquired) (setf (gethash (up:chain-hash u) known) t))
              (when (or (later-p u) (and (= (up:update-seq u) acquired) (gethash (up:content-hash u) (span-fork next))))
                (setf (gethash (up:chain-hash u) tips) t)))
            (dolist (u (sort (copy-list (remove-if-not (lambda (u) (> (up:update-seq u) acquired)) updates)) #'< :key #'up:update-seq))
              (when (or (let ((lvs (%enter-lvs u)) (prev (up:update-prev-hash u)))
                          (and lvs (>= lvs acquired) (or (gethash prev tips) (not (gethash prev known)))))
                        (gethash (up:update-prev-hash u) gone))
                (setf (gethash (up:chain-hash u) gone) t)))
            (remove-if (lambda (u) (and (> (up:update-seq u) acquired) (or (later-p u) (gethash (up:chain-hash u) gone)))) updates))))))

(defun own-chain (updates binds)
  "Of UPDATES (a relay's, every signer's) those on their ledger's own chain, with custody moved only
   by the DisputeAcquires BINDS upholds: CHAIN-OF takes every acquire as published, and anyone can
   publish a complete one (DisputeEnter, DisputeAcquire, a copied QuorumBegin)."
  (let ((custody (custody-of updates :binds binds)))
    (and custody (remove-if-not (lambda (u) (and (custody-on-chain-p custody u) (authentic-memo-p u))) updates))))

(defun updates-as-of-vault (updates txid vout)
  "UPDATES as they stood before custody left the custodian whose QuorumBegin created TXID:VOUT:
   evidence about an earlier operator is judged against that operator.  All of them when it is the
   latest custodian's vault (always, with no custody change) or no vault of the chain."
  (let ((custody (custody-of updates)))
    (if (not (custody-changed-p custody))
        updates
        (let* ((qb (find-if (lambda (u) (and (eq (%op-type u) :quorum-begin) (custody-on-chain-p custody u)
                                             (member (list txid vout) (quorum-begin-vaults u) :test #'equalp)))
                            updates))
               (k (and qb (position-if (lambda (s) (span-holds-p s qb)) custody))))
          (if k (%custody-as-of updates custody k) updates)))))

(defun updates-as-of-enter (updates enter)
  "UPDATES-AS-OF-VAULT for the dispute the DisputeEnter ENTER opened: as they stood before custody
   left the custodian whose update at the fork point it chains to (with none held, the one in force
   there)."
  (let ((custody (custody-of updates)) (lvs (%enter-lvs enter)))
    (if (or (null lvs) (not (custody-changed-p custody)))
        updates
        (let* ((at (remove-if-not (lambda (u) (and (= (up:update-seq u) lvs) (equalp (up:chain-hash u) (up:update-prev-hash enter)))) updates))
               (k (or (position-if (lambda (s) (some (lambda (u) (span-holds-p s u)) at)) custody :from-end t)
                      (position-if (lambda (s) (<= (span-start s) lvs)) custody :from-end t))))
          (if k (%custody-as-of updates custody k) updates)))))
