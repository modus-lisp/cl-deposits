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

(defun custodians (custody) "Everyone who has operated the ledger." (remove-duplicates (mapcar #'span-custodian custody) :test #'equalp))
(defun custody-changed-p (custody) (and (rest custody) t))
(defun custody-operator (custody) "The operator in force." (span-custodian (car (last custody))))
(defun custody-start (custody) "The sequence of the latest acquire that moved custody, 0 with none." (span-start (car (last custody))))
(defun custody-on-chain-p (custody u) (some (lambda (s) (span-holds-p s u)) custody))
(defun custody-disputant-p (custody u)
  "U was signed by a disputant of the operator in force: not on the chain, nor another fork of the
   custodian's own (the disputes it lost before it won)."
  (and (not (equalp (up:update-operator-id u) (custody-operator custody))) (not (custody-on-chain-p custody u))))

(defun %enter-lvs (u)
  ;; one that does not decode is no entry (review 2026-12-23)
  (and (eq (%op-type u) :dispute-enter) (let ((o (ignore-errors (op:update-op u)))) (and o (op:field o :last-valid-sequence)))))

;;; Which QuorumBegin governs.  It was the operator's latest by signer and sequence, so one the accused
;;; signed afterwards, cosigned by nobody and seating keys of its own, governed the dispute: a key of its own
;;; entered on it, the honest confiscation no longer rebuilt, and a lapsed challenge convicted its signers
;;; (found 2026-12-16; inspect/reader-poison-test.lisp).  Past a QuorumBegin an update of the operator's is
;;; on the ledger's chain if the quorum in force cosigned it, as every replica asks; the first of a
;;; custodian's, if the members it seats did.  As deposits-rust's custody.rs; vector
;;; confiscation_strange_quorum.txt.

(defun %members (qb)
  "The x-only keys QB seats: the parity byte of a key on an update is under no signature, so a copy of one
   with it flipped verifies, and has its hashes."
  (mapcar #'up:x-only (op:field (op:update-op qb) :quorum-members)))

(defun %cosigned-by (u qb)
  "How many of the members the QuorumBegin QB seats cosigned U.  AUTHENTIC-MEMO-P has verified every
   cosignature U carries."
  (if (authentic-memo-p u)
      (let ((members (%members qb)))
        (count-if (lambda (k) (member k members :test #'equalp))
                  (remove-duplicates (mapcar (lambda (c) (up:x-only (up:cosig-pubkey c))) (up:update-cosignatures u)) :test #'equalp)))
      0))

(defun %by-members-only-p (u qb)
  "No one but a member of QB's quorum cosigned U: a replica refuses one that a stranger cosigned as well, so
   a judge that took it would put every honest member on a chain it cannot enter on.  However many are asked
   for, none too (DEP-05 §\"Only the quorum's\")."
  (let ((members (%members qb)))
    (every (lambda (c) (member (up:x-only (up:cosig-pubkey c)) members :test #'equalp)) (up:update-cosignatures u))))

(defun %follows-p (u qb &optional tip)
  "The quorum of the QuorumBegin QB cosigned U, an update past it: as many of its members as DEP-05 asks for
   that operation at its height (LG:COSIGNATURES-ASKED), which is no later than TIP whatever U says of
   itself: the count falls as it rises, to none, and it is U's signer's own word."
  (let* ((o (op:update-op qb)) (h (up:update-block-height u))
         (does (ignore-errors (op:update-op u)))       ; one that does not decode no replica takes
         (asked (and does (lg:cosignatures-asked does (length (%members qb)) (op:field o :protocol-version) (op:field o :quorum-expiry)
                                       (if tip (min tip h) h)))))
    (and asked (%by-members-only-p u qb) (or (zerop asked) (>= (%cosigned-by u qb) asked)))))

(defun cosigned-on-p (u qb &optional tip)
  "U is the chain's, cosigned: by the quorum of QB, the QuorumBegin in force before it; with none (NIL), a
   QuorumBegin by a majority of the members it seats, and nothing else by anyone."
  (cond (qb (%follows-p u qb tip))
        ((eq (%op-type u) :quorum-begin) (and (%by-members-only-p u u) (>= (%cosigned-by u u) (lg:majority-threshold (length (%members u))))))
        (t (null (up:update-cosignatures u)))))

(defun %by-chain-hash (updates)
  "UPDATES by their chain hash (a table not to be changed).  Within *SPAN-BEGINS*, once for one list."
  (flet ((make () (let ((by (make-hash-table :test #'equalp))) (dolist (u updates by) (setf (gethash (up:chain-hash u) by) u)))))
    (if *span-begins*
        (let* ((n (length updates)) (kept (gethash :by-chain-hash *span-begins*)))
          (if (and kept (eq (first kept) updates) (= (second kept) n))
              (third kept)
              (let ((by (make))) (setf (gethash :by-chain-hash *span-begins*) (list updates n by)) by)))
        (make))))

(defun %entry-paths (updates by begins)
  "Where each DisputeEnter of UPDATES stands, as (signer . ats): the operator's updates its links pass at
   the sequences of BEGINS, its QuorumBegins.  Only an entry that chains to the update it names says: its
   parent is the operator's, at exactly the sequence the entry gives.  One appended to its signer's own
   fork (as both implementations did until 2026-12-16), or whose parent is not held, says nothing: read
   as beside, it dropped the very QuorumBegin it named, for a judge that held no more entries on it
   (vector entry_chains.txt)."
  (let ((seqs (mapcar #'up:update-seq begins)) (operators (mapcar (lambda (b) (up:x-only (up:update-operator-id b))) begins)))
    (loop with low = (if begins (reduce #'min seqs) 0)
          for e in updates for lvs = (%enter-lvs e)
          for parent = (and lvs (gethash (up:update-prev-hash e) by))
          when (and parent (= (up:update-seq parent) lvs)
                    (member (up:x-only (up:update-operator-id parent)) operators :test #'equalp))
            collect (cons (up:update-operator-id e)
                          (loop with floor = (1+ lvs)
                                for at = parent then (gethash (up:update-prev-hash at) by)
                                while (and at (< (up:update-seq at) floor) (>= (up:update-seq at) low))
                                do (setf floor (up:update-seq at))
                                when (member floor seqs) collect at)))))

(defun %members-in (qb paths pred)
  (length (remove-duplicates (loop with members = (%members qb)
                                   for path in paths for key = (up:x-only (first path))
                                   when (and (member key members :test #'equalp) (funcall pred path)) collect key)
                             :test #'equalp)))

(defun %passes-p (path u) (and (member (up:chain-hash u) (rest path) :key #'up:chain-hash :test #'equalp) t))

(defun %entered-onto (qb paths) "How many members of QB's quorum entered on a chain that holds QB."
  (%members-in qb paths (lambda (p) (%passes-p p qb))))

(defun %beside-p (u quorum paths &optional tip)
  "More of QUORUM's members entered on a chain that holds another update at U's sequence, cosigned by
   QUORUM as U was, than on one that holds U.  One nobody cosigned is no chain to stand on: the accused
   signs as many as it likes, and the few members it has could drop an honest QuorumBegin by them."
  (let ((seq (up:update-seq u)))
    (> (%members-in quorum paths (lambda (p) (let ((at (find seq (rest p) :key #'up:update-seq))) (and at (not (%passes-p p u)) (%follows-p at quorum tip)))))
       (%members-in quorum paths (lambda (p) (%passes-p p u))))))

(defun %without (updates gone custody)
  "UPDATES without those whose chain hashes GONE holds, nor the disputes entered on them."
  (if (zerop (hash-table-count gone))
      updates
      (progn
        (dolist (u (sort (copy-list updates) #'< :key #'up:update-seq))
          (when (and (gethash (up:update-prev-hash u) gone) (not (custody-on-chain-p custody u))) (setf (gethash (up:chain-hash u) gone) t)))
        (remove-if (lambda (u) (gethash (up:chain-hash u) gone)) updates))))

(defvar *span-begins* nil
  "While bound to a table (CHAIN-LACKS, and a verdict: REBUILT-CONFISCATION-P), %SPAN-QUORUM-BEGINS's answers, by (span tip) for one list of updates: a caller that asks
   for the QuorumBegin of many sequences of one list (CHAIN-LACKS: for each DisputeEnter) walked the whole list for
   each, every one of signet's ledger D's 794,553 updates.  Bound around such a loop only, where the list does not
   change.")

(defun %span-quorum-begins (span updates &optional tip)
  (if *span-begins*
      (let* ((key (list span tip)) (kept (gethash key *span-begins*)) (n (length updates)))
        ;; (what it answers is of the set of UPDATES, whatever its order: one list, of as many, is that set)
        (if (and kept (eq (first kept) updates) (= (second kept) n))
            (values-list (cddr kept))
            (let ((answer (multiple-value-list (%span-quorum-begins-1 span updates tip))))
              (setf (gethash key *span-begins*) (list* updates n answer))
              (values-list answer))))
      (%span-quorum-begins-1 span updates tip)))

(defun %span-quorum-begins-1 (span updates &optional tip)
  "The QuorumBegins of SPAN's chain among UPDATES, oldest first, and T.  With none that its quorum cosigned
   (a list made by hand), every one its custodian signed, and NIL.  One that more members of the quorum in
   force entered beside than on is not of the chain in dispute, whoever cosigned it.  An operator can sign two whole chains before its first
   quorum: the one most of its own members entered on, then the one whose first is the later, then the
   lower chain hash; a spend or a replica settles it before (UPDATES-UNDER-VAULT)."
  (let* ((from (span-acquired span))
         (all (sort (remove-duplicates (remove-if-not (lambda (u) (and (eq (%op-type u) :quorum-begin) (or (null from) (> (up:update-seq u) from)) (span-holds-p span u))) updates)
                                       :key #'up:chain-hash :test #'equalp)
                    #'< :key #'up:update-seq))
         (by (and (rest all) (%by-chain-hash updates))) (onto (make-hash-table :test #'eq)) (firsts '())
         (paths (and by (%entry-paths updates by all))))
    (flet ((before (u)
             ;; the QuorumBegin U's links come to; :NONE when they pass the span's start, NIL when one is missing
             (if (null by) nil
                 (loop for at = (gethash (up:update-prev-hash u) by) then (gethash (up:update-prev-hash at) by)
                       do (cond ((null at) (return nil))
                                ((member at all :test #'eq) (return at))
                                ((<= (up:update-seq at) (or from 0)) (return :none)))))))
      (dolist (u all)
        (let* ((b (before u))
               (prior (cond ((eq b :none) nil)
                            (b (list b))
                            (t (remove-if-not (lambda (v) (and (gethash v onto) (< (up:update-seq v) (up:update-seq u)))) all)))))
          (cond ((null prior)
                 (when (cosigned-on-p u nil) (setf (gethash u onto) u) (push u firsts)))
                (t (let ((v (find-if (lambda (v) (and (gethash v onto) (%follows-p u v tip) (not (%beside-p u v paths tip)))) prior :from-end t)))
                     (when v (setf (gethash u onto) (gethash v onto)))))))))
    (cond ((null firsts) (values all nil))
          ((null (rest firsts)) (values (remove-if-not (lambda (u) (gethash u onto)) all) t))
          (t (let ((first (caar (sort (mapcar (lambda (u) (list u (%entered-onto u paths))) firsts)
                                      (lambda (a b) (cond ((/= (second a) (second b)) (> (second a) (second b)))
                                                          ((/= (up:update-seq (first a)) (up:update-seq (first b))) (> (up:update-seq (first a)) (up:update-seq (first b))))
                                                          (t (bytes< (up:chain-hash (first a)) (up:chain-hash (first b))))))))))
               (values (remove-if-not (lambda (u) (eq (gethash u onto) first)) all) t))))))

(defun custody-quorum-begin-at (custody updates seq &key tip)
  "The QuorumBegin governing at SEQ: the chain's latest at or below it, never one from before the
   custodian of SEQ acquired the ledger (the confiscation spent that vault).  NIL between a
   DisputeAcquire and the custodian's first QuorumBegin: there is no quorum-gated vault, so nothing
   to confiscate and no one to vote on it.  UPDATES may be any list: every signer's, a fetch by type, one
   branch walked back from an entry.  TIP, if known: no update is taken to be signed later."
  (let ((span (or (find-if (lambda (s) (<= (span-start s) seq)) custody :from-end t) (first custody))))
    (find-if (lambda (u) (<= (up:update-seq u) seq)) (%span-quorum-begins span updates tip) :from-end t)))

(defun cosigned-updates (updates &key tip)
  "UPDATES without what a custodian signed beside the ledger's chain (its QuorumBegins that are not of it,
   and past one that is, what that quorum did not cosign), nor the disputes entered on that."
  (let ((custody (custody-of updates)) (gone (make-hash-table :test #'equalp)))
    (authentic-reading updates)
    (dolist (span custody)
      (multiple-value-bind (begins cosigned) (%span-quorum-begins span updates tip)
        (when cosigned
          ;; (by a table: a MEMBER over the begins hashed each of them again for each update, the most of a
          ;;  verdict on signet's ledger D)
          (let ((begun (make-hash-table :test #'equalp)))
            (dolist (b begins) (setf (gethash (up:chain-hash b) begun) t))
          (dolist (u updates)
            (when (and (span-holds-p span u) (> (up:update-seq u) (span-start span)) (not (gethash (up:chain-hash u) begun)))
              (let ((in (find-if (lambda (b) (< (up:update-seq b) (up:update-seq u))) begins :from-end t)))
                (when (or (eq (%op-type u) :quorum-begin) (and in (not (%follows-p u in tip))))
                  (setf (gethash (up:chain-hash u) gone) t)))))))))
    (%without updates gone custody)))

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
              ;; the entry first, then what its author signed above it: another update of its at the entry's
              ;; number is another branch's, and which came first in UPDATES decides nothing (regtest 0f8ead80)
              (values (cons enter (append (reverse (remove-if (lambda (u) (<= (up:update-seq u) (up:update-seq enter))) mine)) (list a)))
                      (%enter-lvs enter))))))))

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

(defun decodable-updates (updates)
  "UPDATES without those whose operation does not decode: anyone signs one, under any key of its own, and it is
   no entry, arm, QuorumBegin or anything else (review 2026-12-23).  UPDATES itself when all decode."
  (if (every (lambda (u) (ignore-errors (op:update-op u))) updates)
      updates
      (remove-if-not (lambda (u) (ignore-errors (op:update-op u))) updates)))

(defun custody-of (updates &key (binds (constantly t)))
  "The custody of the ledger UPDATES (any order, every signer's) belong to; NIL without
   its LedgerOpen.  A custody change counts once it is complete (%COMPLETES-P); before that the
   dispute the acquire ends is still the current one.  BINDS, of (acquire vaults claim-txid), judges
   each acquire that would move custody.
   The first operator is the signer of the LedgerOpen the ledger id derives from, and of nothing
   else: anyone can sign an update at sequence 0 under any ledger's id and publish it, and taking
   the first operator from that one judged honest confiscation signers by a stranger's chain
   (found by review 2026-12-16; inspect/reader-poison-test.lisp)."
  ;; one whose operation does not decode is no acquire, QuorumBegin or anything else (review 2026-12-23)
  (let* ((updates (decodable-updates updates)) (open (ledger-open-in updates)))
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

;;; A key is its x-coordinate (DEP-02 "A hash does not name one update", review 2026-12-22).  The parity byte of
;;; an update's operator_id and of its cosigners' keys is under no hash and no signature, so anyone makes a copy
;;; with one flipped from public data, and it verifies.  It is the update it copies, by the same party: never a
;;; second author, a second update or a second disputant.  One such copy on the relay made the judge convict an
;;; honest confiscation's signer (22 of 34 copies), and on the recorded regtest relay it excused a confiscation
;;; refused rightly.  As deposits-rust, which compares parties by x.
(defun same-party-p (a b)
  "Whether the 33-byte keys A and B are one party's: the same x-coordinate, whatever their parity bytes."
  (and a b (= (length a) 33) (= (length b) 33) (equalp (up:x-only a) (up:x-only b))))

(defun %seating-keys (o)
  "The keys a decoded operation O seats or names as a party, in field order: a LedgerOpen's or QuorumJoin's
   operator_id, a QuorumAddMember's or QuorumRemoveMember's quorum_member, a QuorumBegin's quorum_members and
   migration_receiver, a DisputeAcquire's new_custodian (the same fields as deposits-rust's seating_keys)."
  (case (and o (op:operation-type o))
    ((:ledger-open :quorum-join) (list (op:field o :operator-id)))
    ((:quorum-add-member :quorum-remove-member) (list (op:field o :quorum-member)))
    (:quorum-begin (remove nil (append (op:field o :quorum-members) (list (op:field o :migration-receiver)))))
    (:dispute-acquire (list (op:field o :new-custodian)))))

(defun key-forms (updates &optional seed)
  "x-only key -> the 33-byte form the ledger's own records give that party (DEP-02 \"Keys are compared by x\").  The
   parties known are the operator of the LedgerOpen the ledger's id derives from (FR:UPDATE-OPENS-LEDGER-P) and,
   as far as that goes, every key an operation signed by a known party seats.  Each x takes the form it is first
   given in chain order (sequence, then encoding; the id's LedgerOpen first), never by arrival.  A stranger names
   nothing: it signs for no known key.  SEED, the keys the reader's own state seats, are known first and keep their
   forms: a read that need not hold the LedgerOpen (a window, a catch-up from a mark) restores as a whole one does."
  (let ((known (make-hash-table :test #'equalp)) (forms (make-hash-table :test #'equalp))
        (open (ledger-open-in updates)))
    (dolist (k seed) (setf (gethash (up:x-only k) known) t) (unless (gethash (up:x-only k) forms) (setf (gethash (up:x-only k) forms) k)))
    (when (or open seed)
      (when open (setf (gethash (up:x-only (up:update-operator-id open)) known) t))
      ;; the seating updates only, by signer, walked from the known outwards
      (let ((by-signer (make-hash-table :test #'equalp)) (todo (loop for k being the hash-keys of known collect k)))
        (dolist (u updates)
          (let ((ks (and (member (%op-type u) '(:ledger-open :quorum-join :quorum-add-member :quorum-remove-member :quorum-begin :dispute-acquire))
                         (%seating-keys (ignore-errors (op:update-op u))))))
            (when ks (push ks (gethash (up:x-only (up:update-operator-id u)) by-signer)))))
        (loop while todo
              do (dolist (ks (gethash (pop todo) by-signer))
                   (dolist (k ks)
                     (unless (gethash (up:x-only k) known)
                       (setf (gethash (up:x-only k) known) t)
                       (push (up:x-only k) todo))))))
      (when (and open (not (gethash (up:x-only (up:update-operator-id open)) forms)))
        (setf (gethash (up:x-only (up:update-operator-id open)) forms) (up:update-operator-id open)))
      ;; only updates that seat someone matter, and each is encoded once (chain order: sequence, then encoding)
      (dolist (e (sort (loop for u in updates
                             for ks = (and (member (%op-type u) '(:ledger-open :quorum-join :quorum-add-member :quorum-remove-member :quorum-begin :dispute-acquire))
                                           (gethash (up:x-only (up:update-operator-id u)) known)
                                           (%seating-keys (ignore-errors (op:update-op u))))
                             when ks collect (list (up:update-seq u) (up:encode-update u) ks))
                       (lambda (a b) (or (< (first a) (first b)) (and (= (first a) (first b)) (bytes< (second a) (second b)))))))
        (dolist (k (third e))
          (unless (gethash (up:x-only k) forms) (setf (gethash (up:x-only k) forms) k)))))
    forms))

(defun %even-form (k) (let ((c (copy-seq k))) (setf (aref c 0) 2) c))

(defun restored-update (u forms)
  "U with each header key in its party's one form: the form FORMS gives its x, else the even one.  The operator key
   is under no hash; a cosigner key only through the cosignatures' order, so those are restored only where the
   order stays as it is.  U itself when nothing changes."
  (flet ((form (k) (or (gethash (up:x-only k) forms) (%even-form k))))
    (let* ((op (form (up:update-operator-id u)))
           (cs (up:update-cosignatures u))
           (new (mapcar (lambda (c) (form (up:cosig-pubkey c))) cs))
           (same-order (let ((old-order (sort (loop for c in cs for i from 0 collect (cons (up:cosig-pubkey c) i)) #'bytes< :key #'car))
                             (new-order (sort (loop for k in new for i from 0 collect (cons k i)) #'bytes< :key #'car)))
                         (equal (mapcar #'cdr old-order) (mapcar #'cdr new-order))))
           (cs-change (and same-order (notevery #'equalp new (mapcar #'up:cosig-pubkey cs)))))
      (if (and (equalp op (up:update-operator-id u)) (not cs-change))
          u
          (let ((r (up::copy-signed-update u)))
            (setf (up:update-operator-id r) op)
            (when cs-change
              (setf (up:update-cosignatures r)
                    (loop for c in cs for k in new collect (let ((d (up::copy-cosignature c))) (setf (up:cosig-pubkey d) k) d))))
            r)))))

(defun one-per-update (updates &key seed)
  "UPDATES with every header key restored to its party's one form (KEY-FORMS, RESTORED-UPDATE) and each update then
   once, in the order given: a parity copy is the update it copies, byte for byte, so no reader can pick the copy and
   which copy came is of no account (review 2026-12-23).  Every judge's set goes through it (JUDGED-UPDATES), and the
   relay read (LEDGER-UPDATES-FROM-RELAYS, SEED the replica's seats: HELD-SEATS)."
  (let* ((forms (key-forms updates seed)) (seen (make-hash-table :test #'equalp)) (out '()))
    (dolist (u updates (nreverse out))
      (let* ((r (restored-update u forms)) (e (up:encode-update r)))
        (unless (gethash e seen)
          (setf (gethash e seen) t)
          (push r out))))))

(defconstant +authentic-at-least+ 200000)

(defvar *authentic-room* +authentic-at-least+
  "How many *AUTHENTIC-MEMO* holds before it is emptied, so a stranger's updates cannot grow it without
   end; but never less than twice the longest history read through it (AUTHENTIC-READING): one that
   forgot as it went would verify a ledger longer than itself again on every reading.")

(defun authentic-reading (updates)
  "Room in *AUTHENTIC-MEMO* for UPDATES, a history read again and again."
  (let ((n (* 2 (length updates)))) (when (> n *authentic-room*) (setf *authentic-room* n))))

(defvar *authentic-clears* 0 "How often *AUTHENTIC-MEMO* was emptied: what VOUCH-FOR-REPLICA remembered of it may be gone.")

(defun remember-authentic (k &optional (memo *authentic-memo*))
  (when (>= (hash-table-count memo) *authentic-room*) (clrhash memo) (incf *authentic-clears*))
  (setf (gethash k memo) t))

(defvar *verifications* nil
  "For tests: an EQUALP table, each update's encoding -> how often AUTHENTIC-MEMO-P verified it.")

(defun authentic-memo-p (u &optional (k (up:encode-update u)))
  "UP:AUTHENTIC-P, remembered: a whole history read off a relay is judged more than once."
  (or (gethash k *authentic-memo*)
      (progn (when *verifications* (incf (gethash k *verifications* 0)))
             (when (up:authentic-p u) (remember-authentic k)))))

(defun verified-at-intake (u)
  "U, the update at its sequence of a chain, was found authentic where it was taken in: remembered, with
   room for the chain it is of."
  (let ((n (* 2 (1+ (up:update-seq u))))) (when (> n *authentic-room*) (setf *authentic-room* n)))
  (remember-authentic (up:encode-update u)))

(defun chain-of (updates)
  "The updates of UPDATES (a relay's, every signer's, authentic or not) that are their ledger's own
   chain: signed by the custodian of their part of it (CUSTODY-OF, from the LedgerOpen the id
   derives from), and authentic.  What reads a ledger's operator, vault or quorum out of a set
   anyone can add to reads it from this, never from the set."
  (let ((custody (custody-of updates)))
    (and custody (progn (authentic-reading updates) t) (remove-if-not (lambda (u) (and (custody-on-chain-p custody u) (authentic-memo-p u))) updates))))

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
    (and custody (progn (authentic-reading updates) t) (remove-if-not (lambda (u) (and (custody-on-chain-p custody u) (authentic-memo-p u))) updates))))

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

;;; A spend, or a replica, says which chain is the ledger's where its operator signed two.

(defun %qb-vault-opened-p (u tx)
  "The witness of TX's first input opens the vault the QuorumBegin update U declares with its signer as
   operator: a leaf of that vault's, and its control block.  Of a spend not signed yet, the outpoint is
   all there is to go by."
  (let* ((in (first (coerce (btx:tx-inputs tx) 'list))) (stack (first (coerce (btx:tx-witnesses tx) 'list))) (n (length stack)))
    (and in (member (list (btx:txin-prev-hash in) (btx:txin-prev-index in)) (quorum-begin-vaults u) :test #'equalp)
         (or (zerop n) (>= n 3))
         (or (zerop n) (let* ((o (op:update-op u))
                (r (ignore-errors (rs:build-reserves :operator (up:update-operator-id u) :members (op:field o :quorum-members) :ledger-hash (op:field o :ledger-hash)
                                                     :quorum-expiry (op:field o :quorum-expiry) :ruleset (or (op:field o :protocol-version) "cltv-offset-v2"))))
                (i (and r (position (nth (- n 2) stack) (rs:reserves-leaves r) :test #'equalp))))
           (and i (equalp (nth (1- n) stack) (rs:control-block-for-tier r i))))))))

(defun spent-vault-quorum-begin (updates tx)
  "The QuorumBegin of UPDATES whose vault TX spends, or NIL.  Its signer can sign another that declares the
   same vault: the one most of the vault's own members cosigned, then entered on."
  (let ((all (remove-if-not (lambda (u) (and (eq (%op-type u) :quorum-begin) (%qb-vault-opened-p u tx))) updates)))
    (if (null (rest all))
        (first all)
        (let ((paths (%entry-paths updates (%by-chain-hash updates) all)))
          (caar (sort (mapcar (lambda (u) (list u (%cosigned-by u u) (%entered-onto u paths))) all)
                      (lambda (a b) (cond ((/= (second a) (second b)) (> (second a) (second b)))
                                          ((/= (third a) (third b)) (> (third a) (third b)))
                                          (t (bytes< (up:chain-hash (first a)) (up:chain-hash (first b))))))))))))

(defun updates-under-vault (updates qb tip &optional replica)
  "UPDATES without the QuorumBegins its signer signed beside QB: at its sequence or past it, any the quorum
   in force did not cosign; with REPLICA, the ledger's chain as we hold it, any other in its span."
  (let* ((known (%by-chain-hash replica)) (from (and replica (reduce #'min replica :key #'up:update-seq))) (governing qb) (gone (make-hash-table :test #'equalp)))
    (loop for u in (sort (remove-if-not (lambda (u) (and (eq (%op-type u) :quorum-begin) (equalp (up:update-operator-id u) (up:update-operator-id qb)))) updates)
                         #'< :key #'up:update-seq)
          for seq = (up:update-seq u)
          for ok = (cond ((or (equalp (up:chain-hash u) (up:chain-hash qb)) (gethash (up:chain-hash u) known)) t)
                         ((< seq (up:update-seq qb)) (not (and from (>= seq from))))
                         (t (and (> seq (up:update-seq governing)) (%follows-p u governing tip))))
          when (and ok (> seq (up:update-seq governing))) do (setf governing u)
          unless ok do (setf (gethash (up:chain-hash u) gone) t))
    (%without updates gone (custody-of updates))))

(defun updates-of-spent-vault (updates tx tip)
  "UPDATES-UNDER-VAULT from the vault TX spends, as they stood before custody left it
   (UPDATES-AS-OF-VAULT); UPDATES when they hold no such vault."
  (let* ((updates (decodable-updates updates)) ; DECODABLE-UPDATES (review 2026-12-23)
         (in (first (coerce (btx:tx-inputs tx) 'list)))
         (then (if in (updates-as-of-vault updates (btx:txin-prev-hash in) (btx:txin-prev-index in)) updates))
         (qb (and in (spent-vault-quorum-begin then tx))))
    (cosigned-updates (if qb (updates-under-vault then qb tip) then) :tip tip)))

(defun updates-of-held-vault (updates rec tip)
  "UPDATES-UNDER-VAULT from REC's latest vault, the ledger's chain as we follow it."
  (let ((qb (and rec (record-latest rec :quorum-begin))))
    (cosigned-updates (if qb (updates-under-vault updates qb tip (record-history rec)) updates) :tip tip)))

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
