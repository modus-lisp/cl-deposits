;;;; src/parties.lisp — a key is a party by its x-coordinate.
;;;;
;;;; What a reader of a set of updates anyone can add to needs before it reads anything else out of
;;;; it: the update that opens the ledger, the one 33-byte form of each party's key, one update per
;;;; parity copy, and the ledger's own chain.

(in-package #:cl-deposits.node)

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
   operator_id, a QuorumAddMember's or QuorumRemoveMember's quorum_member, a QuorumBegin's or QuorumRemoval's
   quorum_members and quorum_standbys (DEP-23 §2), a QuorumBegin's migration_receiver."
  (case (and o (op:operation-type o))
    ((:ledger-open :quorum-join) (list (op:field o :operator-id)))
    ((:quorum-add-member :quorum-remove-member) (list (op:field o :quorum-member)))
    ((:quorum-begin :quorum-removal)
     (remove nil (append (op:field o :quorum-members) (op:field o :quorum-standbys) (list (op:field o :migration-receiver)))))))

(defun %opener (open)
  "The operator_id OPEN, a LedgerOpen, names in its operation (inside the hash), else its header's."
  (or (ignore-errors (op:field (op:update-op open) :operator-id)) (up:update-operator-id open)))

(defun key-forms (updates &optional seed)
  "x-only key -> the 33-byte form the ledger's own records give that party (DEP-02 \"Keys are compared by x\").  The
   parties known are the operator of the LedgerOpen the ledger's id derives from (FR:UPDATE-OPENS-LEDGER-P) and,
   as far as that goes, every key an operation signed by a known party seats.  Each x takes the form it is first
   given in chain order (sequence, then encoding; the id's LedgerOpen first), never by arrival.  A stranger names
   nothing: it signs for no known key.  SEED, the keys the reader's own state seats, are known first and keep their
   forms: a read that need not hold the LedgerOpen (a window, a catch-up from a mark) restores as a whole one does.
   Second value: whether UPDATES holds that LedgerOpen, that is, whether a key the forms do not name is a key the
   ledger does not name (ONE-PER-UPDATE)."
  (let ((known (make-hash-table :test #'equalp)) (forms (make-hash-table :test #'equalp))
        ;; the LedgerOpen whose fields derive the id, by its signer as a party: a copy with the header's parity
        ;; byte flipped is that LedgerOpen (a relay holding only the copy of a 03 opener's lost the origin)
        (open (or (ledger-open-in updates)
                  (find-if (lambda (u) (and (zerop (up:update-seq u)) (eq (%op-type u) :ledger-open)
                                            (let ((c (restored-update u (let ((h (make-hash-table :test #'equalp)) (k (%opener u)))
                                                                          (setf (gethash (up:x-only k) h) k) h))))
                                              (fr:update-opens-ledger-p c (up:update-ledger-id c)))))
                           updates))))
    (dolist (k seed) (setf (gethash (up:x-only k) known) t) (unless (gethash (up:x-only k) forms) (setf (gethash (up:x-only k) forms) k)))
    (when (or open seed)
      ;; the opener's form is the one its LedgerOpen names inside the hash, not the header's
      (when open (setf (gethash (up:x-only (%opener open)) known) t))
      ;; the seating updates only, by signer, walked from the known outwards
      (let ((by-signer (make-hash-table :test #'equalp)) (todo (loop for k being the hash-keys of known collect k)))
        (dolist (u updates)
          (let ((ks (and (member (%op-type u) '(:ledger-open :quorum-join :quorum-add-member :quorum-remove-member :quorum-begin :quorum-removal))
                         (%seating-keys (ignore-errors (op:update-op u))))))
            (when ks (push ks (gethash (up:x-only (up:update-operator-id u)) by-signer)))))
        (loop while todo
              do (dolist (ks (gethash (pop todo) by-signer))
                   (dolist (k ks)
                     (unless (gethash (up:x-only k) known)
                       (setf (gethash (up:x-only k) known) t)
                       (push (up:x-only k) todo))))))
      (when (and open (not (gethash (up:x-only (%opener open)) forms)))
        (setf (gethash (up:x-only (%opener open)) forms) (%opener open)))
      ;; only updates that seat someone matter, and each is encoded once (chain order: sequence, then encoding)
      (dolist (e (sort (loop for u in updates
                             for ks = (and (member (%op-type u) '(:ledger-open :quorum-join :quorum-add-member :quorum-remove-member :quorum-begin :quorum-removal))
                                           (gethash (up:x-only (up:update-operator-id u)) known)
                                           (%seating-keys (ignore-errors (op:update-op u))))
                             when ks collect (list (up:update-seq u) (up:encode-update u) ks))
                       (lambda (a b) (or (< (first a) (first b)) (and (= (first a) (first b)) (bytes< (second a) (second b)))))))
        (dolist (k (third e))
          (unless (gethash (up:x-only k) forms) (setf (gethash (up:x-only k) forms) k)))))
    (values forms (and open t))))

(defun %even-form (k) (let ((c (copy-seq k))) (setf (aref c 0) 2) c))

(defun restored-update (u forms &key (unnamed :even))
  "U with each header key in its party's one form: the form FORMS gives its x; a key FORMS does not name takes the
   even form (UNNAMED :even) or stays as it is written (:as-given).  The operator key
   is under no hash; a cosigner key only through the cosignatures' order, so those are restored only where the
   order stays as it is.  U itself when nothing changes.
   :even is for a set known to be whole, one that holds its LedgerOpen: there a key without a form is one the
   ledger names nowhere, and its copies are one update whichever came.  Of a part of a ledger (a window by
   number, a page, one update at a door) a key without a form is one whose name has not been read yet: evened, a
   03 opener's updates read without the LedgerOpen came back under 02, no custodian's (recorded regtest ledger
   2fea4c6b, 18 spends with no verdict on another line's windowed judge, 2026-12-23)."
  (flet ((form (k) (or (gethash (up:x-only k) forms) (if (eq unnamed :even) (%even-form k) k))))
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
   relay read (LEDGER-UPDATES-FROM-RELAYS, SEED the replica's seats: HELD-SEATS).
   A set that does not hold its LedgerOpen is a part of a ledger: there a key no form is known for stays as it is
   written (RESTORED-UPDATE), until a reading that holds the LedgerOpen restores it."
  (multiple-value-bind (forms whole) (key-forms updates seed)
   (let ((seen (make-hash-table :test #'equalp)) (out '()))
    (dolist (u updates (nreverse out))
      (let* ((r (restored-update u forms :unnamed (if whole :even :as-given))) (e (up:encode-update r)))
        (unless (gethash e seen)
          (setf (gethash e seen) t)
          (push r out)))))))

(defun authentic-memo-p (u)
  "UP:AUTHENTIC-P, remembered: a whole history read off a relay is judged more than once."
  (let ((k (up:encode-update u)))
    (or (gethash k *authentic-memo*)
        (when (up:authentic-p u)
          (when (> (hash-table-count *authentic-memo*) 200000) (clrhash *authentic-memo*))
          (setf (gethash k *authentic-memo*) t)))))
