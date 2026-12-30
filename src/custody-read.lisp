;;;; src/custody-read.lisp — whose a ledger is, read off the updates that decide it and no others
;;;; (DEP-04 §"Reading a long ledger", PROPOSED).  Of signet's 795,000-update ledger D they are 107; the
;;;; rest are payments.  Mirrors deposits-rust's deposits-core/src/custody_read.rs.
;;;;
;;;; VERIFIED-LEDGER proves every update from the ledger's start.  This proves less: that each update
;;;; which seats a quorum, removes keys or an operator, or seats one was written by whoever might, and
;;;; carries the signatures its kind asks of the quorum or vault in force before it.  Two that are
;;;; neighbours must link by hash.  Between two that are not, the payments are the quorum's word: it
;;;; cosigned the later one on top of them.  A custody update nobody shows goes unseen, unless the
;;;; ledger's newest updates carry the signatures of a quorum this reading does not know, or a key that
;;;; is not the operator read begins a quorum and its seat is not shown; then there is no reading at
;;;; all.  A QuorumRemoval that extends an update nobody shows is left out, as the whole-chain reading
;;;; leaves it out.

(in-package #:cl-deposits.node)

(defparameter +custody-read-ops+ '(1 12 43 44 45 46 60 120 121)
  "The operations a custody reading asks a relay for (DEP-04, tag t).  QuorumJoin is among them because a
   seated winner that has not rotated yet writes beside them, and up to its QuorumBegin every update must link.")
(defparameter +custody-newest+ 100 "How many of a ledger's newest updates are read with them.")

(defstruct (custody-read (:conc-name cr-))
  ledger                 ; its operator, quorum, expiry and ruleset now; no deposit is in it, nor any balance
  rows                   ; the custody updates on its chain, oldest first
  newest                 ; its newest updates that link to each other, oldest first, the last its tip as read
  (unplaced '())         ; sequences asked for and not shown that some QuorumRemoval claims to extend
  eras)                  ; ((from-sequence . ledger) ...), the latest first: the operator and quorum from there on

(defstruct (custody-row (:conc-name crow-)) u op hash)
(defstruct (custody-branch (:conc-name cb-)) records top read why wants)

(defun %update-kind (u)
  (let ((m (up:update-message u))) (and (> (length m) 2) (= 0 (aref m 0)) (= 1 (aref m 1)) (aref m 2))))

(defun custody-state-before (read seq)
  "The state the update at SEQ was written on, as far as a custody reading knows it."
  (cdr (find-if (lambda (e) (< (car e) seq)) (cr-eras read))))

(defun custody-refusal (read u)
  "NIL when U, an authentic update, was written by the ledger's operator at its sequence and cosigned by
   the quorum in force there; else why not."
  (let ((l (custody-state-before read (up:update-seq u))))
    (if l (handler-case (chain-may-follow l (lg:ledger-operator-key l) u) (error (e) (princ-to-string e)))
        "before the ledger's start")))

(defun %without-balances (op)
  "OP less what only a state with balances can judge: what a QuorumBegin pays out of deposits, and whom a
   QuorumRemoval credits."
  (case (op:operation-type op)
    (:quorum-begin
     ;; the exit cutoff stays: the notice a new key has is counted to it (DEP-23 §4)
     (alexandria:remove-from-plist op :exit-outputs :dormancy-outputs :migration-manifest
                                      :migration-receiver :migration-vout :splice-in-outpoint :consumed-notice))
    (:quorum-removal (alexandria:remove-from-plist op :uncredited))
    (t op)))

(defun %record-row-p (row) (and (member (op:operation-type (crow-op row)) '(:quorum-removal :operator-seat)) t))

(defun %custody-take (ledger after row &optional parent)
  "LEDGER with ROW's update on it, a copy; or NIL when it may not be written there.  PARENT: the update a
   QuorumRemoval extends, where that is not the last one folded (a payment since)."
  (handler-case
      (let* ((u (crow-u row)) (op (%without-balances (crow-op row))) (l (lg:copy-ledger ledger))
             ;; no balances here: the amounts a removal records are the word of the T keys that signed it
             (lg:*removal-amounts* (lambda (&rest ignore) (declare (ignore ignore))
                                     (values '() (op:field op :amount) (op:field op :collateral-amount)))))
        (when parent (setf (lg:ledger-last-height l) (max (lg:ledger-last-height l) (up:update-block-height parent))))
        (and (null (chain-may-follow l after u))
             (null (cf:violation l op (up:update-block-height u)))
             (lg:apply-update l u :check-chain nil :op op)))
    (error () nil)))

(defun %strangers-signed-p (ledger u)
  "Whether U, refused on LEDGER, carries the cosignatures of a quorum that is not LEDGER's: a key the vault does
   not hold, or a majority of the seated after their term (a renewal is missing)."
  (let* ((seated (mapcar #'lg:member-pubkey (lg:ledger-quorum-members ledger)))
         (vault (append seated (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys ledger))))
         (keys (remove-duplicates (mapcar #'up:cosig-pubkey (up:update-cosignatures u)) :test #'equalp)))
    (and keys
         (or (set-difference keys vault :test #'equalp)
             (and (lg:ledger-quorum-expiry ledger) (>= (up:update-block-height u) (lg:ledger-quorum-expiry ledger))
                  (> (length keys) (floor (length seated) 2))))
         t)))

(defun custody-of-ledger (authentic id-hex &key asked)
  "The custody reading of ledger ID-HEX that AUTHENTIC gives: its custody updates (+CUSTODY-READ-OPS+), its
   newest, and those asked for, in any order, among whatever else was published; the caller has checked
   each (UP:AUTHENTIC-P).  Every key is read in its party's one form first (ONE-PER-UPDATE): a copy with a key's
   parity byte flipped is the update it copies, here as to every reader, also where a relay holds only the copy.
   Returns a CUSTODY-READ; or (values NIL why); or (values NIL why wants), WANTS the sequences that
   QuorumRemovals extend and that must be read too (tag n).  ASKED: those it has asked for already; what they
   did not show is absent.
   A QuorumRemoval counts when it extends an update of the ledger that the quorum cosigned, an OperatorSeat when
   it follows the removal it names; a branch with such a record goes before one without, then the one that
   reaches higher, as on the whole chain (VERIFIED-LEDGER)."
  (let* ((id (hex->bytes id-hex)) (rows '()) (seen (make-hash-table :test #'equalp))
         (by-author (make-hash-table :test #'equalp))   ; author -> its rows but the vault's records, by sequence
         (by-hash (make-hash-table :test #'equalp)) (opens '())
         (known (make-hash-table :test #'equalp))       ; chain hash -> update, custody or not
         (stood-on (make-hash-table :test #'equalp))    ; chain hash -> an update stands on it
         (of-author (make-hash-table :test #'equalp)) (records '()))
    (dolist (u (one-per-update (remove-if-not (lambda (u) (equalp (up:update-ledger-id u) id)) authentic)))
      ;; by the whole encoding: a copy with a key's parity byte flipped shares every hash
      (let ((k (sha256 (up:encode-update u))) (h (up:chain-hash u)))
        (unless (gethash k seen)
          (setf (gethash k seen) t (gethash (up:update-prev-hash u) stood-on) t)
          (unless (gethash h known) (setf (gethash h known) u))
          (push u (gethash (up:update-operator-id u) of-author))
          (let ((op (and (member (%update-kind u) +custody-read-ops+) (ignore-errors (op:decode-operation (up:update-message u))))))
            (when op
              (let ((row (make-custody-row :u u :op op :hash h)))
                (push row rows)
                (push row (gethash h by-hash))
                (when (every #'zerop (up:update-prev-hash u)) (push row opens))
                (if (%record-row-p row) (push row records) (push row (gethash (up:update-operator-id u) by-author)))))))))
    ;; pushed newest first: back to the order given, then by sequence
    (flet ((by-seq (rows) (stable-sort (reverse rows) #'< :key (lambda (r) (up:update-seq (crow-u r))))))
      (maphash (lambda (k v) (setf (gethash k by-author) (by-seq v))) by-author)
      (setf records (by-seq records)))
    (maphash (lambda (k v) (setf (gethash k of-author) (stable-sort (reverse v) #'> :key #'up:update-seq))) of-author)
    (setf rows (nreverse rows) opens (nreverse opens))
    (labels
        ((better (best b) (if (or (null best)
                                  (and (cb-records b) (not (cb-records best)))
                                  (and (eq (cb-records b) (cb-records best)) (> (cb-top b) (cb-top best))))
                              b best))
         (next (ledger at alone)
           ;; the custody updates that come next after AT, each (row . state after it), or why that cannot be
           ;; said: the operator's, and a vault key's record that stands on AT itself.  Several only where the
           ;; operator writes ALONE or a record is among them, the records first.
           (let* ((u (crow-u at)) (first (1+ (up:update-seq u))) (operator (lg:ledger-operator-key ledger))
                  (of (merge 'list
                             (copy-list (member-if (lambda (r) (>= (up:update-seq (crow-u r)) first)) (and operator (gethash operator by-author))))
                             (remove-if-not (lambda (r) (and (= (up:update-seq (crow-u r)) first) (equalp (up:update-prev-hash (crow-u r)) (crow-hash at))))
                                            records)
                             #'< :key (lambda (r) (up:update-seq (crow-u r))))))
             (loop while of
                   do (let* ((seq (up:update-seq (crow-u (car of)))) (took '()))
                        (when (and alone (> seq first)) (return nil))
                        (loop while (and of (= (up:update-seq (crow-u (car of))) seq))
                              do (let ((r (pop of)))
                                   (when (or (/= seq first) (equalp (up:update-prev-hash (crow-u r)) (crow-hash at)))
                                     (let ((after (%custody-take ledger operator r)))
                                       (when after (push (cons r after) took))))))
                        (setf took (nreverse took))
                        (cond ((null took))
                              ((null (cdr took)) (return took))
                              ((or alone (some (lambda (c) (%record-row-p (car c))) took))
                               (return (stable-sort took (lambda (a b) (and a (not b))) :key (lambda (c) (%record-row-p (car c))))))
                              (t
                               ;; one update signed by several majorities has as many hashes: it is the one
                               ;; another stands on, if any is shown
                               (let ((on (remove-if-not (lambda (c) (gethash (crow-hash (car c)) stood-on)) took))
                                     (one (up:content-hash (crow-u (caar took)))))
                                 (return (cond ((and on (null (cdr on))) on)
                                               ((every (lambda (c) (equalp (up:content-hash (crow-u (car c))) one)) took) (list (first took)))
                                               (t (values nil (format nil "two custody updates at seq ~a, both cosigned" seq))))))))))))
         (extends (ledger at removal)
           ;; the update the QuorumRemoval REMOVAL extends, when it is one of the ledger as it went on from AT
           ;; that its quorum cosigned; :UNKNOWN when it is not shown; else NIL
           (let* ((e (crow-u removal)) (a (crow-u at)) (parent (gethash (up:update-prev-hash e) known))
                  (operator (lg:ledger-operator-key ledger)))
             (cond ((null parent) :unknown)
                   ((/= (up:update-seq parent) (1- (up:update-seq e))) nil)
                   ((and (= (up:update-seq parent) (up:update-seq a)) (equalp (up:content-hash parent) (up:content-hash a))) parent)
                   ((and operator (> (up:update-seq parent) (up:update-seq a)) (equalp (up:update-operator-id parent) operator)
                         (handler-case (null (chain-may-follow ledger operator parent)) (error () nil)))
                    parent))))
         (end (ledger path eras records)
           ;; the branch that ends with PATH (the last first): its operator's newest updates must be what the
           ;; quorum it ends with would have signed
           (let* ((at (crow-u (first path))) (last (up:update-seq at)) (newest '()) (unknown nil) (operator (lg:ledger-operator-key ledger)))
             (dolist (u (and operator (gethash operator of-author)))
               (when (<= (up:update-seq u) last) (return))
               (when (or (null newest) (and (equalp (up:update-prev-hash (first newest)) (up:chain-hash u))
                                            (= (up:update-seq (first newest)) (1+ (up:update-seq u)))))
                 (let ((why (handler-case (chain-may-follow ledger operator u) (error (e) (princ-to-string e)))))
                   (cond ((null why) (push u newest))
                         ;; a copy of a seated key's update with its parity byte flipped is no stranger's: absent
                         ((and (null newest) (%strangers-signed-p ledger u) (not (parity-copy-p ledger u)))
                          (unless unknown (setf unknown why)))))))
             (let* ((tip (car (last newest))) (top (if tip (up:update-seq tip) last)))
               (if unknown
                   (make-custody-branch :records records :top top
                                        :why (format nil "its newest updates are not signed by the quorum read for it; a change of custody is missing from what the relays show (~a)" unknown))
                   (let ((l (lg:copy-ledger ledger)))
                     (when tip (setf (lg:ledger-sequence l) (up:update-seq tip) (lg:ledger-chain-tip l) (up:chain-hash tip)))
                     (make-custody-branch :records records :top top
                                          :read (make-custody-read :ledger l :rows (reverse (mapcar #'crow-u path)) :newest newest :eras eras)))))))
         (follow (ledger path eras records-p)
           ;; where the ledger goes from the first of PATH, whose state is LEDGER
           (let ((best nil) (wants '()) (fault nil))
             (loop
               (let* ((at (first path)) (type (op:operation-type (crow-op at))) (seq (up:update-seq (crow-u at)))
                      ;; a vacant ledger takes a record alone, and a seated winner writes without the
                      ;; members until it has rotated: each update links
                      (alone (and (or (lg:ledger-vacant ledger) (lg:ledger-seated ledger)) t)))
                 (when (member type '(:ledger-open :quorum-begin :quorum-removal :operator-seat :quorum-upgrade)) (push (cons seq ledger) eras))
                 (when (%record-row-p at) (setf records-p t))
                 (multiple-value-bind (next why) (next ledger at alone)
                   (setf fault why)
                   ;; what else was written here is another branch
                   (dolist (c (reverse (rest next))) (setf best (better best (follow (cdr c) (cons (car c) path) eras records-p))))
                   ;; a QuorumRemoval steps back to the last update it takes for conforming: it extends one
                   ;; of the operator's since AT, a payment as well as a custody update
                   (let ((until (and next (up:update-seq (crow-u (car (first next)))))))
                     (dolist (r records)
                       (let ((below (1- (up:update-seq (crow-u r)))))
                         (when (and (eq (op:operation-type (crow-op r)) :quorum-removal)
                                    (>= below seq) (or (null until) (< below until))
                                    (not (find r next :key #'car)))
                           (let ((parent (extends ledger at r)))
                             (cond ((eq parent :unknown) (pushnew below wants))
                                   (parent (let ((after (%custody-take ledger (lg:ledger-operator-key ledger) r parent)))
                                             (when after (setf best (better best (follow after (cons r path) eras records-p))))))))))))
                   (if next
                       (setf path (cons (car (first next)) path) ledger (cdr (first next)))
                       (return)))))
             (let ((b (end ledger path eras records-p)))
               (when fault (setf b (make-custody-branch :records records-p :top (cb-top b) :why fault)))
               (setf best (better best b)))
             (let ((unplaced (intersection wants asked)) (wants (set-difference wants asked)))
               (when (cb-read best) (setf (cr-unplaced (cb-read best)) (union unplaced (cr-unplaced (cb-read best)))))
               (when wants
                 (setf best (make-custody-branch :records (cb-records best) :top (cb-top best) :wants (union wants (cb-wants best))))))
             best)))
      (let ((best nil) (opened nil))
        (dolist (r opens)
          (when (fr:update-opens-ledger-p (crow-u r) id)
            (setf opened t)
            (let ((l (%custody-take (lg:make-ledger) nil r)))
              (when l (setf best (better best (follow l (list r) '() nil)))))))
        (cond ((not opened) (values nil "no LedgerOpen that derives this ledger's id was read"))
              ((null best) (values nil "its LedgerOpen does not apply"))
              ((cb-wants best)
               (let ((wants (sort (copy-list (cb-wants best)) #'<)))
                 (values nil (format nil "a QuorumRemoval extends an update the relays do not show (seq ~{~a~^, ~})" wants) wants)))
              ((cb-read best)
               ;; a QuorumBegin by a key the ledger seated that is neither its opener nor shown to have taken
               ;; the seat before: the relays hide its OperatorSeat, or the QuorumRemoval that seat names
               (let* ((read (cb-read best)) (opener (up:update-operator-id (first (cr-rows read))))
                      (seated (loop for (nil . l) in (cr-eras read) append (lg:vault-keys l)))
                      (u (loop for r in rows for u = (crow-u r) for by = (up:update-operator-id u)
                               when (and (eq (op:operation-type (crow-op r)) :quorum-begin) (not (equalp by opener)) (member by seated :test #'equalp)
                                         (notany (lambda (s) (and (eq (ignore-errors (op:update-type s)) :operator-seat) (equalp (up:update-operator-id s) by)
                                                                  (< (up:update-seq s) (up:update-seq u))))
                                                 (cr-rows read)))
                                 return u)))
                 (if u
                     (values nil (format nil "~a of its vault began a quorum of its own at seq ~a, and the relays do not show its OperatorSeat or the QuorumRemoval that seat names"
                                         (subseq (bytes->hex (up:update-operator-id u)) 0 16) (up:update-seq u)))
                     read)))
              (t (values nil (cb-why best))))))))

(defun custody-lock (read updates transfer-id)
  "What became of transfer TRANSFER-ID on READ's ledger, as far as UPDATES (authentic ones) show: its
   TransferLock and what settled it, each written by the operator and cosigned by the quorum in force at
   its sequence.  (values :PENDING lock), (values :COMPLETED witness), :FAILED, or :NOT-SHOWN, which is not
   \"never made\".  Whether the lock was good (its source had the funds, its witness was the depositor's) is
   what those members vouched for; it is not checked again."
  (let ((found :not-shown) (lock nil))
    (dolist (u updates (values found lock))
      (when (and (member (%update-kind u) '(70 71 72)) (null (custody-refusal read u)))
        (let ((o (ignore-errors (op:decode-operation (up:update-message u)))))
          (when (and o (equalp (op:field o :transfer-id) transfer-id))
            (case (op:operation-type o)
              (:transfer-complete (return (values :completed (op:field o :script-witness))))
              (:transfer-fail (setf found :failed lock nil))
              (:transfer-lock (when (eq found :not-shown) (setf found :pending lock o))))))))))

;;; What a wallet asks its relays for, and what it keeps of the answers.

(defstruct (sent (:conc-name sent-)) u by at %key)   ; an update as a relay returned it: its sender's x-only key, its created_at
(defun sent-key (s) "What tells one update's bytes from another's." (or (sent-%key s) (setf (sent-%key s) (bytes->hex (sha256 (up:encode-update (sent-u s)))))))

(defstruct (custody-view (:conc-name cv-))
  (known (make-hash-table :test #'equal))   ; the SENT-KEY of each of READ, and with its sender's key before it
  (read '())             ; the custody updates, newest updates and parents read (SENT)
  (asked '()) at         ; sequences asked for; when the custody updates were last read
  now                    ; the CUSTODY-READ they give
  (transfers '()) transfers-at)   ; the locks and settlements read since when, for WALLET-VERIFIED-LOCK

(defparameter *locks-from* (* 2 24 3600) "How far back (seconds) a lock that may still be pending is looked for.")
(defparameter *custody-aside* (ash 16 20) "Bytes of unknown people's updates kept in case one of them turns out to be seated.")
(defparameter *custody-page* 1000 "Events asked for at a time.")
(defparameter *custody-senders* 5 "How many of the keys that send an operator's updates are asked for its newest.")


(define-condition relays-unread (error) ((why :initarg :why)) (:report (lambda (c s) (write-string (slot-value c 'why) s))))
(define-condition relays-flooded (relays-unread) ((got :initarg :got :initform '())))

(defun %fetch-page (bus id-hex &key ops tags authors since until (limit *custody-page*))
  (multiple-value-bind (events cut)
      (bus:bus-fetch bus (flt:make-filter :kinds (list w:+kind-update+) :authors authors :since since :until until :limit limit
                                          :tags (append (list (cons "d" (list (subseq id-hex 0 16))))
                                                        (and ops (list (cons "t" (mapcar #'princ-to-string ops))))
                                                        tags)))
    (when cut (error 'relays-unread :why "the relays did not finish answering"))
    events))

(defun %event-sent (e id want)
  "The update event E carries, as a SENT, when it is of the ledger ID, WANT takes it and it is authentic.  WANT
   sees it before its signatures are checked, so a flood of other people's costs no more than its reading."
  (let ((u (ignore-errors (w:event->update e))))
    (when (and u (equalp (up:update-ledger-id u) id))
      (let ((s (make-sent :u u :by (ev:event-pubkey e) :at (ev:event-created-at e))))
        (when (and (funcall want s) (ignore-errors (up:authentic-p u))) s)))))

(defun %walk-updates (bus id-hex want &key ops tags since senders)
  "Every update under ID-HEX's tag of OPS and TAGS since SINCE that WANT takes (%EVENT-SENT), a page at a time,
   the newest first.  Where one second holds more of one operation than a relay hands out at once, which anyone
   can bring about, all of them that SENDERS (a function: x-only keys, hex) sent; it fails when that is too much
   too."
  (handler-case (%walk-pages bus id-hex want :ops ops :tags tags :since since)
    (relays-flooded (e)
      (let ((authors (and senders (funcall senders))))
        (unless authors (error e))
        (append (%walk-pages bus id-hex want :ops ops :tags tags :since since :authors authors) (slot-value e 'got))))))

(defun %walk-pages (bus id-hex want &key ops tags since authors)
  (let ((id (hex->bytes id-hex)) (seen (make-hash-table :test #'equal)) (until nil) (largest 100) (out '()) (flooded nil))
    (flet ((take (events)
             (let ((fresh nil))
               (dolist (e events fresh)
                 (unless (gethash (ev:event-id e) seen)
                   (setf fresh t (gethash (ev:event-id e) seen) t)
                   (let ((s (%event-sent e id want))) (when s (push s out))))))))
      (loop
        (let ((events (%fetch-page bus id-hex :ops ops :tags tags :authors authors :since since :until until)))
          (when (null events) (return))
          (setf largest (max largest (length events)))
          (let ((oldest (reduce #'min events :key #'ev:event-created-at)))
            (if (take events)
                (setf until oldest)
                ;; nothing new at or before that second: the end, or a second that holds more than a page
                (progn
                  (dolist (op (or ops '(nil)))
                    (let ((at (%fetch-page bus id-hex :ops (and op (list op)) :tags tags :authors authors :since oldest :until oldest)))
                      (take at)
                      (when (>= (length at) largest) (setf flooded t))))
                  (when (zerop oldest) (return))
                  (setf until (1- oldest)))))))
      (when flooded (error 'relays-flooded :why "the relays hold more of its updates of one second than they hand out" :got out))
      out)))

(defun %sent-opens-p (s id)
  "S is the LedgerOpen that derives ID, or a copy of it with its signer's parity byte flipped."
  (let* ((u (sent-u s)) (k (and (zerop (up:update-seq u)) (eql (%update-kind u) 1) (ignore-errors (%opener u)))))
    (when (and k (same-party-p k (up:update-operator-id u)))
      (let ((c (up::copy-signed-update u)))
        (setf (up:update-operator-id c) k)
        (fr:update-opens-ledger-p c id)))))

(defun %seated-by (read id)
  "The x-only keys that may have written custody updates of the ledger, as READ names them: its opener and everyone
   any of them seated, as a member or a standby."
  (let ((keys (make-hash-table :test #'equalp)))
    (dolist (s read keys)
      (when (%sent-opens-p s id) (setf (gethash (up:x-only (up:update-operator-id (sent-u s))) keys) t))
      (when (member (%update-kind (sent-u s)) '(12 43))
        (let ((o (ignore-errors (op:decode-operation (up:update-message (sent-u s))))))
          (case (and o (op:operation-type o))
            (:quorum-add-member (setf (gethash (up:x-only (op:field o :quorum-member)) keys) t))
            (:quorum-begin (dolist (k (append (op:field o :quorum-members) (op:field o :quorum-standbys))) (setf (gethash (up:x-only k) keys) t)))))))))

(defun %senders-of (read author)
  "The x-only keys (hex) that send AUTHOR's updates: its own, then those that sent the most of READ."
  (let ((n (make-hash-table :test #'equal)) (own (bytes->hex (up:x-only author))))
    (dolist (s read) (when (same-party-p (up:update-operator-id (sent-u s)) author) (incf (gethash (sent-by s) n 0))))
    (remhash own n)
    (let ((others (sort (loop for k being the hash-keys of n using (hash-value c) collect (cons c k))
                        (lambda (a b) (or (> (car a) (car b)) (and (= (car a) (car b)) (string< (cdr a) (cdr b))))))))
      (cons own (loop for (nil . k) in others repeat (1- *custody-senders*) collect k)))))

(defun %sent-key-by (s) (concatenate 'string (sent-by s) (sent-key s)))
(defun %view-push (view s)
  (setf (gethash (sent-key s) (cv-known view)) t (gethash (%sent-key-by s) (cv-known view)) t)
  (push s (cv-read view)))
(defun %view-keep (view sent)
  (dolist (s sent) (unless (gethash (sent-key s) (cv-known view)) (%view-push view s))))

(defun %read-custody-updates (bus view id-hex)
  "Bring VIEW's custody updates up to date.  Whoever the ledger ever seated writes them, and whom it seats they
   say; what anyone else publishes under its tag is not even checked."
  (let* ((id (hex->bytes id-hex)) (aside '()) (flooded nil) (since (and (cv-at view) (max 0 (- (cv-at view) 600)))))   ; one sent again keeps its first date
    (loop
      (let* ((keys (%seated-by (cv-read view) id)) (kept '()) (size 0) (spilled nil) (before (length (cv-read view))))
        (handler-case
         (%walk-pages bus id-hex
                       (lambda (s)
                         (let* ((u (sent-u s)) (one (+ (length (up:update-message u)) (* 128 (+ 2 (length (up:update-cosignatures u)))))))
                           (cond ((or (gethash (up:x-only (up:update-operator-id u)) keys) (%sent-opens-p s id)) (push s kept))
                                 ((<= (+ size one) *custody-aside*) (incf size one) (push s aside))
                                 (t (setf spilled t)))
                           nil))
                       :ops +custody-read-ops+ :since since)
          (relays-flooded () (setf flooded t)))
        (loop
          (dolist (s kept)
            (unless (gethash (%sent-key-by s) (cv-known view))
              (when (ignore-errors (up:authentic-p (sent-u s))) (%view-push view s))))
          (setf keys (%seated-by (cv-read view) id) kept '())
          (setf aside (remove-if (lambda (s) (when (gethash (up:x-only (up:update-operator-id (sent-u s))) keys) (push s kept) t)) aside))
          (when (null kept) (return)))
        (when (or (not spilled) (= before (length (cv-read view)))) (return))
        (setf aside '() since nil)))       ; more than is kept: read it again, knowing more of the seated
    ;; what the keys that send this ledger's updates sent is asked for apart, until they are known
    (loop while flooded
          do (let ((before (length (cv-read view))) (keys (%seated-by (cv-read view) id)))
               (%view-keep view (%walk-pages bus id-hex (lambda (s) (or (gethash (up:x-only (up:update-operator-id (sent-u s))) keys) (%sent-opens-p s id)))
                                             :ops +custody-read-ops+ :authors (%known-senders view id)))
               (when (= before (length (cv-read view))) (return))))))

(defun %known-senders (view id)
  "The keys known to send the ledger's updates: those that sent one of VIEW's, and the own keys of everyone it names."
  (remove-duplicates (append (mapcar #'sent-by (cv-read view))
                             (loop for k being the hash-keys of (%seated-by (cv-read view) id) collect (bytes->hex k)))
                     :test #'string=))

(defun %read-custody (bus view id-hex)
  "Read what is new of ledger ID-HEX's custody updates, the newest updates of whoever may operate it (its opener,
   and each author of an OperatorSeat) and the updates that QuorumRemovals extend, into VIEW; (values CUSTODY-READ
   why)."
  (let ((id (hex->bytes id-hex)) (started (unix-now)))
    (%read-custody-updates bus view id-hex)
    (dolist (author (remove-duplicates (loop for s in (cv-read view)
                                             when (or (%sent-opens-p s id) (eql (%update-kind (sent-u s)) 121)) collect (up:update-operator-id (sent-u s)))
                                       :test #'same-party-p))
      ;; each sender apart: one who sends another's update again cannot crowd out its own later ones
      (dolist (by (%senders-of (cv-read view) author))
        (%view-keep view (loop for e in (%fetch-page bus id-hex :authors (list by) :limit +custody-newest+)
                               for s = (%event-sent e id (lambda (s) (same-party-p (up:update-operator-id (sent-u s)) author)))
                               when s collect s))))
    (loop
      (multiple-value-bind (read why wants) (custody-of-ledger (mapcar #'sent-u (cv-read view)) id-hex :asked (cv-asked view))
        (unless wants
          (setf (cv-at view) started (cv-now view) read)
          (return (values read why)))
        (let ((keys (%seated-by (cv-read view) id)))
          (%view-keep view (%walk-updates bus id-hex (lambda (s) (gethash (up:x-only (up:update-operator-id (sent-u s))) keys))
                                          :tags (list (cons "n" (mapcar #'princ-to-string wants))))))
        (setf (cv-asked view) (append wants (cv-asked view)))))))

(defun %read-transfers (bus view id-hex deposit)
  "Read into VIEW the locks to DEPOSIT, two days back at first and then what is new, and what settled them."
  (let* ((started (unix-now)) (since (or (cv-transfers-at view) (- started *locks-from*))) (got '()))
    (flet ((vouched (s) (null (custody-refusal (cv-now view) (sent-u s))))
           (senders () (%known-senders view (hex->bytes id-hex))))
      (setf got (%walk-updates bus id-hex #'vouched :ops '(70) :senders #'senders :tags (list (cons "i" (list (bytes->hex deposit)))) :since (max 0 (- since 60))))
      ;; what settles a lock comes after it
      (unless (cv-transfers-at view) (setf since (reduce #'min got :key #'sent-at :initial-value started)))
      (setf got (append got (%walk-updates bus id-hex #'vouched :ops '(71 72) :senders #'senders :since (max 0 (- since 60))))))
    (setf (cv-transfers-at view) started)
    (dolist (s got) (pushnew s (cv-transfers view) :key #'sent-key :test #'string=))))

(defun wallet-custody (wal id-hex)
  "The CUSTODY-VIEW WAL keeps of the ledger ID-HEX."
  (or (gethash id-hex (wallet-custody-views wal)) (setf (gethash id-hex (wallet-custody-views wal)) (make-custody-view))))

(defun custody-pending-lock (wal id-hex to-deposit script)
  "The lock to TO-DEPOSIT behind SCRIPT that WAL's reading of the ledger ID-HEX shows pending, read afresh: its
   TransferLock, cosigned by the quorum in force, with no settlement of it among those read since.  NIL when the
   relays did not finish answering: one whose settlement may be missing is not shown as pending."
  (let* ((view (wallet-custody wal id-hex)))
    (handler-case (%read-transfers (wallet-bus wal) view id-hex to-deposit)
      (relays-unread () (return-from custody-pending-lock nil)))
    (let ((us (mapcar #'sent-u (cv-transfers view))))
      (dolist (u us)
        (let ((o (and (eql (%update-kind u) 70) (ignore-errors (op:decode-operation (up:update-message u))))))
          (when (and o (equalp (op:field o :destination-deposit-id) to-deposit) (string= (op:field o :completion-script) script))
            (multiple-value-bind (is lock) (custody-lock (cv-now view) us (op:field o :transfer-id))
              (when (eq is :pending)
                (return (list :transfer-id (op:field lock :transfer-id) :amount (op:field lock :amount)
                              :timeout-height (op:field lock :timeout-height) :source (op:field lock :source-deposit-id)))))))))))

;;; The whole-chain reading (VERIFIED-LEDGER), kept, so that a later one need not judge it all again.

(defun %kept-file (wal id-hex) (and (wallet-store wal) (merge-pathnames (format nil "chain_~a.sexp" id-hex) (wallet-store wal))))

(defun %chain-seats (chain)
  "Everyone CHAIN seated, and its authors."
  (let ((keys (make-hash-table :test #'equalp)))
    (dolist (u chain (loop for k being the hash-keys of keys collect k))
      (setf (gethash (up:update-operator-id u) keys) t)
      (when (eql (%update-kind u) 12)
        (let ((o (op:decode-operation (up:update-message u))))
          (dolist (k (append (op:field o :quorum-members) (op:field o :quorum-standbys))) (setf (gethash k keys) t)))))))

(defun %kept-part (chain)
  "What is kept of CHAIN, in its order: its newest, and every update that stages or seats a quorum.  What a wallet
   warns of in a quorum is read off those (SEAT-WARNINGS): of the newest alone, seats agreed to long ago were
   warned of, and one that was not was no longer (one-vault devnet, 2026-12-30)."
  (let ((older (butlast chain +custody-newest+)))
    (append (remove-if-not (lambda (u) (member (op:update-type u) '(:quorum-add-member :quorum-begin))) older)
            (last chain +custody-newest+))))

(defun %keep-chain (wal id-hex ledger chain others at &optional seats)
  "Keep what WAL's reading of every update came to at AT (unix seconds): LEDGER after the last of CHAIN, the
   newest of CHAIN, and, by hash, those of OTHERS that are not on it, so that they are not judged again."
  (let ((f (%kept-file wal id-hex)) (on (make-hash-table :test #'equalp)))
    (when f
      (dolist (u chain) (setf (gethash (up:chain-hash u) on) t))
      (let* ((state (lg:encode-state ledger))
             (text (with-standard-io-syntax
                     (let ((*print-readably* nil))       ; else a base string prints as an array
                       (prin1-to-string
                      (list :at at :tip (bytes->hex (up:encode-update (car (last chain)))) :state state
                            :part (mapcar (lambda (u) (bytes->hex (up:encode-update u))) (%kept-part chain))
                            :seats (mapcar #'bytes->hex (or seats (%chain-seats chain)))
                            :passed (loop for u in others for h = (if (stringp u) u (bytes->hex (up:chain-hash u)))
                                          unless (gethash (hex->bytes h) on) collect h))))))
             (new (make-pathname :type (format nil "new~a" (sb-posix:getpid)) :defaults f)))
        (handler-case
            (progn (ensure-directories-exist f)
                   (with-open-file (o new :direction :output :if-exists :supersede) (format o "~a~%~a" (bytes->hex (sha256 (ascii->bytes text))) text))
                   (uiop:rename-file-overwriting-target new f))
          (error (e) (format *error-output* "~&could not keep the reading of ~a: ~a~%" id-hex e)))))))

(defun %kept-chain (wal id-hex)
  (let ((f (%kept-file wal id-hex)))
    (when (and f (probe-file f))
      (ignore-errors
       (with-open-file (in f)
         (let ((sum (read-line in)) (text (uiop:slurp-stream-string in)))
           (when (string= sum (bytes->hex (sha256 (ascii->bytes text))))
             ;; one kept without its quorums' updates (:NEWEST in place of :PART) is not used
             (let ((kept (with-standard-io-syntax (let ((*read-eval* nil)) (read-from-string text)))))
               (and (getf kept :part) kept)))))))))

(defun %extend-kept-chain (wal id-hex)
  "(values ledger newest) from what an earlier reading of every update came to and what was published since; NIL
   when there is none, or when something new may have moved the chain below its end: then all of it is read."
  (let ((kept (%kept-chain wal id-hex)))
    (when kept
      (let* ((last (up:decode-update (hex->bytes (getf kept :tip)))) (base (lg:decode-state (getf kept :state))) (now (unix-now))
             (seats (make-hash-table :test #'equalp)) (passed (make-hash-table :test #'equal)))
        (dolist (k (getf kept :seats)) (setf (gethash (up:x-only (hex->bytes k)) seats) t))
        (dolist (h (getf kept :passed)) (setf (gethash h passed) t))
        (let* ((fresh (handler-case
                          (mapcar #'sent-u (%walk-updates (wallet-bus wal) id-hex
                                                          (lambda (s) (and (gethash (up:x-only (up:update-operator-id (sent-u s))) seats)
                                                                           (not (gethash (bytes->hex (up:chain-hash (sent-u s))) passed))))
                                                          :since (max 0 (- (getf kept :at) 60))))
                        (relays-unread () (return-from %extend-kept-chain nil))))
               (newest (mapcar (lambda (h) (up:decode-update (hex->bytes h))) (getf kept :part))))
          (multiple-value-bind (ledger more) (verified-ledger fresh id-hex :authentic (constantly t) :base base :last last)
            (let ((chain (append newest more)) (tried (make-hash-table :test #'equalp)) (on (make-hash-table :test #'equalp)) (top (lg:ledger-sequence ledger)))
              (dolist (u chain) (setf (gethash (up:chain-hash u) on) t))
              ;; what stands on the kept end, or on what came after it, was judged just now
              (dolist (u (cons last more)) (setf (gethash (up:chain-hash u) tried) t))
              (dolist (u (sort (copy-list fresh) #'< :key #'up:update-seq)) (when (gethash (up:update-prev-hash u) tried) (setf (gethash (up:chain-hash u) tried) t)))
              ;; another of a key the ledger seated may carry a branch past its end, or tell of a gap
              (when (notany (lambda (u) (let ((h (up:chain-hash u))) (and (not (gethash h on)) (not (gethash h tried)) (or (member (%update-kind u) '(120 121)) (>= (up:update-seq u) top))))) fresh)
                (%keep-chain wal id-hex ledger chain (append (getf kept :passed) fresh) now
                             (remove-duplicates (append (mapcar #'hex->bytes (getf kept :seats)) (%chain-seats more)) :test #'equalp))
                (values ledger (%kept-part chain))))))))))

;;; What a wallet warns of in the quorums a ledger's chain seats (DEP-04 "What a wallet warns of in a quorum").
;;; Whom a QuorumBegin may seat is a rule of validity under one vault (DEP-23 §§2, 4): one party twice, or the
;;; operator's own key, is a ledger a wallet refuses.  One thing is left that no rule decides, a seat nobody can
;;; show was agreed to: a warning, not a refusal, and the ledger stays as it reads.  Vector seat_warnings.json,
;;; shared with deposits-rust (its other kinds are the previous design's).

(defun seat-stage-consented-p (operator33 ledger-id-hex member33 consent blob blob-sig)
  "Whether a QuorumAddMember of MEMBER33 on LEDGER-ID-HEX, written by OPERATOR33, carries MEMBER33's own consent:
   CONSENT, BIP-340 under MEMBER33's x-only key of SHA256(\"COLLATERAL_CONSENT\" || OPERATOR33 || the ledger id as
   ASCII hex), and the member-response BLOB naming MEMBER33 (2), OPERATOR33 (3) and the ledger (4), BLOB-SIG
   under MEMBER33's key over its tagged hash \"deposits/quorum-member-response/v1\".  As seat-consent's
   SEAT-CONSENTED-P with :REQUIRE-BLOB (seat_consent_check.json, consented_with_member_response)."
  (flet ((verifies (msg sig) (and (typep sig '(vector (unsigned-byte 8))) (= (length sig) 64)
                                  (ignore-errors (schnorr:schnorr-verify (up:x-only member33) msg sig)) t)))
    (and (typep member33 '(vector (unsigned-byte 8))) (= (length member33) 33)
         (verifies (sha256 (cat (ascii->bytes "COLLATERAL_CONSENT") operator33 (ascii->bytes ledger-id-hex))) consent)
         (let ((tl (and blob (ignore-errors (tlv:decode blob)))))
           (and tl (equalp (cdr (assoc 2 tl)) member33) (equalp (cdr (assoc 3 tl)) operator33)
                (equalp (cdr (assoc 4 tl)) (ascii->bytes ledger-id-hex))
                (verifies (tagged-hash "deposits/quorum-member-response/v1" blob) blob-sig)))
         t)))

(defun seat-warnings (chain id-hex)
  "What a wallet warns of in the quorums CHAIN seats (the ledger ID-HEX's updates on its chain, any order, a custody
   reading's or the whole): for each QuorumBegin, by sequence, (:UNCONSENTED seq keys), KEYS in the QuorumBegin's
   order, members then standbys: those not of the quorum before it (by x-only key) whose latest QuorumAddMember
   since, by the same author, lacks a consent and a member-response that verify (SEAT-STAGE-CONSENTED-P)."
  (let ((us (sort (remove-duplicates (remove-if-not (lambda (u) (equalp (up:update-ledger-id u) (hex->bytes id-hex))) chain)
                                     :key #'up:encode-update :test #'equalp)
                  #'< :key #'up:update-seq))
        (before '()) (stages (make-hash-table :test #'equalp)) (out '()))
    (dolist (u us (nreverse out))
      (let* ((o (ignore-errors (op:decode-operation (up:update-message u)))) (by (up:update-operator-id u)))
        (case (and o (op:operation-type o))
          (:quorum-add-member (setf (gethash (list by (op:field o :quorum-member)) stages) o))
          (:quorum-begin
           (let* ((ms (append (op:field o :quorum-members) (op:field o :quorum-standbys))) (xs (mapcar #'up:x-only ms))
                  (new (remove-if (lambda (m)
                                    (or (member (up:x-only m) before :test #'equalp)
                                        (let ((s (gethash (list by m) stages)))
                                          (and s (seat-stage-consented-p by id-hex m (op:field s :quorum-member-signature)
                                                                         (op:field s :member-response) (op:field s :member-signature))))))
                                  ms)))
             (when new (push (list :unconsented (up:update-seq u) new) out))
             (setf before xs)
             (clrhash stages))))))))

(defun seat-warning-line (w)
  "A sentence for the seat warning W, (kind seq keys)."
  (destructuring-bind (kind seq keys) w
    (let ((names (format nil "~{~a~^, ~}" (mapcar (lambda (k) (subseq (bytes->hex k) 0 16)) keys))))
      (ecase kind
        (:unconsented (format nil "the QuorumBegin at seq ~d seats ~d key~:p nobody can show agreed to sit (~a): no consent and member-response that verify" seq (length keys) names))))))

(defun wallet-seat-warnings (wal id-hex &key height)
  "SEAT-WARNINGS of the ledger ID-HEX as WAL reads it (WALLET-LEDGER), each a sentence; NIL when it is unread."
  (declare (ignore height))
  (multiple-value-bind (ledger chain) (wallet-ledger wal id-hex)
    (and ledger (mapcar #'seat-warning-line (seat-warnings chain id-hex)))))

(defparameter +seat-warned-actions+ '("balance" "transfer" "pay" "invoice" "exit" "migrate" "open" "offer" "complete-offer" "complete" "exit-cancel")
  "The wallet runner's actions that move or show money on a ledger: each says the ledger's seat warnings first.")

(defun wallet-action-seat-warnings (wal id-hex action)
  "The seat warnings bin/cl-deposits-wallet says before ACTION on the ledger ID-HEX."
  (and (member action +seat-warned-actions+ :test #'string=) (= (length id-hex) 64)
       (wallet-seat-warnings wal id-hex)))

;;; Not ruled: a wallet that opens no deposit, asks no offer and no invoice on a ledger whose quorum in force
;;; seats a key nobody can show agreed to sit; an exit out of it is still signed.  A switch, off until ruled.

(defparameter *refuse-flagged-quorum* nil
  "Refuse to pay into a ledger whose quorum in force is flagged (FLAGGED-QUORUM-REFUSAL); so does
   CLD_REFUSE_FLAGGED_QUORUM=1 in the environment, read at each check (the wallet runs from a saved image).  Off
   otherwise: what a wallet accepts as a ledger is a ruling, not ours.")

(defparameter +flagged-seat-kinds+ '(:unconsented))

(defun flagged-quorum-refusal (wal id-hex what)
  "Why WAL does not WHAT (:deposit, :offer, :invoice; never :exit) on the ledger ID-HEX now, when
   *REFUSE-FLAGGED-QUORUM*: the seat warnings of the QuorumBegin in force that are flagged.  NIL otherwise."
  (when (and (or *refuse-flagged-quorum* (equal (uiop:getenv "CLD_REFUSE_FLAGGED_QUORUM") "1")) (member what '(:deposit :offer :invoice)))
    (multiple-value-bind (ledger chain) (wallet-ledger wal id-hex)
      (when ledger
        (let* ((qbs (remove-if-not (lambda (u) (eq (ignore-errors (op:update-type u)) :quorum-begin)) chain))
               (in-force (and qbs (reduce #'max qbs :key #'up:update-seq)))
               (flagged (remove-if-not (lambda (w) (and (member (first w) +flagged-seat-kinds+) (eql (second w) in-force)))
                                       (seat-warnings chain id-hex))))
          (when flagged
            (format nil "nothing is paid into this ledger (~(~a~)): ~{~a~^; ~}; an exit out of it is still signed"
                    what (mapcar #'seat-warning-line flagged))))))))

(defun check-flagged-quorum (wal id-hex what)
  (let ((why (flagged-quorum-refusal wal id-hex what))) (when why (fail "~a" why))))
