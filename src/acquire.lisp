;;;; src/acquire.lisp — after a dispute is won: the acquisition rotation (DEP-06 §Phase 4).
;;;;
;;;; A winner's DisputeAcquire leaves the ledger with a custodian, no quorum, and its reserves in
;;;; one output of one key (the claim's output 0).  Nothing can be cosigned until that output is
;;;; spent into a vault of a fresh quorum and a QuorumBegin names it, so the winner MUST do it, within
;;;; service_response_blocks of the DisputeAcquire (ruled 2026-12-16).  cl never did: seven signet
;;;; ledgers sat in their winners' custody, the oldest for a month.
;;;;
;;;; The steps, each resumable, driven from the watch pass (DRIVE-ACQUISITION-ROTATIONS):
;;;;   1. consents: the pre-dispute quorum first, then any other operator we know of;
;;;;   2. the plan: the vault those members give, and the signed spend of the claim output into it,
;;;;      on disk before any of it is broadcast;
;;;;   3. the spend, rebroadcast and fee-bumped until it is confirmed as deep as a cosigner asks;
;;;;   4. the QuorumBegin, cosigned by a majority of the new quorum, retried until recorded.  It is
;;;;      recorded only after its vault confirmed, so it can never name a vault that does not exist;
;;;;   5. PROMOTE-FORK: the winner's fork becomes its ledger's base, here and on every replica that
;;;;      accepts that QuorumBegin, and the ledger is an ordinary one again;
;;;;   6. the exits due (DEP-20): a QuorumBegin with no current vault settles none, so an ordinary
;;;;      rotation follows at once when any is due.

(in-package #:cl-deposits.node)

;;; ---------------------------------------------------------------------------
;;; The winner's fork becomes the base

(defun rotated-acquire-p (fork)
  "FORK's operator began a quorum after its DisputeAcquire: (values qb-update acquire-update), QB
   the newest."
  (let ((acq (fork-op fork :dispute-acquire)) (qb (first (fork-own-updates fork :quorum-begin))))
    (and acq qb (> (up:update-seq qb) (up:update-seq acq)) (values qb acq))))

(defun vault-on-chain-p (node qb)
  "The vault QuorumBegin update QB names exists in our chain view: a rung of it is unspent, or (a
   later spend took it) its transaction is confirmed.  T without a chain view."
  (let* ((o (op:update-op qb)) (txids (or (fr:rotation-rungs o) (list (op:field o :new-outpoint-txid)))))
    (or (null (node-chain-fn node))
        (some (lambda (txid)
                (or (ignore-errors (funcall (node-chain-fn node) txid (op:field o :new-outpoint-vout)))
                    (and (node-tx-confs-fn node)
                         (let ((c (ignore-errors (funcall (node-tx-confs-fn node) txid)))) (and c (plusp c))))))
              txids))))

(defun superseded-dir (node) (merge-pathnames "superseded/" (node-data-dir node)))

(defun set-aside-file (node name)
  "Move NAME out of the data dir into superseded/ (kept as evidence, never loaded again)."
  (when (node-data-dir node)
    (let ((f (merge-pathnames name (node-data-dir node))))
      (when (probe-file f)
        (ensure-directories-exist (superseded-dir node))
        (uiop:rename-file-overwriting-target
         f (merge-pathnames (format nil "~a.~a" name (get-universal-time)) (superseded-dir node)))))))

(defun %updates-above (rec seq)
  "REC's updates above SEQ, newest first."
  (let ((out '())) (do-history (u rec) (when (<= (up:update-seq u) seq) (return)) (push u out)) (nreverse out)))

(defun %write-promoted-file (node base seq own)
  "BASE's file as it stands through SEQ, then OWN (oldest first), beside the real one.  (values tmp
   path offsets).  The prefix is copied as bytes when the offsets of its lines are known: an 800k
   update ledger is ~1 GB."
  (let* ((path (merge-pathnames (record-file-name base) (node-data-dir node)))
         (tmp (make-pathname :type "promote" :defaults path))
         (old (record-line-offsets base))
         (known (and old (> (length old) seq) (> (record-persisted base) seq) (probe-file path)))
         (offs (make-array (+ seq 1 (max 16 (length own))) :element-type '(unsigned-byte 64) :adjustable t :fill-pointer 0)))
    (with-open-file (out tmp :direction :output :if-exists :supersede :external-format :latin-1)
      (flet ((put (u)
               (cond ((zerop (length offs)) (vector-push-extend 0 offs) (write-char #\[ out))
                     (t (format out ",~%") (vector-push-extend (file-position out) offs)))
               (format out "~s" (base64-encode (up:encode-update u)))))
        (if known
            (with-open-file (in path :external-format :latin-1)
              (let ((end (- (if (> (length old) (1+ seq)) (aref old (1+ seq)) (file-length in)) 2))
                    (buf (make-string (* 1024 1024) :element-type 'base-char)) (at 0))
                (loop while (< at end)
                      do (let ((n (read-sequence buf in :end (min (length buf) (- end at)))))
                           (when (zerop n) (fail "~a is shorter than its index says" path))
                           (write-sequence buf out :end n) (incf at n)))
                (loop for i from 0 to seq do (vector-push-extend (aref old i) offs))))
            (with-cold-cursor ()
              (loop for s from 0 to seq do (put (or (record-update-at base s) (fail "no update ~a to keep" s))))))
        (dolist (u own) (put u))
        (format out "]~%")
        (fsync-stream out)))
    ;; The copied prefix must end in the very update OWN chains from.
    (with-open-file (in tmp :external-format :latin-1)
      (file-position in (aref offs seq))
      (let ((u (%line-update (read-line in))))
        (unless (and u (= (up:update-seq u) seq) (or (null own) (equalp (up:chain-hash u) (up:update-prev-hash (first own)))))
          (ignore-errors (delete-file tmp))
          (fail "the kept part of ~a does not end in the fork point ~a" path seq))))
    (values tmp path offs)))

(defun %cut-cold (cold seq)
  "COLD's store with nothing above SEQ."
  (let ((new (make-cold :path (cold-path cold) :top (min seq (cold-top cold)) :unhashed-top (min seq (cold-unhashed-top cold)))))
    (maphash (lambda (ty seqs) (setf (gethash ty (cold-by-type new)) (remove-if (lambda (s) (> s seq)) seqs))) (cold-by-type cold))
    (maphash (lambda (k v)
               (let ((keep (remove-if (lambda (s) (> s seq)) (if (listp v) v (list v)))))
                 (when keep (setf (gethash k (cold-by-hash new)) (if (cdr keep) keep (first keep))))))
             (cold-by-hash cold))
    new))

(defun promote-fork (node base fork)
  "FORK holds its ledger's custody and a quorum: it is the ledger from now on.  BASE, in place,
   becomes FORK's chain (its own history through the fork point, then FORK's updates), owned when we
   are the custodian; the deposed operator's updates past the fork point, the dispute's reveals,
   re-arm rounds and lottery, and forks of the part cut off are set aside in superseded/.  Every
   node that holds the fork does this at the same update, so wallets, cosign requests, later
   rotations and later disputes find the ledger where they find any other.  deposits-rust does the
   same (handler.rs promote_dispute_fork_to_base).  T when done, NIL when BASE or FORK is busy
   (asked again at the next update or watch pass)."
  (let ((locks '()) (id (record-id-hex base)) (s (record-fork-seq fork)))
    (unwind-protect
         (progn
           ;; never waited for: an append holds its lock for a whole cosign round
           (dolist (l (list (record-append-lock base) (record-append-lock fork)))
             (if (bt:acquire-lock l nil) (push l locks) (return-from promote-fork nil)))
           (sb-thread:with-recursive-lock ((record-apply-lock base))
             (sb-thread:with-recursive-lock ((record-apply-lock fork))
               (%promote-fork node base fork id s))))
      (dolist (l locks) (bt:release-lock l)))))

(defun %promote-fork (node base fork id s)
  (let* ((own (reverse (fork-own-segment fork)))
         (winner (record-fork-operator fork))
         (cut (%updates-above base s))
         (tmp nil) (path nil) (offs nil))
    (unless (eq (record-fork-base fork) base) (fail "fork of ~a is not built on its base" (subseq id 0 8)))
    (when (node-data-dir node)
      (ensure-directories-exist (node-data-dir node))
      (multiple-value-setq (tmp path offs) (%write-promoted-file node base s own))
      (when cut
        (ensure-directories-exist (superseded-dir node))
        (with-open-file (out (merge-pathnames (format nil "deposed_~a_~a.~a.json" (subseq id 0 16) (1+ s) (get-universal-time)) (superseded-dir node))
                             :direction :output :if-exists :supersede :external-format :latin-1)
          (format out "[~{~s~^,~%~}]~%" (mapcar (lambda (u) (base64-encode (up:encode-update u))) (reverse cut))))))
    ;; Other forks: one that inherits a part being cut loses what it stands on.
    (dolist (f (forks-of node id))
      (when (and (not (eq f fork)) (> (record-fork-seq f) s))
        (let ((name (record-file-name f)))
          (retire-fork node f :superseded t)
          (set-aside-file node name))))
    (when tmp (uiop:rename-file-overwriting-target tmp path) (ignore-errors (fsync-dir (node-data-dir node))))
    (sb-thread:with-recursive-lock ((record-ladder-lock base))
      (let ((cold (record-cold base)))
        (when cold (setf (record-cold base) (%cut-cold cold s))))
      (setf (record-hot base) (record-hot fork)
            (record-ledger base) (record-ledger fork)
            (record-ckpt-repair base) nil
            (record-checkpoints base) (remove-if (lambda (c) (> (car c) s)) (record-checkpoints base))
            (record-rung-cache base) (remove-if (lambda (c) (> (car c) s)) (record-rung-cache base)))
      (dolist (r (record-ladder base))
        (when (> r s) (ignore-errors (delete-file (rung-path base r)))))
      (setf (record-ladder base) (remove-if (lambda (r) (> r s)) (record-ladder base)))
      (when (> (record-ckpt-persisted base) s)
        (when (record-ckpt-path base) (ignore-errors (delete-file (record-ckpt-path base))))
        (setf (record-ckpt-persisted base) -1))
      (index-record base)
      (setf (record-persisted base) (if offs (length offs) 0) (record-line-offsets base) offs (record-file-base base) 0))
    (clear-rotation node base)
    (setf (record-owned-p base) (equalp winner (node-pubkey node))
          (record-reserves base) (record-reserves fork) (record-pinned base) nil
          (record-offers base) (record-offers fork) (record-last-event-id base) (record-last-event-id fork)
          ;; a thread that still holds the fork may sign nothing on it (APPEND-OPERATION asks again)
          (record-owned-p fork) nil)
    (remhash (fork-key id winner) (node-ledgers node))
    ;; The dispute is over: what it left behind must not answer for the next one.
    (remhash id (node-reveals node)) (remhash id (node-rearms node))
    (dolist (table (list (node-confiscation-heights node) (node-confiscation-height-probes node) (node-refused node)
                         (node-signed-confiscations node) (node-seen-confiscations node) (node-arm-manifests node)
                         (node-dispute-notes node)))
      (remhash id table))
    (remhash (cons (node-pubkey node) id) *confiscation-ladders*)
    (bt:with-lock-held (*rebuild-misses-lock*) (remhash (cons (node-pubkey node) id) *rebuild-misses*))
    (remhash (side-key id winner) (node-side-forks node))
    (when (node-data-dir node)
      (save-side-forks node)
      (dolist (name (list (record-file-name fork) (format nil "reveals_~a.json" (subseq id 0 16)) (rearms-file-name id)
                          (format nil "lottery_~a.sexp" (subseq id 0 16))))
        (set-aside-file node name)))
    (when (record-owned-p base) (release-pledges node id))
    ;; A state a replay made, checked against the live one, so a restart need not replay the dispute.
    (let ((tip-seq (lg:ledger-sequence (record-ledger base))))
      (handler-case
          (let ((r (%replay-at base tip-seq :below t)))
            (unless (string= (lg:encode-state r) (lg:encode-state (record-ledger base)))
              (log! node "PROMOTION of ~a: its fork's state at ~a differs from a replay of its chain; keeping the replay (our fault, no one accused)"
                    (subseq id 0 8) tip-seq)
              (setf (record-ledger base) (lg:copy-ledger r)))
            (push (cons tip-seq r) (record-checkpoints base))
            (persist-checkpoint node base))
        (error (e) (log! node "promotion of ~a: no checkpoint at ~a (~a)" (subseq id 0 8) tip-seq e))))
    (log! node "ledger ~a continues under ~a: its fork from seq ~a is the ledger now, at seq ~a~@[ (~a updates of the deposed operator set aside)~]"
          (subseq id 0 8) (subseq (bytes->hex winner) 0 16) s (lg:ledger-sequence (record-ledger base)) (and cut (length cut)))
    t))

(defun promote-acquired (node id-hex)
  "When a fork of ID-HEX holds its custody (ACQUIRE-BINDS-P) and its operator has begun a quorum
   whose vault exists (VAULT-ON-CHAIN-P), make it the ledger's base.  T when it was."
  (let* ((base (and id-hex (find-record node id-hex)))
         (fork (and base (not (record-fork-p base))
                    (find-if (lambda (f) (and (rotated-acquire-p f) (acquire-binds-p node f) (vault-on-chain-p node (rotated-acquire-p f))))
                             (forks-of node id-hex)))))
    (when fork
      (let ((first-own (first (last (fork-own-segment fork)))))
        (if (same-update-p first-own (record-update-at base (up:update-seq first-own)))
            ;; killed after the base's rename: only the fork's file is left to set aside
            (progn (setf (record-owned-p fork) nil)
                   (remhash (fork-key id-hex (record-fork-operator fork)) (node-ledgers node))
                   (set-aside-file node (record-file-name fork))
                   t)
            (handler-case (promote-fork node base fork)
              (error (e) (log! node "ledger ~a: its acquired fork could not become its base: ~a" (subseq id-hex 0 8) e) nil)))))))

(defun promote-all (node)
  (let ((ids '()))
    (loop for r being the hash-values of (node-ledgers node) when (record-fork-p r) do (pushnew (record-fork-of r) ids :test #'string=))
    (dolist (id ids) (promote-acquired node id))))

;;; ---------------------------------------------------------------------------
;;; Following a custody change from the relays

(defun relay-updates-of-type (node id-hex type)
  "The updates of TYPE the relays hold of ID-HEX, whoever signed them (the signatures verified)."
  (remove-if-not
   (lambda (u) (and (string= (bytes->hex (up:update-ledger-id u)) id-hex) (eq (%op-type u) type) (up:verify-operator-signature u)))
   (mapcar #'w:event->update
           (bus:bus-fetch (node-bus node)
                          (flt:make-filter :kinds (list w:+kind-update+)
                                           :tags (list (cons "d" (list (subseq id-hex 0 16)))
                                                       (cons "t" (list (princ-to-string (op:discriminant type))))))))))

(defun fork-from-relays (node base operator &optional before)
  "OPERATOR's fork of BASE's ledger rebuilt from the relays, when we hold none: the fork its newest
   DisputeEnter (below sequence BEFORE) opens, if that chains to BASE, caught up.  Never an older one
   of its: after two custody changes the second winner's fork of the first dispute, long yielded,
   chains to a replica that has followed neither.  A member asked to consent to a custodian's
   quorum long after the dispute (or one that never replicated it) has no other way to it.  NIL when
   the relays do not hold it."
  (or (find-fork node (record-id-hex base) operator)
      (unless (relay-blind-p node (record-id-hex base))
        (let* ((id (record-id-hex base))
               (enters (remove-if-not (lambda (u) (and (equalp (up:update-operator-id u) operator) (or (null before) (< (up:update-seq u) before))))
                                       (relay-updates-of-type node id :dispute-enter))))
          (when (and enters (some (lambda (u) (> (op:field (op:update-op u) :last-valid-sequence) (lg:ledger-sequence (record-ledger base)))) enters))
            (catch-up node base))
          (let ((enter (first (sort enters #'> :key #'up:update-seq))))
            (when (and enter (chains-to-base-p base enter))
              (let ((fork (make-fork node base (op:field (op:update-op enter) :last-valid-sequence) operator)))
                (loop while (plusp (catch-up-fork node fork)))
                (cond ((plusp (length (fork-own-segment fork)))
                       (save-record node fork)
                       (log! node "fork of ~a by ~a rebuilt from the relays, to seq ~a" (subseq id 0 8)
                             (subseq (bytes->hex operator) 0 8) (lg:ledger-sequence (record-ledger fork)))
                       fork)
                      (t (remhash (fork-key id operator) (node-ledgers node)) nil)))))))))

(defun adopt-custodian (node rec)
  "REC, a replica just built from its first operator's updates: follow its ledger past every custody
   change the relays show and our chain view confirms."
  (loop repeat 16
        while (let ((id (record-id-hex rec)))
                (dolist (u (sort (relay-updates-of-type node id :dispute-acquire) #'< :key #'up:update-seq))
                  (let ((who (up:update-operator-id u)))
                    (unless (or (equalp who (lg:ledger-operator-key (record-ledger rec))) (find-fork node id who)
                                (record-seq-of-hash rec (up:chain-hash u)))
                      (ignore-errors (fork-from-relays node rec who (up:update-seq u))))))
                (promote-acquired node id))
        do (catch-up node rec)))

(defun joining-ledger (node)
  "The ledger of ours a QuorumJoin goes on: our own while it can take one; else another we operate that
   can.  A ledger past its quorum_expiry, or whose custody moved, takes none, and a ledger we have
   just acquired (no quorum yet: our signature alone) does: on signet every ledger's quorum had
   lapsed, and no winner could have been consented to by anyone (December 2026)."
  (flet ((takes-join-p (r)
           (and (record-owned-p r)
                (if (record-fork-p r) (and (custody-acquired-p r) (acquire-binds-p node r)) (null (custody-moved-to node r)))
                (nth-value 4 (lg:cosign-requirement (record-ledger r) (list :type :quorum-join) (height node))))))
    (let ((own (own-ledger node)))
      (cond ((and own (takes-join-p own)) own)
            ((loop for r being the hash-values of (node-ledgers node) when (takes-join-p r) return r))
            (t own)))))

;;; ---------------------------------------------------------------------------
;;; The acquisition rotation

(defparameter *acquisition-consent-margin* 432
  "A consent counts toward an acquisition's quorum while its commitment runs at least this many blocks
   past our tip: the vault is funded before its QuorumBegin can be cosigned, and one funded for a
   quorum that then lapses is reachable only through its post-expiry tiers.  Below 1000: that is all
   a deposits-rust member ever commits to, whatever it is asked for.")
(defparameter *acquisition-outsiders-per-pass* 8 "Operators outside the old quorum asked for consent in one pass.")
(defparameter *acquisition-membership-blocks* 4320 "The membership an acquisition asks its members for.")
(defparameter *acquisition-min-feerate* 2 "sat/vB, the least the spend of a claim output pays.")
(defparameter *acquisition-async* nil "Drive each acquisition on its own thread (the daemon sets it; tests drive inline).")
(defvar *acquisition-plans* (make-hash-table :test #'equalp :synchronized t) "(node pubkey . ledger id) -> plan (see PLAN-ACQUISITION).")
(defvar *acquisition-asked* (make-hash-table :test #'equalp :synchronized t)
  "(node pubkey . ledger id) -> members asked for consent since we started: each is asked once before we settle for fewer.")
(defvar *acquisition-locks* (make-hash-table :test #'equalp :synchronized t))
(defvar *acquisition-notes* (make-hash-table :test #'equalp :synchronized t) "(node pubkey . ledger id) -> the last state logged.")

(defun acquisition-key (node id-hex) (cons (node-pubkey node) id-hex))

(defun note-acquisition (node id-hex fmt &rest args)
  "Log ID-HEX's acquisition state when it changed."
  (let ((m (apply #'format nil fmt args)) (k (acquisition-key node id-hex)))
    (unless (equal m (gethash k *acquisition-notes*))
      (setf (gethash k *acquisition-notes*) m)
      (log! node "acquisition of ~a: ~a" (subseq id-hex 0 8) m))))

(defun acquisition-plan-file (node id-hex)
  (and (node-data-dir node) (merge-pathnames (format nil "acquisition_~a.sexp" (subseq id-hex 0 16)) (node-data-dir node))))

(defun save-acquisition-plan (node id-hex plan)
  "Keep PLAN, durably, before anything in it is broadcast: once the claim output is spent, only the
   plan says whose vault it went to."
  (setf (gethash (acquisition-key node id-hex) *acquisition-plans*) plan)
  (let ((f (acquisition-plan-file node id-hex)))
    (when f
      (ensure-directories-exist f)
      (let ((tmp (make-pathname :type "tmp" :defaults f)))
        (with-open-file (out tmp :direction :output :if-exists :supersede)
          (with-standard-io-syntax (prin1 plan out))
          (fsync-stream out))
        (uiop:rename-file-overwriting-target tmp f)
        (fsync-dir (node-data-dir node)))))
  plan)

(defun acquisition-plan (node id-hex)
  (or (gethash (acquisition-key node id-hex) *acquisition-plans*)
      (let ((f (acquisition-plan-file node id-hex)))
        (when (and f (probe-file f))
          (setf (gethash (acquisition-key node id-hex) *acquisition-plans*)
                (with-open-file (in f) (with-standard-io-syntax (let ((*read-eval* nil)) (read in)))))))))

(defun clear-acquisition-plan (node id-hex)
  (remhash (acquisition-key node id-hex) *acquisition-plans*)
  (remhash (acquisition-key node id-hex) *acquisition-asked*)
  (when (acquisition-plan-file node id-hex)
    (set-aside-file node (file-namestring (acquisition-plan-file node id-hex)))))

(defun acquisition-deadline (fork)
  "The block by which FORK's acquisition rotation is due (DEP-06 §Phase 4): its DisputeAcquire's
   block_height plus the service_response_blocks governing it, the same clock the residue runs on."
  (let* ((acq (record-latest fork :dispute-acquire))
         (terms (sort (append (copy-list (record-updates-of fork :quorum-add-member)) (copy-list (record-updates-of fork :quorum-begin)))
                      #'< :key #'up:update-seq)))
    (+ (up:update-block-height acq) (fr::governing-service-response-blocks terms (up:update-seq acq)))))

(defun acquisition-candidates (node rec)
  "(values FIRST OTHERS): whom to ask into the quorum of REC, a ledger we took custody of.  FIRST is
   the quorum it had when the dispute began; OTHERS every other operator or member of a ledger we
   hold, or that the relays advertise (a quorum of three leaves the winner two: its third is always
   an outsider).  Never us, nor an operator this ledger was taken from."
  (let* ((qb (record-latest rec :quorum-begin)) (us (node-pubkey node))
         (deposed (cons (op:field (op:update-op (record-update-at rec 0)) :operator-id)
                        (loop for u in (record-updates-of rec :dispute-acquire) collect (op:field (op:update-op u) :new-custodian))))
         (barred (cons us deposed))
         (first (and qb (op:field (op:update-op qb) :quorum-members)))
         (others '()))
    (loop for r being the hash-values of (node-ledgers node)
          do (let ((l (record-ledger r)))
               (dolist (k (cons (lg:ledger-operator-key l) (mapcar #'lg:member-pubkey (lg:ledger-quorum-members l))))
                 (when k (pushnew k others :test #'equalp)))))
    (dolist (k (advertised-operators node)) (pushnew k others :test #'equalp))
    (flet ((ok (k) (not (member k barred :test #'equalp))))
      (values (remove-if-not #'ok first)
              (sort (remove-if-not (lambda (k) (and (ok k) (not (member k first :test #'equalp)))) others)
                    #'string< :key #'bytes->hex)))))

(defun advertised-operators (node)
  "The operators whose ledgers the relays advertise on our network (Kind 39100, tag o).  A lead only:
   the event proves nothing, and a seat takes the key's own consent signature."
  (remove-duplicates
   (loop for e in (ignore-errors (bus:bus-fetch (node-bus node) (flt:make-filter :kinds (list w:+kind-advertisement+)
                                                                                  :tags (list (cons "n" (list (node-network node)))))))
         for o = (ev:first-tag-value e "o")
         for k = (and (stringp o) (= (length o) 66) (ignore-errors (hex->bytes o)))
         when k collect k)
   :test #'equalp))

(defun live-consents (node rec margin)
  (loop with h = (height node)
        for m in (lg:ledger-next-quorum-members (record-ledger rec))
        for until = (lg:member-membership-until m)
        when (or (null until) (> until (+ h margin))) collect (lg:member-pubkey m)))

(defun ask-consents (node rec keys)
  "Ask KEYS into REC's next quorum, all at once; each that consents is staged.  A member's silence
   costs its own wait only."
  (let* ((l (record-ledger rec))
         ;; The depositors' dormancy terms are the members' declarations; a quorum that declares none
         ;; resets them to the defaults.
         (terms (append (let ((b (lg::ledger-dormancy-blocks l))) (and b (/= b 26280) (list :dormancy-blocks b)))
                        (let ((b (lg::ledger-dormancy-notice-blocks l))) (and b (/= b 2016) (list :dormancy-notice-blocks b)))))
         (ask (lambda (k)
                (handler-case (apply #'add-member node rec k :membership-blocks *acquisition-membership-blocks* terms)
                  (error (e) (log! node "~a: no consent from ~a: ~a" (subseq (record-id-hex rec) 0 8) (subseq (bytes->hex k) 0 8) e) nil)))))
    (if *acquisition-async*
        (mapc #'bt:join-thread (mapcar (lambda (k) (bt:make-thread (lambda () (funcall ask k)) :name "acquisition-consent")) keys))
        (mapc ask keys))))

(defun stage-quorum (node rec margin)
  "Collect the consents REC's next quorum needs and cut the staged set to the quorum they seat
   (TRIM-STAGED).  Everyone of the quorum it had is asked once before we settle for fewer; others only
   when those seat none."
  (multiple-value-bind (first others) (acquisition-candidates node rec)
    (let* ((k (acquisition-key node (record-id-hex rec))))
      (labels ((live () (live-consents node rec margin))
               (missing (keys) (remove-if (lambda (m) (member m (live) :test #'equalp)) keys))
               (unasked (keys) (remove-if (lambda (m) (member m (gethash k *acquisition-asked*) :test #'equalp)) keys))
               (ask (keys) (when keys
                             (ask-consents node rec keys)
                             (setf (gethash k *acquisition-asked*) (union keys (gethash k *acquisition-asked*) :test #'equalp)))))
        (let ((new (unasked (missing first))))
          (ask (if (< (length (live)) 3) (missing first) new)))
        ;; outsiders a few at a time, the ones not yet asked first, then everyone again
        (when (< (length (live)) 3)
          (unless (unasked (missing others))
            (setf (gethash k *acquisition-asked*) (set-difference (gethash k *acquisition-asked*) others :test #'equalp)))
          (let ((next (unasked (missing others)))) (ask (subseq next 0 (min (length next) *acquisition-outsiders-per-pass*)))))
        (when (< (length (live)) 3)
          (fail "only ~a members consent to its new quorum (3 needed)" (length (live))))
        ;; consents inside the margin go with the rest TRIM-STAGED drops
        (dolist (m (mapcar #'lg:member-pubkey (lg:ledger-next-quorum-members (record-ledger rec))))
          (unless (member m (live) :test #'equalp)
            (append-operation node rec (list :type :quorum-remove-member :quorum-member m
                                             :operator-signature (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0)))))
        (trim-staged node rec)))))

(defun acquisition-amounts (ledger vault-msats)
  "How VAULT-MSATS divide into (values reserves collateral): in the proportion the ledger had, but
   reserves never below what it owes, and collateral never below the floor the staged members ask
   (DEP-05).  Signals when the vault cannot do both."
  (let* ((r (lg:ledger-reserves-amount ledger)) (c (lg:ledger-collateral-amount ledger))
         (owed (lg:total-obligations ledger))
         (floor-c (ceiling (* vault-msats (lg:collateral-floor-bps (lg:ledger-next-quorum-members ledger))) 10000))
         (coll (if (plusp (+ r c)) (floor (* vault-msats c) (+ r c)) 0))
         (coll (max floor-c (min coll (- vault-msats owed)))))
    (when (< (- vault-msats coll) owed)
      (fail "the claim's ~a msat cannot hold the ~a owed and ~a collateral" vault-msats owed floor-c))
    (values (- vault-msats coll) coll)))

(defun acquisition-spend (node claim sats vault-spk fee)
  "The signed key-path spend of the claim output (CLAIM:0, SATS, our key) into VAULT-SPK."
  (let* ((unsigned (btx:parse-tx (bw:make-reader
                                  (btx:serialize-tx
                                   (btx:make-tx :version 2 :locktime 0 :segwit-p t
                                                :inputs (list (btx:make-txin :prev-hash claim :prev-index 0 :script (octets) :sequence rot:+sequence-rbf+))
                                                :outputs (list (btx:make-txout :value (- sats fee) :script vault-spk))
                                                :witnesses (list nil))))))
         (prevouts (vector (cons sats (lot:key-path-spk (up:x-only (node-pubkey node))))))
         (tx (attach-key-path-witness unsigned 0 (key-path-signature node unsigned 0 prevouts))))
    (unless (rot:verify-spend tx 0 prevouts) (fail "the claim output's spend does not verify"))
    tx))

(defconstant +acquisition-spend-vbytes+ 111 "One key-path input, one taproot output.")

(defun plan-acquisition (node fork claim)
  "FORK's staged quorum and the spend of its claim output CLAIM:0 into that quorum's vault, saved."
  (let* ((id (record-id-hex fork))
         (info (or (and (node-chain-fn node) (funcall (node-chain-fn node) claim 0))
                   (fail "the claim output ~a:0 is spent or unknown to our chain view, and no plan of ours spent it" (txid-hex claim))))
         (sats (getf info :value-sats)) (ours (lot:key-path-spk (up:x-only (node-pubkey node)))))
    (unless (plusp (or (getf info :confirmations) 0)) (fail "the claim ~a is not confirmed yet" (txid-hex claim)))
    (when (and (getf info :spk) (not (equalp (getf info :spk) ours)))
      (fail "the claim output ~a:0 does not pay our key" (txid-hex claim)))
    (let* ((reserves (progn (setf (record-pinned fork) nil)
                            (prepare-quorum node fork :expiry-blocks *acquisition-membership-blocks*)))
           (expiry (cdr (record-pinned fork)))
           (feerate (max *acquisition-min-feerate* (or (ignore-errors (median-feerate node (height node))) 0)))
           (fee (* feerate +acquisition-spend-vbytes+))
           (tx (acquisition-spend node claim sats (rs:reserves-spk reserves) fee)))
      (acquisition-amounts (record-ledger fork) (* 1000 (- sats fee)))   ; or signal before spending anything
      (save-acquisition-plan node id (list :claim (bytes->hex claim) :sats sats :fee fee
                                           :members (mapcar #'bytes->hex (rs:reserves-members reserves))
                                           :ledger-hash (bytes->hex (rs:reserves-ledger-hash reserves))
                                           :expiry expiry :ruleset (rs:reserves-ruleset reserves)
                                           :height (height node)
                                           :txs (list (bytes->hex (btx:serialize-tx tx))))))))

(defun plan-reserves (node plan)
  (rs:build-reserves :operator (node-pubkey node) :members (mapcar #'hex->bytes (getf plan :members))
                     :ledger-hash (hex->bytes (getf plan :ledger-hash)) :quorum-expiry (getf plan :expiry)
                     :ruleset (getf plan :ruleset) :network (intern (string-upcase (node-network node)) :keyword)))

(defun acquisition-min-confs (node)
  "Confirmations every cosigner will ask of the vault (DEP-03: 6 on mainnet, 3 on signet, 1 on regtest)."
  (max 1 (node-min-confs node)
       (let ((n (string-downcase (node-network node))))
         (cond ((member n '("mainnet" "bitcoin" "main") :test #'string=) 6) ((string= n "regtest") 1) (t 3)))))

(defun drive-acquisition-spend (node id plan)
  "The plan's transaction that confirmed, as (txid sats), or NIL while none has: the newest is
   rebroadcast, and replaced at a higher fee every *RUNG-BUMP-BLOCKS* blocks it stays unconfirmed."
  (let* ((txs (mapcar (lambda (h) (btx:parse-tx (bw:make-reader (hex->bytes h)))) (getf plan :txs)))   ; newest first
         (infos (mapcar (lambda (tx) (funcall (node-chain-fn node) (btx:tx-txid tx) 0)) txs))
         (seen (position-if (lambda (i) (and i (plusp (or (getf i :confirmations) 0)))) infos)))
    (cond (seen
           (let ((confs (getf (nth seen infos) :confirmations)) (want (acquisition-min-confs node)))
             (if (>= confs want)
                 (list (btx:tx-txid (nth seen txs)) (getf (nth seen infos) :value-sats))
                 (progn (note-acquisition node id "its vault ~a:0 has ~a of ~a confirmations" (txid-hex (btx:tx-txid (nth seen txs))) confs want) nil))))
          (t
           (when (>= (- (height node) (getf plan :height)) *rung-bump-blocks*)
             (let ((fee (max (+ (getf plan :fee) (* 2 +acquisition-spend-vbytes+)) (floor (* 3 (getf plan :fee)) 2))))
               ;; never past 2% of what is being moved
               (when (<= fee (floor (getf plan :sats) 50))
                 (let ((tx (acquisition-spend node (hex->bytes (getf plan :claim)) (getf plan :sats) (rs:reserves-spk (plan-reserves node plan)) fee)))
                   (setf plan (copy-list plan)
                         (getf plan :txs) (cons (bytes->hex (btx:serialize-tx tx)) (getf plan :txs))
                         (getf plan :fee) fee (getf plan :height) (height node))
                   (save-acquisition-plan node id plan)
                   (push tx txs)))))
           (if (or (some #'identity infos) (funcall (node-chain-fn node) (hex->bytes (getf plan :claim)) 0))
               (note-acquisition node id "spending its claim output into its new vault: ~a" (txid-hex (btx:tx-txid (first txs))))
               (note-acquisition node id "its claim output ~a:0 is spent, and by none of our ~a transactions" (txid-hex (hex->bytes (getf plan :claim))) (length txs)))
           (broadcast node (first txs))
           nil))))

(defun record-acquisition (node fork plan vault)
  "FORK's QuorumBegin over VAULT, (txid sats), confirmed."
  (let ((reserves (plan-reserves node plan)) (members (mapcar #'hex->bytes (getf plan :members))))
    (when (<= (getf plan :expiry) (height node))
      (fail "its vault ~a:0 was funded for a quorum whose expiry ~a has passed unrecorded; it can be spent only through that vault's own tiers"
            (txid-hex (first vault)) (getf plan :expiry)))
    ;; whoever else was staged meanwhile is not in the vault
    (dolist (m (mapcar #'lg:member-pubkey (lg:ledger-next-quorum-members (record-ledger fork))))
      (unless (member m members :test #'equalp)
        (append-operation node fork (list :type :quorum-remove-member :quorum-member m
                                          :operator-signature (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0)))))
    (setf (record-pinned fork) (cons reserves (getf plan :expiry)))
    (multiple-value-bind (r c) (acquisition-amounts (record-ledger fork) (* 1000 (second vault)))
      (begin-quorum node fork :funding-txid (first vault) :funding-vout 0 :amount-msats r :collateral-msats c))))

(defun drive-acquisition (node fork)
  "One pass of FORK's acquisition rotation.  :RECORDED once its QuorumBegin is; else the step it waits
   at, or a signalled reason."
  (let* ((id (record-id-hex fork)) (acq (nth-value 1 (fork-op fork :dispute-acquire)))
         (claim (op:field acq :claim-txid))
         (plan (let ((p (acquisition-plan node id)))
                 ;; a plan of an earlier custody of this ledger says nothing of this one
                 (if (and p (not (equalp (hex->bytes (getf p :claim)) claim))) (progn (clear-acquisition-plan node id) nil) p))))
    (unless (node-chain-fn node) (fail "no chain view"))
    (unless plan
      (unless (gethash (acquisition-key node id) *acquisition-notes*)
        (note-acquisition node id "collecting consents for its new quorum (due by block ~a)" (acquisition-deadline fork)))
      ;; nothing asked of anyone for a claim output that is not there to spend
      (unless (funcall (node-chain-fn node) claim 0)
        (fail "the claim output ~a:0 is spent or unknown to our chain view, and no plan of ours spent it" (txid-hex claim)))
      (stage-quorum node fork *acquisition-consent-margin*)
      (setf plan (plan-acquisition node fork claim)))
    (let ((vault (drive-acquisition-spend node id plan)))
      (cond ((null vault) :funding)
            (t (let ((u (record-acquisition node fork (acquisition-plan node id) vault)))
                 (clear-acquisition-plan node id)
                 (note-acquisition node id "its quorum began at seq ~a over ~a:0 (~a sats); due by block ~a, now ~a"
                                   (up:update-seq u) (txid-hex (first vault)) (second vault) (acquisition-deadline fork) (height node))
                 (promote-acquired node id)
                 :recorded))))))

(defun acquired-exits-due-p (node rec)
  "REC, ours, is in the first quorum after we took custody of it, and exits are due (DEP-20)."
  (let* ((qbs (record-updates-of rec :quorum-begin)) (acq (record-latest rec :dispute-acquire)))
    (and acq qbs (> (up:update-seq (first qbs)) (up:update-seq acq))
         (or (null (cdr qbs)) (< (up:update-seq (second qbs)) (up:update-seq acq)))
         (null (let ((r (pending-rotation node rec))) (and r (getf r :qb-seq))))
         (lg:due-exits (record-ledger rec) (height node) (height node))
         t)))

(defun settle-acquired-exits (node rec)
  "The rotation that pays the exits REC's deposed operator left due: an acquisition's own QuorumBegin
   settles none (it spends no vault, DEP-20 §3), so the new quorum rotates once, at once."
  (let ((members (mapcar #'lg:member-pubkey (lg:ledger-quorum-members (record-ledger rec)))))
    (ask-consents node rec (remove-if (lambda (m) (member m (live-consents node rec 72) :test #'equalp)) members))
    (trim-staged node rec)
    (setf (record-pinned rec) nil)
    (rotate-vault node rec)
    (let ((u (begin-quorum node rec)))
      (log! node "acquisition of ~a: its due exits settle in the rotation at seq ~a" (subseq (record-id-hex rec) 0 8) (up:update-seq u))
      u)))

(defun drive-acquisition-rotations (node)
  "DEP-06 §Phase 4: every ledger we took custody of and have not yet given a quorum, however long ago,
   one step further; then any exits it left due."
  (promote-all node)
  (let ((work '()))
    (loop for r being the hash-values of (node-ledgers node)
          do (cond ((not (record-owned-p r)))
                   ((record-fork-p r)
                    (when (and (custody-acquired-p r) (acquire-binds-p node r)) (push (cons r #'drive-acquisition) work)))
                   ((acquired-exits-due-p node r) (push (cons r #'settle-acquired-exits) work))))
    (loop for (r . fn) in work
          do (let* ((r r) (fn fn) (id (record-id-hex r)) (k (acquisition-key node id))
                    (lock (sb-ext:with-locked-hash-table (*acquisition-locks*)
                            (or (gethash k *acquisition-locks*) (setf (gethash k *acquisition-locks*) (bt:make-lock "acquisition"))))))
               (flet ((drive ()
                        (when (bt:acquire-lock lock nil)
                          (unwind-protect
                               ;; ADVERSARY :withhold-acquisition-rotation — a winner that keeps custody and
                               ;; gives the ledger no quorum, as cl did until 2026-12 (signet's freeze).
                               (unless (getf (node-adversary node) :withhold-acquisition-rotation)
                                 (handler-case (funcall fn node r)
                                   (error (e)
                                     (note-acquisition node id "~a~@[ (OVERDUE: due by block ~a)~]; retrying" e
                                                       (and (record-fork-p r)
                                                            (let ((d (acquisition-deadline r))) (and (> (height node) d) d)))))))
                            (bt:release-lock lock)))))
                 (if *acquisition-async* (bt:make-thread #'drive :name "acquisition") (drive)))))
    (length work)))
