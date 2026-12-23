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
;;;;   6. the residue: what the confiscation left unpaid is credited, cosigned by the new quorum;
;;;;   7. the exits due (DEP-20): a QuorumBegin with no current vault settles none, so an ordinary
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
                (or (funcall (node-chain-fn node) txid (op:field o :new-outpoint-vout))
                    (and (node-tx-confs-fn node)
                         (let ((c (funcall (node-tx-confs-fn node) txid))) (and c (plusp c))))))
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
   (lambda (u) (and u (string= (bytes->hex (up:update-ledger-id u)) id-hex) (eq (%op-type u) type)
                    (ignore-errors (up:verify-operator-signature u))))
   (mapcar (lambda (e) (ignore-errors (w:event->update e)))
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
   quorum that then lapses is reachable only through its own tiers (PLAN-RESCUE).  Below 1000: that is
   all a deposits-rust member ever commits to, whatever it is asked for.  The same in deposits-rust.")
(defparameter *acquisition-outsiders-per-pass* 8 "Operators outside the old quorum asked for consent in one pass.")
(defparameter *acquisition-membership-blocks* 4320 "The membership an acquisition asks its members for.")
(defparameter *acquisition-min-feerate* 2 "sat/vB, the least the spend of a claim output pays by choice.")
(defparameter *min-member-collateral-msats*
  (ignore-errors (parse-integer (or (uiop:getenv "CLD_MIN_MEMBER_COLLATERAL_MSATS") "")))
  "DEP-05 min_member_collateral, what an outsider must have at stake to be seated in an acquisition's
   quorum; NIL: the default, a third of the claim output (OUTSIDER-COLLATERAL-FLOOR).")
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
  (release-pledges node (acquisition-coin-holder id-hex))
  (when (acquisition-plan-file node id-hex)
    (set-aside-file node (file-namestring (acquisition-plan-file node id-hex)))))

(defun acquisition-deadline (fork)
  "The block by which FORK's acquisition rotation is due (DEP-06 §Phase 4): its DisputeAcquire's
   block_height plus the service_response_blocks governing it, the same clock the residue runs on."
  (let* ((acq (record-latest fork :dispute-acquire))
         (terms (sort (append (copy-list (record-updates-of fork :quorum-add-member)) (copy-list (record-updates-of fork :quorum-begin)))
                      #'< :key #'up:update-seq)))
    (+ (up:update-block-height acq) (fr::governing-service-response-blocks terms (up:update-seq acq)))))

;;; Whom the winner seats (DEP-06 §Phase 4, "Whom it seats").  The vault holds every depositor's funds,
;;; and an outsider is a stranger: an advertisement costs nothing and neither does a key.

(defun shuffled (list)
  "LIST in an order nobody outside can predict or grind for: a key chosen to sort first gains nothing."
  (let ((keyed (mapcar (lambda (x) (cons (random-aux) x)) list)))
    (mapcar #'cdr (sort keyed #'bytes< :key #'car))))

(defun seat-acquisition (former outsiders)
  "DEP-06 §Phase 4: the members a winner seats, from FORMER (those of the quorum the dispute ended that
   consent, in order) and OUTSIDERS (operators outside it that consent and have the collateral, in the
   winner's random order).  Three former members or more seat a quorum by themselves, the largest valid
   size; fewer are completed to the smallest one (3), never past it.  With no former member the
   outsiders alone would meet the new vault's tier-0 threshold, so nobody is seated.  (values seats
   missing): SEATS NIL while it cannot be met, MISSING the outsiders it still needs.  Shared with
   deposits-rust; vector acquisition_quorum.json, `seats`."
  (let* ((smallest (first lg:+valid-quorum-sizes+)) (need (- smallest (length former)))
         (threshold (lg:majority-threshold (1+ smallest))))
    (cond ((<= need 0) (values (lg:seat-consenting '() former) 0))
          ((>= need threshold) (values nil 0))
          ((< (length outsiders) need) (values nil (- need (length outsiders))))
          (t (values (append former (subseq outsiders 0 need)) 0)))))

(defun acquisition-candidates (node rec)
  "(values FORMER OTHERS): whom to ask into the quorum of REC, a ledger we took custody of.  FORMER is
   the quorum it had when the dispute began; OTHERS, every other operator of a ledger we hold, shuffled,
   and then those the relays advertise, shuffled.  Never us, nor an operator this ledger was taken from.
   A ledger we hold is one we replicate and have checked; an advertisement is a lead that costs its
   author nothing, and a devnet's relay carried 568 of them, nearly all from nodes long stopped: drawn
   from one shuffle of them all, the one live operator whose ledger the winner itself cosigned was
   never asked before the rotation was due (regtest 1216-smoke2, quorum-freeze-outsider)."
  (let* ((qb (record-latest rec :quorum-begin)) (us (node-pubkey node))
         (deposed (cons (op:field (op:update-op (record-update-at rec 0)) :operator-id)
                        (loop for u in (record-updates-of rec :dispute-acquire) collect (op:field (op:update-op u) :new-custodian))))
         (barred (cons us deposed))
         (former (and qb (op:field (op:update-op qb) :quorum-members)))
         (held '()) (leads '()))
    (loop for r being the hash-values of (node-ledgers node)
          do (let ((k (lg:ledger-operator-key (record-ledger r)))) (when k (pushnew k held :test #'equalp))))
    (dolist (a (advertised-ledgers node))
      (unless (member (car a) held :test #'equalp) (pushnew (car a) leads :test #'equalp)))
    (flet ((ok (k) (not (member k barred :test #'equalp))))
      (flet ((outside (keys) (shuffled (remove-if-not (lambda (k) (and (ok k) (not (member k former :test #'equalp)))) keys))))
        (values (remove-if-not #'ok former) (append (outside held) (outside leads)))))))

(defun advertised-ledgers (node)
  "((operator33 . ledger-id-hex) ...) the relays advertise on our network (Kind 39100, tags o and d).
   A lead only: the event proves nothing."
  (remove-duplicates
   (loop for e in (ignore-errors (bus:bus-fetch (node-bus node) (flt:make-filter :kinds (list w:+kind-advertisement+)
                                                                                  :tags (list (cons "n" (list (node-network node)))))))
         for o = (ev:first-tag-value e "o") for d = (ev:first-tag-value e "d")
         for k = (and (stringp o) (= (length o) 66) (ignore-errors (hex->bytes o)))
         when (and k (stringp d) (= (length d) 64)) collect (cons k d))
   :test #'equalp))

(defun vault-collateral (node operator qb)
  "The msats of collateral behind the QuorumBegin QB of a ledger OPERATOR operates, as our chain view
   shows it: a rung of it is confirmed and unspent at the script OPERATOR's key and QB's own fields give,
   and what it holds beyond the reserves, at most the collateral QB declares.  0 when any of that fails.
   Second value: that output, (txid vout)."
  (let ((spk (rs:reserves-spk (rs:build-reserves :operator operator :members (op:field qb :quorum-members)
                                                 :ledger-hash (op:field qb :ledger-hash) :quorum-expiry (op:field qb :quorum-expiry)
                                                 :ruleset (or (op:field qb :protocol-version) "cltv-offset-v2")
                                                 :network (intern (string-upcase (node-network node)) :keyword)))))
    (loop for txid in (fr:rotation-rungs qb)
          for info = (funcall (node-chain-fn node) txid (op:field qb :new-outpoint-vout))
          when info
            return (if (and (equalp (getf info :spk) spk) (>= (or (getf info :confirmations) 0) (acquisition-min-confs node)))
                       (values (max 0 (min (op:field qb :collateral-amount) (- (* 1000 (getf info :value-sats)) (op:field qb :amount))))
                               (list txid (op:field qb :new-outpoint-vout)))
                       0)
          finally (return 0))))

(defun operator-collateral (node operator &optional except)
  "The msats OPERATOR has at stake on ledgers of its own (DEP-05 min_member_collateral): the sum of
   VAULT-COLLATERAL over the newest QuorumBegin of each ledger we hold that it operates, or that the
   relays advertise as its, whose chain then has to prove that QuorumBegin (VERIFIED-LEDGER): its
   operator's signature alone let it declare depositors' reserves to be its own stake, in a QuorumBegin of
   a ledger that does not exist copied from the real one.  A vault counts once, however many ledgers name
   it, at the least any of them shows.  Not EXCEPT's."
  (let ((ids '()) (vaults (make-hash-table :test #'equalp)))
    (loop for r being the hash-values of (node-ledgers node)
          when (and (not (record-fork-p r)) (equalp (lg:ledger-operator-key (record-ledger r)) operator))
            do (pushnew (record-id-hex r) ids :test #'string=))
    (dolist (a (advertised-ledgers node)) (when (equalp (car a) operator) (pushnew (cdr a) ids :test #'string=)))
    (flet ((at-stake (qu) (if qu (handler-case (vault-collateral node operator (op:update-op qu)) (error () 0)) 0)))
      (loop for id in (remove except ids :test #'equal)
            for held = (find-record node id)
            do (multiple-value-bind (msats vault)
                   (if held
                       (at-stake (and (equalp (lg:ledger-operator-key (record-ledger held)) operator) (record-latest held :quorum-begin)))
                       ;; its whole chain is read only where the newest it signed shows something at stake
                       (if (plusp (at-stake (first (sort (remove-if-not (lambda (u) (equalp (up:update-operator-id u) operator))
                                                                        (ignore-errors (relay-updates-of-type node id :quorum-begin)))
                                                         #'> :key #'up:update-seq))))
                           (multiple-value-bind (l chain) (ignore-errors (verified-ledger (ledger-updates-from-relays node id) id))
                             (at-stake (and l (equalp (lg:ledger-operator-key l) operator)
                                            (find :quorum-begin chain :key #'%op-type :from-end t))))
                           0))
                 (when vault (setf (gethash vault vaults) (min msats (gethash vault vaults msats)))))))
    (loop for msats being the hash-values of vaults sum msats)))

(defun outsider-collateral-floor (claim-sats)
  "DEP-05 min_member_collateral for a seat in the quorum that will hold CLAIM-SATS: the operator's own
   figure, else a third of it (a quorum of three holds it)."
  (or *min-member-collateral-msats* (ceiling (* 1000 claim-sats) 3)))

;;; ---------------------------------------------------------------------------
;;; Whose seat a winner may take as consented, and a member may cosign (node behaviour, DEP-06 §Phase 4,
;;; "Whom it seats"; awaits decision 62 for any rule of validity).  Shared with deposits-rust
;;; (deposits-core seat_consent.rs); vector seat_consent_check.json.

(defun seat-consented-p (operator33 ledger-id-hex member33 consent blob blob-sig &key require-blob)
  "Whether a QuorumAddMember of MEMBER33 on LEDGER-ID-HEX, written by OPERATOR33, carries MEMBER33's own
   consent: CONSENT, BIP-340 under MEMBER33's x-only key of SHA256(\"COLLATERAL_CONSENT\" || OPERATOR33 ||
   LEDGER-ID-HEX as ASCII), what an operator checks of the answer it takes; and BLOB (the member-response),
   when there is one or REQUIRE-BLOB, names MEMBER33, OPERATOR33 and LEDGER-ID-HEX and verifies under it."
  (flet ((verifies (msg sig) (and (typep sig '(vector (unsigned-byte 8))) (= (length sig) 64)
                                  (ignore-errors (schnorr:schnorr-verify (up:x-only member33) msg sig)) t)))
    (and (= (length member33) 33)
         (verifies (sha256 (cat (ascii->bytes "COLLATERAL_CONSENT") operator33 (ascii->bytes ledger-id-hex))) consent)
         (if (or blob require-blob)
             (let ((tl (and blob (ignore-errors (tlv:decode blob)))))
               (and tl (equalp (cdr (assoc 2 tl)) member33) (equalp (cdr (assoc 3 tl)) operator33)
                    (equalp (cdr (assoc 4 tl)) (ascii->bytes ledger-id-hex))
                    (verifies (tagged-hash "deposits/quorum-member-response/v1" blob) blob-sig)))
             t))))

(defun stage-consented-p (rec update &key require-blob)
  "SEAT-CONSENTED-P of the QuorumAddMember UPDATE on REC's ledger, by its writer."
  (let ((o (op:update-op update)))
    (seat-consented-p (up:update-operator-id update) (record-id-hex rec) (op:field o :quorum-member)
                      (op:field o :quorum-member-signature) (op:field o :member-response) (op:field o :member-signature)
                      :require-blob require-blob)))

(defun latest-stage (rec member &optional (since -1))
  "The latest QuorumAddMember of MEMBER on REC above sequence SINCE, or NIL."
  (find-if (lambda (u) (and (> (up:update-seq u) since) (equalp (op:field (op:update-op u) :quorum-member) member)))
           (reverse (record-updates-of rec :quorum-add-member)) :from-end t))

(defun acquisition-seat-refusal (operator former seated stage-of)
  "DEP-06 §Phase 4, what a member asked to cosign a winner's first QuorumBegin checks of whom it seats
   (node behaviour; refusing is always allowed): none of SEATED is OPERATOR, the custodian, by x-only key
   (it never seats itself, and a fork point's quorum may hold it), and every one is of FORMER, the quorum
   at the fork point (by x-only key), or its stage (STAGE-OF: key -> whether its latest QuorumAddMember
   since the acquire carries its consent and a member-response that verify for this operator and ledger).
   The first that breaks it, as a refusal, or NIL."
  (loop for m in seated
        when (equalp (up:x-only m) (up:x-only operator))
          return (format nil "it seats ~a, the custodian's own key" (subseq (bytes->hex m) 0 16))
        unless (or (member (up:x-only m) (mapcar #'up:x-only former) :test #'equalp)
                   (funcall stage-of m))
          return (format nil "it seats ~a, which is not of the quorum at the fork point and whose consent does not verify"
                         (subseq (bytes->hex m) 0 16))))

(defun live-consents (node rec margin)
  "The staged members of REC whose commitment runs past our tip by MARGIN and whose stage carries their
   own consent, verified (SEAT-CONSENTED-P): the answers we took, in this pass or an earlier one, kept on
   the chain with what they were verified against.  One with no commitment recorded consented to nobody we
   can hold it to; a stage with a membership and no consent (written by us, or carried on our chain) is no
   consent at all (2026-12-23, RUN 4b: such a stranger was seated)."
  (loop with h = (height node)
        for m in (lg:ledger-next-quorum-members (record-ledger rec))
        for until = (lg:member-membership-until m)
        when (and until (> until (+ h margin))
                  (let ((u (latest-stage rec (lg:member-pubkey m)))) (and u (stage-consented-p rec u))))
          collect (lg:member-pubkey m)))

(defparameter *member-ledgers-asked* 3
  "At most this many of a member's ledgers are tried in one ask: each is a wait of its own when the
   member's node is down.")

(defun member-ledgers (node rec member &optional (advertised nil advertised-p))
  "The ledgers to ask MEMBER at for a seat in REC's quorum, in order: the one recorded for it in the
   quorum the dispute ended, then every other ledger we hold that it operates, then those the relays
   advertise as its (ADVERTISED, ADVERTISED-LEDGERS when not given).  Never REC itself.  A reference
   member answers a consent request only at a ledger it operates and records its QuorumJoin there:
   asked at REC's id (as we asked until 2026-12-16) it stayed silent, so a cl winner could never seat
   one (signet rehearsal that day: every Rust former member timed out)."
  (let* ((l (record-ledger rec)) (own (record-id-hex rec)) (ids '())
         (base (find-record node own)))
    (flet ((take (id) (when (and (stringp id) (= (length id) 64) (string/= id own)) (pushnew id ids :test #'string=))))
      (dolist (m (append (lg:ledger-quorum-at-fork l) (lg:ledger-quorum-members l)
                         (and base (not (eq base rec)) (lg:ledger-disputing-quorum (record-ledger base)))))
        (when (equalp (lg:member-pubkey m) member) (take (lg:member-ledger-id m))))
      (dolist (id (sort (loop for r being the hash-values of (node-ledgers node)
                              when (and (not (record-fork-p r)) (equalp (lg:ledger-operator-key (record-ledger r)) member))
                                collect (record-id-hex r))
                        #'string<))
        (take id))
      (dolist (a (if advertised-p advertised (advertised-ledgers node)))
        (when (equalp (car a) member) (take (cdr a)))))
    (let ((ids (nreverse ids)))
      (subseq ids 0 (min (length ids) *member-ledgers-asked*)))))

(defparameter *consent-poll-seconds* 0.25 "How often ASK-CONSENTS looks whether the seats are filled.")

(defun ask-consents (node rec keys &optional filled-p)
  "Ask KEYS into REC's next quorum, all at once; each that consents is staged.  A member's silence
   costs its own wait only, and nothing once FILLED-P (a function of no arguments) says the seats are
   filled: we return then, without the consents still out (regtest 1216-smoke4: three seats were
   filled and the pass still waited +CONSENT-TIMEOUT+ for the silent, 29 of the winner's 72 blocks).
   A consent that arrives after that is dropped whole: its QuorumAddMember is recorded under the lock
   the return takes to close the round, so it is either on the ledger before the caller reads the
   staged set, and counted or unstaged with the rest, or never recorded.  A consent is never half
   recorded: the member's own QuorumJoin stands either way, as for any member we then do not seat."
  (let* ((l (record-ledger rec))
         ;; The depositors' dormancy terms are the members' declarations; a quorum that declares none
         ;; resets them to the defaults.
         (terms (append (let ((b (lg::ledger-dormancy-blocks l))) (and b (/= b 26280) (list :dormancy-blocks b)))
                        (let ((b (lg::ledger-dormancy-notice-blocks l))) (and b (/= b 2016) (list :dormancy-notice-blocks b)))))
         (advertised (advertised-ledgers node))
         (lock (bt:make-lock "acquisition-consents")) (closed nil)
         (within (lambda (record) (bt:with-lock-held (lock) (unless closed (funcall record)))))
         (ask (lambda (k &aux (ats (or (member-ledgers node rec k advertised) (list nil)))
                              ;; a member that is down is waited for once over, not once for each
                              ;; ledger it has: three times +CONSENT-TIMEOUT+ is most of the winner's time
                              (+consent-timeout+ (/ +consent-timeout+ (length ats))) (refused nil))
                ;; at each ledger of the member's we know, until it consents; with none known, at ours
                ;; with the member's key in the p tag (a cl member answers that)
                (loop for at in ats
                      until (or closed refused)
                        thereis (flet ((no (e) (log! node "~a: no consent from ~a~@[ at its ledger ~a~]: ~a" (subseq (record-id-hex rec) 0 8)
                                                    (subseq (bytes->hex k) 0 8) (and at (subseq at 0 8)) e)
                                         nil))
                                  (handler-case (apply #'add-member node rec k :membership-blocks *acquisition-membership-blocks*
                                                       :within within (if at (list* :member-ledger-id at terms) terms))
                                    ;; it answered, and the answer is no: its other ledgers are the same member
                                    (consent-refused (e) (setf refused t) (no e))
                                    (error (e) (no e)))))))
         (filled (lambda () (and filled-p (funcall filled-p)))))
    (if *acquisition-async*
        (let ((threads (mapcar (lambda (k) (bt:make-thread (lambda () (funcall ask k)) :name "acquisition-consent")) keys)))
          (unwind-protect (loop while (some #'bt:thread-alive-p threads)
                                until (funcall filled)
                                do (sleep *consent-poll-seconds*))
            (bt:with-lock-held (lock) (setf closed t)))
          (let ((out (count-if #'bt:thread-alive-p threads)))
            (when (plusp out)
              (log! node "~a: the seats are filled; not waiting for ~a consent~:p still out" (subseq (record-id-hex rec) 0 8) out))))
        (loop for k in keys until (funcall filled) do (funcall ask k)))))

(defun unstage-except (node rec keep)
  (dolist (m (mapcar #'lg:member-pubkey (lg:ledger-next-quorum-members (record-ledger rec))))
    (unless (member m keep :test #'equalp)
      (append-operation node rec (list :type :quorum-remove-member :quorum-member m
                                       :operator-signature (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0))))))

(defun stage-quorum (node rec margin claim-sats)
  "Collect the consents REC's next quorum needs and cut the staged set to the members SEAT-ACQUISITION
   seats.  Everyone of the quorum it had is asked once before we settle for fewer; outsiders only for the
   seats those leave short of three, each with OUTSIDER-COLLATERAL-FLOOR of CLAIM-SATS verified on chain
   before it is asked and again before it is seated.  Signals, and is retried, while it cannot be met."
  (multiple-value-bind (former others) (acquisition-candidates node rec)
    (let* ((k (acquisition-key node (record-id-hex rec))) (floor-msats (outsider-collateral-floor claim-sats)) (verified '()))
      (labels ((live () (live-consents node rec margin))
               (missing (keys) (remove-if (lambda (m) (member m (live) :test #'equalp)) keys))
               (unasked (keys) (remove-if (lambda (m) (member m (gethash k *acquisition-asked*) :test #'equalp)) keys))
               (done (keys) (setf (gethash k *acquisition-asked*) (union keys (gethash k *acquisition-asked*) :test #'equalp)))
               (ask (keys filled-p) (when keys (ask-consents node rec keys filled-p) (done keys)))
               (worth (m) (let ((v (or (assoc m verified :test #'equalp)
                                       (first (push (cons m (>= (operator-collateral node m (record-id-hex rec)) floor-msats)) verified)))))
                            (cdr v)))
               (former-live () (let ((live (live))) (remove-if-not (lambda (m) (member m live :test #'equalp)) former)))
               (outsiders-live () (remove-if-not #'worth (set-difference (live) former :test #'equalp)))
               (seats () (seat-acquisition (former-live) (outsiders-live))))
        ;; The former members first, and alone: no outsider is asked while one of them is still out,
        ;; so a quick outsider never takes a seat a former member would have had.  We stop waiting for
        ;; them only when those that consented already fill the largest quorum the former members can
        ;; seat, where one more consent would change nothing.
        (let ((new (unasked (missing former)))
              (most (find (length former) lg:+valid-quorum-sizes+ :test #'>= :from-end t)))
          (ask (if (< (length (former-live)) 3) (missing former) new)
               (lambda () (and most (>= (length (former-live)) most)))))
        (unless (unasked (missing others))     ; all asked: round again
          (setf (gethash k *acquisition-asked*) (set-difference (gethash k *acquisition-asked*) others :test #'equalp)))
        ;; One found short of the floor is done for this round like one that was asked: left in the
        ;; pool it was drawn again and again.  Those that have the collateral are asked together: asked
        ;; one after another, a single operator that never answers took +CONSENT-TIMEOUT+ (180 s) of
        ;; the pass, and the next one as much (regtest 1216-smoke2: one pass ran past five minutes, and
        ;; the rotation was overdue when it ended).
        (let ((pool (let ((p (unasked (missing others)))) (subseq p 0 (min (length p) *acquisition-outsiders-per-pass*)))))
          (when (plusp (nth-value 1 (seats)))
            (done (remove-if #'worth pool))
            ;; outsiders fill only what the former members left short: enough of them is enough
            (ask (remove-if-not #'worth pool) (lambda () (seats)))))
        (let ((seats (seats)))
          (unless seats
            (if (null (former-live))
                (fail "no member of its former quorum consents; strangers alone would control the vault, so nobody is seated")
                (fail "only ~a of its former quorum and ~a operators with ~a msat of collateral consent (3 needed)"
                      (length (former-live)) (length (outsiders-live)) floor-msats)))
          ;; everyone else, consents inside the margin included
          (unstage-except node rec seats)
          seats)))))

;;; What the new vault must hold, and who pays to get it there.

;;; ---------------------------------------------------------------------------
;;; What the confiscation left unpaid (DEP-06 §Residue)
;;;
;;; The winner owes it from its acquire, sizes its new reserves for it, and credits it once its quorum
;;; can cosign: before that QuorumBegin nobody can, and members refuse the QuorumBegin of a chain that
;;; moved value without them (until 2026-12 the credits went on right after the acquire, and 300 sats
;;; of residue froze a ledger for good).  Every step reads what is owed from the chain and the records
;;; again and leaves out what is credited, so one cut short anywhere is simply taken again.

(defun obligation-records (node rec acquire &key relays)
  "The proofs of uncredited payments (JSON texts) on record for the custody change ACQUIRE made on REC's
   chain (DEP-06 §Residue): on that chain since the QuorumBegin whose vault was confiscated, and on the forks of
   the others its lottery counted, beneath their arms.  Second value: what else the members recorded, which
   binds nobody.  RELAYS: read theirs too, as a judge must, who may hold one of two forks a member signed.
   Signals CHAIN-UNREAD while a member's record turns on a claim our chain has not shown."
  (let* ((aseq (up:update-seq acquire)) (qb (record-latest rec :quorum-begin :below aseq)) (q (if qb (up:update-seq qb) -1))
         (own (fr::uncredited-proofs-of (remove-if-not (lambda (u) (< q (up:update-seq u) aseq)) (record-updates-of rec :obligation-record))))
         (forks (append (loop for f in (forks-of node (record-id-hex rec)) unless (eq f rec) append (fork-own-segment f))
                        (and relays (ledger-updates-from-relays node (record-id-hex rec)))))
         (noted (set-difference (fr::noted-payments forks qb) own :test #'string=))
         (counted (and noted (fr::fork-recorded-payments forks qb aseq (claimed-members node acquire)))))
    (flet ((once (l) (remove-duplicates l :test #'string= :from-end t)))
      (let ((records (once (append own counted)))) (values records (once (set-difference noted records :test #'string=)))))))

(defvar *claimed-members* (make-hash-table :test #'equalp :synchronized t) "claim txid -> (LOT:CLAIM-MEMBERS), once confirmed.")

(defun claimed-members (node acquire)
  "The arms the lottery ACQUIRE's claim settled drew among (LOT:CLAIM-MEMBERS), from the claim on our chain."
  (let ((txid (op:field (op:update-op acquire) :claim-txid)))
    (multiple-value-bind (held found) (gethash txid *claimed-members*)
      (if found
          held
          (multiple-value-bind (tx confs why) (and (node-tx-fn node) (funcall (node-tx-fn node) txid))
            (unless (and tx confs (plusp confs))
              (chain-unread "the claim ~a, which says whose records bind its winner, is not on our chain~@[: ~a~]" (txid-hex txid) why))
            (setf (gethash txid *claimed-members*) (lot:claim-members (first (coerce (btx:tx-witnesses tx) 'list)))))))))

(defun held-obligation-records (node id-hex)
  "OBLIGATION-RECORDS of the last custody change of ID-HEX's ledger, for a judge of a proof 11."
  (let* ((rec (and id-hex (ledger-chain-record node id-hex))) (acquire (and rec (record-latest rec :dispute-acquire))))
    (and acquire (values (obligation-records node rec acquire :relays t)))))

(defun residue-confiscation (node rec acquire)
  "The confiscation ACQUIRE names, or NIL when it names none (an earlier release's).  Signals while our
   chain view does not have it."
  (let ((txid (op:field (op:update-op acquire) :confiscation-txid)) (id (record-id-hex rec)))
    (when txid
      (or (and (node-tx-fn node) (values (ignore-errors (funcall (node-tx-fn node) txid))))
          (find txid (loop for f in (forks-of node id) when (record-confiscation f) collect (record-confiscation f)) :key #'btx:tx-txid :test #'equalp)
          (and (null (node-tx-fn node))
               (let ((tx (first (ignore-errors (multiple-value-list (rebuild-confiscation-on-chain node id))))))
                 (and tx (equalp (btx:tx-txid tx) txid) tx)))
          (fail "not yet: the confiscation ~a is unknown to our chain view" (txid-hex txid))))))

(defun migration-paid-p (node qb conf)
  "The migration the source's QuorumBegin QB records reached this ledger's old vault: the confiscation
   CONF swept its output, or our chain has it confirmed.  True too when QB migrated nothing.  NIL with a
   second value, why, when our chain could not be read: that is not yet, never that it did not."
  (or (null (op:field qb :migration-manifest)) (fr::migration-dangled-p qb conf)
      (multiple-value-bind (tx confs unread)
          (handler-case (if (node-tx-fn node) (funcall (node-tx-fn node) (op:field qb :new-outpoint-txid)) (values nil nil "no chain view"))
            (error (e) (values nil nil (princ-to-string e))))
        (when (and (null tx) unread)
          (return-from migration-paid-p (values nil (format nil "the migration output ~a:~a not read: ~a" (txid-hex (op:field qb :new-outpoint-txid)) (op:field qb :migration-vout) unread))))
        (let ((out (and tx confs (plusp confs) (ignore-errors (elt (btx:tx-outputs tx) (op:field qb :migration-vout))))))
          (and out (>= (btx:txout-value out) (floor (reduce #'+ (op:field qb :migration-manifest) :key (lambda (m) (getf m :amount))) 1000)))))))

(defun residue-migration (node rec acquire conf own-only)
  "What CONF left unpaid of the migration REC's unresolved DormancyAccept waits for: a residue item as
   RESIDUE-OWED gives, NIL for none; second value why when we cannot say yet: the source's updates are not
   found, or our chain is not read.  OWN-ONLY: from the ObligationRecords on REC's own chain, with no look at the relays."
  (let* ((l (record-ledger rec)) (a (lg:accept-taken-over l)) (id (record-id-hex rec)))
    (when (and a (not (getf a :resolved)))
      (flet ((recorded (updates)
               (dolist (u updates)
                 (let* ((o (ignore-errors (op:update-op u))) (n (and o (op:field o :source-notice-update))))
                   (when (and n (< (up:update-seq u) (up:update-seq acquire)))
                     ;; a record counts here as it did for the confiscation, and one that does not must
                     ;; not stand in the way of one that does
                     (multiple-value-bind (notice qb qu to-us) (ignore-errors (lg:migration-evidence l n (op:field o :source-qb-update)))
                       (when (and to-us (not (handler-case (fr:migration-fault a (up:update-ledger-id qu) notice qu qb (chain-outputs node))
                                               (fr:no-verdict (c) (return-from residue-migration (values nil (princ-to-string c)))))))
                         (return (cons n (op:field o :source-qb-update))))))))))
        (let ((source (or (recorded (record-updates-of rec :obligation-record))
                          (and (not own-only)
                               (or (loop for f in (forks-of node id) thereis (recorded (fork-own-updates f :obligation-record)))
                                   (and (getf a :source)
                                        (multiple-value-bind (nu qu) (ignore-errors (migration-source-updates node a (bytes->hex (getf a :source))))
                                          (and qu (cons (up:encode-update nu) (up:encode-update qu))))))))))
          (if (null source)
              (values nil (and (not own-only) (cdr (coerce (btx:tx-inputs conf) 'list))   ; it swept more than the vault
                               "the migration it swept: its source's updates are not on our relays"))
              (multiple-value-bind (notice qb qu to-us) (ignore-errors (lg:migration-evidence l (car source) (cdr source)))
                (declare (ignore notice))
                (multiple-value-bind (paid unread) (and qb (migration-paid-p node qb conf))
                 (if (not paid)
                  (values nil unread)
                  (list :kind :migration :notice (car source) :qb (cdr source)
                        :duty (and (op:field qb :migration-manifest) (fr::migration-dangled-p qb conf) t)
                        :msats (if (and to-us (< (up:update-block-height qu) (getf a :expires)))
                                   (reduce #'+ (fr::unpaid-in-tx (op:field qb :migration-manifest) conf) :key (lambda (e) (getf e :amount)))
                                   0)))))))))))

(defun residue-owed (node rec acquire conf &key own-only (through most-positive-fixnum))
  "What the confiscation CONF left unpaid and REC's chain has not credited by THROUGH: (values items undecided).
   An item is a plist (:kind :msats :duty ...): DUTY when it is on record, or a migration CONF swept,
   which is what the winner MUST credit; other payments proven to us it credits while its reserves have
   room.  A record is only a member's claim: a payment counts as our chain holds it, and UNDECIDED
   (a list of reasons) is what the chain cannot say yet.  OWN-ONLY: what REC's own chain has on record, the
   same for everyone who holds it."
  (let* ((id (record-id-hex rec)) (aseq (up:update-seq acquire)) (history nil) (prefix nil)
         (items '()) (undecided '()) (seen '()) (records '()) (jsons '()))
    (unless own-only
      (multiple-value-bind (binding noted)
          (handler-case (obligation-records node rec acquire)
            (chain-unread (c) (push (detail c) undecided) (values '() '())))
        (setf records binding jsons (append binding noted (gethash id (node-obligation-proofs node))))))
    (multiple-value-bind (m unsaid) (residue-migration node rec acquire conf own-only)
      (when m (push m items))
      (when unsaid (push unsaid undecided)))
    (when (or jsons (and own-only (record-updates-of rec :obligation-record)))
      (setf history (record-chain rec) prefix (remove-if-not (lambda (u) (< (up:update-seq u) aseq)) history))
      (when own-only (setf jsons (fr::recorded-payments history aseq))))
    (loop for json in jsons for i from 0
          do (let* ((proof (ignore-errors (fr:json->proof (w:parse-json json))))
                    (txid (and proof (offer-proof-p proof) (ignore-errors (hex->bytes (fr::e proof :txid))))) (vout (and txid (fr::e proof :vout))))
               (when (and txid (string-equal (getf proof :ledger-id) id) (not (member (cons txid vout) seen :test #'equalp))
                          (not (fr::onchain-credited-p history through txid vout)))
                 (multiple-value-bind (sats why unknown) (verify-proof-here node proof :history prefix)
                   (cond (sats
                          (push (cons txid vout) seen)
                          (let ((e (fr::payment-entry proof sats)))
                            (when (fr::unpaid-in-tx (list e) conf)
                              (push (list :kind :payment :msats (getf e :amount) :duty (or own-only (< i (length records)))
                                          :txid txid :vout vout :entry e :funding-address (fr::e proof :funding-address))
                                    items))))
                         (unknown (pushnew (format nil "the payment ~a:~a: ~a" (txid-hex txid) vout why) undecided :test #'string=)))))))
    (values (nreverse items) undecided)))

(defun residue-total (items &optional (key #'identity))
  (loop for i in items when (funcall key i) sum (getf i :msats)))

(defun acquisition-owed (node fork)
  "What FORK's new vault is sized for: (values owed hold).  OWED, msats, is what its reserves must cover:
   the ledger's obligations and the residue.  HOLD is room beside it they keep when the vault has it: for
   payments proven to us and on no record, and for a DormancyAccept still outstanding, which the fold
   counts against every credit."
  (let* ((l (record-ledger fork)) (acquire (record-latest fork :dispute-acquire)) (conf (residue-confiscation node fork acquire)))
    (if (null conf)
        (values (lg:total-obligations l) 0)
        (multiple-value-bind (items undecided) (residue-owed node fork acquire conf)
          ;; waited for while there is time; a record nobody can read stops no rotation
          (when (and undecided (< (height node) (- (acquisition-deadline fork)
                                                   (floor (- (acquisition-deadline fork) (up:update-block-height acquire)) 2))))
            (fail "not yet: what its confiscation left unpaid: ~a" (first undecided)))
          (values (+ (lg:total-obligations l) (residue-total items (lambda (i) (getf i :duty))))
                  (+ (residue-total items (lambda (i) (not (getf i :duty))))
                     (if (and (lg::accept-outstanding-p l (height node)) (notany (lambda (i) (eq (getf i :kind) :migration)) items))
                         (getf (lg:ledger-dormancy-accept l) :total) 0)))))))

(defun recorded-owed (node rec acquire)
  "What a member holds REC's reserves to: its obligations and the residue on record on its own chain."
  (let ((conf (residue-confiscation node rec acquire)) (owed (lg:total-obligations (record-ledger rec))))
    (if (null conf)
        owed
        (multiple-value-bind (items undecided) (residue-owed node rec acquire conf :own-only t)
          (when undecided (fail "not yet: what the confiscation left unpaid: ~a" (first undecided)))
          (+ owed (residue-total items (lambda (i) (getf i :duty))))))))

(defun credit-residue (node rec conf)
  "Credit what RESIDUE-OWED finds on REC, whose quorum is ours and cosigns each update: a MigrationCredit
   carrying CONF first (it resolves the accept, which holds room), then each payment, its deposit opened
   if need be.  (values credits-made reasons-left), no reason left when nothing is owed any more."
  (let ((n 0) (acquire (record-latest rec :dispute-acquire)))
    (multiple-value-bind (items left) (residue-owed node rec acquire conf)
      (dolist (i items)
        (handler-case
            (progn
              (if (eq (getf i :kind) :migration)
                  (append-operation node rec (list :type :migration-credit :source-notice-update (getf i :notice) :source-qb-update (getf i :qb)
                                                   :confiscation-tx (btx:serialize-tx conf :witness nil)))
                  (let* ((e (getf i :entry)) (dep (getf e :deposit-id)))
                    ;; each is decided where it is built, under the append lock, on the history it extends:
                    ;; an offer's credit (CREDIT-OFFER-OUTPUT) may have come in between
                    (flet ((once (done-p op)
                             (catch 'there (append-operation node rec nil :op-fn (lambda (tip) (declare (ignore tip)) (if (funcall done-p) (throw 'there nil) op))))))
                      (once (lambda () (gethash dep (lg:ledger-deposits (record-ledger rec))))
                            (list :type :deposit-open :deposit-id dep :descriptor (getf e :descriptor)))
                      (once (lambda () (fr::onchain-credited-p (credit-updates rec) most-positive-fixnum (getf i :txid) (getf i :vout)))
                            (list :type :onchain-credit :txid (getf i :txid) :vout (getf i :vout) :deposit-id dep
                                  :amount (getf e :amount) :funding-address (getf i :funding-address))))))
              (incf n)
              (log! node "residue of ~a: credited ~a (~a msat)" (subseq (record-id-hex rec) 0 8)
                    (if (eq (getf i :kind) :migration) "the migration's unpaid entries" "an uncredited payment") (getf i :msats)))
          (error (err) (push (format nil "~(~a~) of ~a msat: ~a" (getf i :kind) (getf i :msats) err) left))))
      (values n left))))

(defvar *residue-state* (make-hash-table :test #'equalp :synchronized t)
  "(node pubkey . ledger id) -> (stamp . msats still to credit): what DRIVE-RESIDUE last found.")

(defun noted-count (node rec acquire)
  "How many payments the chains of REC's ledger we hold have on record: no look at our chain or the relays."
  (+ (length (record-updates-of rec :obligation-record))
     (length (fr::noted-payments (loop for f in (forks-of node (record-id-hex rec)) unless (eq f rec) append (fork-own-updates f :obligation-record))
                                 (record-latest rec :quorum-begin :below (up:update-seq acquire))))))

(defun residue-stamp (node rec)
  "What the residue REC owes us to credit follows from, or NIL when it owes none: its custody is ours by an
   acquire that names a confiscation, and it has a quorum since."
  (let ((acq (and (record-owned-p rec) (record-latest rec :dispute-acquire))))
    (and acq (equalp (op:field (op:update-op acq) :new-custodian) (node-pubkey node)) (op:field (op:update-op acq) :confiscation-txid)
         (not (custody-acquired-p rec))
         ;; ADVERSARY :withhold-residue — a winner that never credits it (proof 11's target).
         (not (getf (node-adversary node) :withhold-residue))
         (list (up:chain-hash acq) (noted-count node rec acq) (length (gethash (record-id-hex rec) (node-obligation-proofs node)))))))

(defun residue-pending-p (node rec)
  (let ((stamp (residue-stamp node rec)) (st (gethash (acquisition-key node (record-id-hex rec)) *residue-state*)))
    (and stamp (not (and (equalp (car st) stamp) (eql (cdr st) 0))))))

(defun residue-held-msats (node rec)
  "The room REC keeps for residue it has yet to credit and must; its accept's total, held apart, covers a migration's.
   Signals while our chain cannot say how much that is: for a record nobody can read, until the residue is due."
  (if (not (residue-pending-p node rec))
      0
      (let ((acq (record-latest rec :dispute-acquire)))
        (multiple-value-bind (items undecided) (residue-owed node rec acq (residue-confiscation node rec acq))
          (when (and undecided (< (height node) (residue-deadline rec)))
            (fail "not yet: what its confiscation left unpaid: ~a" (first undecided)))
          (residue-total items (lambda (i) (and (getf i :duty)
                                                (or (eq (getf i :kind) :payment) (not (lg::accept-outstanding-p (record-ledger rec) (height node)))))))))))

(defun drive-residue (node rec)
  "One pass over the residue REC, ours and with a quorum again, still owes; taken again until none is left."
  (let* ((id (record-id-hex rec)) (stamp (residue-stamp node rec)) (acq (record-latest rec :dispute-acquire)))
    (when stamp
      (multiple-value-bind (n left) (credit-residue node rec (residue-confiscation node rec acq))
        (setf (gethash (acquisition-key node id) *residue-state*) (cons stamp (length left)))
        (when left (note-acquisition node id "its confiscation's residue waits (due by block ~a): ~{~a~^; ~}" (residue-deadline rec) left))
        n))))

(defun residue-deadline (rec)
  "FR::RESIDUE-DUE of REC's last custody change."
  (let* ((acq (record-latest rec :dispute-acquire)) (h (up:update-block-height acq))
         (qb (find-if (lambda (u) (> (up:update-seq u) (up:update-seq acq))) (reverse (record-updates-of rec :quorum-begin)))))
    (fr::residue-due h (- (acquisition-deadline rec) h) (up:update-block-height qb))))

;;; ---------------------------------------------------------------------------
;;; The vault and the spend into it

(defun acquisition-floor-bps (ledger) (lg:collateral-floor-bps (lg:ledger-next-quorum-members ledger)))

(defun divide-vault (vault-msats reserves collateral owed floor-bps)
  "How a vault of VAULT-MSATS divides into (values reserves collateral): in the proportion the ledger had
   (RESERVES : COLLATERAL), but reserves never below what it owes, and collateral never below the floor the
   staged members ask (DEP-05).  NIL when the vault cannot do both.  Shared with deposits-rust; vector
   acquisition_quorum.json, `amounts`."
  (let* ((floor-c (ceiling (* vault-msats floor-bps) 10000)) (all (+ reserves collateral))
         (coll (if (plusp all) (floor (* vault-msats collateral) all) 0))
         (coll (max floor-c (min coll (- vault-msats owed)))))
    (if (< (- vault-msats coll) owed) nil (values (- vault-msats coll) coll))))

(defun least-vault-sats (owed floor-bps)
  "The smallest vault, in sats, DIVIDE-VAULT can divide."
  (let ((s (ceiling (* owed 10000) (* 1000 (- 10000 floor-bps)))))
    (loop until (divide-vault (* 1000 s) 0 0 owed floor-bps) do (incf s))
    s))

(defun size-vault (vault-msats reserves collateral owed hold floor-bps)
  "DIVIDE-VAULT for a vault whose reserves must cover OWED, the ledger's obligations and the residue, and
   keep the slack of PROMISABLE-RESERVES and HOLD free beside it when they can (ACQUISITION-OWED): the 1 msat
   credits that slack is for are then never taken from the residue's room.  A vault is built with room for
   the slack (ACQUISITION-SPEND); one an earlier release built may lack it, and is begun all the same.
   Vector: winner_residue.json, `amounts`."
  (dolist (free (list (+ *repeat-credit-slack-msat* hold) *repeat-credit-slack-msat* 0))
    (multiple-value-bind (r c) (divide-vault vault-msats reserves collateral (+ owed free) floor-bps)
      (when r (return (values r c))))))

(defun acquisition-amounts (ledger vault-msats owed hold)
  "SIZE-VAULT for LEDGER; signals when the vault is too small."
  (multiple-value-bind (r c) (size-vault vault-msats (lg:ledger-reserves-amount ledger) (lg:ledger-collateral-amount ledger) owed hold
                                         (acquisition-floor-bps ledger))
    (unless r (fail "a vault of ~a msat cannot hold the ~a owed and the collateral floor" vault-msats owed))
    (values r c)))

(defconstant +acquisition-spend-vbytes+ 111 "One key-path input, one taproot output.")
(defconstant +acquisition-coin-vbytes+ 101 "A coin of ours added to a spend: its key-path input and the change.")
(defconstant +dust-sats+ 330)

(defun acquisition-fee-allowance (source-sats)
  "What one spend may take from the value it moves (DEP-06 §Phase 4): 2%, or 500 sats if that is more."
  (max 500 (floor source-sats 50)))

(defun acquisition-fee (source-sats least feerate vbytes &optional (last 0))
  "What the next version of a spend of SOURCE-SATS pays, and who pays it: (values fee coin-sats).  It pays
   FEERATE over VBYTES, and over LAST, the previous version's fee, half as much again.  The source pays
   while that leaves the vault LEAST sats and stays within the allowance; else a coin of ours pays, of at
   least COIN-SATS: that fee, its own input's included, and what the vault is short."
  (flet ((want (vb) (max (* feerate vb) (if (plusp last) (+ last (max (floor last 2) (* 2 vb))) 0))))
    (if (<= (want vbytes) (min (acquisition-fee-allowance source-sats) (- source-sats least)))
        (values (want vbytes) nil)
        (let ((fee (want (+ vbytes +acquisition-coin-vbytes+))))
          (values fee (+ fee (max 0 (- least source-sats))))))))

(defun acquisition-coin-holder (id-hex) (concatenate 'string "acquisition:" id-hex))

(defun acquisition-coin (node id-hex need)
  "A confirmed coin of ours of at least NEED sats, (txid vout sats), that no dispute of ours pledges and
   that is no ledger's custody; held for this acquisition (NODE-PLEDGES), so no dispute pledges it either."
  (let* ((holder (acquisition-coin-holder id-hex))
         (held (loop for r being the hash-values of (node-ledgers node)
                     when (and (record-fork-p r) (record-owned-p r))
                       append (destructuring-bind (&optional declared custody &rest ignore)
                                  (multiple-value-list (fork-pledges-held (fork-pledge-events node r)
                                                                          :others (mapcar #'second (others-binding-acquires node r))))
                                (declare (ignore ignore))
                                (if custody (cons custody declared) declared))))
         (taken (append held (superseded-holds node)
                        (loop for k being the hash-keys of (node-pledges node) using (hash-value v) unless (equal v holder) collect k)))
         (pick (pick-pledge (loop for u in (without-custody-coins node (our-utxos node))
                                  collect (list* :key (outpoint-key (getf u :txid) (getf u :vout)) u))
                            need (node-min-confs node) nil taken)))
    (when pick
      (release-pledges node holder)
      (setf (gethash (getf pick :key) (node-pledges node)) holder)
      (save-pledges node)
      (list (getf pick :txid) (getf pick :vout) (getf pick :sats)))))

(defun unsigned-spend (inputs outputs locktime)
  "INPUTS ((txid vout) ...), OUTPUTS ((sats . spk) ...)."
  (btx:parse-tx (bw:make-reader
                 (btx:serialize-tx
                  (btx:make-tx :version 2 :locktime locktime :segwit-p t
                               :inputs (loop for (txid vout) in inputs
                                             collect (btx:make-txin :prev-hash txid :prev-index vout :script (octets) :sequence rot:+sequence-rbf+))
                               :outputs (loop for (sats . spk) in outputs collect (btx:make-txout :value sats :script spk))
                               :witnesses (make-list (length inputs) :initial-element nil))))))

(defun plan-reserves (node plan)
  (rs:build-reserves :operator (node-pubkey node) :members (mapcar #'hex->bytes (getf plan :members))
                     :ledger-hash (hex->bytes (getf plan :ledger-hash)) :quorum-expiry (getf plan :expiry)
                     :ruleset (getf plan :ruleset) :network (intern (string-upcase (node-network node)) :keyword)))

(defun plan-vault-json (plan)
  "The fields of PLAN's vault an acquisition_sign names (DEP-06 §Phase 4)."
  (w:json-object "members" (coerce (getf plan :members) 'vector) "quorum_expiry" (getf plan :expiry)
                 "ledger_hash" (getf plan :ledger-hash) "protocol_version" (getf plan :ruleset)))

(defun open-tier (reserves height)
  "The index of RESERVES's tier open at HEIGHT that takes the fewest signatures."
  (let ((best nil))
    (loop for tier in (rs:reserves-tiers reserves) for i from 0
          when (and (<= (rs:tier-locktime tier) height)
                    (or (null best) (<= (rs:tier-threshold tier) (rs:tier-threshold (nth best (rs:reserves-tiers reserves))))))
            do (setf best i))
    best))

(defun sign-vault-input (node rec tx prevouts source-plan plan tier-index)
  "TX with input 0, the vault SOURCE-PLAN funded, signed through its tier TIER-INDEX: our signature, and
   its members' (acquisition_sign) while the tier asks for more."
  (let* ((cur (plan-reserves node source-plan)) (tier (nth tier-index (rs:reserves-tiers cur)))
         (hash (rot:tier-sighash tx 0 prevouts (nth tier-index (rs:reserves-leaves cur))))
         (me (up:x-only (node-pubkey node)))
         (keys (if (and (= (rs:tier-threshold tier) 1) (rs:tier-tie-breaker-p tier)) (list me) (rs:tier-keys tier)))
         (sigs (list (cons me (schnorr:schnorr-sign (node-priv node) hash (random-aux))))) (need (rs:tier-threshold tier)))
    (when (< (length sigs) need)
      (flet ((valid (resp)
               (let* ((res (w:jget resp "result")) (res (if (stringp res) (w:parse-json res) res))
                      (pk (and res (ignore-errors (up:x-only (hex->bytes (w:jget res "signer"))))))
                      (sig (and pk (ignore-errors (hex->bytes (w:jget res "signature"))))))
                 (and sig (= (length sig) 64) (member pk keys :test #'equalp) (schnorr:schnorr-verify pk hash sig) (cons pk sig)))))
        (dolist (r (send-request node (record-id-hex rec) "acquisition_sign"
                                 (w:json-object "unsigned_tx" (unsigned-tx-hex tx) "tier_index" tier-index
                                                "ledger_sequence" (lg:ledger-sequence (record-ledger rec))
                                                "vault" (plan-vault-json source-plan) "next_vault" (plan-vault-json plan))
                                 :want (- need (length sigs)) :successes-only t
                                 :counts (lambda (r) (and (valid r) t))))
          (let ((s (valid r))) (when (and s (not (assoc (car s) sigs :test #'equalp))) (push s sigs))))))
    (when (< (length sigs) need)
      (fail "the vault it funded for a quorum that lapsed at ~a: ~a of ~a signatures to move it through tier ~a"
            (getf source-plan :expiry) (length sigs) need tier-index))
    (rot:attach-tier-witness tx 0 cur tier-index (mapcar (lambda (k) (cdr (assoc k sigs :test #'equalp))) keys))))

(defun acquisition-spend (node rec plan feerate &optional (last 0))
  "The signed transaction that moves PLAN's source (the claim output, or a vault of an earlier plan whose
   quorum lapsed before its QuorumBegin) into PLAN's vault: (values tx fee).  The source is input 0 and the
   vault output 0, and a coin of ours, when one pays, is input 1 with its change output 1."
  (let* ((source-plan (getf plan :from)) (ledger (record-ledger rec)) (sats (getf plan :sats))
         (ours (lot:key-path-spk (up:x-only (node-pubkey node))))
         (cur (and source-plan (plan-reserves node source-plan)))
         (tier-index (and cur (open-tier cur (height node))))
         (locktime (if cur (rs:tier-locktime (nth tier-index (rs:reserves-tiers cur))) 0))
         (vbytes (if cur (rot:rotation-vsize (length (rs:reserves-voters cur)) (list 34) nil) +acquisition-spend-vbytes+))
         (owed (acquisition-owed node rec)) (least 0) (fee 0) (need nil) (coin nil) (value 0)
         ;; what its members hold it to, however little our claim paid: a coin of ours makes it up
         (due (let* ((claim (hex->bytes (getf plan :claim))) (source (hex->bytes (getf plan :source)))
                     (hops (if (equalp claim source) 0 (claim-descent (lambda (txid) (values (ignore-errors (funcall (node-tx-fn node) txid)))) claim source))))
                (unless (integerp hops) (fail "not yet: the way from the claim to our vault is unknown"))
                (least-moved-sats (claim-due node rec (record-latest rec :dispute-acquire)) (1+ hops))))
         (spk (rs:reserves-spk (plan-reserves node plan))))
    ;; The slack is wanted beside what is owed, not owed: with no coin of ours to pay for it, go without.
    (loop for slack in (list *repeat-credit-slack-msat* 0)
          do (setf least (max due (least-vault-sats (+ owed slack) (acquisition-floor-bps ledger))))
             (multiple-value-setq (fee need) (acquisition-fee sats least feerate vbytes last))
             (setf coin (and need (acquisition-coin node (record-id-hex rec) need)))
          until (or (null need) coin))
    (cond ((null need) (setf value (- sats fee)))
          (coin (setf value (max sats least)))
          ;; no coin: what the source can spare, while that still relays (and replaces what went before)
          (t (setf fee (min (acquisition-fee-allowance sats) (- sats least)) value (- sats fee))
             (when (< fee (+ last vbytes))
               (fail "its ~a sats must leave ~a in the new vault, and a coin of ours must pay the rest: send ~a sats or more to ~a"
                     sats least need (our-target-address node)))))
    (let* ((change (if coin (- (+ sats (third coin)) value fee) 0))
           (value (if (and coin (< change +dust-sats+)) (+ value change) value))
           (tx (unsigned-spend (cons (list (hex->bytes (getf plan :source)) 0) (and coin (list (subseq coin 0 2))))
                               (cons (cons value spk) (and (>= change +dust-sats+) coin (list (cons change ours))))
                               locktime))
           (prevouts (coerce (cons (cons sats (if cur (rs:reserves-spk cur) ours)) (and coin (list (cons (third coin) ours)))) 'vector))
           (signed (if cur
                       (sign-vault-input node rec tx prevouts source-plan plan tier-index)
                       (attach-key-path-witness tx 0 (key-path-signature node tx 0 prevouts))))
           (signed (if coin (attach-key-path-witness signed 1 (key-path-signature node tx 1 prevouts)) signed)))
      (dotimes (i (length prevouts))
        (unless (rot:verify-spend signed i prevouts) (fail "input ~a of the spend does not verify" i)))
      (values signed fee))))

(defun acquisition-feerate (node)
  (max *acquisition-min-feerate* (or (ignore-errors (median-feerate node (height node))) 0)))

(defun plan-acquisition (node fork claim source sats &key from replaces)
  "FORK's staged quorum and the spend of SOURCE:0 (SATS: the claim output, or the vault the plan FROM
   funded) into that quorum's vault, saved.  REPLACES: the plan whose unconfirmed spend of the same
   source this one outbids; kept, for that one may confirm all the same."
  (let* ((id (record-id-hex fork))
         (reserves (progn (setf (record-pinned fork) nil)
                          (prepare-quorum node fork :expiry-blocks *acquisition-membership-blocks*)))
         (plan (list :claim (bytes->hex claim) :source (bytes->hex source) :sats sats :from from :replaces replaces
                     :members (mapcar #'bytes->hex (rs:reserves-members reserves))
                     :ledger-hash (bytes->hex (rs:reserves-ledger-hash reserves))
                     :expiry (cdr (record-pinned fork)) :ruleset (rs:reserves-ruleset reserves)
                     :height (height node))))
    (multiple-value-bind (tx fee) (acquisition-spend node fork plan (acquisition-feerate node) (if replaces (getf replaces :fee) 0))
      (save-acquisition-plan node id (list* :fee fee :txs (list (bytes->hex (btx:serialize-tx tx))) plan)))))

(defvar *kept-claims* (make-hash-table :test #'equalp :synchronized t)
  "(node pubkey . claim txid) -> the claim, for a node without a data dir.")

(defun claim-file (node txid)
  (and (node-data-dir node) (merge-pathnames (format nil "lottery_claim_~a.hex" (txid-hex txid)) (node-data-dir node))))

(defun keep-claim (node tx)
  "Keep TX, a lottery claim of ours, durably before it is broadcast: our acquire names its txid."
  (let ((f (claim-file node (btx:tx-txid tx))))
    (if f
        (progn
          (ensure-directories-exist f)
          (with-open-file (out f :direction :output :if-exists :supersede)
            (write-string (bytes->hex (btx:serialize-tx tx)) out)
            (fsync-stream out))
          (fsync-dir (node-data-dir node)))
        (setf (gethash (cons (node-pubkey node) (btx:tx-txid tx)) *kept-claims*) (btx:serialize-tx tx)))))

(defun resend-claim (node txid)
  "Send our claim TXID again: it is not in a block.  We are done with a lottery once our acquire is
   signed, so a claim that fell out of the mempool was gone for good, and the vault with it."
  (let* ((f (claim-file node txid))
         (tx (if f
                 (and (probe-file f) (hex->bytes (string-trim '(#\Newline #\Space) (uiop:read-file-string f))))
                 (gethash (cons (node-pubkey node) txid) *kept-claims*))))
    (when (and tx (node-broadcast-fn node))
      (handler-case (funcall (node-broadcast-fn node) tx) (error () nil)))))

(defun claim-output-sats (node claim)
  "The value of our confirmed, unspent claim output, or a signalled reason.  An unconfirmed claim is
   sent again."
  (let ((info (funcall (node-chain-fn node) claim 0)) (ours (lot:key-path-spk (up:x-only (node-pubkey node)))))
    (unless (and info (plusp (or (getf info :confirmations) 0))) (resend-claim node claim))
    (unless info (fail "the claim output ~a:0 is spent or unknown to our chain view, and no plan of ours spent it" (txid-hex claim)))
    (unless (plusp (or (getf info :confirmations) 0)) (fail "the claim ~a is not confirmed yet" (txid-hex claim)))
    (when (and (getf info :spk) (not (equalp (getf info :spk) ours)))
      (fail "the claim output ~a:0 does not pay our key" (txid-hex claim)))
    (getf info :value-sats)))

(defun acquisition-min-confs (node)
  "Confirmations every cosigner will ask of the vault (DEP-03: 6 on mainnet, 3 on signet, 1 on regtest)."
  (max 1 (node-min-confs node)
       (let ((n (string-downcase (node-network node))))
         (cond ((member n '("mainnet" "bitcoin" "main") :test #'string=) 6) ((string= n "regtest") 1) (t 3)))))

(defun plan-transactions (plan) (mapcar (lambda (h) (btx:parse-tx (bw:make-reader (hex->bytes h)))) (getf plan :txs)))

(defun plan-vault (node plan)
  "The vault of PLAN that confirmed, (txid sats confirmations), or NIL."
  (dolist (tx (plan-transactions plan))
    (let ((i (funcall (node-chain-fn node) (btx:tx-txid tx) 0)))
      (when (and i (plusp (or (getf i :confirmations) 0))) (return (list (btx:tx-txid tx) (getf i :value-sats) (getf i :confirmations)))))))

(defun settled-plan (node plan)
  "PLAN, or the plan it replaced (or that one's) when a spend of that one confirmed instead."
  (loop for p = plan then (getf p :replaces) while p when (plan-vault node p) return p finally (return plan)))

(defun bump-acquisition (node fork plan)
  "PLAN's newest transaction is broadcast again, replaced at a higher fee every *RUNG-BUMP-BLOCKS* blocks
   it stays unconfirmed, while the fee is not past 2% of what is moved or four times the going rate."
  (let ((id (record-id-hex fork)) (rate (acquisition-feerate node)))
    (when (and (>= (- (height node) (getf plan :height)) *rung-bump-blocks*)
               (< (floor (* 3 (getf plan :fee)) 2) (max (acquisition-fee-allowance (getf plan :sats)) (* 4 rate +acquisition-spend-vbytes+))))
      (handler-case
          (multiple-value-bind (tx fee) (acquisition-spend node fork plan rate (getf plan :fee))
            (setf plan (copy-list plan)
                  (getf plan :txs) (cons (bytes->hex (btx:serialize-tx tx)) (getf plan :txs))
                  (getf plan :fee) fee (getf plan :height) (height node))
            (save-acquisition-plan node id plan))
        ;; what is broadcast stands: a fee it cannot raise is no reason to stop sending it
        (error (e) (note-acquisition node id "its spend waits at ~a sats of fee: ~a" (getf plan :fee) e))))
    (let ((txs (plan-transactions plan)))
      (if (or (getf plan :replaces) (some (lambda (tx) (funcall (node-chain-fn node) (btx:tx-txid tx) 0)) txs)
              (funcall (node-chain-fn node) (hex->bytes (getf plan :source)) 0))
          (note-acquisition node id "spending ~a:0 into its new vault: ~a" (txid-hex (hex->bytes (getf plan :source))) (txid-hex (btx:tx-txid (first txs))))
          (note-acquisition node id "its source ~a:0 is spent, and by none of our ~a transactions" (txid-hex (hex->bytes (getf plan :source))) (length txs)))
      (broadcast node (first txs)))))

(defun record-acquisition (node fork plan vault)
  "FORK's QuorumBegin over VAULT, (txid sats ...), confirmed, seating exactly PLAN's members: whoever else
   was staged meanwhile is not in the vault, and one unstaged meanwhile is asked again."
  (let ((members (mapcar #'hex->bytes (getf plan :members))))
    (flet ((staged () (mapcar #'lg:member-pubkey (lg:ledger-next-quorum-members (record-ledger fork)))))
      (unstage-except node fork members)
      (ask-consents node fork (set-difference members (staged) :test #'equalp))
      (let ((staged (staged)))
        (unless (= (length staged) (length members)) (fail "its vault is funded for ~a members and only ~a of them are staged" (length members) (length staged)))
        ;; the same script, its keys sorted, with the members in the order they are staged in now
        (setf (record-pinned fork) (cons (plan-reserves node (list* :members (mapcar #'bytes->hex staged) plan)) (getf plan :expiry)))))
    (multiple-value-bind (r c) (multiple-value-call #'acquisition-amounts (record-ledger fork) (* 1000 (second vault)) (acquisition-owed node fork))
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
    (if (null plan)
        (let ((sats (claim-output-sats node claim)))   ; nothing asked of anyone for an output that is not there to spend
          (unless (gethash (acquisition-key node id) *acquisition-notes*)
            (note-acquisition node id "collecting consents for its new quorum (due by block ~a)" (acquisition-deadline fork)))
          (stage-quorum node fork *acquisition-consent-margin* sats)
          (setf plan (plan-acquisition node fork claim claim sats)))
        ;; Acted on, and not saved over the plans that outbid it: a reorganisation may yet confirm one
        ;; of those in its place, and only its plan says whose vault that one funds.
        (setf plan (settled-plan node plan)))
    (let* ((vault (plan-vault node plan)) (want (acquisition-min-confs node))
           (lapsed (and (<= (getf plan :expiry) (height node)) (or (null vault) (>= (third vault) want)))))
      (when lapsed
        ;; Its quorum lapsed before its QuorumBegin was recorded.  A vault that stands is moved through its
        ;; own tiers into a fresh quorum's; a spend that never confirmed is outbid by one into it.
        (stage-quorum node fork *acquisition-consent-margin* (if vault (second vault) (getf plan :sats)))
        (note-acquisition node id "the quorum of its vault lapsed at ~a unrecorded; another is seated" (getf plan :expiry))
        (setf plan (if vault
                       (plan-acquisition node fork claim (first vault) (second vault) :from plan)
                       (plan-acquisition node fork claim (hex->bytes (getf plan :source)) (getf plan :sats) :from (getf plan :from) :replaces plan))
              vault nil))
      (cond ((null vault) (bump-acquisition node fork plan) :funding)
            ((< (third vault) want)
             (note-acquisition node id "its vault ~a:0 has ~a of ~a confirmations" (txid-hex (first vault)) (third vault) want)
             :funding)
            (t (let ((u (record-acquisition node fork plan vault)))
                 (clear-acquisition-plan node id)
                 (note-acquisition node id "its quorum began at seq ~a over ~a:0 (~a sats); due by block ~a, now ~a"
                                   (up:update-seq u) (txid-hex (first vault)) (second vault) (acquisition-deadline fork) (height node))
                 (promote-acquired node id)
                 ;; the first thing its quorum cosigns; what is cut short here the next pass takes again
                 (drive-residue node (or (acquired-fork node id) (find-record node id)))
                 :recorded))))))

;;; ---------------------------------------------------------------------------
;;; What a member checks (DEP-05 §QuorumBegin, DEP-06 §Phase 4)

(defconstant +acquisition-max-hops+ 8 "Spends between a claim and the vault a QuorumBegin names that a member follows back.")

(defun claim-descent (tx-fn claim funding)
  "DEP-06 §Phase 4: how many transactions moved output 0 of CLAIM into output 0 of FUNDING, each with the
   one before it as input 0: 1 when FUNDING spends the claim itself.  :UNKNOWN when our chain view lacks
   one of them, NIL when they do not lead there.  TX-FN: txid -> parsed transaction or NIL.  Shared with
   deposits-rust; vector acquisition_quorum.json, `descent`."
  (loop with txid = funding for hops from 1 to +acquisition-max-hops+
        do (let ((tx (funcall tx-fn txid)))
             (unless tx (return :unknown))
             (let ((in (first (coerce (btx:tx-inputs tx) 'list))))
               (unless (and in (eql (btx:txin-prev-index in) 0)) (return nil))
               (when (equalp (btx:txin-prev-hash in) claim) (return hops))
               (setf txid (btx:txin-prev-hash in))))))

(defun least-moved-sats (claim-sats hops)
  "What is left of CLAIM-SATS after HOPS spends that each took no more than ACQUISITION-FEE-ALLOWANCE."
  (loop repeat hops do (decf claim-sats (acquisition-fee-allowance claim-sats)))
  claim-sats)

(defun first-vault-due (lottery-sats pledge obligations reserves collateral claim-fee)
  "What a winner's claim should have left in its output, in sats: the lottery output it spent and the PLEDGE
   its arm declared (NIL where no arm of its declared one), less the claim's fee.  The pledge counts as no less
   than every participant's had to be (ELIGIBILITY-FLOOR-SATS), the cover of OBLIGATIONS, msat, in the proportion
   of the disputed vault's RESERVES and COLLATERAL plus a claim's fee: a winner can date a smaller arm back.
   Of a fee above 2% or 5,000 sats only that much counts, or a miner's friend could pay itself.  Shared with
   deposits-rust; vector acquisition_quorum.json, `due`."
  (let* ((cover (if (plusp reserves) (ceiling (floor (* obligations collateral) reserves) 1000) 0))
         (all (+ lottery-sats (if pledge (max pledge (+ cover lot:+claim-fee-floor+)) 0))))
    (- all (min claim-fee (max (floor all 50) lot:+claim-fee-floor+) all))))

(defun acquisition-value-refusal (claim-sats due hops vault-sats reserves owed)
  "Why a member refuses the amounts of an acquirer's first QuorumBegin, or NIL: the vault holds the claim
   whole but for the fees, and what the claim should have paid (DUE, FIRST-VAULT-DUE) likewise, if only by a
   coin the winner added; and the reserves hold what the ledger owes, the residue on record included
   (RECORDED-OWED).  Vector: `values`."
  (cond ((< vault-sats (least-moved-sats claim-sats hops)) :vault-below-claim)
        ((< vault-sats (least-moved-sats due hops)) :vault-below-declared)
        ((< reserves owed) :reserves-below-obligations)))

(defun claim-due (node rec acquire)
  "FIRST-VAULT-DUE of the claim ACQUIRE, on REC, names: what it spent and paid from the chain, its pledge from
   its author's arm in that lottery, dated no later than the block that locked it."
  (let* ((txs (or (node-tx-fn node) (fail "not yet: no chain view to read the claim with")))
         (claim (op:field (op:update-op acquire) :claim-txid)) (author (up:update-operator-id acquire)) (l (record-ledger rec)))
    (flet ((known (txid) (multiple-value-bind (tx confs) (ignore-errors (funcall txs txid))
                           (values (or tx (fail "not yet: ~a is unknown to our chain view" (txid-hex txid))) confs))))
      (let* ((tx (known claim)) (ins (coerce (btx:tx-inputs tx) 'list))
             (spent (loop for i in ins for outs = (coerce (btx:tx-outputs (known (btx:txin-prev-hash i))) 'list)
                          collect (btx:txout-value (or (nth (btx:txin-prev-index i) outs) (fail "the claim spends an output that does not exist")))))
             (confs (nth-value 1 (known (btx:txin-prev-hash (or (first ins) (fail "the claim spends nothing"))))))
             (locked (if (and confs (plusp confs)) (1+ (- (height node) confs)) (fail "not yet: the lottery's block is unknown to our chain view")))
             (round (multiple-value-bind (v round)
                        (judge-own-acquire (lambda (txid) (multiple-value-bind (tx confs) (ignore-errors (funcall txs txid))
                                                            (and tx (values tx (and confs (plusp confs))))))
                                           (fork-acquire-vaults rec acquire) claim author (op:field (op:update-op acquire) :new-custodian))
                      (unless (eq v :binds) (fail "~:[~;not yet: ~]the DisputeAcquire does not bind (~(~a~))" (eq v :unconfirmed) v))
                      round))
             (own (lambda (u) (and (equalp (up:update-operator-id u) author) (< (up:update-seq u) (up:update-seq acquire)) (<= (up:update-block-height u) locked))))
             (entered (loop for u in (record-updates-of rec :dispute-enter) when (funcall own u) maximize (up:update-seq u)))
             (arms (or (loop for u in (record-updates-of rec :dispute-armed)
                             when (and (funcall own u) (> (up:update-seq u) (or entered -1))) collect (%arm-row u (op:update-op u)))
                       (fail "not yet: our replica lacks the winner's arm")))
             (declared (third (fourth (round-arm-of arms round)))))
        (first-vault-due (first spent) (or declared (and (some #'fourth arms) 0))
                         (lg:total-obligations l) (lg:ledger-reserves-amount l) (lg:ledger-collateral-amount l)
                         (max 0 (- (reduce #'+ spent) (loop for o in (coerce (btx:tx-outputs tx) 'list) sum (btx:txout-value o)))))))))

(defun before-quorum-op-p (type)
  "May an operation of TYPE stand between a DisputeAcquire and the custodian's QuorumBegin (DEP-06 §Phase 4)?"
  (and (member type '(:quorum-add-member :quorum-remove-member :quorum-join)) t))

(defun early-op-refused (ops owed migration-reached-p)
  "DEP-06 §Phase 4: the position of the first of OPS, what a custodian recorded between its DisputeAcquire
   and its QuorumBegin, that a member refuses, or NIL.  Nobody cosigns there, so nothing may move but what
   seats the quorum.  What the confiscation left unpaid is owed all the same, so a chain that credited it
   early (an earlier release did) stands: a DepositOpen, which moves nothing; a MigrationCredit
   MIGRATION-REACHED-P holds of; and the OnchainCredit of an item of OWED (RESIDUE-OWED's), whole, to its
   deposit, once.  Vector: winner_residue.json, `early`."
  (position-if-not
   (lambda (o)
     (let ((type (op:operation-type o)))
       (or (before-quorum-op-p type)
           (eq type :deposit-open)
           (and (eq type :migration-credit) (funcall migration-reached-p o))
           (let ((i (and (eq type :onchain-credit)
                         (find-if (lambda (i) (and (eq (getf i :kind) :payment) (equalp (getf i :txid) (op:field o :txid)) (eql (getf i :vout) (op:field o :vout))
                                                   (= (getf i :msats) (op:field o :amount)) (equalp (getf (getf i :entry) :deposit-id) (op:field o :deposit-id))))
                                  owed))))
             (when i (setf owed (remove i owed)) t)))))
   ops))

(defun check-acquisition-chain (node rec acquire)
  "No value moved on REC since ACQUIRE, the custodian's signature alone having moved it, but the residue's
   (EARLY-OP-REFUSED)."
  (let* ((aseq (up:update-seq acquire)) (ops (mapcar #'op:update-op (record-updates-since rec aseq))))
    (unless (every (lambda (o) (before-quorum-op-p (op:operation-type o))) ops)
      (multiple-value-bind (owed undecided)
          (if (find :onchain-credit ops :key #'op:operation-type)
              (let ((conf (residue-confiscation node rec acquire))) (and conf (residue-owed node rec acquire conf :through aseq)))
              nil)
        (let ((at (early-op-refused ops owed (lambda (o)
                                               (let ((conf (residue-confiscation node rec acquire)))
                                                 (and conf
                                                      ;; No member was asked for it: it stands as the migration the accept, as the
                                                      ;; ledger had it at the acquire, and our chain bear out.  One that only ended the
                                                      ;; accept was anyone's word.
                                                      (let* ((l (ledger-at rec aseq)) (a (lg:ledger-dormancy-accept l)))
                                                        (multiple-value-bind (notice qb qu to-us)
                                                            (ignore-errors (lg:migration-evidence l (op:field o :source-notice-update) (op:field o :source-qb-update)))
                                                          (and a to-us
                                                               (handler-case (null (fr:migration-fault a (up:update-ledger-id qu) notice qu qb (chain-outputs node)))
                                                                 (fr:no-verdict (c) (push (princ-to-string c) undecided) nil)))))))))))
          (when at
            (fail "~:[~;not yet: ~]seq ~a, a ~a, was recorded before the custodian's QuorumBegin, with no quorum to cosign it~@[ (~a)~]"
                  undecided (+ aseq 1 at) (op:operation-type (nth at ops)) (first undecided))))))))

(defun record-updates-since (rec seq)
  "REC's updates above SEQ, oldest first."
  (loop for s from (1+ seq) to (lg:ledger-sequence (record-ledger rec))
        collect (or (record-update-at rec s) (fail "not yet: our replica lacks seq ~a" s))))

(defun check-own-claim (acquire claim-tx)
  "CLAIM-TX, the claim ACQUIRE names, is its author's own (LOT:CLAIM-CLAIMANT).  A vault that descends
   from another's claim proves nothing: a winner may pay its claim to a loser's address."
  (let ((witness (first (btx:tx-witnesses claim-tx))) (author (up:update-operator-id acquire)))
    (unless witness (fail "not yet: our chain view gives the claim without its witness"))
    (unless (and (equalp (lot:claim-claimant witness) (up:x-only author))
                 (equalp author (op:field (op:update-op acquire) :new-custodian)))
      (fail "the claim ~a is not the custodian's own" (txid-hex (btx:tx-txid claim-tx))))))

(defun check-claim-vault (node rec acquire funding vault-sats reserves)
  "FUNDING:0, VAULT-SATS, is the output ACQUIRE's claim, its author's own, paid, moved whole."
  (let* ((claim (op:field (op:update-op acquire) :claim-txid))
         (txs (or (node-tx-fn node) (fail "not yet: no chain view to follow the claim with")))
         (tx-fn (lambda (txid) (values (ignore-errors (funcall txs txid)))))
         (claim-tx (or (funcall tx-fn claim) (fail "not yet: the claim ~a is unknown to our chain view" (txid-hex claim))))
         (owed (recorded-owed node rec acquire))
         (hops (claim-descent tx-fn claim funding)))
    (check-own-claim acquire claim-tx)
    (case hops
      (:unknown (fail "not yet: a transaction between the claim and the vault is unknown to our chain view"))
      ((nil) (fail "the vault is not funded by output 0 of the claim ~a" (txid-hex claim))))
    (case (acquisition-value-refusal (btx:txout-value (elt (btx:tx-outputs claim-tx) 0)) (claim-due node rec acquire) hops vault-sats
                                     reserves owed)
      (:vault-below-declared (fail "the vault's ~a sats are less than the ~a the lottery and the winner's declared pledge come to, whole but for the fees"
                                   vault-sats (claim-due node rec acquire)))
      (:vault-below-claim (fail "the vault's ~a sats are less than the claim output, whole but for the fees" vault-sats))
      (:reserves-below-obligations (fail "reserves ~a are below the ~a msat the ledger owes, its confiscation's residue included" reserves owed)))))

(defun json-vault-reserves (node operator v)
  "The reserves the object V of an acquisition_sign names, under OPERATOR."
  (rs:build-reserves :operator operator :members (map 'list #'hex->bytes (w:jget v "members"))
                     :ledger-hash (hex->bytes (w:jget v "ledger_hash")) :quorum-expiry (w:jget v "quorum_expiry")
                     :ruleset (w:jget v "protocol_version") :network (intern (string-upcase (node-network node)) :keyword)))

(defun handle-acquisition-sign (node event params)
  "DEP-06 §Phase 4: a custodian moves a vault it funded, whose quorum lapsed before its QuorumBegin was
   recorded, into the vault of the quorum staged now.  We sign for a vault we are a member of, that
   descends from the claim, spent through an open tier, into exactly the next quorum's vault, whole."
  (let* ((id (w:event-ledger-id event)) (rec (progn (promote-acquired node id) (or (acquired-fork node id) (find-record node id)))))
    (unless rec (return-from handle-acquisition-sign nil))
    (when (record-owned-p rec) (return-from handle-acquisition-sign nil))
    (handler-case
        (let* ((want (asked-sequence params)) (ledger (record-ledger rec)))
          (when (and want (> want (lg:ledger-sequence ledger))) (cosign-catch-up node rec (1+ want)))
          (unless (custody-acquired-p rec) (fail "its custody did not change, or its custodian has begun a quorum"))
          (let* ((operator (lg:ledger-operator-key ledger)) (acq (record-latest rec :dispute-acquire)) (h (height node))
                 (tx (btx:parse-tx (bw:make-reader (hex->bytes (w:jget params "unsigned_tx")))))
                 (tier-index (w:jget params "tier_index"))
                 (cur (json-vault-reserves node operator (w:jget params "vault")))
                 (next (json-vault-reserves node operator (w:jget params "next_vault")))
                 (tier (or (and (integerp tier-index) (<= 0 tier-index) (nth tier-index (rs:reserves-tiers cur))) (fail "no such tier")))
                 (staged (mapcar #'lg:member-pubkey (lg:ledger-next-quorum-members ledger)))
                 (prevouts (map 'vector (lambda (in)
                                          (let* ((p (or (and (node-tx-fn node) (ignore-errors (funcall (node-tx-fn node) (btx:txin-prev-hash in))))
                                                        (fail "not yet: an input of the spend is unknown to our chain view")))
                                                 (out (elt (btx:tx-outputs p) (btx:txin-prev-index in))))
                                            (cons (btx:txout-value out) (btx:txout-script out))))
                                (btx:tx-inputs tx)))
                 (in0 (elt (btx:tx-inputs tx) 0)) (out0 (elt (btx:tx-outputs tx) 0)))
            (check-acquisition-chain node rec acq)
            (unless (member (node-pubkey node) (rs:reserves-members cur) :test #'equalp) (fail "not a member of the vault"))
            (unless (and (eql (btx:txin-prev-index in0) 0) (equalp (cdr (aref prevouts 0)) (rs:reserves-spk cur))) (fail "input 0 is not the vault named"))
            (unless (<= (rs:reserves-quorum-expiry cur) h) (fail "the vault's quorum has not lapsed: its QuorumBegin can be recorded"))
            (unless (and (= (btx:tx-locktime tx) (rs:tier-locktime tier)) (<= (rs:tier-locktime tier) h)) (fail "nLockTime ~a is not that of an open tier" (btx:tx-locktime tx)))
            (unless (equalp (btx:txout-script out0) (rs:reserves-spk next)) (fail "output 0 is not the next vault"))
            (unless (and (= (length staged) (length (rs:reserves-members next))) (null (set-exclusive-or staged (rs:reserves-members next) :test #'equalp)))
              (fail "the next vault's members are not the ones staged"))
            (unless (lg:quorum-expiry-ok-p (lg:ledger-next-quorum-members ledger) (rs:reserves-quorum-expiry next) h)
              (fail "the next vault's quorum_expiry ~a is past, or past its members' commitments" (rs:reserves-quorum-expiry next)))
            (let* ((txs (lambda (txid) (values (ignore-errors (funcall (node-tx-fn node) txid))))) (claim (op:field (op:update-op acq) :claim-txid))
                   (hops (claim-descent txs claim (btx:txin-prev-hash in0))))
              (check-own-claim acq (or (funcall txs claim) (fail "not yet: the claim ~a is unknown to our chain view" (txid-hex claim))))
              (when (eq hops :unknown) (fail "not yet: a transaction between the claim and the vault is unknown to our chain view"))
              (unless (integerp hops) (fail "the vault does not descend from the claim"))
              (unless (>= (btx:txout-value out0) (max (- (car (aref prevouts 0)) (acquisition-fee-allowance (car (aref prevouts 0))))
                                                      (least-vault-sats (recorded-owed node rec acq) (acquisition-floor-bps ledger))))
                (fail "the next vault would hold less than the vault, whole but for the fee, or than the ledger owes"))
              (unless (>= (btx:txout-value out0) (least-moved-sats (claim-due node rec acq) (1+ hops)))
                (fail "the next vault would hold less than the claim should have paid, whole but for the fees")))
            (log! node "signing ~a's move of its lapsed vault to its next quorum's" (subseq id 0 8))
            (respond node event t
                     :result (w:json-object "signer" (node-pubkey-hex node)
                                            "signature" (bytes->hex (schnorr:schnorr-sign (node-priv node)
                                                                                          (rot:tier-sighash tx 0 prevouts (nth tier-index (rs:reserves-leaves cur))) (random-aux)))))))
      (error (e) (log! node "refused acquisition_sign for ~a: ~a" (subseq id 0 8) e)
        (respond node event nil :error (princ-to-string e))))))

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
   one step further; then what its confiscation left unpaid, and any exits it left due."
  (promote-all node)
  (let ((work '()))
    (loop for r being the hash-values of (node-ledgers node)
          do (cond ((not (record-owned-p r)))
                   ((record-fork-p r)
                    (when (and (custody-acquired-p r) (acquire-binds-p node r)) (push (cons r #'drive-acquisition) work)))
                   (t (when (acquired-exits-due-p node r) (push (cons r #'settle-acquired-exits) work))
                      ;; first, so pushed last: the residue, while the reserves still are what they were sized as
                      (when (residue-pending-p node r) (push (cons r #'drive-residue) work)))))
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
