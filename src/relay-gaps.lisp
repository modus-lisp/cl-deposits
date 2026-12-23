;;;; src/relay-gaps.lisp — what a relay lacks of the ledgers we operate is published to it again.
;;;;
;;;; A publish is fire-and-forget.  (Signet, 2026-12-12: its relay dropped 17% of one operator's
;;;; events for 13 minutes, two updates of ledger D among them, and whoever read D from then on
;;;; stopped at the first.)  The outbox sends again what a relay does not confirm; what was lost
;;;; before, or while we were down, or what a relay lets go of, is found here: at the start, and
;;;; then every few minutes, the operator asks each relay for what it holds.
;;;;
;;;; - By sequence, a window at a time, and once: up to where a relay was found to have everything is
;;;;   remembered on disk, and the next pass goes on from there.  The first window is asked for
;;;;   again every hour: what a relay lets go of, or a relay that was wiped, shows there, and then
;;;;   all of it is checked.
;;;; - A read that was cut short is no answer.  Only an update missing from two finished reads is sent.
;;;; - Each relay by itself, and its word that it took the update is waited for.  Few go out in a pass,
;;;;   and one that does not stay is sent again less and less often.
;;;; - The operator first, for all of the ledger's chain: also what came before it took the ledger over.
;;;;   Then the members, one at a time.  An operator that is gone, or that leaves a hole on purpose, or
;;;;   a relay that lets an update go after its word that it took it, would leave the ledger with a hole
;;;;   for ever, and every judge with no replica of it with no verdict (DEP-06).  So a seated member
;;;;   also asks, and sends what is missing only once it has been missing for *MEMBER-FILL-WAIT* and
;;;;   *MEMBER-FILL-STEP* for each member seated before it (by key, lowest first): the operator, and
;;;;   those before it, have had their turn, and what one sent is there when the next looks again, so n
;;;;   members add one copy, not n.  What a member sends of others' updates is labelled re-sent
;;;;   (DEP-03): it is never taken for its own act.
;;;;
;;;; deposits-rust: node/heal.rs, the same rules and numbers.

(in-package #:cl-deposits.node)

(defparameter *gap-window* 100 "Sequences asked for at once.")
(defparameter *gap-closer* 20 "And when some seem missing.")
(defparameter *gap-relay-cap* 100
  "No relay gives fewer events than this of what it has: an answer of as many may not be all.")
(defparameter *gap-reads-for* 60 "Seconds a pass goes on reading from one relay about one ledger.")
(defparameter *gap-send-most* 100 "The most sent to one relay for one ledger in a pass.")
(defparameter *gap-owed-most* 500 "With this many known missing and not yet there, no more are looked for.")
(defparameter *gap-again* (cons 600 (* 6 3600)) "Seconds before an update is sent a second time; it doubles, up to the CDR.")
(defparameter *gap-first-again* 3600 "How often the first window is asked for again.")
(defparameter *member-fill-wait* 1800
  "Seconds a member leaves what a relay lacks to the operator: two of its passes and its first sending
   again (*GAP-AGAIN*), with time to spare.")
(defparameter *member-fill-step* 600
  "And to each member seated before it: more than a pass apart, so the one before has looked.")

(defparameter *gap-acts-again* 3600
  "How often a member asks again whether a judge reads the ledger's dispute acts by name.  A copy heaped over
   after every filler had found it there was looked at by nobody again: its verdict waited for good.  With this,
   one is found unread at most *GAP-ACTS-AGAIN* and a pass (300 s) after the heap, and the first honest member
   sends its own *MEMBER-FILL-WAIT* + *MEMBER-FILL-STEP* x its rank and a pass later: 6,000 s + 600 s x rank in
   all.  Of the chain's newest *GAP-ACTS-MOST* acts.")
(defparameter *gap-acts-most* 64 "The dispute acts of a chain asked for again: its newest so many.")

(defstruct (checked (:constructor make-checked (&key (next 0) last owed (first 0) (acts 0))))
  next     ; the relay has every update below this one, but for those owed
  last     ; the chain hash (hex) of the update before NEXT: of another chain nothing was checked
  owed     ; (seq times-sent when-to-look-again) ...: missing, or sent and not seen there since
  first    ; when the first window was last asked for
  acts)    ; when the chain's dispute acts were last asked for by name (a member's pass)

(defun relay-holds (bus relay id-hex seqs &optional author)
  "What RELAY has of the ledger at SEQS: the encodings, as a set, and how many events; NIL when it
   did not finish.  AUTHOR: only what it published."
  (multiple-value-bind (events cut)
      (bus:bus-held bus relay (flt:make-filter :kinds (list w:+kind-update+) :limit 500 :authors (and author (list author))
                                               :tags (list (cons "d" (list (subseq id-hex 0 16)))
                                                           (cons "n" (mapcar #'princ-to-string seqs)))))
    (unless cut
      (let ((set (make-hash-table :test #'equal)))
        (dolist (e events) (setf (gethash (ev:event-content e) set) t))
        (values set (length events))))))

(defun missing-there (bus relay id-hex ours author)
  "Those of OURS (updates) RELAY lacks; :CUT when it did not finish an answer.  Told by the whole
   encoding: a copy someone altered is not the update."
  (flet ((holds (us &optional by)
           (multiple-value-bind (set n) (relay-holds bus relay id-hex (mapcar #'up:update-seq us) by)
             (unless set (return-from missing-there :cut))
             (values (remove-if (lambda (u) (gethash (base64-encode (up:encode-update u)) set)) us) n))))
    ;; Asked a second time, for fewer: the first answer may have been full.
    (loop with seem = (and ours (holds ours))
          while seem
          append (let ((some (loop repeat *gap-closer* while seem collect (pop seem))))
                   (multiple-value-bind (still n) (holds some)
                     (if (< n *gap-relay-cap*)
                         still
                         ;; Anyone can publish any number of events at a sequence.
                         (loop for u in still
                               when (multiple-value-bind (lacks n) (holds (list u))
                                      (and lacks (or (< n *gap-relay-cap*) (holds (list u) author))))
                                 collect u)))))))

(defun dispute-act-p (u)
  "U is a DisputeEnter or a DisputeArmed: what a judge reads by name (DISPUTE-ACTS-ON-RELAYS)."
  (member (ignore-errors (op:operation-type (op:decode-operation (up:update-message u)))) '(:dispute-enter :dispute-armed)))

(defun judge-reads-there (bus relay u parties)
  "Whether RELAY gives U to a read by name: by its signer's name with its own label, or by one of PARTIES' names
   (x-only hex) labelled re-sent, each read not full (*ANSWERS-PER-MEMBER*); a dispute act as a judge of who acted
   asks, anything else at its sequence.  :CUT when
   none gave it and a read did not finish.  A copy under a key heaped with junk is held there and read by
   nobody (review 2026-12-23: a hostile first filler fills, then heaps its own key over the fill)."
  (let* ((d (op:discriminant (op:operation-type (op:decode-operation (up:update-message u)))))
         (enc (base64-encode (up:encode-update u))) (tag (cons "d" (list (w:ledger-tag (up:update-ledger-id u))))) (cut nil)
         ;; A dispute act as a judge reads it: by name and label, whatever its sequence.  Anything else as a reader
         ;; asks for a sequence it lacks: at its own.  (Asked without the sequence, the 65th update of one kind on was
         ;; never "read", and each member in turn sent the ledger again: run 2026-12-23.)
         (at (unless (dispute-act-p u) (list (cons "n" (list (princ-to-string (up:update-seq u))))))))
    (flet ((by (author label)
             (multiple-value-bind (events c)
                 (bus:bus-held bus relay (flt:make-filter :kinds (list w:+kind-update+) :authors (list author) :limit *answers-per-member*
                                                          :tags (list* tag (cons "t" (list label)) at)))
               (cond (c (setf cut t) nil)
                     ((>= (length events) *answers-per-member*) nil)
                     (t (some (lambda (e) (equal (ev:event-content e) enc)) events))))))
      (cond ((by (bytes->hex (up:x-only (up:update-operator-id u))) (princ-to-string d)) t)
            ((some (lambda (p) (by p (w:resent-label d))) parties) t)
            (cut :cut)
            (t nil)))))

(defun check-relay (bus relay id-hex chain tip now known author publish &key (wait 0) parties acts)
  "Check RELAY for a ledger of ours, whose updates FROM..TO are (CHAIN from to) (NIL: not to be had
   now), through sequence TIP, and send it what it lacks by PUBLISH (update -> T, or NIL and why).
   KNOWN, what earlier passes found, is brought up to date.  What is first found missing is sent WAIT
   seconds later, if it is missing still (0: the operator's, now).  PARTIES (a member's pass): an update there
   only as a copy no judge reads (JUDGE-READS-THERE) is missing still: so a member whose turn comes sends its own
   when a hostile one before it heaped junk over its copy.  ACTS (a member's pass): a function giving the chain's
   newest dispute acts, asked for again every *GAP-ACTS-AGAIN*.
   => (:sent seqs :refused n :why why :cut t)"
  (let ((sent '()) (refused 0) (why nil) (cut nil) (to-send '())
        (end (+ (get-internal-real-time) (* *gap-reads-for* internal-time-units-per-second))))
    (symbol-macrolet ((next (checked-next known)) (last-hash (checked-last known)) (owed (checked-owed known)))
      (labels ((lacking (ours)
                 (let ((lacks (missing-there bus relay id-hex ours author)))
                   (if (or (eq lacks :cut) (null parties))
                       lacks
                       (let ((unread '()))
                         (dolist (u (set-difference ours lacks) (append lacks (nreverse unread)))
                           (case (judge-reads-there bus relay u parties)
                             ((t))
                             (:cut (return :cut))
                             (t (push u unread))))))))
               (done () (return-from check-relay
                        (append (and sent (list :sent (reverse sent)))
                                (and (plusp refused) (list :refused refused :why why))
                                (and cut (list :cut t)))))
             (hash (u) (bytes->hex (up:chain-hash u))))
        (when (plusp next)
          (let ((u (first (or (funcall chain (1- next) (1- next)) (done)))))
            (unless (equal (hash u) last-hash)
              (setf next 0 last-hash nil owed '() (checked-first known) 0))))
        (when (and (> next *gap-window*) (>= now (+ (checked-first known) *gap-first-again*)))
          (let ((lacks (lacking (or (funcall chain 0 (1- *gap-window*)) (done)))))
            (if (eq lacks :cut)
                (setf cut t)
                (progn (setf (checked-first known) now)
                       (when (some (lambda (u) (not (assoc (up:update-seq u) owed))) lacks)
                         (setf next 0 last-hash nil))))))
        ;; A member: the dispute acts found there before, still read by name?  (*GAP-ACTS-AGAIN*)
        (when (and parties acts (not cut) (plusp next) (>= now (+ (checked-acts known) *gap-acts-again*)))
          (let ((lacks (lacking (remove-if (lambda (u) (or (>= (up:update-seq u) next) (assoc (up:update-seq u) owed))) (funcall acts)))))
            (if (eq lacks :cut)
                (setf cut t)
                (setf (checked-acts known) now
                      owed (sort (append owed (mapcar (lambda (u) (list (up:update-seq u) 0 (+ now wait))) lacks)) #'< :key #'first)))))
        ;; Those sent before: there by now?
        (let ((due (loop for (seq nil when) in owed when (>= now when) collect seq into d
                         while (< (length d) *gap-send-most*) finally (return d))))
          (when (and due (not cut))
            (let* ((ours (loop for s in due collect (first (or (funcall chain s s) (done)))))
                   (lacks (lacking ours)))
              (if (eq lacks :cut)
                  (setf cut t)
                  (setf to-send lacks
                        owed (remove-if (lambda (o) (and (member (first o) due)
                                                         (not (find (first o) lacks :key #'up:update-seq))))
                                        owed))))))
        (loop until (or cut (> next tip) (>= (length owed) *gap-owed-most*) (>= (get-internal-real-time) end))
              do (let* ((to (min tip (+ next *gap-window* -1)))
                        (ours (or (funcall chain next to) (return)))
                        (lacks (lacking ours)))
                   (when (eq lacks :cut) (setf cut t) (return))
                   (when (zerop next) (setf (checked-first known) now))
                   (let ((new (remove-if (lambda (u) (assoc (up:update-seq u) owed)) lacks)))   ; (one owed already has its time)
                     (setf owed (sort (append owed (mapcar (lambda (u) (list (up:update-seq u) 0 (+ now wait))) new)) #'< :key #'first))
                     (when (zerop wait) (setf to-send (append to-send new))))
                   (setf next (1+ to) last-hash (hash (car (last ours))))))
        ;; What is left over is due at the next pass.
        (loop for u in to-send repeat *gap-send-most*
              do (let ((o (assoc (up:update-seq u) owed)))
                   (setf (third o) (+ now (min (cdr *gap-again*) (* (car *gap-again*) (expt 2 (min 16 (second o)))))))
                   (incf (second o))
                   (multiple-value-bind (took reason) (funcall publish u)
                     (if took
                         (push (up:update-seq u) sent)
                         (progn (incf refused) (setf why reason)
                                (when (and (>= refused 3) (null sent)) (return)))))))   ; it takes nothing now
        (done)))))

;;; ---------------------------------------------------------------------------
;;; The node's passes

(defvar *relay-checks* (make-hash-table :test #'equal)
  "What is kept from one pass to the next, by the node's public key and data directory.")
(defstruct relay-checks (known nil) (tips (make-hash-table :test #'equal)) (lock (bt:make-lock "relay gaps")))

(defun relay-checks-of (node)
  (let ((key (cons (bytes->hex (node-pubkey node)) (and (node-data-dir node) (namestring (node-data-dir node))))))
    (sb-ext:with-locked-hash-table (*relay-checks*)
      (or (gethash key *relay-checks*) (setf (gethash key *relay-checks*) (make-relay-checks))))))

(defun relay-checks-path (node)
  (and (node-data-dir node) (merge-pathnames "relay-checks.sexp" (node-data-dir node))))

(defun read-relay-checks (node)
  "((ledger . url) . checked) ...; a file that does not read costs asking for it all again."
  (let ((path (relay-checks-path node)))
    (and path (probe-file path)
         (ignore-errors
          (with-open-file (in path)
            (let ((*read-eval* nil) (*package* (find-package '#:keyword)))
              (loop for (id url next last owed first acts) in (read in)
                    do (check-type id string) (check-type next (integer 0)) (check-type first (integer 0))
                       (check-type acts (or null (integer 0)))
                    collect (cons (cons id url) (make-checked :next next :last last :first first :acts (or acts 0)
                                                              :owed (mapcar #'copy-list owed))))))))))

(defun write-relay-checks (node known)
  (let ((path (relay-checks-path node)))
    (when path
      (let ((part (merge-pathnames "relay-checks.sexp.part" path)))
        (with-open-file (out part :direction :output :if-exists :supersede)
          (with-standard-io-syntax
            (prin1 (loop for ((id . url) . c) in known
                         collect (list id url (checked-next c) (checked-last c) (checked-owed c) (checked-first c) (checked-acts c)))
                   out)))
        (sb-posix:rename (namestring part) (namestring path))))))

(defun chain-range (rec from to)
  "REC's updates FROM..TO, those that are authentic, or NIL."
  ;; (a dispute we won stands on the deposed operator's chain, whose last update an earlier binary may
  ;;  have signed again with our key: that one is not published)
  (loop for seq from from to to
        for u = (record-update-at rec seq)
        do (unless u (return nil))
        when (authentic-memo-p u) collect u))

(defun chain-acts (rec)
  "The DisputeEnters and DisputeArmeds of REC's chain, its newest *GAP-ACTS-MOST*, those that are authentic."
  (let ((acts (sort (remove-if-not #'authentic-memo-p
                                   (append (copy-list (record-updates-of rec :dispute-enter)) (copy-list (record-updates-of rec :dispute-armed))))
                    #'> :key #'up:update-seq)))
    (reverse (subseq acts 0 (min *gap-acts-most* (length acts))))))

(defun member-rank (ledger pubkey)
  "Our place among the members LEDGER seats, lowest key first; NIL: we are not one of them."
  (flet ((x (k) (if (= (length k) 33) (subseq k 1) k)))
    (let* ((op (x (lg:ledger-operator-key ledger)))
           (keys (remove-duplicates
                  (remove-if (lambda (k) (equalp k op))
                             (mapcar (lambda (m) (x (lg:member-pubkey m)))
                                     (append (lg:ledger-quorum-members ledger) (lg:ledger-next-quorum-members ledger))))
                  :test #'equalp)))
      (position (x pubkey) (sort keys (lambda (a b) (minusp (compare-octets a b)))) :test #'equalp))))

(defun seated-parties (node rec)
  "The x-only keys (hex) whose copies of REC's updates a judge reads by name: those MEMBER-RANK ranks (seated now
   and next), its operator, and every key its chain has seated or been operated by (LEDGER-PARTIES)."
  (let ((l (record-ledger rec)))
    (flet ((x (k) (string-downcase (bytes->hex (if (= (length k) 33) (subseq k 1) k)))))
      (remove-duplicates
       (append (list (x (lg:ledger-operator-key l)))
               (mapcar (lambda (m) (x (lg:member-pubkey m))) (append (lg:ledger-quorum-members l) (lg:ledger-next-quorum-members l)))
               (mapcar #'string-downcase (ignore-errors (ledger-parties node (record-id-hex rec)))))
       :test #'string=))))

(defun compare-octets (a b)
  (loop for x across a for y across b unless (= x y) do (return (- x y)) finally (return (- (length a) (length b)))))

;;; ---- a dispute fork's acts --------------------------------------------------------------
;;;
;;; A fork is no chain a relay can be walked along, and CHECK-RELAY never looked at one.  A relay that lost a
;;; member's DisputeEnter after confirming it had it from nobody again: not from its signer, whose outbox was
;;; done, nor from the members that held the fork; and the member was reported and convicted for sitting the
;;; dispute out (kept/watch/live-fork-fill.lisp, 2026-12-23: 84 passes by four nodes over seven hours, nothing
;;; sent, DERELICTION-VERDICT (T NIL NIL)).  So every *GAP-ACTS-AGAIN* each DisputeEnter and DisputeArmed of a
;;; fork we hold is asked for by name, as a judge of who acted asks; one not given is owed, sent after WAIT
;;; (none for the fork's own signer; a member's turn for the others, whose copy goes labelled re-sent), and
;;; asked for again, less and less often, until a read gives it.

(defparameter *fork-fill* t "NIL: no fork's acts are looked at, as until 2026-12-23 (to compare).")

(defun in-seated-form (u ledger)
  "U as LEDGER seats its signer: under each key, among those LEDGER seats now and next and its operator's, that
   has its signer's x-coordinate, if it is then authentic; U itself when LEDGER seats no such key.  A list.
   A copy of an act under the other parity byte is another encoding with the same sequence and chain hash, and
   authentic too: sent in the act's place it is one that a judge comparing 33 bytes does not count (review
   2026-12-23).  A ledger may seat one party under both parity bytes (one in a quorum, the other as operator
   or in the next): then the act goes in each, since a judge counts it in the form the quorum it judges by
   seats the accused in, and which that is cannot be told here; so the fill and the judge cannot disagree.
   To be reconciled with ND::SAME-PARTY-P / RESTORED-IN (branch judge-undecodable) when the lines meet."
  (let* ((x (up:x-only (up:update-operator-id u)))
         (forms (remove-duplicates
                 (remove-if-not (lambda (k) (and (= (length k) 33) (equalp (subseq k 1) x)))
                                (cons (lg:ledger-operator-key ledger)
                                      (mapcar #'lg:member-pubkey (append (lg:ledger-quorum-members ledger) (lg:ledger-next-quorum-members ledger)))))
                 :test #'equalp)))
    (if (null forms)
        (and (authentic-memo-p u) (list u))
        (loop for form in (sort forms (lambda (a b) (minusp (compare-octets a b))))
              for seated = (if (equalp form (up:update-operator-id u))
                               u
                               (let ((c (up::copy-signed-update u))) (setf (up:update-operator-id c) form) c))
              when (and (equalp (up:chain-hash seated) (up:chain-hash u)) (authentic-memo-p seated)) collect seated))))

(defun fork-acts (fork ledger)
  "FORK's own DisputeEnters and DisputeArmeds, signed by its disputant (by x), authentic, each in the form(s)
   LEDGER seats its signer in and once (by form, sequence and chain hash), oldest first."
  (let ((by (up:x-only (record-fork-operator fork))))
    (sort (remove-duplicates
           (loop for u in (append (fork-own-updates fork :dispute-enter) (fork-own-updates fork :dispute-armed))
                 when (equalp (up:x-only (up:update-operator-id u)) by) append (in-seated-form u ledger))
           :test (lambda (a b) (and (= (up:update-seq a) (up:update-seq b)) (equalp (up:chain-hash a) (up:chain-hash b))
                                    (equalp (up:update-operator-id a) (up:update-operator-id b)))))
          #'< :key #'up:update-seq)))

(defun check-fork-acts (bus relay acts now known publish &key (wait 0) parties)
  "KNOWN is this fork's and this relay's (its OWED and ACTS).  Owed by sequence; acts that share one (two forks
   of their signer) are both its signatures, and each is asked for and sent.
   => (:sent seqs :refused n :why why :cut t)"
  (let ((owed (remove-if-not (lambda (e) (find (first e) acts :key #'up:update-seq)) (checked-owed known)))
        (sent '()) (refused 0) (why nil) (cut nil))
    (flet ((reads (u) (judge-reads-there bus relay u parties)))
      (when (>= now (+ (checked-acts known) *gap-acts-again*))
        (dolist (u acts)
          (unless (or cut (assoc (up:update-seq u) owed))
            (case (reads u)
              (:cut (setf cut t))
              ((nil) (push (list (up:update-seq u) 0 (+ now wait)) owed)))))
        (unless cut (setf (checked-acts known) now)))
      (unless cut
        (dolist (e (copy-list owed))
          (when (and (not cut) (<= (third e) now))
            (let ((lacking nil))
              (dolist (u (remove (first e) acts :key #'up:update-seq :test-not #'eql))
                (unless cut
                  (case (reads u)
                    (:cut (setf cut t))
                    ((nil)
                     (setf lacking t)
                     (handler-case (if (funcall publish u) (push (first e) sent) (progn (incf refused) (setf why "not taken")))
                       (error (c) (incf refused) (setf why (princ-to-string c))))))))
              (cond (cut)
                    (lacking (setf owed (substitute (list (first e) (1+ (second e))
                                                          (+ now (min (cdr *gap-again*) (* (car *gap-again*) (expt 2 (min 16 (second e)))))))
                                                    e owed)))
                    (t (setf owed (remove e owed)))))))))
    (setf (checked-owed known) (sort owed #'< :key #'first))
    (append (and sent (list :sent (nreverse sent))) (and (plusp refused) (list :refused refused :why why)) (and cut (list :cut t)))))

(defun fill-fork-acts (node checks now)
  "The dispute forks we hold: our own, and those of ledgers we are seated in or operate.  => what was done."
  (let ((did '()))
    (loop for fork in (loop for r being the hash-values of (node-ledgers node) when (record-fork-p r) collect r)
          for base = (and (record-fork-of fork) (find-record node (record-fork-of fork)))
          for l = (and base (record-ledger base))
          for acts = (and base (record-fork-operator fork) (fork-acts fork l))
          for wait = (and acts
                          (cond ((equalp (up:x-only (record-fork-operator fork)) (up:x-only (node-pubkey node))) 0)
                                ((equalp (lg:ledger-operator-key l) (node-pubkey node))
                                 ;; after every member: the rank past the last of them
                                 (+ *member-fill-wait*
                                    (* *member-fill-step*
                                       (flet ((x (k) (if (= (length k) 33) (subseq k 1) k)))
                                         (length (remove-duplicates
                                                  (remove (x (lg:ledger-operator-key l))
                                                          (mapcar (lambda (m) (x (lg:member-pubkey m)))
                                                                  (append (lg:ledger-quorum-members l) (lg:ledger-next-quorum-members l)))
                                                          :test #'equalp)
                                                  :test #'equalp))))))
                                (t (let ((rank (member-rank l (node-pubkey node))))
                                     (and rank (+ *member-fill-wait* (* rank *member-fill-step*)))))))
          when wait
            do (dolist (relay (bus:bus-relays (node-bus node)))
                 (let* ((url (bus:bus-relay-url (node-bus node) relay))
                        ;; (by the signer as it is seated: a fork held under its other parity byte is the same fork)
                        (key (cons (fork-key (record-fork-of fork) (up:update-operator-id (first acts))) url))
                        (known (or (cdr (assoc key (relay-checks-known checks) :test #'equal))
                                   (let ((c (make-checked))) (push (cons key c) (relay-checks-known checks)) c)))
                        (before (list (copy-tree (checked-owed known)) (checked-acts known)))
                        (pass (check-fork-acts (node-bus node) relay acts now known
                                               (lambda (u) (bus:bus-publish-to (node-bus node) relay (w:update-event (node-keypair node) u)))
                                               :wait wait :parties (seated-parties node base))))
                   (when (getf pass :sent)
                     (log! node "~a gave no read by name the dispute acts ~a of ~a's fork of ledger ~a: sent again~a" url (getf pass :sent)
                           (subseq (bytes->hex (record-fork-operator fork)) 0 10) (subseq (record-fork-of fork) 0 8)
                           (if (plusp wait) " (as a member: its signer did not)" "")))
                   (when (getf pass :refused)
                     (log! node "~a lacks dispute acts of a fork of ledger ~a, and did not take ~a: ~a" url (subseq (record-fork-of fork) 0 8)
                           (getf pass :refused) (getf pass :why)))
                   (unless (equal before (list (checked-owed known) (checked-acts known)))
                     (handler-case (write-relay-checks node (relay-checks-known checks))
                       (error (e) (log! node "what the relays hold was not noted down: ~a" e))))
                   (when pass (push (list* (car key) url pass) did)))))
    did))

;;; Reveals (DEP-04 "A dispute under way"; node.lisp, "A reveal one node holds and another lacks"): fork fill's
;;; sibling.  While a lottery we hold reveals of is unclaimed, each relay is asked, by the armer's name and by
;;; ours, for each reveal we hold; one it does not give is sent to it: our own at once, another's as a labelled
;;; copy once its armer has had *MEMBER-FILL-WAIT* and those ranked before us *MEMBER-FILL-STEP* each.

(defvar *reveal-fill* (make-hash-table :test #'equal :synchronized t)
  "(node key, ledger, member, preimage, relay url) -> (missing since . not sent again before, the wait after).")

(defun relay-gives-reveal-p (bus relay id-hex authors preimage)
  "Whether RELAY gives, under one of AUTHORS (x-only hex), a reveal of PREIMAGE for ID-HEX: T, NIL, or :CUT."
  (multiple-value-bind (events cut)
      (bus:bus-held bus relay (flt:make-filter :kinds (list w:+kind-lottery-reveal+) :authors authors :limit *reveals-of-one*
                                               :tags (list (cons "l" (list id-hex)))))
    (cond ((eq events :cut) :cut)
          (cut :cut)
          (t (let ((hex (bytes->hex preimage)))
               (and (some (lambda (e) (and (ev:valid-event-p e)
                                           (equal (ignore-errors (w:jget (w:parse-json (ev:event-content e)) "preimage_hex")) hex)))
                          events)
                    t))))))

(defun fill-reveals (node now)
  "Send each relay the reveals we hold that it does not give, of every lottery still unclaimed.  => what was sent."
  (let ((did '()) (bus (node-bus node)))
    (when (and *reveal-handover* bus)
      (loop for id being the hash-keys of (node-reveals node) using (hash-value reveals)
            for rec = (find-record node id)
            when (and rec reveals (ignore-errors (fork-lottery node id)))
              do (dolist (r reveals)
                   (let* ((ours (equalp (up:x-only (car r)) (up:x-only (node-pubkey node))))
                          (l (record-ledger rec))
                          (rank (or (member-rank l (node-pubkey node))
                                    (length (append (lg:ledger-quorum-members l) (lg:ledger-next-quorum-members l)))))
                          (wait (if ours 0 (+ *member-fill-wait* (* rank *member-fill-step*)))))
                     (dolist (relay (bus:bus-relays bus))
                       (let* ((url (bus:bus-relay-url bus relay))
                              (key (append (reveal-content-key node id (car r) (cdr r)) (list url)))
                              (state (gethash key *reveal-fill*))
                              (there (relay-gives-reveal-p bus relay id
                                                           (list (bytes->hex (up:x-only (car r))) (k:public-hex (node-keypair node)))
                                                           (cdr r))))
                         (cond ((eq there t) (remhash key *reveal-fill*))
                               ((eq there :cut))                      ; no answer is no absence
                               ((null state) (setf state (list now (+ now wait) (car *gap-again*)) (gethash key *reveal-fill*) state)))
                         (when (and state (null there) (>= now (second state)))
                           (let ((copy (reveal-copy node id (car r) (cdr r))))
                             (when copy
                               (multiple-value-bind (took why) (bus:bus-publish-to bus relay copy)
                                 (setf (second state) (+ now (third state))
                                       (third state) (min (cdr *gap-again*) (* 2 (third state))))
                                 (log! node "~a gave no reveal of ~a for ledger ~a: sent~a~@[; not taken: ~a~]" url
                                       (subseq (bytes->hex (car r)) 0 10) (subseq id 0 8) (if ours "" " as a copy") (and (not took) why))
                                 (push (list id url (bytes->hex (car r)) took) did)))))))))))
    did))

(defun fill-relay-gaps (node &key (now (get-universal-time)))
  "Check every relay for every ledger we operate or are seated in.  One pass at a time."
  (let ((checks (relay-checks-of node)) (did '()))
    (when (bt:acquire-lock (relay-checks-lock checks) nil)
      (unwind-protect
           (progn
             (unless (relay-checks-known checks) (setf (relay-checks-known checks) (read-relay-checks node)))
             (loop for (rec . wait)
                     in (loop for r being the hash-values of (node-ledgers node)
                              for l = (record-ledger r)
                              for rank = (and (not (record-fork-p r)) (not (equalp (lg:ledger-operator-key l) (node-pubkey node)))
                                              (member-rank l (node-pubkey node)))
                              when (and (not (record-fork-p r)) (equalp (lg:ledger-operator-key l) (node-pubkey node)))
                                collect (cons r 0)
                              else when rank
                                collect (cons r (+ *member-fill-wait* (* rank *member-fill-step*))))
                     do
               (let* ((id (record-id-hex rec)) (tip (lg:ledger-sequence (record-ledger rec)))
                      ;; what came since the last pass may still be on its way
                      (through (min tip (or (gethash id (relay-checks-tips checks)) tip))))
                 (setf (gethash id (relay-checks-tips checks)) tip)
                 (dolist (relay (bus:bus-relays (node-bus node)))
                   (let* ((url (bus:bus-relay-url (node-bus node) relay)) (key (cons id url))
                          (known (or (cdr (assoc key (relay-checks-known checks) :test #'equal))
                                     (let ((c (make-checked))) (push (cons key c) (relay-checks-known checks)) c)))
                          (before (list (checked-next known) (checked-last known) (copy-tree (checked-owed known)) (checked-first known)
                                        (checked-acts known)))
                          (pass (check-relay (node-bus node) relay id (lambda (a b) (chain-range rec a b)) through now known (node-author node)
                                             (lambda (u)
                                               ;; (another's labelled re-sent: w:update-event)
                                               (bus:bus-publish-to (node-bus node) relay (w:update-event (node-keypair node) u)))
                                             :wait wait :parties (and (plusp wait) (seated-parties node rec))
                                             :acts (and (plusp wait) (lambda () (chain-acts rec))))))
                     (when (getf pass :sent)
                       (log! node "~a lacked updates of ledger ~a: sent ~a again, from seq ~a~a" url (subseq id 0 8)
                             (length (getf pass :sent)) (first (getf pass :sent))
                             (if (plusp wait) " (as a member: nobody else did)" "")))
                     (when (getf pass :refused)
                       (log! node "~a lacks updates of ledger ~a, and did not take ~a: ~a" url (subseq id 0 8) (getf pass :refused) (getf pass :why)))
                     (unless (equal before (list (checked-next known) (checked-last known) (checked-owed known) (checked-first known)
                                                 (checked-acts known)))
                       (handler-case (write-relay-checks node (relay-checks-known checks))
                         (error (e) (log! node "what the relays hold was not noted down: ~a" e))))
                     (when pass (push (list* id url pass) did))))))
             (when *fork-fill* (setf did (append (fill-fork-acts node checks now) did)))
             (setf did (append (fill-reveals node now) did)))
        (bt:release-lock (relay-checks-lock checks))))
    did))

(defun start-relay-gap-watch (node &key (interval 300))
  "FILL-RELAY-GAPS soon after the start, then every INTERVAL s, on a thread of its own."
  (bt:make-thread (lambda ()
                    (sleep (min 10 interval))
                    (loop (handler-case (fill-relay-gaps node)
                            (error (e) (log! node "what the relays lack: ~a" e)))
                          (sleep interval)))
                  :name "cld-relay-gaps"))
