;;;; src/missed.lisp — what was published while we were not listening.
;;;;
;;;; The live subscription starts a minute before the process does, and CATCH-UP applies the
;;;; operator's updates alone.  A member that was down while the others entered a dispute and armed
;;;; never learned of them: past the tier where one signature is enough it confiscated over its own
;;;; arm alone, and was accused over it (regtest 466c0c31, deec8c47).  Two reads mend that:
;;;;
;;;;   READ-MISSED   every watch pass: all that was published about the ledgers we hold since the last
;;;;                 such read that finished.  A restart, a lost connection and a lost delivery are
;;;;                 the same to it.
;;;;   READ-DISPUTE  before we propose or sign a spend that rests on who entered and armed: all of one
;;;;                 dispute, whatever its age.  Not finished, we propose nothing and sign nothing.

(in-package #:cl-deposits.node)

(defparameter +dispute-kinds+ (list w:+kind-fraud-proof+ w:+kind-rotation-tx+ w:+kind-spend-challenge+ w:+kind-challenge-answer+)
  "What is published about a ledger in dispute beside its updates, by d tag; reveals go by l tag.")
(defparameter +dispute-op-types+ (mapcar (lambda (op) (princ-to-string (op:discriminant op)))
                                         '(:quorum-begin :dispute-enter :dispute-acquire :dispute-yield :dispute-armed))
  "The updates read for a dispute; what its forks hold between them, CATCH-UP-FORK fetches by number.")
(defparameter +dispute-own-ops+ (cons "t" +dispute-op-types+) "What each signed of them, under its own key.")
(defparameter +dispute-resent-ops+ (cons "t" (mapcar #'w:resent-label +dispute-op-types+))
  "What was re-sent of others' (DEP-03 \"When builder and voter hold different arms\"), labelled apart.")
(defparameter +dispute-ops+ (cons "t" (w:labels-with-resent +dispute-op-types+)) "Both.")
(defparameter *missed-pages* 400 "Most pages of one read: past it the read is not finished.")
(defparameter *missed-pages-of-others* 20
  "Most pages read of everyone at once for one dispute.  Its parties are read by name, so past it what is
   unread is strangers', and no flood of theirs keeps us from voting.")
(defparameter *most-of-one* 10000
  "Most events read of one party to a dispute, and *MOST-BYTES-OF-ONE* its most bytes.  One that publishes more
   arms for nothing there, and holds nobody up: the largest on record is 1130 events, 1.1 MB, of one key on one
   ledger (regtest, every copy counted).")
(defparameter *most-bytes-of-one* 32000000)
(defparameter *missed-batch* 40 "Ledgers asked for in one READ-MISSED filter.")
(defparameter *missed-overlap* 600 "Seconds READ-MISSED reads again: clocks differ, and relays index by second.")
(defparameter *missed-interval* 300 "Seconds between READ-MISSED passes once one has finished.")

(defun unix-now () (- (get-universal-time) 2208988800))

(defparameter *first-page* 8
  "Events asked for first: four times as many each time a page comes quickly, a quarter, and no more than that
   again, after one that did not finish.  A page of 500 events of a megabyte each never does, and whoever published them kept a quorum from
   confiscating.  Small first, since a relay goes on sending a page we gave up on.")
(defparameter *largest-page* 500)
(defparameter *least-cap* 100 "No relay gives fewer than this of what it has.")

(defun worse-read (a b) "The worse of two ends of READ-PAGES."
  (let ((order '(t :crowded :more nil))) (if (> (position a order) (position b order)) a b)))

(defun read-pages (bus take kinds tags &key since authors (pages *missed-pages*) most most-bytes)
  "Call TAKE on each page of the stored events of KINDS, TAGS and AUTHORS since SINCE as it arrives, newest
   first, its events new and authentic: a stranger's large ones are not all held at once.  A relay answers
   with its newest few hundred: ask again up to the oldest second seen, until nothing is new.  T when the
   relays finished giving them; :CROWDED when they did, but one second held more than a relay gives at once
   (anyone can date as many as it likes beside another's, and what is hidden there was not seen); :MORE when
   PAGES, or MOST events or MOST-BYTES, were not enough; NIL when a page was cut short or failed."
  (let ((all (make-hash-table :test #'equal)) (end t))
    (dolist (relay (bus:bus-each bus) end)
      (setf end (worse-read end (%read-pages relay take all kinds tags since authors pages most most-bytes)))
      (unless end (return nil)))))

(defun %read-pages (bus take all kinds tags since authors pages &optional most most-bytes)
  (let ((seen (make-hash-table :test #'equal)) (until nil) (end t) (page *first-page*) (ceiling *largest-page*) (growing nil) (bytes 0))
    (loop repeat pages
          do (let ((asked page) (start (get-internal-real-time)))
               (multiple-value-bind (events cut)
                   (handler-case (bus:bus-fetch bus (flt:make-filter :kinds kinds :tags tags :since since :until until :authors authors :limit asked))
                     (error () (values nil :failed)))
                 (if cut
                     (progn (cond ((and growing until (plusp until))     ; more of that second than fits in the time
                                   (setf end :crowded) (decf until))
                                  ((= asked 1) (return nil)))
                            (setf growing nil page (if (<= asked *first-page*) 1 (floor asked 4)) ceiling page))
                     (let* ((new (remove-if (lambda (e) (gethash (ev:event-id e) seen)) events)) (n (length events))
                            (one-second (and until (plusp n) (every (lambda (e) (= (ev:event-created-at e) until)) events))))
                       (setf growing nil)
                       (when (< (* 8 (- (get-internal-real-time) start)) (* bus:*fetch-timeout* internal-time-units-per-second))
                         (setf page (min ceiling (* 4 asked))))
                       (dolist (e new) (setf (gethash (ev:event-id e) seen) t))
                       ;; a fetch, unlike a subscription, hands over what the relay said unchecked
                       (let ((first-seen (remove-if (lambda (e) (shiftf (gethash (ev:event-id e) all) t)) new)))
                         (when first-seen (funcall take (remove-if-not #'ev:valid-event-p first-seen))))
                       (incf bytes (loop for e in new sum (length (ev:event-content e))))
                       (cond ((or (and most (> (hash-table-count seen) most)) (and most-bytes (> bytes most-bytes))) (return :more))
                             (new (setf until (reduce #'min new :key #'ev:event-created-at)))
                             ;; that second fills the page: ask for more of it, and go on below it when the
                             ;; relay gives no more
                             ((and one-second (>= n asked) (< asked *largest-page*))
                              (setf page (min *largest-page* (* 4 asked)) growing t))
                             ((and one-second (> n 1) (plusp until))
                              (when (>= n *least-cap*) (setf end :crowded))
                              (decf until))
                             (t (return end)))))))
          finally (return :more))))

(defun read-missed-updates (node bus d ids what &rest keys &key &allow-other-keys)
  "READ-PAGES of the updates tagged WHAT of the ledgers IDS (D, their tag), taken in by sequence once all are
   read, whether or not we saw an event of one before: one that came before the chain it continues was
   dropped then.  Only what is an authentic update of such a ledger is kept meanwhile."
  (let* ((held '())
         (done (apply #'read-pages bus
                      (lambda (events)
                        (dolist (e events)
                          (let ((u (and (not (string= (ev:event-pubkey e) (k:public-hex (node-keypair node)))) (ignore-errors (w:event->update e)))))
                            (when (and u (member (bytes->hex (up:update-ledger-id u)) ids :test #'string=) (authentic-memo-p u))
                              (push (cons (up:update-seq u) e) held)))))
                      (list w:+kind-update+) (list d what) keys)))
    (dolist (e (mapcar #'cdr (sort held #'< :key #'car)) done)
      (handler-case (handle-update node e)
        (error (c) (log! node "missed update ~a: ~a" (subseq (ev:event-id e) 0 8) c))))))

(defvar *reveals-everyone* nil
  "How the last read of everyone's reveals ended (READ-PAGES' value), for READ-DISPUTE: REVEALS-UNHEARD.")
(defvar *reveals-by-name* nil
  "((author x-only hex . how the read of that author's own reveals ended) ...) of the read under way, for READ-DISPUTE.")
(defparameter *reveals-unheard* t "NIL: as until 2026-12-23, an armer with no reveal in hand did not reveal (to compare).")

(defparameter *reveals-of-one* 64
  "Most reveals read of one armer by name, for each of the ledger's two tags: its newest (DEP-04; the same number
   in deposits-rust, REVEALS_PER_ARMER; vectors/reveals_read.json).  The most on record of one key on one
   ledger: 7 (regtest), 2 (signet).")
(defparameter *reveal-bytes-of-one* (* 16 1024 1024) "And about this much of them.")

(defun newest-of-author (events most &key (at #'ev:event-created-at) (id #'ev:event-id))
  "(values the MOST newest of EVENTS, whether there were more).  Newest first as a relay gives them (NIP-01):
   by date, and of one second the lower id first.  What an author publishes past the cap buries its own."
  (let ((sorted (sort (copy-list events)
                      (lambda (a b) (let ((ta (funcall at a)) (tb (funcall at b)))
                                      (or (> ta tb) (and (= ta tb) (string< (funcall id a) (funcall id b)))))))))
    (values (subseq sorted 0 (min most (length sorted))) (> (length sorted) most))))

(defun read-reveals-of (node bus author d ids)
  "The reveals under AUTHOR's own key about IDS, its newest *REVEALS-OF-ONE* under each tag handled as if just
   arrived.  T when the relays gave them to the end; :MORE when it has more than that (its own heap: what lies
   below is not read, at its own loss); NIL when a read was cut."
  (let ((end t))
    (dolist (tag (list (cons "l" ids) d) end)
      (let* ((got '())
             (done (read-pages bus (lambda (events) (setf got (append events got))) (list w:+kind-lottery-reveal+) (list tag)
                               :authors (list author) :most *reveals-of-one* :most-bytes (1- *reveal-bytes-of-one*))))
        (multiple-value-bind (newest more) (newest-of-author (remove-duplicates got :key #'ev:event-id :test #'string=) *reveals-of-one*)
          (dolist (e (sort (copy-list newest) #'< :key #'ev:event-created-at)) (handle-event node e))
          (setf end (worse-read end (cond ((null done) nil) ((or more (not (eq done t))) :more) (t t)))))))))

(defun read-missed-rest (node bus d ids &rest keys &key &allow-other-keys)
  "READ-PAGES of what else is published about IDS, each event handled as if it had just arrived.  After
   the updates: a proof, a challenge or a reveal is about a dispute we must hold."
  (flet ((take (events) (dolist (e (sort (copy-list events) #'< :key #'ev:event-created-at)) (handle-event node e))))
    (let ((rest (apply #'read-pages bus #'take +dispute-kinds+ (list d) keys))
          (reveals (if (getf keys :authors)
                       ;; by name: each author's newest few, the same in both implementations
                       (let ((end t))
                         (dolist (a (getf keys :authors) end)
                           (let ((its (read-reveals-of node bus a d ids)))
                             (push (cons a its) *reveals-by-name*)
                             (setf end (worse-read end its)))))
                       (setf *reveals-everyone* (apply #'read-pages bus #'take (list w:+kind-lottery-reveal+) (list (cons "l" ids)) keys)))))
      (worse-read rest reveals))))

(defun tag-of (id-hex) (subseq id-hex 0 16))

(defun when-said (unix) "UNIX time as the log writes it."
  (multiple-value-bind (s m h d mo y) (decode-universal-time (+ unix 2208988800) 0)
    (format nil "~d-~2,'0d-~2,'0dT~2,'0d:~2,'0d:~2,'0dZ" y mo d h m s)))

;;; One dispute, whole.

(defun dispute-read-state (node id-hex)
  (let ((table (node-dispute-reads node)))
    (sb-ext:with-locked-hash-table (table)
      (or (gethash id-hex table) (setf (gethash id-hex table) (list :whole-at nil :waiting-since nil :flooders nil :reveals-whole t :reveals-by-name nil))))))

;;; Who revealed (DEP-04, "A read that must be whole is by name"; vectors/reveals_read.json).
;;;
;;; A reveal is authored by its armer's own key, so nobody else can put one there and the read of that armer by
;;; name decides alone: read to the end with no reveal, it did not reveal, whatever a stranger dated into one
;;; second under the ledger's tag; what the armer itself heaps under its own key so that its read does not end
;;; (more than *MOST-OF-ONE*, or a second of its own that holds more than a relay gives) is at its own loss: it
;;; did not reveal.  A read by name the relay did not answer is no answer: that armer is UNHEARD, never "did not
;;; reveal", and nothing is claimed or attested over a subset then.  Everyone's read reaching the end answers
;;; for every armer.
;;;
;;; The one exception, while a ruleset without :REVEALS-BY-NAME governs the ledger (every node of a quorum on a
;;; build that publishes its reveal under its own key declares the next one): deposits-rust published its
;;; reveal under its messaging key, which no record binds to the member, and such a reveal is read only with
;;; everyone's.  Then an armer with no reveal in hand is unheard for as long as everyone's read does not reach
;;; the end, also when its own read did.  Run 2026-12-23 without it: a reveal under no party's key beside 1,200
;;; of a stranger's in its second was not seen, the dispute was "whole", and past the deadline the claim went
;;; over the others: an honest armer cut out of the draw.  With it, anyone can hold such a ledger's claim with
;;; one second of junk for as long as a relay keeps it: the price of the exception, and why it ends.

(defun unheard-armers (armers preimages whole legacy)
  "How many of ARMERS, each (commitment . how the read of its own reveals ended: :FINISHED, :CAPPED by its own
   heap, or :CUT), are unheard: no preimage in hand opens the commitment, everyone's read did not reach the end
   (WHOLE is NIL), and its own read was cut, or LEGACY (reveals under a key that is not the armer's are still
   read).  (vectors/reveals_read.json; deposits-rust: armers_unheard.)"
  (if whole
      0
      (count-if (lambda (a) (and (not (find (car a) preimages :key #'lot:commitment-of :test #'equalp))
                                 (or legacy (eq (cdr a) :cut))))
                armers)))

(defun legacy-reveals-p (node id-hex)
  "Whether reveals under a key that is not their armer's are still read for ID-HEX: its ruleset lacks :REVEALS-BY-NAME."
  (let ((r (find-record node id-hex)))
    (not (and r (lg:ruleset-rule-p (lg:ledger-active-ruleset (record-ledger r)) :reveals-by-name)))))

(defun reveals-unheard (node id-hex lottery)
  "How many of LOTTERY's participants are unheard after the last read of ID-HEX's reveals (READ-DISPUTE); NIL
   when none."
  (and *reveals-unheard*
       (let* ((state (dispute-read-state node id-hex))
              (n (unheard-armers (mapcar (lambda (p)
                                           (let ((end (assoc (bytes->hex (lot:participant-pubkey p)) (getf state :reveals-by-name) :test #'string=)))
                                             (cons (lot:participant-commitment p)
                                                   (cond ((null (cdr end)) :cut)        ; not read, or the relay did not answer
                                                         ((eq (cdr end) t) :finished)
                                                         (t :capped)))))                ; :MORE, :CROWDED: its own heap
                                         (lot:lottery-participants lottery))
                                 (nth-value 1 (revealed-indices node id-hex lottery))
                                 (getf state :reveals-whole)
                                 (legacy-reveals-p node id-hex))))
         (and (plusp n) n))))

(defun read-dispute (node id-hex &key (age 0))
  "Take in all the relays hold of ID-HEX's dispute, unless a whole read is at most AGE seconds old.  T when
   the read is whole; else NIL, and the log says what is waited for and since when."
  (let ((state (dispute-read-state node id-hex)) (now (unix-now)) (bus (node-bus node)))
    (when (or (null bus) (relay-blind-p node id-hex)   ; FAULT :blind-relay reads nothing of it, by design
              (and (plusp age) (getf state :whole-at) (<= (- now (getf state :whole-at)) age)))
      (return-from read-dispute t))
    (let* ((d (cons "d" (list (tag-of id-hex)))) (ids (list id-hex)) (whole t) (flooders '())
           (everyone (list :pages *missed-pages-of-others*)))
      (flet ((read-all (reader &optional resent)
               ;; READER of everyone; when that takes more pages than we read, of each party by name.  RESENT: a
               ;; reader of what each re-sent of others', read apart from its own and to the same limit, past which
               ;; the reading ends and takes no arm away (an arm counts only with its whole chain, under any key)
               (case (funcall reader everyone)
                 ((t) t)
                 ;; a party's own crowd hides only its own; of one past its limit we hold what we did read
                 ((:more :crowded)
                  (every (lambda (p)
                           (let* ((limit (list :authors (list p) :most *most-of-one* :most-bytes *most-bytes-of-one*))
                                  (end (funcall reader limit)))
                             (when (eq end :more) (pushnew p flooders :test #'string=))
                             (let ((again (if resent (funcall resent limit) t)))
                               (when (eq again :more) (log! node "dispute ~a: more re-sent by ~a than we read" (subseq id-hex 0 8) (subseq p 0 8)))
                               ;; a cut read of either is no whole read; past the limit of its re-sends is
                               (and again end))))
                         (ledger-parties node id-hex))))))
        (let ((*cut-read* nil) (*reveals-everyone* :unread) (*reveals-by-name* '()))
          (unwind-protect
               (progn
          (unless (read-all (lambda (keys) (apply #'read-missed-updates node bus d ids (if (getf keys :authors) +dispute-own-ops+ +dispute-ops+) keys))
                            (lambda (keys) (apply #'read-missed-updates node bus d ids +dispute-resent-ops+ keys)))
            (setf whole nil))
          ;; a fork we already hold may go on past what its types name
          (dolist (f (forks-of node id-hex))
            (let ((past (cons "n" (loop with tip = (lg:ledger-sequence (record-ledger f)) for i from 1 to 200 collect (princ-to-string (+ tip i))))))
              (unless (or (record-owned-p f) (read-all (lambda (keys) (apply #'read-missed-updates node bus d ids past keys)))) (setf whole nil))))
          (unless (read-all (lambda (keys) (apply #'read-missed-rest node bus d ids keys))) (setf whole nil))
          (when *cut-read* (setf whole nil)))
            ;; whether everyone's reveals were read to the end: REVEALS-UNHEARD
            (unless (eq *reveals-everyone* :unread)
              (let ((was (getf state :reveals-whole)) (now-whole (eq *reveals-everyone* t)))
                (setf (getf state :reveals-whole) now-whole (getf state :reveals-by-name) *reveals-by-name*)
                (when (and was (not now-whole))
                  (log! node "dispute ~a: the relays did not give us everyone's reveals to the end (~a): each armer's are read by its name"
                        (subseq id-hex 0 8) *reveals-everyone*)))))))
      (when (and whole (set-exclusive-or flooders (getf state :flooders) :test #'string=))
        (log! node "dispute ~a: more than we read published by ~:[nobody now~;~:*~{~a~^, ~}~]"
              (subseq id-hex 0 8) (mapcar (lambda (p) (subseq p 0 8)) flooders)))
      (when whole (setf (getf state :flooders) flooders))
      (cond (whole (when (getf state :waiting-since)
                     (log! node "dispute ~a: read whole from the relays, waited since ~a" (subseq id-hex 0 8) (when-said (getf state :waiting-since))))
                   (setf (getf state :whole-at) now (getf state :waiting-since) nil))
            (t (unless (getf state :waiting-since) (setf (getf state :waiting-since) now))
               (log! node "dispute ~a: the relays have not finished giving us what its members published; waiting since ~a, proposing and signing nothing"
                     (subseq id-hex 0 8) (when-said (getf state :waiting-since)))))
      whole)))

(defun flooder-p (node id-hex armer33)
  "ARMER33 published more of ID-HEX's dispute than we read of one party (READ-DISPUTE)."
  (and (member (bytes->hex (up:x-only armer33)) (getf (dispute-read-state node id-hex) :flooders) :test #'string=) t))

(defun dispute-held (node id-hex)
  "What a spend of ID-HEX's dispute is built from, as we hold it: who entered, every armer's latest arm that
   counts (a member that arms anew each pass keeps nobody waiting) and every reveal."
  (list (length (dispute-forks node id-hex))
        (mapcar (lambda (a) (list (first a) (sixth a))) (remove-if (lambda (a) (flooder-p node id-hex (first a))) (armers-of node id-hex)))
        (length (reveals-of node id-hex))))

(defun need-dispute-read (node id-hex &key (age 0) proposing)
  "Signal unless ID-HEX's dispute is read whole (READ-DISPUTE).  PROPOSING: also when the read brought an
   entry, an arm or a reveal we did not hold: what we were about to propose was built without it, and the
   next pass builds it anew, its window and its shape with it."
  (let ((held (and proposing (dispute-held node id-hex))))
    (unless (read-dispute node id-hex :age age)
      (fail "the relays have not finished giving us the dispute (waiting since ~a)"
            (when-said (getf (dispute-read-state node id-hex) :waiting-since))))
    (when (and proposing (not (equalp held (dispute-held node id-hex))))
      (fail "the relays held an entry, an arm or a reveal we had missed; proposing from it next pass"))))

;;; Every ledger we hold, since the last time.

(defun missed-file (node) (and (node-data-dir node) (merge-pathnames "read-through.sexp" (node-data-dir node))))

(defun load-missed-mark (node)
  "The time up to which a finished READ-MISSED had read, or NIL: never, and it reads everything."
  (let ((f (missed-file node)))
    (and f (probe-file f)
         (let ((v (ignore-errors (with-open-file (in f) (with-standard-io-syntax (let ((*read-eval* nil)) (read in nil nil)))))))
           (and (integerp v) v)))))

(defun save-missed-mark (node mark)
  (let ((f (missed-file node)))
    (when f
      (ensure-directories-exist f)
      (let ((new (make-pathname :type "new" :defaults f)))
        (with-open-file (out new :direction :output :if-exists :supersede) (with-standard-io-syntax (prin1 mark out)))
        (rename-file new f)))))

(defun held-ledger-ids (node)
  (sb-ext:with-locked-hash-table ((node-ledgers node))
    (loop for r being the hash-values of (node-ledgers node) when (and (record-p r) (not (record-fork-p r))) collect (record-id-hex r))))

(defun read-missed (node &key force)
  "Take in what was published about the ledgers we hold since the last READ-MISSED that finished: entries,
   arms, yields, acquires, proofs, challenges, answers, manifests, reveals.  The mark moves only when every
   read finished, and is on disk: the next start begins where this run stopped.  T when finished."
  (let* ((now (unix-now)) (mark (or (node-missed-mark node) (setf (node-missed-mark node) (load-missed-mark node))))
         (ids (held-ledger-ids node)) (whole t))
    (when (or (null (node-bus node)) (null ids)
              (and (not force) mark (node-missed-whole-p node) (< (- now mark) *missed-interval*)))
      (return-from read-missed t))
    (loop for batch = (subseq ids 0 (min *missed-batch* (length ids)))
          while batch
          do (setf ids (nthcdr (length batch) ids))
             (let ((d (cons "d" (mapcar #'tag-of batch))) (bus (node-bus node)) (since (and mark (max 0 (- mark *missed-overlap*)))))
               (unless (eq t (read-missed-updates node bus d batch +dispute-ops+ :since since)) (setf whole nil))
               (unless (eq t (read-missed-rest node bus d batch :since since)) (setf whole nil))))
    (cond (whole (when (and mark (not (node-missed-whole-p node))) (log! node "read what was published since ~a" (when-said mark)))
                 (setf (node-missed-mark node) now (node-missed-whole-p node) t)
                 (save-missed-mark node now))
          (t (setf (node-missed-whole-p node) nil)
             (log! node "the relays have not finished giving us what was published since ~a; asking again next pass"
                   (if mark (when-said mark) "the beginning"))))
    whole))
