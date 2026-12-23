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
(defparameter +dispute-ops+ (cons "t" +dispute-op-types+))
(defparameter +judged-ops+ (list* "t" (princ-to-string (op:discriminant :ledger-open)) (princ-to-string (op:discriminant :obligation-record))
                                  +dispute-op-types+)
  "And those a judge rebuilds a dispute from, which has no fork of it to catch up.")
(defun judged-ops () +judged-ops+)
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
(defvar *page-to-start* nil "Asked for first instead of *FIRST-PAGE*, by who has just had pages of that relay quickly.")
(defparameter *least-cap* 100 "No relay gives fewer than this of what it has.")

(defun worse-read (a b) "The worse of two ends of READ-PAGES."
  (let ((order '(t :crowded :more nil))) (if (> (position a order) (position b order)) a b)))

(defun read-pages (bus take kinds tags &key since authors (pages *missed-pages*) most most-bytes unchecked)
  "Call TAKE on each page of the stored events of KINDS, TAGS and AUTHORS since SINCE as it arrives, newest
   first, its events new and authentic: a stranger's large ones are not all held at once.  A relay answers
   with its newest few hundred: ask again up to the oldest second seen, until nothing is new.  T when the
   relays finished giving them; :CROWDED when they did, but one second held more than a relay gives at once
   (anyone can date as many as it likes beside another's, and what is hidden there was not seen); :MORE when
   PAGES, or MOST events or MOST-BYTES, were not enough; NIL when a page was cut short or failed.
   UNCHECKED: the events' own signatures are not verified, for what is judged by what is in them."
  (let ((all (make-hash-table :test #'equal)) (end t))
    (dolist (relay (bus:bus-each bus) end)
      (setf end (worse-read end (%read-pages relay take all kinds tags since authors pages most most-bytes unchecked)))
      (unless end (return nil)))))

(defvar *page-cursors* nil
  "When an EQUAL table, where each walk of one reading got to: (BUS-KEY KINDS TAGS AUTHORS) -> (since until newest page).
   A walk goes on from there, and keeps its place for the next: part of the way, on down from UNTIL, asking PAGE at a
   time; to the end, from NEWEST's second on (never an overlap of minutes: that is paged again each time, and a stranger
   dates copies inside it as easily).  Kept with what the reading read, never without it (UPDATES-FOR-JUDGE).  A
   stranger's copies in front of what is read are so paged through once, not on every reading (regtest 1445c7f2's
   vector behind 100,000 copies, 2026-12-23; deposits-rust's Places).")
(defvar *page-late* nil "When a function: true when the reading has had its time, checked between pages.")
(defvar *page-resumed* 0 "How many walks of this reading began from a kept place.")
(defparameter *least-pages* 4 "Pages a walk reads in a reading that has had its time all the same, so that each gets further.")
(defvar *small-pages* (make-hash-table :test #'equal :synchronized t)
  "BUS-KEY of a relay seen to give fewer than *LEAST-CAP* events a page when asked for more, and more after -> the most
   it gave.  Past a stranger's copies such a relay is not read whole in time, and a judge says so (deposits-rust's
   small_pages).")

(defun %read-pages (bus take all kinds tags since authors pages &optional most most-bytes unchecked)
  (let* ((key (and *page-cursors* (list (bus:bus-key bus) kinds tags authors)))
         (place (and key (gethash key *page-cursors*)))
         (since (if (first place) (max (first place) (or since 0)) since))
         (newest (or (third place) 0))
         (seen (make-hash-table :test #'equal)) (until (second place)) (end t)
         (page (or (fourth place) *page-to-start* *first-page*))
         (ceiling *largest-page*) (growing nil) (bytes 0) (short nil))
    (when place (incf *page-resumed*))
    (flet ((stop (how)
             ;; part of the way: on from there; to the end (or :crowded there): what is newer; cut: as it was
             (when key
               (cond ((null how))
                     ((and (eq how :more) until) (setf (gethash key *page-cursors*) (list (first place) until newest page)))
                     ((eq how :more))
                     (t (setf (gethash key *page-cursors*) (list (if (plusp newest) newest (first place)) nil newest nil)))))
             how))
    (loop for i from 0 below pages
          ;; a few pages at the least, however late: each reading gets further
          do (when (and *page-late* (>= i *least-pages*) (funcall *page-late*)) (return (stop :more)))
             (let ((asked page) (start (get-internal-real-time)))
               (multiple-value-bind (events cut)
                   (handler-case (bus:bus-fetch bus (flt:make-filter :kinds kinds :tags tags :since since :until until :authors authors :limit asked))
                     (error () (values nil :failed)))
                 (if cut
                     (progn (cond ((and growing until (plusp until))     ; more of that second than fits in the time
                                   (setf end :crowded) (decf until))
                                  ((= asked 1) (return (stop nil))))
                            (setf growing nil page (if (<= asked *first-page*) 1 (floor asked 4)) ceiling page))
                     (let* ((new (remove-if (lambda (e) (gethash (ev:event-id e) seen)) events)) (n (length events))
                            (one-second (and until (plusp n) (every (lambda (e) (= (ev:event-created-at e) until)) events))))
                       (setf growing nil)
                       (when (< (* 8 (- (get-internal-real-time) start)) (* bus:*fetch-timeout* internal-time-units-per-second))
                         (setf page (min ceiling (* 4 asked))))
                       (dolist (e new) (setf (gethash (ev:event-id e) seen) t newest (max newest (ev:event-created-at e))))
                       (when (and short new)
                         (let ((k (bus:bus-key bus))) (setf (gethash k *small-pages*) (max short (gethash k *small-pages* 0)))))
                       (setf short (and (>= asked *least-cap*) (< 1 n *least-cap*) n))
                       ;; a fetch, unlike a subscription, hands over what the relay said unchecked
                       (let ((first-seen (remove-if (lambda (e) (shiftf (gethash (ev:event-id e) all) t)) new)))
                         (when first-seen (funcall take (if unchecked first-seen (remove-if-not #'ev:valid-event-p first-seen)))))
                       (incf bytes (loop for e in new sum (length (ev:event-content e))))
                       (cond ((or (and most (> (hash-table-count seen) most)) (and most-bytes (> bytes most-bytes))) (return (stop :more)))
                             (new (setf until (reduce #'min new :key #'ev:event-created-at)))
                             ;; that second fills the page: ask for more of it, and go on below it when the
                             ;; relay gives no more
                             ((and one-second (>= n asked) (< asked *largest-page*))
                              (setf page (min *largest-page* (* 4 asked)) growing t))
                             ((and one-second (> n 1) (plusp until))
                              (when (>= n *least-cap*) (setf end :crowded))
                              (decf until))
                             (t (return (stop end))))))))
          finally (return (stop :more))))))

(defparameter *ledger-pages* 100 "Most pages read of everyone at once for one ledger's updates.")
(defparameter *most-learned* 64
  "Members asked by name whom only a QuorumBegin read in a flood seats: any member can sign one that names as many
   as it likes.  Those our replica knows are asked first.")

(defvar *crowded-read* nil "Set when a read for :ANYONE left what it had no pages for.")

(defun read-whole-ledger (node id-hex take window &optional authors)
  "Call TAKE on the updates the relays hold of ID-HEX, those tagged WINDOW if given; whether they finished.  When
   there is more than *LEDGER-PAGES* of them, or a second more than a page, on what the ledger's parties
   published by their names, of a whole ledger what a dispute or a rotation is read from: nobody's flood hides
   another's.  A party's own hides only its own, and holds off nobody.  AUTHORS: only what
   they published, whom no stranger can crowd out; or, :ANYONE, the newest few pages of everybody's, and :ANYONE-WHOLE as
   many as of a whole ledger: *CROWDED-READ* when there is more."
  (let ((bus (handler-bind ((error (lambda (e) (declare (ignore e)) (setf *cut-read* t)))) (relay-bus node id-hex)))
        (d (cons "d" (list (tag-of id-hex)))) (seated '()) (came '()) (replica (ledger-parties node id-hex)))
    (labels ((seats (p e)
               (let ((u (ignore-errors (w:event->update e))))
                 (when (and u (eq (%op-type u) :quorum-begin) (string= (bytes->hex (up:update-ledger-id u)) id-hex)
                            (string= (bytes->hex (up:x-only (up:update-operator-id u))) p) (authentic-memo-p u))
                   (dolist (k (op:field (op:update-op u) :quorum-members)) (pushnew (bytes->hex (up:x-only k)) seated :test #'string=)))))
             (by-name (p)
               (read-pages bus (lambda (es) (dolist (e es) (seats p e)) (funcall take es)) (list w:+kind-update+)
                           (cons d (or window (list +judged-ops+)))
                           :unchecked t :authors (list p) :most *most-of-one* :most-bytes *most-bytes-of-one*)))
      (when authors
        (return-from read-whole-ledger
          (and (if (keywordp authors)
                   (let ((end (read-pages bus take (list w:+kind-update+) (cons d window) :unchecked t :pages (if (eq authors :anyone) 4 *ledger-pages*))))
                     (when (member end '(:more :crowded)) (setf *crowded-read* t))
                     end)
                   (read-pages bus take (list w:+kind-update+) (cons d window) :unchecked t :authors authors
                                                                               :most *most-of-one* :most-bytes *most-bytes-of-one*))
               t)))
      (case (read-pages bus (if replica take
                                ;; with none, the chain that came says who the parties are
                                (lambda (es)
                                  (dolist (e es)
                                    (when (member (second (assoc "t" (ev:event-tags e) :test #'string=)) (cdr +judged-ops+) :test #'equal)
                                      (let ((u (ignore-errors (w:event->update e))))
                                        (when (and u (string= (bytes->hex (up:update-ledger-id u)) id-hex) (authentic-memo-p u)) (push u came)))))
                                  (funcall take es)))
                        (list w:+kind-update+) (cons d window) :unchecked t :pages *ledger-pages*)
        ((t) t)
        ((nil) nil)
        (t (let* ((ask (or replica (ledger-parties node id-hex came))) (asked '()) (most (+ (length ask) *most-learned*)) (whole (and ask t)))
             (loop while (and ask (< (length asked) most))
                   do (let ((p (pop ask)))
                        (push p asked)
                        (unless (by-name p) (setf whole nil))
                        (setf ask (append ask (remove-if (lambda (k) (or (member k ask :test #'string=) (member k asked :test #'string=))) (shiftf seated '()))))))
             whole))))))

;;; What a judge reads of a ledger it may hold no replica of.  A confiscation is rebuilt from the dispute's own
;;; updates and from every update of the ledger up to the fork point (what it owes its depositors is replayed from
;;; them).  With one of those missing the rebuild fails, and "no confiscation" then accuses honest signers.  So the
;;; dispute is read first, each party's by name, then the ledger's chain by sequence, from its start, and what each
;;; disputant signed between its entry and its arm; and whatever is not read is said to be missing.  A long ledger
;;; takes several calls: each goes on from where the last one stopped.
;;; The same in deposits-rust (judge_read.rs).

(defparameter *judge-window* 200 "Sequences asked for at once.")
(defparameter *judge-budget* 30 "Seconds one call reads.")
(defparameter *judge-chains-kept* 64
  "Ledgers whose chain is kept between calls, the last judged.  With a chain go its reading's places (*PAGE-CURSORS*: a
   stranger's copies paged once): a judge serving many flooded ledgers in rotation loses neither while it judges no more
   than this many (a flood adds no updates to a chain, only copies of them).  Four were kept, and six flooded ledgers
   in rotation each began from the newest again on every reading, and none came whole (2026-12-23).")
(defparameter *judge-updates-kept* 1200000
  "And how many updates of them together.  Signet's longest ledger (217f620a) is 794,553 updates: at 400,000 a judge
   held it only while it judged nothing else, and lost it, and where its reading got to, to the next ledger it judged.")

(defun keep-judge-chain (node key chain whole)
  "Keep CHAIN, (time updates gaps places), as what is read of the ledger KEY, WHOLE or not, and let others go while more
   than *JUDGE-CHAINS-KEPT* ledgers or *JUDGE-UPDATES-KEPT* updates are kept: never KEY's own (the reading that would
   start again without it), a complete one before one whose reading is not, and of those the one asked for longest ago.
   An unfinished reading let go, or one alone past what is kept, is said to be: its next reading starts again."
  (let ((chains (node-judge-chains node)))
    (setf (gethash key chains) (append chain (list whole)))
    (flet ((size () (loop for c being the hash-values of chains sum (length (second c))))
           (short (k) (subseq k 0 (min 16 (length k)))))
      (when (and (not whole) (> (length (second chain)) *judge-updates-kept*))
        (log! node "no verdict on ~a yet: ~a of its updates read, more than a judge keeps of all ledgers together (~a): what is read of it is let go once another ledger is judged, and its next reading starts again"
              (short key) (length (second chain)) *judge-updates-kept*))
      (loop while (and (> (hash-table-count chains) 1)
                       (or (> (hash-table-count chains) *judge-chains-kept*) (> (size) *judge-updates-kept*)))
            do (let ((go nil))
                 (maphash (lambda (k v)
                            (unless (equal k key)
                              (when (or (null go)
                                        (and (fifth v) (not (fifth (cdr go))))
                                        (and (eq (not (fifth v)) (not (fifth (cdr go)))) (< (first v) (first (cdr go)))))
                                (setf go (cons k v)))))
                          chains)
                 (unless (fifth (cdr go))
                   (log! node "no verdict on ~a yet: its reading, ~a updates so far, is let go for room (a judge keeps ~a updates of all ledgers together): the next starts again"
                         (short (car go)) (length (second (cdr go))) *judge-updates-kept*))
                 (remhash (car go) chains))))))
(defparameter *gap-read* 600 "Seconds a gap in a fork is not asked for again once the relays have given what they have there.")
;; NODE-JUDGE-CHAINS: ledger id -> (last asked for, updates, gaps); GAPS is (update above . first lacking) -> when read.
;; In memory only: a node that restarts begins again, and has no verdict until it has read it all.

(defun chain-lacks (updates)
  "What UPDATES lack of the ledger's chain, from its start up to the fork point of its dispute: (values sequences
   needed last custodians bases entrants).  The sequences, lowest first, and of what is past the LAST we have no more
   than a part at a time; up to NEEDED the chain is there to be had: custody moved at it, or a seated member entered on
   it.  BASES: the sequences of the updates members entered on that are not here, since which chain they are of is not
   known; ENTRANTS, those members, whose forks they may be on."
  (let ((custody (custody-of updates)) (have (make-hash-table)) (last 0) (needed 0) (others 0) (bases '()) (entrants '())
        (on (make-hash-table :test #'equalp)))
    (if (null custody)
        (values (list 0) 0 0 '() '() '())
        (progn
          (setf needed (custody-start custody))
          (dolist (u updates)
            (let ((ours (custody-on-chain-p custody u)))
              (setf (gethash (up:chain-hash u) on) (if ours :chain :fork))
              (when ours (setf (gethash (up:update-seq u) have) t last (max last (up:update-seq u))))))
          (dolist (u updates)
            (let ((lvs (%enter-lvs u)))
              (when (and lvs (or (not (custody-changed-p custody)) (and (custody-disputant-p custody u) (>= lvs (custody-start custody)))))
                (if (custody-seated-p custody updates u lvs)
                    (let ((base (gethash (up:update-prev-hash u) on)))
                      (pushnew (up:update-operator-id u) entrants :test #'equalp)
                      (unless base (push lvs bases))
                      ;; one entered on a fork that the ledger did not follow is no need of ours (regtest 2fea4c6b)
                      (unless (eq base :fork) (setf needed (max needed lvs))))
                    (setf others (max others lvs))))))
          (values (loop for s from 0
                          ;; Anyone may enter and name any number, and nobody is made to wait for one that is not there.
                          ;; A member may name any number too: the part asked for grows with what there is.
                          to (min (max needed (min others (+ last *judge-window*))) (+ last *judge-window* (* 4 (hash-table-count have))))
                        unless (gethash s have) collect s)
                  needed last (custodians custody) bases entrants)))))

(defun fork-gaps (updates)
  "Where a read lacks an update its signer made below one we have: ((later . first lacking) numbers
   signer) of each, lowest first.  A fork holds whatever its disputant did meanwhile (it seats a quorum of its
   own before it arms), and an arm chains back through all of it.  It is the parent that is lacking, not a number: a
   disputant that yielded and entered again has two branches, two updates at the same sequences (regtest 023f5078: a
   DisputeYield and a QuorumAddMember at 23, the arm at 28 on the second), so the numbers asked for start at the
   highest of its own below that we have, which may hold another update too."
  (let ((custody (custody-of updates)) (by (make-hash-table :test #'equalp)) (held (make-hash-table :test #'equalp))
        (numbers (make-hash-table)) (last 0) (out '()))
    (when custody
      (dolist (u updates)
        (setf (gethash (up:chain-hash u) held) t)
        (setf (gethash (up:update-seq u) numbers) t)
        (when (custody-on-chain-p custody u) (setf last (max last (up:update-seq u)))))
      ;; the chain's too, where another update stands at the number below: which of a signer's updates are the chain's
      ;; is told by what is here, and an acquire whose chain back to its entry is broken takes every update of its
      ;; author's from that entry up (regtest 0f8ead80: the arm at 16 and the yield at 17 of the first branch stood for
      ;; the chain's QuorumAddMembers there).  A number the chain has nothing at, CHAIN-LACKS asks for.
      (dolist (u updates)
        (when (or (not (custody-on-chain-p custody u)) (and (plusp (up:update-seq u)) (gethash (1- (up:update-seq u)) numbers)))
          (push u (gethash (up:update-operator-id u) by))))
      (loop for us being the hash-values of by
            for sorted = (sort (copy-list us) #'< :key #'up:update-seq)
            do (loop for (u . below) on (reverse sorted)
                     for s = (up:update-seq u)
                     ;; an entry starts a fork; one whose parent we have lacks nothing below
                     unless (or (zerop s) (eq (%op-type u) :dispute-enter) (gethash (up:update-prev-hash u) held))
                       do (let* ((under (find-if (lambda (x) (< (up:update-seq x) s)) below))
                                 (from (max (if under (up:update-seq under) 0) (- s *judge-window*))))
                            ;; no fork goes far past the chain
                            (when (<= from (+ last 1000))
                              (push (list (cons (up:chain-hash u) from) (loop for n from from below s collect n)
                                          (up:update-operator-id u))
                                    out)))))
      (stable-sort (sort out #'< :key (lambda (g) (up:update-seq (find (car (first g)) updates :key #'up:chain-hash :test #'equalp))))
                   #'< :key #'cdar))))

(defun arms-unreached (updates)
  "The DisputeArmed updates, off the chain, of the members that entered (CHAIN-LACKS's ENTRANTS) that do not chain
   back through UPDATES to a DisputeEnter of their own author's, lowest first.  A read that is whole has none."
  (let ((custody (custody-of updates)) (by (make-hash-table :test #'equalp)))
    (when custody
      (dolist (u updates) (setf (gethash (up:chain-hash u) by) u))
      (let ((entrants (nth-value 5 (chain-lacks updates))))
        (sort (loop for u in updates
                    when (and (eq (%op-type u) :dispute-armed) (not (custody-on-chain-p custody u))
                              (member (up:update-operator-id u) entrants :test #'equalp)
                              (loop repeat (1+ (length updates))
                                    for p = (gethash (up:update-prev-hash u) by) then (gethash (up:update-prev-hash p) by)
                                    do (cond ((or (null p) (not (equalp (up:update-operator-id p) (up:update-operator-id u)))) (return t))
                                             ((eq (%op-type p) :dispute-enter) (return nil)))
                                    finally (return t)))
                      collect u)
              #'< :key #'up:update-seq)))))

(defun updates-for-judge (node id-hex &key (budget *judge-budget*))
  "The updates of ID-HEX a judge of its confiscation needs, ours and those the relays hold.  Not all there: *CUT-READ*, no
   verdict (a match still excuses), and the next call reads on."
  (let* ((whole t) (start (get-internal-real-time)) (read (make-hash-table)) (based (make-hash-table)) (nothing-from nil) (quick nil) (key id-hex)
         (kept (gethash key (node-judge-chains node))) (gaps (make-hash-table :test #'equalp)) (seen (make-hash-table :test #'equalp)) (relay '()) (all '())
         (rec (let ((r (find-record node id-hex))) (and r (not (record-fork-p r)) r)))
         ;; where this reading's walks get to, kept with what it reads (*PAGE-CURSORS*)
         (*page-cursors* (let ((places (make-hash-table :test #'equal)))
                           (when (fourth kept) (maphash (lambda (k v) (setf (gethash k places) v)) (fourth kept)))
                           places))
         (*page-late* (lambda () (> (- (get-internal-real-time) start) (* budget internal-time-units-per-second))))
         (*page-resumed* 0))
    (when kept (maphash (lambda (k at) (when (< (- start at) (* *gap-read* internal-time-units-per-second)) (setf (gethash k gaps) at))) (third kept)))
    (labels ((take (us)
               (loop for u in us for h = (up:chain-hash u)
                     unless (gethash h seen) do (setf (gethash h seen) t) (push u relay) (push u all)))
             (from-relays (&rest keys)
               "What came, and whether the relays finished."
               (let* ((*cut-read* nil) (*crowded-read* nil)
                      ;; windows by number as given: the reading is restored whole (JUDGED-UPDATES), as deposits-rust's
                      (us (apply #'ledger-updates-from-relays node id-hex :as-given (and (getf keys :numbers) t) keys)))
                 (values us (not *cut-read*) *crowded-read*)))
             (late () (> (- (get-internal-real-time) start) (* budget internal-time-units-per-second)))
             (window (some who &optional need)
               "The updates numbered SOME, and whether that is all the relays have there: what WHO published, whom no stranger
                can crowd out, then for what that leaves what anyone did (a ledger's operator need not publish under its own
                key).  Where strangers crowd those, for fewer numbers at once: they hide only the ones they fill."
               (let ((got '()) (there (make-hash-table)) (parts (list some)) (lacking nil) (resumed nil))
                 ;; THERE: WHO with an update at a number.  Where none has, or not every one NEED names there (the
                 ;; signers of forks' gaps over it), anyone's are read: one of them having one says nothing of another's
                 ;; there, whoever published either (regtest 1445c7f2: neither disputant publishes under its own key, the pages of the read by number were
                 ;; all copies of one's, and the other's QuorumAddMembers at 14..22 were never asked for)
                 (flet ((note (us) (setf got (append us got))
                          ;; by party, whatever the parity a key is written in (regtest 2fea4c6b's opener signs as 03)
                          (dolist (u us)
                            (when (member (up:update-operator-id u) who :test #'same-party-p)
                              (pushnew (up:update-operator-id u) (gethash (up:update-seq u) there) :test #'same-party-p)))))
                   (setf lacking (lambda (numbers)
                                   (remove-if (lambda (s) (let ((have (gethash s there)) (need (and need (gethash s need))))
                                                            (if need (subsetp need have :test #'same-party-p) have)))
                                              numbers)))
                   (when who
                     (multiple-value-bind (us ok) (from-relays :numbers some :authors (mapcar (lambda (k) (bytes->hex (up:x-only k))) who))
                       (note us)
                       (unless ok (return-from window (values got nil)))))
                   (loop while parts
                         do (let ((rest (funcall lacking (pop parts))))
                              (when rest
                                (multiple-value-bind (us ok crowded)
                                    (if (rest rest)
                                        (from-relays :numbers rest :authors :anyone)
                                        ;; one number: from where the last read of it got to, its place kept for the
                                        ;; next when this one runs out of time
                                        (let ((before *page-resumed*))
                                          (multiple-value-prog1 (from-relays :numbers rest :authors :anyone-whole)
                                            (setf resumed (> *page-resumed* before)))))
                                  (note us)
                                  (unless ok (return-from window (values got nil)))
                                  (when (and crowded (rest rest))
                                    (let ((half (floor (length rest) 2)))
                                      (setf parts (list* (subseq rest 0 half) (subseq rest half) parts))))
                                  ;; one number, not read to the end, and still lacking: not all the relays have there.
                                  ;; Said so, no gap is marked read and the next question asks again (a stranger's
                                  ;; copies there cost each reading its pages, and never stand for what they hide)
                                  (when (and crowded (null (rest rest)) (funcall lacking rest))
                                    (return-from window (values got nil)))
                                  ;; read from a kept place, and what came before it is not here (the reading kept only its own):
                                  ;; still lacking, it is no read of all the relays have
                                  (when (and resumed (null (rest rest)) (funcall lacking rest))
                                    (return-from window (values got nil)))
                                  (when (and parts (late)) (return-from window (values got nil)))))))
                   (values got t))))
             (chain (wanted last custodians)
               (loop while wanted
                     for some = (loop repeat *judge-window* while wanted collect (pop wanted))
                     do (multiple-value-bind (got ok)
                            ;; a relay whose windows come fast is asked for whole pages from the start
                            (let ((*page-to-start* (and quick (< quick 2) *largest-page*)) (from (get-internal-real-time)))
                              (multiple-value-prog1 (window some custodians)
                                (setf quick (/ (- (get-internal-real-time) from) internal-time-units-per-second))))
                          (take got)
                          (unless ok (return nil))
                          (dolist (s some) (setf (gethash s read) t))
                          (when (and (> (first some) last) (notany (lambda (u) (member (up:update-operator-id u) custodians :test #'equalp)) got))
                            (setf nothing-from (first some))
                            (return t))
                          ;; after one window at the least, or a slow relay would have us start over for good; and not on
                          ;; one that found the end: a stranger's entry naming a far number had every reading with no time
                          ;; to spare ask that window again, and none came whole as a fresh one did (2026-12-23)
                          (when (late) (return nil)))
                     finally (return t)))
             (forks (open)
               (let ((numbers (sort (remove-duplicates (mapcan (lambda (g) (copy-list (second g))) open)) #'<)))
                 (loop while numbers
                       do (let* ((some (loop repeat *judge-window* while numbers collect (pop numbers))) (from (first some)) (to (car (last some))))
                            (multiple-value-bind (got ok)
                                (window some (remove-duplicates (loop for (nil ns who) in open when (and (<= (first ns) to) (>= (car (last ns)) from)) collect who)
                                                                :test #'equalp)
                                        (let ((need (make-hash-table)))
                                          (loop for (nil ns who) in open
                                                do (dolist (n ns) (when (<= from n to) (pushnew who (gethash n need) :test #'equalp))))
                                          need))
                              (take got)
                              (unless ok (return nil))
                              ;; a gap is read when its last sequence is, in order
                              (dolist (g open) (when (<= (car (last (second g))) to) (setf (gethash (first g) gaps) (get-internal-real-time))))
                              (when (late) (return nil))))
                       finally (return t))))
             (fill-in ()
               (loop
                 (multiple-value-bind (lacks needed last custodians bases entrants) (chain-lacks all)
                   (let ((bases (remove-duplicates (remove-if (lambda (s) (gethash s based)) bases)))
                         (wanted (remove-if (lambda (s) (or (gethash s read) (and nothing-from (>= s nothing-from)))) lacks)))
                     (cond
                       (bases
                        (let ((some (subseq bases 0 (min *judge-window* (length bases)))))
                          (multiple-value-bind (got ok) (window some (union custodians entrants :test #'equalp))
                            (take got)
                            (when (or (not ok) (late)) (return nil))
                            (dolist (s some) (setf (gethash s based) t)))))
                       (wanted (unless (chain wanted last custodians) (return nil)))
                       (t
                         (let ((open (remove-if (lambda (g) (gethash (first g) gaps)) (fork-gaps all))))
                           (if open
                               (unless (forks open) (return nil))
                               ;; The relays finished, and do not have these.  One below what we have is lost.  So is one
                               ;; below what a member entered on: but a judge with a replica takes the chain to end there,
                               ;; or any member could hold its verdict off for good by naming a number.
                               (let ((lost (remove-if-not (lambda (s) (or (< s last) (and (null rec) (<= s needed)))) lacks))
                                     ;; DEP-06: whole means every arm of a member that entered chains back to its entry
                                     ;; through what was read; a branch the relays withheld leaves no verdict, never a
                                     ;; rebuild without that arm
                                     (unreached (arms-unreached all)))
                                 (when lost
                                   (log! node "no verdict on ~a: no relay has its update ~a (~a more missing)" (subseq id-hex 0 16) (first lost) (length (rest lost))))
                                 (when (and unreached (not lost))
                                   (log! node "no verdict on ~a: the arm at ~a of ~a reaches no entry of its author's in what the relays have"
                                         (subseq id-hex 0 16) (up:update-seq (first unreached))
                                         (subseq (bytes->hex (up:update-operator-id (first unreached))) 0 16)))
                                 (return (and (null lost) (null unreached)))))))))))))
      (multiple-value-bind (us ok) (from-relays :judged t) (take us) (setf whole ok))
      (take (second kept))
      (progn
        (when rec
          (vouch-for-replica node rec)
          (do-history (u rec) (unless (gethash (up:chain-hash u) seen) (push u all))))
        ;; not all of the dispute, and the rest is read all the same: it can still excuse
        (setf whole (and (fill-in) whole))
        ;; All of it: where its walks got to is kept, and never without what they read.  Kept only of the chain and of who
        ;; disputes it, the next reading, going on from the places, never read the rest again, and judged without it
        ;; (deposits-rust on the recorded regtest: 111 confiscations no longer excused, 2026-12-23).
        (keep-judge-chain node key (list (get-internal-real-time) relay gaps *page-cursors*) whole))
      (unless whole
        (setf *cut-read* t)
        (maphash (lambda (k most)
                   (log! node "no verdict on ~a: relay ~a gives ~a events a page at most, fewer than any relay is taken to: past a stranger's copies it is not read whole"
                         (subseq id-hex 0 16) k most))
                 *small-pages*))
      (sort all #'< :key #'up:update-seq))))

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

(defun read-missed-rest (node bus d ids &rest keys &key &allow-other-keys)
  "READ-PAGES of what else is published about IDS, each event handled as if it had just arrived.  After
   the updates: a proof, a challenge or a reveal is about a dispute we must hold."
  (flet ((take (events) (dolist (e (sort (copy-list events) #'< :key #'ev:event-created-at)) (handle-event node e))))
    (let ((rest (apply #'read-pages bus #'take +dispute-kinds+ (list d) keys))
          (reveals (apply #'read-pages bus #'take (list w:+kind-lottery-reveal+) (list (cons "l" ids)) keys)))
      (worse-read rest reveals))))

(defun tag-of (id-hex) (subseq id-hex 0 16))

(defun when-said (unix) "UNIX time as the log writes it."
  (multiple-value-bind (s m h d mo y) (decode-universal-time (+ unix 2208988800) 0)
    (format nil "~d-~2,'0d-~2,'0dT~2,'0d:~2,'0d:~2,'0dZ" y mo d h m s)))

;;; One dispute, whole.

(defun dispute-read-state (node id-hex)
  (let ((table (node-dispute-reads node)))
    (sb-ext:with-locked-hash-table (table)
      (or (gethash id-hex table) (setf (gethash id-hex table) (list :whole-at nil :waiting-since nil :flooders nil))))))

(defun read-dispute (node id-hex &key (age 0))
  "Take in all the relays hold of ID-HEX's dispute, unless a whole read is at most AGE seconds old.  T when
   the read is whole; else NIL, and the log says what is waited for and since when."
  (let ((state (dispute-read-state node id-hex)) (now (unix-now)) (bus (node-bus node)))
    (when (or (null bus) (relay-blind-p node id-hex)   ; FAULT :blind-relay reads nothing of it, by design
              (and (plusp age) (getf state :whole-at) (<= (- now (getf state :whole-at)) age)))
      (return-from read-dispute t))
    (let* ((d (cons "d" (list (tag-of id-hex)))) (ids (list id-hex)) (whole t) (flooders '())
           (everyone (list :pages *missed-pages-of-others*)))
      (flet ((read-all (reader)
               ;; READER of everyone; when that takes more pages than we read, of each party by name
               (case (funcall reader everyone)
                 ((t) t)
                 ;; a party's own crowd hides only its own, and one past its limit has no arm here
                 ((:more :crowded)
                  (every (lambda (p)
                           (let ((end (funcall reader (list :authors (list p) :most *most-of-one* :most-bytes *most-bytes-of-one*))))
                             (when (eq end :more) (pushnew p flooders :test #'string=))
                             end))
                         (ledger-parties node id-hex))))))
        (let ((*cut-read* nil))
          (unless (read-all (lambda (keys) (apply #'read-missed-updates node bus d ids +dispute-ops+ keys))) (setf whole nil))
          ;; a fork we already hold may go on past what its types name
          (dolist (f (forks-of node id-hex))
            (let ((past (cons "n" (loop with tip = (lg:ledger-sequence (record-ledger f)) for i from 1 to 200 collect (princ-to-string (+ tip i))))))
              (unless (or (record-owned-p f) (read-all (lambda (keys) (apply #'read-missed-updates node bus d ids past keys)))) (setf whole nil))))
          (unless (read-all (lambda (keys) (apply #'read-missed-rest node bus d ids keys))) (setf whole nil))
          (when *cut-read* (setf whole nil))))
      (when (and whole (set-exclusive-or flooders (getf state :flooders) :test #'string=))
        (log! node "dispute ~a: more than we read published by ~:[nobody now~;~:*~{~a~^, ~}, whose arms count for nothing~]"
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
                 ;; Proofs that wait for a verdict wait in memory: down before there is one, we read them again.
                 (when (zerop (hash-table-count (node-parked-proofs node))) (save-missed-mark node now)))
          (t (setf (node-missed-whole-p node) nil)
             (log! node "the relays have not finished giving us what was published since ~a; asking again next pass"
                   (if mark (when-said mark) "the beginning"))))
    whole))

;;; What a member verified of its replica, kept beside it: "N H", verified through sequence N, H a running
;;; sha256 over the sha256 of each whole encoding from the LedgerOpen up.  A file changed (a cosignature, which
;;; the content hash does not cover) or cut below N does not reach H, and nothing of it is vouched for.  Without
;;; it a member verified a replica of 794,553 updates whole at its first verdict after each start (signet's D,
;;; 2026-12-22; deposits-rust: ten minutes).

(defun mark-path (node rec)
  (merge-pathnames (format nil "verified_~a.txt" (subseq (record-id-hex rec) 0 16)) (node-data-dir node)))

(defun read-mark (path)
  (ignore-errors
   (let ((w (uiop:split-string (string-trim '(#\Space #\Newline) (uiop:read-file-string path)) :separator " ")))
     (and (= (length w) 2) (cons (parse-integer (first w)) (hex->bytes (second w)))))))

(defvar *authentic-memo*)   ; custody.lisp's, loaded after this file
(defvar *authentic-room*)

(defun vouch-for-replica (node rec)
  "What of REC's history, as read back, needs no verifying again: remembered as authentic; the rest verified now,
   and the mark moved to the last of an unbroken run of authentic ones."
  (when (and (node-data-dir node) (not (record-fork-p rec)))
    (let* ((chain (coerce (reverse (record-history rec)) 'vector))
           (n (length chain)))
      (when (and (plusp n) (zerop (up:update-seq (aref chain 0))))
        (let* ((keys (map 'vector #'up:encode-update chain))
               (digests (make-array n))
               (mark (read-mark (mark-path node rec)))
               (through 0))
          (let ((d (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))
            (dotimes (i n)
              (setf d (sha256 (cat d (sha256 (aref keys i)))) (aref digests i) d)
              (when (and mark (= (up:update-seq (aref chain i)) (car mark)) (equalp d (cdr mark)))
                (setf through (1+ i)))))
          (let ((room (* 2 n))) (when (> room *authentic-room*) (setf *authentic-room* room)))
          (when (> (+ (hash-table-count *authentic-memo*) through) *authentic-room*) (clrhash *authentic-memo*))
          (dotimes (i through) (setf (gethash (aref keys i) *authentic-memo*) t))
          (let ((unbroken (or (loop for i from through below n
                                    unless (authentic-memo-p (aref chain i) (aref keys i)) return i)
                              n)))
            (when (> unbroken through)
              (let ((path (mark-path node rec)) (new (merge-pathnames (format nil "verified_~a.tmp" (subseq (record-id-hex rec) 0 16)) (node-data-dir node))))
                (with-open-file (s new :direction :output :if-exists :supersede)
                  (format s "~a ~a~%" (up:update-seq (aref chain (1- unbroken))) (bytes->hex (aref digests (1- unbroken)))))
                (rename-file new path)))))))))
