;;;; src/missed.lisp — what was published while we were not listening.
;;;;
;;;; The live subscription starts a minute before the process does, and CATCH-UP applies the
;;;; operator's updates alone.  A key that was down while a vault key recorded a removal, a seat
;;;; was taken, a proof or a challenge was published, never learned of them.  One read mends that:
;;;;
;;;;   READ-MISSED   every watch pass: all that was published about the ledgers we hold since the last
;;;;                 such read that finished.  A restart, a lost connection and a lost delivery are
;;;;                 the same to it.

(in-package #:cl-deposits.node)

(defparameter +dispute-kinds+ (list w:+kind-fraud-proof+ w:+kind-rotation-tx+ w:+kind-spend-challenge+ w:+kind-challenge-answer+)
  "What is published about a ledger beside its updates, by d tag.")
(defparameter +dispute-op-types+ (mapcar (lambda (op) (princ-to-string (op:discriminant op)))
                                         '(:quorum-begin :quorum-removal :operator-seat))
  "The updates read beside the operator's own run: the records that make and move the vault (DEP-23 §4).")
(defparameter +dispute-ops+ (cons "t" +dispute-op-types+))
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
(defparameter *least-cap* 20
  "The fewest events a relay a node reads MUST give in one answer to any filter (DEP-04, \"A read that must be
   whole is by name\"; decision 72; deposits-rust RELAY_GIVES_AT_LEAST): a page shorter than asked and than
   this is all the relay holds there, and a second of this many or more that it gives no more of is :CROWDED.
   A relay seen giving fewer where more existed cannot be read whole (vectors/relay_gives_at_least.json).")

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
  (let ((seen (make-hash-table :test #'equal)) (until nil) (end t) (page *first-page*) (ceiling *largest-page*) (growing nil) (bytes 0)
        ;; the last page was shorter than asked and than *LEAST-CAP*: all the relay holds there, if it gives
        ;; what it must; a page after it with anything new shows it did not
        (short nil)
        ;; how many of each second we hold: a one-second answer with fewer is a relay giving less than it has
        (of-second (make-hash-table)))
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
                       (when (and short new)  ; a relay that gave fewer than it must where more existed
                         (setf end (worse-read end :crowded)))
                       (setf short (and new (< n asked) (< n *least-cap*) n))
                       (when (< (* 8 (- (get-internal-real-time) start)) (* bus:*fetch-timeout* internal-time-units-per-second))
                         (setf page (min ceiling (* 4 asked))))
                       (dolist (e new) (setf (gethash (ev:event-id e) seen) t) (incf (gethash (ev:event-created-at e) of-second 0)))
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
                              (when (or (>= n *least-cap*) (< n (gethash until of-second 0))) (setf end (worse-read end :crowded)))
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

(defun read-missed-rest (node bus d ids &rest keys &key &allow-other-keys)
  "READ-PAGES of what else is published about IDS, each event handled as if it had just arrived.  After
   the updates: a proof or a challenge is about a ledger we must hold."
  (declare (ignore ids))
  (flet ((take (events) (dolist (e (sort (copy-list events) #'< :key #'ev:event-created-at)) (handle-event node e))))
    (apply #'read-pages bus #'take +dispute-kinds+ (list d) keys)))

(defun tag-of (id-hex) (subseq id-hex 0 16))

(defun when-said (unix) "UNIX time as the log writes it."
  (multiple-value-bind (s m h d mo y) (decode-universal-time (+ unix 2208988800) 0)
    (format nil "~d-~2,'0d-~2,'0dT~2,'0d:~2,'0d:~2,'0dZ" y mo d h m s)))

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
  "Take in what was published about the ledgers we hold since the last READ-MISSED that finished: vault
   records, proofs, challenges, answers.  The mark moves only when every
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
