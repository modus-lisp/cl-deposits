;;;; src/outbox.lisp — events a relay has not confirmed.
;;;;
;;;; What goes out is only written to a socket.  A relay may refuse it (a rule, a limit), or the
;;;; connection may go before it is through, and nobody was told: it was counted as published and
;;;; never sent again.  A reader of that ledger stopped before a lost update for good, and a member
;;;; whose DisputeEnter was lost was proven to have sat the dispute out.  So each event is kept until
;;;; each relay has said it took it, and sent again after growing waits: the same event, which a relay
;;;; that had it after all has once.
;;;;
;;;; What is kept is bounded.  Ordinary updates are kept in memory: what falls out, or was waiting when
;;;; the node stopped, the node finds by asking the relay what it holds (relay-gaps.lisp).  What no one
;;;; would find again (URGENCY) is on disk before it is first sent.  deposits-rust: outbox.rs, the same
;;;; rules and numbers.

(defpackage #:cl-deposits.outbox
  (:use #:cl)
  (:local-nicknames (#:ev #:cl-nostr.event) (#:w #:cl-deposits.wire))
  (:export #:make-outbox #:sent #:keep #:load-kept #:answered #:due #:dated #:forget #:give-up #:lasting #:urgency #:outbox-redate #:outbox-dir
           #:waiting-count #:waiting-bytes #:*most* #:*most-bytes* #:*waits* #:*urgent-wait* #:*at-once* #:*dated-anew*))
(in-package #:cl-deposits.outbox)

(defparameter *most* 2000 "The most that waits for one relay.")
(defparameter *most-bytes* (* 16 1024 1024))
(defparameter *waits* '(5 . 3600)
  "Seconds a relay has to confirm, before an event is sent again; they double, up to the CDR.")
(defparameter *urgent-wait* 300 "... up to this for what somebody waits for with a deadline.")
(defparameter *at-once* 50 "The most sent again at once.")
(defparameter *dated-anew* 300
  "Readers ask for what came since they last read, and ten minutes before: what is sent again later than
   this many seconds is dated anew, or nobody would find it.")

(defun urgency (event)
  "What goes first when much waits.  0: somebody is convicted, or loses its place, unless it comes in time.
   1: other events sent once.  2: an update of a ledger, which may be one of thousands."
  (let ((kind (ev:event-kind event)))
    (cond ((member kind (list w:+kind-spend-challenge+ w:+kind-challenge-answer+ w:+kind-lottery-reveal+)) 0)
          ((eql kind w:+kind-update+)
           ;; a re-sent entry or arm too (W:LABELS-WITH-RESENT), as deposits-rust's urgency
           (if (some (lambda (tag) (and (equal (first tag) "t") (member (second tag) (w:labels-with-resent '(54 57)) :test #'equal))) (ev:event-tags event)) 0 2))
          (t 1))))

(defstruct waiting event of (times 1) due number urgency)
;; SAID: when it was last said that the relay did not take something, NIL once it has everything.
(defstruct queue (items (make-hash-table :test #'equal)) (bytes 0) said)
(defstruct outbox
  (queues (make-hash-table :test #'equal)) (counter 0) (lock (bt:make-recursive-lock "outbox"))
  dir        ; where what must outlast a restart is written down, if anywhere
  redate     ; (event) -> one that says the same, dated now; or NIL
  (log (lambda (fmt &rest args) (format *error-output* "~&~?~%" fmt args))))
(defmacro locked ((box) &body body) `(bt:with-recursive-lock-held ((outbox-lock ,box)) ,@body))

(defun size (w) (length (ev:event-content (waiting-event w))))
(defun drop (q id)
  (let ((w (gethash id (queue-items q))))
    (when w (decf (queue-bytes q) (size w)) (remhash id (queue-items q)) w)))
(defun in-order (q &optional (test (constantly t)))
  "The urgent first, and then in the order they were sent: a later update of a ledger stands on the earlier."
  (sort (loop for w being the hash-values of (queue-items q) when (funcall test w) collect w)
        (lambda (a b) (or (< (waiting-urgency a) (waiting-urgency b))
                          (and (= (waiting-urgency a) (waiting-urgency b)) (< (waiting-number a) (waiting-number b)))))))
(defun name (w)
  (destructuring-bind (ledger . seq) (waiting-of w)
    (let ((ledger (subseq ledger 0 (min 16 (length ledger)))) (kind (ev:event-kind (waiting-event w))))
      (if (eql kind w:+kind-update+) (format nil "seq ~a of ledger ~a" seq ledger) (format nil "a kind ~a event of ledger ~a" kind ledger)))))
(defun complain (box q w relay why now)
  "At most once a minute for a relay."
  (when (or (null (queue-said q)) (>= now (+ (queue-said q) 60)))
    (setf (queue-said q) now)
    (funcall (outbox-log box) "~a ~a: ~a; ~a event~:p wait for it" relay why (name w) (hash-table-count (queue-items q)))))

(defun kept-file (box event) (merge-pathnames (format nil "~a.sexp" (ev:event-id event)) (outbox-dir box)))

(defun keep (box event)
  "Write down for which relays EVENT waits, or remove it once it waits for none."
  (when (and (outbox-dir box) (< (urgency event) 2))
    (locked (box)
      (let ((path (kept-file box event)) (of nil) (relays '()))
        (loop for relay being the hash-keys of (outbox-queues box) using (hash-value q)
              for w = (gethash (ev:event-id event) (queue-items q))
              when w do (push relay relays) (setf of (waiting-of w)))
        (handler-case
            (if (null relays)
                (when (probe-file path) (delete-file path))
                (let ((tmp (make-pathname :type "tmp" :defaults path)))
                  (with-open-file (out tmp :direction :output :if-exists :supersede)
                    (with-standard-io-syntax (let ((*print-readably* nil)) (prin1 (list relays of (ev:event->json event)) out)))
                    (finish-output out) #+sbcl (sb-posix:fsync out))
                  (rename-file tmp path)))
          (error (e) (funcall (outbox-log box) "what relays have not confirmed is not on disk: ~a" e)))))))

(defun load-kept (box dir relays now)
  "Keep in DIR what must outlast a restart, and have what an earlier run left there wait for those of RELAYS
   (urls) it waited for.  Returns how many.  A file that cannot be read costs only itself."
  (ensure-directories-exist dir)
  (setf (outbox-dir box) dir)
  (let ((kept (loop for f in (directory (merge-pathnames "*.sexp" dir))
                    for it = (ignore-errors
                              (with-open-file (in f)
                                (destructuring-bind (at of json) (with-standard-io-syntax (let ((*read-eval* nil)) (read in)))
                                  (list (ev:json->event json) of at))))
                    when it collect it)))
    (loop for (event of at) in (sort (copy-list kept) #'< :key (lambda (k) (ev:event-created-at (first k))))
          do (dolist (r (intersection at relays :test #'string=)) (sent box r event of now))
             (keep box event))            ; a relay no longer ours waits for nothing
    (length kept)))

(defun says-the-same (q event)
  "Whether EVENT, or one that says the same, waits in Q already."
  (or (gethash (ev:event-id event) (queue-items q))
      (and (< (urgency event) 2)
           (loop for w being the hash-values of (queue-items q)
                   thereis (and (< (waiting-urgency w) 2) (eql (ev:event-kind (waiting-event w)) (ev:event-kind event))
                                (equal (ev:event-content (waiting-event w)) (ev:event-content event)))))))

(defun sent (box relay event of now)
  "EVENT, of the ledger and sequence OF = (ledger . sequence), goes to RELAY (a url) now.  Second value NIL
   when it, or one that says the same, waits there already.  First the ids of what no longer waits for it,
   too much being kept: the oldest of what matters least."
  (locked (box)
    (let ((q (or (gethash relay (outbox-queues box)) (setf (gethash relay (outbox-queues box)) (make-queue)))))
      (when (says-the-same q event) (return-from sent (values '() nil)))
      (let ((w (make-waiting :event event :of of :due (+ now (car *waits*)) :number (incf (outbox-counter box)) :urgency (urgency event))))
        (setf (gethash (ev:event-id event) (queue-items q)) w)
        (incf (queue-bytes q) (size w)))
      (flet ((too-much () (or (> (hash-table-count (queue-items q)) *most*) (> (queue-bytes q) *most-bytes*))))
        (values (when (too-much)
                  (loop for w in (sort (in-order q) #'> :key #'waiting-urgency)
                        while (too-much)
                        do (complain box q w relay "confirms too little, and is no longer sent some" now)
                           (drop q (ev:event-id (waiting-event w)))
                           (keep box (waiting-event w))
                        collect (ev:event-id (waiting-event w))))
                t)))))

(defun answered (box relay id took why now)
  "RELAY took the event ID, or did not and said WHY."
  (locked (box)
    (let* ((q (gethash relay (outbox-queues box))) (w (and q (gethash id (queue-items q)))))
      (cond ((null w))
            (took (drop q id)
                  (keep box (waiting-event w))
                  (when (and (queue-said q) (zerop (hash-table-count (queue-items q))))
                    (setf (queue-said q) nil)
                    (funcall (outbox-log box) "~a has taken everything now" relay)))
            (t (complain box q w relay (format nil "refused (~a), it is sent again later" why) now))))))

(defun due (box relay now)
  "The events to send RELAY again now, in order (IN-ORDER)."
  (locked (box)
    (let ((q (gethash relay (outbox-queues box))))
      (when q
        (loop for w in (in-order q (lambda (w) (<= (waiting-due w) now)))
              repeat *at-once*
              do (complain box q w relay "has not confirmed, it is sent again" now)
                 (setf (waiting-due w) (+ now (min (if (zerop (waiting-urgency w)) *urgent-wait* (cdr *waits*))
                                                   (* (car *waits*) (expt 2 (min 12 (waiting-times w)))))))
                 (incf (waiting-times w))
              collect (waiting-event w))))))

(defun dated (box event now)
  "EVENT, or one like it dated now if it is older than *DATED-ANEW* at NOW (Unix).  An answer keeps its
   date: it is asked for by whose it is."
  (locked (box)
    (let ((new (and (outbox-redate box) (< (urgency event) 2) (/= (ev:event-kind event) w:+kind-challenge-answer+)
                    (>= now (+ (ev:event-created-at event) *dated-anew*))
                    (funcall (outbox-redate box) event))))
      (cond ((null new) event)
            (t (loop for q being the hash-values of (outbox-queues box)
                     for w = (gethash (ev:event-id event) (queue-items q))
                     when w do (remhash (ev:event-id event) (queue-items q))
                               (setf (waiting-event w) new (gethash (ev:event-id new) (queue-items q)) w))
               (keep box new)                  ; before the old one goes
               (keep box event)
               new)))))

(defun forget (box relay of)
  "The update OF is sent to RELAY in another event."
  (locked (box)
    (let ((q (gethash relay (outbox-queues box))))
      (when q
        (dolist (w (in-order q (lambda (w) (and (eql (ev:event-kind (waiting-event w)) w:+kind-update+) (equal (waiting-of w) of)))))
          (drop q (ev:event-id (waiting-event w)))
          (keep box (waiting-event w)))))))

(defun give-up (box event)
  "Nobody needs EVENT any more."
  (locked (box)
    (loop for q being the hash-values of (outbox-queues box) do (drop q (ev:event-id event)))
    (keep box event)))

(defun lasting (box)
  "((event . for how many relays it waits) ...) of those other than ordinary updates."
  (locked (box)
    (let ((all (make-hash-table :test #'equal)))
      (loop for q being the hash-values of (outbox-queues box)
            do (loop for w being the hash-values of (queue-items q)
                     when (< (waiting-urgency w) 2)
                       do (incf (cdr (or (gethash (ev:event-id (waiting-event w)) all)
                                         (setf (gethash (ev:event-id (waiting-event w)) all) (cons (waiting-event w) 0)))))))
      (loop for x being the hash-values of all collect x))))

(defun waiting-count (box relay)
  (let ((q (gethash relay (outbox-queues box)))) (if q (hash-table-count (queue-items q)) 0)))
(defun waiting-bytes (box relay)
  (let ((q (gethash relay (outbox-queues box)))) (if q (queue-bytes q) 0)))
