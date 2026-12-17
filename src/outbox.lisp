;;;; src/outbox.lisp — ledger updates a relay has not confirmed.
;;;;
;;;; What goes out is only written to a socket.  A relay may refuse it (a rule, a limit), or the
;;;; connection may go before it is through, and nobody was told: the update was counted as
;;;; published and never sent again, and a reader of that ledger stopped before it for good.  So
;;;; each update is kept until each relay has said it took it, and sent again after growing waits:
;;;; the same event, which a relay that had it after all has once.
;;;;
;;;; What is kept is bounded, and in memory.  What falls out, or was waiting when the node stopped,
;;;; the node finds by asking the relay what it holds (relay-gaps.lisp).  deposits-rust: outbox.rs,
;;;; the same rules and numbers.

(defpackage #:cl-deposits.outbox
  (:use #:cl)
  (:local-nicknames (#:ev #:cl-nostr.event))
  (:export #:make-outbox #:sent #:answered #:due #:forget #:waiting-count #:waiting-bytes #:*most* #:*most-bytes* #:*waits* #:*at-once*))
(in-package #:cl-deposits.outbox)

(defparameter *most* 2000 "The most that waits for one relay.")
(defparameter *most-bytes* (* 16 1024 1024))
(defparameter *waits* '(5 . 3600)
  "Seconds a relay has to confirm, before an event is sent again; they double, up to the CDR.")
(defparameter *at-once* 50 "The most sent again at once.")

(defstruct waiting event of (times 1) due number)
;; SAID: when it was last said that the relay did not take something, NIL once it has everything.
(defstruct queue (items (make-hash-table :test #'equal)) (bytes 0) said)
(defstruct outbox
  (queues (make-hash-table :test #'equal)) (counter 0) (lock (bt:make-lock "outbox"))
  (log (lambda (fmt &rest args) (format *error-output* "~&~?~%" fmt args))))

(defun size (w) (length (ev:event-content (waiting-event w))))
(defun drop (q id)
  (let ((w (gethash id (queue-items q))))
    (when w (decf (queue-bytes q) (size w)) (remhash id (queue-items q)) w)))
(defun in-order (q &optional (test (constantly t)))
  (sort (loop for w being the hash-values of (queue-items q) when (funcall test w) collect w) #'< :key #'waiting-number))
(defun complain (box q w relay why now)
  "At most once a minute for a relay."
  (when (or (null (queue-said q)) (>= now (+ (queue-said q) 60)))
    (setf (queue-said q) now)
    (destructuring-bind (ledger . seq) (waiting-of w)
      (funcall (outbox-log box) "~a ~a: seq ~a of ledger ~a; ~a update~:p wait for it" relay why seq
               (subseq ledger 0 (min 16 (length ledger))) (hash-table-count (queue-items q))))))

(defun sent (box relay event of now)
  "EVENT, the update OF = (ledger . sequence), goes to RELAY (a url) now.  The ids of what no longer
   waits for it, too much being kept."
  (bt:with-lock-held ((outbox-lock box))
    (let ((q (or (gethash relay (outbox-queues box)) (setf (gethash relay (outbox-queues box)) (make-queue)))))
      (unless (gethash (ev:event-id event) (queue-items q))
        (let ((w (make-waiting :event event :of of :due (+ now (car *waits*)) :number (incf (outbox-counter box)))))
          (setf (gethash (ev:event-id event) (queue-items q)) w)
          (incf (queue-bytes q) (size w))))
      (when (or (> (hash-table-count (queue-items q)) *most*) (> (queue-bytes q) *most-bytes*))
        (loop for w in (in-order q)
              while (or (> (hash-table-count (queue-items q)) *most*) (> (queue-bytes q) *most-bytes*))
              do (complain box q w relay "confirms too little, and is no longer sent some" now)
                 (drop q (ev:event-id (waiting-event w)))
              collect (ev:event-id (waiting-event w)))))))

(defun answered (box relay id took why now)
  "RELAY took the event ID, or did not and said WHY."
  (bt:with-lock-held ((outbox-lock box))
    (let* ((q (gethash relay (outbox-queues box))) (w (and q (gethash id (queue-items q)))))
      (cond ((null w))
            (took (drop q id)
                  (when (and (queue-said q) (zerop (hash-table-count (queue-items q))))
                    (setf (queue-said q) nil)
                    (funcall (outbox-log box) "~a has taken every update now" relay)))
            (t (complain box q w relay (format nil "refused (~a), it is sent again later" why) now))))))

(defun due (box relay now)
  "The events to send RELAY again now, in the order they were first sent: a later update of a ledger
   stands on the earlier."
  (bt:with-lock-held ((outbox-lock box))
    (let ((q (gethash relay (outbox-queues box))))
      (when q
        (loop for w in (in-order q (lambda (w) (<= (waiting-due w) now)))
              repeat *at-once*
              do (complain box q w relay "has not confirmed, it is sent again" now)
                 (setf (waiting-due w) (+ now (min (cdr *waits*) (* (car *waits*) (expt 2 (min 12 (waiting-times w)))))))
                 (incf (waiting-times w))
              collect (waiting-event w))))))

(defun forget (box relay of)
  "The update OF is sent to RELAY in another event."
  (bt:with-lock-held ((outbox-lock box))
    (let ((q (gethash relay (outbox-queues box))))
      (when q (dolist (w (in-order q (lambda (w) (equal (waiting-of w) of)))) (drop q (ev:event-id (waiting-event w))))))))

(defun waiting-count (box relay)
  (let ((q (gethash relay (outbox-queues box)))) (if q (hash-table-count (queue-items q)) 0)))
(defun waiting-bytes (box relay)
  (let ((q (gethash relay (outbox-queues box)))) (if q (queue-bytes q) 0)))
