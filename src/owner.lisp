;;;; src/owner.lisp — one thread owns the nodes; everything else reaches them by message.
;;;;
;;;; THE MODEL.  modus threads share no state: a thread may not store an object it made into
;;;; anything another thread can reach (it may not even add a fixnum to a hash table it did not
;;;; make: the table grows in the storer's heap).  A node is hash tables, records and logs that
;;;; every lane, drive, watch and control client used to mutate from a thread of its own; that
;;;; cannot work there.  So, on every Lisp:
;;;;
;;;;   - ONE OWNER THREAD -- the thread that loaded the system, normally the main thread --
;;;;     holds every node and runs everything that reads or changes one.
;;;;   - What used to be a thread is a LANE (a queue of work run one item at a time: a node's
;;;;     two relay lanes, each drive slot, a proof catch-up) or a TIMER (the expiry watch, the
;;;;     vault watch, the invoice poller, the transfer timeouts, the chaos relay's deliveries).
;;;;     Both run on the owner when it PUMPS.
;;;;   - The owner pumps whenever it waits: PAUSE-FOR and WAIT-UNTIL replace SLEEP and
;;;;     CONDITION-WAIT everywhere a node waits for a peer or for time.
;;;;   - FOREIGN THREADS (a control client, a relay reader) never touch a node: OWNER-CALL /
;;;;     OWNER-POST send a named function and plain arguments to the owner.  Blocking I/O the
;;;;     owner should not wait on (bitcoind RPC) goes to a WORK thread (RUN-WORK).
;;;;
;;;; ALL OF IT IS BOBBIN'S OWNER LOOP (BOBBIN.OWNER, bobbin's src/owner.lisp, which documents
;;;; it, OWNER-LOCK and nested waits included): this package re-exports it under the names
;;;; cl-deposits has always used.  It is one loop per process, so cl-consensus's net layer
;;;; (loaded with us) is drained by the same pump: a lane waiting in PAUSE-FOR delivers network
;;;; input too, and a net wait (a handshake's read) runs our lanes and timers.

(defpackage #:cl-deposits.owner
  (:use #:cl)
  (:import-from #:bobbin.owner
                #:owner-p #:pump #:*task* #:task-name #:pump-depth
                #:lane #:lane-p #:lane-name #:lane-items #:lane-push #:lane-push-front
                #:lane-close #:lane-busy-p #:lane-idle-p #:lane-live-p #:lane-depth #:lane-runs
                #:timer #:cancel-timer #:timer-live-p #:timer-runs
                #:owner-lock #:with-owner-lock #:owner-busy #:owner-lock-held-p
                #:owner-call #:owner-post #:owner-call-error #:owner-call-error-message
                #:run-work #:work-error #:work-local #:work-quiet-p)
  (:export #:waits-held #:per-task #:as-task #:owner-p #:pump #:pause-for #:wait-until #:*task* #:task-name #:pump-depth
           #:lane #:make-lane #:lane-p #:lane-name #:lane-items #:lane-push #:lane-push-front #:lane-close
           #:lane-busy-p #:lane-idle-p #:lane-live-p #:lane-depth #:lane-runs
           #:timer #:every-seconds #:after-seconds #:cancel-timer #:timer-live-p #:timer-runs
           #:owner-lock #:with-owner-lock #:owner-busy #:owner-lock-held-p
           #:owner-call #:owner-post #:owner-call-error #:owner-call-error-message
           #:run-work #:work-error #:work-local
           #:work-quiet-p))
(in-package #:cl-deposits.owner)

;;; The thread that loads cl-deposits owns the nodes (and bobbin's owner loop).
(bobbin.owner:start-owner)

;;; WHAT IS BOUND FOR ONE TASK IS NOT SEEN BY ANOTHER.  A thread had its own dynamic bindings.  A lane's
;;; item or a timer runs inside the wait of whatever is suspended below it, so within the extent of that
;;; one's LETs: a cosign request's extra parameters would go out with another ledger's request, and the
;;; watch would record no removal while a handler that must record none waits.  Such a variable is declared
;;; with PER-TASK; every lane item, timer and call begins with it as it is with no one's binding: NIL.

(defvar *per-task* '() "The variables PER-TASK named.")
(defun per-task (&rest variables) (dolist (v variables) (pushnew v *per-task*)))
(defvar *last-run* nil "The name of the task that ran last.")
(defmacro as-task (&body body)
  "BODY with every PER-TASK variable NIL."
  `(progv *per-task* (mapcar (constantly nil) *per-task*) (multiple-value-prog1 (progn ,@body) (setf *last-run* (task-name)))))

(defun make-lane (&rest keys &key run &allow-other-keys)
  "BOBBIN.OWNER:MAKE-LANE; each item runs AS-TASK."
  (apply #'bobbin.owner:make-lane :run (lambda (item) (as-task (if run (funcall run item) (funcall item)))) keys))
(defun every-seconds (interval fn &rest keys)
  (apply #'bobbin.owner:every-seconds interval (lambda () (as-task (funcall fn))) keys))
(defun after-seconds (seconds fn &rest keys)
  (apply #'bobbin.owner:after-seconds seconds (lambda () (as-task (funcall fn))) keys))

;;; HOW LONG A WAIT IS HELD.  Waits nest: one whose answer has come returns only when what runs above it is over,
;;; its waits included.  Counted here by the task that was held, and shown by the control command (:waits).

(defvar *waits-held* (make-hash-table :test #'equal) "task name -> (waits . (times held over a second, longest, by whom)).")

(defun wait-until (predicate &key (timeout 5) (step 0.05))
  "BOBBIN.OWNER:WAIT-UNTIL, timing what each of its pumps ran."
  (unless (owner-p) (return-from wait-until (bobbin.owner:wait-until predicate :timeout timeout :step step)))
  (let* ((name (task-name)) (e (or (gethash name *waits-held*) (setf (gethash name *waits-held*) (list 0 0 0 nil))))
         (hz internal-time-units-per-second) (deadline (+ (get-internal-real-time) (round (* timeout hz)))))
    (incf (first e))
    (flet ((pump (seconds)
             (let* ((t0 (get-internal-real-time)) (did (bobbin.owner:pump seconds))
                    (held (- (/ (- (get-internal-real-time) t0) hz) seconds)))
               (when (> held 1) (incf (second e)))
               (when (> held (third e)) (setf (third e) (float held 1.0) (fourth e) *last-run*))
               did)))
      (loop (let ((v (funcall predicate)) (left (/ (- deadline (get-internal-real-time)) hz)))
              (when (or v (<= left 0)) (return v))
              (let ((slice (max 0 (min step left))))
                (unless (pump 0) (pump slice))))))))

(defun pause-for (seconds) (wait-until (constantly nil) :timeout seconds :step (max seconds 0.001)) nil)

(defun waits-held ()
  "((task waits held-over-a-second longest-seconds last-above) ...), the longest first."
  (sort (loop for k being the hash-keys of *waits-held* using (hash-value v) collect (cons k (copy-list v))) #'> :key #'fourth))
