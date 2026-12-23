;;;; src/bus.lisp — where events go.  A BUS publishes events and delivers
;;;; subscriptions; the in-process MOCK-BUS lets several nodes talk in one
;;;; image (the daemon gate), a NOSTR-BUS wraps cl-nostr relays (the devnet).

(defpackage #:cl-deposits.bus
  (:use #:cl)
  (:local-nicknames (#:ev #:cl-nostr.event) (#:flt #:cl-nostr.filter))
  (:export #:bus #:bus-publish #:bus-publish-heard #:bus-subscribe #:bus-fetch #:bus-fetch-all #:bus-map-pages #:*fetch-timeout* #:bus-unsubscribe #:bus-each #:bus-key
           #:bus-relays #:bus-relay-url #:bus-held #:bus-publish-to #:bus-keep #:bus-lasting #:bus-give-up #:bus-relays-gone #:mock-bus #:mock-bus-rule #:make-mock-bus
           #:mock-bus-events #:ephemeral-kind-p #:bus-async-p #:chaos-bus #:make-chaos-bus #:bus-settle #:bus-add-idle-hook))
(in-package #:cl-deposits.bus)

(defclass bus () ())
(defgeneric bus-publish (bus event))
(defgeneric bus-publish-heard (bus event on-refused)
  (:documentation "BUS-PUBLISH, and when every relay it went to refuses EVENT, ON-REFUSED is called
   with what the last one said: on a relay, by whichever thread next waits for it (a fetch does).")
  (:method (bus event on-refused) (declare (ignore on-refused)) (bus-publish bus event)))
(defgeneric bus-subscribe (bus filter fn) (:documentation "FN is called with each matching event."))
(defvar *fetch-timeout* 5 "Seconds a BUS-FETCH waits for the relays to finish answering.")
(defgeneric bus-fetch (bus filter)
  (:documentation "Stored events matching FILTER, oldest first; second value :CUT when time ran out
   before every relay had finished, so that what is returned may be a part, or nothing, of what is there."))
;; One relay at a time: what each of them holds is its own (relay-gaps.lisp).
(defgeneric bus-relays (bus) (:documentation "The relays connected now.") (:method ((bus t)) (list bus)))
(defgeneric bus-relay-url (bus relay) (:method ((bus t) relay) (declare (ignore relay)) "mock"))
(defgeneric bus-held (bus relay filter)
  (:documentation "What RELAY has of FILTER, as BUS-FETCH: :CUT when it did not finish, or refused.")
  (:method ((bus t) relay filter) (declare (ignore relay)) (bus-fetch bus filter)))
(defgeneric bus-publish-to (bus relay event)
  (:documentation "Publish EVENT to RELAY alone and wait for its word: T when it took it, else NIL and why."))
;; What is sent once is kept until each relay has confirmed it (outbox.lisp).
(defgeneric bus-keep (bus dir keypair)
  (:documentation "Keep what no relay has confirmed in DIR across a restart, and go on with what is there; our own by
   KEYPAIR is dated anew when it is late.  How many were there.")
  (:method ((bus t) dir keypair) (declare (ignore dir keypair)) 0))
(defgeneric bus-lasting (bus)
  (:documentation "((event . everywhere-p) ...): those sent once that some relay has not confirmed, and whether none has.")
  (:method ((bus t)) '()))
(defgeneric bus-give-up (bus event) (:documentation "Nobody needs EVENT any more.")
  (:method ((bus t) event) (declare (ignore event)) nil))
(defgeneric bus-relays-gone (bus) (:documentation "The urls of the relays we use that are not there now.")
  (:method ((bus t)) '()))
(defgeneric bus-key (bus)
  (:documentation "What names BUS's relays from one run to the next: where a read of them got to is kept by it.")
  (:method ((bus t)) "bus"))
(defgeneric bus-each (bus)
  (:documentation "A bus for each connected relay of BUS.  A read that pages walks each by itself: the
   oldest event of one relay's page says nothing of how far another's reached.")
  (:method ((bus t)) (list bus)))

(defun bus-map-pages (bus pages fn &rest filter)
  "FN on each page, newest first, of the stored events matching FILTER, flt:make-filter's arguments, each event
   once: a relay answers one request with its newest few hundred, and whoever publishes more than that of a kind
   anyone may publish hides the rest.  Each relay is read by itself (BUS-EACH), the next from the newest again.
   Returns NIL at the end of them, :CUT after PAGES requests of one, :SHORT when an answer was cut short by time;
   second, the UNTIL to go on from: of the first answer cut short (NIL: that was the first), or after PAGES."
  (let ((all (make-hash-table :test #'equal)) (worst nil) (from 0))
    (dolist (relay (bus-each bus) (values worst (and worst from)))
      (multiple-value-bind (cut until)
          (%map-pages relay pages (lambda (page) (let ((new (remove-if (lambda (e) (shiftf (gethash (ev:event-id e) all) t)) page))) (when new (funcall fn new))))
                      filter)
        (when cut
          (setf worst (if (or (eq cut :short) (eq worst :short)) :short :cut)
                from (and from until (max from until))))))))

(defun %map-pages (bus pages fn filter)
  (let ((seen (make-hash-table :test #'equal)) (until nil) (cut nil) (from nil))
    (dotimes (i pages (if cut (values cut from) (values :cut until)))
      (multiple-value-bind (events short) (bus-fetch bus (apply #'flt:make-filter (append (and until (list :until until)) filter)))
        (when (and short (not cut)) (setf cut :short from until))
        (let ((fresh (remove-if (lambda (e) (gethash (ev:event-id e) seen)) events)))
          (dolist (e fresh) (setf (gethash (ev:event-id e) seen) t))
          (when fresh (funcall fn fresh))
          (when (null events) (return (values cut from)))
          ;; a page of nothing new lies within one second: step past it
          (let ((oldest (reduce #'min events :key #'ev:event-created-at)))
            (setf until (if fresh oldest (1- oldest)))))))))

(defun bus-fetch-all (bus pages &rest filter)
  "Every event BUS-MAP-PAGES reads, oldest first; :CUT when the number of pages, or time, ended it."
  (let* ((all '()) (cut (apply #'bus-map-pages bus pages (lambda (page) (setf all (append page all))) filter)))
    (values (stable-sort all #'< :key #'ev:event-created-at) (and cut :cut))))

(defgeneric bus-unsubscribe (bus fn) (:documentation "Stop delivering to the handler FN.")
  (:method ((bus t) fn) (declare (ignore fn)) nil))
(defgeneric bus-async-p (bus)
  (:documentation "T when subscriptions fire on the bus's own threads (so handlers must not block on it).")
  (:method ((bus bus)) t))

(defun ephemeral-kind-p (kind) (<= 20000 kind 29999))

(defclass mock-bus (bus)
  ((subscriptions :initform '() :accessor subscriptions)
   (events :initform '() :accessor mock-bus-events)
   ;; (lambda (event)) -> NIL: it is stored; :LOSE: it is not, and nobody is told; a string: refused
   (rule :initform nil :accessor mock-bus-rule)
   (lock :initform (bt:make-lock "mock-bus") :reader lock)))

(defun make-mock-bus () (make-instance 'mock-bus))

(defun mock-verdict (bus event) (and (mock-bus-rule bus) (funcall (mock-bus-rule bus) event)))

(defmethod bus-publish-to ((bus mock-bus) relay event)
  (declare (ignore relay))
  (let ((v (mock-verdict bus event)))
    (cond ((null v) (bus-publish bus event) t)
          ((eq v :lose) (values nil "not confirmed"))
          (t (values nil v)))))

(defmethod bus-publish ((bus mock-bus) event)
  (let (subs)
    (when (mock-verdict bus event) (return-from bus-publish event))
    (bt:with-lock-held ((lock bus))
      (unless (ephemeral-kind-p (ev:event-kind event))
        (push event (mock-bus-events bus)))
      (setf subs (copy-list (subscriptions bus))))
    ;; Deliver outside the lock: handlers publish in turn.
    (dolist (s subs)
      (when (flt:filter-matches-p (car s) event)
        (funcall (cdr s) event)))
    event))

(defmethod bus-subscribe ((bus mock-bus) filter fn)
  (bt:with-lock-held ((lock bus)) (push (cons filter fn) (subscriptions bus)))
  fn)

(defmethod bus-unsubscribe ((bus mock-bus) fn)
  (bt:with-lock-held ((lock bus)) (setf (subscriptions bus) (remove fn (subscriptions bus) :key #'cdr))))

(defmethod bus-fetch ((bus mock-bus) filter)
  (bt:with-lock-held ((lock bus))
    (reverse (remove-if-not (lambda (e) (flt:filter-matches-p filter e)) (mock-bus-events bus)))))

(defmethod bus-async-p ((bus mock-bus)) nil)

;;; ---------------------------------------------------------------------------
;;; The chaos bus: what a relay does to you.  Delivery happens on the bus's own
;;; thread (handlers never run on the publisher's thread), events may be delayed,
;;; reordered within a window, and delivered twice.  BUS-SETTLE waits until
;;; nothing is in flight — scenarios assert only then.

(defclass chaos-bus (mock-bus)
  ((queue :initform '() :accessor queue)
   (in-flight :initform 0 :accessor in-flight)
   (cv :initform (bt:make-condition-variable) :reader cv)
   (thread :initform nil :accessor thread)
   (seed :initarg :seed :initform 1 :accessor seed)
   (state :accessor state)
   (max-delay :initarg :max-delay :initform 0.02 :accessor max-delay)     ; seconds
   (window :initarg :window :initform 3 :accessor window)                  ; reorder window
   (dup-rate :initarg :dup-rate :initform 0.1 :accessor dup-rate)
   (idle-hooks :initform '() :accessor idle-hooks)))                       ; (lambda ()) -> T when a node is idle

(defun make-chaos-bus (&key (seed 1) (max-delay 0.02) (window 3) (dup-rate 0.1))
  (let ((b (make-instance 'chaos-bus :seed seed :max-delay max-delay :window window :dup-rate dup-rate)))
    (setf (state b) (sb-ext:seed-random-state seed))
    (setf (thread b) (bt:make-thread (lambda () (chaos-loop b)) :name "chaos-bus"))
    b))

(defmethod bus-async-p ((bus chaos-bus)) t)

(defmethod bus-publish ((bus chaos-bus) event)
  (bt:with-lock-held ((lock bus))
    (unless (ephemeral-kind-p (ev:event-kind event)) (push event (mock-bus-events bus)))
    (setf (queue bus) (append (queue bus) (list event)))
    (when (< (random 1.0 (state bus)) (dup-rate bus)) (setf (queue bus) (append (queue bus) (list event))))
    (bt:condition-notify (cv bus)))
  event)

(defun chaos-loop (bus)
  (loop
    (let (batch)
      (bt:with-lock-held ((lock bus))
        (loop until (queue bus) do (bt:condition-wait (cv bus) (lock bus)))
        ;; take up to WINDOW events and shuffle them
        (let ((n (min (window bus) (length (queue bus)))))
          (setf batch (subseq (queue bus) 0 n) (queue bus) (nthcdr n (queue bus)))
          (incf (in-flight bus) n)))
      (let ((v (coerce batch 'vector)))
        (loop for i from (1- (length v)) downto 1 do (rotatef (aref v i) (aref v (random (1+ i) (state bus)))))
        (loop for event across v
              do (let ((d (random (max-delay bus) (state bus)))) (when (plusp d) (sleep d)))
                 (dolist (s (bt:with-lock-held ((lock bus)) (copy-list (subscriptions bus))))
                   (when (flt:filter-matches-p (car s) event)
                     (handler-case (funcall (cdr s) event) (error () nil))))
                 (bt:with-lock-held ((lock bus)) (decf (in-flight bus))))))))

(defun bus-settle (bus &key (timeout 30))
  "Wait until the bus has nothing queued or in flight and every idle hook says idle."
  (loop with deadline = (+ (get-internal-real-time) (* timeout internal-time-units-per-second))
        do (let ((quiet (and (bt:with-lock-held ((lock bus)) (and (null (queue bus)) (zerop (in-flight bus))))
                             (every #'funcall (idle-hooks bus)))))
             (when quiet
               ;; stay quiet for a moment: a handler may be about to publish
               (sleep 0.05)
               (when (and (bt:with-lock-held ((lock bus)) (and (null (queue bus)) (zerop (in-flight bus))))
                          (every #'funcall (idle-hooks bus)))
                 (return t))))
           (when (> (get-internal-real-time) deadline) (return nil))
           (sleep 0.02)))

(defun bus-add-idle-hook (bus fn) (push fn (idle-hooks bus)))
