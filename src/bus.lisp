;;;; src/bus.lisp — where events go.  A BUS publishes events and delivers
;;;; subscriptions; the in-process MOCK-BUS lets several nodes talk in one
;;;; image (the daemon gate), a NOSTR-BUS wraps cl-nostr relays (the devnet).

(defpackage #:cl-deposits.bus
  (:use #:cl)
  (:local-nicknames (#:ev #:cl-nostr.event) (#:flt #:cl-nostr.filter) (#:own #:cl-deposits.owner))
  (:export #:bus #:bus-publish #:bus-subscribe #:bus-fetch #:*fetch-timeout* #:bus-unsubscribe #:bus-each
           #:bus-relays #:bus-relay-url #:bus-held #:bus-publish-to #:bus-keep #:bus-lasting #:bus-give-up #:bus-relays-gone #:mock-bus #:mock-bus-rule #:make-mock-bus
           #:mock-bus-events #:ephemeral-kind-p #:bus-async-p #:chaos-bus #:make-chaos-bus #:bus-settle #:bus-add-idle-hook))
(in-package #:cl-deposits.bus)

(defclass bus () ())
(defgeneric bus-publish (bus event))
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
(defgeneric bus-each (bus)
  (:documentation "A bus for each connected relay of BUS.  A read that pages walks each by itself: the
   oldest event of one relay's page says nothing of how far another's reached.")
  (:method ((bus t)) (list bus)))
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
;;; The chaos bus: what a relay does to you.  Delivery never happens inside BUS-PUBLISH: each
;;; event is delivered later, by a timer on the owner (cl-deposits.owner), after a random delay
;;; of up to MAX-DELAY, so events published close together arrive reordered; some arrive twice.
;;; BUS-SETTLE pumps until nothing is in flight -- scenarios assert only then.
;;;   It had a delivery thread of its own, which ran every subscriber's handler there: on modus a
;;; thread may not change what another thread made, and every handler changes a node.

(defclass chaos-bus (mock-bus)
  ((in-flight :initform 0 :accessor in-flight)
   (seed :initarg :seed :initform 1 :accessor seed)
   (state :accessor state)
   (max-delay :initarg :max-delay :initform 0.02 :accessor max-delay)     ; seconds
   (window :initarg :window :initform 3 :accessor window)                  ; kept for callers; the delays reorder
   (dup-rate :initarg :dup-rate :initform 0.1 :accessor dup-rate)
   (idle-hooks :initform '() :accessor idle-hooks)))                       ; (lambda ()) -> T when a node is idle

(defun make-chaos-bus (&key (seed 1) (max-delay 0.02) (window 3) (dup-rate 0.1))
  (let ((b (make-instance 'chaos-bus :seed seed :max-delay max-delay :window window :dup-rate dup-rate)))
    (setf (state b) (sb-ext:seed-random-state seed))
    b))

(defmethod bus-async-p ((bus chaos-bus)) t)

(defun %chaos-deliver (bus event)
  (unwind-protect
       (dolist (s (copy-list (subscriptions bus)))
         (when (flt:filter-matches-p (car s) event)
           (handler-case (funcall (cdr s) event) (error () nil))))
    (decf (in-flight bus))))

(defmethod bus-publish ((bus chaos-bus) event)
  (unless (ephemeral-kind-p (ev:event-kind event)) (push event (mock-bus-events bus)))
  (loop repeat (if (< (random 1.0 (state bus)) (dup-rate bus)) 2 1)
        do (incf (in-flight bus))
           (own:after-seconds (random (max-delay bus) (state bus)) (lambda () (%chaos-deliver bus event))
                              :name "chaos-bus"))
  event)

(defun bus-settle (bus &key (timeout 30))
  "Pump until the bus has nothing in flight and every idle hook says idle."
  (flet ((quiet () (and (zerop (in-flight bus)) (every #'funcall (idle-hooks bus)))))
    (own:wait-until (lambda ()
                      ;; stay quiet for a moment: a handler may be about to publish
                      (and (quiet) (progn (own:pause-for 0.05) (quiet))))
                    :timeout timeout :step 0.02)))

(defun bus-add-idle-hook (bus fn) (push fn (idle-hooks bus)))
