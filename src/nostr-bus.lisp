;;;; src/nostr-bus.lisp — the BUS over real Nostr relays (cl-nostr's pool).

(defpackage #:cl-deposits.nostr-bus
  (:use #:cl)
  (:local-nicknames (#:bus #:cl-deposits.bus) (#:pool #:cl-nostr.pool) (#:ev #:cl-nostr.event)
                    (#:r #:cl-nostr.relay) (#:box #:cl-deposits.outbox) (#:w #:cl-deposits.wire) (#:own #:cl-deposits.owner))
  (:export #:bus-ready-p #:wait-for-bus #:nostr-bus #:make-nostr-bus #:nostr-bus-pool #:nostr-bus-outbox #:close-nostr-bus))
(in-package #:cl-deposits.nostr-bus)

(defvar *subscribers* (make-hash-table) "Subscription id -> handler (the owner's, cl-deposits.owner).")
(defvar *next-subscriber* 0)

(defclass nostr-bus (bus:bus)
  ((pool :initarg :pool :reader nostr-bus-pool)
   (whole :initarg :whole :initform nil :reader whole)           ; the bus this is one relay of (BUS-EACH)
   (outbox :initarg :outbox :initform (box:make-outbox) :reader nostr-bus-outbox)
   (sweeper :initform nil :accessor sweeper)                 ; a timer
   (reopened :initform 0 :accessor reopened)
   (subscriptions :initform '() :accessor subscriptions)))   ; (id handler . what POOL-SUBSCRIBE gave)

(defparameter *knock-interval* 60 "Most seconds between attempts at a relay that was not there when we started.")

(defun drain-relays (timeout) (plusp (cl-nostr.relay:pump timeout)))
(defun wake-owner () (bobbin.owner:owner-wake 'drain-relays))
;; What the relays say to us (an event stored, a read finished, a subscription closed) is handled when CL-NOSTR
;; pumps, which it did only while it waited for something itself: a node that read nothing never heard that its
;; updates were stored, and sent them again.  The owner's pump does it (as it does cl-consensus's).
(bobbin.owner:add-owner-source 'drain-relays 'drain-relays)
(setf cl-nostr.relay:*after-delivery* 'wake-owner)

(defun make-nostr-bus (urls &key (timeout 10))
  "Connect to every relay URL (ws:// or wss://).  Plain ws:// is what a local
   devnet relay speaks; verification only matters for wss://."
  ;; a relay that was not there is tried again every *KNOCK-INTERVAL* seconds at least: the pool left to itself
  ;; waits up to ten minutes, and what we publish and listen for waits with it
  (let ((bus (make-instance 'nostr-bus :pool (let ((pool::*unreachable-retry-max* *knock-interval*)
                                                   (pool::*pool-watch-interval* (min pool::*pool-watch-interval* *knock-interval*)))
                                               (pool:make-pool urls :verify t :timeout timeout)))))
    bus))                     ; (the pool goes on trying a relay that was not there)

(defun close-nostr-bus (bus)
  (when (sweeper bus) (own:cancel-timer (shiftf (sweeper bus) nil)))
  (dolist (s (shiftf (subscriptions bus) '())) (remhash (first s) *subscribers*))
  (pool:close-pool (nostr-bus-pool bus)))
(defun relays (bus) (cl-nostr.pool::%relays (nostr-bus-pool bus)))

(defun send-noting (bus relay event)
  "Send EVENT to RELAY, whose word is noted in the outbox when it comes."
  (let ((url (r:relay-url relay)) (id (ev:event-id event)))
    (ignore-errors
     (r:publish relay event :on-ok (lambda (took why) (box:answered (nostr-bus-outbox bus) url id took why (get-universal-time)))))))

(defun unix-now () (- (get-universal-time) 2208988800))

(defun sweep-outbox (bus)
  "Send again what is due (a relay that is not connected: later)."
  (dolist (relay (relays bus))
    (when (r:relay-connected-p relay)
      (dolist (e (box:due (nostr-bus-outbox bus) (r:relay-url relay) (get-universal-time)))
        (send-noting bus relay (box:dated (nostr-bus-outbox bus) e (unix-now)))))))

(defun missing-relays (bus) (copy-list (pool:pool-unreachable (nostr-bus-pool bus))))

(defparameter *reopen-interval* 20 "Seconds between looks for subscriptions a relay closed.")

(defun reopen (bus)
  "Ask again for what we listen to where a relay CLOSED it."
  (when (>= (get-universal-time) (+ (reopened bus) *reopen-interval*))
    (setf (reopened bus) (get-universal-time))
    (pool:reopen-closed (nostr-bus-pool bus))))

(defun ensure-sweeper (bus)
  (let ((bus (or (whole bus) bus)))
    (unless (sweeper bus)
      (setf (sweeper bus)
            (own:every-seconds 1 (lambda () (ignore-errors (sweep-outbox bus)) (ignore-errors (reopen bus))) :name "cld-outbox")))))
(defun ledger-update-of (event)
  "(ledger . sequence) when EVENT carries an update."
  (when (eql (ev:event-kind event) w:+kind-update+)
    (let ((u (ignore-errors (w:event->update event))))
      (when u (cons (cl-deposits.util:bytes->hex (cl-deposits.update:update-ledger-id u)) (cl-deposits.update:update-seq u))))))

(defparameter *lasting-kinds* (list w:+kind-fraud-proof+ w:+kind-rotation-tx+ w:+kind-spend-challenge+ w:+kind-challenge-answer+)
  "Sent once, and nobody would find one missing.")

(defmethod bus:bus-publish ((bus nostr-bus) event)
  ;; An update, and what is sent once, is kept until each relay has confirmed it (outbox.lisp); also one
  ;; that is not there.
  (let ((of (or (ledger-update-of event)
                (and (member (ev:event-kind event) *lasting-kinds*)
                     (cons (or (ev:first-tag-value event "l") (ev:first-tag-value event "d") "") 0))))
        (box (nostr-bus-outbox bus)) (to '()))
    (cond ((null of) (pool:pool-publish (nostr-bus-pool bus) event))
          (t (dolist (url (append (mapcar #'r:relay-url (relays bus)) (missing-relays bus)))
               (multiple-value-bind (ids new) (box:sent box url event of (get-universal-time))
                 (let ((relay (find url (relays bus) :key #'r:relay-url :test #'string=)))
                   (when relay
                     (dolist (id ids) (bt:with-lock-held ((r::relay-lock relay)) (remhash id (r::relay-pending-ok relay))))
                     (when new (push relay to))))))
             (box:keep box event)          ; before it is sent
             (dolist (relay to) (send-noting bus relay event))
             (ensure-sweeper bus))))
  event)

(defmethod bus:bus-keep ((bus nostr-bus) dir keypair)
  (let ((box (nostr-bus-outbox bus)))
    (setf (box:outbox-redate box)
          (lambda (e) (when (string= (ev:event-pubkey e) (cl-nostr.keys:public-hex keypair))
                        (ev:build-event keypair (ev:event-kind e) (ev:event-content e) :tags (ev:event-tags e)))))
    (let ((n (box:load-kept box (merge-pathnames "outbox/" dir) (append (mapcar #'r:relay-url (relays bus)) (missing-relays bus)) (get-universal-time))))
      (ensure-sweeper bus)
      n)))
(defmethod bus:bus-lasting ((bus nostr-bus))
  (let ((n (+ (length (relays bus)) (length (missing-relays bus)))))
    (loop for (event . waits) in (box:lasting (nostr-bus-outbox bus)) collect (cons event (>= waits n)))))
(defmethod bus:bus-give-up ((bus nostr-bus) event) (box:give-up (nostr-bus-outbox bus) event))
(defmethod bus:bus-relays-gone ((bus nostr-bus))
  (append (missing-relays bus) (mapcar #'r:relay-url (remove-if #'r:relay-connected-p (relays bus)))))

(defmethod bus:bus-relays ((bus nostr-bus)) (remove-if-not #'r:relay-connected-p (relays bus)))
(defmethod bus:bus-relay-url ((bus nostr-bus) relay) (r:relay-url relay))

(defun wait-until (test seconds) (own:wait-until test :timeout seconds :step 0.005))
(defparameter *held-timeout* 15)

(defmethod bus:bus-held ((bus nostr-bus) relay filter)
  (let* ((events '()) (done nil) (lock (bt:make-lock "held"))
         (sub (ignore-errors
               (r:subscribe relay filter
                            :on-event (lambda (e r) (declare (ignore r)) (bt:with-lock-held (lock) (push e events)))
                            ;; Called also when the relay CLOSED the subscription, which is a refusal:
                            ;; the relay then has it no more.
                            :on-eose (lambda (r) (declare (ignore r)) (setf done t)))))
         (whole (and sub (wait-until (lambda () (or done (not (r:relay-connected-p relay)))) *held-timeout*)
                     done (r:relay-has-sub-p relay (r:subscription-id sub)))))
    (when sub (ignore-errors (r:unsubscribe relay sub)))
    (let ((events (bt:with-lock-held (lock) (copy-list events))))
      (if whole (values events nil) (values events :cut)))))

(defmethod bus:bus-publish-to ((bus nostr-bus) relay event)
  (let ((answer nil) (of (ledger-update-of event)))
    (when of (box:forget (nostr-bus-outbox bus) (r:relay-url relay) of))
    (handler-case (r:publish relay event :on-ok (lambda (took why) (setf answer (cons (and took t) why))))
      (error (e) (return-from bus:bus-publish-to (values nil (princ-to-string e)))))
    (wait-until (lambda () answer) 5)
    (cond ((null answer) (values nil "not confirmed"))
          ((car answer) t)
          (t (values nil (cdr answer))))))

(defun deliver (id json)
  "On the owner: hand the event JSON to subscription ID's handler."
  (let ((fn (gethash id *subscribers*)))
    ;; (an answer is taken here and not on a lane; refused a lock a task below us holds, it is delivered again.
    ;; Out of here OWN:OWNER-BUSY would end the process: a post has nobody to run it again.)
    (when fn (handler-case (own:as-task (funcall fn (ev:json->event json)))
               (own:owner-busy () (own:after-seconds 0.1 (lambda () (deliver id json)) :name "delivery again"))))))

(defmethod bus:bus-subscribe ((bus nostr-bus) filter fn)
  ;; The pool calls ON-EVENT on a thread of the subscription's own.  The handler changes a node, which only
  ;; the owner thread may do, so the event goes to the owner as JSON (plain data: messages are copied) and
  ;; the owner runs the handler when it pumps.  A relay that is not there is asked when it is.
  (let ((id (incf *next-subscriber*)))
    (setf (gethash id *subscribers*) fn)
    (push (list* id fn (pool:pool-subscribe (nostr-bus-pool bus) filter
                                            :on-event (lambda (event relay) (declare (ignore relay))
                                                        (when (ev:valid-event-p event)
                                                          (own:owner-post 'deliver (list id (ev:event->json event)))))))
          (subscriptions bus))
    (ensure-sweeper bus))
  fn)

(defmethod bus:bus-unsubscribe ((bus nostr-bus) fn)
  ;; At the relays, and in what the pool sends a relay that comes back.
  (let ((sub (find fn (subscriptions bus) :key #'second)))
    (when sub
      (setf (subscriptions bus) (remove sub (subscriptions bus)))
      (remhash (first sub) *subscribers*)
      (pool:pool-unsubscribe (nostr-bus-pool bus) (cddr sub)))))

(defun connected (bus) (remove-if-not #'cl-nostr.relay:relay-connected-p (pool::%relays (nostr-bus-pool bus))))

(defun read-relays (relays filter seconds)
  "What RELAYS hold of FILTER, each event once, oldest first; second value: every one of them finished and is
   still there.  The wait pumps the owner loop, so the rest of the node goes on (CL-NOSTR.POOL:FETCH-EVENTS
   waits for the relays alone: a read of five seconds was five in which this node cosigned nothing)."
  (let* ((events '()) (seen (make-hash-table :test #'equal)) (left (length relays))
         (subs (loop for relay in relays
                     collect (cons relay
                                   (r:subscribe relay filter
                                                :on-event (lambda (e r) (declare (ignore r))
                                                            (unless (shiftf (gethash (ev:event-id e) seen) t) (push e events)))
                                                :on-eose (let ((told nil))
                                                           (lambda (r) (declare (ignore r)) (unless (shiftf told t) (decf left)))))))))
    (unwind-protect (own:wait-until (lambda () (or (<= left 0) (notany #'r:relay-connected-p relays))) :timeout seconds :step 0.2)
      (loop for (relay . sub) in subs do (ignore-errors (r:unsubscribe relay sub))))
    (values (stable-sort (reverse events) #'< :key #'ev:event-created-at)
            (and (<= left 0) (every #'r:relay-connected-p relays)))))

(defmethod bus:bus-fetch ((bus nostr-bus) filter)
  ;; Of the relays that are there.  None there, or one gone meanwhile, is no answer; nor is one cut short.
  (let ((relays (connected bus)))
    (multiple-value-bind (events whole)
        (and relays (handler-case (read-relays relays filter bus:*fetch-timeout*) (error () (values '() nil))))
      (if whole events (values events :cut)))))

(defmethod bus:bus-each ((bus nostr-bus))
  ;; with none connected, BUS itself, whose reads are cut
  (or (loop for r in (connected bus) collect (make-instance 'nostr-bus :pool (pool::%make-pool :members (list r)) :outbox (nostr-bus-outbox bus)
                                                                           :whole (or (whole bus) bus)))
      (list bus)))

(defun bus-ready-p (bus)
  "T once at least one relay of the pool is connected."
  (and (connected bus) t))

(defun wait-for-bus (bus &key (seconds 15))
  "Block until BUS-READY-P or SECONDS pass; returns the readiness."
  (loop repeat (round (* 2 seconds)) until (bus-ready-p bus) do (own:pause-for 0.5))
  (bus-ready-p bus))
