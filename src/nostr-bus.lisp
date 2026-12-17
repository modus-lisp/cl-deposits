;;;; src/nostr-bus.lisp — the BUS over real Nostr relays (cl-nostr's pool).

(defpackage #:cl-deposits.nostr-bus
  (:use #:cl)
  (:local-nicknames (#:bus #:cl-deposits.bus) (#:pool #:cl-nostr.pool) (#:ev #:cl-nostr.event)
                    (#:r #:cl-nostr.relay) (#:box #:cl-deposits.outbox) (#:w #:cl-deposits.wire))
  (:export #:bus-ready-p #:wait-for-bus #:nostr-bus #:make-nostr-bus #:nostr-bus-pool #:nostr-bus-outbox #:close-nostr-bus))
(in-package #:cl-deposits.nostr-bus)

(defclass nostr-bus (bus:bus)
  ((pool :initarg :pool :reader nostr-bus-pool)
   (outbox :initform (box:make-outbox) :reader nostr-bus-outbox)
   (sweeper :initform nil :accessor sweeper)
   (sweeper-lock :initform (bt:make-lock "outbox sweeper") :reader sweeper-lock)))

(defun make-nostr-bus (urls &key (timeout 10))
  "Connect to every relay URL (ws:// or wss://).  Plain ws:// is what a local
   devnet relay speaks; verification only matters for wss://."
  (make-instance 'nostr-bus :pool (pool:make-pool urls :verify t :timeout timeout)))

(defun close-nostr-bus (bus)
  (bt:with-lock-held ((sweeper-lock bus))
    (let ((th (shiftf (sweeper bus) nil))) (when (and th (bt:thread-alive-p th)) (ignore-errors (bt:destroy-thread th)))))
  (pool:close-pool (nostr-bus-pool bus)))

(defun relays (bus) (cl-nostr.pool::%relays (nostr-bus-pool bus)))

(defun send-noting (bus relay event)
  "Send EVENT to RELAY, whose word is noted in the outbox when it comes."
  (let ((url (r:relay-url relay)) (id (ev:event-id event)))
    (ignore-errors
     (r:publish relay event :on-ok (lambda (took why) (box:answered (nostr-bus-outbox bus) url id took why (get-universal-time)))))))

(defun sweep-outbox (bus)
  "Send again what is due (a relay that is not connected: later)."
  (dolist (relay (relays bus))
    (when (r:relay-connected-p relay)
      (dolist (e (box:due (nostr-bus-outbox bus) (r:relay-url relay) (get-universal-time)))
        (send-noting bus relay e)))))

(defun ensure-sweeper (bus)
  (unless (sweeper bus)
    (bt:with-lock-held ((sweeper-lock bus))
      (unless (sweeper bus)
        (setf (sweeper bus) (bt:make-thread (lambda () (loop (sleep 1) (ignore-errors (sweep-outbox bus)))) :name "cld-outbox"))))))

(defun ledger-update-of (event)
  "(ledger . sequence) when EVENT carries an update."
  (when (eql (ev:event-kind event) w:+kind-update+)
    (let ((u (ignore-errors (w:event->update event))))
      (when u (cons (cl-deposits.util:bytes->hex (cl-deposits.update:update-ledger-id u)) (cl-deposits.update:update-seq u))))))

(defmethod bus:bus-publish ((bus nostr-bus) event)
  ;; An update is kept until each relay has confirmed it (outbox.lisp).
  (let ((of (ledger-update-of event)))
    (if (null of)
        (pool:pool-publish (nostr-bus-pool bus) event)
        (dolist (relay (relays bus))
          (dolist (id (box:sent (nostr-bus-outbox bus) (r:relay-url relay) event of (get-universal-time)))
            (bt:with-lock-held ((r::relay-lock relay)) (remhash id (r::relay-pending-ok relay))))
          (send-noting bus relay event)))
    (when of (ensure-sweeper bus)))
  event)

(defmethod bus:bus-relays ((bus nostr-bus)) (remove-if-not #'r:relay-connected-p (relays bus)))
(defmethod bus:bus-relay-url ((bus nostr-bus) relay) (r:relay-url relay))

(defun wait-until (test seconds)
  (loop with end = (+ (get-internal-real-time) (* seconds internal-time-units-per-second))
        until (funcall test) when (> (get-internal-real-time) end) do (return nil)
        do (sleep 0.005) finally (return t)))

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

(defmethod bus:bus-subscribe ((bus nostr-bus) filter fn)
  (pool:pool-subscribe (nostr-bus-pool bus) filter
                       :on-event (lambda (event relay) (declare (ignore relay))
                                   (when (ev:valid-event-p event) (funcall fn event))))
  fn)

(defmethod bus:bus-fetch ((bus nostr-bus) filter)
  ;; FETCH-EVENTS returns what it has when its time is up and does not say so.  It returns early
  ;; only when every relay has finished, so the time it took tells the two apart; and at once, with
  ;; nothing, when none is connected, which is no answer either.
  (let* ((start (get-internal-real-time)) (up (bus-ready-p bus))
         (events (reverse (pool:fetch-events (nostr-bus-pool bus) filter :timeout bus:*fetch-timeout*))))
    (if (or (not up) (not (bus-ready-p bus)) (>= (- (get-internal-real-time) start) (* bus:*fetch-timeout* internal-time-units-per-second)))
        (values events :cut)
        events)))

(defmethod bus:bus-each ((bus nostr-bus))
  ;; with none connected, BUS itself, whose reads are cut
  (or (loop for r in (bus:bus-relays bus) collect (make-instance 'nostr-bus :pool (pool::%make-pool :relays (list r))))
      (list bus)))

(defun bus-ready-p (bus)
  "T once at least one relay of the pool is connected."
  (some #'cl-nostr.relay:relay-connected-p (cl-nostr.pool::%relays (nostr-bus-pool bus))))

(defun wait-for-bus (bus &key (seconds 15))
  "Block until BUS-READY-P or SECONDS pass; returns the readiness."
  (loop repeat (round (* 2 seconds)) until (bus-ready-p bus) do (sleep 0.5))
  (bus-ready-p bus))
