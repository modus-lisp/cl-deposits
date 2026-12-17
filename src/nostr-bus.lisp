;;;; src/nostr-bus.lisp — the BUS over real Nostr relays (cl-nostr's pool).

(defpackage #:cl-deposits.nostr-bus
  (:use #:cl)
  (:local-nicknames (#:bus #:cl-deposits.bus) (#:pool #:cl-nostr.pool) (#:ev #:cl-nostr.event)
                    (#:r #:cl-nostr.relay) (#:box #:cl-deposits.outbox) (#:w #:cl-deposits.wire))
  (:export #:bus-ready-p #:wait-for-bus #:nostr-bus #:make-nostr-bus #:nostr-bus-pool #:nostr-bus-outbox #:close-nostr-bus))
(in-package #:cl-deposits.nostr-bus)

(defclass nostr-bus (bus:bus)
  ((pool :initarg :pool :reader nostr-bus-pool)
   (whole :initarg :whole :initform nil :reader whole)           ; the bus this is one relay of (BUS-EACH)
   (outbox :initarg :outbox :initform (box:make-outbox) :reader nostr-bus-outbox)
   (sweeper :initform nil :accessor sweeper)
   (sweeper-lock :initform (bt:make-lock "outbox sweeper") :reader sweeper-lock)
   (knocked :initform 0 :accessor knocked)
   (refusals :initform (make-hash-table :test 'equal :synchronized t) :reader refusals)   ; event id -> called with why a relay refuses it
   (subscriptions :initform '() :accessor subscriptions)))   ; (handler . filter)

(defun make-nostr-bus (urls &key (timeout 10))
  "Connect to every relay URL (ws:// or wss://).  Plain ws:// is what a local
   devnet relay speaks; verification only matters for wss://."
  (let ((bus (make-instance 'nostr-bus :pool (pool:make-pool urls :verify t :timeout timeout))))
    (when (missing-relays bus) (ensure-sweeper bus))      ; which tries them again
    bus))

(defun close-nostr-bus (bus)
  (bt:with-lock-held ((sweeper-lock bus))
    (let ((th (shiftf (sweeper bus) nil))) (when (and th (bt:thread-alive-p th)) (ignore-errors (bt:destroy-thread th)))))
  (pool:close-pool (nostr-bus-pool bus)))

(defun relays (bus) (cl-nostr.pool::%relays (nostr-bus-pool bus)))

(defun send-noting (bus relay event)
  "Send EVENT to RELAY, whose word is noted in the outbox when it comes."
  (let ((url (r:relay-url relay)) (id (ev:event-id event)))
    (ignore-errors
     (r:publish relay event :on-ok (lambda (took why)
                                      (box:answered (nostr-bus-outbox bus) url id took why (get-universal-time))
                                      (let ((no (gethash id (refusals bus))))     ; BUS-PUBLISH-HEARD
                                        (cond ((null no))
                                              (took (remhash id (refusals bus)))
                                              (t (funcall no why)))))))))

(defun unix-now () (- (get-universal-time) 2208988800))

(defun sweep-outbox (bus)
  "Send again what is due (a relay that is not connected: later)."
  (dolist (relay (relays bus))
    (when (r:relay-connected-p relay)
      (dolist (e (box:due (nostr-bus-outbox bus) (r:relay-url relay) (get-universal-time)))
        (send-noting bus relay (box:dated (nostr-bus-outbox bus) e (unix-now)))))))

(defparameter *knock-interval* 60 "Seconds between attempts at a relay that was not there when we started.")

(defun missing-relays (bus) (copy-list (pool:pool-unreachable (nostr-bus-pool bus))))

(defun knock (bus)
  "Try the relays that were not there when we started, which the pool does not; what we listen for is asked
   of one that is there now."
  (when (and (missing-relays bus) (>= (get-universal-time) (+ (knocked bus) *knock-interval*)))
    (setf (knocked bus) (get-universal-time))
    (dolist (url (missing-relays bus))
      (let ((relay (pool:add-relay (nostr-bus-pool bus) url)))
        (when relay (pool::%reopen-closed (nostr-bus-pool bus) relay))))))

(defun ensure-sweeper (bus)
  (let ((bus (or (whole bus) bus)))
    (unless (sweeper bus)
      (bt:with-lock-held ((sweeper-lock bus))
        (unless (sweeper bus)
          (setf (sweeper bus)
                (bt:make-thread (lambda () (loop (sleep 1) (ignore-errors (sweep-outbox bus)) (ignore-errors (knock bus)))) :name "cld-outbox")))))))

(defun ledger-update-of (event)
  "(ledger . sequence) when EVENT carries an update."
  (when (eql (ev:event-kind event) w:+kind-update+)
    (let ((u (ignore-errors (w:event->update event))))
      (when u (cons (cl-deposits.util:bytes->hex (cl-deposits.update:update-ledger-id u)) (cl-deposits.update:update-seq u))))))

(defparameter *lasting-kinds* (list w:+kind-fraud-proof+ w:+kind-lottery-reveal+ w:+kind-rotation-tx+ w:+kind-spend-challenge+ w:+kind-challenge-answer+)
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

(defmethod bus:bus-publish-heard ((bus nostr-bus) event on-refused)
  (let* ((lasts (member (ev:event-kind event) *lasting-kinds*)) (id (ev:event-id event))
         (relays (count-if #'r:relay-connected-p (relays bus))) (refused 0) (lock (bt:make-lock "refusals"))
         (no (lambda (message)
               (when (= (bt:with-lock-held (lock) (incf refused)) (max 1 relays))
                 ;; as it is nobody takes it, and whoever sent it sends something else
                 (box:give-up (nostr-bus-outbox bus) event)
                 (funcall on-refused message)))))
    (cond (lasts (setf (gethash id (refusals bus)) no)
                 (bus:bus-publish bus event))
          (t (pool:pool-publish (nostr-bus-pool bus) event
                                :on-ok (lambda (relay accepted message) (declare (ignore relay)) (unless accepted (funcall no message))))))
    event))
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
  (push (cons fn filter) (subscriptions bus))
  (handler-case (pool:pool-subscribe (nostr-bus-pool bus) filter
                                     :on-event (lambda (event relay) (declare (ignore relay))
                                                 (when (ev:valid-event-p event) (funcall fn event))))
    ;; One relay is not there, and those after it were not asked.  The pool asks that one when it is back.
    (error () (dolist (relay (connected bus)) (pool::%reopen-closed (nostr-bus-pool bus) relay))))
  fn)

(defmethod bus:bus-unsubscribe ((bus nostr-bus) fn)
  ;; At the relays, and in what the pool sends a relay that comes back.
  (let ((sub (find fn (subscriptions bus) :key #'car)) (pool (nostr-bus-pool bus)))
    (when sub
      (setf (subscriptions bus) (remove sub (subscriptions bus)))
      (let ((spec (bt:with-lock-held ((pool::pool-lock pool))
                    (let ((spec (find (cdr sub) (pool::pool-subs pool) :key (lambda (s) (getf s :filters)))))
                      (setf (pool::pool-subs pool) (remove spec (pool::pool-subs pool)))
                      spec))))
        (dolist (relay (pool::%relays pool))
          (let ((id (bt:with-lock-held ((getf spec :lock)) (gethash (cl-nostr.relay:relay-url relay) (getf spec :ids)))))
            (when id (cl-nostr.relay:unsubscribe relay id))))))))

(defun connected (bus) (remove-if-not #'cl-nostr.relay:relay-connected-p (pool::%relays (nostr-bus-pool bus))))

(defmethod bus:bus-fetch ((bus nostr-bus) filter)
  ;; Of the relays that are there: FETCH-EVENTS fails when one of the pool is not.  It returns what it
  ;; has when its time is up and does not say so, and early only when every relay has finished, so the
  ;; time it took tells the two apart.  None there, or one gone meanwhile, is no answer either.
  (let* ((start (get-internal-real-time)) (relays (connected bus))
         (events (and relays (handler-case (reverse (pool:fetch-events (pool::%make-pool :relays relays) filter :timeout bus:*fetch-timeout*))
                               (error () (return-from bus:bus-fetch (values '() :cut)))))))
    (if (or (null relays) (notevery #'cl-nostr.relay:relay-connected-p relays)
            (>= (- (get-internal-real-time) start) (* bus:*fetch-timeout* internal-time-units-per-second)))
        (values events :cut)
        events)))

(defmethod bus:bus-each ((bus nostr-bus))
  ;; with none connected, BUS itself, whose reads are cut
  (or (loop for r in (connected bus) collect (make-instance 'nostr-bus :pool (pool::%make-pool :relays (list r)) :outbox (nostr-bus-outbox bus)
                                                                           :whole (or (whole bus) bus)))
      (list bus)))

(defun bus-ready-p (bus)
  "T once at least one relay of the pool is connected."
  (and (connected bus) t))

(defun wait-for-bus (bus &key (seconds 15))
  "Block until BUS-READY-P or SECONDS pass; returns the readiness."
  (loop repeat (round (* 2 seconds)) until (bus-ready-p bus) do (sleep 0.5))
  (bus-ready-p bus))
