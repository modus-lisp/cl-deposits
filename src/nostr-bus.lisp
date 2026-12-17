;;;; src/nostr-bus.lisp — the BUS over real Nostr relays (cl-nostr's pool).

(defpackage #:cl-deposits.nostr-bus
  (:use #:cl)
  (:local-nicknames (#:bus #:cl-deposits.bus) (#:pool #:cl-nostr.pool) (#:ev #:cl-nostr.event))
  (:export #:bus-ready-p #:wait-for-bus #:nostr-bus #:make-nostr-bus #:nostr-bus-pool #:close-nostr-bus))
(in-package #:cl-deposits.nostr-bus)

(defclass nostr-bus (bus:bus)
  ((pool :initarg :pool :reader nostr-bus-pool)
   (subscriptions :initform '() :accessor subscriptions)))   ; (handler . filter)

(defun make-nostr-bus (urls &key (timeout 10))
  "Connect to every relay URL (ws:// or wss://).  Plain ws:// is what a local
   devnet relay speaks; verification only matters for wss://."
  (make-instance 'nostr-bus :pool (pool:make-pool urls :verify t :timeout timeout)))

(defun close-nostr-bus (bus) (pool:close-pool (nostr-bus-pool bus)))

(defmethod bus:bus-publish ((bus nostr-bus) event)
  (pool:pool-publish (nostr-bus-pool bus) event)
  event)

(defmethod bus:bus-publish-heard ((bus nostr-bus) event on-refused)
  (let ((relays (count-if #'cl-nostr.relay:relay-connected-p (cl-nostr.pool::%relays (nostr-bus-pool bus))))
        (refused 0) (lock (bt:make-lock "refusals")))
    (pool:pool-publish (nostr-bus-pool bus) event
                       :on-ok (lambda (relay accepted message)
                                (declare (ignore relay))
                                (when (and (not accepted) (= (bt:with-lock-held (lock) (incf refused)) (max 1 relays)))
                                  (funcall on-refused message))))
    event))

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
  (or (loop for r in (connected bus) collect (make-instance 'nostr-bus :pool (pool::%make-pool :relays (list r))))
      (list bus)))

(defun bus-ready-p (bus)
  "T once at least one relay of the pool is connected."
  (and (connected bus) t))

(defun wait-for-bus (bus &key (seconds 15))
  "Block until BUS-READY-P or SECONDS pass; returns the readiness."
  (loop repeat (round (* 2 seconds)) until (bus-ready-p bus) do (sleep 0.5))
  (bus-ready-p bus))
