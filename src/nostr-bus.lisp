;;;; src/nostr-bus.lisp — the BUS over real Nostr relays (cl-nostr's pool).

(defpackage #:cl-deposits.nostr-bus
  (:use #:cl)
  (:local-nicknames (#:bus #:cl-deposits.bus) (#:pool #:cl-nostr.pool) (#:ev #:cl-nostr.event))
  (:export #:bus-ready-p #:wait-for-bus #:nostr-bus #:make-nostr-bus #:nostr-bus-pool #:close-nostr-bus))
(in-package #:cl-deposits.nostr-bus)

(defclass nostr-bus (bus:bus)
  ((pool :initarg :pool :reader nostr-bus-pool)))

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
  (or (loop for r in (pool::%members (nostr-bus-pool bus)) when (cl-nostr.relay:relay-connected-p r)
              collect (make-instance 'nostr-bus :pool (pool::%make-pool :members (list r))))
      (list bus)))

(defun bus-ready-p (bus)
  "T once at least one relay of the pool is connected."
  (some #'cl-nostr.relay:relay-connected-p (cl-nostr.pool::%relays (nostr-bus-pool bus))))

(defun wait-for-bus (bus &key (seconds 15))
  "Block until BUS-READY-P or SECONDS pass; returns the readiness."
  (loop repeat (round (* 2 seconds)) until (bus-ready-p bus) do (sleep 0.5))
  (bus-ready-p bus))
