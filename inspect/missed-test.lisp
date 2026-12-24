;;;; inspect/missed-test.lisp — a member that was not listening while the others acted on a dispute.
;;;; The mock bus replays its whole store to a new subscriber, and a relay is asked only for the last
;;;; minute, so no gate that restarts a node on it ever missed anything.  Here a node is DEAF: nothing
;;;; is delivered to it, and all of it stays on the relay.
(in-package #:cl-deposits.test)
(load (merge-pathnames "offer-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defvar *deaf* nil "The key of the node nothing is delivered to.")
(defvar *hears* nil "The operator whose updates reach it all the same: its world forms its quorum while it is deaf.")
(defvar *fetch-fault* nil "(filter) -> :cut for a read the relays do not finish, or NIL.")
(defvar *page* nil "The most events a read returns, the newest, as a relay's own limit does.")
(sb-int:encapsulate 'nd::handle-event 'deaf
  (lambda (f n e)
    (unless (and *deaf* (equalp (nd:node-pubkey n) *deaf*) (<= 9100 (cl-nostr.event:event-kind e) 9112)
                 (not (and *hears* (= (cl-nostr.event:event-kind e) w:+kind-update+)
                           (nd::same-party-p (up:update-operator-id (w:event->update e)) *hears*))))   ; by x: on a relay of copies too (CLD_TEST_TWIN_BUS)
      (funcall f n e))))
(defmethod bus:bus-fetch :around ((bus bus:mock-bus) filter)
  (let ((fault (and *fetch-fault* (funcall *fetch-fault* filter))))
    (if fault
        (values '() fault)
        (let ((es (call-next-method)))
          (if *page* (let ((new (stable-sort (reverse es) #'> :key #'cl-nostr.event:event-created-at))) (reverse (subseq new 0 (min *page* (length new))))) es)))))
(defun said (n text) (count-if (lambda (l) (search text l)) (nd::node-log n)))
(setf *deaf* nil)

(with-gate ("missed: a read with no relay connected is not a finished one")
  ;; a node just started, or cut off: the pool answered at once, with nothing, and nothing said so
  (let ((b (cl-deposits.nostr-bus:make-nostr-bus '("ws://127.0.0.1:9/") :timeout 1)))
    (unwind-protect
         (multiple-value-bind (events end) (bus:bus-fetch b (cl-nostr.filter:make-filter :kinds '(9100)))
           (check-equal "nothing read" (length events) 0)
           (check-equal "and the read says it is cut" end :cut))
      (cl-deposits.nostr-bus:close-nostr-bus b))))

(defclass two-relays (bus:bus) ((parts :initarg :parts :reader parts)))
(defmethod bus:bus-each ((b two-relays)) (parts b))
(defmethod bus:bus-fetch ((b two-relays) filter) (values (loop for p in (parts b) append (bus:bus-fetch p filter)) nil))
(with-gate ("missed: each relay is walked by itself")
  ;; paged by the oldest event of any relay's answer, what lay between was never asked of the other
  (let* ((deep (bus:make-mock-bus)) (old (bus:make-mock-bus)) (kp (cl-nostr.keys:generate-keypair)) (n 0) (*page* nd::*least-cap*))   ; as few as a relay may give
    (flet ((put (bus i at) (bus:bus-publish bus (cl-nostr.event:build-event kp 9101 (princ-to-string i) :created-at at))))
      (dotimes (i 70) (put deep i (+ 10000 i)))
      (put old 99 5))
    (check-equal "the read finishes" (nd::read-pages (make-instance 'two-relays :parts (list deep old)) (lambda (es) (incf n (length es))) '(9101) '()) t)
    (check-equal "and holds every event of both" n 71)))

;;; vectors/relay_gives_at_least.json (deposits-rust relay_gives_at_least_vector): what a reader may call
;;; whole from a relay that gives CAP at once, at most the filter's limit (CAP-ALONE: to an ask with SINCE, which
;;; READ-PAGES never makes; CAP-AFTER-TWO: to every answer after its first two).
(defclass capped-bus (bus:mock-bus)
  ((cap :initarg :cap :reader cap) (alone :initarg :alone :reader alone) (after :initarg :after :reader after) (answers :initform 0 :accessor answers)))
(defmethod bus:bus-fetch ((bus capped-bus) filter)
  (let ((es (sort (copy-list (call-next-method)) (lambda (a b) (or (> (cl-nostr.event:event-created-at a) (cl-nostr.event:event-created-at b))
                                                                    (and (= (cl-nostr.event:event-created-at a) (cl-nostr.event:event-created-at b))
                                                                         (string< (cl-nostr.event:event-id a) (cl-nostr.event:event-id b)))))))
        (cap (min (cap bus) (if (cl-nostr.filter::filter-since filter) (or (alone bus) most-positive-fixnum) most-positive-fixnum)
                  (if (>= (shiftf (answers bus) (1+ (answers bus))) 2) (or (after bus) most-positive-fixnum) most-positive-fixnum))))
    (subseq es 0 (min (length es) cap (or (cl-nostr.filter::filter-limit filter) most-positive-fixnum)))))
(with-gate ("missed: a relay gives at least *least-cap* at once (relay_gives_at_least.json)")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "relay_gives_at_least.json")))) (kp (cl-nostr.keys:generate-keypair)))
    (check-equal "the same number" nd::*least-cap* (gethash "least_cap" v))
    (check-equal "and in what finds a relay's gaps" nd::*gap-relay-cap* (gethash "least_cap" v))
    (loop for c across (coerce (gethash "cases" v) 'vector)
          do (let ((bus (make-instance 'capped-bus :cap (gethash "cap" c) :alone (gethash "cap_alone" c) :after (gethash "cap_after_two" c)))
                   (n 0) (all (+ (gethash "newer" c 0) (gethash "in_one_second" c) (gethash "older" c))))
               (dotimes (i (gethash "newer" c 0)) (bus:bus-publish bus (cl-nostr.event:build-event kp 9100 (format nil "n~a" i) :created-at (- 100090 i))))
               (dotimes (i (gethash "in_one_second" c)) (bus:bus-publish bus (cl-nostr.event:build-event kp 9100 (format nil "s~a" i) :created-at 100000)))
               (dotimes (i (gethash "older" c)) (bus:bus-publish bus (cl-nostr.event:build-event kp 9100 (format nil "o~a" i) :created-at (- 99000 i))))
               (setf (answers bus) 0)
               (let ((end (nd::read-pages bus (lambda (es) (incf n (length es))) '(9100) '())))
                 (check-equal (gethash "name" c) (eq end t) (and (gethash "whole" c) t))
                 (when (gethash "whole" c)
                   (check-equal (format nil "~a: every event" (gethash "name" c)) n all)))))))
