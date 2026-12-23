;;;; inspect/relay-process.lisp — real relays (devnet/relay.py) on free ports, for gates over sockets.
(in-package #:cl-deposits.test)

(defvar *root-dir* (asdf:system-source-directory "cl-deposits"))
(defun free-port ()
  (let ((s (usocket:socket-listen "127.0.0.1" 0))) (unwind-protect (usocket:get-local-port s) (usocket:socket-close s))))
(defun dead-port ()
  "(values port socket): a port nobody listens on and nobody else can take while SOCKET is open: bound, not
   listening, so a connection to it is refused.  A port freed for the purpose may be any other process's next
   (deposits-rust's full run, 2026-12-22).  Close SOCKET when done."
  (let ((s (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (sb-bsd-sockets:socket-bind s #(127 0 0 1) 0)
    (values (nth-value 1 (sb-bsd-sockets:socket-name s)) s)))
(defun listening-p (port)
  (handler-case (progn (usocket:socket-close (usocket:socket-connect "127.0.0.1" port)) t) (error () nil)))
(defun until (seconds test) (loop repeat (* 20 seconds) thereis (funcall test) do (sleep 0.05)))

(defclass relay-process () ((port :initarg :port :reader port) (dir :initarg :dir :reader dir) (process :accessor process)))
(defun relay-url (r) (format nil "ws://127.0.0.1:~a" (port r)))
(defun relay-up (r)
  ;; (guarded: this start hung for good in sb-ext:run-program, four times of four in one gate)
  (setf (process r) (u:launch-program-guarded (list "env" (format nil "RELAY_PORT=~a" (port r)) (format nil "RELAY_STORE=~astore.jsonl" (dir r))
                                               "python3" (namestring (merge-pathnames "devnet/relay.py" *root-dir*)))
                                         :output (format nil "~arelay.log" (dir r)) :if-output-exists :supersede :error-output :output))
  (unless (until 20 (lambda () (listening-p (port r)))) (error "the relay did not come up: ~arelay.log" (dir r)))
  r)
(defun relay-down (r)
  (uiop:terminate-process (process r) :urgent t) (uiop:wait-process (process r))
  (until 10 (lambda () (not (listening-p (port r))))))
(defun make-relay (name n)
  (let ((dir (format nil "/tmp/cl-deposits-~a-~a/" name n))) (ensure-directories-exist dir)
    (relay-up (make-instance 'relay-process :port (free-port) :dir dir))))

(defun relay-faults (r json)
  "Have R follow the fault rules JSON (devnet/relay.py) from its next event on."
  (with-open-file (out (format nil "~astore.jsonl.faults.json" (dir r)) :direction :output :if-exists :supersede) (write-string json out)))
(defun fetched (bus filter) (multiple-value-bind (es cut) (bus:bus-fetch bus filter) (list (mapcar #'cl-nostr.event:event-content es) cut)))

(defun url-of (one) "The relay that ONE of BUS-EACH reads."
  (cl-nostr.relay:relay-url (first (cl-nostr.pool::%relays (cl-deposits.nostr-bus:nostr-bus-pool one)))))

(defun call-with-relays (then)
  (let* ((name (scratch-id)) (a (make-relay name 1)) (b (make-relay name 2)) (bus nil)
         (cl-nostr.pool::*pool-watch-interval* 1))
    (setf cl-nostr.pool::*pool-watch-interval* 1)      ; (the pool's own thread reads the global value)
    (unwind-protect
         (progn (setf bus (cl-deposits.nostr-bus:make-nostr-bus (list (relay-url a) (relay-url b))))
                (funcall then bus a b))
      (when bus (cl-deposits.nostr-bus:close-nostr-bus bus))
      (dolist (r (list a b)) (ignore-errors (relay-down r)) (uiop:delete-directory-tree (pathname (dir r)) :validate t :if-does-not-exist :ignore)))))

