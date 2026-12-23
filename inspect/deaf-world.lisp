;;;; inspect/deaf-world.lisp — a ledger in dispute with one member that heard nothing of the others', for
;;;; missed-test.lisp and arms-exchange-test.lisp.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defvar *deaf* nil "The key of the node nothing is delivered to.")
(defvar *hears* nil "The operator whose updates reach it all the same: its world forms its quorum while it is deaf.")
(defvar *fetch-fault* nil "(filter) -> :cut for a read the relays do not finish, or NIL.")
(defvar *page* nil "The most events a read returns, the newest, as a relay's own limit does; :LIMIT, the filter's.")
(sb-int:encapsulate 'nd::handle-event 'deaf
  (lambda (f n e)
    (unless (and *deaf* (equalp (nd:node-pubkey n) *deaf*) (<= 9100 (cl-nostr.event:event-kind e) 9112)
                 (not (and *hears* (= (cl-nostr.event:event-kind e) w:+kind-update+)
                           (equalp (up:update-operator-id (w:event->update e)) *hears*))))
      (funcall f n e))))
(defmethod bus:bus-fetch :around ((bus bus:mock-bus) filter)
  (let ((fault (and *fetch-fault* (funcall *fetch-fault* filter))))
    (if fault
        (values '() fault)
        (let ((es (call-next-method)))
          (let ((page (if (eq *page* :limit) (cl-nostr.filter::filter-limit filter) *page*)))
            (if page (let ((new (stable-sort (reverse es) #'> :key #'cl-nostr.event:event-created-at))) (reverse (subseq new 0 (min page (length new))))) es))))))

(defun deaf-world (name then &key (deaf 3))
  "ACQUIRED-WORLD's ledger at the close of its members' arms, member DEAF having heard of no other's entry
   or arm: THEN is called with the world, that member and a fellow, and the world stops there."
  (flet ((key (i) (let ((w (make-world :name name :bus (bus:make-mock-bus)))) (nd:node-pubkey (w-node w (gen-priv w i))))))
    (setf *deaf* (key deaf) *hears* (key 0)))
  (catch 'stop
    (acquired-world name :before-confiscation
      (lambda (w ms)
        (setf *deaf* nil *hears* nil)
        (let* ((m (nth (1- deaf) ms)) (o (find m ms :test-not #'eq)))
          (funcall then w m o)
          (throw 'stop nil))))))

(defun armers (n w) (length (nd::armers-of n (w-id w))))
(defun lottery-size (n w)
  (let ((e (first (gethash (w-id w) (nd::node-signed-confiscations n))))) (and e (length (lot:lottery-participants (cdr e))))))
(defun alone-tier (w) "Past expiry + 720 one signature of three is enough: no voter is asked."
  (setf *height* (+ (w-expiry w) 760)))
(defun said (n text) (count-if (lambda (l) (search text l)) (nd::node-log n)))

(defun hand-armed (w m o ahead)
  "The third member's entry and arm, signed again AHEAD blocks above the chain, take the place of those the
   relay holds; M, which had heard neither, reads them.  The member's key."
  (let* ((id (w-id w)) (c (find-if-not (lambda (n) (or (eq n m) (eq n o))) (rest (w-nodes w)))) (k (nd::node-priv c))
         (fork (nd:find-fork o id (nd:node-pubkey c))) (arm (nd::record-latest fork :dispute-armed)) (enter (nd::record-latest fork :dispute-enter))
         (prev (up:update-prev-hash enter)) (at (+ *height* ahead)))
    (setf (bus:mock-bus-events (w-bus w))
          (remove-if (lambda (e) (let ((u (ignore-errors (w:event->update e))))
                                   (and u (equalp (up:update-operator-id u) (nd:node-pubkey c)) (member (ignore-errors (op:update-type u)) '(:dispute-enter :dispute-armed)))))
                     (bus:mock-bus-events (w-bus w))))
    (dolist (u (list enter arm))
      (let ((op (copy-list (op:update-op u))))
        ;; an arm of its own, or the first would stand in for it
        (when (eq u arm) (setf (getf op :commitment-hash) (subseq (u:sha256 (hx "c0")) 0 20)))
        (let ((v (up:make-signed-update :operator-id (nd:node-pubkey c) :ledger-id (u:hex->bytes id) :seq (up:update-seq u) :prev-hash prev
                                        :block-height at :block-hash (w-block at) :message (op:encode-operation op))))
          (up:sign-operator v k)
          (setf prev (up:chain-hash v))
          (bus:bus-publish (w-bus w) (w:update-event (nd::node-keypair c) v)))))
    (nd:read-dispute m id)
    (nd:node-pubkey c)))

