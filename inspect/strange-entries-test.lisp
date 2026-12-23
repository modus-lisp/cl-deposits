;;;; inspect/strange-entries-test.lisp — anyone can sign a DisputeEnter that names an update nobody ever
;;;; signed, and an arm on it.  In deposits-rust one made every pass of a lottery read the whole ledger, and
;;;; on a long one lose its LedgerOpen (2026-12-17; its fork_point_read_tests).  Here the passes work from the
;;;; forks a node holds: from the close of the arms to the winner's claim no node reads more, or more often.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defun se-strangers (w n)
  "N strangers' entries on updates that do not exist, each with an arm: published, and handed to every node."
  (dotimes (i n)
    (let* ((key (w:even-y-privkey (tk (+ 424242424242424242 (* 7919 i))))) (seq (+ 100000 i)) (prev (u:sha256 (u:cat (hx "e1") (u:sha256 (hx (format nil "~8,'0x" i)))))))
      (dolist (o (list (list :type :dispute-enter :last-valid-sequence seq :reason "quorum_expired")
                       (list :type :dispute-armed :armed-block *height* :commitment-hash (make-array 20 :element-type '(unsigned-byte 8) :initial-element 1) :target-reserves "tb1pstranger")))
        (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey key) :ledger-id (hx (w-id w)) :seq (incf seq) :prev-hash prev
                                        :block-height *height* :block-hash (w-block *height*) :message (op:encode-operation o))))
          (up:sign-operator u key)
          (setf prev (up:chain-hash u))
          (let ((e (w:update-event (w:nostr-keypair key) u)))
            (bus:bus-publish (w-bus w) e)
            (dolist (m (w-nodes w)) (nd::handle-event m e))))))))

(defun se-run (name n)
  "(reads of everything under the tag, events a pass was given, seconds, the winner) from the arms' close to the claim."
  (let ((reads 0) (events 0) (from 0) (on nil) (entries 0))
    (sb-int:encapsulate 'nd::relay-read 'count
                        (lambda (f node id filter)
                          (let ((got (funcall f node id filter)))
                            (when on (incf events (length got)) (unless (assoc "n" (cl-nostr.filter::filter-tags filter) :test #'string=) (incf reads)))
                            got)))
    (unwind-protect
         (let ((w (acquired-world name :before-confiscation
                                  (lambda (w ms) (se-strangers w n)
                                    (setf entries (length (bus:bus-fetch (w-bus w) (cl-nostr.filter:make-filter :kinds (list w:+kind-update+) :tags '(("t" "54")))))
                                          from (get-internal-real-time) on t)
                                    ms))))
           (format t "~a strangers: ~a DisputeEnters on the relay; ~a whole reads, ~a events, ~,1f s~%" n entries reads events (/ (- (get-internal-real-time) from) internal-time-units-per-second 1.0))
           (list reads events entries (and (winner w) t)))
      (sb-int:unencapsulate 'nd::relay-read 'count))))

(with-gate ("strangers' entries on updates that do not exist cost a lottery nothing")
  (destructuring-bind (reads events entries won) (se-run "none" 0)
    (check "with none the dispute has its winner" won)
    (dolist (n '(1 1000))
      (destructuring-bind (reads* events* entries* won*) (se-run (format nil "some~a" n) n)
        (check-equal (format nil "~a: they are on the relay" n) (- entries* entries) n)
        (check (format nil "~a: there is a winner all the same" n) won*)
        (check (format nil "~a: the ledger is read whole no more often (~a, ~a)" n reads reads*) (<= reads* reads))
        (check (format nil "~a: and no more of it is read (~a events, ~a)" n events events*) (<= events* events))))))
