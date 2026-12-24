;;;; inspect/relay-deletion-test.lisp — no deletion takes an update off the devnet relay, however it is sent.
;;;;
;;;; The reviewer's attacks (2026-12-23, /mnt/lisp/wt/scratch-review/wal/rperm*.lisp) on cl 8a03482, whose rule
;;;; refused only a deletion naming an event the store already held: beacon keeps a deleted id against its author,
;;;; held or not, and applies a deletion in its writer after the policy has passed both events.  On 8a03482 the
;;;; relay held 0 1 2 4 5 of 0..5 (a deletion first) and 16 of 41 (forty updates each raced by its deletion).
;;;; Its own process: a third relay started from one gate file's process hung in launch-program (not understood:
;;;; a fork beside the buses' threads), so the attacks are not in relay-withdrawal-test.lisp.
(in-package #:cl-deposits.test)

(defvar *withdrawal-root* (asdf:system-source-directory "cl-deposits"))

(defun withdrawal-port ()
  (let ((s (usocket:socket-listen "127.0.0.1" 0))) (unwind-protect (usocket:get-local-port s) (usocket:socket-close s))))

(defun withdrawal-relay (dir port &optional (rule (or (uiop:getenv "RELAY_WITHDRAWAL_RULE") "1")))
  (let ((p (u:launch-program-guarded
            (list "env" "-u" "CL_SOURCE_REGISTRY" (format nil "RELAY_PORT=~a" port) (format nil "BEACON_DIR=~adata/" dir)
                  (format nil "RELAY_FAULTS=~afaults.json" dir) "RELAY_REFUSALS_PER_MINUTE=100000" "RELAY_STATS_EVERY=1"
                  (format nil "RELAY_WITHDRAWAL_RULE=~a" rule)
                  "sbcl" "--dynamic-space-size" "4GB" "--noinform" "--non-interactive"
                  "--load" (namestring (merge-pathnames "devnet/beacon-relay.lisp" *withdrawal-root*)) "--end-toplevel-options")
            :output (format nil "~arelay.log" dir) :if-output-exists :supersede :error-output :output)))
    (unless (loop repeat 1200 thereis (search "listening" (or (ignore-errors (uiop:read-file-string (format nil "~arelay.log" dir))) ""))
                  do (sleep 0.5))
      (error "the relay did not come up: ~arelay.log" dir))
    p))

;;; The reviewer's attacks on a rule that checked what the store held (cl 8a03482, 2026-12-23): beacon keeps a
;;; deleted id against its author held or not, and applies a deletion after the policy passed both events.  A
;;; deletion first; the event and its deletion back to back on one connection, both orders; on two connections; an
;;; "a" tag; an upper-case id; a deletion first and the operator's own event from another connection; forty
;;; updates each raced by its deletion from another connection; and a fault rule that matches kind 5 (it skipped
;;; the check before).  Every update stays.
(with-gate ("relay: no deletion takes an update off, sent first, at once, or past a fault rule")
  (let* ((dir (format nil "~a/cl-deposits-withdrawal-~a/" (string-right-trim "/" (or (uiop:getenv "TMPDIR") "/tmp")) (scratch-id)))
         (port (withdrawal-port)) (url (format nil "ws://127.0.0.1:~a" port)) (buses '()) (relay nil))
    (ensure-directories-exist dir)
    (with-open-file (o (format nil "~afaults.json" dir) :direction :output :if-exists :supersede)
      (write-string "[{\"src\":\"test\",\"kind\":5,\"delay\":0.05}]" o))
    (unwind-protect
         (flet ((bus () (let ((b (cl-deposits.nostr-bus:make-nostr-bus (list url) :timeout 5)))
                          (push b buses) (cl-deposits.nostr-bus:wait-for-bus b) b)))
           (setf relay (withdrawal-relay dir port))
           (let ((case-no 0))
             (dolist (attack '(:pre-delete :same-batch :same-batch-reverse :two-connections :a-tag :upper-e :pre-delete-other-sender :threads))
               (incf case-no)
               (let* ((maker (nd:make-node :priv (tk (+ 737300 case-no)) :bus (bus:make-mock-bus) :height-fn (constantly 1000)))
                      (rec (nd:open-ledger maker :reserves-id (format nil "genesis:attack~a" case-no))) (id (nd:record-id-hex rec))
                      (n (if (eq attack :threads) 40 5)))
                 (dotimes (i n)
                   (nd:append-operation maker rec (list :type :quorum-join :operator-id (nd:node-pubkey maker)
                                                        :ledger-id (format nil "~64,'0x" (+ 300 i)) :membership-expires (+ 1100 i))))
                 (let* ((us (reverse (nd:record-history rec))) (opkp (nd::node-keypair maker))
                        (events (mapcar (lambda (u) (w:update-event opkp u)) us))
                        (target (nth 3 events)) (tid (cl-nostr.event:event-id target))
                        (del (lambda (tags) (cl-nostr.event:build-event opkp 5 "" :tags tags)))
                        (pub (bus)))
                   (ecase attack
                     (:pre-delete
                      (bus:bus-publish pub (funcall del (list (list "e" tid)))) (sleep 2)
                      (dolist (e events) (bus:bus-publish pub e)))
                     (:same-batch
                      (dolist (e (subseq events 0 3)) (bus:bus-publish pub e)) (sleep 1)
                      (bus:bus-publish pub target) (bus:bus-publish pub (funcall del (list (list "e" tid))))
                      (dolist (e (subseq events 4)) (bus:bus-publish pub e)))
                     (:same-batch-reverse
                      (dolist (e (subseq events 0 3)) (bus:bus-publish pub e)) (sleep 1)
                      (bus:bus-publish pub (funcall del (list (list "e" tid)))) (bus:bus-publish pub target)
                      (dolist (e (subseq events 4)) (bus:bus-publish pub e)))
                     (:two-connections
                      (dolist (e (subseq events 0 3)) (bus:bus-publish pub e)) (sleep 1)
                      (let ((pub2 (bus))) (bus:bus-publish pub target) (bus:bus-publish pub2 (funcall del (list (list "e" tid)))))
                      (dolist (e (subseq events 4)) (bus:bus-publish pub e)))
                     (:a-tag
                      (dolist (e events) (bus:bus-publish pub e)) (sleep 1)
                      (bus:bus-publish pub (funcall del (list (list "a" (format nil "9100:~a:~a" (u:bytes->hex (cl-nostr.event:event-pubkey target)) (subseq id 0 16)))))))
                     (:upper-e
                      (dolist (e events) (bus:bus-publish pub e)) (sleep 1)
                      (bus:bus-publish pub (funcall del (list (list "e" (string-upcase tid))))))
                     (:pre-delete-other-sender
                      (bus:bus-publish pub (funcall del (list (list "e" tid)))) (sleep 1)
                      (let ((pub2 (bus))) (dolist (e events) (bus:bus-publish pub2 e))))
                     (:threads
                      (let ((b2 (bus)))
                        (bus:bus-publish pub (first events)) (sleep 1)
                        (loop for e in (rest events) for k from 1 do
                          (let* ((d (funcall del (list (list "e" (cl-nostr.event:event-id e)))))
                                 (go nil) (m (bt:make-lock)) (cv (bt:make-condition-variable))
                                 (th (list (bt:make-thread (lambda () (bt:with-lock-held (m) (loop until go do (bt:condition-wait cv m)))
                                                             (bus:bus-publish pub e)))
                                           (bt:make-thread (lambda () (bt:with-lock-held (m) (loop until go do (bt:condition-wait cv m)))
                                                             (sleep (/ (mod k 8) 4000.0))
                                                             (bus:bus-publish b2 d))))))
                            (sleep 0.05)
                            (bt:with-lock-held (m) (setf go t) (bt:condition-notify cv) (bt:condition-notify cv))
                            (mapc #'bt:join-thread th)
                            (sleep 0.1))))))
                   (sleep 3)
                   (let ((seqs (sort (mapcar (lambda (e) (up:update-seq (w:event->update e)))
                                             (bus:bus-fetch (bus) (cl-nostr.filter:make-filter :kinds (list w:+kind-update+)
                                                                                                :tags (list (cons "d" (list (subseq id 0 16)))))))
                                     #'<)))
                     (check-equal (format nil "~(~a~): every update stays (~a of ~a)" attack (length seqs) (length us))
                                  (remove-duplicates seqs) (loop for i below (length us) collect i)))))))
           (let ((text (uiop:read-file-string (format nil "~arelay.log" dir))))
             (check "no deletion is taken: every one refused and logged, past the fault rule on kind 5"
                    (and (search "this relay takes no deletion" text) (not (search "has been deleted" text))))))
      (dolist (b buses) (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus b)))
      (when relay (ignore-errors (uiop:terminate-process relay :urgent t) (uiop:wait-process relay)))
      (uiop:delete-directory-tree (pathname dir) :validate t :if-does-not-exist :ignore))))
