;;;; inspect/relay-withdrawal-test.lisp — what is on a ledger's record is not its publisher's to take back.
;;;;
;;;; Beacon, under the devnet relay, honours NIP-09 deletions by an event's author and NIP-40 expiration.  So an
;;;; operator could delete one of its own updates after its members cosigned it, and a member its own DisputeEnter
;;;; after others relied on it; a reader with no replica (a judge) then reads a hole.  devnet/beacon-relay.lisp now
;;;; takes no deletion at all, and no event of a kind in *PERMANENT-KINDS* that expires.
;;;; Here, against the relay on a loopback port: the operator deletes its update at 3, a member deletes its
;;;; DisputeEnter, and a copy of the update at 4 that would expire is refused; both stay, and a judge reads whole.
;;;; RELAY_WITHDRAWAL_RULE=0 in the environment runs the relay without the rule (the gate then fails: the relay as
;;;; it runs today).
(in-package #:cl-deposits.test)

(defvar *withdrawal-root* (asdf:system-source-directory "cl-deposits"))

(defun withdrawal-port ()
  (let ((s (usocket:socket-listen "127.0.0.1" 0))) (unwind-protect (usocket:get-local-port s) (usocket:socket-close s))))

(defun withdrawal-relay (dir port &optional (rule (or (uiop:getenv "RELAY_WITHDRAWAL_RULE") "1")))
  (let ((p (uiop:launch-program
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

(with-gate ("relay: an update, and a member's DisputeEnter, are not withdrawn by their publisher")
  (let* ((dir (format nil "~a/cl-deposits-withdrawal-~a/" (string-right-trim "/" (or (uiop:getenv "TMPDIR") "/tmp")) (scratch-id)))
         (port (withdrawal-port))
         (relay (progn (ensure-directories-exist dir)
                       (with-open-file (o (format nil "~afaults.json" dir) :direction :output :if-exists :supersede) (write-string "[]" o))
                       (withdrawal-relay dir port)))
         (url (format nil "ws://127.0.0.1:~a" port)) (buses '()))
    (unwind-protect
         (flet ((bus () (let ((b (cl-deposits.nostr-bus:make-nostr-bus (list url) :timeout 5)))
                          (push b buses) (cl-deposits.nostr-bus:wait-for-bus b) b))
                (unix () (- (get-universal-time) 2208988800)))
           (let* ((maker (nd:make-node :priv (tk 515151) :bus (bus:make-mock-bus) :height-fn (constantly 1000)))
                  (rec (nd:open-ledger maker :reserves-id "genesis:withdrawal")) (id (nd:record-id-hex rec)))
             (dotimes (i 5)
               (nd:append-operation maker rec (list :type :quorum-join :operator-id (nd:node-pubkey maker)
                                                    :ledger-id (format nil "~64,'0x" (+ 77 i)) :membership-expires (+ 1100 i))))
             (let* ((us (reverse (nd:record-history rec))) (all (length us)) (pub (bus))
                    (opkp (nd::node-keypair maker)) (member-key (w:even-y-privkey (tk 525252)))
                    (memberkp (w:nostr-keypair member-key))
                    (last (car (last us)))
                    (enter (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey member-key) :ledger-id (up:update-ledger-id last)
                                                           :seq (1+ (up:update-seq last)) :prev-hash (up:chain-hash last) :block-height 1000
                                                           :block-hash (u:sha256 (hx "01"))
                                                           :message (op:encode-operation (list :type :dispute-enter :last-valid-sequence (up:update-seq last)
                                                                                               :reason "quorum_expired")))))
                             (up:sign-operator u member-key) u))
                    (events (mapcar (lambda (u) (w:update-event opkp u)) us))
                    (entry (w:update-event memberkp enter))
                    ;; and a copy of the update at 4 that would expire in 4 s
                    (expiring (let ((e (nth 4 events)))
                                (cl-nostr.event:build-event opkp w:+kind-update+ (cl-nostr.event:event-content e)
                                                            :tags (append (cl-nostr.event:event-tags e)
                                                                          (list (list "expiration" (princ-to-string (+ (unix) 4)))))))))
               (dolist (e events) (bus:bus-publish pub e))
               (bus:bus-publish pub entry)
               (bus:bus-publish pub expiring)
               (sleep 2)
               ;; the operator deletes its update at 3; the member deletes its entry
               (bus:bus-publish pub (cl-nostr.event:build-event opkp 5 "" :tags (list (list "e" (cl-nostr.event:event-id (nth 3 events))) (list "k" "9100"))))
               (bus:bus-publish pub (cl-nostr.event:build-event memberkp 5 "" :tags (list (list "e" (cl-nostr.event:event-id entry)) (list "k" "9100"))))
               (sleep 6)
               (let* ((reader (bus))
                      (held (bus:bus-fetch reader (cl-nostr.filter:make-filter :kinds (list w:+kind-update+) :tags (list (cons "d" (list (subseq id 0 16)))))))
                      (seqs (sort (mapcar (lambda (e) (up:update-seq (w:event->update e))) held) #'<))
                      (text (uiop:read-file-string (format nil "~arelay.log" dir))))
                 (format t "~&WITHDRAWAL rule ~a: the relay holds ~a~%" (or (uiop:getenv "RELAY_WITHDRAWAL_RULE") "1") seqs)
                 (check "the operator's update it deleted is there" (member 3 seqs))
                 (check "the member's DisputeEnter it deleted is there" (member all seqs))
                 (check "the deletion is refused, and logged" (search "this relay takes no deletion" text))
                 (check "an update that expires is refused, and logged" (search "a kind 9100 event does not expire here" text))
                 (let* ((judge (nd:make-node :priv (tk 616161) :bus reader :height-fn (constantly 1000)))
                        (chain (nd::relay-chain judge id)))
                   (format t "~&WITHDRAWAL rule ~a: a judge with no replica reads ~a of ~a~%"
                           (or (uiop:getenv "RELAY_WITHDRAWAL_RULE") "1") (length chain) all)
                   (check-equal "a judge with no replica reads the operator's chain whole" (length chain) all)
                   (nd:stop-node judge))))))
      (dolist (b buses) (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus b)))
      (ignore-errors (uiop:terminate-process relay :urgent t) (uiop:wait-process relay))
      (uiop:delete-directory-tree (pathname dir) :validate t :if-does-not-exist :ignore))))

;;; A deletion beacon took is for good: beacon keeps the deleted id against its author (DELETED-IDS), so the
;;; operator sending the same event again is refused, and the rule, installed later, does not lift that.  What puts
;;; the update back is an event of it by someone else (a member's fill, a re-send).
(with-gate ("relay: a deletion taken before the rule stays; another's event of the update puts it back")
  (let* ((dir (format nil "~a/cl-deposits-withdrawal-~a/" (string-right-trim "/" (or (uiop:getenv "TMPDIR") "/tmp")) (scratch-id)))
         (port (withdrawal-port)) (url (format nil "ws://127.0.0.1:~a" port)) (buses '()) (relay nil))
    (ensure-directories-exist dir)
    (with-open-file (o (format nil "~afaults.json" dir) :direction :output :if-exists :supersede) (write-string "[]" o))
    (unwind-protect
         (flet ((bus () (let ((b (cl-deposits.nostr-bus:make-nostr-bus (list url) :timeout 5)))
                          (push b buses) (cl-deposits.nostr-bus:wait-for-bus b) b))
                (close-all () (dolist (b buses) (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus b))) (setf buses '())))
           (let* ((maker (nd:make-node :priv (tk 515152) :bus (bus:make-mock-bus) :height-fn (constantly 1000)))
                  (rec (nd:open-ledger maker :reserves-id "genesis:tombstone")) (id (nd:record-id-hex rec)))
             (dotimes (i 5)
               (nd:append-operation maker rec (list :type :quorum-join :operator-id (nd:node-pubkey maker)
                                                    :ledger-id (format nil "~64,'0x" (+ 88 i)) :membership-expires (+ 1100 i))))
             (let* ((us (reverse (nd:record-history rec))) (opkp (nd::node-keypair maker))
                    (events (mapcar (lambda (u) (w:update-event opkp u)) us))
                    (held (lambda ()
                            (sort (mapcar (lambda (e) (up:update-seq (w:event->update e)))
                                          (bus:bus-fetch (bus) (cl-nostr.filter:make-filter :kinds (list w:+kind-update+)
                                                                                             :tags (list (cons "d" (list (subseq id 0 16)))))))
                                  #'<))))
               ;; the relay as on merge9: the deletion is taken
               (setf relay (withdrawal-relay dir port "0"))
               (let ((pub (bus)))
                 (dolist (e events) (bus:bus-publish pub e))
                 (sleep 1)
                 (bus:bus-publish pub (cl-nostr.event:build-event opkp 5 "" :tags (list (list "e" (cl-nostr.event:event-id (nth 3 events))))))
                 (sleep 2)
                 (bus:bus-publish pub (nth 3 events))
                 (sleep 2))
               (let ((seqs (funcall held)))
                 (format t "~&TOMBSTONE without the rule, deleted and sent again: ~a~%" seqs)
                 (check "without the rule, the operator's update at 3 is deleted, and its own sending again is refused" (not (member 3 seqs))))
               ;; the rule installed on the same store: the old deletion stands
               (close-all) (uiop:terminate-process relay :urgent t) (uiop:wait-process relay)
               (setf relay (withdrawal-relay dir port "1"))
               (let ((pub (bus))) (bus:bus-publish pub (nth 3 events)) (sleep 2))
               (let ((seqs (funcall held)))
                 (format t "~&TOMBSTONE with the rule installed after: ~a~%" seqs)
                 (check "the rule installed after does not lift the old deletion" (not (member 3 seqs))))
               ;; a member's event of the update (its fill) puts it back, and a judge reads whole
               ;; (with the copy rule: the operator's refused re-send just above is remembered as this update's first
               ;;  event for 10 s, until the store is asked, and a copy by another is refused meanwhile; a publisher
               ;;  sends it again later.  This gate failed on c34f695 for coming 2 s after.)
               (sleep 11)
               (let* ((member (w:nostr-keypair (tk 535353))) (pub (bus)))
                 (bus:bus-publish pub (w:update-event member (nth 3 us)))
                 (sleep 2)
                 (let* ((judge (nd:make-node :priv (tk 616162) :bus (bus) :height-fn (constantly 1000)))
                        (chain (nd::relay-chain judge id)))
                   (check-equal "another's event of it puts it back: a judge reads whole" (length chain) (length us))
                   (nd:stop-node judge))))))
      (dolist (b buses) (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus b)))
      (when relay (ignore-errors (uiop:terminate-process relay :urgent t) (uiop:wait-process relay)))
      (uiop:delete-directory-tree (pathname dir) :validate t :if-does-not-exist :ignore))))

