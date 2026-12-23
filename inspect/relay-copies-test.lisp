;;;; inspect/relay-copies-test.lisp — the devnet relay keeps one event of each update, and a few re-sends.
;;;;
;;;; A stranger can publish copies of anyone's updates, each a new event, and every reader that pages through the
;;;; ledger pages through all of them (deposits-rust judge_read_tests flood_of_one_signers_copies: 100,000 copies
;;;; of one signer's updates held a judge at "no verdict").  devnet/beacon-relay.lisp now refuses a copy of an update
;;;; it holds (by ledger, number, x-only signer and chain hash), but for RELAY_COPIES_RESENT re-sends labelled so
;;;; from other publishers, and logs each refusal.  Here, against that relay on a loopback port:
;;;;  - a stranger's copy arrives before the update itself: it is what the relay keeps, and a judge reads the
;;;;    ledger whole all the same;
;;;;  - a flood of copies, plain and re-sent, from one stranger and from several: what the relay holds of each
;;;;    update is at most 1 + RELAY_COPIES_RESENT events, every refusal is logged or counted, and a judge with no
;;;;    replica reads the ledger whole, in a handful of requests.
;;;; Fails without the copy rule (the flood is stored).
(in-package #:cl-deposits.test)

(defvar *copies-root* (asdf:system-source-directory "cl-deposits"))
(load (merge-pathnames "devnet/update-key.lisp" *copies-root*))

(defun copies-free-port ()
  (let ((s (usocket:socket-listen "127.0.0.1" 0))) (unwind-protect (usocket:get-local-port s) (usocket:socket-close s))))

(defun beacon-up (dir port)
  "The devnet relay, as devnet/_common.sh starts it, on PORT with its store in DIR."
  (let ((p (uiop:launch-program
            (list "env" "-u" "CL_SOURCE_REGISTRY" (format nil "RELAY_PORT=~a" port) (format nil "BEACON_DIR=~adata/" dir)
                  (format nil "RELAY_FAULTS=~afaults.json" dir) "RELAY_COPIES_RESENT=3" "RELAY_REFUSALS_PER_MINUTE=100000"
                  "RELAY_STATS_EVERY=1"
                  "sbcl" "--dynamic-space-size" "4GB" "--noinform" "--non-interactive"
                  "--load" (namestring (merge-pathnames "devnet/beacon-relay.lisp" *copies-root*)) "--end-toplevel-options")
            :output (format nil "~arelay.log" dir) :if-output-exists :supersede :error-output :output)))
    (unless (loop repeat 1200 thereis (search "listening" (ignore-errors (uiop:read-file-string (format nil "~arelay.log" dir))))
                  do (sleep 0.5))
      (error "the relay did not come up: ~arelay.log" dir))
    p))

(defun relay-said (dir)
  (let ((text (uiop:read-file-string (format nil "~arelay.log" dir))))
    (values (let ((ids (make-hash-table :test #'equal)))   ; (a bus sends again what was refused: each event once)
              (loop for at = (search "relay: refused " text) then (search "relay: refused " text :start2 (1+ at))
                    while at do (setf (gethash (subseq text (+ at 15) (+ at 79)) ids) t))
              (hash-table-count ids))
            (loop for line in (uiop:split-string text :separator '(#\Newline))
                  for at = (search " more refused, not logged" line)
                  sum (or (and at (ignore-errors (parse-integer line :start (1+ (position #\Space line :end at :from-end t)) :end at))) 0))
            ;; the last stats line's reqs
            (let ((at (search "\"reqs\":" text :from-end t)))
              (and at (parse-integer text :start (+ at 7) :junk-allowed t))))))

(defun count-matches (needle text)
  (loop with n = 0 for at = (search needle text) then (search needle text :start2 (1+ at)) while at do (incf n) finally (return n)))

(with-gate ("relay: a copy of an update it holds is refused, a few re-sends kept, and a judge reads whole")
  (let* ((dir (format nil "/tmp/cl-deposits-copies-~a/" (scratch-id))) (port (copies-free-port))
         (relay (progn (ensure-directories-exist dir)
                       (with-open-file (o (format nil "~afaults.json" dir) :direction :output :if-exists :supersede) (write-string "[]" o))
                       (beacon-up dir port)))
         (url (format nil "ws://127.0.0.1:~a" port)) (buses '()))
    (unwind-protect
         (flet ((bus () (let ((b (cl-deposits.nostr-bus:make-nostr-bus (list url) :timeout 5)))
                          (push b buses) (cl-deposits.nostr-bus:wait-for-bus b) b)))
           ;; a ledger of a few updates, made on a node of its own
           (let* ((maker (nd:make-node :priv (tk 515151) :bus (bus:make-mock-bus) :height-fn (constantly 1000)))
                  (rec (nd:open-ledger maker :reserves-id "genesis:copies")) (id (nd:record-id-hex rec)))
             (dotimes (i 6)
               (nd:append-operation maker rec (list :type :quorum-join :operator-id (nd:node-pubkey maker)
                                                    :ledger-id (format nil "~64,'0x" (+ 77 i)) :membership-expires (+ 1100 i))))
             (check "the relay's reading of an update is cl-deposits' (ledger, number, key, chain hash)"
                    (every (lambda (u) (equalp (multiple-value-list (devnet-update-key:update-key-of (up:encode-update u)))
                                               (list (up:update-ledger-id u) (up:update-seq u) (up:update-operator-id u) (up:chain-hash u))))
                           (nd:record-history rec)))
             (let* ((us (reverse (nd:record-history rec))) (all (length us))
                    (pub (bus)) (stranger (w:nostr-keypair (tk 919191919191)))
                    (others (loop for i from 1 to 5 collect (w:nostr-keypair (tk (+ 929292 i)))))
                    (copy (lambda (kp u i &key resent)
                            (let ((e (w:update-event kp u)))
                              (cl-nostr.event:build-event kp w:+kind-update+ (cl-nostr.event:event-content e)
                                                          ;; re-sent: t is r and the number (DEP-03)
                                                          :tags (append (mapcar (lambda (tg) (if (and resent (equal (first tg) "t"))
                                                                                                  (list "t" (concatenate 'string "r" (second tg)))
                                                                                                  tg))
                                                                                (cl-nostr.event:event-tags e))
                                                                        (list (list "x" (princ-to-string i))))
                                                          :created-at (+ (cl-nostr.event:event-created-at e) (mod i 50))))))
                    (sent 0) (first-id nil))
               ;; the stranger's copy of the update at 2 comes first
               (let ((first (funcall copy stranger (nth 2 us) 0 :resent nil)))
                 (bus:bus-publish pub first) (incf sent)
                 (setf first-id (cl-nostr.event:event-id first)))
               ;; and of the update at 3, one that expires in 4 seconds (NIP-40)
               (let ((e (w:update-event stranger (nth 3 us))))
                 (bus:bus-publish pub (cl-nostr.event:build-event stranger w:+kind-update+ (cl-nostr.event:event-content e)
                                                                  :tags (append (cl-nostr.event:event-tags e)
                                                                                (list (list "expiration" (princ-to-string (+ (- (get-universal-time) 2208988800) 4))))))))
               (incf sent)
               (sleep 1)
               (dolist (u us) (bus:bus-publish pub (w:update-event (nd::node-keypair maker) u)) (incf sent))
               ;; the flood: the stranger's plain copies, and re-sends from five publishers, twice each
               (loop for i from 1 to 2000 for u = (nth (1+ (mod i (1- all))) us)
                     do (bus:bus-publish pub (funcall copy stranger u i :resent nil)) (incf sent))
               (loop for kp in others
                     do (dotimes (k 2) (dolist (u (rest us)) (bus:bus-publish pub (funcall copy kp u (+ 5000 k) :resent t)) (incf sent))))
               ;; the stranger then withdraws its copy, the only one the relay kept of the update at 2 (NIP-09)
               (bus:bus-publish pub (cl-nostr.event:build-event stranger 5 "" :tags (list (list "e" first-id)))) (incf sent)
               (sleep 5)
               (let ((text (uiop:read-file-string (format nil "~arelay.log" dir))))
                 (check "the withdrawal is refused" (search "this relay takes no deletion" text))
                 (check "and the update that would expire" (search "a kind 9100 event does not expire here" text)))
               (let* ((reader (bus)) (held (make-hash-table)))
                 (dolist (e (bus:bus-fetch reader (cl-nostr.filter:make-filter :kinds (list w:+kind-update+) :tags (list (cons "d" (list (subseq id 0 16)))))))
                   (incf (gethash (up:update-seq (w:event->update e)) held 0)))
                 (check-equal "every update is there" (hash-table-count held) all)
                 (check (format nil "of each, at most 1 + 3 events (~a)" (loop for v being the hash-values of held maximize v))
                        (loop for v being the hash-values of held always (<= v 4)))
                 (check "re-sends are kept, three of them" (loop for s from 1 below all thereis (= (gethash s held 0) 4)))
                 ;; What the relay remembers of an update it trusts for 10 s; after that the store says.  Its look in
                 ;; the store found nothing at all (it parsed beacon's whole read buffer, and the error was
                 ;; swallowed), so 10 s after a copy was taken the next was taken as a first one: one more copy of
                 ;; any update every 10 s, from anyone (run 2026-12-23: 6 re-sends across the boundary, 2 held).
                 (sleep 12)
                 (let ((late (w:nostr-keypair (tk 939393939393))))
                   (loop for u in us for i from 0
                         do (bus:bus-publish pub (funcall copy late u (+ 9000 i) :resent nil)) (incf sent)
                            (bus:bus-publish pub (funcall copy stranger u (+ 9100 i) :resent nil)) (incf sent))
                   (sleep 4)
                   (let ((now (make-hash-table)))
                     (dolist (e (bus:bus-fetch (bus) (cl-nostr.filter:make-filter :kinds (list w:+kind-update+) :tags (list (cons "d" (list (subseq id 0 16)))))))
                       (incf (gethash (up:update-seq (w:event->update e)) now 0)))
                     (check-equal "copies sent 12 s later are refused: the store is asked, and answers"
                                  (loop for s below all collect (gethash s now 0)) (loop for s below all collect (gethash s held 0)))
                     (setf held now)))
                 (sleep 3)
                 (multiple-value-bind (logged unlogged reqs-before) (relay-said dir)
                   (let ((stored (loop for v being the hash-values of held sum v)))
                     (check-equal (format nil "each copy refused is logged or counted (~a events logged, ~a refusals counted)" logged unlogged)
                                  (+ logged unlogged) (- sent stored)))
                   ;; a judge with no replica reads the ledger whole, in a handful of requests
                   (let* ((judge (nd:make-node :priv (tk 616161) :bus reader :height-fn (constantly 1000)))
                          (chain (nd::relay-chain judge id)))
                     (check-equal "a judge with no replica reads it whole" (length chain) all)
                     (check "the stranger's copy first is the update all the same"
                            (equalp (up:encode-update (nth 2 chain)) (up:encode-update (nth 2 us))))
                     (sleep 2)
                     (let ((reqs (nth-value 2 (relay-said dir))))
                       (check (format nil "in a handful of requests (~a)" (and reqs reqs-before (- reqs reqs-before)))
                              (and reqs reqs-before (<= (- reqs reqs-before) 10))))
                     (nd:stop-node judge)))))))
      (dolist (b buses) (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus b)))
      (ignore-errors (uiop:terminate-process relay :urgent t) (uiop:wait-process relay))
      (uiop:delete-directory-tree (pathname dir) :validate t :if-does-not-exist :ignore))))
