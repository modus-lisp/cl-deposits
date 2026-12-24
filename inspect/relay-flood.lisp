;;;; inspect/relay-flood.lisp: the copy flood of deposits-rust flood_of_one_signers_copies (and of the cl experiment that
;;;; came with it) over a socket, against the devnet relay of RELAY_TREE with the copy rule on or off (RELAY_COPY_RULE
;;;; 1/0).  Not a gate: 100,000 events take minutes.  Load after inspect/harness.lisp in a tree with updates-for-judge
;;;; and inspect/vectors/judge_read_publishers.json (embed-limits).  FLOOD_N copies, the relay answering FLOOD_PAGE.
;;;; 2026-12-23, 100,000 at 500: the rule on, the judge whole in 14 requests, 3.5 s; off, 339 requests, 26.7 s.
(in-package #:cl-deposits.test)

(defun fr-port () (let ((s (usocket:socket-listen "127.0.0.1" 0))) (unwind-protect (usocket:get-local-port s) (usocket:socket-close s))))

(defun fr-relay (dir port page rule)
  (let ((p (uiop:launch-program
            (list "env" "-u" "CL_SOURCE_REGISTRY" (format nil "RELAY_PORT=~a" port) (format nil "BEACON_DIR=~adata/" dir)
                  (format nil "RELAY_FAULTS=~afaults.json" dir) (format nil "RELAY_PAGE=~a" page) (format nil "RELAY_COPY_RULE=~a" rule)
                  "RELAY_STATS_EVERY=2" "RELAY_REFUSALS_PER_MINUTE=60"
                  "sbcl" "--dynamic-space-size" "8GB" "--noinform" "--non-interactive"
                  "--load" (format nil "~a/devnet/beacon-relay.lisp" (uiop:getenv "RELAY_TREE")) "--end-toplevel-options")
            :output (format nil "~arelay.log" dir) :if-output-exists :supersede :error-output :output)))
    (loop repeat 1200 until (search "listening" (or (ignore-errors (uiop:read-file-string (format nil "~arelay.log" dir))) "")) do (sleep 0.5))
    p))

(defun fr-reqs (dir)
  (let* ((text (uiop:read-file-string (format nil "~arelay.log" dir))) (at (search "\"reqs\":" text :from-end t)))
    (and at (parse-integer text :start (+ at 7) :junk-allowed t))))

(let* ((n (parse-integer (uiop:getenv "FLOOD_N"))) (page (parse-integer (uiop:getenv "FLOOD_PAGE")))
       (rule (uiop:getenv "RELAY_COPY_RULE"))
       (dir (format nil "~a/flood-relay-~a/" (uiop:getenv "TMPDIR") (scratch-id))) (port (fr-port))
       (relay (progn (ensure-directories-exist dir)
                     (with-open-file (o (format nil "~afaults.json" dir) :direction :output :if-exists :supersede) (write-string "[]" o))
                     (fr-relay dir port page rule)))
       (url (format nil "ws://127.0.0.1:~a" port))
       (v (json-simple:parse (uiop:read-file-string (asdf:system-relative-pathname "cl-deposits" "inspect/vectors/judge_read_publishers.json"))))
       (events (map 'list (lambda (e) (cl-nostr.event:json->event e)) (gethash "events" v)))
       (author (u:hex->bytes (gethash "author" (gethash "expect" v))))
       (stranger (w:nostr-keypair (tk 919191919191)))
       (ups (loop for e in events for u = (and (= (cl-nostr.event:event-kind e) 9100) (ignore-errors (w:event->update e))) when u collect (cons e u)))
       (id (u:bytes->hex (up:update-ledger-id (cdr (first ups)))))
       (other (remove-if-not (lambda (p) (string= "02c1e295" (subseq (u:bytes->hex (up:update-operator-id (cdr p))) 0 8))) ups))
       (top (reduce #'max events :key #'cl-nostr.event:event-created-at))
       (bus (cl-deposits.nostr-bus:make-nostr-bus (list url) :timeout 10))
       (t0 (get-internal-real-time)))
  (cl-deposits.nostr-bus:wait-for-bus bus)
  (dolist (e events) (bus:bus-publish bus e))
  (sleep 2)
  (dotimes (i n)
    (let ((e (car (nth (mod i (length other)) other))))
      (bus:bus-publish bus (cl-nostr.event:build-event stranger 9100 (cl-nostr.event:event-content e)
                                                       :tags (append (cl-nostr.event:event-tags e) (list (list "r" (princ-to-string i))))
                                                       :created-at (+ top 60 i)))))
  (format t "~&FLOOD published ~a in ~,1fs~%" n (/ (- (get-internal-real-time) t0) internal-time-units-per-second)) (finish-output)
  (sleep 20)
  (let* ((reader (cl-deposits.nostr-bus:make-nostr-bus (list url) :timeout 10))
         (node (progn (cl-deposits.nostr-bus:wait-for-bus reader)
                      (nd:make-node :priv (tk 434344) :bus reader :network "regtest" :height-fn (lambda () 1000000))))
         (before (fr-reqs dir)) (start (get-internal-real-time)))
    (multiple-value-bind (us whole calls)
        (loop for calls from 1 to 5
              do (let* ((nd::*cut-read* nil) (us (nd::updates-for-judge node id)))
                   (when (or (not nd::*cut-read*) (= calls 5)) (return (values us (not nd::*cut-read*) calls)))))
      (sleep 3)
      (format t "~&FLOOD n ~a page ~a rule ~a: whole ~a calls ~a requests ~a author ~a in ~,1fs~%"
              n page rule whole calls (and before (fr-reqs dir) (- (fr-reqs dir) before))
              (sort (remove-duplicates (loop for u in us when (equalp (up:update-operator-id u) author) collect (up:update-seq u))) #'<)
              (/ (- (get-internal-real-time) start) internal-time-units-per-second))
      (finish-output))
    (nd:stop-node node))
  (uiop:terminate-process relay :urgent t))
