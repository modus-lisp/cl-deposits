;;;; inspect/relay-retraction-test.lisp — an advertisement is its author's to take back, and nothing else is.
;;;;
;;;; The devnet relay took no deletion at all (cl 4a475ac), on the word that neither program publishes one.
;;;; deposits-rust does: delete_ledger_advertisement (the advertise_retract admin request) sends a NIP-09 kind 5
;;;; with the advert's event ids as "e", its coordinate 39100:<key>:<ledger> as "a", and "k" 39100.  Refused, the
;;;; advert stayed served and a wallet still saw an operator that had withdrawn it (the reviewer, 2026-12-23).
;;;; Now a deletion is taken when nothing it names can be anything but an advertisement of its author's.  Here,
;;;; against the relay on a loopback port, deletions built as deposits-rust builds them:
;;;;  - the retraction is taken, and the advert is gone;
;;;;  - the same with one more "e" naming an update (kind 9100) is refused whole: the advert and the update stay;
;;;;  - another author's deletion of the advert changes nothing;
;;;;  - an "e" the relay does not hold, a "k" or an "a" of another kind, and a deletion that names nothing: refused.
(in-package #:cl-deposits.test)

(defvar *retraction-root* (asdf:system-source-directory "cl-deposits"))

(defun retraction-port ()
  (let ((s (usocket:socket-listen "127.0.0.1" 0))) (unwind-protect (usocket:get-local-port s) (usocket:socket-close s))))

(defun retraction-relay (dir port)
  (let ((p (u:launch-program-guarded
            (list "env" "-u" "CL_SOURCE_REGISTRY" (format nil "RELAY_PORT=~a" port) (format nil "BEACON_DIR=~adata/" dir)
                  (format nil "RELAY_FAULTS=~afaults.json" dir) "RELAY_REFUSALS_PER_MINUTE=100000" "RELAY_STATS_EVERY=1"
                  "sbcl" "--dynamic-space-size" "4GB" "--noinform" "--non-interactive"
                  "--load" (namestring (merge-pathnames "devnet/beacon-relay.lisp" *retraction-root*)) "--end-toplevel-options")
            :output (format nil "~arelay.log" dir) :if-output-exists :supersede :error-output :output)))
    (unless (loop repeat 1200 thereis (search "listening" (or (ignore-errors (uiop:read-file-string (format nil "~arelay.log" dir))) ""))
                  do (sleep 0.5))
      (error "the relay did not come up: ~arelay.log" dir))
    p))

(with-gate ("relay: an advertisement's retraction is taken; one that names anything else is refused whole")
  (let* ((dir (format nil "~a/cl-deposits-retraction-~a/" (string-right-trim "/" (or (uiop:getenv "TMPDIR") "/tmp")) (scratch-id)))
         (port (retraction-port)) (url (format nil "ws://127.0.0.1:~a" port)) (buses '()) (relay nil) (imported nil))
    (ensure-directories-exist dir)
    (with-open-file (o (format nil "~afaults.json" dir) :direction :output :if-exists :supersede) (write-string "[]" o))
    ;; An import first, into the store the relay then serves (the reviewer, 2026-12-23: at import the check had no
    ;; store to look in, signalled, and every retraction was dropped as "unparseable": a retracted advert came back).
    (let* ((kp (w:nostr-keypair (tk 969697))) (pk (cl-nostr.keys:public-hex kp))
           (adv (lambda (d) (cl-nostr.event:build-event kp 39100 "{}" :tags (list (list "d" d)))))
           (a (funcall adv "imported-a")) (b (funcall adv "imported-b"))
           (maker (nd:make-node :priv (tk 515162) :bus (bus:make-mock-bus) :height-fn (constantly 1000)))
           (u (w:update-event kp (first (nd:record-history (nd:open-ledger maker :reserves-id "genesis:imported")))))
           (del (lambda (ad d &rest extra)
                  (cl-nostr.event:build-event kp 5 "retracted" :tags (append (list (list "e" (cl-nostr.event:event-id ad))) extra
                                                                             (list (list "a" (format nil "39100:~a:~a" pk d)) (list "k" "39100"))))))
           (file (format nil "~aimport.jsonl" dir)))
      (with-open-file (o file :direction :output :if-exists :supersede)
        (dolist (line (list (cl-nostr.event:event->json (funcall del a "imported-a"))    ; before its advert: skipped
                            (cl-nostr.event:event->json a)
                            (cl-nostr.event:event->json (funcall del a "imported-a"))    ; taken: the advert goes
                            (cl-nostr.event:event->json u)
                            (cl-nostr.event:event->json b)
                            (cl-nostr.event:event->json (funcall del b "imported-b" (list "e" (cl-nostr.event:event-id u))))   ; names an update: skipped
                            "not an event"))
          (write-line line o)))
      (setf imported
            (list (uiop:run-program (list "env" "-u" "CL_SOURCE_REGISTRY" (format nil "BEACON_DIR=~adata/" dir)
                                          "sbcl" "--dynamic-space-size" "4GB" "--noinform" "--non-interactive"
                                          "--load" (namestring (merge-pathnames "devnet/beacon-relay.lisp" *retraction-root*))
                                          "--end-toplevel-options" "import" file)
                                    :output :string :error-output :output :ignore-error-status t)
                  pk (cl-nostr.event:event-id u))))
    (unwind-protect
         (flet ((bus () (let ((b (cl-deposits.nostr-bus:make-nostr-bus (list url) :timeout 5)))
                          (push b buses) (cl-deposits.nostr-bus:wait-for-bus b) b)))
           (setf relay (retraction-relay dir port))
           (destructuring-bind (said pk uid) imported
             (format t "~&RETRACTION import: ~a~%" (string-trim '(#\Newline) said))
             (check "the import says what it took, what it skipped and what it could not read"
                    (search "imported 4 events (1 unparseable, 2 deletions skipped)" said))
             (check-equal "imported: the advert retracted in the file is gone, the other stays"
                          (sort (mapcar (lambda (e) (cl-nostr.event:first-tag-value e "d"))
                                        (bus:bus-fetch (bus) (cl-nostr.filter:make-filter :kinds (list 39100) :authors (list pk))))
                                #'string<)
                          '("imported-b"))
             (check "imported: the update a skipped deletion named stays"
                    (find uid (bus:bus-fetch (bus) (cl-nostr.filter:make-filter :kinds (list w:+kind-update+) :authors (list pk)))
                          :key #'cl-nostr.event:event-id :test #'string=)))
           (let* ((maker (nd:make-node :priv (tk 515161) :bus (bus:make-mock-bus) :height-fn (constantly 1000)))
                  (rec (nd:open-ledger maker :reserves-id "genesis:retraction")) (id (nd:record-id-hex rec))
                  (opkp (nd::node-keypair maker)) (author (cl-nostr.keys:public-hex opkp))
                  (other (w:nostr-keypair (tk 525261)))
                  (update (w:update-event opkp (first (nd:record-history rec))))
                  (ad (lambda (ledger)
                        (let ((h (w:json-object "ledger_id" ledger "operator_pubkey" (nd:node-pubkey-hex maker))))
                          (w:advertisement-event opkp h))))
                  (ledgers (loop for i from 1 to 8 collect (format nil "~64,'0x" (+ 4100 i))))
                  (ads (mapcar ad ledgers))
                  ;; as deposits-rust's delete_ledger_advertisement: content "retracted", each advert's id, the coordinate, the kind
                  (retraction (lambda (kp ad ledger &key (by author) extra (k "39100") (a-kind "39100") (e t))
                                (cl-nostr.event:build-event kp 5 "retracted"
                                                            :tags (append (and e (list (list "e" (cl-nostr.event:event-id ad))))
                                                                          extra
                                                                          (list (list "a" (format nil "~a:~a:~a" a-kind by ledger)) (list "k" k))))))
                  (pub (bus))
                  (served (lambda ()
                            (sort (mapcar (lambda (e) (position (cl-nostr.event:first-tag-value e "d") ledgers :test #'string=))
                                          (bus:bus-fetch (bus) (cl-nostr.filter:make-filter :kinds (list w:+kind-advertisement+) :authors (list author))))
                                  #'<)))
                  (updates (lambda () (length (bus:bus-fetch (bus) (cl-nostr.filter:make-filter :kinds (list w:+kind-update+)
                                                                                               :tags (list (cons "d" (list (subseq id 0 16))))))))))
             (dolist (e ads) (bus:bus-publish pub e))
             (bus:bus-publish pub update)
             (sleep 2)
             (check-equal "eight adverts and the update are served" (list (funcall served) (funcall updates)) '((0 1 2 3 4 5 6 7) 1))
             ;; 0: the retraction
             (bus:bus-publish pub (funcall retraction opkp (nth 0 ads) (nth 0 ledgers)))
             ;; 1: the same, with one more e naming the update
             (bus:bus-publish pub (funcall retraction opkp (nth 1 ads) (nth 1 ledgers) :extra (list (list "e" (cl-nostr.event:event-id update)))))
             ;; 2: another author's, naming the advert's id and the operator's coordinate
             (bus:bus-publish pub (funcall retraction other (nth 2 ads) (nth 2 ledgers)))
             ;; 3: with an e the relay does not hold
             (bus:bus-publish pub (funcall retraction opkp (nth 3 ads) (nth 3 ledgers) :extra (list (list "e" (u:bytes->hex (u:sha256 (hx "0e")))))))
             ;; 4: a k of updates beside the advert's
             (bus:bus-publish pub (funcall retraction opkp (nth 4 ads) (nth 4 ledgers) :extra (list (list "k" "9100"))))
             ;; 5: an a of updates beside the advert's
             (bus:bus-publish pub (funcall retraction opkp (nth 5 ads) (nth 5 ledgers)
                                           :extra (list (list "a" (format nil "9100:~a:~a" author (subseq id 0 16))))))
             ;; 6: by its coordinate alone (the advert's id was not found on this relay)
             (bus:bus-publish pub (funcall retraction opkp (nth 6 ads) (nth 6 ledgers) :e nil))
             ;; and one that names nothing
             (bus:bus-publish pub (cl-nostr.event:build-event opkp 5 "retracted" :tags (list (list "k" "39100"))))
             (sleep 5)
             (let ((now (funcall served)) (text (uiop:read-file-string (format nil "~arelay.log" dir))))
               (format t "~&RETRACTION adverts served after: ~a; updates ~a~%" now (funcall updates))
               (dolist (line (uiop:split-string text :separator '(#\Newline)))
                 (when (search "refused" line) (format t "RETRACTION relay: ~a~%" (subseq line 0 (min 230 (length line))))))
               (check "the retraction is taken: the advert is gone" (not (member 0 now)))
               (check "with one more e naming an update it is refused whole: the advert stays" (member 1 now))
               (check-equal "and the update" (funcall updates) 1)
               (check "another author's deletion changes nothing" (member 2 now))
               (check "an e the relay does not hold: refused whole" (member 3 now))
               (check "a k of another kind: refused whole" (member 4 now))
               (check "an a of another kind: refused whole" (member 5 now))
               (check "by its coordinate alone it is taken" (not (member 6 now)))
               (check-equal "nothing else went" now '(1 2 3 4 5 7))
               (check-equal "six deletions refused, each logged"
                            (count-if (lambda (line) (search "this relay takes no deletion but of its author's own advertisements" line))
                                      (remove-duplicates (uiop:split-string text :separator '(#\Newline))
                                                         :key (lambda (l) (let ((at (search "refused " l))) (and at (subseq l at (min (length l) (+ at 72))))))
                                                         :test #'equal))
                            6))
             ;; the advert published again after its retraction (a new event) is served again: a retraction is not for good
             (sleep 1)
             (bus:bus-publish pub (funcall ad (nth 0 ledgers)))
             (sleep 2)
             (format t "~&RETRACTION advertised again: ~a~%" (funcall served))))
      (dolist (b buses) (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus b)))
      (when relay (ignore-errors (uiop:terminate-process relay :urgent t) (uiop:wait-process relay)))
      (uiop:delete-directory-tree (pathname dir) :validate t :if-does-not-exist :ignore))))
