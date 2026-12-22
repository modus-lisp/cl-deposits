;;;; inspect/start-serving-test.lisp — a node that starts again serves within seconds, whatever strangers
;;;; published under its ledgers' tags while it was down.  With inspect/relay-process.lisp.
(in-package #:cl-deposits.test)

(defvar *height* 100)

(defparameter *junk-count* (or (ignore-errors (parse-integer (uiop:getenv "START_SERVING_JUNK"))) 60000)
  "Strangers' events under the ledger's tag.  The reviewer's 60,000 cost a cl node 83 s before it served.")

(defun ss-junk-lines (id-hex n path)
  "N strangers' update events about ID-HEX, appended to the relay store PATH: each a signed update by its own
   key, tagged as a dispute act and with a sequence in the window catch-up reads, dated a minute ago."
  (let* ((at (- (get-universal-time) 2208988800 60)) (keys (loop for i below 64 collect (tk (+ 9000000000 i)))))
    (with-open-file (out path :direction :output :if-exists :append :if-does-not-exist :create)
      (dotimes (i n)
        (let* ((key (nth (mod i 64) keys))
               (u (up:make-signed-update :operator-id (up:compressed-pubkey key) :ledger-id (u:hex->bytes id-hex) :seq (+ 2 (mod i 150))
                                         :prev-hash (u:sha256 (u:int->be i 8)) :block-height 100 :block-hash (u:sha256 (hx "77"))
                                         :message (op:encode-operation '(:type :ledger-close)))))
          (up:sign-operator u key)
          (write-line (cl-nostr.event:event->json
                       (cl-nostr.event:build-event (w:nostr-keypair key) w:+kind-update+ (w::base64-encode (up:encode-update u))
                                                   :tags (list (list "d" (subseq id-hex 0 16)) (list "n" (princ-to-string (+ 2 (mod i 150))))
                                                               (list "t" (princ-to-string (op:discriminant :dispute-enter))))
                                                   :created-at (- at (mod i 30))))
                      out))))))

(defun ss-ask-balance (wal node id-hex deposit-id timeout)
  "WAL's balance_query of DEPOSIT-ID to NODE itself (p tag): (values balance seconds), NIL on no answer."
  (let ((start (get-internal-real-time)))
    (multiple-value-bind (ok res)
        (nd:wallet-request wal id-hex "balance_query" (w:json-object "deposit_id" (u:bytes->hex deposit-id))
                           :timeout timeout :extra-tags (list (list "p" (subseq (nd:node-pubkey-hex node) 2))))
      (values (and ok (w:jget res "balance_msats"))
              (/ (- (get-internal-real-time) start) internal-time-units-per-second)))))

(with-gate ("start-serving: a node started again answers a balance within seconds of 60,000 strangers' events")
  (let* ((r (make-relay (scratch-id) 1)) (dir (format nil "/tmp/cl-deposits-ss-~a/" (scratch-id)))
         (priv (tk 31313131313131)) (buses '()) (hf (lambda () *height*)))
    (ensure-directories-exist dir)
    (flet ((bus () (let ((b (cl-deposits.nostr-bus:make-nostr-bus (list (relay-url r)) :timeout 4)))
                     (push b buses) (cl-deposits.nostr-bus:wait-for-bus b :seconds 10) b)))
      (unwind-protect
           (let* ((a (let ((a (nd:make-node :priv priv :bus (bus) :height-fn hf :data-dir dir))) (nd:load-data-dir a) a))
                  (la (nd:open-ledger a :reserves-id "genesis:ss"))
                  (id (nd:record-id-hex la))
                  (wal (nd:make-wallet :priv (tk 31313131313132) :bus (bus)))
                  (d (progn (sleep 2) (nd:wallet-open-deposit wal id))))   ; (its subscription is up)
             (nd:credit-onchain a la d 100000 :txid (u:sha256 (hx "55")))
             (check-equal "it answers before" (ss-ask-balance wal a id d 10) 100000)
             (nd:save-record a la)
             (nd:stop-node a)
             (relay-down r)
             (let ((t0 (get-internal-real-time)))
               (ss-junk-lines id *junk-count* (format nil "~astore.jsonl" (dir r)))
               (format t "      ~a strangers' events written in ~,1f s~%" *junk-count* (/ (- (get-internal-real-time) t0) internal-time-units-per-second)))
             (relay-up r)
             (let* ((a2 (nd:make-node :priv priv :bus (bus) :height-fn hf :data-dir dir))
                    ;; a wallet that comes to it now (the one before lost its relay with ours)
                    (wal2 (nd:make-wallet :priv (tk 31313131313132) :bus (bus)))
                    (started (progn (nd:load-data-dir a2) (sleep 2) (get-internal-real-time))))
               ;; as bin/cl-deposits.lisp starts: whatever START-SERVING does not leave to a thread of its own is
               ;; done before anything else is
               (let ((th (nd:start-serving a2)))
                 (let* ((b (ss-ask-balance wal2 a2 id d 120))
                        (s (/ (- (get-internal-real-time) started) internal-time-units-per-second)))
                   (progn
                     (format t "      answered ~,1f s after the start~%" s)
                     (check-equal "started again, it answers" b 100000)
                     (check "within a few seconds of starting" (and b (< s 5)) s)))
                 (when (bt:threadp th) (bt:join-thread th))
                 (let ((secs (/ (- (get-internal-real-time) started) internal-time-units-per-second)))
                   (format t "      the start's own reads were done ~,1f s after it~%" secs)
                   ;; open: they still check every stranger's signature (a filter by signer dropped members'
                   ;; arms seated in the same read: gates missed, unjudgeable-entry, reader-poison)
                   (check "and they finish" (plusp secs))))
               ;; what a replica's catch-up reads: the window past its tip, where every stranger's event is
               (let* ((t0 (get-internal-real-time))
                      (us (nd::ledger-updates-from-relays a2 id :from 2 :to 201))
                      (secs (/ (- (get-internal-real-time) t0) internal-time-units-per-second)))
                 (format t "      a catch-up's window read in ~,1f s~%" secs)
                 (check "a catch-up's read takes the ledger's own" (find (nd:node-pubkey a2) us :key #'up:update-operator-id :test #'equalp)))
               (nd:stop-node a2)))
        (dolist (b buses) (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus b)))
        (ignore-errors (relay-down r))
        (uiop:delete-directory-tree (pathname (dir r)) :validate t :if-does-not-exist :ignore)
        (uiop:delete-directory-tree (pathname dir) :validate t :if-does-not-exist :ignore)))))
