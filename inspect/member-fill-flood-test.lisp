;;;; inspect/member-fill-flood-test.lisp — a stranger's flood hides no filled act from the read that decides who acted.
;;;;
;;;; The reviewer's break of member-fill (2026-12-23, scratch-review/wal/mf-flood.lisp): A's DisputeEnter is not on
;;;; the relay under A's key; member B filled it, labelled re-sent (t r54).  A member's own acts are read by its key
;;;; and plain label, so the fill was read only in the read of everyone's, capped at 400: a stranger's 450 junk
;;;; events labelled r54 (or 54) and the read said it had finished, without A's act.  A judge reading that would find
;;;; A derelict.  Now each seated key is read by name for the re-sent labels too, and a read of everyone's that comes
;;;; back full is no answer.  Load after relay-process.lisp.
(in-package #:cl-deposits.test)

(defun filled-flood (nflood label &key (fillers :b) heap)
  "(values found-p whole): A's DisputeEnter, filled by B, behind NFLOOD junk events labelled LABEL, as
   DISPUTE-ACTS-ON-RELAYS reads it.  FILLERS :B: B is named as a seated key; NIL: none is known.  HEAP: B,
   hostile, then publishes that many junk events labelled r54 under its own key."
  (let* ((relay (make-relay (scratch-id) 1)) (buses '()))
    (unwind-protect
         (flet ((bus () (let ((b (cl-deposits.nostr-bus:make-nostr-bus (list (relay-url relay)) :timeout 5)))
                          (push b buses) (cl-deposits.nostr-bus:wait-for-bus b) b)))
           (let* ((maker (nd:make-node :priv (tk 818181) :bus (bus:make-mock-bus) :height-fn (constantly 1000)))
                  (rec (nd:open-ledger maker :reserves-id (format nil "genesis:mf~a" (random 1000000)))) (id (nd:record-id-hex rec)))
             (dotimes (i 3)
               (nd:append-operation maker rec (list :type :quorum-join :operator-id (nd:node-pubkey maker)
                                                    :ledger-id (format nil "~64,'0x" (+ 300 i)) :membership-expires (+ 1100 i))))
             (let* ((us (reverse (nd:record-history rec))) (opkp (nd::node-keypair maker))
                    (a-key (w:even-y-privkey (tk 828282))) (b-kp (w:nostr-keypair (tk 838383))) (stranger (w:nostr-keypair (tk 848484)))
                    (last (car (last us)))
                    (enter (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey a-key) :ledger-id (up:update-ledger-id last)
                                                           :seq (1+ (up:update-seq last)) :prev-hash (up:chain-hash last) :block-height 1000
                                                           :block-hash (u:sha256 (hx "01"))
                                                           :message (op:encode-operation (list :type :dispute-enter :last-valid-sequence (up:update-seq last)
                                                                                               :reason "quorum_expired")))))
                             (up:sign-operator u a-key) u))
                    (pub (bus)))
               (dolist (u us) (bus:bus-publish pub (w:update-event opkp u)))
               (let ((fill (w:update-event b-kp enter)))
                 (check (format nil "B's fill is labelled re-sent (~a)" (cl-nostr.event:event-tags fill))
                        (find '("t" "r54") (cl-nostr.event:event-tags fill) :test #'equal))
                 (bus:bus-publish pub fill))
               (sleep 2)
               (let ((sp (bus)))
                 (dotimes (i (or heap 0))
                   (bus:bus-publish pub (cl-nostr.event:build-event b-kp 9100 (format nil "heap ~a" i)
                                                                    :tags (list (list "d" (subseq id 0 16)) (list "n" "4") (list "t" "r54"))
                                                                    :created-at (+ (- (get-universal-time) 2208988800) 5))))
                 (dotimes (i nflood)
                   (bus:bus-publish sp (cl-nostr.event:build-event stranger 9100 (format nil "junk ~a" i)
                                                                   :tags (list (list "d" (subseq id 0 16)) (list "n" "4") (list "t" label))
                                                                   :created-at (+ (- (get-universal-time) 2208988800) 5)))))
               (sleep 4)
               (let* ((judge (nd:make-node :priv (tk 858585) :bus (bus) :height-fn (constantly 1000)))
                      (a-x (u:bytes->hex (up:x-only (up:compressed-pubkey a-key))))
                      (b-x (cl-nostr.keys:public-hex b-kp)))
                 (multiple-value-bind (acts whole)
                     (if (eq fillers :b)
                         (nd::dispute-acts-on-relays judge id (list a-x) :fillers (list b-x))
                         (nd::dispute-acts-on-relays judge id (list a-x)))
                   (nd:stop-node judge)
                   (values (and (find (up:chain-hash enter) acts :key #'up:chain-hash :test #'equalp) t) whole))))))
      (dolist (b buses) (ignore-errors (cl-deposits.nostr-bus:close-nostr-bus b)))
      (ignore-errors (relay-down relay)) (uiop:delete-directory-tree (pathname (dir relay)) :validate t))))

(with-gate ("a stranger's flood hides no member-filled act from the read of who acted")
  (flet ((case-of (n label fillers)
           (multiple-value-list (filled-flood n label :fillers fillers))))
    (check-equal "no flood: B's fill of A's entry is read, and the read is whole" (case-of 0 "r54" :b) '(t t))
    (let ((r (case-of 450 "r54" :b)))
      (check (format nil "450 junk labelled r54: B is read by name, A's entry is found (~a)" r) (first r))
      (check "and the read is whole" (second r)))
    (let ((r (case-of 450 "54" :b)))
      (check (format nil "450 junk labelled 54: found (~a)" r) (first r)))
    ;; B, the filler, is hostile: it fills A's entry, then heaps 600 junk under its own key labelled r54.  The relay
    ;; holds the fill, so no later filler sends one; the judge cannot read past the heap.  No verdict: never A absent
    (let ((r (multiple-value-list (filled-flood 0 "r54" :heap 600))))
      (check (format nil "a hostile filler's heap over its own fill: no answer, not \"A did not act\" (~a)" r)
             (or (first r) (not (second r)))))))
