;;;; inspect/hidden-reveal-test.lisp — a reveal that is on the relay under no party's key, in a crowded second.
;;;;
;;;; deposits-rust publishes its CustodyLotteryReveal under its messaging key, which no record binds to the member,
;;;; so no read by a party's name finds it: it is read only with everyone's, and one second that holds more events
;;;; than a relay gives hides what else is in it.  READ-DISPUTE then read the parties by name, called the dispute
;;;; whole, and past the reveal deadline the claim went over the reveals in hand: an honest armer cut out of the
;;;; draw (and deposits-rust, in the same world, said "unheard": a mixed quorum disagreed about who revealed).
(in-package #:cl-deposits.test)
(defvar *height* 1000)
(load (merge-pathnames "deaf-world.lisp" (or *load-truename* *default-pathname-defaults*)))
;; as node-test.lisp, whose withheld-reveal world this is (its disputes carry no proof: the ruleset before grounded arms)
(setf lg:+current-ruleset+ "balance-anchor-v6" nd:*expiry-grace-blocks* 0)

(defun hidden-reveal-world (&key (reveal :stray) by-name (unheard-rule t) (own-junk 0))
  "The withheld-reveal world of node-test.lisp: two armers, B reveals; the relay gives 500 at once and holds
   1,200 events of the reveal kind under the ledger's tag in one second, and no node hears a reveal of C's live.
   REVEAL, what there is of C's on the relay, in that second:
     :STRAY     its reveal under a key that is no party's (as deposits-rust published its own, under its messaging key);
     :OWN       its reveal under its own key;
     :NONE      nothing: it withheld;
     :OWN-HEAP  nothing, and the 1,200 are its own, under its own key.
   (The 1,200 are a stranger's otherwise.)  BY-NAME: the ledger's ruleset carries :REVEALS-BY-NAME.
   OWN-JUNK: so many events of the kind under C's own key besides, each in a later second of its own.
   UNHEARD-RULE: ND::*REVEALS-UNHEARD*.  => a plist of what happened."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (depth 3)
         (chain (make-hash-table :test #'equalp))   ; (txid-list . vout) -> (sats . spk)
         (cf (lambda (txid vout) (let ((v (gethash (cons (coerce txid 'list) vout) chain))) (and v (list :value-sats (car v) :confirmations depth)))))
         (bf (lambda (bytes)
               (let ((tx (btx:parse-tx (cl-consensus.wire:make-reader bytes))))
                 (dolist (in (btx:tx-inputs tx)) (remhash (cons (coerce (btx:txin-prev-hash in) 'list) (btx:txin-prev-index in)) chain))
                 (loop for o in (btx:tx-outputs tx) for i from 0
                       do (setf (gethash (cons (coerce (btx:tx-txid tx) 'list) i) chain) (cons (btx:txout-value o) (btx:txout-script o))))
                 (btx:tx-txid tx))))
         (uf-for (lambda (priv)
                   (let ((spk (lot:key-path-spk (up:x-only (up:compressed-pubkey (tk (w:even-y-privkey (tk priv))))))))
                     (lambda (addr) (declare (ignore addr))
                       (loop for k being the hash-keys of chain using (hash-value v)
                             when (equalp (cdr v) spk)
                               collect (list :txid (coerce (car k) '(vector (unsigned-byte 8))) :vout (cdr k) :sats (car v) :confirmations 3))))))
         (mk (lambda (priv) (nd:make-node :priv (tk priv) :bus bus :height-fn hf :chain-fn cf :broadcast-fn bf :utxos-fn (funcall uf-for priv))))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (funcall mk 22222222222222222222)) (c (funcall mk 33333333333333333333)) (d (funcall mk 44444444444444444444))
         (la (nd:open-ledger a :reserves-id "genesis:af" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (reserves-key (cons (coerce (u:sha256 (hx "f00df")) 'list) 0)))
    (dolist (m (list b c d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (setf (gethash reserves-key chain) (cons (floor (+ 15600000 23400000) 1000) nil))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00df")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (setf (cdr (gethash reserves-key chain)) (rs:reserves-spk (nd::disputed-reserves b (nd:find-record b id))))
    (dolist (m (list b c d))
      (setf (gethash (cons (coerce (u:sha256 (nd:node-pubkey m)) 'list) 0) chain) (cons 50000 (lot:key-path-spk (up:x-only (nd:node-pubkey m))))))
    (flet ((drive () (dolist (m (list b c d)) (nd:drive-disputes m))))
      (let ((expiry (lg:ledger-quorum-expiry (nd:record-ledger la))) (nd::*reveals-unheard* unheard-rule) (out '())
            (lg:+ruleset-rules+ (if by-name
                                    (mapcar (lambda (r) (if (string= (car r) lg:+current-ruleset+) (append r '(:reveals-by-name)) r)) lg:+ruleset-rules+)
                                    lg:+ruleset-rules+)))
        (let ((*height* (+ expiry 4)))
          (let ((nd::*drive-dispute-on-enter* nil)) (dolist (m (list b c)) (nd:dispute-expired-quorums m :grace 3)))
          (nd:arm-dispute b (nd:find-fork b id (nd:node-pubkey b)) :replacement (nd:pledge-collateral b id))
          (nd:arm-dispute c (nd:find-fork c id (nd:node-pubkey c)) :replacement (nd:pledge-collateral c id))
          ;; c publishes nothing itself here: its reveal goes onto the relay below, as another program's would
          (setf (getf (nd:node-adversary c) :withhold-reveal) t))
        (let* ((closes (nd:dispute-arm-closes b (nd:find-record b id))))
          (let ((*height* (+ closes 1)))
            (drive) (drive)
            (multiple-value-bind (conf lottery) (nd::fork-lottery b id)
              (declare (ignorable lottery))
              (let* ((carrier (cl-nostr.keys:make-keypair)) (stranger (cl-nostr.keys:make-keypair))
                     (pre (nd::record-preimage (nd:find-fork c id (nd:node-pubkey c))))
                     (sig (secp:schnorr-sign (nd::node-priv c) (w:reveal-message id pre) (u:sha256 (hx "a0"))))
                     (second-of-it 1000000)
                     (its (ecase reveal
                            (:stray (list (cl-nostr.event:build-event carrier w:+kind-lottery-reveal+
                                                                      (cl-nostr.event:event-content (w:reveal-event carrier (nd:node-pubkey-hex c) id pre sig))
                                                                      :tags (list (list "l" id) (list "member" (nd:node-pubkey-hex c))) :created-at second-of-it)))
                            (:own (list (cl-nostr.event:build-event (nd::node-keypair c) w:+kind-lottery-reveal+
                                                                    (cl-nostr.event:event-content (w:reveal-event carrier (nd:node-pubkey-hex c) id pre sig))
                                                                    :tags (list (list "l" id) (list "member" (nd:node-pubkey-hex c))) :created-at second-of-it)))
                            ((:none :own-heap) '())))
                     (junk (loop for i below 1200
                                 collect (cl-nostr.event:build-event (if (eq reveal :own-heap) (nd::node-keypair c) stranger)
                                                                     w:+kind-lottery-reveal+ (format nil "{\"junk\":~a}" i)
                                                                     :tags (list (list "l" id)) :created-at second-of-it)))
                     (heap (loop for i below own-junk
                                 collect (cl-nostr.event:build-event (nd::node-keypair c) w:+kind-lottery-reveal+ (format nil "{\"own\":~a}" i)
                                                                     :tags (list (list "l" id)) :created-at (+ second-of-it 1 i))))
                     (lottery-out (cons (coerce (btx:tx-txid conf) 'list) 0))
                     (*page* 500))
                ;; onto the relay, delivered to nobody
                (setf (bus:mock-bus-events bus) (append heap junk its (bus:mock-bus-events bus)))
                (setf (getf out :c-heard-live) (and (assoc (nd:node-pubkey c) (nd:reveals-of b id) :test #'equalp) t))
                (setf depth 80)       ; past the reveal deadline
                (drive) (drive)
                (setf (getf out :claimed-behind-the-burst) (null (gethash lottery-out chain))
                      (getf out :b-acquired) (and (nd::fork-op (nd:find-fork b id (nd:node-pubkey b)) :dispute-acquire) t)
                      (getf out :c-reveal-held-by-b) (and (assoc (nd:node-pubkey c) (nd:reveals-of b id) :test #'equalp) t)
                      (getf out :said-unheard) (count-if (lambda (l) (search "unheard" l)) (nd::node-log b)))
                ;; the relay lets the burst go: everyone's read reaches the end
                ;; (:OWN: it never does; the armer, silenced so far so that nobody heard it live, acts for itself below)
                (unless (eq reveal :own) (setf (bus:mock-bus-events bus) (remove-if (lambda (e) (member e junk)) (bus:mock-bus-events bus))))
                ;; (the second armer acts for itself from here on: if the draw over both is its, the claim is its)
                (setf (getf out :read-before-it-acted) nil)
                (drive)
                (setf (getf out :read-before-it-acted) (and (assoc (nd:node-pubkey c) (nd:reveals-of b id) :test #'equalp) t))
                (when (member reveal '(:stray :own)) (setf (getf (nd:node-adversary c) :withhold-reveal) nil))
                (dotimes (i 5) (drive))
                (setf (getf out :claimed-after) (null (gethash lottery-out chain))
                      (getf out :c-reveal-held-after) (and (assoc (nd:node-pubkey c) (nd:reveals-of b id) :test #'equalp) t)
                      (getf out :acquired-after) (list (and (nd::fork-op (nd:find-fork b id (nd:node-pubkey b)) :dispute-acquire) t)
                                                       (and (nd::fork-op (nd:find-fork c id (nd:node-pubkey c)) :dispute-acquire) t)))
                out))))))))

(defun claimed-over (out) (list (getf out :claimed-behind-the-burst) (getf out :b-acquired) (getf out :c-reveal-held-by-b)))

(with-gate ("a reveal under no party's key, in a second a stranger filled (the exception, while reveals under other keys are read): its armer is unheard, not cut out of the draw")
  (let ((before (hidden-reveal-world :unheard-rule nil)))
    (format t "~&HIDDEN stray reveal, as until 2026-12-23: ~s~%" before)
    (check "nobody heard the second armer's reveal live" (not (getf before :c-heard-live)))
    (check-equal "as until 2026-12-23: past the deadline the other claims over the revealers it holds, and takes custody; the armer that revealed is cut out"
                 (claimed-over before) '(t t nil)))
  (let ((w (hidden-reveal-world)))
    (format t "~&HIDDEN stray reveal, the exception: ~s~%" w)
    (check-equal "behind the burst nobody claims: the armer with no reveal in hand is unheard (held: the exception)"
                 (list (getf w :claimed-behind-the-burst) (getf w :b-acquired)) '(nil nil))
    (check "and the log says so" (plusp (getf w :said-unheard)))
    (check "once the relay gives everyone's reveals to the end, the hidden reveal is read, before its armer did anything more" (getf w :read-before-it-acted))
    (check "and the lottery is claimed over both, by one of them" (and (getf w :claimed-after) (= 1 (count t (getf w :acquired-after)))))))

(with-gate ("a reveal under its armer's own key behind a stranger's second: read by name, claimed over both, nobody held")
  (dolist (by-name '(nil t))
    (let ((w (hidden-reveal-world :reveal :own :by-name by-name)))
      (format t "~&HIDDEN own-key reveal, by-name ruleset ~a: ~s~%" by-name w)
      (check "nobody heard it live" (not (getf w :c-heard-live)))
      (check (format nil "behind the burst its reveal is in hand (by-name ruleset ~a)" by-name) (getf w :c-reveal-held-by-b))
      (check "nobody is unheard" (zerop (getf w :said-unheard)))
      (check "and the lottery is claimed over both with the burst still on the relay, by one of them"
             (and (getf w :claimed-after) (= 1 (count t (getf w :acquired-after))))))))

(with-gate ("an armer that withheld, behind a stranger's second: under :reveals-by-name its read by name ended, it did not reveal, nobody is held")
  (let ((w (hidden-reveal-world :reveal :none :by-name t)))
    (format t "~&HIDDEN withheld, by-name ruleset: ~s~%" w)
    (check-equal "past the deadline the revealer claims over the revealers and takes custody, behind the burst" (claimed-over w) '(t t nil))
    (check "nobody is unheard" (zerop (getf w :said-unheard))))
  (let ((w (hidden-reveal-world :reveal :none)))
    (format t "~&HIDDEN withheld, the exception: ~s~%" w)
    (check-equal "while reveals under other keys are read (the exception) the same world is held for as long as the relay keeps the burst"
                 (list (getf w :claimed-behind-the-burst) (getf w :b-acquired)) '(nil nil))
    (check "and claimed over the revealer once the relay lets it go" (and (getf w :claimed-after) (equal (getf w :acquired-after) '(t nil))))))

(with-gate ("an armer's own heap under its own key: under :reveals-by-name it did not reveal, at its own loss")
  (let ((w (hidden-reveal-world :reveal :own-heap :by-name t)))
    (format t "~&HIDDEN own heap, by-name ruleset: ~s~%" w)
    (check-equal "past the deadline the revealer claims over the revealers" (claimed-over w) '(t t nil))
    (check "nobody is unheard" (zerop (getf w :said-unheard)))))

(with-gate ("the cap per author, each side of it: an armer's reveal among its newest 64 is read; buried under 64 later ones of its own it is not")
  (let ((w (hidden-reveal-world :reveal :own :by-name t :own-junk 63)))
    (format t "~&HIDDEN own-key reveal under 63 later ones of its own: ~s~%" w)
    (check "64 events under its key: its reveal, the oldest, is read by name" (getf w :c-reveal-held-by-b))
    (check "nobody is unheard, and the lottery is claimed over both" (and (zerop (getf w :said-unheard)) (getf w :claimed-after) (= 1 (count t (getf w :acquired-after))))))
  (let ((w (hidden-reveal-world :reveal :own :by-name t :own-junk 64)))
    (format t "~&HIDDEN own-key reveal under 64 later ones of its own: ~s~%" w)
    (check-equal "65 events under its key: its reveal is below the cap, not read; the other claims over the revealers: its own loss"
                 (claimed-over w) '(t t nil))
    (check "nobody is unheard" (zerop (getf w :said-unheard)))))

(with-gate ("a reveal under no party's key under :reveals-by-name: not read for, its armer did not reveal")
  (let ((w (hidden-reveal-world :reveal :stray :by-name t)))
    (format t "~&HIDDEN stray reveal, by-name ruleset: ~s~%" w)
    (check-equal "the revealer claims over the reveals under the armers' own keys" (claimed-over w) '(t t nil))))

;;; The shared vector: who is unheard, from the armers' commitments, the preimages in hand and whether everyone's
;;; read of the reveals reached the end.  deposits-rust reads the same file (lottery_recovery.rs, armers_unheard).
(defun reveals-read-cases ()
  (flet ((pre (i) (subseq (u:sha256 (u:octets i)) 0 20)))
    (let ((a (pre 1)) (b (pre 2)) (c (pre 3)) (f "finished") (cut "cut") (cap "capped"))
      (flet ((c (name armed by-name in-hand everyones reveals unheard)
               (w:json-object "name" name
                              "commitments" (coerce (mapcar (lambda (p) (u:bytes->hex (lot:commitment-of p))) armed) 'vector)
                              "by_name" (coerce by-name 'vector)
                              "preimages" (coerce (mapcar #'u:bytes->hex in-hand) 'vector)
                              "everyones_read" everyones "reveals_under_other_keys" reveals "unheard" unheard)))
        (list ;; a reveal is under its armer's own key: the read by name decides
              (c "every armer's reveal in hand, every read cut: nothing is missing" (list a b c) (list cut cut cut) (list a b c) "cut" "not read" 0)
              (c "by name finished, nothing there, a burst under the tag: not revealed, whole" (list a b c) (list f f f) (list a c) "cut" "not read" 0)
              (c "an armer's own heap under its own key: not revealed" (list a b c) (list f cap f) (list a c) "cut" "not read" 0)
              (c "one read by name the relay did not answer: unheard" (list a b c) (list f cut f) (list a c) "cut" "not read" 1)
              (c "the same, everyone's read whole: it did not reveal" (list a b c) (list f cut f) (list a c) "whole" "not read" 0)
              (c "nothing in hand, no read by name answered: all unheard" (list a b c) (list cut cut cut) '() "cut" "not read" 3)
              (c "a preimage that opens nobody's commitment, and one armer's twice: the armer whose read was cut is still unheard" (list a b) (list f cut) (list c a a) "cut" "not read" 1)
              (c "nobody armed" '() '() '() "cut" "not read" 0)
              ;; the exception: reveals under a key that is not the armer's are still read
              (c "the exception: by name finished, nothing there, a burst under the tag: unheard (the world of hidden-reveal-test.lisp)" (list a b) (list f f) (list a) "cut" "read" 1)
              (c "the exception: the same once the relay gives the reveals to the end" (list a b) (list f f) (list a b) "whole" "read" 0)
              (c "the exception: one without a reveal, everyone's read whole: it did not reveal" (list a b c) (list f f f) (list a c) "whole" "read" 0)
              (c "the exception: an armer's own heap, everyone's read cut: unheard" (list a b) (list f cap) (list a) "cut" "read" 1)
              (c "the exception: every armer's reveal in hand, everyone's read cut: nothing is missing" (list a b) (list cut f) (list a b) "cut" "read" 0))))))

(defun by-name-cap-cases ()
  "Which of an author's events a read by name takes: (date id) pairs as the relay holds them."
  (flet ((id (i) (u:bytes->hex (u:sha256 (u:octets 7 i))))
         (c (name events)
           (multiple-value-bind (newest more) (nd::newest-of-author events 64 :at #'first :id #'second)
             (w:json-object "name" name
                            "events" (coerce (mapcar (lambda (e) (vector (first e) (second e))) events) 'vector)
                            "read" (coerce (mapcar #'second newest) 'vector)
                            "by_name" (if more "capped" "finished")
                            ;; the reveal is the first event listed
                            "reveal_read" (if (member (second (first events)) newest :key #'second :test #'string=) "yes" "no")))))
    (list (c "64 events, the reveal the oldest: all read, the reveal among them"
             (cons (list 999 (id 0)) (loop for i from 1 to 63 collect (list (+ 1000 i) (id i)))))
          (c "65 events, the reveal the oldest: the newest 64 read, the reveal buried under its author's own later ones: its own loss"
             (cons (list 999 (id 0)) (loop for i from 1 to 64 collect (list (+ 1000 i) (id i)))))
          (c "65 events, the reveal the newest: read, the author capped all the same"
             (cons (list 2000 (id 0)) (loop for i from 1 to 64 collect (list (+ 1000 i) (id i)))))
          (c "65 events in one second: the 64 lower ids are read"
             (loop for i from 0 to 64 collect (list 1000 (id i))))
          (c "one event" (list (list 5 (id 0))))
          (c "none" '()))))

(when (uiop:getenv "CL_DEPOSITS_WRITE_VECTORS")
  (with-open-file (out (vector-path "reveals_read.json") :direction :output :if-exists :supersede)
    (write-string (w:json (w:json-object "about" "Who is unheard after a read of the lottery reveals (DEP-04, a read that must be whole is by name). commitments: the armers' hash160 commitments. by_name, parallel to them: how the read of that armer's own reveals ended (finished: to the end; capped: its own events are more than the cap per author, or more in one second than a relay gives; cut: the relay did not answer). preimages: those in hand, whoever carried them. everyones_read: whether the read of everyone's reveals reached the end (whole) or not (cut). reveals_under_other_keys: read while the ledger's ruleset lacks reveals-by-name (the exception), else not read."
                                         "cases" (coerce (reveals-read-cases) 'vector)
                                         "by_name_cap" (w:json-object "about" "Which of one author's reveals (for one ledger tag) a read by name takes: the newest `cap` as a relay gives them (NIP-01: by created_at, of one second the lower id first); events are [created_at, id] pairs, the reveal the first listed. More than `cap`: capped, and what lies below is not read."
                                                                      "cap" 64 "cases" (coerce (by-name-cap-cases) 'vector))))
                  out)))

(with-gate ("who is unheard after a read of the reveals (reveals_read.json)")
  (let ((v (w:parse-json (uiop:read-file-string (vector-path "reveals_read.json")))))
    (check-equal "thirteen cases" (length (gethash "cases" v)) 13)
    (map nil (lambda (case)
               (check-equal (gethash "name" case)
                            (nd::unheard-armers (map 'list (lambda (c n) (cons (u:hex->bytes c) (intern (string-upcase n) :keyword)))
                                                     (gethash "commitments" case) (or (gethash "by_name" case) #()))
                                                (map 'list #'u:hex->bytes (gethash "preimages" case))
                                                (string= (gethash "everyones_read" case) "whole")
                                                (string= (gethash "reveals_under_other_keys" case) "read"))
                            (gethash "unheard" case)))
         (gethash "cases" v))))

(with-gate ("which of an author's events a read by name takes (reveals_read.json, by_name_cap)")
  (let* ((v (gethash "by_name_cap" (w:parse-json (uiop:read-file-string (vector-path "reveals_read.json"))))) (cap (gethash "cap" v)))
    (check-equal "the cap per author" (list cap nd::*reveals-of-one* nd::*reveal-bytes-of-one*) (list 64 64 16777216))
    (check-equal "six cases" (length (gethash "cases" v)) 6)
    (map nil (lambda (case)
               (let ((events (map 'list (lambda (e) (list (aref e 0) (aref e 1))) (gethash "events" case))))
                 (multiple-value-bind (newest more) (nd::newest-of-author events cap :at #'first :id #'second)
                   (check-equal (gethash "name" case)
                                (list (mapcar #'second newest) (if more "capped" "finished")
                                      (if (and events (member (second (first events)) newest :key #'second :test #'string=)) "yes" "no"))
                                (list (coerce (gethash "read" case) 'list) (gethash "by_name" case) (gethash "reveal_read" case))))))
         (gethash "cases" v))))

