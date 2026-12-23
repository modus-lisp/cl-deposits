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

(defun hidden-reveal-world (unheard-rule)
  "The withheld-reveal world of node-test.lisp, except that the second armer DID reveal: its reveal is on the relay
   under a key that is no party's (as deposits-rust publishes its own, under its messaging key), in a second a
   stranger filled with 1,200 events of the kind; no node heard it live.  The relay gives 500 at once.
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
      (let ((expiry (lg:ledger-quorum-expiry (nd:record-ledger la))) (nd::*reveals-unheard* unheard-rule) (out '()))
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
                     (reveal (cl-nostr.event:build-event carrier w:+kind-lottery-reveal+
                                                         (cl-nostr.event:event-content (w:reveal-event carrier (nd:node-pubkey-hex c) id pre sig))
                                                         :tags (list (list "l" id) (list "member" (nd:node-pubkey-hex c))) :created-at second-of-it))
                     (junk (loop for i below 1200
                                 collect (cl-nostr.event:build-event stranger w:+kind-lottery-reveal+ (format nil "{\"junk\":~a}" i)
                                                                     :tags (list (list "l" id)) :created-at second-of-it)))
                     (lottery-out (cons (coerce (btx:tx-txid conf) 'list) 0))
                     (*page* 500))
                ;; onto the relay, delivered to nobody: the reveal first, as in the probe
                (setf (bus:mock-bus-events bus) (append junk (list reveal) (bus:mock-bus-events bus)))
                (setf (getf out :c-heard-live) (and (assoc (nd:node-pubkey c) (nd:reveals-of b id) :test #'equalp) t))
                (setf depth 80)       ; past the reveal deadline
                (drive) (drive)
                (setf (getf out :claimed-behind-the-burst) (null (gethash lottery-out chain))
                      (getf out :b-acquired) (and (nd::fork-op (nd:find-fork b id (nd:node-pubkey b)) :dispute-acquire) t)
                      (getf out :c-reveal-held-by-b) (and (assoc (nd:node-pubkey c) (nd:reveals-of b id) :test #'equalp) t)
                      (getf out :said-unheard) (count-if (lambda (l) (search "unheard" l)) (nd::node-log b)))
                ;; the relay lets the burst go: everyone's read reaches the end
                (setf (bus:mock-bus-events bus) (remove-if (lambda (e) (member e junk)) (bus:mock-bus-events bus)))
                ;; (the second armer acts for itself from here on: if the draw over both is its, the claim is its)
                (setf (getf out :read-before-it-acted) nil)
                (drive)
                (setf (getf out :read-before-it-acted) (and (assoc (nd:node-pubkey c) (nd:reveals-of b id) :test #'equalp) t))
                (setf (getf (nd:node-adversary c) :withhold-reveal) nil)
                (dotimes (i 5) (drive))
                (setf (getf out :claimed-after) (null (gethash lottery-out chain))
                      (getf out :c-reveal-held-after) (and (assoc (nd:node-pubkey c) (nd:reveals-of b id) :test #'equalp) t)
                      (getf out :acquired-after) (list (and (nd::fork-op (nd:find-fork b id (nd:node-pubkey b)) :dispute-acquire) t)
                                                       (and (nd::fork-op (nd:find-fork c id (nd:node-pubkey c)) :dispute-acquire) t)))
                out))))))))

(with-gate ("a reveal under no party's key, in a second a stranger filled: its armer is unheard, not cut out of the draw")
  (let ((before (hidden-reveal-world nil)))
    (format t "~&HIDDEN as until 2026-12-23: ~s~%" before)
    (check "nobody heard the second armer's reveal live" (not (getf before :c-heard-live)))
    (check-equal "as until 2026-12-23: past the deadline the other claims over the revealers it holds, and takes custody; the armer that revealed is cut out"
                 (list (getf before :claimed-behind-the-burst) (getf before :b-acquired) (getf before :c-reveal-held-by-b)) '(t t nil)))
  (let ((w (hidden-reveal-world t)))
    (format t "~&HIDDEN with the rule: ~s~%" w)
    (check-equal "behind the burst nobody claims: the armer with no reveal in hand is unheard"
                 (list (getf w :claimed-behind-the-burst) (getf w :b-acquired)) '(nil nil))
    (check "and the log says so" (plusp (getf w :said-unheard)))
    (check "once the relay gives everyone's reveals to the end, the hidden reveal is read, before its armer did anything more" (getf w :read-before-it-acted))
    (check "and the lottery is claimed over both, by one of them" (and (getf w :claimed-after) (= 1 (count t (getf w :acquired-after)))))))

;;; The shared vector: who is unheard, from the armers' commitments, the preimages in hand and whether everyone's
;;; read of the reveals reached the end.  deposits-rust reads the same file (lottery_recovery.rs, armers_unheard).
(defun reveals-read-cases ()
  (flet ((pre (i) (subseq (u:sha256 (u:octets i)) 0 20)))
    (let ((a (pre 1)) (b (pre 2)) (c (pre 3)))
      (flet ((c (name armed in-hand finished unheard)
               (w:json-object "name" name
                              "commitments" (coerce (mapcar (lambda (p) (u:bytes->hex (lot:commitment-of p))) armed) 'vector)
                              "preimages" (coerce (mapcar #'u:bytes->hex in-hand) 'vector)
                              "everyones_read" (if finished "whole" "cut") "unheard" unheard)))
        (list (c "every armer's reveal in hand, the read cut: nothing is missing" (list a b c) (list a b c) nil 0)
              (c "one without a reveal, the read whole: it did not reveal" (list a b c) (list a c) t 0)
              (c "one without a reveal, the read not whole: unheard" (list a b c) (list a c) nil 1)
              (c "a reveal under no party's key hidden by one crowded second (the world of hidden-reveal-test.lisp)" (list a b) (list a) nil 1)
              (c "the same once the relay gives the reveals to the end" (list a b) (list a b) t 0)
              (c "nothing in hand, the read not whole: all unheard" (list a b c) '() nil 3)
              (c "a preimage that opens nobody's commitment, and one armer's twice: one is still unheard" (list a b) (list c a a) nil 1)
              (c "nobody armed" '() '() nil 0))))))

(when (uiop:getenv "CL_DEPOSITS_WRITE_VECTORS")
  (with-open-file (out (vector-path "reveals_read.json") :direction :output :if-exists :supersede)
    (write-string (w:json (w:json-object "about" "Who is unheard after a read of the lottery reveals (DEP-04, a read that must be whole is by name): commitments are the armers' hash160 commitments, preimages those in hand, whoever carried them; everyones_read says whether the read of everyone's reveals reached the end (whole) or not (cut)."
                                         "cases" (coerce (reveals-read-cases) 'vector)))
                  out)))

(with-gate ("who is unheard after a read of the reveals (reveals_read.json)")
  (let ((v (w:parse-json (uiop:read-file-string (vector-path "reveals_read.json")))))
    (check-equal "eight cases" (length (gethash "cases" v)) 8)
    (map nil (lambda (case)
               (check-equal (gethash "name" case)
                            (nd::unheard-armers (map 'list #'u:hex->bytes (gethash "commitments" case))
                                                (map 'list #'u:hex->bytes (gethash "preimages" case))
                                                (string= (gethash "everyones_read" case) "whole"))
                            (gethash "unheard" case)))
         (gethash "cases" v))))
