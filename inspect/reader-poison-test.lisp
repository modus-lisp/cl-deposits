;;; What is read from a set of updates anyone can add to (review of 2026-12-16).
;;;
;;; 1. A stranger's update at sequence 0.  Anyone can sign an update at sequence 0 under any
;;;    ledger's id and publish it.  CUSTODY-OF took the ledger's first operator from whichever
;;;    sequence-0 update came first, so with that one event on the relay an honest confiscation
;;;    no longer rebuilt, its challenge was never answered, and its signers were convicted.
;;; 2. A parity copy.  The parity byte of an update's operator key and of its cosigners' keys is
;;;    in no hash and under no signature: a copy with one flipped has the update's content hash
;;;    and chain hash and verifies, but names a key nobody seated.  Kept, banned or deduplicated
;;;    by hash, the copy stood in for the update: a reader's chain and a wallet stopped short.
;;;
;;; Vector inspect/vectors/reader_poison.json, shared with deposits-rust
;;; (deposits-node/tests/reader_poison.rs).  CL_DEPOSITS_WRITE_READER_POISON_VECTORS=1 rewrites it.
(in-package #:cl-deposits.test)
(load "inspect/acquire-world.lisp")

(defun strangers-seq0 (id-hex)
  "An authentic update at sequence 0 under ID-HEX, by a key nobody knows."
  (let* ((k (w:even-y-privkey (tk 424242424242424242)))
         (u (up:make-signed-update :operator-id (up:compressed-pubkey k) :ledger-id (u:hex->bytes id-hex) :seq 0
                                   :prev-hash (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)
                                   :block-height 1 :block-hash (u:sha256 (hx "01"))
                                   :message (op:encode-operation (list :type :deposit-close :deposit-id (op:deposit-id "pk(x)"))))))
    (up:sign-operator u k)
    (assert (up:authentic-p u))
    u))

(defun publish-as-stranger (w u &optional (at 1000))
  (bus:bus-publish (w-bus w) (w:update-event (w:nostr-keypair (tk 424242424242424242)) u :created-at at)))

(defun rp-shuffled (list seed)
  "LIST in another order: the xorshift Fisher-Yates of the recorded harnesses (SHUFFLE=)."
  (let ((v (coerce list 'vector)) (x (logior (ldb (byte 64 0) (* seed #x9E3779B97F4A7C15)) 1)))
    (loop for i from (1- (length v)) downto 1
          do (setf x (logxor x (ldb (byte 64 0) (ash x 13))) x (logxor x (ash x -7)) x (logxor x (ldb (byte 64 0) (ash x 17))))
             (rotatef (aref v i) (aref v (mod x (1+ i)))))
    (coerce v 'list)))
(defun flip33 (k) (let ((c (copy-seq k))) (setf (aref c 0) (logxor 1 (aref c 0))) c))
(defun copy-up (u) (up:decode-update (up:encode-update u)))
(defun parity-copies-of (u)
  "Every copy of U that differs from it only in parity bytes and still verifies, as off the wire."
  (let ((n (length (up:update-cosignatures u))) (out '()))
    (loop for mask from 1 below (ash 1 (1+ n))
          do (let ((c (copy-up u)))
               (when (logbitp 0 mask) (setf (up:update-operator-id c) (flip33 (up:update-operator-id c))))
               (loop for x in (up:update-cosignatures c) for i from 1
                     when (logbitp i mask) do (setf (up:cosig-pubkey x) (flip33 (up:cosig-pubkey x))))
               (let ((c (ignore-errors (copy-up c))))
                 (when (and c (up:authentic-p c) (equalp (up:chain-hash c) (up:chain-hash u))
                            (not (equalp (up:encode-update c) (up:encode-update u))))
                   (push c out)))))
    (nreverse out)))

(defun chain-case (name)
  "(values id-hex updates) of verified_chain.json's case NAME."
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "verified_chain.json"))))
         (c (find name (gethash "cases" v) :key (lambda (c) (gethash "name" c)) :test #'string=)))
    (values (gethash "ledger_id" c) (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c)))))

(defun chain= (a b) (equalp (mapcar #'up:encode-update a) (mapcar #'up:encode-update b)))

;;; 0. Events under the ledger's tag that are no update at all.

(defun publish-junk (w &optional (at 1000))
  "What anyone can publish under W's ledger's tag: no base64, too short, an update nobody signed, and
   a stranger's authentic update whose operation does not decode; each under the tags reads ask for."
  (let* ((k (w:even-y-privkey (tk 424242424242424242))) (id (hx (w-id w)))
         (u (up:make-signed-update :operator-id (up:compressed-pubkey k) :ledger-id id :seq 3 :prev-hash (u:sha256 (hx "5e")) :block-height 1
                                   :block-hash (u:sha256 (hx "01")) :message (coerce '(9 9 9 9) '(vector (unsigned-byte 8)))))
         (unsigned (u:base64-encode (up:encode-update u))))
    (up:sign-operator u k)
    (assert (up:authentic-p u))
    (dolist (content (list "no base64 ???" (u:base64-encode (hx "010203")) unsigned (u:base64-encode (up:encode-update u))))
      (dolist (type '(nil :ledger-open :quorum-begin :dispute-enter :dispute-armed :dispute-acquire))
        (bus:bus-publish (w-bus w) (cl-nostr.event:build-event (w:nostr-keypair (tk 424242424242424242)) w:+kind-update+ content
                                                               :tags (append (list (list "d" (w:ledger-tag id)) (list "n" "3"))
                                                                             (and type (list (list "t" (princ-to-string (op:discriminant type))))))
                                                               :created-at at))))))

(with-gate ("junk under a ledger's tag on the relay: the dispute runs, its winner is seated, and an outsider reads the ledger")
  (let* ((w (acquired-world "rp-junk" :before-confiscation (lambda (w ms) (declare (ignore ms)) (publish-junk w))))
         (out (add-outsider w 50)) (win (winner w)))
    (check "the vault is confiscated and a member wins it" win)
    (publish-junk w 2000000000)
    (check "the relays' reads pass it by" (nd::ledger-updates-from-relays out (w-id w)))
    (drive-all w 4)
    (check "the winner is seated, an outsider among its members" (and win (settled-p w win) (settled-p w out)))
    (let ((late (add-outsider w 51 :advertise nil)))
      (check "one that holds nothing of it follows it from the relays"
             (equalp (lg:ledger-chain-tip (nd:record-ledger (nd::follow-ledger late (w-id w))))
                     (lg:ledger-chain-tip (nd:record-ledger (base win w)))))
      (check "and a member it names finds itself named" (nd::quorum-names-us-p out (w-id w)))
      (check "one it does not name does not" (not (nd::quorum-names-us-p late (w-id w)))))))

;;; 1. The stranger's sequence 0.

(with-gate ("a stranger's sequence 0 on the relay: the dispute runs, and an honest confiscation signer is not convicted")
  ;; a live dispute, the event on the relay before the confiscation
  (let ((w (acquired-world "rp-live" :before-confiscation (lambda (w ms) (declare (ignore ms)) (publish-as-stranger w (strangers-seq0 (w-id w)))))))
    (check "the vault is confiscated and a member wins it" (winner w)))
  ;; the confiscation is honest and confirmed; a lapsed challenge of it names a signer
  (let* ((w (acquired-world "rp-verdict")) (id (w-id w)) (win (winner w))
         (claim (op:field (op:update-op (nd::record-latest (winner-fork w win) :dispute-acquire)) :claim-txid))
         (conf (first (gethash (btx:txin-prev-hash (elt (btx:tx-inputs (first (gethash claim (w-txs w)))) 0)) (w-txs w))))
         (h (second (gethash (btx:tx-txid conf) (w-txs w)))) (real (w-block h)) (late (u:sha256 (hx "1a7e")))
         (prevouts (map 'vector (lambda (in) (let ((u (gethash (okey (btx:txin-prev-hash in) (btx:txin-prev-index in)) (w-utxos w)))) (cons (second u) (third u))))
                        (btx:tx-inputs conf)))
         (judge (nd:make-node :priv (tk 88888888888888888886) :bus (w-bus w) :height-fn (lambda () *height*)
                              :height-of-block (lambda (b) (cond ((equalp b real) h) ((equalp b late) (+ h 500)) (t nil)))
                              :tx-fn (lambda (txid) (let ((e (gethash txid (w-txs w)))) (and e (values (first e) (confs w txid)))))
                              :chain-fn (lambda (txid vout &optional m) (declare (ignore m)) (w-utxo w txid vout))
                              :output-in-block (w-output w)))
         (signer (find-if (lambda (m) (member (up:x-only (nd:node-pubkey m)) (fr::witness-signer-keys conf prevouts) :test #'equalp)) (w-nodes w)))
         (accuser (w:even-y-privkey (tk 77777777777777777771)))
         (challenge (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey accuser) :ledger-id (u:sha256 (hx "acc5")) :seq 7 :prev-hash (u:sha256 (hx "7e"))
                                                    :block-height 1 :block-hash (u:sha256 (hx "02"))
                                                    :message (op:encode-operation (list :type :quorum-challenge :challenged-ledger-id (u:hex->bytes id)
                                                                                        :challenged-txid (btx:tx-txid conf) :challenged-anchor (rot:anchor-of conf))))))
                      (up:sign-operator u accuser) u))
         (proof (fr:make-unauthorized-vault-spend-proof (nd:node-pubkey signer) (u:sha256 (hx "a11ce")) (u:hex->bytes id) 4 conf prevouts real
                                                        :challenge-update challenge :lapse-block-hash late)))
    (flet ((verdict () (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*) (clrhash (nd::node-vault-spend-verdicts judge))
             (multiple-value-list (nd::vault-spend-proof-verdict judge proof))))
      (check "an honest signer was picked" signer)
      (check-equal "the relay clean: the proof against the signer fails, the spend is answered" (verdict) '(nil "the spend is answered"))
      (publish-junk w 450)
      (check-equal "events that are no update on the relay: the same verdict" (verdict) '(nil "the spend is answered"))
      (publish-as-stranger w (strangers-seq0 id) 500)
      (check-equal "the stranger's event on the relay, older than everything: the same verdict" (verdict) '(nil "the spend is answered"))
      ;; a stranger's LedgerOpen under the id, and its DisputeAcquire below the vault's QuorumBegin
      ;; naming itself: read from the set, they made the spent vault another operator's
      (let* ((k (w:even-y-privkey (tk 424242424242424243))) (me (up:compressed-pubkey k))
             (mk (lambda (seq op) (let ((u (up:make-signed-update :operator-id me :ledger-id (u:hex->bytes id) :seq seq
                                                                  :prev-hash (u:sha256 (hx "5e")) :block-height 1 :block-hash (u:sha256 (hx "01"))
                                                                  :message (op:encode-operation op))))
                                    (up:sign-operator u k) u))))
        (publish-as-stranger w (funcall mk 0 (list :type :ledger-open :operator-id me :reserves-id "genesis:stranger" :genesis-block 1 :reserves-amount 1000 :collateral-amount 1000)) 400)
        (publish-as-stranger w (funcall mk 3 (list :type :dispute-acquire :new-custodian me :claim-txid (u:sha256 (hx "c1")) :new-reserves-address "bcrt1qx")) 400)
        (check-equal "a stranger's LedgerOpen and DisputeAcquire on the relay too: the same verdict" (verdict) '(nil "the spend is answered")))
      (let* ((ups (nd::ledger-updates-from-relays judge id)) (z (strangers-seq0 id)))
        (check "the relay now returns the stranger's update" (find (up:encode-update z) ups :key #'up:encode-update :test #'equalp))
        (dolist (order (list (cons z (remove (up:encode-update z) ups :key #'up:encode-update :test #'equalp)) (append ups (list z))))
          (check "custody is the same wherever the stranger's update stands"
                 (equalp (nd::custody-operator (nd::custody-of order))
                         (nd::custody-operator (nd::custody-of (remove (up:encode-update z) ups :key #'up:encode-update :test #'equalp))))))
        (check "alone it is nobody's ledger" (null (nd::custody-of (list z))))))))

;;; 1b. The accused's own QuorumBegin beside its chain, while its members dispute it.
;;;     A guard, not a regression test: our builder reads its own replica, so this passed before
;;;     UPDATES-OF-SPENT-VAULT too.  The judge, which reads the relay, is what failed (gates above).

(defun strange-quorum (w seq)
  "A QuorumBegin W's operator signs at SEQ beside (or past) its chain, cosigned by nobody and seating keys
   of its own, and the entry of one of them on it.  Both are published."
  (let* ((op (first (w-nodes w))) (rec (nd:find-record op (w-id w))) (k (w:even-y-privkey (tk 424242424242424301))) (me (up:compressed-pubkey k)))
    (flet ((mk (who key seq prev o)
             (let ((u (up:make-signed-update :operator-id who :ledger-id (u:hex->bytes (w-id w)) :seq seq :prev-hash prev :block-height *height*
                                             :block-hash (w-block *height*) :message (op:encode-operation o))))
               (up:sign-operator u key) (assert (up:authentic-p u)) u)))
      (let* ((qb (mk (nd:node-pubkey op) (nd::node-priv op) seq (up:chain-hash (nd::record-update-at rec (1- seq)))
                     (lg::op-with (op:update-op (nd::record-latest rec :quorum-begin)) :quorum-members (list me))))
             (enter (mk me k (1+ seq) (up:chain-hash qb) (list :type :dispute-enter :last-valid-sequence seq :reason "quorum_expired"
                                                               :anchor-block-hash (w-block *height*) :anchor-block-height *height*))))
        (publish-as-stranger w qb) (publish-as-stranger w enter)
        (list qb enter)))))

(with-gate ("a QuorumBegin the accused signs during its dispute stops no confiscation")
  (dolist (beside '(0 1))
    (let* ((at nil) (w (acquired-world (format nil "rp-strange~a" beside)
                                       :before-confiscation
                                       (lambda (w ms) (declare (ignore ms))
                                         (let ((tip (up:update-seq (first (nd:record-history (nd:find-record (first (w-nodes w)) (w-id w)))))))
                                           (setf at (strange-quorum w (+ tip beside))))))))
      (check (format nil "it is authentic and on the relay (~a past the tip)" beside)
             (let ((got (nd::ledger-updates-from-relays (second (w-nodes w)) (w-id w)))) (every (lambda (u) (find (up:chain-hash u) got :key #'up:chain-hash :test #'equalp)) at)))
      (check (format nil "the vault is confiscated and a member wins it (~a past the tip)" beside) (winner w)))))

;;; 2. Parity copies.

(with-gate ("a copy with a parity byte flipped hides no update: a reader's chain, a wallet, a replica")
  (let ((cosigner-copies 0))
    (dolist (name '("the lock a majority cosigned, among the forged ones" "a ledger a member disputed and acquired"))
      (multiple-value-bind (id us) (chain-case name)
        (multiple-value-bind (l chain) (nd:verified-ledger us id)
          (check (format nil "~a: the chain is read" name) l)
          (let ((tip (lg:ledger-sequence l)) (operator (lg:ledger-operator-key l)) (every '()) (bad '()))
            (dolist (u chain)
              (dolist (f (parity-copies-of u))
                (push f every)
                (when (equalp (up:update-operator-id f) (up:update-operator-id u)) (incf cosigner-copies))
                (dolist (order (list (cons f us) (append us (list f))))
                  (multiple-value-bind (l2 c2) (nd:verified-ledger order id)
                    (unless (and l2 (chain= c2 chain) (equalp (lg:ledger-operator-key l2) operator))
                      (push (list :reader (up:update-seq u) (and l2 (lg:ledger-sequence l2))) bad))))
                ;; off a relay, as a wallet reads: the copy older than the update, and newer
                (dolist (at '(500 2000))
                  (let ((bus (bus:make-mock-bus)) (pub (w:nostr-keypair (tk 4242424242424242))))
                    (dolist (x us) (bus:bus-publish bus (w:update-event pub x :created-at 1000)))
                    (bus:bus-publish bus (w:update-event pub f :created-at at))
                    (multiple-value-bind (l3 c3) (nd:wallet-ledger (nd:make-wallet :priv (tk 5151515151515151) :bus bus) id)
                      (unless (and l3 (= (lg:ledger-sequence l3) tip) (chain= c3 chain) (equalp (lg:ledger-operator-key l3) operator))
                        (push (list :wallet at (up:update-seq u) (and l3 (lg:ledger-sequence l3))) bad)))))))
            (check (format nil "~a: every update has a copy" name) (>= (length every) (length chain)))
            (check-equal (format nil "~a: no copy, first or last, changes what a reader or a wallet holds" name) bad '())
            (multiple-value-bind (l4 c4) (nd:verified-ledger (append every us) id)
              (check (format nil "~a: nor do all ~a copies at once, before the updates" name (length every))
                     (and l4 (chain= c4 chain))))
            ;; a wallet that read the copy first and the update on a later read
            (let ((bus (bus:make-mock-bus)) (pub (w:nostr-keypair (tk 4242424242424242)))
                  (wal nil) (last (car (last chain))))
              (setf wal (nd:make-wallet :priv (tk 5151515151515151) :bus bus))
              (dolist (x (butlast chain)) (bus:bus-publish bus (w:update-event pub x :created-at 1000)))
              (dolist (f (parity-copies-of last)) (bus:bus-publish bus (w:update-event pub f :created-at 1000)))
              (let ((l5 (nd:wallet-ledger wal id)))
                ;; the copy is the update (until 2026-12-23 the wallet was one short here: VERIFIED-LEDGER did not restore)
                (check (format nil "~a: a wallet that has only copies of the tip reads the tip" name) (and l5 (= (lg:ledger-sequence l5) tip))))
              (bus:bus-publish bus (w:update-event pub last :created-at (+ 10 (get-universal-time))))
              (let ((l6 (nd:wallet-ledger wal id :refresh t)))
                (check (format nil "~a: and takes the tip when it comes" name) (and l6 (= (lg:ledger-sequence l6) tip)))))))))
    (check "a cosigner's copy was among them" (plusp cosigner-copies)))
  ;; a replica: handed the copies and then the update; and behind, the relay holding both
  (multiple-value-bind (id us) (chain-case "the lock a majority cosigned, among the forged ones")
    (let ((chain (nth-value 1 (nd:verified-ledger us id))))
      (loop for k from 1 below (length chain)
            do (dolist (how (if (> k 1) '(:live :catch-up :held) '(:live :catch-up)))   ; held: past a replica that holds something
                 (let* ((bus (bus:make-mock-bus))
                        (d (nd:make-node :priv (tk 77777777777777777771) :bus bus :height-fn (lambda () 40)))
                        (rec (nd::make-record :id-hex id :ledger (lg:make-ledger)))
                        (pub (w:nostr-keypair (tk 4242424242424242)))
                        (u (nth k chain)) (copies (parity-copies-of u)))
                   (setf (gethash id (nd:node-ledgers d)) rec)
                   (let ((nd::*replaying* t)) (dolist (x (subseq chain 0 (if (eq how :held) (1- k) k))) (nd::accept-update d rec x)))
                   (ecase how
                     (:live (dolist (x (append copies (list u))) (ignore-errors (nd::handle-update d (w:update-event pub x)))))
                     (:catch-up (dolist (x (append copies (list u))) (bus:bus-publish bus (w:update-event pub x :created-at 1000)))
                      (nd::catch-up d rec))
                     ;; ahead of its predecessor: the copies and the update are held, then the gap closes
                     (:held (dolist (x (append copies (list u))) (ignore-errors (nd::handle-update d (w:update-event pub x))))
                      (ignore-errors (nd::handle-update d (w:update-event pub (nth (1- k) chain))))))
                   (unless (and (= (lg:ledger-sequence (nd:record-ledger rec)) k) (null (gethash id (nd::node-refused d))))
                     (check (format nil "a replica, ~a, takes seq ~a past its ~a copies (it is at ~a)" how k (length copies)
                                    (lg:ledger-sequence (nd:record-ledger rec)))
                            nil)))))
      (check "a replica takes every update past its copies: live, by catch-up, and held ahead of a gap" t))))

;;; The shared vector: sets of updates as a relay may return them, and what a reader holds.

(defun poison-cases ()
  (let ((out '()))
    (dolist (name '("the lock a majority cosigned, among the forged ones" "a ledger a member disputed and acquired"))
      (multiple-value-bind (id us) (chain-case name)
        (let* ((chain (nth-value 1 (nd:verified-ledger us id)))
               (z (strangers-seq0 id))
               (copies (loop for u in chain append (parity-copies-of u))))
          (loop for (what . set) in (list (cons "a stranger's update at sequence 0, first" (cons z us))
                                          (cons "a stranger's update at sequence 0, last" (append us (list z)))
                                          (cons "every parity copy of every update, first" (append copies us))
                                          (cons "every parity copy of every update, last" (append us copies))
                                          (cons "the stranger's update and every parity copy, first" (cons z (append copies us))))
                do (push (list (format nil "~a: ~a" name what) id set chain) out)))))
    (nreverse out)))

(defun read-summary (id set)
  "What a reader holds of ID from SET: (values chain-hex operator-hex tip custody-operator-hex)."
  (multiple-value-bind (l chain) (nd:verified-ledger set id)
    (values (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) chain)
            (and l (u:bytes->hex (lg:ledger-operator-key l))) (and l (lg:ledger-sequence l))
            (let ((c (nd::custody-of set))) (and c (u:bytes->hex (nd::custody-operator c)))))))

(when (uiop:getenv "CL_DEPOSITS_WRITE_READER_POISON_VECTORS")
  (with-open-file (o (vector-path "reader_poison.json") :direction :output :if-exists :supersede)
    (write-string
     (w:json
      (w:json-object
       "description" "What a reader takes from a set of updates anyone can add to (shared cl-deposits / deposits-rust; generated by cl-deposits, inspect/reader-poison-test.lisp, from verified_chain.json). updates: the set, in the order given (a reader must reach the same result in any order). A stranger's update at sequence 0 is authentic (signed by the key it names) and is not the LedgerOpen the ledger id derives from. A parity copy is an update with the parity byte of its operator key or of cosigner keys flipped: same content hash, same chain hash, signatures verify, but the key is not the seated one. Expected: chain (the verified chain, whole encodings: the genuine updates, never a copy), operator and tip of the verified ledger, custody_operator (the operator in force by the custody of the whole set)."
       "cases" (coerce (loop for (name id set chain) in (poison-cases)
                             collect (multiple-value-bind (hexes operator tip custody) (read-summary id set)
                                       (assert (equal hexes (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) chain)))
                                       (w:json-object "name" name "ledger_id" id
                                                      "updates" (coerce (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) set) 'vector)
                                                      "chain" (coerce hexes 'vector) "operator" operator "tip" tip "custody_operator" custody)))
                       'vector)))
     o)))

(with-gate ("reader_poison.json: what a reader holds of each set")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "reader_poison.json")))))
    (check-equal "ten cases" (length (gethash "cases" v)) 10)
    (loop for c across (gethash "cases" v)
          do (let ((set (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c))))
               (dolist (order (list set (reverse set)))
                 (multiple-value-bind (hexes operator tip custody) (read-summary (gethash "ledger_id" c) order)
                   (check (format nil "~a~a" (gethash "name" c) (if (eq order set) "" " (reversed)"))
                          (and (equal hexes (coerce (gethash "chain" c) 'list)) (equal operator (gethash "operator" c))
                               (eql tip (gethash "tip" c)) (equal custody (gethash "custody_operator" c))))))))))

(with-gate ("DEP-06 an acquisition whose claim never landed neither seats an armer nor stops a confiscation")
  ;; A November deposits-rust build took two armers that stood on one, and no judge rebuilds that (regtest
  ;; cb8c96d5).  The first member signs one for a claim nobody has seen, and a QuorumBegin past it; the third
  ;; enters and arms on it.  Until 2026-12-17 every other member's reading followed them, found no arm of
  ;; the dispute, and nobody confiscated: one member saved a thieving operator.
  (dolist (lone '(nil t))
   (let* ((w (acquired-world (format nil "dead-claim~a" lone) :before-confiscation
              (lambda (w ms)
                (let* ((id (w-id w)) (first* (first ms)) (third* (third ms)) (fork (nd:find-fork first* id (nd:node-pubkey first*)))
                       (tip (first (nd:record-history fork))) (base-seq (lg:ledger-sequence (nd:record-ledger (nd:find-record (second ms) id))))
                       (arm-op (op:update-op (nth-value 0 (nd::fork-op (nd:find-fork third* id (nd:node-pubkey third*)) :dispute-armed))))
                       (sign (lambda (n prev op)
                               (let ((u (up:make-signed-update :operator-id (nd:node-pubkey n) :ledger-id (u:hex->bytes id) :seq (1+ (up:update-seq prev))
                                                               :prev-hash (up:chain-hash prev) :block-height (up:update-block-height tip)
                                                               :block-hash (up:update-block-hash tip) :message (op:encode-operation op))))
                                 (up:sign-operator u (nd::node-priv n))
                                 (bus:bus-publish (w-bus w) (w:update-event (nd::node-keypair n) u)) u)))
                       (acquire (funcall sign first* tip (list :type :dispute-acquire :new-custodian (nd:node-pubkey first*)
                                                               :claim-txid (u:sha256 (hx "dead")) :new-reserves-address "bcrt1qneverlanded")))
                       (enter (funcall sign third* acquire (list :type :dispute-enter :last-valid-sequence (up:update-seq acquire) :reason "quorum_expired"))))
                  (funcall sign third* enter (lg::op-with arm-op :commitment-hash (make-array 20 :element-type '(unsigned-byte 8) :initial-element 7)))
                  ;; its own QuorumBegin, over the vault that is there, seats it on every replica were the claim counted
                  (funcall sign first* acquire (lg::op-with (op:update-op (nd::record-latest (nd:find-record (second ms) id) :quorum-begin)) :quorum-expiry 5000))
                  (check "each holds that QuorumBegin" (nd::rotated-acquire-p (nd:find-fork (second ms) id (nd:node-pubkey first*))))
                  (when lone                ; a second one enters on it too: what the two armers of cb8c96d5 did
                    (funcall sign (second ms) (funcall sign (second ms) acquire (list :type :dispute-enter :last-valid-sequence (up:update-seq acquire) :reason "quorum_expired")) arm-op))
                  (check-equal "no member's replica follows it" (lg:ledger-sequence (nd:record-ledger (nd:find-record (second ms) id))) base-seq)))))
         (id (w-id w))
         ;; the claim that landed, on its author's own fork: WINNER-FORK may be the dead one's
         (claim (loop for n in (rest (w-nodes w)) for f = (nd:find-fork n id (nd:node-pubkey n)) for u = (and f (nd::record-latest f :dispute-acquire))
                      for c = (and u (op:field (op:update-op u) :claim-txid)) when (and c (gethash c (w-txs w))) return c))
         (conf (first (gethash (btx:txin-prev-hash (elt (btx:tx-inputs (first (gethash claim (w-txs w)))) 0)) (w-txs w))))
         (h (second (gethash (btx:tx-txid conf) (w-txs w))))
         (judge (nd:make-node :priv (tk 88888888888888888886) :bus (w-bus w) :height-fn (lambda () *height*)
                              :tx-fn (lambda (txid) (let ((e (gethash txid (w-txs w)))) (and e (values (first e) (confs w txid)))))
                              :chain-fn (lambda (txid vout &optional m) (declare (ignore m)) (w-utxo w txid vout)) :output-in-block (w-output w))))
    (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
    (check "and what they confiscated a judge excuses" (nd::rebuilt-confiscation-p judge id conf :spend-height h)))))

(with-gate ("a junk-signed update on the relay changes no confiscation verdict")
  ;; the confiscation is honest and confirmed; a lapsed challenge of it names a signer
  (let* ((w (acquired-world "rp-verdict")) (id (w-id w)) (win (winner w))
         (claim (op:field (op:update-op (nd::record-latest (winner-fork w win) :dispute-acquire)) :claim-txid))
         (conf (first (gethash (btx:txin-prev-hash (elt (btx:tx-inputs (first (gethash claim (w-txs w)))) 0)) (w-txs w))))
         (h (second (gethash (btx:tx-txid conf) (w-txs w)))) (real (w-block h)) (late (u:sha256 (hx "1a7e")))
         (prevouts (map 'vector (lambda (in) (let ((u (gethash (okey (btx:txin-prev-hash in) (btx:txin-prev-index in)) (w-utxos w)))) (cons (second u) (third u))))
                        (btx:tx-inputs conf)))
         (judge (nd:make-node :priv (tk 88888888888888888886) :bus (w-bus w) :height-fn (lambda () *height*)
                              :height-of-block (lambda (b) (cond ((equalp b real) h) ((equalp b late) (+ h 500)) (t nil)))
                              :tx-fn (lambda (txid) (let ((e (gethash txid (w-txs w)))) (and e (values (first e) (confs w txid)))))
                              :chain-fn (lambda (txid vout &optional m) (declare (ignore m)) (w-utxo w txid vout))
                              :output-in-block (w-output w)))
         (signer (find-if (lambda (m) (member (up:x-only (nd:node-pubkey m)) (fr::witness-signer-keys conf prevouts) :test #'equalp)) (w-nodes w)))
         (accuser (w:even-y-privkey (tk 77777777777777777771)))
         (challenge (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey accuser) :ledger-id (u:sha256 (hx "acc5")) :seq 7 :prev-hash (u:sha256 (hx "7e"))
                                                    :block-height 1 :block-hash (u:sha256 (hx "02"))
                                                    :message (op:encode-operation (list :type :quorum-challenge :challenged-ledger-id (u:hex->bytes id)
                                                                                        :challenged-txid (btx:tx-txid conf) :challenged-anchor (rot:anchor-of conf))))))
                      (up:sign-operator u accuser) u))
         (proof (fr:make-unauthorized-vault-spend-proof (nd:node-pubkey signer) (u:sha256 (hx "a11ce")) (u:hex->bytes id) 4 conf prevouts real
                                                        :challenge-update challenge :lapse-block-hash late)))
    (flet ((verdict () (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*) (clrhash (nd::node-vault-spend-verdicts judge))
             (multiple-value-list (nd::vault-spend-proof-verdict judge proof))))

      (let* ((bus (w-bus w)) (saved (copy-list (bus:mock-bus-events bus)))
             (op (first (w-nodes w))) (rec (nd:find-record op id))
             (k (w:even-y-privkey (tk 424242424242424247))) (me (up:compressed-pubkey k))
             (zero (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))
             (honest (find-if (lambda (m) (nd:find-fork m id (nd:node-pubkey m))) (rest (w-nodes w))))
             (enter (nth-value 0 (nd::fork-op (nd:find-fork honest id (nd:node-pubkey honest)) :dispute-enter)))
             (lvs (op:field (op:update-op enter) :last-valid-sequence))
             (mk (lambda (by priv seq prev op &key junk (height 1))
                   (let ((u (up:make-signed-update :operator-id by :ledger-id (u:hex->bytes id) :seq seq :prev-hash prev
                                                   :block-height height :block-hash (u:sha256 (hx "01")) :message (op:encode-operation op))))
                     (if junk (setf (up::update-operator-sig u) (make-array 64 :element-type '(unsigned-byte 8) :initial-element 7))
                         (up:sign-operator u priv))
                     u)))
             (pub (lambda (u) (bus:bus-publish bus (if (ignore-errors (op:update-op u))
                                                        (w:update-event (w:nostr-keypair (tk 4242)) u :created-at 900)
                                                        (cl-nostr.event:build-event (w:nostr-keypair (tk 4242)) w:+kind-update+ (u:base64-encode (up:encode-update u))
                                                                                    :created-at 900 :tags (list (list "d" (subseq id 0 16)) (list "n" (princ-to-string (up:update-seq u))))))))))
        (declare (ignorable zero me k))
        (flet ((try (name &rest us)
                 (setf (bus:mock-bus-events bus) (copy-list saved))
                 (dolist (u us) (funcall pub u))
                 (check-equal name (handler-case (verdict) (error (e) (list :error (princ-to-string e))))
                              (list nil "the spend is answered"))))
          (try "with nothing added, the lapsed challenge of the honest confiscation is answered")
          ;; each of these has a signature that verifies under no key; the relay read drops them
          (try "a junk-signed later DisputeEnter naming an honest member convicts nobody"
               (funcall mk (nd:node-pubkey honest) nil (+ lvs 50) (u:sha256 (hx "bb")) (list :type :dispute-enter :last-valid-sequence lvs :reason "quorum_expired") :junk t))
          (try "a junk-signed sibling at the fork point naming the operator does not cut the judge's chain"
               (funcall mk (nd:node-pubkey op) nil lvs (up:update-prev-hash (nd::record-update-at rec lvs)) (list :type :deposit-close :deposit-id (op:deposit-id "pk(y)")) :junk t))
          (try "nor one at sequence 2"
               (funcall mk (nd:node-pubkey op) nil 2 (up:update-prev-hash (nd::record-update-at rec 2)) (list :type :deposit-close :deposit-id (op:deposit-id "pk(y)")) :junk t))
          (try "a junk-signed copy of the LedgerOpen changes nothing"
               (let ((c (up:decode-update (up:encode-update (nd::record-update-at rec 0)))))
                 (setf (up::update-operator-sig c) (make-array 64 :element-type '(unsigned-byte 8) :initial-element 7)) c))
          (try "a stranger's own DisputeEnter at the fork point changes nothing"
               (funcall mk me k (1+ lvs) (up:chain-hash (nd::record-update-at rec lvs)) (list :type :dispute-enter :last-valid-sequence lvs :reason "quorum_expired")))
          ;; anyone signs an operation that does not decode: its type is its first bytes, and the judges read
          ;; the fields of these.  One made every judge fail, which left the challenge unanswered.
          (let ((relay (nd::ledger-updates-from-relays judge id)))
            (dolist (type '(:dispute-enter :quorum-begin :dispute-armed :dispute-acquire :dispute-yield :deposit-open))
              ;; beside each update of the type (the first alone hid a member's arm chained to another's
              ;; entry, which depended on the relay's order: review 2026-12-23)
              (dolist (like (remove type relay :key #'op:update-type :test-not #'eq))
               (let ((m (up:update-message like)))
                (loop for (name by priv) in (list (list "a stranger" me k) (list "a member" (nd:node-pubkey honest) (nd::node-priv honest))
                                                  (list "the accused" (nd:node-pubkey op) (nd::node-priv op)))
                      do (let ((u (up:make-signed-update :operator-id by :ledger-id (u:hex->bytes id) :seq (up:update-seq like) :prev-hash (up:update-prev-hash like)
                                                         :block-height (up:update-block-height like) :block-hash (u:sha256 (hx "01")) :message (subseq m 0 (min 6 (1- (length m)))))))
                           (up:sign-operator u priv)
                           (check "it does not decode" (and (eq (op:update-type u) type) (not (ignore-errors (op:update-op u)))))
                           (try (format nil "a ~(~a~) that does not decode, signed by ~a, changes nothing" type name) u)
                           ;; and the rebuild itself, which the verdict above may not reach (review 2026-12-22: in a
                           ;; world with per-ledger keys it did, and failed on a TLV error)
                           (check-equal (format nil "the rebuild, with a ~(~a~) by ~a that does not decode, beside seq ~a by ~a" type name (up:update-seq like) (subseq (u:bytes->hex (up:update-operator-id like)) 0 8))
                                        (handler-case (nd::rebuilds-p judge id conf (nd::updates-of-spent-vault (append relay (list u)) conf h) h)
                                          (error (e) (list :error (princ-to-string e))))
                                        t)
                           ;; in any order (DEP-02): the same set reversed and shuffled
                           (check-equal (format nil "the rebuild in other orders, with a ~(~a~) by ~a that does not decode" type name)
                                        (loop for order in (list* (reverse (append relay (list u)))
                                                                  ;; in sequence order, those at one sequence the other way round
                                                                  (stable-sort (reverse (append relay (list u))) #'< :key #'up:update-seq)
                                                                  (loop for seed from 1 to 3 collect (rp-shuffled (append relay (list u)) seed)))
                                              collect (handler-case (nd::rebuilds-p judge id conf (nd::updates-of-spent-vault order conf h) h)
                                                        (error (e) (list :error (princ-to-string e)))))
                                        (list t t t t t))
                           ;; below its author's own: whoever looks for its first of that type finds this one
                           (let ((low (up:make-signed-update :operator-id by :ledger-id (u:hex->bytes id) :seq 1 :prev-hash (u:sha256 (hx "77"))
                                                             :block-height 1 :block-hash (u:sha256 (hx "01")) :message (up:update-message u))))
                             (up:sign-operator low priv)
                             (try (format nil "nor one below all of its own, a ~(~a~) by ~a" type name) low))))))))
          ;; these are the accused operator's own, signed after the confiscation: the judge's chain is
          ;; the one the dispute forked from, not "the LedgerOpen's until it forks"
          (try "the accused signing a second update at sequence 2 afterwards does not void the confiscation"
               (funcall mk (nd:node-pubkey op) (nd::node-priv op) 2 (up:update-prev-hash (nd::record-update-at rec 2)) (list :type :deposit-close :deposit-id (op:deposit-id "pk(y)"))))
          (try "nor one at the fork point"
               (funcall mk (nd:node-pubkey op) (nd::node-priv op) lvs (up:update-prev-hash (nd::record-update-at rec lvs)) (list :type :deposit-close :deposit-id (op:deposit-id "pk(y)"))))
          ;; a QuorumBegin of the accused's that is no part of that chain governs nothing: it would name
          ;; another vault, other members, and another Q for who may dispute
          (let* ((qb (op:update-op (nd::record-latest rec :quorum-begin :below (1+ lvs)))) (strange (u:sha256 (hx "5a")))
                 (other (lg::op-with (lg::op-with qb :new-outpoint-txid strange) :quorum-members (list me))))
            (try "nor does its QuorumBegin of another vault, chained at the fork point"
                 (funcall mk (nd:node-pubkey op) (nd::node-priv op) lvs (up:update-prev-hash (nd::record-update-at rec lvs)) other))
            (try "nor one chained to nothing there"
                 (funcall mk (nd:node-pubkey op) (nd::node-priv op) lvs strange other))
            (try "nor one for the vault that was there, with a member of its own"
                 (funcall mk (nd:node-pubkey op) (nd::node-priv op) lvs strange (lg::op-with qb :quorum-members (list me))))
            ;; and one that seats keys of its own, one of which then enters on it; or a seated member does
            (let* ((socks (cons me (loop for i from 1 to 2 collect (up:compressed-pubkey (w:even-y-privkey (tk (+ 424242424242424300 i)))))))
                   (prev-at (up:update-prev-hash (nd::record-update-at rec lvs))) (past (up:chain-hash (nd::record-update-at rec lvs)))
                   (member (find-if (lambda (m) (and (nd:find-fork m id (nd:node-pubkey m)) (not (eq m honest)))) (rest (w-nodes w))))
                   (close (list :type :deposit-close :deposit-id (op:deposit-id "pk(y)")))
                   (hs (list 1 (up:update-block-height enter))))
              (flet ((sib (seq prev o h) (funcall mk (nd:node-pubkey op) (nd::node-priv op) seq prev o :height h))
                     (enters (who key u h) (funcall mk who key (1+ (up:update-seq u)) (up:chain-hash u) (list :type :dispute-enter :last-valid-sequence (up:update-seq u) :reason "quorum_expired") :height h)))
                (dolist (h hs)
                  (loop for (what o) in (list (list "another vault" (lg::op-with other :quorum-members socks)) (list "the same vault" (lg::op-with qb :quorum-members socks)))
                        do (loop for (where seq prev) in (list (list "at the fork point" lvs prev-at) (list "past it" (1+ lvs) past))
                                 for fake = (sib seq prev o h)
                                 do (try (format nil "nor does a key it seats in a QuorumBegin of its own ~a (~a, at ~a)" where what h) fake (enters me k fake h))))
                  (loop for (where seq prev) in (list (list "at the fork point" lvs prev-at) (list "past it" (1+ lvs) past))
                        do (loop for (what o) in (list (list "an update" close) (list "a QuorumBegin" (lg::op-with other :quorum-members socks)))
                                 for fake = (sib seq prev o h)
                                 do (try (format nil "nor does a member's entry on ~a it signed ~a (at ~a)" what where h) fake (enters (nd:node-pubkey member) (nd::node-priv member) fake h))))))))
          ;; a copy of any update with a parity byte flipped (review 2026-12-22, found by a peer agent): it
          ;; verifies, since the signature is over the x-only key, and anyone makes one from public data.
          ;; One copy of the operator's, or a member's, made the judge convict the honest signer.
          (setf (bus:mock-bus-events bus) (copy-list saved))
          (let* ((forks (loop for n in (rest (w-nodes w)) for f = (nd:find-fork n id (nd:node-pubkey n)) when f collect f))
                 (all (remove-duplicates (append (reverse (nd:record-history rec)) (loop for f in forks append (nd::fork-own-segment f))
                                                 (nd::ledger-updates-from-relays judge id))
                                         :key #'up:encode-update :test #'equalp)))
            (dolist (u all)
              (dolist (c (parity-copies-of u))
                (try (format nil "one parity copy (~:[cosigners'~;the operator's~] key) of seq ~a, a ~(~a~) by ~a, changes nothing"
                             (not (equalp (up:update-operator-id c) (up:update-operator-id u)))
                             (up:update-seq u) (ignore-errors (op:update-type u)) (subseq (u:bytes->hex (up:update-operator-id u)) 0 8))
                     c))))
          ;; a node that holds no replica reads another ledger's chain, never the set under its tag
          (setf (bus:mock-bus-events bus) (copy-list saved))
          (let ((fresh (nd:make-node :priv (tk 424242424242424251) :bus bus))
                (theirs (funcall mk me k 3 (up:chain-hash (nd::record-update-at rec 2)) (list :type :deposit-close :deposit-id (op:deposit-id "pk(z)")))))
            (funcall pub theirs)
            (check "the relay holds the stranger's update under the ledger's tag"
                   (find me (nd::ledger-updates-from-relays fresh id) :key #'up:update-operator-id :test #'equalp))
            (check "a ledger not held is read as its chain: the stranger's update is no part of it"
                   (let ((h (nd::receiver-history fresh id)))
                     (and h (notany (lambda (u) (equalp (up:update-operator-id u) me)) h))))
            ;; a junk-signed update naming the operator at a huge sequence is not the relay's tip
            (let ((before (nd::relay-tip-seq fresh id (nd:node-pubkey op))))
              (funcall pub (funcall mk (nd:node-pubkey op) nil 5000000 (u:sha256 (hx "cc")) (list :type :deposit-close :deposit-id (op:deposit-id "pk(y)")) :junk t))
              (check-equal "a junk-signed update at a huge sequence does not move the relay's tip" (nd::relay-tip-seq fresh id (nd:node-pubkey op)) before)))
          (setf (bus:mock-bus-events bus) saved)
          (check "the whole-ledger relay read returns no update whose signature does not verify"
                 (progn (funcall pub (funcall mk (nd:node-pubkey op) nil 2 (up:update-prev-hash (nd::record-update-at rec 2)) (list :type :deposit-close :deposit-id (op:deposit-id "pk(y)")) :junk t))
                        (every #'up:authentic-p (nd::ledger-updates-from-relays judge id)))))))))

;;; inspect/vectors/confiscation_sibling.txt (shared with deposits-rust): authorised_confiscation.txt
;;; plus `sibling <name> <update>` lines, each an authentic update of the accused operator that is
;;; no part of the chain the dispute forked from.  Written here when
;;; CL_DEPOSITS_WRITE_READER_POISON_VECTORS is set (the operator's key is a test key); checked by
;;; inspect/lottery-test.lisp and deposits-rust (confiscation_rebuild).
(when (uiop:getenv "CL_DEPOSITS_WRITE_READER_POISON_VECTORS")
  (let* ((lines (with-open-file (in (vector-path "authorised_confiscation.txt"))
                  (loop for l = (read-line in nil) while l collect l)))
         (updates (loop for l in lines when (and (> (length l) 7) (string= (subseq l 0 7) "update "))
                        collect (up:decode-update (u:hex->bytes (subseq l 7)))))
         (kv (lambda (k) (let ((l (find-if (lambda (l) (and (> (length l) (length k)) (string= (subseq l 0 (1+ (length k))) (format nil "~a " k)))) lines)))
                           (subseq l (1+ (length k))))))
         (spend (parse-integer (funcall kv "spend_height")))
         (priv (tk 11111111111111111111)) (op (up:compressed-pubkey priv))
         (custody (nd::custody-of updates))
         (chain (sort (remove-if-not (lambda (u) (nd::custody-on-chain-p custody u)) updates) #'< :key #'up:update-seq))
         (fork (reduce #'max (loop for u in updates when (eq (ignore-errors (op:update-type u)) :dispute-enter)
                                   collect (op:field (op:update-op u) :last-valid-sequence))))
         (at (lambda (seq) (find seq chain :key #'up:update-seq)))
         (n 0)
         (sib (lambda (seq height &optional prev)
                (let ((u (up:make-signed-update :operator-id op :ledger-id (up:update-ledger-id (first chain)) :seq seq
                                                :prev-hash (or prev (up:update-prev-hash (funcall at seq))
                                                               (up:chain-hash (funcall at (1- seq))))
                                                :block-height height :block-hash (u:sha256 (hx "01"))
                                                :message (op:encode-operation (list :type :deposit-close :deposit-id (op:deposit-id (format nil "pk(sibling~a)" (incf n))))))))
                  (up:sign-operator u priv) u)))
         (early (up:update-block-height (funcall at 1))))
    (assert (equalp op (up:update-operator-id (first chain))))
    (assert (funcall at fork))
    (let* ((s2 (funcall sib 2 early))
           (out (list (cons "below_before" s2)
                      (cons "below_between" (funcall sib 3 (1- spend)))
                      (cons "below_after" (funcall sib 2 (+ spend 10)))
                      (cons "at_before" (funcall sib fork early))
                      (cons "at_between" (funcall sib fork (1- spend)))
                      (cons "at_after" (funcall sib fork (+ spend 10)))
                      (cons "above_before" (funcall sib (1+ fork) early (up:chain-hash (funcall at fork))))
                      (cons "above_after" (funcall sib (1+ fork) (+ spend 10) (up:chain-hash (funcall at fork))))
                      ;; a second chain: built on the sibling at 2
                      (cons "on_a_sibling" (funcall sib 3 (+ spend 10) (up:chain-hash s2))))))
      (with-open-file (o (vector-path "confiscation_sibling.txt") :direction :output :if-exists :supersede)
        (format o "# DEP-06 \"Authorised confiscation\" (shared cl-deposits / deposits-rust), generated by cl-deposits~%")
        (format o "# (inspect/reader-poison-test.lisp): authorised_confiscation.txt's dispute (fork point ~a), then updates~%" fork)
        (format o "# the accused operator signed beside its chain. `sibling <name> <update>`: <where>_<when>, where =~%")
        (format o "# its sequence against the fork point, when = its block height against the dispute (before it,~%")
        (format o "# between the arms and the confiscation, after the confiscation's block); on_a_sibling builds on~%")
        (format o "# below_before. Every case holds with any one sibling added to the updates: the chain judged is~%")
        (format o "# the one the dispute's DisputeEnter chains to, back by hash links, never \"until it forks\".~%")
        (dolist (l lines) (unless (or (zerop (length l)) (char= (char l 0) #\#)) (format o "~a~%" l)))
        (dolist (s out) (format o "sibling ~a ~a~%" (car s) (u:bytes->hex (up:encode-update (cdr s)))))))))

;;; A window reads as the whole does (review 2026-12-23): a relay read of sequences FROM..TO need not hold the
;;; LedgerOpen, so its key forms come from what the reader's own record seats (HELD-SEATS).  With a parity copy of
;;; every update on the relay, each window of every node holding the ledger restores exactly the whole read's
;;; updates in that range.  Meaningful with CLD_TEST_ODD_Y=1 too: with 02 keys only, the even fallback is the
;;; genuine form and hides a window that was never seeded.
(with-gate ("a window of the relay reads as the whole: every node holding the ledger, every copy on the relay")
  ;; (the whole read is compared as a set: the copy a relay hands over first stands at its place among the
  ;; updates at its sequence, restored to the update it copies)
  (let* ((w (acquired-world "rp-window")) (id (w-id w))
         (holders (remove-if-not (lambda (n) (nd:find-record n id)) (w-nodes w)))
         (all (nd::ledger-updates-from-relays (first holders) id))
         (top (reduce #'max all :key #'up:update-seq)))
    (loop for u in all for i from 0 do (dolist (c (parity-copies-of u)) (publish-as-stranger w c (+ 2000 i))))
    (check "the ledger has updates past its LedgerOpen" (> top 3))
    (dolist (n holders)
      (let ((whole (nd::ledger-updates-from-relays n id)))
        (let* ((e-all (mapcar #'up:encode-update all)) (e-whole (mapcar #'up:encode-update whole))
               (extra (remove-if (lambda (e) (member e e-all :test #'equalp)) e-whole))
               (lost (remove-if (lambda (e) (member e e-whole :test #'equalp)) e-all)))
          (check-equal (format nil "~a: the whole read, with every copy on the relay, is the read without them" (subseq (nd:node-pubkey-hex n) 0 8))
                       (list (length extra) (length lost)
                             (mapcar (lambda (e) (let ((u (up:decode-update e))) (list (up:update-seq u) (op:update-type u) (subseq (u:bytes->hex (up:update-operator-id u)) 0 10)
                                                                                       (mapcar (lambda (c) (subseq (u:bytes->hex (up:cosig-pubkey c)) 0 4)) (up:update-cosignatures u)))))
                                     (append extra lost)))
                       (list 0 0 nil)))
        (loop for (from to) in (list (list 1 top) (list 2 (min top 4)) (list (max 1 (- top 2)) top) (list top top))
              do (check-equal (format nil "~a: sequences ~a..~a read alone are the whole read's" (subseq (nd:node-pubkey-hex n) 0 8) from to)
                              ;; as sets: updates at one sequence come in the order they arrived
                              (sort (mapcar #'up:encode-update (nd::ledger-updates-from-relays n id :from from :to to)) #'u:bytes<)
                              (sort (mapcar #'up:encode-update (remove-if-not (lambda (u) (<= from (up:update-seq u) to)) whole)) #'u:bytes<)))))))

;;; A relay that holds only the copy: each update's operator-flipped copy in its place, the LedgerOpen's among them
;;; (review 2026-12-23, the twin bus: a wallet's deposit_open said "no LedgerOpen that derives this ledger's id").
;;; VERIFIED-LEDGER restores what it is given (ONE-PER-UPDATE) and so reads the chain the updates make.
(with-gate ("a reader given only parity copies, the LedgerOpen's among them, reads the ledger")
  (dolist (name '("the lock a majority cosigned, among the forged ones" "a ledger a member disputed and acquired"))
    (multiple-value-bind (id us) (chain-case name)
      (multiple-value-bind (l chain) (nd:verified-ledger us id)
        (flet ((twin (u) (let ((c (copy-up u))) (setf (up:update-operator-id c) (flip33 (up:update-operator-id c)))
                           (let ((c (copy-up c))) (if (up:authentic-p c) c u)))))
          (let* ((open (find 0 chain :key #'up:update-seq))
                 (only-open (mapcar (lambda (u) (if (equalp (up:encode-update u) (up:encode-update open)) (twin u) u)) us))
                 (all (mapcar #'twin us)))
            (check (format nil "~a: the LedgerOpen has a copy that is not it" name)
                   (not (equalp (up:encode-update (twin open)) (up:encode-update open))))
            (dolist (set (list (list "the LedgerOpen's copy alone" only-open) (list "every update's copy" all)))
              (multiple-value-bind (l2 c2 why) (nd:verified-ledger (second set) id)
                (check (format nil "~a, ~a: the ledger is read~@[ (~a)~]" name (first set) (and (not l2) why)) l2)
                (check (format nil "~a, ~a: the same chain, each update as it was signed" name (first set)) (and l2 (chain= c2 chain)))
                (check (format nil "~a, ~a: the same operator" name (first set))
                       (and l2 (equalp (lg:ledger-operator-key l2) (lg:ledger-operator-key l)))))
              ;; off a relay, as a wallet reads
              (let ((bus (bus:make-mock-bus)) (pub (w:nostr-keypair (tk 4242424242424242))))
                (dolist (x (second set)) (bus:bus-publish bus (w:update-event pub x :created-at 1000)))
                (multiple-value-bind (l3 c3) (nd:wallet-ledger (nd:make-wallet :priv (tk 5151515151515151) :bus bus) id)
                  (check (format nil "~a, ~a: a wallet reads it off the relay, to the tip" name (first set))
                         (and l3 (= (lg:ledger-sequence l3) (lg:ledger-sequence l)) (chain= c3 chain))))))))))))

;;; A live world where the relay holds a parity copy in place of some updates (review 2026-12-23): the cl twin of
;;; the recorded driver's COPIES=twin.  Every update event published is replaced, when sha256(chain-hash) is odd,
;;; by one with the operator's key flipped, so a fork's DisputeEnter and its later updates reach the other nodes
;;; in mixed forms.  The dispute must run as on the plain world: a winner, its claim, the confiscation.
(defclass twin-bus (bus:mock-bus) ())
(defmethod bus:bus-publish :around ((bus twin-bus) event)
  (if (/= (cl-nostr.event:event-kind event) w:+kind-update+)
      (call-next-method)
      (let* ((u (ignore-errors (w:event->update event)))
             (c (and u (oddp (aref (u:sha256 (up:chain-hash u)) 0))
                     (let ((c (copy-up u))) (setf (up:update-operator-id c) (flip33 (up:update-operator-id c))) (copy-up c)))))
        (if (and c (up:authentic-p c))
            (call-next-method bus (w:update-event (w:nostr-keypair (tk 424242424242424241)) c :created-at (cl-nostr.event:event-created-at event)))
            (call-next-method)))))

(with-gate ("a live dispute whose relay holds a parity copy in place of half the updates runs as on the plain relay")
  (let ((plain (fdefinition 'bus:make-mock-bus)) w)
    (unwind-protect
         (progn (setf (fdefinition 'bus:make-mock-bus) (lambda () (make-instance 'twin-bus)))
                (setf w (acquired-world "rp-twin-live")))
      (setf (fdefinition 'bus:make-mock-bus) plain))
    (check "the copies took the place of updates" (find-if (lambda (e) (equalp (cl-nostr.event:event-pubkey e) (cl-nostr.event:event-pubkey (w:update-event (w:nostr-keypair (tk 424242424242424241)) (first (nd::ledger-updates-from-relays (first (w-nodes w)) (w-id w)))))))
                                                           (bus:mock-bus-events (w-bus w))))
    (check "the vault is confiscated and a member wins it" (winner w))
    (let ((win (winner w)))
      (dolist (n (w-nodes w))
        (check (format nil "~a holds the winner's DisputeAcquire" (subseq (nd:node-pubkey-hex n) 0 8))
               (and win (find-if (lambda (f) (nd::fork-op f :dispute-acquire)) (nd::forks-of n (w-id w)))))))))

;;; Every reader of the relay, on a relay of copies (review 2026-12-23, "windowed vs whole").  The relay's update
;;; events are swapped, in place, for their operator-flipped copies (those whose sha256(chain-hash) is odd, the
;;; others, all of them), and then every update signed again by its own signer stands beside it.  Each read a node
;;; or a judge makes of the relay must give what it gave of the plain relay: the whole read and its windows, the
;;; dispute acts read by name and by page (DISPUTE-ACTS-ON-RELAYS), the reads by type, a node's own updates at a
;;; sequence; and the judge of a lapsed challenge of the honest confiscation gives the same verdict.
(defun twin-of (u)
  "U's operator-flipped copy, as off the wire, when it verifies; else U."
  (let ((c (copy-up u))) (setf (up:update-operator-id c) (flip33 (up:update-operator-id c)))
    (let ((c (ignore-errors (copy-up c)))) (if (and c (up:authentic-p c)) c u))))

(with-gate ("every reader of a relay of copies reads the plain relay's updates, and the judge gives the same verdict")
  (let* ((w (acquired-world "rp-twin-readers")) (id (w-id w)) (win (winner w)) (bus (w-bus w))
         (claim (op:field (op:update-op (nd::record-latest (winner-fork w win) :dispute-acquire)) :claim-txid))
         (conf (first (gethash (btx:txin-prev-hash (elt (btx:tx-inputs (first (gethash claim (w-txs w)))) 0)) (w-txs w))))
         (h (second (gethash (btx:tx-txid conf) (w-txs w)))) (real (w-block h)) (late (u:sha256 (hx "1a7e")))
         (prevouts (map 'vector (lambda (in) (let ((u (gethash (okey (btx:txin-prev-hash in) (btx:txin-prev-index in)) (w-utxos w)))) (cons (second u) (third u))))
                        (btx:tx-inputs conf)))
         (judge (nd:make-node :priv (tk 88888888888888888886) :bus bus :height-fn (lambda () *height*)
                              :height-of-block (lambda (b) (cond ((equalp b real) h) ((equalp b late) (+ h 500)) (t nil)))
                              :tx-fn (lambda (txid) (let ((e (gethash txid (w-txs w)))) (and e (values (first e) (confs w txid)))))
                              :chain-fn (lambda (txid vout &optional m) (declare (ignore m)) (w-utxo w txid vout))
                              :output-in-block (w-output w)))
         (signer (find-if (lambda (m) (member (up:x-only (nd:node-pubkey m)) (fr::witness-signer-keys conf prevouts) :test #'equalp)) (w-nodes w)))
         (accuser (w:even-y-privkey (tk 77777777777777777771)))
         (challenge (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey accuser) :ledger-id (u:sha256 (hx "acc5")) :seq 7 :prev-hash (u:sha256 (hx "7e"))
                                                    :block-height 1 :block-hash (u:sha256 (hx "02"))
                                                    :message (op:encode-operation (list :type :quorum-challenge :challenged-ledger-id (u:hex->bytes id)
                                                                                        :challenged-txid (btx:tx-txid conf) :challenged-anchor (rot:anchor-of conf))))))
                      (up:sign-operator u accuser) u))
         (proof (fr:make-unauthorized-vault-spend-proof (nd:node-pubkey signer) (u:sha256 (hx "a11ce")) (u:hex->bytes id) 4 conf prevouts real
                                                        :challenge-update challenge :lapse-block-hash late))
         (plain (copy-list (bus:mock-bus-events bus)))
         (stranger (w:nostr-keypair (tk 424242424242424241)))
         (members (mapcar (lambda (n) (u:bytes->hex (up:x-only (nd:node-pubkey n)))) (w-nodes w)))
         (holders (remove-if-not (lambda (n) (nd:find-record n id)) (w-nodes w)))
         (top (reduce #'max (nd::ledger-updates-from-relays (first holders) id) :key #'up:update-seq)))
    (labels ((enc (us) (sort (remove-duplicates (mapcar #'up:encode-update us) :test #'equalp) #'u:bytes<))
             (verdict () (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*) (clrhash (nd::node-vault-spend-verdicts judge))
               (multiple-value-list (nd::vault-spend-proof-verdict judge proof)))
             (reads ()
               (append
                (loop for n in holders for name = (subseq (nd:node-pubkey-hex n) 0 8)
                      append (list (cons (format nil "~a whole" name) (enc (nd::ledger-updates-from-relays n id)))
                                   (cons (format nil "~a acts" name) (enc (nd::dispute-acts-on-relays n id members))))
                      append (loop for (from to) in (list (list 1 top) (list 2 (min top 4)) (list (max 1 (- top 2)) top) (list top top))
                                   collect (cons (format nil "~a ~a..~a" name from to) (enc (nd::ledger-updates-from-relays n id :from from :to to))))
                      append (loop for type in '(:dispute-enter :dispute-acquire :quorum-begin)
                                   collect (cons (format nil "~a ~a" name type) (enc (nd::relay-updates-of-type n id type))))
                      append (loop for seq from 1 to top
                                   collect (cons (format nil "~a own ~a" name seq) (enc (ignore-errors (nd::our-updates-at n (nd:find-record n id) seq))))))
                ;; the judge holds no record of the ledger: its whole read names the forms from the LedgerOpen
                (list (cons "judge whole" (enc (nd::ledger-updates-from-relays judge id))))))
             (swap (pick &optional (base plain))
               (setf (bus:mock-bus-events bus)
                     (mapcar (lambda (e)
                               (let* ((u (and (= (cl-nostr.event:event-kind e) w:+kind-update+) (ignore-errors (w:event->update e))))
                                      (c (and u (funcall pick u) (twin-of u))))
                                 (if (and c (not (eq c u))) (w:update-event stranger c :created-at (cl-nostr.event:event-created-at e)) e)))
                             base)))
             (differing (a b) (loop for (name . x) in a for (nil . y) in b unless (equalp x y) collect name)))
      (let ((reads0 (reads)) (v0 (verdict)) (odd (lambda (u) (oddp (aref (u:sha256 (up:chain-hash u)) 0)))))
        (check "the plain relay: the proof against the honest signer fails" (equal v0 '(nil "the spend is answered")))
        (check "the readers read something" (and (> (length reads0) 20) (every #'cdr (remove-if (lambda (r) (search " own " (car r))) reads0))))
        (loop for (name pick) in (list (list "the odd half" odd) (list "the other half" (lambda (u) (not (funcall odd u)))) (list "every update" (constantly t)))
              do (swap pick)
                 (check (format nil "~a swapped for its copy: the relay changed" name) (not (equal (bus:mock-bus-events bus) plain)))
                 (check-equal (format nil "~a swapped for its copy: every read is the plain relay's" name) (differing reads0 (reads)) '())
                 (check-equal (format nil "~a swapped for its copy: the same verdict" name) (verdict) v0))
        ;; every update signed again by its own signer (another nonce): a second encoding of the same update, which
        ;; only its signer can make.  Beside the first on the relay, older and newer; then with half the relay as copies.
        (setf (bus:mock-bus-events bus) plain)
        (let ((again (loop for u in (nd::ledger-updates-from-relays judge id)
                           for n = (find-if (lambda (n) (nd::same-party-p (nd:node-pubkey n) (up:update-operator-id u))) (w-nodes w))
                           for r = (and n (let ((c (copy-up u)))
                                            (up:sign-operator c (nd::node-priv n) :aux (u:sha256 (up:encode-update u)))
                                            (and (up:authentic-p c) (not (equalp (up:encode-update c) (up:encode-update u))) c)))
                           when r collect r)))
          (check "updates were signed again" (> (length again) 3))
          (dolist (at '(500 5000000000))
            (setf (bus:mock-bus-events bus) plain)
            (dolist (r again) (bus:bus-publish bus (w:update-event stranger r :created-at at)))
            (check-equal (format nil "every update signed again beside it (~a): the same verdict" (if (< at 1000) "older" "newer")) (verdict) v0)
            (swap odd (copy-list (bus:mock-bus-events bus)))
            (check-equal (format nil "and the odd half of that relay swapped for copies (~a): the same verdict" (if (< at 1000) "older" "newer")) (verdict) v0)))))))
