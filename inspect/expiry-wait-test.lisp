;;;; inspect/expiry-wait-test.lisp — DEP-05 §"The wait before an expiry dispute" and DEP-03 §"When one
;;;; signature is enough": how long members wait past an expiry, and the race at + 720 by whole nodes.
;;;; The Rust side: deposits-node expiry_wait_tests.rs.

(in-package #:cl-deposits.test)

(defun %vector (name) (gethash "cases" (json-simple:parse (uiop:read-file-string (vector-path name)))))

(with-gate ("the wait before an expiry dispute, against the shared vector")
  (check-equal "144 unless it is set" nd:*expiry-grace-blocks* 144)
  (loop for c across (%vector "expiry_dispute_wait.json")
        for members = (loop for d across (gethash "declared_arm_blocks" c)
                            collect (lg::make-quorum-member :dispute-arm-blocks (and (integerp d) d)))
        for bound = (nd::expiry-dispute-bound lg:+current-ruleset+ members)
        do (check-equal (gethash "name" c) bound (gethash "bound" c))
           (check-equal (gethash "name" c) (min bound (gethash "setting" c)) (gethash "wait" c))))

(with-gate ("when one signature is enough: the first rung, against the shared vector")
  (loop for c across (%vector "confiscation_first_rung.json")
        for witness = (append (loop for i below 4 collect (if (< i (gethash "signatures" c)) (make-array 64 :element-type '(unsigned-byte 8) :initial-element 1) (u:octets)))
                              (list (u:octets 2 2) (u:octets 3 3)))
        do (check-equal (gethash "name" c)
                        (nd::ladder-first-rung
                         (loop for sats across (gethash "outputs_sats" c)
                               collect (btx:make-tx :version 2 :locktime 0 :segwit-p t
                                                    :inputs (list (btx:make-txin :prev-hash (u:sha256 (hx "01")) :prev-index 0 :script (u:octets) :sequence 0))
                                                    :outputs (list (btx:make-txout :value 1000 :script (u:octets)) (btx:make-txout :value (- sats 1000) :script (u:octets)))
                                                    :witnesses (list witness))))
                        (gethash "first" c))))

;;; A world of an operator and three members over one chain with a mempool: a transaction replaces what it
;;; conflicts with only for a higher fee, and MINE confirms what is there.
(defstruct (world (:conc-name w-)) a b c d la id fund (height 1000) (coins (make-hash-table :test #'equalp)) (pool '()) (confirmed '()))

(defun %key (txid vout) (cons (coerce txid 'list) vout))
(defun %ins (tx) (loop for i in (btx:tx-inputs tx) collect (%key (btx:txin-prev-hash i) (btx:txin-prev-index i))))
(defun %fee (w tx)
  (- (loop for k in (%ins tx) sum (car (or (gethash k (w-coins w)) (error "missing input"))))
     (reduce #'+ (btx:tx-outputs tx) :key #'btx:txout-value)))
(defun %conflicts (w tx) (remove-if-not (lambda (p) (intersection (%ins p) (%ins tx) :test #'equalp)) (w-pool w)))

(defun %send (w bytes)
  (let* ((tx (btx:parse-tx (cl-consensus.wire:make-reader bytes))) (rivals (%conflicts w tx)))
    (when (> (btx:tx-locktime tx) (w-height w)) (error "non-final"))
    (when (some (lambda (p) (>= (%fee w p) (%fee w tx))) rivals) (error "insufficient fee, rejecting replacement"))
    (setf (w-pool w) (cons tx (set-difference (w-pool w) rivals)))
    (btx:tx-txid tx)))

(defun %mine (w to)
  (dolist (tx (w-pool w))
    (dolist (k (%ins tx)) (remhash k (w-coins w)))
    (loop for o in (btx:tx-outputs tx) for i from 0
          do (setf (gethash (%key (btx:tx-txid tx) i) (w-coins w)) (cons (btx:txout-value o) (btx:txout-script o))))
    (push tx (w-confirmed w)))
  (setf (w-pool w) '() (w-height w) to))

(defun %world (name &key keys (network "signet"))
  "KEYS: the members' private keys, for a world whose members deposits-rust runs too."
  (let* ((w (make-world)) (bus (bus:make-mock-bus)) (hf (lambda () (w-height w)))
         (spend (lambda (txid vout) (find-if (lambda (p) (member (%key txid vout) (%ins p) :test #'equalp)) (w-pool w))))
         (cf (lambda (txid vout &optional (mempool t))
               (let ((v (gethash (%key txid vout) (w-coins w))))
                 (and v (not (and mempool (funcall spend txid vout))) (list :value-sats (car v) :confirmations 3)))))
         (n 0))
    (flet ((mk ()
             (let* ((priv (let ((k (and (plusp n) (nth (1- n) keys)))) (incf n) (if k (gossamer:pooled-copy k) (tk (+ (sxhash name) (* 1000003 n)))))) (spk (lot:key-path-spk (up:x-only (up:compressed-pubkey (tk (w:even-y-privkey priv)))))))
               (nd:make-node :priv priv :network network :bus bus :height-fn hf :chain-fn cf :mempool-spend-fn spend :broadcast-fn (lambda (b) (%send w b))
                             :utxos-fn (lambda (addr) (declare (ignore addr))
                                         (loop for k being the hash-keys of (w-coins w) using (hash-value v)
                                               when (equalp (cdr v) spk)
                                                 collect (list :txid (coerce (car k) '(vector (unsigned-byte 8))) :vout (cdr k) :sats (car v) :confirmations 3)))))))
      (setf (w-a w) (mk) (w-b w) (mk) (w-c w) (mk) (w-d w) (mk)))
    (let* ((a (w-a w)) (la (nd:open-ledger a :reserves-id (format nil "genesis:~a" name) :reserves 156000000 :collateral 234000000))
           (fund nil) (txid nil))
      (setf (w-la w) la (w-id w) (nd:record-id-hex la))
      (dolist (m (members w))
        (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
        (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m))
        (setf (gethash (%key (u:sha256 (nd:node-pubkey m)) 0) (w-coins w)) (cons 500000 (lot:key-path-spk (up:x-only (nd:node-pubkey m))))))
      (setf fund (btx:parse-tx (cl-consensus.wire:make-reader
                                (btx:serialize-tx (btx:make-tx :version 2 :locktime 0
                                                               :inputs (list (btx:make-txin :prev-hash (u:sha256 (u:ascii->bytes name)) :prev-index 0 :script (u:octets) :sequence 0))
                                                               :outputs (list (btx:make-txout :value 390000 :script (rs:reserves-spk (nd:prepare-quorum a la :expiry-blocks 100))))))))
            txid (btx:tx-txid fund)
            (w-fund w) fund
            (gethash (%key txid 0) (w-coins w)) (cons 390000 (btx:txout-script (first (btx:tx-outputs fund)))))
      (nd:begin-quorum a la :funding-txid txid :funding-vout 0 :amount-msats 156000000 :collateral-msats 234000000 :expiry-blocks 100))
    w))

(defun members (w) (list (w-b w) (w-c w) (w-d w)))
(defun %expiry (w) (lg:ledger-quorum-expiry (nd:record-ledger (w-la w))))
(defun %entered (w m) (nd:find-fork m (w-id w) (nd:node-pubkey m)))
(defun %watch (w &rest ms)
  "What MS' own watches do at this height: enter, arm, propose."
  (let ((nd::*drive-dispute-on-enter* nil))
    (dolist (m ms) (nd:check-expired-quorums m :grace nil)))
  (dolist (m ms) (nd:drive-disputes m))
  (dolist (m ms) (nd::send-prepared-confiscations m)))

(with-gate ("members wait 144 blocks past the expiry, whatever prompts them, and no longer than their quorum allows")
  (let* ((w (%world "waits")) (b (w-b w)) (d (w-d w)) (e (%expiry w)) (nd::*drive-dispute-on-enter* nil))
    (setf (w-height w) (+ e 144))
    (nd:check-expired-quorums b :grace nil)
    (check "not at + 144" (null (%entered w b)))
    (let ((rec (nd:find-record d (w-id w))))
      (check-equal "a setting of 3 stands" (let ((nd:*expiry-grace-blocks* 3)) (nd::expiry-dispute-wait d rec)) 3)
      ;; d enters early, and anyone can publish its ground
      (nd:enter-dispute d rec (lg:ledger-sequence (nd:record-ledger rec)) :reason "quorum_expired"))
    (check "d entered" (%entered w d))
    (nd::handle-operator-fraud b (fr:make-quorum-expired-proof (nd:node-pubkey (w-a w)) (u:hex->bytes (w-id w)) (u:sha256 (hx "aa")) e))
    (check "a proof of the expiry does not shorten the operator's time" (null (%entered w b)))
    (setf (w-height w) (+ e 145))
    (nd:check-expired-quorums b :grace nil)
    (check "at + 145 it is disputed" (%entered w b)))
  (let* ((w (%world "cut")) (c (w-c w)) (e (%expiry w)) (nd::*drive-dispute-on-enter* nil) (nd:*expiry-grace-blocks* 720))
      (setf (w-height w) (+ e 712)) (nd:check-expired-quorums c :grace nil)
      (check "a setting of 720 is cut" (null (%entered w c)))
      (setf (w-height w) (+ e 713)) (nd:check-expired-quorums c :grace nil)
      (check "to the quorum's bound, so its arms close before + 720" (%entered w c))
      (check "and says so" (find-if (lambda (l) (search "WARNING" l)) (nd:node-log c)))))

(with-gate ("one signature at + 720: the spend held ready replaces a lower one, and gives way to the operator's rotation")
  (dolist (first-word '(:nobody :lower-rung :rotation))
    (let* ((w (%world (format nil "race ~a" first-word))) (b (w-b w)) (c (w-c w)) (e (%expiry w)) (id (w-id w)))
      (sb-int:encapsulate 'nd::handle-confiscation-sign 'silent   ; the third member never signs
                          (lambda (f n ev p) (unless (eq n (w-d w)) (funcall f n ev p))))
      (unwind-protect
           (progn
             (setf (w-height w) (+ e 145)) (%watch w b c) (%watch w b c)
             (check "both armed" (and (nd::fork-op (%entered w b) :dispute-armed) (nd::fork-op (%entered w c) :dispute-armed)))
             (sb-int:encapsulate 'nd::send-request 'quick (lambda (f n l a p &rest r) (setf (getf r :timeout) 1) (apply f n l a p r)))
             (setf (w-height w) (+ e 160)) (%watch w b c)
             (check "two of four signatures are no majority" (null (w-pool w)))
             (setf (w-height w) (+ e 719)) (%watch w b c)
             (check "nothing goes out before its height" (null (w-pool w)))
             (let ((ready (gethash (cons (nd:node-pubkey b) id) nd::*prepared-confiscations*)))
               (check-equal "b's spend is ready for + 720" (first ready) (+ e 720))
               (check-equal "its whole ladder" (length (second ready)) 4)
               (check-equal "over both arms" (length (lot:lottery-participants (third ready))) 2)
               (setf (w-height w) (+ e 720))
               (ecase first-word
                 (:nobody)
                 ;; another's confiscation at this tier, at the fee the schedule names: c's own first rung
                 (:lower-rung (%send w (btx:serialize-tx (first (second (gethash (cons (nd:node-pubkey c) id) nd::*prepared-confiscations*))))))
                 ;; the operator's rotation: one output to a new vault, then the anchor
                 (:rotation (let ((r (first (second ready))))
                              (push (btx:parse-tx (cl-consensus.wire:make-reader
                                                   (btx:serialize-tx
                                                    (btx:make-tx :version 2 :locktime (btx:tx-locktime r) :segwit-p t :inputs (btx:tx-inputs r)
                                                                 :outputs (list (first (btx:tx-outputs r)) (car (last (btx:tx-outputs r)))) :witnesses (btx:tx-witnesses r)))))
                                    (w-pool w)))))
               (let ((there (first (w-pool w))))
                 (nd::send-prepared-confiscations b)
                 (check-equal "one spend of the vault waits" (length (w-pool w)) 1)
                 (cond ((eq first-word :rotation)
                        (check "the operator's rotation stays" (eq (first (w-pool w)) there))
                        (check "and ours is kept, should it go" (gethash (cons (nd:node-pubkey b) id) nd::*prepared-confiscations*))
                        (setf (w-pool w) '())
                        (nd::send-prepared-confiscations b)
                        (check "it went: ours goes out" (w-pool w)))
                       (t (check-equal "the highest rung is sent" (btx:tx-txid (first (w-pool w))) (btx:tx-txid (fourth (second ready)))))))
               (unless (eq first-word :rotation)
                 (%mine w (+ e 721))
                 (check "a judge finds it a confiscation" (nd::confiscation-on-chain c id)))))
        (sb-int:unencapsulate 'nd::handle-confiscation-sign 'silent)
        (ignore-errors (sb-int:unencapsulate 'nd::send-request 'quick))))))

;;; A late operator: its members entered at + 145, and it rotates while nothing is confiscated.
(defun %late-rotation (w late)
  "The members enter at + 145, two of them arm, and at LATE the operator re-establishes.  (values the
   third member's dispute updates, the operator's requests in order as (action . params), its updates)"
  (let* ((a (w-a w)) (la (w-la w)) (e (%expiry w)) (id (w-id w)) (asked '()) (at nil) (disputes nil))
    (setf (w-height w) (+ e 145))
    (let ((nd::*drive-dispute-on-enter* nil)) (dolist (m (members w)) (nd:check-expired-quorums m :grace nil)))
    ;; two of three arm: short of a majority, so nothing is confiscated meanwhile
    (nd:drive-disputes (w-c w)) (nd:drive-disputes (w-d w))
    (check "its members are in the dispute" (every (lambda (m) (%entered w m)) (members w)))
    (setf disputes (loop for type in '(:dispute-enter :dispute-armed) append (reverse (nd::fork-own-updates (%entered w (w-d w)) type))))
    (check-equal "the third entered and armed" (length disputes) 2)
    (setf (w-height w) (+ e late) at (lg:ledger-sequence (nd:record-ledger la)))
    (sb-int:encapsulate 'nd::send-request 'heard
                        (lambda (f n l action params &rest r)
                          (when (eq n a) (push (cons action (w:json params)) asked))
                          (apply f n l action params r)))
    (unwind-protect
         (progn
           (dolist (m (members w)) (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
           (nd:rotate-vault a la :timeout 20)
           (nd:begin-quorum a la))
      (sb-int:unencapsulate 'nd::send-request 'heard))
    (check (format nil "at + ~a its members cosign the new quorum" late)
           (every (lambda (m) (> (lg:ledger-quorum-expiry (nd:record-ledger (nd:find-record m id))) (w-height w))) (members w)))
    (check-equal "its rotation waits in the mempool" (length (w-pool w)) 1)
    (values disputes (reverse asked)
            (remove-if (lambda (u) (<= (up:update-seq u) at)) (reverse (nd:record-history la))))))

(with-gate ("an operator that rotates after its members began to dispute keeps its ledger")
  (dolist (late '(150 700))
    (let* ((w (%world (format nil "late ~a" late))) (e (%expiry w)) (id (w-id w)))
      (%late-rotation w late)
      (%mine w (+ e late 1))
      (flet ((ended () (notany (lambda (m) (nd:live-fork m id (nd:node-pubkey m))) (members w))))
        (dolist (m (members w))
          (setf (nd::node-tx-confs-fn m) (lambda (txid) (and (find txid (w-confirmed w) :key #'btx:tx-txid :test #'equalp) 3)))
          (nd:drive-disputes m))
        (check "every member's dispute has ended" (ended))
        (setf (w-height w) (+ e late 80))
        (apply #'%watch w (members w))
        (check "nothing is confiscated, and the operator's is the ledger"
               (and (null (w-pool w)) (= 1 (length (w-confirmed w))) (ended)))))))

;;; The same with deposits-rust among the members: what this operator and its third member (cl) said,
;;; for two Rust members to answer (deposits-node expiry_wait_tests.rs), in late_rotation.json.
;;; WRITE_LATE=file writes it anew.
(defun %write-late (file)
  (let ((keys (map 'list #'u:hex->bytes (gethash "member_keys" (json-simple:parse (uiop:read-file-string (vector-path "confiscation_proposal.json")))))))
    (flet ((hex (u) (u:bytes->hex (up:encode-update u))) (vec (l) (coerce l 'vector)) (tx (x) (u:bytes->hex (btx:serialize-tx x))))
      (with-open-file (out file :direction :output :if-exists :supersede)
        (write-string
         (w:json
          (w:json-object
           "note" "DEP-05: an operator (cl-deposits) that re-establishes 150 and 700 blocks past its quorum's expiry, 5 and 555 after its members entered a dispute. member_keys: the members', in order; deposits-rust runs the first two, the third is cl-deposits. updates: the ledger up to the dispute; disputes: the third member's own entry and arm; requests: what the operator asked its members, in order; late_updates: what it then published, cosigned; rotation: the spend of the old vault."
           "member_keys" (vec (mapcar #'u:bytes->hex keys))
           "cases" (vec (loop for late in '(150 700)
                              collect (let ((w (%world (format nil "mixed late ~a" late) :keys keys :network "regtest")))
                                        (let ((before (reverse (nd:record-history (w-la w)))) (e (%expiry w)))
                                          (multiple-value-bind (disputes asked updates) (%late-rotation w late)
                                            (w:json-object "late" late "ledger" (w-id w) "operator" (nd:node-pubkey-hex (w-a w)) "quorum_expiry" e
                                                           "funding" (tx (w-fund w)) "updates" (vec (mapcar #'hex before)) "disputes" (vec (mapcar #'hex disputes))
                                                           "requests" (vec (loop for (action . params) in asked collect (w:json-object "action" action "params" (w:parse-json params))))
                                                           "late_updates" (vec (mapcar #'hex updates)) "rotation" (tx (first (w-pool w)))))))))))
         out)
        (terpri out)))))
(let ((f (uiop:getenv "WRITE_LATE"))) (when (plusp (length f)) (with-gate ("writing the mixed quorum's vector") (%write-late f))))

(with-gate ("a late rotation in a mixed quorum, against the shared vector")
  (loop for c across (%vector "late_rotation.json")
        for ups = (loop for k in '("updates" "late_updates")
                        append (map 'list (lambda (h) (up:decode-update (u:hex->bytes h))) (gethash k c)))
        for l = (lg:replay ups) for at = (+ (gethash "quorum_expiry" c) (gethash "late" c))
        do (check-equal "the ledger is its operator's" (u:bytes->hex (lg:ledger-operator-key l)) (gethash "operator" c))
           (check "under a quorum that has not expired" (> (lg:ledger-quorum-expiry l) at))
           (check-equal "cosigned by a majority at least" (>= (length (up:update-cosignatures (car (last ups)))) 2) t)
           (check "its rotation spends the old vault"
                  (equalp (btx:txin-prev-hash (first (btx:tx-inputs (btx:parse-tx (cl-consensus.wire:make-reader (u:hex->bytes (gethash "rotation" c)))))))
                          (btx:tx-txid (btx:parse-tx (cl-consensus.wire:make-reader (u:hex->bytes (gethash "funding" c)))))))))

(report)
