;;;; inspect/onevault-test.lisp — DEP-23: the vault, a removal's amounts and transaction, the draw.

(in-package #:cl-deposits.test)

(defun ov-keys (n) (loop for i from 1 to n collect (tk (+ 2000000011 (* i 123456789)))))

(with-gate ("onevault: shapes, thresholds, the keys left")
  (check-equal "thresholds of the three shapes" (mapcar #'ov:threshold '(5 9 11)) '(3 5 6))
  (check-equal "a vault one key short keeps a majority" (mapcar #'ov:threshold '(4 8 10)) '(3 5 6))
  (check "3+2, 5+4, 7+4 are shapes" (and (ov:shape-p 3 2) (ov:shape-p 5 4) (ov:shape-p 7 4)))
  (check "5+3 (an even vault) is not" (not (ov:shape-p 5 3)))
  (multiple-value-bind (m s) (ov:keys-left '(:a :b :c) '(:x :y) '(:b))
    (check-equal "the first standby fills the emptied seat" (list m s) '((:a :x :c) (:y))))
  (multiple-value-bind (m s) (ov:keys-left '(:a :b :c) '(:x :y) '(:x))
    (check-equal "a removed standby just leaves" (list m s) '((:a :b :c) (:y))))
  (multiple-value-bind (m s) (ov:keys-left '(:a :b :c) '(:x :y) '(:a :b :c))
    (check-equal "more seats than standbys: the rest stay empty" (list m s) '((:x :y) ()))))

(with-gate ("onevault: the vault, spent under cl-consensus")
  (dolist (shape '((3 . 2) (5 . 4) (7 . 4)))
    (let* ((n (+ (car shape) (cdr shape))) (th (ov:threshold n))
           (privs (ov-keys n))
           (pubs (mapcar #'up:compressed-pubkey privs))
           (ring (loop for priv in privs for pub in pubs collect (cons (up:x-only pub) priv)))
           (v (ov:build-vault :keys pubs :ledger-hash (u:sha256 (hx "aa")) :network :signet))
           (v2 (ov:build-vault :keys (reverse pubs) :ledger-hash (u:sha256 (hx "aa")) :network :signet))
           (next (ov:build-vault :keys pubs :ledger-hash (u:sha256 (hx "bb")) :network :signet))
           (amount 39000000)
           (prevouts (vector (cons amount (ov:vault-spk v))))
           (tx (first (rot:build-ladder :vault-txid (u:sha256 (hx "f00d")) :vault-vout 0 :vault-sats amount :voters n
                                        :new-vault-spk (ov:vault-spk next) :anchor (u:sha256 (hx "cc"))
                                        :collateral-msats 1000000000))))
      (flet ((spend (signers)
               (let* ((sub (remove-if-not (lambda (kv) (member (cdr kv) signers)) ring))
                      (signed (ov:attach-vault-witness tx 0 v (ov:sign-vault tx 0 prevouts v sub))))
                 (values (rot:verify-spend signed 0 prevouts) signed))))
        (check-equal (format nil "~a keys: threshold" n) (ov:vault-threshold v) th)
        (check (format nil "~a keys: the vault does not depend on the order the keys are given" n)
               (equalp (ov:vault-spk v) (ov:vault-spk v2)))
        (check (format nil "~a keys: another ledger hash is another vault" n) (not (equalp (ov:vault-spk v) (ov:vault-spk next))))
        (check (format nil "~a keys: the leaf is 34 bytes a key and 2 more" n) (= (length (ov:vault-leaf v)) (+ (* 34 n) 2)))
        (multiple-value-bind (ok signed) (spend (subseq privs 0 th))
          (check (format nil "~a keys: ~a signatures move it" n th) ok)
          (check-equal (format nil "~a keys: the witness shows who signed" n)
                       (sort (mapcar #'u:bytes->hex (ov:vault-signers signed 0 v)) #'string<)
                       (sort (mapcar (lambda (p) (u:bytes->hex (up:x-only p))) (subseq pubs 0 th)) #'string<))
          (check (format nil "~a keys: the fee covers the real size" n)
                 (>= (- amount (btx:txout-value (first (btx:tx-outputs signed)))) (btx:tx-vsize signed))
                 (format nil "vsize ~a" (btx:tx-vsize signed))))
        (check (format nil "~a keys: the last ~a move it too" n th) (spend (last privs th)))
        (check (format nil "~a keys: ~a signatures do not" n (1- th)) (not (spend (subseq privs 0 (1- th)))))
        (check (format nil "~a keys: all of them do" n) (spend privs))
        (check (format nil "~a keys: a signature under the wrong key does not count" n)
               (not (let ((sigs (ov:sign-vault tx 0 prevouts v (subseq ring 0 th))))
                      ;; move the first signature present to a slot that has none
                      (let ((from (position-if #'identity sigs)) (to (position nil sigs)))
                        (rotatef (nth from sigs) (nth to sigs)))
                      (rot:verify-spend (ov:attach-vault-witness tx 0 v sigs) 0 prevouts))))
        (check (format nil "~a keys: the commitment leaf cannot be spent" n)
               (not (let* ((w (list (ov:vault-commitment v)
                                    (u:cat (u:octets (logior #xc0 (ov:vault-parity v))) rs:+nums-point+
                                           (cl-consensus.taproot-script::tapleaf-hash (ov:vault-leaf v)))))
                           (stx (btx:parse-tx (cl-consensus.wire:make-reader
                                               (btx:serialize-tx (btx:make-tx :version 2 :inputs (btx:tx-inputs tx) :outputs (btx:tx-outputs tx)
                                                                              :locktime 0 :witnesses (list w) :segwit-p t))))))
                      (rot:verify-spend stx 0 prevouts)))))))
  (let* ((privs (ov-keys 2)) (pub (up:compressed-pubkey (first privs)))
         (twin (u:cat (u:octets (logxor 1 (aref pub 0))) (subseq pub 1))))
    (check-signals "two keys with one x-only key are refused" error
                   (ov:build-vault :keys (list pub twin (up:compressed-pubkey (second privs))) :ledger-hash (u:sha256 (hx "aa"))))))

(with-gate ("onevault: a removal's amounts")
  (let ((fee (lambda (rung n) (* (expt 2 rung) (+ 500 (* 100 n))))))
    ;; the operator stays: the collateral bears the fee and the rungs
    (let ((p (ov:removal-plan :case :stays :vault 100000 :reserves-msats 80000000 :obligations-msats 50000000 :fee-fn fee)))
      (check-equal "stays: next vault per rung" (mapcar #'ov:rung-next-vault (ov:plan-rungs p)) '(99500 99000 98000 96000))
      (check-equal "stays: reserves unchanged, collateral less rung 0's fee"
                   (list (ov:plan-reserves-msats p) (ov:plan-collateral-msats p)) '(80000000 19500000))
      (check "stays: no stake outputs" (every (lambda (r) (null (ov:rung-stakes r))) (ov:plan-rungs p))))
    (let ((p (ov:removal-plan :case :stays :vault 81400 :reserves-msats 80000000 :obligations-msats 0 :fee-fn fee)))
      (check-equal "stays: the ladder stops where the collateral does" (length (ov:plan-rungs p)) 2))
    (check-signals "stays: a fee the collateral cannot bear needs a splice-in" error
                   (ov:removal-plan :case :stays :vault 80400 :reserves-msats 80000000 :obligations-msats 0 :fee-fn fee))
    (check-equal "stays: with a splice-in it goes through"
                 (ov:plan-collateral-msats (ov:removal-plan :case :stays :vault 80400 :splice 1000 :reserves-msats 80000000
                                                            :obligations-msats 0 :fee-fn fee))
                 900000)
    ;; already vacant: one rung, and what is owed stays covered
    (let ((p (ov:removal-plan :case :vacant :vault 60000 :reserves-msats 60000000 :obligations-msats 50000000 :fee-fn fee)))
      (check-equal "vacant: one rung, the surplus pays" (ov:plan-rungs p) '((59500)))
      (check-equal "vacant: reserves are the vault" (list (ov:plan-reserves-msats p) (ov:plan-collateral-msats p)) '(59500000 0)))
    (check-signals "vacant: a fee out of what depositors are owed needs a splice-in" error
                   (ov:removal-plan :case :vacant :vault 50400 :reserves-msats 50400000 :obligations-msats 50000000 :fee-fn fee))
    ;; absent: everything beyond what is owed goes back
    (let ((p (ov:removal-plan :case :absent :vault 100000 :reserves-msats 80000000 :obligations-msats 50000500 :fee-fn fee)))
      (check-equal "absent: the vault keeps what is owed, rounded up; the rest returns less the fee"
                   (ov:plan-rungs p) '((50001 49399) (50001 48799) (50001 47599) (50001 45199)))
      (check-equal "absent: no collateral is left" (list (ov:plan-reserves-msats p) (ov:plan-collateral-msats p)) '(50001000 0))
      (check "absent: every rung conserves value"
             (loop for r in (ov:plan-rungs p) for i from 0
                   always (= 100000 (+ (ov:rung-next-vault r) (reduce #'+ (ov:rung-stakes r)) (funcall fee i 1))))))
    (let ((p (ov:removal-plan :case :absent :vault 1000 :reserves-msats 0 :obligations-msats 0 :fee-fn fee)))
      (check-equal "absent: a return below dust is not paid, and stays in the vault" (ov:plan-rungs p) '((500))))
    (let ((p (ov:removal-plan :case :absent :vault 2000 :reserves-msats 0 :obligations-msats 0 :fee-fn fee)))
      (check-equal "absent: an empty ledger keeps a dust vault; the rungs stop before a dust return"
                   (ov:plan-rungs p) '((330 1070) (330 470))))
    ;; fraud: split among the keys not convicted
    (let ((p (ov:removal-plan :case :fraud :vault 100000 :reserves-msats 80000000 :obligations-msats 50000000 :fee-fn fee :recipients 4)))
      (check-equal "fraud: four equal shares, the first takes the remainder"
                   (ov:plan-rung p 0) '(50000 12275 12275 12275 12275))
      (check-equal "fraud: rung 1's extra fee comes off the shares" (ov:plan-rung p 1) '(50000 12050 12050 12050 12050))
      (check "fraud: every rung conserves value"
             (loop for r in (ov:plan-rungs p) for i from 0
                   always (= 100000 (+ (ov:rung-next-vault r) (reduce #'+ (ov:rung-stakes r)) (funcall fee i 4))))))
    (let ((p (ov:removal-plan :case :fraud :vault 100003 :reserves-msats 80000000 :obligations-msats 50000000 :fee-fn fee :recipients 4)))
      (check-equal "fraud: the remainder goes to the first share" (ov:plan-rung p 0) '(50000 12278 12275 12275 12275)))
    (let ((p (ov:removal-plan :case :fraud :vault 100000 :reserves-msats 80000000 :obligations-msats 50000000 :fee-fn fee :recipients 4
                              :uncredited '(10000000 5000000))))
      (check-equal "fraud: proven uncredited payments are credited first" (ov:plan-credits p) '(10000000 5000000))
      (check-equal "fraud: reserves grow by as much" (ov:plan-reserves-msats p) 65000000)
      (check-equal "fraud: the shares shrink by as much" (ov:plan-rung p 0) '(65000 8525 8525 8525 8525)))
    (let ((p (ov:removal-plan :case :fraud :vault 60000 :reserves-msats 55000000 :obligations-msats 50000000 :fee-fn fee :recipients 4
                              :uncredited '(20000000 10000000))))
      ;; with stake outputs the fee is 900, so the stake is 9100 sats for 30000 owed
      (check-equal "fraud: more owed than forfeited is credited pro rata, and nothing is left to split"
                   (list (ov:plan-credits p) (ov:plan-rungs p)) '((6333333 3166666) ((59500))))
      (check "fraud: the credits never exceed what the vault holds"
             (<= (+ 50000000 (reduce #'+ (ov:plan-credits p))) (ov:plan-reserves-msats p))))
    (let ((p (ov:removal-plan :case :fraud :vault 51800 :reserves-msats 51000000 :obligations-msats 50000000 :fee-fn fee :recipients 4)))
      (check-equal "fraud: shares below dust are not paid, and the vault keeps them" (ov:plan-rungs p) '((51300))))
    (check-signals "fraud: a vault that cannot cover what is owed and the fee needs a splice-in" error
                   (ov:removal-plan :case :fraud :vault 50400 :reserves-msats 50400000 :obligations-msats 50000000 :fee-fn fee :recipients 4))))

(with-gate ("onevault: the removal's transaction")
  (let* ((privs (ov-keys 11)) (pubs (mapcar #'up:compressed-pubkey privs))
         (ring (loop for priv in privs for pub in pubs collect (cons (up:x-only pub) priv)))
         (v (ov:build-vault :keys pubs :ledger-hash (u:sha256 (hx "aa")) :network :signet))
         (left (rest pubs))                                  ; one key convicted
         (next (ov:build-vault :keys left :ledger-hash (u:sha256 (hx "bb")) :network :signet))
         (amount 39000000) (prevouts (vector (cons amount (ov:vault-spk v))))
         (plan (ov:removal-plan :case :fraud :vault amount :reserves-msats 30000000000 :obligations-msats 25000000000
                                :fee-fn (ov:removal-fee-fn 11 2 nil) :recipients 10))
         (spks (mapcar #'ov:pay-to-key-spk (sort (copy-list left) #'u:bytes< :key #'up:x-only)))
         (txs (loop for r in (ov:plan-rungs plan)
                    collect (ov:build-removal :vault-txid (u:sha256 (hx "f00d")) :vault-vout 0 :next-vault-spk (ov:vault-spk next)
                                              :stake-spks spks :rung r :anchor (u:sha256 (hx "cc"))))))
    (check-equal "four rungs" (length txs) 4)
    (check-equal "ten keys left: the next vault needs 6" (ov:vault-threshold next) 6)
    (check "every rung carries the anchor last" (every (lambda (tx) (equalp (rot:anchor-of tx) (u:sha256 (hx "cc")))) txs))
    (check "every rung pays the same next vault" (= 1 (length (remove-duplicates (mapcar (lambda (tx) (btx:txout-value (first (btx:tx-outputs tx)))) txs)))))
    (check-equal "the next vault holds what is owed" (btx:txout-value (first (btx:tx-outputs (first txs)))) 25000000)
    (check "the rungs have different txids" (= 4 (length (remove-duplicates (mapcar #'btx:tx-txid txs) :test #'equalp))))
    (loop for tx in txs for i from 0
          do (let ((signed (ov:attach-vault-witness tx 0 v (ov:sign-vault tx 0 prevouts v (subseq ring 5)))))
               (check (format nil "rung ~a: six signatures move the old vault" i) (rot:verify-spend signed 0 prevouts))
               (check (format nil "rung ~a: the fee is at least 2^~a x 2 sat/vB of the real size" i i)
                      (>= (- amount (reduce #'+ (btx:tx-outputs signed) :key #'btx:txout-value))
                          (* 2 (expt 2 i) (btx:tx-vsize signed)))
                      (format nil "fee ~a vsize ~a" (- amount (reduce #'+ (btx:tx-outputs signed) :key #'btx:txout-value)) (btx:tx-vsize signed)))))
    ;; a share is spendable by its key alone, by the key path
    (let* ((pub (second pubs)) (spk (ov:pay-to-key-spk pub)))
      (check "a share's script is OP_1 and 32 bytes" (and (= (length spk) 34) (= (aref spk 0) #x51) (= (aref spk 1) #x20)))
      (check "it is not the bare key" (not (equalp (subseq spk 2) (up:x-only pub)))))))

(with-gate ("onevault: the draw")
  (let* ((pubs (mapcar #'up:compressed-pubkey (ov-keys 9)))
         (members (subseq pubs 0 5)) (standbys (subseq pubs 5))
         (ledger (u:sha256 (hx "1ed9e4"))) (caps (mapcar (lambda (k) (cons k 1000)) pubs)))
    (flet ((cands (&key drawn (floor 1000) (caps caps) (members members) (standbys standbys))
             (ov:succession-candidates :members members :standbys standbys :drawn drawn :caps caps :floor-msats floor)))
      (check-equal "the members are the candidates" (cands) members)
      (check-equal "a drawn member is not drawn again" (cands :drawn (list (first members))) (rest members))
      (check-equal "with no member left, the standbys" (cands :drawn members) standbys)
      (multiple-value-bind (c again) (cands :drawn pubs)
        (check-equal "with nobody left, everyone again" (list c again) (list members t)))
      (check-equal "a key whose limit is below the floor is not a candidate"
                   (cands :caps (cons (cons (first members) 999) (rest caps))) (rest members))
      (check-equal "no key that can afford it: no candidate" (cands :floor 1001) nil)
      (let* ((h1 (u:sha256 (hx "b10c01")))
             (w1 (ov:draw-winner ledger h1 members)))
        (check "the winner is a candidate" (member w1 members :test #'equalp))
        (check "the order of the candidates does not matter" (equalp w1 (ov:draw-winner ledger h1 (reverse members))))
        (check "its score is the lowest"
               (let ((seed (ov:succession-seed ledger h1)))
                 (every (lambda (k) (or (equalp k w1) (u:bytes< (ov:succession-score seed w1) (ov:succession-score seed k)))) members)))
        (check "another ledger draws on its own seed" (not (equalp (ov:succession-seed ledger h1) (ov:succession-seed (u:sha256 (hx "07")) h1))))
        (check "no candidates, no winner" (null (ov:draw-winner ledger h1 nil)))
        ;; over many blocks every member wins, about equally
        (let ((wins (make-hash-table :test #'equalp)))
          (dotimes (i 2000) (incf (gethash (ov:draw-winner ledger (u:sha256 (u:int->be i 4)) members) wins 0)))
          (check "over 2000 blocks every member is drawn between 320 and 480 times"
                 (and (= (hash-table-count wins) 5) (loop for v being the hash-values of wins always (<= 320 v 480)))
                 (format nil "~a" (loop for v being the hash-values of wins collect v))))))
    (check-equal "a round with no winner ends a round later" (ov:round-end 1000 :winner nil) 1144)
    (check-equal "a winner that has not seated and staged is passed over then too" (ov:round-end 1000 :winner t) 1144)
    (check-equal "one that has, and has not rotated, at D + 2s + w" (ov:round-end 1000 :winner t :seated-and-staged t) 1432)
    (check-equal "one that rotated ends the succession" (ov:round-end 1000 :winner t :seated-and-staged t :rotated t) nil)))

(with-gate ("onevault: the records on the wire")
  (let* ((pubs (mapcar #'up:compressed-pubkey (ov-keys 5))) (h (u:sha256 (hx "aa")))
         (removal (list :type :quorum-removal :reserves-id "tb1pexample" :spending-txid h :new-outpoint-txid h
                        :new-outpoint-vout 0 :amount 25000000000 :ledger-hash h :quorum-members (subseq pubs 0 3)
                        :collateral-amount 0 :rotation-rungs (u:cat h h) :removed-keys (list (fourth pubs))
                        :removal-proofs "[]" :vacate-reason 1
                        :uncredited (u:cat (u:int->be 7 16) (u:int->be 5000 8)) :quorum-standbys (list (fifth pubs))))
         (seat (list :type :operator-seat :removal-hash h :deciding-block-hash (u:sha256 (hx "bb")) :deciding-block-height 900000)))
    (flet ((round-trip (o) (let* ((b (op:encode-operation o)) (d (op:decode-operation b)))
                             (and (equalp (op:encode-operation d) b) d))))
      (let ((d (round-trip removal)))
        (check "a QuorumRemoval round-trips" d)
        (check-equal "its discriminant is 120" (op:discriminant :quorum-removal) 120)
        (check-equal "it names the reason" (op:field d :vacate-reason) 1)
        (check "and the keys removed and left" (and (equalp (op:field d :removed-keys) (list (fourth pubs)))
                                                   (equalp (op:field d :quorum-standbys) (list (fifth pubs))))))
      (let ((d (round-trip seat)))
        (check "an OperatorSeat round-trips" d)
        (check-equal "its discriminant is 121" (op:discriminant :operator-seat) 121)
        (check-equal "it names the deciding block" (op:field d :deciding-block-height) 900000))
      (let ((d (round-trip (list :type :quorum-add-member :quorum-member (first pubs) :quorum-member-signature (u:cat h h)
                                 :member-ledger-id "ledger" :role 1 :succession-max 5000000000))))
        (check "a QuorumAddMember carries a role and a limit" (and d (= (op:field d :role) 1) (= (op:field d :succession-max) 5000000000)))))))

(defun ovl-apply (ledger o &key (height 0) by (seq 0))
  "Fold O into LEDGER as an update at HEIGHT by BY would, and return LEDGER; the error's kind if refused."
  (let ((lg::*block-height* height) (lg::*update-operator* by) (lg:*update-seq* seq) (lg::*check-balance-commitments* nil))
    (handler-case (progn (lg:apply-operation ledger o)
                         (setf (lg:ledger-last-height ledger) (max (lg:ledger-last-height ledger) height))
                         ledger)
      (lg:ledger-error (e) (lg::ledger-error-kind e)))))

(with-gate ("onevault: the ledger")
  (let* ((pubs (mapcar #'up:compressed-pubkey (ov-keys 12)))
         (operator (first pubs)) (m (subseq pubs 1 4)) (s (subseq pubs 4 6)) (extra (subseq pubs 6))
         (h (u:sha256 (hx "aa"))) (dep (u:int->be 7 16))
         (l (lg:make-ledger)))
    (flet ((add (ledger key role height &optional (by operator))
             (ovl-apply ledger (list :type :quorum-add-member :quorum-member key :quorum-member-signature (u:cat h h)
                                     :member-ledger-id "x" :role role :succession-max 100000000
                                     :member-response (tlv:encode (list (cons 7 (apply #'u:cat (mapcar (lambda (n) (u:cat (u:octets (length n)) (u:ascii->bytes n)))
                                                                                                         '("one-vault-v10" "yield-evidence-v9")))))))
                        :height height :by by))
           (begin (ledger members standbys height &key (by operator) (ruleset "one-vault-v10") (amount 80000000) (collateral 20000000) cutoff)
             (ovl-apply ledger (append (list :type :quorum-begin :reserves-id "v" :spending-txid h :new-outpoint-txid h :new-outpoint-vout 0
                                             :amount amount :quorum-expiry 5000 :ledger-hash h :quorum-members members
                                             :collateral-amount collateral :protocol-version ruleset :quorum-standbys standbys)
                                       (when cutoff (list :exit-cutoff-height cutoff)))
                        :height height :by by))
           (removal (ledger by height &key removed reason vacate-height proofs members standbys amount (collateral 0) uncredited
                     &aux (lg:*removal-proof-checker* nil))   ; the fold alone: what a proof says is the node's check
             (ovl-apply ledger (append (list :type :quorum-removal :reserves-id "v2" :spending-txid h :new-outpoint-txid h :new-outpoint-vout 0
                                             :amount amount :ledger-hash h :quorum-members members :collateral-amount collateral)
                                       (when removed (list :removed-keys removed)) (when proofs (list :removal-proofs proofs))
                                       (when reason (list :vacate-reason reason)) (when vacate-height (list :vacate-height vacate-height))
                                       (when uncredited (list :uncredited uncredited)) (when standbys (list :quorum-standbys standbys)))
                        :height height :by by :seq 9))
           (due (ledger case &key uncredited (recipients 5))
             (let ((p (ov:ledger-removal-plan ledger case uncredited recipients 0)))
               (values (ov:plan-reserves-msats p) (ov:plan-collateral-msats p) p))))
      (ovl-apply l (list :type :ledger-open :operator-id operator :reserves-id "g" :genesis-block 0 :reserves-amount 0 :collateral-amount 0) :by operator)
      (dolist (k m) (add l k 0 100)) (dolist (k s) (add l k 1 100))
      (check-equal "a first QuorumBegin under one-vault-v10 needs 3 of the 5 keys it seats"
                   (lg:cosign-requirement l (list :type :quorum-begin :protocol-version "one-vault-v10" :quorum-members m :quorum-standbys s) 110) 3)
      (check-equal "four members and one standby is not a shape" (begin (lg:copy-ledger l) (append m (list (first s))) (rest s) 110) :quorum-size-invalid)
      (check-equal "a key seated in a role it was not staged in is refused"
                   (begin (lg:copy-ledger l) (list (first m) (second m) (first s)) (list (third m) (second s)) 110) :quorum-not-staged)
      (check-equal "the operator's own key is not among its vault's"
                   (let ((c (lg:copy-ledger l))) (add c operator 0 100) (begin c (list operator (first m) (second m)) s 110))
                   :operator-holds-vault-key)
      (check "the first QuorumBegin seats members and standbys" (lg::ledger-p (begin l m s 110)))
      (check "the ledger is one-vault now" (lg:one-vault-p l))
      (check-equal "members and standbys, in the record's order"
                   (list (mapcar #'lg:member-pubkey (lg:ledger-quorum-members l)) (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys l)))
                   (list m s))
      (ovl-apply l (list :type :deposit-open :deposit-id dep :descriptor "pk(x)") :height 120 :by operator)
      (ovl-apply l (list :type :onchain-credit :txid h :vout 0 :deposit-id dep :amount 50000000 :funding-address "x") :height 120 :by operator)
      (check-equal "the deposit is credited" (lg:total-obligations l) 50000000)
      ;; who signs what
      (check-equal "an ordinary update: 2 of the 3 members"
                   (multiple-value-list (let ((r (multiple-value-list (lg:cosign-requirement l (list :type :deposit-open) 130)))) (values (first r) (length (second r)))))
                   '(2 3))
      (check-equal "a removal: 3 of the 5 vault keys"
                   (multiple-value-list (let ((r (multiple-value-list (lg:cosign-requirement l (list :type :quorum-removal) 130)))) (values (first r) (length (second r)))))
                   '(3 5))
      (check-equal "a rotation that keeps the keys: 3" (lg:cosign-requirement l (list :type :quorum-begin :quorum-members m :quorum-standbys s) 130) 3)
      (check-equal "a rotation that seats a new key: 4"
                   (lg:cosign-requirement l (list :type :quorum-begin :quorum-members m :quorum-standbys (list (first s) (first extra))) 130) 4)
      (check-equal "past expiry a record needs the same" (lg:cosign-requirement l (list :type :quorum-removal) 9000) 3)
      (check-equal "past expiry an ordinary update is not cosigned"
                   (third (multiple-value-list (lg:cosign-requirement l (list :type :deposit-open) 9000))) nil)
      ;; what a one-vault ledger does not take
      (check "no arms: the lottery's operations are not operations"
             (notany (lambda (type) (ignore-errors (op:encode-operation (list :type type))))
                     '(:dispute-armed :dispute-yield :dispute-acquire :obligation-record)))
      (check-equal "no way back to the timelocked family: its rulesets are not registered"
                   (let ((c (lg:copy-ledger l))) (dolist (k m) (add c k 0 130)) (begin c m nil 300 :ruleset "yield-evidence-v9")) :unknown-ruleset)
      (check-equal "a removal exists only under one-vault"
                   (let ((c (lg:make-ledger)))
                     (ovl-apply c (list :type :ledger-open :operator-id operator :reserves-id "g" :genesis-block 0 :reserves-amount 0 :collateral-amount 0) :by operator)
                     (removal c (first m) 10 :reason 2 :vacate-height 0 :members m :amount 0))
                   :one-vault-only)
      ;; notice for new keys
      (let ((c (lg:copy-ledger l)) (new-s (list (first s) (first extra))))
        (dolist (k m) (add c k 0 400)) (add c (first s) 1 400) (add c (first extra) 1 400)
        (check-equal "a new key staged 100 blocks before the cutoff is refused" (begin (lg:copy-ledger c) m new-s 600 :cutoff 500) :key-notice)
        (check "one staged 144 blocks before it is seated" (lg::ledger-p (begin (lg:copy-ledger c) m new-s 600 :cutoff 544)))
        (check-equal "the default cutoff counts the same way" (begin (lg:copy-ledger c) m new-s 687) :key-notice)
        (check "and passes a block later" (lg::ledger-p (begin (lg:copy-ledger c) m new-s 688))))
      (let ((c (lg:copy-ledger l)))
        (dolist (k m) (add c k 0 400)) (dolist (k s) (add c k 1 400))
        (check "the same keys need no notice" (lg::ledger-p (begin c m s 410))))
      ;; removal: who, which keys, why
      (multiple-value-bind (res col) (due l :absent)
        (check-equal "absent: the vault keeps what is owed" (list res col) '(50000000 0))
        (flet ((absent (&rest args) (apply #'removal (lg:copy-ledger l) (first m) 264 (append args (list :reason 2 :vacate-height 120 :members m :standbys s :amount res)))))
          (check-equal "inactive: a block early is refused" (removal (lg:copy-ledger l) (first m) 263 :reason 2 :vacate-height 120 :members m :standbys s :amount res)
                       :not-inactive)
          (check-equal "inactive: the height named must be the last update's" (absent :vacate-height 119) :not-inactive)
          (check-equal "a key outside the vault cannot record it" (removal (lg:copy-ledger l) (first extra) 264 :reason 2 :vacate-height 120 :members m :standbys s :amount res)
                       :removal-recorder)
          (check-equal "nor the operator" (removal (lg:copy-ledger l) operator 264 :reason 2 :vacate-height 120 :members m :standbys s :amount res) :removal-recorder)
          (check-equal "absence removes no key" (absent :removed (list (second m)) :members (list (first m) (first s) (third m)) :standbys (rest s)) :removal-proofs)
          (check-equal "the amounts are the ones due" (absent :amount (1+ res)) :removal-amounts)
          (check-equal "absence credits nothing" (absent :uncredited (u:cat dep (u:int->be 1000 8))) :uncredited)
          (check-equal "expired: not before quorum_expiry" (removal (lg:copy-ledger l) (first m) 4999 :reason 3 :vacate-height 5000 :members m :standbys s :amount res)
                       :not-expired)
          (check "expired: from quorum_expiry" (lg::ledger-p (removal (lg:copy-ledger l) (first m) 5000 :reason 3 :vacate-height 5000 :members m :standbys s :amount res)))
          (let ((v (absent)))
            (check "inactive: 144 blocks after the last update it is recorded" (lg::ledger-p v))
            (check "the ledger is vacant, with no operator and no collateral"
                   (and (lg:ledger-vacant v) (null (lg:ledger-operator-key v)) (zerop (lg:ledger-collateral-amount v))))
            (check-equal "reserves are what is owed" (lg:ledger-reserves-amount v) 50000000)
            (check-equal "every key is still in the vault" (lg:vault-keys v) (append m s))
            (check-equal "a vacant ledger takes no deposit operation"
                         (ovl-apply (lg:copy-ledger v) (list :type :deposit-open :deposit-id (u:int->be 8 16) :descriptor "pk(y)") :height 270 :by (first m))
                         :ledger-vacant)
            (check-equal "there is no operator to remove twice" (removal (lg:copy-ledger v) (first m) 600 :reason 2 :vacate-height 264 :members m :standbys s :amount res)
                         :ledger-vacant)
            (check-equal "the seat does not go to a key outside the vault"
                         (ovl-apply (lg:copy-ledger v) (list :type :operator-seat :removal-hash h :deciding-block-hash h :deciding-block-height 270) :height 276 :by (first extra))
                         :seat-not-a-vault-key)
            ;; a member takes the seat
            (let ((w (second m)))
              (ovl-apply v (list :type :operator-seat :removal-hash h :deciding-block-hash h :deciding-block-height 270) :height 276 :by w)
              (check "a member takes the seat and is the operator" (and (equalp (lg:ledger-operator-key v) w) (lg:ledger-seated v) (null (lg:ledger-vacant v))))
              (check-equal "it is marked drawn" (lg:ledger-drawn v) (list w))
              (check-equal "until it rotates the ledger takes only establishment operations"
                           (ovl-apply (lg:copy-ledger v) (list :type :deposit-open :deposit-id (u:int->be 8 16) :descriptor "pk(y)") :height 280 :by w)
                           :awaiting-first-rotation)
              ;; it stages a quorum without itself: two members stay, a new member and the standbys
              (let ((nm (list (first m) (third m) (first extra))) (c (lg:copy-ledger v)))
                (dolist (k nm) (add c k 0 280 w)) (dolist (k s) (add c k 1 280 w))
                (check-equal "its first rotation seats a new key: 4 of 5" (lg:cosign-requirement c (list :type :quorum-begin :quorum-members nm :quorum-standbys s) 500) 4)
                (check-equal "it cannot keep its own key in the vault"
                             (let ((c2 (lg:copy-ledger v))) (dolist (k m) (add c2 k 0 280 w)) (dolist (k s) (add c2 k 1 280 w)) (begin c2 m s 400 :by w))
                             :operator-holds-vault-key)
                (check-equal "its new key needs notice too" (begin (lg:copy-ledger c) nm s 500 :by w :amount 50000000 :collateral 12500000 :cutoff 400) :key-notice)
                (let ((r (begin c nm s 600 :by w :amount 50000000 :collateral 12500000)))
                  (check "with notice, its rotation is recorded" (lg::ledger-p r))
                  (check "the succession is over" (and (null (lg:ledger-seated c)) (null (lg:ledger-drawn c)) (equalp (lg:ledger-operator-key c) w)))
                  (check "and the ledger takes deposits again"
                         (lg::ledger-p (ovl-apply c (list :type :deposit-open :deposit-id (u:int->be 8 16) :descriptor "pk(y)") :height 610 :by w))))))
            ;; passed over is the ledger's rule (§8.1, §8.5): D = 270, so D + s = 414 and D + 2s + w = 702
            (let* ((w (second m)) (nm (list (first m) (third m) (first extra))) (seat (list :type :operator-seat :removal-hash h :deciding-block-hash h :deciding-block-height 270))
                   (four (let ((c (lg:copy-ledger v))) (dolist (k nm) (add c k 0 280 w)) (add c (first s) 1 280 w) c))
                   (full (let ((c (lg:copy-ledger four))) (add c (second s) 1 413 w) c)))
              (flet ((kind (x) (if (lg::ledger-p x) :taken x))
                     (unstage (ledger key height)
                       (ovl-apply ledger (list :type :quorum-remove-member :quorum-member key :operator-signature (u:cat h h)) :height height :by w)))
                (check-equal "a seat signed at D + s is late; a block earlier it is taken"
                             (list (kind (ovl-apply (lg:copy-ledger (absent)) seat :height 414 :by w)) (kind (ovl-apply (lg:copy-ledger (absent)) seat :height 413 :by w)))
                             '(:passed-over :taken))
                (check-equal "the staging is complete a block before D + s, and not at D + s"
                             (list (kind (add (lg:copy-ledger four) (second s) 1 413 w)) (kind (add (lg:copy-ledger four) (second s) 1 414 w)))
                             '(:taken :passed-over))
                (check-equal "a winner that staged nothing in time stages nothing after" (kind (add (lg:copy-ledger v) (first m) 0 414 w)) :passed-over)
                (check-equal "nor does it rotate" (kind (begin (lg:copy-ledger four) nm s 600 :by w :amount 50000000 :collateral 12500000)) :passed-over)
                (check-equal "a quorum that holds its own key is no staging"
                             (kind (let ((c (lg:copy-ledger v))) (dolist (k m) (add c k 0 280 w)) (dolist (k s) (add c k 1 280 w)) (add c (first extra) 1 414 w)))
                             :passed-over)
                (check-equal "a staging complete and undone below D + s is none at D + s"
                             (kind (let ((c (lg:copy-ledger full))) (unstage c (second s) 413) (add c (second s) 1 414 w)))
                             :passed-over)
                (check-equal "staged in time, it goes on staging past D + s"
                             (kind (let ((c (lg:copy-ledger full))) (unstage c (second s) 500) (add c (second extra) 1 500 w)))
                             :taken)
                (check-equal "and rotates a block before D + 2s + w, and not at it"
                             (list (kind (begin (lg:copy-ledger full) nm s 701 :by w :amount 50000000 :collateral 12500000))
                                   (kind (begin (lg:copy-ledger full) nm s 702 :by w :amount 50000000 :collateral 12500000)))
                             '(:taken :passed-over))
                (check-equal "at D + 2s + w it stages nothing either" (kind (add (lg:copy-ledger full) (second extra) 1 702 w)) :passed-over)
                (check-equal "a passed-over winner still sits, and the next round's seat is taken over it"
                             (kind (ovl-apply (lg:copy-ledger four) (list :type :operator-seat :removal-hash h :deciding-block-hash h :deciding-block-height 414)
                                              :height 420 :by (third m)))
                             :taken)
                (let ((p (ov:ledger-removal-plan four :vacant nil 4 2000000)) (lg:*removal-proof-checker* nil))
                  (check-equal "and so is a removal, by another key or by its own (a vacant vault's fee is spliced in)"
                               (mapcar (lambda (by)
                                         (kind (ovl-apply (lg:copy-ledger four)
                                                          (list :type :quorum-removal :reserves-id "v2" :spending-txid h :new-outpoint-txid h :new-outpoint-vout 0
                                                                :ledger-hash h :removed-keys (list (third m)) :removal-proofs "[]"
                                                                :quorum-members (list (first m) (second m) (first s)) :quorum-standbys (rest s)
                                                                :amount (ov:plan-reserves-msats p) :collateral-amount (ov:plan-collateral-msats p)
                                                                :splice-in-outpoint (u:cat h (u:int->be 0 4)) :splice-in-amount 2000000)
                                                          :height 500 :by by :seq 9)))
                                       (list (first m) w))
                               '(:taken :taken)))
                ;; §8.4: the update that leaves a full quorum staged is signed by T of the vault's keys
                (flet ((needs (ledger op) (let ((r (multiple-value-list (lg:cosign-requirement ledger op 300)))) (list (first r) (length (second r)))))
                       (adding (key role) (list :type :quorum-add-member :quorum-member key :role role))
                       (removing (key) (list :type :quorum-remove-member :quorum-member key)))
                  (check-equal "a staging update that leaves the quorum short: 2 of the 3 members" (needs v (adding (first m) 0)) '(2 3))
                  (check-equal "the one that completes it: 3 of the 5 vault keys" (needs four (adding (second s) 1)) '(3 5))
                  (check-equal "one that would complete it with the winner's own key does not" (needs four (adding w 1)) '(2 3))
                  (check-equal "re-staging a key of a full quorum completes it again" (needs full (adding (second s) 1)) '(3 5))
                  (check-equal "an update that leaves it short again: the members" (needs full (removing (second s))) '(2 3))
                  (check-equal "a removal that leaves a full quorum: the vault's keys"
                               (needs (let ((c (lg:copy-ledger full))) (add c (second extra) 1 300 w) c) (removing (second extra))) '(3 5))
                  (check-equal "an operator that has rotated stages as ever: the members"
                               (needs (let ((c (lg:copy-ledger full))) (begin c nm s 600 :by w :amount 50000000 :collateral 12500000) c) (adding (second extra) 1))
                               '(2 3))
                  ;; signatures: the three members are keys 2-4 of OV-KEYS, the winner the third key
                  (let* ((privs (ov-keys 12)) (o (adding (second s) 1))
                         (u (up:make-signed-update :operator-id w :ledger-id h :seq 9 :prev-hash h :block-height 300 :block-hash h
                                                   :message (op:encode-operation (append o (list :quorum-member-signature (u:cat h h) :member-ledger-id "x"))))))
                    (flet ((signed-by (&rest ns)
                             (setf (up:update-cosignatures u) (mapcar (lambda (n) (up:sign-cosignature u (nth n privs) (nth n pubs) h)) ns))
                             (multiple-value-bind (required signers) (lg:cosign-requirement four o 300)
                               (and (up:verify-cosignatures u :quorum (mapcar #'lg:member-pubkey signers) :threshold required) t))))
                      (check "two members alone do not complete a winner's staging" (not (signed-by 1 3)))
                      (check "nor one member and one standby" (not (signed-by 1 4)))
                      (check "with the winner's own signature they are T" (signed-by 1 3 2))
                      (check "two members and a standby are T" (signed-by 1 3 5))
                      (check "a key outside the vault does not count" (not (signed-by 1 3 7))))))))
            ;; a winner passed over: the next takes the seat over it
            (let ((c (lg:copy-ledger v)))
              (ovl-apply c (list :type :operator-seat :removal-hash h :deciding-block-hash h :deciding-block-height 270) :height 276 :by (second m))
              (ovl-apply c (list :type :operator-seat :removal-hash h :deciding-block-hash h :deciding-block-height 414) :height 420 :by (third m))
              (check "a later winner takes the seat over one that did not rotate"
                     (and (equalp (lg:ledger-operator-key c) (third m)) (= (length (lg:ledger-drawn c)) 2)))))))
      ;; a convicted member
      (multiple-value-bind (res col) (due l :stays)
        (let* ((left-m (list (first m) (first s) (third m))) (left-s (rest s)))
          (flet ((convict (&rest args) (apply #'removal (lg:copy-ledger l) (first m) 130
                                              (append args (list :removed (list (second m)) :proofs "[]"
                                                                 :members left-m :standbys left-s :amount res :collateral col)))))
            (check-equal "a key is not removed without a proof" (convict :proofs nil) :removal-proofs)
            (check-equal "the keys left are the record's, a standby in the emptied seat" (convict :members (list (first m) (third m)) :standbys s) :keys-left)
            (check-equal "a key does not record its own removal"
                         (removal (lg:copy-ledger l) (second m) 130 :removed (list (second m)) :proofs "[]" :members left-m :standbys left-s :amount res :collateral col)
                         :removal-recorder)
            (let ((v (convict)))
              (check "a convicted member is removed, and the operator stays" (and (lg::ledger-p v) (equalp (lg:ledger-operator-key v) operator) (null (lg:ledger-vacant v))))
              (check-equal "the first standby sits as a member" (mapcar #'lg:member-pubkey (lg:ledger-quorum-members v)) left-m)
              (check-equal "one standby is left" (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys v)) left-s)
              (check-equal "four keys: a record needs 3" (lg:cosign-requirement v (list :type :quorum-removal) 140) 3)
              (check-equal "the collateral paid the fee" (list (lg:ledger-reserves-amount v) (< (lg:ledger-collateral-amount v) 20000000)) '(80000000 t))))))
      ;; fraud: uncredited payments first
      (multiple-value-bind (res col p) (due l :fraud :uncredited '(10000000))
        (declare (ignore col))
        (let ((v (removal (lg:copy-ledger l) (first m) 130 :reason 1 :proofs "[]" :members m :standbys s :amount res
                                                         :uncredited (u:cat dep (u:int->be 10000000 8)))))
          (check "an operator removed for fraud leaves the ledger vacant" (and (lg::ledger-p v) (lg:ledger-vacant v)))
          (check-equal "the uncredited payment is credited" (lg:total-obligations v) 60000000)
          (check-equal "and the reserves cover it" (lg:ledger-reserves-amount v) 60000000)
          (check-equal "five keys share what is left" (length (ov:rung-stakes (ov:plan-rung p 0))) 5)
          (check-equal "fraud needs a proof" (removal (lg:copy-ledger l) (first m) 130 :reason 1 :members m :standbys s :amount res) :removal-proofs))))))

;;; §6: a splice-in is spent whole.  What it holds beyond the shortfall stays where the formulas
;;; put it, and one on a removal that needs none is no ground to refuse.
(with-gate ("a splice-in beyond the shortfall stays in the move (DEP-23 §6)")
  (flet ((fee (splice-p) (ov:removal-fee-fn 5 2 splice-p)))
    (let ((alone (ov:removal-plan :case :stays :vault 39000 :obligations-msats 0 :reserves-msats 30000000 :fee-fn (fee nil)))
          (with (ov:removal-plan :case :stays :vault 39000 :splice 5000 :obligations-msats 0 :reserves-msats 30000000 :fee-fn (fee t))))
      (check-equal "the operator stays and its collateral pays the fee without help: the splice-in, less what its own input costs, is collateral"
                   (list (ov:plan-reserves-msats with) (ov:plan-collateral-msats with))
                   (list (ov:plan-reserves-msats alone) (+ (ov:plan-collateral-msats alone) (* 1000 (- 5000 (* 2 68)))))))
    (let ((f0 (funcall (fee t) 0 0))
          (p (ov:removal-plan :case :vacant :vault 10000 :splice 5000 :obligations-msats 10000000 :reserves-msats 10000000 :fee-fn (fee t))))
      (check-equal "a vacant ledger with no stake: the fee is the shortfall, and the rest is reserves"
                   (list (ov:plan-reserves-msats p) (ov:plan-collateral-msats p) (ov:rung-next-vault (ov:plan-rung p 0)))
                   (list (* 1000 (- 15000 f0)) 0 (- 15000 f0))))
    (let ((p (ov:removal-plan :case :absent :vault 10000 :splice 5000 :obligations-msats 10000000 :reserves-msats 10000000 :fee-fn (fee t))))
      (check-equal "the operator is removed for absence: the rest returns with its stake"
                   (list (ov:rung-next-vault (ov:plan-rung p 0)) (ov:rung-stakes (ov:plan-rung p 0)))
                   (list 10000 (list (- 5000 (funcall (fee t) 0 1))))))))

(report)
