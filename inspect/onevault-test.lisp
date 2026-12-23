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
        (check-equal "its discriminant is 48" (op:discriminant :quorum-removal) 48)
        (check-equal "it names the reason" (op:field d :vacate-reason) 1)
        (check "and the keys removed and left" (and (equalp (op:field d :removed-keys) (list (fourth pubs)))
                                                   (equalp (op:field d :quorum-standbys) (list (fifth pubs))))))
      (let ((d (round-trip seat)))
        (check "an OperatorSeat round-trips" d)
        (check-equal "its discriminant is 49" (op:discriminant :operator-seat) 49)
        (check-equal "it names the deciding block" (op:field d :deciding-block-height) 900000))
      (let ((d (round-trip (list :type :quorum-add-member :quorum-member (first pubs) :quorum-member-signature (u:cat h h)
                                 :member-ledger-id "ledger" :role 1 :succession-max 5000000000))))
        (check "a QuorumAddMember carries a role and a limit" (and d (= (op:field d :role) 1) (= (op:field d :succession-max) 5000000000)))))))

(report)
