;;;; inspect/rotation-effect.lisp — DEP-05 §When a rotation takes effect (confirmed-vault-v10): the
;;;; shared vector rotation_effect.json (written here with CL_DEPOSITS_WRITE_VECTORS; deposits-rust
;;;; folds the same updates and compares the same state) and its gate.  Loaded after harness.lisp.
(in-package #:cl-deposits.test)

(defun re-priv (i) (tk (+ 717171717 (* i 1000003))))
(defun re-pub (i) (up:compressed-pubkey (re-priv i)))
(defun re-txid (s) (u:sha256 (u:ascii->bytes s)))
(defun re-dep (n) (subseq (re-txid (format nil "re deposit ~a" n)) 0 16))
(defparameter *re-genesis* 1000)
(defun re-lid () (op:compute-ledger-id (re-pub 0) "re:reserves" *re-genesis*))
(defparameter *re-exit-spk* (u:cat (u:octets 0 20) (subseq (re-txid "re exit") 0 20)))

(defun re-blob (i)
  "Member I's QuorumMemberResponse TLV (fields 1-7, as MEMBER-RESPONSE-BLOB writes them), declaring
   every ruleset this build supports."
  (tlv:encode (list (cons 1 (u:int->be 1 2)) (cons 2 (re-pub i)) (cons 3 (re-pub 0))
                    (cons 4 (u:ascii->bytes (u:bytes->hex (re-lid)))) (cons 5 (u:ascii->bytes "confirmed-vault-v10"))
                    (cons 6 (u:ascii->bytes "member-ledger"))
                    (cons 7 (apply #'u:cat (mapcar (lambda (s) (u:cat (u:octets (length s)) (u:ascii->bytes s)))
                                                   lg:+supported-rulesets+))))))

(defun re-add (i)
  (list :type :quorum-add-member :quorum-member (re-pub i)
        :quorum-member-signature (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0)
        :member-ledger-id "member-ledger" :member-response (re-blob i)))

(defun re-qb (members ruleset &key (amount 1000000000) (collateral 300000000) (expiry 5000) rungs exits cutoff)
  (let ((fund (re-txid (format nil "re fund ~a" members))))
    (append (list :type :quorum-begin :reserves-id (format nil "re:vault:~{~a~}" members)
                  :spending-txid (or (first rungs) fund) :new-outpoint-txid (or (first rungs) fund)
                  :new-outpoint-vout 0 :amount amount :quorum-expiry expiry
                  :ledger-hash (re-txid (format nil "re ledger hash ~a" members))
                  :quorum-members (mapcar #'re-pub members) :collateral-amount collateral
                  :protocol-version ruleset)
            (when exits (list :exit-cutoff-height cutoff :exit-outputs exits))
            (when rungs (list :rotation-rungs (apply #'u:cat rungs))))))

(defparameter *re-exit*
  (list :type :exit-request :deposit-id (re-dep 1) :amount 50000000 :exit-address *re-exit-spk*
        :nonce 7 :expiry 99999 :witness '()))
(defun re-exit-id () (u:sha256 (op:encode-operation *re-exit*)))
(defun re-credit (tag dep amount)
  (list :type :onchain-credit :txid (re-txid (format nil "re credit ~a" tag)) :vout 0
        :deposit-id (re-dep dep) :amount amount :funding-address "re:funding"))
(defun re-rungs (tag) (list (re-txid (format nil "~a rung 0" tag)) (re-txid (format nil "~a rung 1" tag))))

(defun re-prefix (ruleset)
  "Members 1-3 seated by a first QuorumBegin (no vault to rotate: in effect at once), two deposits
   credited, an exit requested, members 4-6 staged, and a rotating QuorumBegin to them that settles
   the exit, with a smaller vault (660M reserves) than the effective one (1000M)."
  (append (loop for i from 1 to 3 collect (list 1001 (re-add i)))
          (list (list 1002 (re-qb '(1 2 3) ruleset))
                (list 1003 (list :type :deposit-open :deposit-id (re-dep 1) :descriptor (format nil "pk(~a)" (u:bytes->hex (re-pub 11)))))
                (list 1003 (list :type :deposit-open :deposit-id (re-dep 2) :descriptor (format nil "pk(~a)" (u:bytes->hex (re-pub 12)))))
                (list 1004 (re-credit "a" 1 400000000))
                (list 1004 (re-credit "b" 2 300000000))
                (list 1005 *re-exit*))
          (loop for i from 4 to 6 collect (list 1200 (re-add i)))
          (list (list 1300 (re-qb '(4 5 6) ruleset :amount 660000000 :collateral 200000000 :expiry 6000
                                  :rungs (re-rungs "qb2") :exits (list (list (re-dep 1) 50000000 1)) :cutoff 1200)))))

(defun re-confirm (qb-seq rung &key (height 1310))
  "A RotationConfirm of the QuorumBegin at QB-SEQ (a function of the chain so far) by RUNG."
  (lambda (chain)
    (list :type :rotation-confirm :confirmed-quorum-begin (up:content-hash (nth qb-seq chain))
          :confirmed-rung-txid rung :confirmed-block-height height
          :confirmed-block-hash (re-txid (format nil "re block ~a" height)))))

(defun re-cases ()
  (let ((v10 "confirmed-vault-v10") (v9 "yield-evidence-v9"))
    (list
     (list "confirm" v10
           (append (re-prefix v10)
                   (list (list 1301 (re-credit "over" 1 100000000) "over_obligation")
                         (list 1301 (re-credit "fits" 2 1000000))
                         (list 1302 (list :type :exit-cancel :deposit-id (re-dep 1) :exit-request-id (re-exit-id)
                                          :nonce 8 :expiry 99999 :witness '())
                               "exit_settling")
                         (list 1310 (re-confirm 13 (re-txid "not a rung")) "rotation_confirm")
                         (list 1310 (re-confirm 13 (second (re-rungs "qb2"))))
                         (list 1311 (re-confirm 13 (first (re-rungs "qb2"))) "rotation_confirm"))))
     (list "supersede" v10
           (append (re-prefix v10)
                   (loop for i from 7 to 9 collect (list 1320 (re-add i)))
                   (list (list 1330 (re-qb '(7 8 9) v10 :amount 660000000 :collateral 200000000 :expiry 6500
                                           :rungs (re-rungs "qb3") :exits (list (list (re-dep 1) 50000000 1)) :cutoff 1200))
                         (list 1331 (re-add 10))
                         (list 1340 (re-confirm 13 (first (re-rungs "qb2"))))
                         (list 1341 (re-confirm 17 (first (re-rungs "qb3"))) "rotation_confirm"))))
     (list "late" v10
           (append (re-prefix v10)
                   (list (list 6100 (re-confirm 13 (first (re-rungs "qb2")) :height 6090)))))
     (list "v9_contrast" v9
           (append (re-prefix v9)
                   (list (list 1310 (re-confirm 13 (first (re-rungs "qb2"))) "unknown_operation")))))))

(defun re-sorted-hex (bytes-list) (sort (mapcar #'u:bytes->hex bytes-list) #'string<))

(defun re-state (l)
  "The state the vector compares, as an alist (lists as (:arr ...), so an empty one is [])."
  (list (cons "members" (arr (re-sorted-hex (mapcar #'lg::member-pubkey (lg:ledger-quorum-members l)))))
        (cons "staged" (arr (re-sorted-hex (mapcar #'lg::member-pubkey (lg:ledger-next-quorum-members l)))))
        (cons "quorum_expiry" (lg:ledger-quorum-expiry l))
        (cons "reserves" (lg:ledger-reserves-amount l))
        (cons "collateral" (lg:ledger-collateral-amount l))
        (cons "ruleset" (lg:ledger-active-ruleset l))
        (cons "effective_qb_seq" (lg:ledger-effective-qb-seq l))
        (cons "pending" (arr (re-sorted-hex (mapcar (lambda (p) (getf p :hash)) (lg:ledger-pending-rotations l)))))
        (cons "deposits" (arr (mapcar #'arr (sort (loop for d being the hash-values of (lg:ledger-deposits l)
                                                         collect (list (u:bytes->hex (lg::deposit-id d)) (lg::deposit-balance d)
                                                                       (lg::deposit-locked-balance d) (or (lg:deposit-held d) 0)))
                                                   #'string< :key #'first))))
        (cons "exits" (arr (re-sorted-hex (loop for k being the hash-keys of (lg:ledger-pending-exits l) collect k))))
        (cons "settling" (arr (re-sorted-hex (lg:settling-exit-ids l))))))

(defun re-kind (e) (substitute #\_ #\- (string-downcase (symbol-name (lg::ledger-error-kind e)))))

(defun re-fold (ruleset steps)
  "Build and fold STEPS: ((height op [expected-kind]) ...).  Each update is made at the tip; a
   refused one is not appended.  Returns ((update verdict state) ...)."
  (let* ((op-priv (re-priv 0)) (opk (re-pub 0)) (lid (re-lid))
         (zero (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))
         (chain '()) (l (lg:make-ledger)) (out '()))
    (flet ((mk (seq prev height o)
             (let ((u (up:make-signed-update :operator-id opk :ledger-id lid :seq seq :prev-hash prev :block-height height
                                             :block-hash (re-txid (format nil "re block ~a" height))
                                             :message (op:encode-operation o))))
               (up:sign-operator u op-priv) u)))
      (dolist (step (cons (list *re-genesis* (list :type :ledger-open :operator-id opk :reserves-id "re:reserves"
                                                   :genesis-block *re-genesis* :reserves-amount 0 :collateral-amount 0
                                                   :protocol-version ruleset))
                          steps))
        (destructuring-bind (height o &optional expected) step
          (let* ((o (lg:fill-balance-commitments l (if (functionp o) (funcall o chain) o) height (length chain)))
                 (u (mk (length chain) (if chain (up:chain-hash (car (last chain))) zero) height o))
                 (try (lg:copy-ledger l))
                 (verdict (handler-case (progn (lg:apply-update try u) "ok")
                            (lg:ledger-error (e) (re-kind e)))))
            (when (string= verdict "ok")
              (setf l try chain (append chain (list u))))
            (push (list u verdict (and (string= verdict "ok") (re-state l)) (or expected "ok")) out))))
      (nreverse out))))

(defun arr (list) (cons :arr list))

(defun re-json-value (v out)
  (cond ((null v) (write-string "null" out))
        ((and (consp v) (eq (car v) :arr)) (re-json-value-list (cdr v) out))
        ((integerp v) (format out "~d" v))
        ((stringp v) (format out "~s" v))
        ((and (consp v) (consp (car v)) (stringp (caar v)))   ; alist: an object
         (write-char #\{ out)
         (loop for (k . x) in v for first = t then nil
               do (unless first (write-string ", " out)) (format out "~s: " k) (re-json-value x out))
         (write-char #\} out))
        ((listp v) (re-json-value-list v out))))

(defun re-json-value-list (v out)
  (cond ((listp v) (write-char #\[ out)
                   (loop for x in v for first = t then nil do (unless first (write-string ", " out)) (re-json-value x out))
                   (write-char #\] out))))

(with-gate ("DEP-05 §When a rotation takes effect: the shared rotation_effect vector")
  (let ((folded (loop for (name ruleset steps) in (re-cases) collect (list name ruleset (re-fold ruleset steps)))))
    (loop for (name nil results) in folded
          do (loop for (u verdict nil expected) in results
                   do (check-equal (format nil "~a seq ~a: ~a" name (up:update-seq u) expected) verdict expected)))
    (when (uiop:getenv "CL_DEPOSITS_WRITE_VECTORS")
      (with-open-file (o (vector-path "rotation_effect.json") :direction :output :if-exists :supersede)
        (format o "{~%  \"description\": \"DEP-05 When a rotation takes effect (confirmed-vault-v10), shared by cl-deposits and deposits-rust, generated by cl-deposits (inspect/rotation-effect.lisp with CL_DEPOSITS_WRITE_VECTORS). Each case folds its updates in order from an empty ledger. verdict ok: the update applies and state is the ledger after it; otherwise the update is refused with that violation kind and is not applied (the next update is built at the same sequence). Not verified: signatures and cosignatures (the fold's job is state).\",~%  \"cases\": [~%")
        (loop for (name ruleset results) in folded for fc = t then nil
              do (unless fc (format o ",~%"))
                 (format o "    {\"name\": ~s, \"ruleset\": ~s, \"steps\": [~%" name ruleset)
                 (loop for (u verdict state) in results for fs = t then nil
                       do (unless fs (format o ",~%"))
                          (format o "      {\"update\": ~s, \"verdict\": ~s, \"state\": " (u:bytes->hex (up:encode-update u)) verdict)
                          (re-json-value state o)
                          (write-string "}" o))
                 (format o "~%    ]}"))
        (format o "~%  ]~%}~%")))
    ;; Read back: the vector folds to what it says (a regenerated vector that drifted fails here).
    (let* ((j (w:parse-json (uiop:read-file-string (vector-path "rotation_effect.json")))) (n 0))
      (dolist (c (coerce (w:jget j "cases") 'list))
        (let ((l (lg:make-ledger)) (hist '()))
          (dolist (s (coerce (w:jget c "steps") 'list))
            (incf n)
            (let* ((u (up:decode-update (u:hex->bytes (w:jget s "update")))) (try (lg:copy-ledger l))
                   (verdict (handler-case (progn (lg:apply-update try u) "ok") (lg:ledger-error (e) (re-kind e)))))
              (check-equal (format nil "vector ~a seq ~a verdict" (w:jget c "name") (up:update-seq u)) verdict (w:jget s "verdict"))
              (when (string= verdict "ok")
                (setf l try)
                (push u hist)
                (check-equal (format nil "vector ~a seq ~a: the history's effective QuorumBegin is the fold's" (w:jget c "name") (up:update-seq u))
                             (fr:effective-quorum-begin-seq hist (up:update-seq u)) (lg:ledger-effective-qb-seq l))
                (let ((want (with-output-to-string (o) (re-json-value (re-state l) o)))
                      (got (w:json (w:jget s "state"))))
                  (check (format nil "vector ~a seq ~a state" (w:jget c "name") (up:update-seq u))
                         (string= (w:json (w:parse-json want)) got))))))))
      (check "the vector has steps" (> n 40)))))

;;; rotation_confirm_cosign.json: whether a member cosigns a RotationConfirm (ROTATION-CONFIRM-VERDICT),
;;; shared with deposits-rust.  Written with CL_DEPOSITS_WRITE_VECTORS.
(defun rcc-cases ()
  (let* ((qb (re-txid "rcc qb")) (other (re-txid "rcc other qb"))
         (r0 (re-txid "rcc rung 0")) (r1 (re-txid "rcc rung 1"))
         (bh (re-txid "rcc block 500")) (bh2 (re-txid "rcc block 501"))
         (pending (list (cons qb (list r0 r1))))
         (v10 "confirmed-vault-v10"))
    (flet ((c (name ruleset pending qbh rung height hash observed tip depth verdict)
             (list name ruleset pending qbh rung height hash observed tip depth verdict)))
      (list (c "confirmed_at_depth" v10 pending qb r1 500 bh (cons 500 bh) 502 3 "sign")
            (c "rung_0_at_depth_1" v10 pending qb r0 500 bh (cons 500 bh) 500 1 "sign")
            (c "one_short_of_depth" v10 pending qb r1 500 bh (cons 500 bh) 501 3 "retry")
            (c "not_seen" v10 pending qb r1 500 bh nil 510 3 "retry")
            (c "another_block_hash" v10 pending qb r1 500 bh (cons 500 bh2) 510 3 "refuse")
            (c "another_block_height" v10 pending qb r1 500 bh (cons 501 bh) 510 3 "refuse")
            (c "not_a_rung" v10 pending qb (re-txid "rcc stranger") 500 bh (cons 500 bh) 510 3 "refuse")
            (c "not_pending" v10 pending other r1 500 bh (cons 500 bh) 510 3 "refuse")
            (c "nothing_pending" v10 '() qb r1 500 bh (cons 500 bh) 510 3 "refuse")
            (c "earlier_ruleset" "yield-evidence-v9" pending qb r1 500 bh (cons 500 bh) 510 3 "refuse")))))

(defun rcc-verdict (case)
  (destructuring-bind (name ruleset pending qbh rung height hash observed tip depth verdict) case
    (declare (ignore name verdict))
    (string-downcase (symbol-name (lg:rotation-confirm-verdict
                                   ruleset pending
                                   (list :type :rotation-confirm :confirmed-quorum-begin qbh :confirmed-rung-txid rung
                                         :confirmed-block-height height :confirmed-block-hash hash)
                                   observed tip depth)))))

(with-gate ("DEP-05 §When a rotation takes effect: the shared rotation_confirm_cosign vector")
  (dolist (c (rcc-cases)) (check-equal (format nil "~a" (first c)) (rcc-verdict c) (car (last c))))
  (when (uiop:getenv "CL_DEPOSITS_WRITE_VECTORS")
    (with-open-file (o (vector-path "rotation_confirm_cosign.json") :direction :output :if-exists :supersede)
      (format o "{~%  \"description\": \"DEP-05 When a rotation takes effect (confirmed-vault-v10): whether a member cosigns a RotationConfirm, shared by cl-deposits (rotation-confirm-verdict) and deposits-rust, generated by cl-deposits (inspect/rotation-effect.lisp with CL_DEPOSITS_WRITE_VECTORS). pending: the ledger's pending rotations, each its QuorumBegin content hash and rung txids. op: the RotationConfirm's fields. observed: the block (height, hash) the member's chain holds the rung in, null if it has not seen it confirmed. tip: the member's chain tip. depth: the confirmations it requires. verdict: sign, refuse, or retry (refused for now).\",~%  \"cases\": [~%")
      (loop for (name ruleset pending qbh rung height hash observed tip depth verdict) in (rcc-cases) for first = t then nil
            do (unless first (format o ",~%"))
               (format o "    {\"name\": ~s, \"ruleset\": ~s, \"pending\": [~{~a~^, ~}], \"op\": {\"confirmed_quorum_begin\": ~s, \"confirmed_rung_txid\": ~s, \"confirmed_block_height\": ~d, \"confirmed_block_hash\": ~s}, \"observed\": ~a, \"tip\": ~d, \"depth\": ~d, \"verdict\": ~s}"
                       name ruleset
                       (mapcar (lambda (p) (format nil "{\"quorum_begin\": ~s, \"rungs\": [~{~s~^, ~}]}" (u:bytes->hex (car p)) (mapcar #'u:bytes->hex (cdr p)))) pending)
                       (u:bytes->hex qbh) (u:bytes->hex rung) height (u:bytes->hex hash)
                       (if observed (format nil "{\"height\": ~d, \"hash\": ~s}" (car observed) (u:bytes->hex (cdr observed))) "null")
                       tip depth verdict))
      (format o "~%  ]~%}~%")))
  (let ((j (w:parse-json (uiop:read-file-string (vector-path "rotation_confirm_cosign.json")))) (n 0))
    (dolist (c (coerce (w:jget j "cases") 'list))
      (incf n)
      (let* ((obs (w:jget c "observed"))
             (pending (mapcar (lambda (p) (cons (u:hex->bytes (w:jget p "quorum_begin")) (mapcar #'u:hex->bytes (coerce (w:jget p "rungs") 'list))))
                              (coerce (or (w:jget c "pending") #()) 'list)))
             (got (lg:rotation-confirm-verdict
                   (w:jget c "ruleset") pending
                   (list :type :rotation-confirm
                         :confirmed-quorum-begin (u:hex->bytes (w:jget c "op" "confirmed_quorum_begin"))
                         :confirmed-rung-txid (u:hex->bytes (w:jget c "op" "confirmed_rung_txid"))
                         :confirmed-block-height (w:jget c "op" "confirmed_block_height")
                         :confirmed-block-hash (u:hex->bytes (w:jget c "op" "confirmed_block_hash")))
                   (and obs (not (eq obs :null)) (cons (w:jget obs "height") (u:hex->bytes (w:jget obs "hash"))))
                   (w:jget c "tip") (w:jget c "depth"))))
        (check-equal (format nil "vector ~a" (w:jget c "name")) (string-downcase (symbol-name got)) (w:jget c "verdict"))))
    (check-equal "rotation_confirm_cosign cases" n 10)))

;;; Who reads the QuorumBegin in effect over a whole ledger's updates, its disputants' forks included:
;;; the dispute's scope (DEP-03 §"The dispute"), the governing QuorumBegin and the ruleset at a
;;; sequence, and the vaults a confiscation forked there may spend (DEP-05 "Disputes").

(defun re-ok-chain (name n)
  "The first N updates of the rotation_effect case NAME (all applied)."
  (destructuring-bind (name ruleset steps) (find name (re-cases) :key #'first :test #'string=)
    (declare (ignore name))
    (subseq (loop for (u verdict) in (re-fold ruleset steps) when (string= verdict "ok") collect u) 0 n)))

(defun re-fork (chain i lvs &optional (length 1))
  "Disputant I's fork off CHAIN after LVS: its DisputeEnter, then LENGTH - 1 ObligationRecords."
  (let ((parent (nth lvs chain)))
    (loop for k from 0 below length
          for u = (let ((u (up:make-signed-update
                            :operator-id (re-pub i) :ledger-id (re-lid) :seq (1+ (up:update-seq parent)) :prev-hash (up:chain-hash parent)
                            :block-height 1400 :block-hash (re-txid "re block 1400")
                            :message (op:encode-operation
                                      (if (zerop k)
                                          (list :type :dispute-enter :last-valid-sequence lvs :reason "fraud")
                                          (list :type :dispute-yield :lost-to (re-txid (format nil "re fork ~a ~a" i k))))))))
                    (up:sign-operator u (re-priv i)) u)
          collect u do (setf parent u))))

(defun re-reader-cases ()
  (flet ((chain (name n) (re-ok-chain name n)))
    (list
     ;; the rotation (seq 13) is pending: Q is seq 4, so a dispute entered before it was recorded counts
     (let ((c (chain "confirm" 15))) (list "pending" (append c (re-fork c 1 10 2) (re-fork c 2 14)) 14))
     ;; the same under yield-evidence-v9, where it took effect when recorded: member 1's is an older dispute
     (let ((c (chain "v9_contrast" 14))) (list "v9_contrast" (append c (re-fork c 1 10 2) (re-fork c 2 13)) 13))
     ;; confirmed (seq 15) below the highest fork point
     (let ((c (chain "confirm" 16))) (list "confirmed" (append c (re-fork c 1 10 2) (re-fork c 2 15)) 15))
     ;; a disputant's fork reuses the sequences of the QuorumBegin and of its RotationConfirm: it hides neither
     (let ((c (chain "confirm" 16))) (list "fork_over_the_confirm" (append (re-fork c 1 10 5) c (re-fork c 2 15)) 15))
     ;; two rotations pending: a confiscation may have to follow either's rung
     (let ((c (chain "supersede" 18))) (list "two_pending" (append (re-fork c 1 13 5) c (re-fork c 2 17)) 17)))))

(defun re-read-ledger (updates seq)
  "((kept (who . seq)) effective ruleset vaults): what UPDATES say at SEQ."
  (let* ((custody (nd::custody-of updates)) (chain (remove-if-not (lambda (u) (nd::custody-on-chain-p custody u)) updates))
         (qb (nd::custody-quorum-begin-at custody updates seq)))
    (list (mapcar (lambda (u) (u:bytes->hex (up:chain-hash u))) (nd::dispute-scope updates))
          (up:update-seq qb) (op:field (op:update-op qb) :protocol-version)
          (mapcar (lambda (v) (format nil "~a:~d" (u:bytes->hex (first v)) (second v))) (nd::spendable-vaults chain qb seq)))))

(with-gate ("DEP-05 §When a rotation takes effect: who reads the one in effect (shared pending_rotation_readers vector)")
  (let ((cases (loop for (name updates seq) in (re-reader-cases) collect (list name updates seq (re-read-ledger updates seq)))))
    (flet ((got (name) (fourth (find name cases :key #'first :test #'string=)))
           (forks (name) (let ((c (find name cases :key #'first :test #'string=)))
                           (loop for h in (first (fourth c))
                                 for u = (find h (second c) :key (lambda (u) (u:bytes->hex (up:chain-hash u))) :test #'string=)
                                 unless (equalp (up:update-operator-id u) (re-pub 0))
                                   collect (cons (if (equalp (up:update-operator-id u) (re-pub 1)) 1 2) (up:update-seq u))))))
      (check-equal "pending: seq 4 governs" (second (got "pending")) 4)
      (check-equal "pending: the dispute entered before the rotation was recorded counts" (forks "pending") '((1 . 11) (1 . 12) (2 . 15)))
      (check-equal "pending: its vault or either rung of the rotation" (length (fourth (got "pending"))) 3)
      (check-equal "v9 (control): seq 13 governs" (second (got "v9_contrast")) 13)
      (check-equal "v9 (control): the earlier dispute is another vault's" (forks "v9_contrast") '((2 . 14)))
      (check-equal "v9 (control): the rotation's vault alone" (length (fourth (got "v9_contrast"))) 2)
      (check-equal "confirmed: seq 13 governs" (second (got "confirmed")) 13)
      (check-equal "confirmed: the earlier dispute is another vault's" (forks "confirmed") '((2 . 16)))
      (check-equal "a fork over the RotationConfirm's sequence hides nothing" (second (got "fork_over_the_confirm")) 13)
      (check-equal "and its dispute is another vault's" (forks "fork_over_the_confirm") '((2 . 16)))
      (check-equal "two pending: seq 4 still governs" (second (got "two_pending")) 4)
      (check-equal "two pending: five vaults, the one in effect first" (length (fourth (got "two_pending"))) 5))
    (when (uiop:getenv "CL_DEPOSITS_WRITE_VECTORS")
      (with-open-file (o (vector-path "pending_rotation_readers.json") :direction :output :if-exists :supersede)
        (format o "{~%  \"description\": \"DEP-05 When a rotation takes effect (confirmed-vault-v10): what a ledger's updates, its disputants' forks among them and in any order, say while a rotation is pending. Shared by cl-deposits and deposits-rust, generated by cl-deposits (inspect/rotation-effect.lisp with CL_DEPOSITS_WRITE_VECTORS). scope: the chain hashes the current dispute keeps (DEP-03 The dispute), in the order of updates. At sequence at: governing, the QuorumBegin in effect; ruleset, the one it names; vaults, txid (internal byte order):vout, what a confiscation forked there may spend, the vault in effect first.\",~%  \"cases\": [~%")
        (loop for ((name updates seq (scope governing ruleset vaults)) . more) on cases
              do (write-string "    " o)
                 (re-json-value (list (cons "name" name) (cons "at" seq) (cons "governing" governing) (cons "ruleset" ruleset)
                                      (cons "vaults" (arr vaults)) (cons "scope" (arr scope))
                                      (cons "updates" (arr (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) updates))))
                                o)
                 (format o "~:[~;,~]~%" more))
        (format o "  ]~%}~%")))
    (let ((n 0))
      (loop for c across (w:jget (w:parse-json (uiop:read-file-string (vector-path "pending_rotation_readers.json"))) "cases")
            for updates = (map 'list (lambda (h) (up:decode-update (u:hex->bytes h))) (w:jget c "updates"))
            for want = (list (sort (coerce (w:jget c "scope") 'list) #'string<) (w:jget c "governing") (w:jget c "ruleset") (coerce (w:jget c "vaults") 'list))
            do (incf n)
               (loop for (label us) in (list (list "in order" updates) (list "reversed" (reverse updates)))
                     for got = (re-read-ledger us (w:jget c "at"))
                     do (setf (first got) (sort (copy-list (first got)) #'string<))
                        (check-equal (format nil "the file's ~a, ~a" (w:jget c "name") label) got want)))
      (check-equal "every case is in the file" n (length cases)))))

;;; DEP-05 §Obligation Limits meets a pending rotation.  On the vector's "confirm" case: 700M owed, the
;;; rotation at seq 13 pays 50M and sets 660M.
(with-gate ("a rotation recorded as pending is held to its own reserves, not to those in effect")
  (let* ((steps (coerce (w:jget (find "confirm" (coerce (w:jget (w:parse-json (uiop:read-file-string (vector-path "rotation_effect.json"))) "cases") 'list)
                                      :key (lambda (c) (w:jget c "name")) :test #'string=)
                                "steps")
                        'list))
         (updates (mapcar (lambda (s) (up:decode-update (u:hex->bytes (w:jget s "update")))) (subseq steps 0 14)))
         (before (lg:replay (butlast updates))) (qb (car (last updates))))
    (check-equal "the limit with none pending is the reserves in effect" (lg::obligation-limit before) 1000000000)
    (let ((l (lg:copy-ledger before)))
      (lg:apply-update l qb)
      (check-equal "with one, the least: its reserves and what it pays" (lg::obligation-limit l) 710000000))
    (let ((l (lg:copy-ledger before)))
      (setf (lg:ledger-reserves-amount l) 640000000)
      (check "a ledger already over its reserves may still record the rotation that cures it"
             (progn (lg:apply-update l qb) (= (length (lg:ledger-pending-rotations l)) 1)))
      (check-equal "and may promise nothing meanwhile" (lg::obligation-limit l) 640000000))))
