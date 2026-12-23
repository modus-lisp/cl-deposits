;;;; inspect/custodian-cycle-test.lisp — the acquirer's rotation and the second dispute together
;;;; (DEP-06 §Phase 4): a custodian seated by its rotation rotates as any operator does, then cheats
;;;; and is confiscated; and a lottery's loser that names the winner's claim gets nobody's signature
;;;; for a vault of its own.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defvar *av* (w:parse-json (uiop:read-file-string (vector-path "acquire_author.json"))))

(defun sorted-hex (keys) (sort (mapcar #'u:bytes->hex keys) #'string<))
(defun vault-of (update) (let ((o (op:update-op update))) (list (op:field o :new-outpoint-txid) (op:field o :new-outpoint-vout))))

(with-gate ("a custodian rotates, rotates again, equivocates and is confiscated")
  (let* ((w (acquired-world "cycle")) (out (add-outsider w 50)) (win (winner w)) (id (w-id w)))
    (drive-all w 4)
    (check "its first quorum began" (settled-p w win))
    (push out (w-nodes w))
    (let* ((first-qb (nd::record-latest (base win w) :quorum-begin)) (qb (rotate-again w win)) (ms (members-of w win)) (second-winner nil))
      (check-equal "the second rotation spent the first vault" (gethash (okey (first (vault-of first-qb)) 0) (w-spent w)) (first (vault-of qb)))
      (check "every node follows" (followers-agree-p w))
      ;; the watch stack, 2026-12-23: deposits-rust read one QuorumBegin per sequence from a log that held the
      ;; deposed operator's beside the custodian's, and watched the wrong vault.  Here the deposed operator's
      ;; later updates are set aside at PROMOTE-FORK, and every QuorumBegin of the chain that is left is watched.
      (dolist (m ms)
        (let ((targets (remove-if-not (lambda (x) (string= (nd:record-id-hex (first x)) id)) (nd::vault-watch-targets m))))
          (check "a member watches the custodian's vaults, the first and the second"
                 (and (member (first (vault-of first-qb)) targets :key #'third :test #'equalp)
                      (member (first (vault-of qb)) targets :key #'third :test #'equalp) t))
          (check-equal "by the chain's QuorumBegins, each signed by who held it there"
                       (sort (remove-duplicates (mapcar #'second targets)) #'<)
                       (sort (mapcar #'up:update-seq (nd::record-updates-of (base m w) :quorum-begin)) #'<))
          (check "no fork of it is left to hold one unwatched" (null (winner-fork w m)))))
      (dolist (m ms)
        (check-equal "a member's vault to dispute: the second, under the custodian's key"
                     (multiple-value-bind (r txid vout sats operator) (nd::disputed-reserves m (base m w))
                       (declare (ignore sats)) (list txid vout operator (u:bytes->hex (rs:reserves-operator r))))
                     (append (vault-of qb) (list (nd:node-pubkey win) (nd:node-pubkey-hex win))))
        (check "and nothing holds its confiscation" (not (nd::confiscation-held-p m id))))
      (cheat-and-arm w win)
      (check "its members dispute it" (every (lambda (m) (nd:find-fork m id (nd:node-pubkey m))) ms))
      (check-equal "for that" (remove-duplicates (mapcar (lambda (m) (op:field (op:update-op (nd::fork-op (nd:find-fork m id (nd:node-pubkey m)) :dispute-enter)) :reason)) ms) :test #'equal)
                   '("equivocation"))
      (check-equal "the accused is the custodian" (sorted-hex (nd::dispute-accused-keys (first ms) id)) (list (u:bytes->hex (up:x-only (nd:node-pubkey win)))))
      (check-equal "its quorum votes" (sorted-hex (nd::lottery-voters (first ms) id)) (sorted-hex (mapcar (lambda (m) (up:x-only (nd:node-pubkey m))) ms)))
      (push (add-outsider w 52 :quorum ms :stake 40000000) (w-nodes w))   ; a punitive claim is the whole vault
      (setf second-winner (second-winner w ms))
      (check "a member wins the lottery" second-winner)
      (let ((spend (first (gethash (gethash (okey (first (vault-of qb)) 0) (w-spent w)) (w-txs w)))))
        (check "the vault it spent is the second one, by a confiscation every judge rebuilds"
               (and spend (every (lambda (m) (nd::rebuilt-confiscation-p m id spend)) (remove second-winner ms)))))
      (drive-all w 6)
      (check "and its own rotation seats a quorum" (and second-winner (settled-p w second-winner)))
      (check-equal "two custody changes" (length (nd::record-updates-of (base second-winner w) :dispute-acquire)) 2)
      ;; with the credit the custodian signed a second version of (CHEAT-AND-ARM): a depositor keeps what
      ;; the quorum cosigned (ruling 13, DEP-03 "Where a dispute starts"); that version used to erase it
      (check-equal "the depositor's balance came through" (nd:wallet-balance (w-wallet w) id (w-dep w)) (+ *credit* 1000))
      (check "which rotates too" (rotate-again w second-winner))
      (check "everyone follows" (followers-agree-p w (remove win (w-nodes w)))))))

(with-gate ("which disputes a custody change settled")
  (let* ((w (acquired-world "settled")) (win (winner w)) (a (first (w-nodes w))))
    (add-outsider w 50) (drive-all w 4)
    (let* ((b (base win w)) (acq (up:update-seq (nd::record-latest b :dispute-acquire))) (qb (nd::record-latest b :quorum-begin)) (seq (up:update-seq qb)))
      (flet ((settled (parent-seq parent-hash)
               (and (nd::settled-by-custody-change-p
                     b (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes (w-id w)) :seq (1+ parent-seq) :prev-hash parent-hash
                                              :message (op:encode-operation (list :type :dispute-enter :last-valid-sequence parent-seq :reason "fraud_proof"))
                                              :block-height 1 :block-hash (u:sha256 (hx "01"))))
                    t)))
        (check-equal "one from below the acquire" (settled (1- acq) (up:chain-hash (nd::record-update-at b (1- acq)))) t)
        (check-equal "one off the deposed operator's later updates, however far it got" (settled seq (u:sha256 (hx "dead"))) t)
        (check-equal "not one of the custodian, at its acquire" (settled acq (up:chain-hash (nd::record-update-at b acq))) nil)
        (check-equal "nor at its QuorumBegin" (settled seq (up:chain-hash qb)) nil)))))

;;; A loser that names the winner's claim.

(defun false-fork (w thief)
  "THIEF's fork with a DisputeAcquire naming the winner's claim on it, the winner's fork forgotten."
  (let* ((id (w-id w)) (win (winner w)) (o (op:update-op (nd::fork-op (nd:find-fork win id (nd:node-pubkey win)) :dispute-acquire)))
         (tf (nd:find-fork thief id (nd:node-pubkey thief))))
    (nd::commit-update thief tf (nd::new-update thief tf (append (list :type :dispute-acquire :new-custodian (nd:node-pubkey thief))
                                                                 (loop for k in '(:claim-txid :new-reserves-address :confiscation-txid) append (list k (op:field o k))))))
    (clrhash nd::*unconfirmed-claims*)
    (remhash (nd::fork-key id (nd:node-pubkey win)) (nd::node-ledgers thief))
    tf))

(with-gate ("a loser naming the winner's claim gets no cosignature for its QuorumBegin")
  (let* ((w (acquired-world "false")) (id (w-id w)) (win (winner w)) (thief (first (remove win (rest (w-nodes w)))))
         (tf (false-fork w thief)) (honest (cons (add-outsider w 50) (remove thief (rest (w-nodes w))))) (asked 0))
    ;; Consents it got all the same, from members whose build did not judge the acquire.
    (nd::unstage-except thief tf '())
    (sb-int:encapsulate 'nd::check-fork-custody 'blind (lambda (f &rest a) (declare (ignore f a)) nil))
    (unwind-protect (dolist (m honest) (nd:add-member thief tf (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 1000))
      (sb-int:unencapsulate 'nd::check-fork-custody 'blind))
    (check-equal "its members are staged on every replica"
                 (remove-duplicates (mapcar (lambda (n) (length (lg:ledger-next-quorum-members (nd:record-ledger (nd:find-fork n id (nd:node-pubkey thief)))))) honest)) '(3))
    (let* ((res (nd:prepare-quorum thief tf :expiry-blocks 900)) (txid (w-fund w (hx "7e1f") 48000 (rs:reserves-spk res))))
      (mine w 1)
      (sb-int:encapsulate 'nd::handle-cosign 'count (lambda (f n &rest a) (when (member n honest) (incf asked)) (apply f n a)))
      (unwind-protect
           (check-signals "its vault is real and of its own coin; nobody signs" nd:node-error
             (let ((nd:*cosign-timeout* 2)) (nd:begin-quorum thief tf :funding-txid txid :funding-vout 0 :amount-msats 28800000 :collateral-msats 19200000)))
        (sb-int:unencapsulate 'nd::handle-cosign 'count))
      (check "though they were asked" (plusp asked))
      (check "and each says why" (every (lambda (n) (last-log n "does not bind here")) honest))
      (check-equal "no node signs the move of a vault it calls lapsed"
                   (loop for m in honest
                         count (first (%capture-acq m (lambda ()
                                                        (let ((v (w:json-object "members" (map 'vector #'u:bytes->hex (rs:reserves-members res)) "quorum_expiry" (rs:reserves-quorum-expiry res)
                                                                                "ledger_hash" (u:bytes->hex (rs:reserves-ledger-hash res)) "protocol_version" (rs:reserves-ruleset res))))
                                                          (nd::handle-acquisition-sign
                                                           m (w:request-event (nd::node-keypair thief) id "acquisition_sign" (w:json-object))
                                                           (w:json-object "unsigned_tx" (nd::unsigned-tx-hex (nd::unsigned-spend (list (list txid 0)) (list (cons 47000 (rs:reserves-spk res))) 0))
                                                                          "tier_index" 0 "vault" v "next_vault" v)))))))
                   0))
    (drive-all w 6)
    (check-equal "the winner's quorum begins, and the ledger is its"
                 (remove-duplicates (mapcar (lambda (n) (u:bytes->hex (lg:ledger-operator-key (nd:record-ledger (base n w))))) (remove thief (w-nodes w))) :test #'string=)
                 (list (nd:node-pubkey-hex win)))))

(with-gate ("what a member asks of the claim a first vault descends from: it is the custodian's own")
  ;; A winner may pay its claim to a loser's address; a vault the loser funds with it descends from the claim.
  (loop for c across (w:jget *av* "cases")
        for txid = (reverse (hx (w:jget c "claim_txid")))
        for tx = (find txid (map 'list (lambda (x) (btx:parse-tx (cl-consensus.wire:make-reader (hx (w:jget x "hex"))))) (w:jget c "txs")) :key #'btx:tx-txid :test #'equalp)
        for acquire = (up:make-signed-update :operator-id (hx (w:jget c "author")) :ledger-id (u:sha256 (hx "1d")) :seq 9 :prev-hash (u:sha256 (hx "00")) :block-height 1
                                             :block-hash (u:sha256 (hx "01"))
                                             :message (op:encode-operation (list :type :dispute-acquire :new-custodian (hx (w:jget c "new_custodian")) :claim-txid txid
                                                                                 :new-reserves-address "x")))
        for refusal = (handler-case (progn (nd::check-own-claim acquire tx) nil) (nd:node-error (e) (princ-to-string e)))
        do (check (w:jget c "name")
                  (cond ((null (first (btx:tx-witnesses tx))) (search "not yet" refusal))
                        ((and (string= (w:jget c "claimant") (u:bytes->hex (up:x-only (hx (w:jget c "author"))))) (string= (w:jget c "author") (w:jget c "new_custodian")))
                         (null refusal))
                        (t (search "not the custodian's own" refusal)))
                  refusal)))

(report)
