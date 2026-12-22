;;;; inspect/hidden-challenge-test.lisp — a spend challenge its challenger never published: the spend's
;;;; signers had nothing to answer, and its proof says that nobody answered.  Whole nodes
;;;; (inspect/acquire-world.lisp), and no event is lost: the operator of the spent ledger gave the
;;;; rotation's QuorumBegin to the members that cosigned it and to nobody else.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defstruct hc w signer own judges tx at gseq prevouts)

(defun hc-world (name &key dirs)
  "A member that signed an honest rotation of W's ledger and operates OWN, whose quorum JUDGES are, which
   have nothing to do with W's ledger."
  (multiple-value-bind (w a ms) (offer-world name :dirs dirs)
    (let* ((s (first ms)) (js (loop for i from 20 to 22 collect (add-outsider w i :stake nil :dir dirs)))
           (own (nd:open-ledger s :reserves-id (format nil "genesis:own-~a" name) :reserves *res* :collateral *col*))
           (gseq (nd::latest-quorum-begin-seq (base a w))))
      (dolist (j js)
        (w-fund w (u:cat (nd:node-pubkey j) (hx "02")) 60000 (lot:key-path-spk (up:x-only (nd:node-pubkey j))))
        (nd:add-member s own (nd:node-pubkey j) :member-ledger-id (nd::node-member-ledger-hex j) :membership-blocks 1000))
      (let ((txid (w-fund w (hx "0a") (floor (+ *res* *col*) 1000) (rs:reserves-spk (nd:prepare-quorum s own :expiry-blocks 1000)))))
        (nd:begin-quorum s own :funding-txid txid :funding-vout 0 :amount-msats *res* :collateral-msats *col*))
      (mine w 1)
      (let* ((qb (rotate-again w a)) (seq (up:update-seq qb)) (txid (op:field (op:update-op qb) :new-outpoint-txid))
             (e (gethash txid (w-txs w))) (tx (first e)))
        ;; the operator published it to nobody: gone from the relay, and never read by the judges
        (setf (bus:mock-bus-events (w-bus w))
              (remove-if (lambda (e) (or (= (cl-nostr.event:event-kind e) 9107)
                                         (let ((u (ignore-errors (w:event->update e))))
                                           (and u (string= (u:bytes->hex (up:update-ledger-id u)) (w-id w)) (>= (up:update-seq u) seq)))))
                         (bus:mock-bus-events (w-bus w))))
        (make-hc :w w :signer s :own own :judges js :tx tx :at (second e) :gseq gseq
                 :prevouts (map 'vector (lambda (in) (let ((u (gethash (okey (btx:txin-prev-hash in) (btx:txin-prev-index in)) (w-utxos w)))) (cons (second u) (third u))))
                                (btx:tx-inputs tx)))))))

(defun hc-proof (h dated)
  "The proof a key with no ledger and no stake makes of the spend by itself, its challenge dated DATED."
  (let* ((priv (w:even-y-privkey (tk 77777777777777777771))) (w (hc-w h)) (tx (hc-tx h))
         (c (up:make-signed-update :operator-id (up:compressed-pubkey priv) :ledger-id (u:sha256 (hx "acc5")) :seq 7 :prev-hash (u:sha256 (hx "7e"))
                                   :block-height dated :block-hash (w-block dated)
                                   :message (op:encode-operation (list :type :quorum-challenge :challenged-ledger-id (hx (w-id w)) :challenged-txid (btx:tx-txid tx)
                                                                       :challenged-anchor (rot:anchor-of tx))))))
    (up:sign-operator c priv)
    (fr:make-unauthorized-vault-spend-proof (nd:node-pubkey (hc-signer h)) (hx (nd:record-id-hex (hc-own h))) (hx (w-id w)) (hc-gseq h) tx (hc-prevouts h) (w-block (hc-at h))
                                            :challenge-update c :lapse-block-hash (w-block (+ 72 (max dated (hc-at h)))))))

(defun hc-own-id (h) (nd:record-id-hex (hc-own h)))
(defun hc-entered (h) (mapcar (lambda (j) (and (nd:find-fork j (hc-own-id h) (nd:node-pubkey j)) t)) (hc-judges h)))
(defun hc-refuses (h j)
  "Why J cosigns nothing on the signer's ledger, if it does not."
  (handler-case (progn (nd::check-not-deposed j (nd:find-record j (hc-own-id h))) nil) (error (e) (princ-to-string e))))
(defun hc-send (h proof)
  (let ((e (w:fraud-event (w:nostr-keypair (w:even-y-privkey (tk 987654321987654321))) (hc-own-id h) (getf proof :accused) (fr:broadcast->json proof))))
    (bus:bus-publish (w-bus (hc-w h)) e)))
(defun hc-vault-spent (h)
  (let ((o (op:update-op (nd::record-latest (hc-own h) :quorum-begin))))
    (and (gethash (okey (op:field o :new-outpoint-txid) (op:field o :new-outpoint-vout)) (w-spent (hc-w h))) t)))
(defun hc-until (j) (loop for v being the hash-values of (nd::answer-by j) return v))
(defun hc-deaf (h on)
  "The signer does not hear challenges, or answers them all now."
  (if on
      (sb-int:encapsulate 'nd::handle-spend-challenge 'deaf (lambda (f n e) (declare (ignore f n e)) nil))
      (progn (sb-int:unencapsulate 'nd::handle-spend-challenge 'deaf)
             (dolist (e (bus:mock-bus-events (w-bus (hc-w h))))
               (when (= (cl-nostr.event:event-kind e) w:+kind-spend-challenge+) (nd::handle-spend-challenge (hc-signer h) e))))))
(defun hc-drive (h &optional (js (hc-judges h)))
  (dolist (j js) (nd::drive-accusations j) (ignore-errors (nd:drive-disputes j))))
(defun hc-forget (j) "J restarts, as far as what it waits for goes." (setf (nd::node-answer-by j) nil (nd::node-accusations j) nil))

;; Every judge entered at once and the signer's vault was confiscated; of an answer that came after they had
;; entered nothing was left but a ledger no member cosigns (2026-12-17).
(with-gate ("DEP-06 spend challenge: one nobody was shown convicts no signer of an honest rotation")
  (let* ((h (hc-world "hc-honest" :dirs t)) (w (hc-w h)) (js (hc-judges h)) (from nil))
    (mine w 80) (setf from *height*)
    (hc-deaf h t)
    (unwind-protect
         (progn
           (hc-send h (hc-proof h (hc-at h)))
           (check-equal "no judge enters" (hc-entered h) '(nil nil nil))
           (check-equal "each leaves the signers their window from now" (mapcar #'hc-until js) (make-list 3 :initial-element (+ from 72)))
           (check "and publishes the challenge" (find w:+kind-spend-challenge+ (bus:mock-bus-events (w-bus w)) :key #'cl-nostr.event:event-kind))
           (mine w 40)
           (mapc #'hc-forget js)
           (hc-send h (hc-proof h (1+ (hc-at h))))
           (check-equal "neither a restart nor another challenge of the spend starts it again" (mapcar #'hc-until js) (make-list 3 :initial-element (+ from 72)))
           (check-equal "it is one accusation" (mapcar (lambda (j) (hash-table-count (nd::accusations j))) js) '(1 1 1)))
      (hc-deaf h nil))
    (mine w 40) (hc-drive h)
    (check-equal "answered, nobody enters when the window closes" (hc-entered h) '(nil nil nil))
    (check-equal "and every judge cosigns the signer's ledger" (mapcar (lambda (j) (hc-refuses h j)) js) '(nil nil nil))
    (hc-send h (hc-proof h (hc-at h)))
    (check-equal "nor on the proof sent again" (hc-entered h) '(nil nil nil))
    (check "the vault stands" (not (hc-vault-spent h)))))

;; A signer that holds no answer stands for a theft: to every judge it is one.
(with-gate ("DEP-06 spend challenge: a spend nobody answers for is confiscated, by judges that heard of it apart")
  (let* ((h (hc-world "hc-theft" :dirs t)) (w (hc-w h)) (js (hc-judges h)) (p nil))
    (mine w 80) (setf p (hc-proof h (hc-at h)))
    (hc-deaf h t)
    (unwind-protect
         (progn
           (nd::dispatch-fraud (first js) p)
           (mine w 50)
           (dolist (j (rest js)) (nd::dispatch-fraud j p))
           (mine w 22) (hc-drive h)
           (check-equal "the first has waited and enters, and brings nobody in" (hc-entered h) '(t nil nil))
           (mine w 40) (hc-drive h)
           (check "nobody signs its confiscation before its own window has closed" (not (hc-vault-spent h)))
           (check-equal "nor enters" (hc-entered h) '(t nil nil))
           (mine w 10) (hc-drive h)
           (check-equal "then they do" (hc-entered h) '(t t t))
           (mine w 200)
           (loop repeat 6 until (hc-vault-spent h) do (hc-drive h) (mine w 1))
           (check "and the vault is confiscated" (hc-vault-spent h)))
      (sb-int:unencapsulate 'nd::handle-spend-challenge 'deaf))))

;; A member that waits a window for the answer is not derelict for it: a dereliction is never proven of a lapsed
;; vault spend, whose spent ledger is no part of what that proof is judged by (DEP-19 §6).
(with-gate ("DEP-19 dereliction: a member that waits for the answer to a lapsed challenge is not derelict")
  (let* ((h (hc-world "hc-waits")) (w (hc-w h)) (js (hc-judges h)) (s (hc-signer h)) (p nil))
    (mine w 80) (setf p (hc-proof h (hc-at h)))
    (hc-deaf h t)
    (unwind-protect
         (progn
           (nd::dispatch-fraud (first js) p)
           (mine w 72) (hc-drive h (list (first js)))
           (check-equal "the first has waited and entered" (hc-entered h) '(t nil nil))
           (let* ((disc (nd::record-latest (nd:find-fork (first js) (hc-own-id h) (nd:node-pubkey (first js))) :dispute-enter))
                  (j (second js)) (jid (nd::node-member-ledger-hex j)))
             (mine w 1)
             (nd:credit-onchain s (hc-own h) (nd:wallet-open-deposit (nd:make-wallet :priv (tk (gen-priv w 71)) :bus (w-bus w)) (hc-own-id h)) 1000 :txid (u:sha256 (hx "c1")))
             (let ((vis (nd::tip (hc-own h))))
               (mine w 300)
               (nd:credit-onchain j (nd:find-record j jid) (nd:wallet-open-deposit (nd:make-wallet :priv (tk (gen-priv w 72)) :bus (w-bus w)) jid) 1000 :txid (u:sha256 (hx "c2")))
               (nd::follow-ledger (third js) jid)
               (check "the judge holds the accused member's ledger" (nd:find-record (third js) jid))
               (let ((d (fr:make-dispute-dereliction-proof (nd:node-pubkey j) (hx jid) p disc (nd::record-latest (hc-own h) :quorum-begin) vis (nd::tip (nd:find-record j jid)))))
                 (multiple-value-bind (ok why) (nd::verify-received-proof (third js) d)
                   (check (format nil "a judge does not convict it~@[ (~a)~]" why) (not ok)))
                 (nd::dispatch-fraud (third js) d)
                 (check "nor enters against its ledger" (not (nd:find-fork (third js) jid (nd:node-pubkey (third js)))))))))
      (sb-int:unencapsulate 'nd::handle-spend-challenge 'deaf))))

;; Decision 45 as ruled: a judge with a ledger of its own whose quorum has begun records the challenge there,
;; cosigned, and counts the window from that update; each cosigner publishes the challenge as it signs (48).
(with-gate ("DEP-06 spend challenge: a judge records the challenge on its own ledger, and its cosigners publish it")
  (let* ((h (hc-world "hc-record")) (w (hc-w h)) (j (hc-signer h)) (js (hc-judges h)))
    (mine w 80)
    (let* ((p (hc-proof h (hc-at h))) (tx (hc-tx h)) (from *height*)
           (until (nd::may-still-answer j p tx 72))
           (rec (nd::record-latest (hc-own h) :quorum-challenge)))
      (check "it is recorded on the judge's ledger" (and rec (equalp (op:field (op:update-op rec) :challenged-txid) (btx:tx-txid tx))))
      (check "cosigned by its quorum" (and rec (>= (length (up:update-cosignatures rec)) 2)))
      (check-equal "the window runs from that update" until (+ (up:update-block-height rec) 72))
      (check-equal "which is now" (up:update-block-height rec) from)
      (check-equal "asked again, it records no second one" (progn (nd::may-still-answer j p tx 72) (length (nd::record-updates-of (hc-own h) :quorum-challenge))) 1)
      (let ((by (loop for e in (bus:mock-bus-events (w-bus w))
                      when (= (cl-nostr.event:event-kind e) w:+kind-spend-challenge+) collect (cl-nostr.event:event-pubkey e))))
        (check "every cosigner published it as it signed"
               (every (lambda (c) (member (nd::node-author c) by :test #'string=))
                      (remove-if-not (lambda (c) (find (nd:node-pubkey c) (up:update-cosignatures rec) :key #'up:cosig-pubkey :test #'equalp)) js)))))))

(with-gate ("answer_by.json: a judge waits from when the challenge was published, shared with deposits-rust")
  (loop for c across (w:jget (w:parse-json (uiop:read-file-string (vector-path "answer_by.json"))) "cases")
        for kept = nil
        do (loop for s across (w:jget c "steps")
                 do (multiple-value-bind (until waits)
                        (if (w:jget s "challenged") (w:jget s "challenged") (nd::answer-by-height kept (w:jget s "proof") (w:jget s "w")))
                      (unless (or kept (eq t (w:jget s "unpublished"))) (setf kept until))
                      (check-equal (w:jget c "name") (list kept waits)
                                   (list (let ((u (w:jget s "until"))) (and (integerp u) u)) (eq t (w:jget s "waits"))))))))
