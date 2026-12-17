;;;; inspect/unjudgeable-entry-test.lisp — one DisputeEnter on a proof nobody can judge (2026-12-16): a
;;;; stranger's before a confiscation, a participant's signed after it and dated before.  Run after harness.lisp.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(defparameter *stranger* (w:even-y-privkey (tk 909090909090909091)))

(defun unjudgeable-entry (w m priv &key (past 0))
  "PRIV's DisputeEnter beside M's, on a proof about a ledger nobody holds: no verdict on it, now or later;
   PAST M's sequence by so much."
  (let* ((id (w-id w)) (enter (find-if (lambda (u) (and (equalp (up:update-operator-id u) (nd:node-pubkey m)) (eq (op:update-type u) :dispute-enter))) (nd::ledger-updates-from-relays m id)))
         (proof (list :type :uncredited-onchain-payment :accused (nd:node-pubkey-hex (first (w-nodes w))) :ledger-id (u:bytes->hex (u:sha256 (hx "0bad")))
                      :evidence (list :source-notice-update "" :source-qb-update "00" :proof-update "" :confirmed-at-block-hash (w-block 1))))
         (u (up:make-signed-update :operator-id (up:compressed-pubkey priv) :ledger-id (hx id) :seq (+ past (up:update-seq enter)) :prev-hash (up:update-prev-hash enter)
                                   :block-height (up:update-block-height enter) :block-hash (up:update-block-hash enter)
                                   :message (op:encode-operation (list :type :dispute-enter :last-valid-sequence (op:field (op:update-op enter) :last-valid-sequence) :reason "uncredited_onchain_payment"
                                                                       :fraud-proof-hash (fr:proof-hash proof) :fraud-proof (w:json (w:json-object "proof" (fr:proof->json proof))))))))
    (up:sign-operator u priv)
    (bus:bus-publish (w-bus w) (w:update-event (w:nostr-keypair priv) u))))

(defun spent-vault-of (w)
  (let ((qb (op:update-op (nd::record-latest (w-la w) :quorum-begin))))
    (gethash (gethash (okey (op:field qb :new-outpoint-txid) (op:field qb :new-outpoint-vout)) (w-spent w)) (w-txs w))))
(defun judged-afresh (w e)
  "What a judge that never followed the ledger makes of the spend E (tx height): whether it finds it the
   confiscation, and whether a lapsed challenge of it convicts one of its honest signers."
  (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
  (destructuring-bind (conf h) e
    (let* ((id (w-id w)) (real (w-block h)) (late (u:sha256 (hx "1a7e")))
           (prevouts (map 'vector (lambda (in) (let ((u (gethash (okey (btx:txin-prev-hash in) (btx:txin-prev-index in)) (w-utxos w)))) (cons (second u) (third u)))) (btx:tx-inputs conf)))
           (judge (nd:make-node :priv (tk 88888888888888888886) :bus (w-bus w) :height-fn (lambda () *height*) :output-in-block (w-output w)
                                :height-of-block (lambda (b) (cond ((equalp b real) h) ((equalp b late) (+ h 500)) (t nil)))
                                :tx-fn (lambda (txid) (let ((e (gethash txid (w-txs w)))) (and e (values (first e) (confs w txid)))))
                                :chain-fn (lambda (txid vout &optional m) (declare (ignore m)) (w-utxo w txid vout))))
           (signer (find-if (lambda (m) (member (up:x-only (nd:node-pubkey m)) (fr::witness-signer-keys conf prevouts) :test #'equalp)) (rest (w-nodes w))))
           (accuser (w:even-y-privkey (tk 77777777777777777771)))
           (challenge (up:make-signed-update :operator-id (up:compressed-pubkey accuser) :ledger-id (u:sha256 (hx "acc5")) :seq 7 :prev-hash (u:sha256 (hx "7e")) :block-height 1 :block-hash (u:sha256 (hx "02"))
                                             :message (op:encode-operation (list :type :quorum-challenge :challenged-ledger-id (hx id) :challenged-txid (btx:tx-txid conf) :challenged-anchor (rot:anchor-of conf)))))
           (qseq (up:update-seq (nd::record-latest (w-la w) :quorum-begin))))
      (up:sign-operator challenge accuser)
      (list (and (nd::rebuilt-confiscation-p judge id conf :spend-height h) t)
            (progn (clrhash nd::*rebuilt-misses*)
                   (and (nd::vault-spend-proof-verdict judge (fr:make-unauthorized-vault-spend-proof (nd:node-pubkey signer) (u:sha256 (hx "a11ce")) (hx id) qseq conf prevouts real
                                                                                                      :challenge-update challenge :lapse-block-hash late))
                        t))))))

(with-gate ("a stranger's entry on a proof nobody can judge unmakes no confiscation and convicts no signer")
  (dolist (stranger '(nil t))
    (let* ((w nil) (name (if stranger "with it" "without")))
      (ignore-errors (acquired-world (format nil "unjudgeable-~a" stranger) :before-confiscation (lambda (world ms) (setf w world) (when stranger (unjudgeable-entry w (first ms) *stranger*)))))
      (let ((e (spent-vault-of w)))
        (check (format nil "~a, the members confiscate" name) e)
        (check-equal (format nil "~a, (a fresh judge excuses it, a signer is convicted)" name) (and e (judged-afresh w e)) '(t nil))
        ;; a spend no rule builds is still proven: the entry is no way out
        (when e
          (let* ((tx (first e)) (outs (coerce (btx:tx-outputs tx) 'list))
                 (bad (tx-of (btx:serialize-tx (btx:make-tx :version (btx:tx-version tx) :locktime (btx:tx-locktime tx) :segwit-p t :inputs (btx:tx-inputs tx) :witnesses (btx:tx-witnesses tx)
                                                            :outputs (cons (btx:make-txout :value (1- (btx:txout-value (first outs))) :script (btx:txout-script (first outs))) (rest outs)))))))
            (clrhash nd::*rebuilt-misses*)
            (check (format nil "~a, the same spend with one output altered is not excused" name)
                   (not (nd::rebuilt-confiscation-p (add-outsider w 50) (w-id w) bad :spend-height (second e))))))))))

(defun a-loser (w)
  "A member that did not win W's lottery: nothing supersedes the fork its winner acquired by (DEP-03 \"The dispute\")."
  (find-if-not (lambda (m) (find-if (lambda (u) (and (eq (op:update-type u) :dispute-acquire) (equalp (up:update-operator-id u) (nd:node-pubkey m))))
                                    (nd::ledger-updates-from-relays m (w-id w))))
               (reverse (cddr (w-nodes w)))))

;; A member's entry on such a proof counts, and may have been dated before the spend it was signed after
;; (fork updates are not cosigned): whether the spend is the confiscation then turns on a ground this
;; judge cannot judge, and it reaches no verdict (DEP-03 §Grounded arms).
(with-gate ("a member's entry on a proof the judge cannot judge is no verdict, and hides no theft")
  (let ((w nil) (id nil))
    (ignore-errors (acquired-world "unjudgeable-member" :before-confiscation (lambda (world ms) (declare (ignore ms)) (setf w world id (w-id world)))))
    (let ((e (spent-vault-of w)))
      (check "the members confiscate" e)
      (when e
        ;; the reading without a manifest, on its own: a match is T, as the one by manifest
        (clrhash nd::*rebuilt-confiscations*)
        (sb-int:encapsulate 'nd::arm-manifests-of 'none (lambda (f &rest r) (declare (ignore f r)) nil))
        (unwind-protect (check-equal "without a manifest it is still the confiscation"
                                     (multiple-value-list (nd::rebuilt-confiscation-p (add-outsider w 53) id (first e) :spend-height (second e))) '(t nil))
          (sb-int:unencapsulate 'nd::arm-manifests-of 'none))
        (unjudgeable-entry w (second (w-nodes w)) (nd::node-priv (a-loser w)) :past 1)
        (check-equal "(a fresh judge excuses it, a signer is convicted)" (judged-afresh w e) '(nil nil))
        (clrhash nd::*rebuilt-misses*)
        (check-equal "no verdict on the spend" (multiple-value-list (nd::rebuilt-confiscation-p (add-outsider w 51) id (first e) :spend-height (second e))) '(nil :unknown))
        (let* ((tx (first e)) (outs (coerce (btx:tx-outputs tx) 'list))
               (bad (tx-of (btx:serialize-tx (btx:make-tx :version (btx:tx-version tx) :locktime (btx:tx-locktime tx) :segwit-p t :inputs (btx:tx-inputs tx) :witnesses (btx:tx-witnesses tx)
                                                          :outputs (cons (btx:make-txout :value (1- (btx:txout-value (first outs))) :script (btx:txout-script (first outs))) (rest outs)))))))
          (check-equal "a verdict on one no reading of the entry builds" (multiple-value-list (nd::rebuilt-confiscation-p (add-outsider w 52) id bad :spend-height (second e))) '(nil nil))
          ;; nor do nine entries of one member hide it: one of them counts, and few outcomes differ
          (loop for past from 2 to 9 do (unjudgeable-entry w (second (w-nodes w)) (nd::node-priv (a-loser w)) :past past))
          (clrhash nd::*rebuilt-misses*)
          (check-equal "nor do nine entries hide it" (multiple-value-list (nd::rebuilt-confiscation-p (add-outsider w 54) id bad :spend-height (second e))) '(nil nil)))))))

(report)
