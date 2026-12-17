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

(defun outcomes-judged ()
  "Wait for the thread that tries what unjudged grounds can come to."
  (loop repeat 600 while nd::*outcome-jobs* do (sleep 0.1))
  (check-equal "the outcomes are tried" nd::*outcome-jobs* '()))
(defun spend-verdict (w index tx height)
  "What a node of W's new to its ledger makes of the spend, once it has tried what it cannot judge."
  (let ((node (add-outsider w index)))
    (clrhash nd::*rebuilt-misses*)
    (nd::rebuilt-confiscation-p node (w-id w) tx :spend-height height)
    (outcomes-judged) (clrhash nd::*rebuilt-misses*)
    (multiple-value-bind (yes unknown) (nd::rebuilt-confiscation-p node (w-id w) tx :spend-height height) (list yes unknown))))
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
            (progn (outcomes-judged) (clrhash nd::*rebuilt-misses*)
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
                                     (spend-verdict w 53 (first e) (second e)) '(t nil))
          (sb-int:unencapsulate 'nd::arm-manifests-of 'none))
        (unjudgeable-entry w (second (w-nodes w)) (nd::node-priv (a-loser w)) :past 1)
        (check-equal "(a fresh judge excuses it, a signer is convicted)" (judged-afresh w e) '(nil nil))
        (clrhash nd::*rebuilt-misses*)
        (check-equal "no verdict on the spend" (spend-verdict w 51 (first e) (second e)) '(nil :unknown))
        (let ((tried 0))
          (clrhash nd::*rebuilt-misses*)
          (sb-int:encapsulate 'nd::try-outcomes 'count (lambda (f &rest r) (incf tried) (apply f r)))
          (unwind-protect (check-equal "asked again on the same evidence: the same, and nothing is rebuilt for it"
                                       (list (spend-verdict w 56 (first e) (second e)) tried) '((nil :unknown) 0))
            (sb-int:unencapsulate 'nd::try-outcomes 'count)))
        (let* ((tx (first e)) (outs (coerce (btx:tx-outputs tx) 'list))
               (bad (tx-of (btx:serialize-tx (btx:make-tx :version (btx:tx-version tx) :locktime (btx:tx-locktime tx) :segwit-p t :inputs (btx:tx-inputs tx) :witnesses (btx:tx-witnesses tx)
                                                          :outputs (cons (btx:make-txout :value (1- (btx:txout-value (first outs))) :script (btx:txout-script (first outs))) (rest outs)))))))
          (check-equal "a verdict on one no reading of the entry builds" (spend-verdict w 52 bad (second e)) '(nil nil))
          ;; nor do nine entries of one member hide it: one of them counts, and few outcomes differ
          (loop for past from 2 to 9 do (unjudgeable-entry w (second (w-nodes w)) (nd::node-priv (a-loser w)) :past past))
          (clrhash nd::*rebuilt-misses*)
          (check-equal "nor do nine entries hide it" (spend-verdict w 54 bad (second e)) '(nil nil)))))))

(defun one-less (tx)
  "TX with a satoshi less in its first output."
  (let ((outs (coerce (btx:tx-outputs tx) 'list)))
    (tx-of (btx:serialize-tx (btx:make-tx :version (btx:tx-version tx) :locktime (btx:tx-locktime tx) :segwit-p t :inputs (btx:tx-inputs tx) :witnesses (btx:tx-witnesses tx)
                                          :outputs (cons (btx:make-txout :value (1- (btx:txout-value (first outs))) :script (btx:txout-script (first outs))) (rest outs)))))))

;; A stranger's arm counts under the rulesets in use (DEP-03), its entry gives neither shape nor accused.  Signers
;; that could judge its ground drew among its arm too; a judge that cannot dropped that arm, and convicted them.
;; Five recorded confiscations draw among the arm of a node their quorum does not seat.
(defun stranger-arms (w m priv)
  "PRIV enters W's dispute as UNJUDGEABLE-ENTRY has it and arms, as M did but with a coin of its own."
  (let* ((id (w-id w)) (k (up:compressed-pubkey priv)) (spk (lot:key-path-spk (up:x-only k))) (coin (w-fund w (u:cat k (hx "05")) 60000 spk)))
    (unjudgeable-entry w m priv) (mine w 3)
    (let* ((ups (nd::ledger-updates-from-relays m id))
           (enter (find-if (lambda (u) (and (equalp (up:update-operator-id u) k) (eq (op:update-type u) :dispute-enter))) ups))
           (arm (find-if (lambda (u) (and (equalp (up:update-operator-id u) (nd:node-pubkey m)) (eq (op:update-type u) :dispute-armed))) ups))
           (o (lg::op-with (lg::op-with (lg::op-with (op:update-op arm) :commitment-hash (lot:commitment-of (subseq (u:cat k k) 0 17)))
                                        :replacement-collateral-txid coin)
                           :replacement-collateral-vout 0))
           (u (up:make-signed-update :operator-id k :ledger-id (hx id) :seq (1+ (up:update-seq enter)) :prev-hash (up:chain-hash enter)
                                     :block-height (1- *height*) :block-hash (w-block (1- *height*)) :message (op:encode-operation o))))
      (up:sign-operator u priv)
      (bus:bus-publish (w-bus w) (w:update-event (w:nostr-keypair priv) u)))))
(defun every-arm (m id)
  "A manifest of every arm the relay holds: what deposits-rust's builder proposes."
  (sort (loop for u in (nd::ledger-updates-from-relays m id) when (eq (op:update-type u) :dispute-armed)
              collect (list (up:update-operator-id u) (up:update-seq u) (up:operator-digest u)))
        #'nd::bytes< :key #'first))
(with-gate ("a stranger's arm on a ground the judge cannot judge is no verdict, and hides no theft")
  (let ((w nil) (id nil))
    (sb-int:encapsulate 'nd::verify-received-proof 'seen (lambda (f n p) (declare (ignore f n p)) t))
    (sb-int:encapsulate 'nd::dispute-to-confiscate 'every-arm
                        (lambda (f node id-hex) (declare (ignore f)) (let ((all (every-arm node id-hex))) (values (nd::manifest-view node id-hex all) all))))
    (unwind-protect
         (handler-case (acquired-world "strangers-arm" :before-confiscation
                                       (lambda (world ms)
                                         (setf w world id (w-id world))
                                         (stranger-arms w (first ms) *stranger*) (mine w 12)
                                         (check-equal "the signers draw among four arms"
                                                      (length (lot:lottery-participants (nth-value 1 (nd::confiscate (first ms) id :respectful t)))) 4)
                                         (mine w 1) (error "enough")))
           (error (e) (format t "~&    note  ended: ~a~%" e)))
      (sb-int:unencapsulate 'nd::dispute-to-confiscate 'every-arm)
      (sb-int:unencapsulate 'nd::verify-received-proof 'seen))
    (let ((e (spent-vault-of w)))
      (check "they confiscate" e)
      (when e
        (dolist (manifest '(t nil))
          (unless manifest (sb-int:encapsulate 'nd::arm-manifests-of 'none (constantly nil)))
          (unwind-protect
               (progn
                 (check-equal (format nil "(excused, a signer convicted)~:[, no manifest~;~]" manifest) (judged-afresh w e) '(nil nil))
                 (clrhash nd::*rebuilt-misses*)
                 (check-equal "no verdict" (spend-verdict w (if manifest 52 54) (first e) (second e)) '(nil :unknown))
                 (clrhash nd::*rebuilt-misses*)
                 (check-equal "a verdict on a theft" (spend-verdict w (if manifest 53 55) (one-less (first e)) (second e)) '(nil nil)))
            (unless manifest (sb-int:unencapsulate 'nd::arm-manifests-of 'none))))))))

;; Entries go on arriving while the outcomes of the earlier ones are tried: the verdict is of what was published
;; when the judge first asked.  Judged afresh each time, one message a minute from anybody kept a theft without a
;; verdict for good (found 2026-12-16).
(with-gate ("new entries do not put off a verdict on a theft")
  (let ((w nil))
    (ignore-errors (acquired-world "late" :before-confiscation (lambda (world ms) (declare (ignore ms)) (setf w world))))
    (let* ((e (spent-vault-of w)) (node (add-outsider w 57)) (m (second (w-nodes w))) (loser (nd::node-priv (a-loser w))) (n 0))
      (clrhash nd::*open-questions*)   ; the gates above ask once and go
      (dolist (asker '(:watch :lapse :proof))
        (let ((answer '(nil :unknown)))
          (loop repeat 4 until (equal answer '(nil nil))
                do ;; one more before each time it asks, of a member's and of a stranger's
                   (incf n)
                   (unjudgeable-entry w m loser :past n) (unjudgeable-entry w m (tk (+ 7000000007 n)))
                   (clrhash nd::*rebuilt-misses*)
                   (setf answer (let ((nd::*asking* asker)) (multiple-value-list (nd::rebuilt-confiscation-p node (w-id w) (one-less (first e)) :spend-height (second e)))))
                   (loop repeat 600 while nd::*outcome-jobs* do (sleep 0.1)))
          (check-equal (format nil "a theft, to ~(~a~)" asker) answer '(nil nil))))
      (check-equal "the confiscation itself, under those entries" (spend-verdict w 58 (first e) (second e)) '(nil :unknown))
      (check-equal "no question is left open" (hash-table-count nd::*open-questions*) 0)
      (flet ((ask () (clrhash nd::*rebuilt-misses*) (nd::rebuilt-confiscation-p node (w-id w) (one-less (first e)) :spend-height (second e)))
             (asked-on () (length (second (gethash (list :watch (btx:tx-txid (one-less (first e)))) nd::*open-questions*)))))
        (incf n) (unjudgeable-entry w m loser :past n) (ask)
        (let ((then (asked-on)))
          (decf (first (gethash (list :watch (btx:tx-txid (one-less (first e)))) nd::*open-questions*)) 700)
          (incf n) (unjudgeable-entry w m loser :past n) (ask)
          (check "one given up is asked anew, on what is published now" (> (asked-on) then)))))))

;; An answer rebuts a lapsed challenge however late.  The verdict on an entry entered on one was kept for good, so
;; the accusation stood in our own cut after the answer had come (deposits-rust judges it afresh each time).
(with-gate ("an entry on a lapsed challenge is judged again: the answer may have come")
  (let ((w nil) (answered nil))
    (ignore-errors (acquired-world "rebutted" :before-confiscation (lambda (world ms) (declare (ignore ms)) (setf w world))))
    (let* ((m (second (w-nodes w))) (loser (nd::node-priv (a-loser w))) (id (w-id w)))
      (unjudgeable-entry w m loser :past 1)
      (let* ((node (add-outsider w 59)) (view (nd::dispute-view node id (nd::ledger-updates-from-relays node id)))
             (fork (find-if (lambda (f) (eq (nd::arm-grounds view id f) :unknown)) (nd::dispute-forks view id))))
        (check "an entry on a proof to judge" fork)
        (when fork
          (sb-int:encapsulate 'nd::verify-received-proof 'late (lambda (f &rest r) (declare (ignore f r)) (if answered (values nil "answered") t)))
          (sb-int:encapsulate 'nd::call-with-view-reads 'late (lambda (f judge key account sharers judge-it) (declare (ignore f judge key account sharers)) (funcall judge-it)))
          (unwind-protect
               (flet ((ground () (values (nd::arm-grounds view id fork))))
                 (dolist (lapsed '(t nil))
                   (clrhash (nd::node-grounds-verdicts view)) (setf answered nil)
                   (sb-int:encapsulate 'nd::lapsed-ground-p 'late (lambda (f o) (declare (ignore f o)) lapsed))
                   (unwind-protect
                        (let ((nd::*lapsed-ground-seconds* 0))
                          (check-equal "it holds while there is no answer" (ground) :grounded)
                          (setf answered t)
                          (check-equal (if lapsed "and not once there is one" "any other proof's verdict is kept") (ground) (if lapsed :ungrounded :grounded)))
                     (sb-int:unencapsulate 'nd::lapsed-ground-p 'late))))
            (sb-int:unencapsulate 'nd::verify-received-proof 'late)
            (sb-int:unencapsulate 'nd::call-with-view-reads 'late)))))))

;; A member that disputed on a challenge which is answered after all cosigns for the honest operator again, though
;; no yield can say so: its own fork froze the ledger for good (found 2026-12-16).
(with-gate ("our dispute on an answered challenge stops no cosigning")
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (ms (loop for k in '(11111111111111111198 22222222222222222298 33333333333333333398 44444444444444444498) collect (nd:make-node :priv (tk k) :bus bus :height-fn hf)))
         (a (first ms)) (b (second ms)) (la (nd:open-ledger a :reserves-id "genesis:ans" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la)))
    (dolist (m (rest ms))
      (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d98")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (let* ((tip (first (nd:record-history la)))
           (mk (lambda (tag) (let ((u (up:make-signed-update :operator-id (nd:node-pubkey a) :ledger-id (u:hex->bytes id) :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip) :block-height *height*
                                                             :message (op:encode-operation (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16))))))
                               (up:sign-operator u (nd::node-priv a)) u)))
           (refusal (lambda () (handler-case (progn (nd::check-not-deposed b (nd:find-record b id)) nil) (error (e) (and (search "we disputed it" (princ-to-string e)) t)))))
           (lapsed t) (answer '(nil "answered")))
      (check-equal "it cosigns" (funcall refusal) nil)
      (nd::handle-operator-fraud b (fr:make-equivocation-proof (nd:node-pubkey a) (u:hex->bytes id) (funcall mk "01") (funcall mk "02")))
      (check-equal "it disputes, and refuses" (funcall refusal) t)
      (sb-int:encapsulate 'nd::lapsed-ground-p 'ans (lambda (f o) (declare (ignore f o)) lapsed))
      (sb-int:encapsulate 'nd::verify-received-proof 'ans (lambda (f &rest r) (declare (ignore f r)) (values-list answer)))
      (unwind-protect
           (loop for (what l says want) in '(("on a proof of another kind it goes on refusing" nil (nil "answered") t)
                                             ("while it cannot tell, too" t (nil "not yet" :unknown) t)
                                             ("the challenge answered, it cosigns" t (nil "answered") nil)
                                             ("not answered after all, it refuses" t (t) t))
                 do (setf lapsed l answer says) (nd::judge-own-grounds b)
                    (check-equal what (funcall refusal) want))
        (sb-int:unencapsulate 'nd::lapsed-ground-p 'ans)
        (sb-int:unencapsulate 'nd::verify-received-proof 'ans)))))

;; A bitcoind that does not answer for a pledge says nothing of it.  It read as "not found", kept for good
;; once the snapshot was six deep: the arm did not count, and the honest confiscation was none.
(defun a-bitcoind (answers)
  "A bitcoin-cli whose answers are ANSWERS, shell case arms by method; anything else fails."
  (let ((f (format nil "/tmp/cl-deposits-fake-cli-~a-~a" (sb-posix:getpid) (random 1000000))))
    (with-open-file (o f :direction :output :if-exists :supersede)
      (format o "#!/bin/sh~%case $1 in~%~{~a~%~}*) echo 'no answer' >&2; exit 1;; esac~%" answers))
    (sb-posix:chmod f #o755) f))
(with-gate ("a pledge bitcoind did not answer for is no verdict, and is asked again")
  (let* ((txid (u:sha256 (hx "91ed"))) (coll (list txid 0 1000)) (cut (lambda (cli) (nd::pledge-failure (cl-deposits.daemon:bitcoin-cli-pledge-fn cli) coll 100 0 200)))
         (said (lambda (cli) (handler-case (or (funcall cut cli) :counts) (nd::chain-unread () :unread))))
         (held "gettxout) echo '{\"bestblock\":\"bb\",\"confirmations\":151,\"value\":0.00001}';;")
         (tip "getblockcount) echo 200;;") (none "gettxout) ;;") (hash "getblockhash) echo aa;;") (empty "getblock) echo '{\"tx\":[]}';;") (best "getblockheader) echo '{\"height\":200}';;"))
    (check-equal "no answer at all" (funcall said (a-bitcoind '())) :unread)
    (check-equal "none to gettxout" (funcall said (a-bitcoind (list tip))) :unread)
    (check-equal "not unspent, and a block it cannot give" (funcall said (a-bitcoind (list tip none hash))) :unread)
    (check-equal "asked again, it counts" (funcall said (a-bitcoind (list tip held best))) :counts)
    (setf coll (list (u:sha256 (hx "91ee")) 0 1000))
    (check "one its blocks show nowhere does not" (stringp (funcall said (a-bitcoind (list tip none hash empty)))))))
(with-gate ("a judge whose bitcoind does not answer reaches no verdict on a confiscation")
  (let ((w nil))
    (ignore-errors (acquired-world "unread" :before-confiscation (lambda (world ms) (declare (ignore ms)) (setf w world))))
    (let* ((e (spent-vault-of w)) (judge (add-outsider w 61)))
      (flet ((judged () (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
               (multiple-value-list (nd::rebuilt-confiscation-p judge (w-id w) (first e) :spend-height (second e)))))
        (setf (nd:node-pledge-fn judge) (cl-deposits.daemon:bitcoin-cli-pledge-fn (a-bitcoind '())))
        (check-equal "no answer" (judged) '(nil :unknown))
        (setf (nd:node-pledge-fn judge) nil)
        (check-equal "an answer" (judged) '(t nil))))))

;; The whole path, from the judge through the challenge watch to the accusation: a node that follows the
;; ledger and keeps the watch, with a member's entry it cannot judge beside an honest confiscation.
(defun watching (w node)
  "NODE's chain view for its vault watch."
  (setf (nd::node-spender-fn node)
        (lambda (from to outpoints)
          (loop for (txid . vout) in outpoints
                for e = (let ((s (gethash (okey txid vout) (w-spent w)))) (and s (gethash s (w-txs w))))
                when (and e (<= from (second e) to))
                  collect (let ((tx (first e)))
                            (list :txid txid :vout vout :tx (u:bytes->hex (btx:serialize-tx tx)) :height (second e) :block-hash (w-block (second e))
                                  :prevouts (map 'list (lambda (in) (let ((u (gethash (okey (btx:txin-prev-hash in) (btx:txin-prev-index in)) (w-utxos w)))) (cons (second u) (third u))))
                                                 (btx:tx-inputs tx))))))
        (nd::node-block-hash-fn node) (lambda (h) (and (<= h *height*) (w-block h)))
        (nd::node-height-of-block node) (lambda (b) (loop for h from *height* downto 0 when (equalp (w-block h) b) return h)))
  node)
(defun proofs-by (w node)
  (count-if (lambda (e) (and (= (cl-nostr.event:event-kind e) w:+kind-fraud-proof+) (string= (cl-nostr.event:event-pubkey e) (u:bytes->hex (up:x-only (nd:node-pubkey node))))))
            (bus:mock-bus-events (w-bus w))))
(defun watched-through (name &key entry theft)
  "(values proofs challenged w node): what a watching node publishes of the confiscation of the world NAME once its
   challenge window has passed.  ENTRY: with a loser's entry nobody can judge.  THEFT: the spend moved a satoshi."
  (let ((w nil))
    (ignore-errors (acquired-world name :before-confiscation (lambda (world ms) (declare (ignore ms)) (setf w world))))
    (let* ((node (watching w (add-outsider w 71))) (e (spent-vault-of w)))
      (nd:follow-ledger node (w-id w))
      ;; the signers' own ledgers, where an accusation would go
      (dolist (m (rest (w-nodes w)))
        (bus:bus-publish (w-bus w) (w:advertisement-event (nd::node-keypair m) (w:json-object "ledger_id" (nd::node-member-ledger-hex m) "operator_pubkey" (nd:node-pubkey-hex m))
                                                          :network (nd::node-network m))))
      (when entry (unjudgeable-entry w (second (w-nodes w)) (nd::node-priv (a-loser w)) :past 1))
      (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
      (setf (nd::node-vault-scanned node) (1- (second e)))
      (let ((unexcused (lambda (f &rest r) (if theft nil (apply f r)))))
        (sb-int:encapsulate 'nd::rebuild-matches-p 'theft unexcused)
        (unwind-protect
             (progn (mine w 10) (nd::drive-vault-watch node)
                    (loop repeat 4 do (mine w 100) (outcomes-judged) (clrhash nd::*rebuilt-misses*) (nd::drive-vault-watch node)))
          (sb-int:unencapsulate 'nd::rebuild-matches-p 'theft)))
      (values (proofs-by w node)
              (and (loop for v being the hash-values of (nd::node-reported-vault-spend node) thereis (getf v :challenge)) t)
              w node))))
(with-gate ("the vault watch accuses nobody of a spend it cannot judge")
  (check-equal "an honest confiscation: not challenged, nobody accused" (subseq (multiple-value-list (watched-through "watch-plain")) 0 2) '(0 nil))
  (multiple-value-bind (proofs challenged w node) (watched-through "watch-entry" :entry t)
    (check-equal "with an entry it cannot judge: challenged, and when that lapses nobody is accused" (list proofs challenged) '(0 t))
    (check "the challenge stays owed" (loop for v being the hash-values of (nd::node-reported-vault-spend node) thereis (and (getf v :challenge) (not (getf v :done)))))
    ;; the evidence turns up, and shows the entry to be bad: the next pass finds the confiscation
    (sb-int:encapsulate 'nd::verify-received-proof 'found (lambda (f n p) (declare (ignore f n p)) (values nil "its evidence says otherwise")))
    (unwind-protect (progn (mine w 1) (clrhash nd::*rebuilt-misses*) (nd::drive-vault-watch node))
      (sb-int:unencapsulate 'nd::verify-received-proof 'found))
    (check-equal "once it can judge: answered, and nobody accused"
                 (list (proofs-by w node) (loop for v being the hash-values of (nd::node-reported-vault-spend node) thereis (and (getf v :answered) t))) '(0 t)))
  (multiple-value-bind (proofs challenged w) (watched-through "watch-theft" :entry t :theft t)
    (declare (ignore challenged))
    (check "a spend no way of judging it rebuilds: its signers are accused" (plusp proofs))
    (check-equal "an entry that carries such a proof stands on a lapsed challenge, one that carries another does not"
                 (loop for e in (bus:mock-bus-events (w-bus w)) for text = (cl-nostr.event:event-content e)
                       when (= (cl-nostr.event:event-kind e) w:+kind-fraud-proof+)
                         count (nd::lapsed-ground-p (list :type :dispute-enter :fraud-proof text)) into lapsed
                         and count (search "UnauthorizedVaultSpend" text) into thefts
                       finally (return (list lapsed (= thefts proofs))))
                 (list proofs t))))

(report)
