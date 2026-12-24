;;;; inspect/winner-residue-test.lisp — DEP-06 §Residue: what a confiscation left unpaid is credited by
;;;; the lottery's winner, after its QuorumBegin and cosigned by its new quorum.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(with-gate ("what the residue is due by, sized for, and excuses: the shared vector")
  (let ((v (json-simple:parse (uiop:read-file-string (vector-path "winner_residue.json")))) (n 0))
    (labels ((int (x) (and (integerp x) x)) (l (x) (and (vectorp x) (not (stringp x)) (coerce x 'list))))
      (loop for c across (gethash "due" v) do (incf n)
        (flet ((g (k) (int (gethash k c))))
          (check-equal (format nil "acquired ~a, quorum ~a" (g "acquired") (g "quorum_begin"))
                       (and (g "quorum_begin") (fr::residue-due (g "acquired") (g "service_response_blocks") (g "quorum_begin"))) (g "due"))))
      (loop for c across (gethash "amounts" v) do (incf n)
        (flet ((g (k) (gethash k c)))
          (check-equal (format nil "a vault of ~a, owed ~a, hold ~a" (g "vault") (g "owed") (g "hold"))
                       (remove nil (multiple-value-list (nd::size-vault (g "vault") (g "reserves") (g "collateral") (g "owed") (g "hold") (g "floor_bps")))) (l (g "divided")))))
      (loop for c across (gethash "early" v) do (incf n)
        (check-equal (gethash "why" c)
                     (nd::early-op-refused (map 'list (lambda (h) (op:decode-operation (hx h))) (gethash "ops" c))
                                           (map 'list (lambda (o) (list :kind :payment :txid (hx (gethash "txid" o)) :vout (gethash "vout" o) :msats (gethash "msats" o)
                                                                        :entry (list :deposit-id (hx (gethash "deposit_id" o)))))
                                                (gethash "owed" c))
                                           (constantly (eq t (gethash "migration_reached" c))))
                     (int (gethash "refused" c)))))
    (check-equal "the slack" nd::*repeat-credit-slack-msat* (gethash "slack" v))
    (check-equal "every case" n 32)))

(defun residue-world (name &key (dust '(300)) dirs other unproven told flagged (then (lambda (w win) (declare (ignore w)) win)))
  "A ledger whose operator left 3000 sats uncredited (spliced out of its confiscation) and payments of DUST
   sats that are not, to the wallet's deposit or (OTHER) another wallet's: (values world winner
   dust-proofs), its winner's claim confirmed and its acquire the last thing on the chain.  UNPROVEN: the
   dust is proven to nobody, or to the one member TOLD (its place) names.  THEN, of the world and the winner, gives the winner to go on with."
  (multiple-value-bind (w a ms la) (offer-world name :dirs dirs)
    (let* ((big (owe w 3000 "a1")) (to (if other (nd:make-wallet :priv (tk (gen-priv w 98)) :bus (w-bus w)) (w-wallet w)))
           (small (loop for sats in dust for i from 0 collect (owe w sats (format nil "a~a" (+ 2 i)) :wallet to))))
      ;; FLAGGED: the payee opens its deposit with receive_requires_sig after paying, before the residue is credited
      (when flagged
        (multiple-value-bind (ok res err)
            (nd::wallet-request to (w-id w) "deposit_open" (w:json-object "descriptor" (nd::wallet-descriptor to (w-id w)) "receive_requires_sig" t))
          (declare (ignore res))
          (unless ok (error "deposit_open: ~a" err))))
      (mine w 80)
      (nd:credit-onchain a la (w-dep w) 1000 :txid (u:sha256 (hx "f1")))
      (let* ((small (mapcar (lambda (o) (apply #'offer-proof w o)) small)) (proofs (cons (apply #'offer-proof w big) (and (not unproven) small))))
        (let ((*chain-read* nil)) (dolist (p proofs) (nd::broadcast-fraud (first ms) p)))
        (cond ((functionp told) (funcall told w ms small))
              (told (dolist (p small) (push (w:json (fr:proof->json p)) (gethash (w-id w) (nd::node-obligation-proofs (nth told ms)))))))
        (dolist (p proofs) (dolist (m ms) (nd::dispatch-fraud m p)))
        (dolist (m ms) (nd:drive-disputes m)) (mine w 1)
        (setf *height* (max *height* (1+ (nd:dispute-arm-closes (first ms) (nd:find-record (first ms) (w-id w))))))
        (let ((win (funcall then w (second-winner w ms))))
          (add-outsider w 50 :stake 60000000)
          (values w win small))))))

(defun chain-of (w n) (or (winner-fork w n) (base n w)))
(defun since-acquire (w n)
  "The updates on N's copy of the ledger after the acquire, oldest first."
  (let* ((r (chain-of w n)) (seq (up:update-seq (nd::record-latest r :dispute-acquire))))
    (remove-if-not (lambda (u) (> (up:update-seq u) seq)) (reverse (copy-list (nd:record-history r))))))
(defun types-since (w n) (remove-if (lambda (ty) (member ty '(:quorum-add-member :quorum-remove-member :quorum-join))) (mapcar #'op:update-type (since-acquire w n))))
(defun credited-p (w n proof) (fr::onchain-credited-p (reverse (nd:record-history (chain-of w n))) most-positive-fixnum (hx (fr::e proof :txid)) (fr::e proof :vout)))
(defun exit-taken-p (w win)
  (handler-case (let ((nd:*cosign-timeout* 2)) (nd:wallet-exit (w-wallet w) (w-id w) (w-dep w) 1000 (nd::our-target-address win) :height *height*) t) (error () nil)))
(defun proof-11 (w win proof &key records)
  "The verdict of another member on WIN's failure to credit PROOF's payment: T, or NIL and why."
  (let* ((m (find win (w-nodes w) :test-not #'eq)) (rec (chain-of w win)) (hist (reverse (copy-list (nd:record-history rec)))) (l (nd:record-ledger rec))
         (conf (first (gethash (lg:ledger-confiscation-txid l) (w-txs w))))
         (p (fr:unhonoured-obligation-proof hist (nd::record-latest rec :dispute-acquire) conf :uncredited-proof (w:json (fr:proof->json proof)) :records records)))
    (and p (nd::verify-proof-here m p :history hist :records records))))
(defun proof-11-of-text (w win text records)
  "PROOF-11 of the payment as TEXT, a JSON text of its proof, has it."
  (let* ((m (find win (w-nodes w) :test-not #'eq)) (rec (chain-of w win)) (hist (reverse (copy-list (nd:record-history rec)))) (l (nd:record-ledger rec))
         (conf (first (gethash (lg:ledger-confiscation-txid l) (w-txs w))))
         (p (fr:unhonoured-obligation-proof hist (nd::record-latest rec :dispute-acquire) conf :uncredited-proof text :records records)))
    (and p (nd::verify-proof-here m p :history hist :records records))))
(defun new-update-of (w win) (nd:credit-onchain win (base win w) (w-dep w) 1000 :txid (u:sha256 (u:cat (hx "f7") (u:int->le *height* 4)))))

(with-gate ("residue does not stop the winner's quorum, and its quorum cosigns the credit")
  (dolist (other '(nil t))
    (multiple-value-bind (w win dust) (residue-world (format nil "res-~a" other) :other other)
      (check-equal "nothing follows the acquire at once" (types-since w win) '())
      (drive-all w 10)
      (check "its quorum began" (settled-p w win))
      (check-equal "then the residue, its deposit opened first if it has to be" (types-since w win)
                   (append '(:quorum-begin) (and other '(:deposit-open)) '(:onchain-credit)))
      (check "each credit cosigned by a majority of the new quorum"
             (every (lambda (u) (>= (length (up:update-cosignatures u)) 2)) (remove :quorum-begin (remove-if (lambda (u) (member (op:update-type u) '(:quorum-add-member :quorum-join))) (since-acquire w win)) :key #'op:update-type)))
      (check "the whole payment, to its deposit"
             (let ((e (fr::payment-entry (first dust))) (c (op:update-op (find :onchain-credit (since-acquire w win) :key #'op:update-type :from-end t))))
               (and (= (getf e :amount) (op:field c :amount)) (equalp (getf e :deposit-id) (op:field c :deposit-id)))))
      (check "every replica follows" (followers-agree-p w (w-nodes w)))
      (drive-all w 3)
      (check-equal "and it is credited once" (count :onchain-credit (types-since w win)) 1)
      (check "a depositor's exit is taken" (exit-taken-p w win)))))

(defun run-killed (name kill &key (rounds 14))
  "A winner whose process dies where KILL, called with (node phase), first returns true: after each
   commit of its own from the acquire on (:commit), each plan saved (:plan), and each broadcast
   (:broadcast).  Restarted each time it is dead, then driven.  (values world winner dust died-at)."
  (let ((dead nil) (victim nil) (phase nil))
    (flet ((step-done (n what) (when (and (not dead) (or (null victim) (eq n victim)) (funcall kill n what)) (setf dead n phase what) (error "killed")))
           (alive (n) (when (and dead (eq n dead)) (error "dead"))))
      (sb-int:encapsulate 'nd::commit-update 'kill
        (lambda (f n rec u) (alive n)
          (let ((r (funcall f n rec u)) (acq (nd::record-latest rec :dispute-acquire)))
            (when (and acq (equalp (up:update-operator-id acq) (nd:node-pubkey n))) (step-done n (list :commit (op:update-type u)))) r)))
      (sb-int:encapsulate 'nd::save-acquisition-plan 'kill (lambda (f n &rest r) (alive n) (prog1 (apply f n r) (step-done n '(:plan)))))
      (sb-int:encapsulate 'nd::broadcast 'kill (lambda (f n &rest r) (alive n) (prog1 (apply f n r) (when (nd::acquisition-plan n (first (hash-keys (nd::node-ledgers n)))) (step-done n '(:broadcast))))))
      (unwind-protect
           (flet ((revive (w win)
                    (if dead
                        (prog1 (w-restart w (shiftf dead nil) (gen-priv w (position win (w-nodes w)))) (setf victim nil))
                        win)))
             (multiple-value-bind (w win dust) (residue-world name :dirs t :other t :then #'revive)
               (setf victim win)
               (dotimes (i rounds) (drive-all w 1) (setf win (revive w win) victim win))
               (values w win dust phase)))
        (dolist (f '(nd::commit-update nd::save-acquisition-plan nd::broadcast)) (sb-int:unencapsulate f 'kill))))))
(defun hash-keys (h) (loop for k being the hash-keys of h collect k))

(with-gate ("killed after any step, the winner goes on from what is recorded")
  (let ((died '()))
    (loop for k from 1 to 12
          do (let ((n 0) (done nil))
               (multiple-value-bind (w win dust phase) (run-killed (format nil "kill-~a" k) (lambda (node what) (declare (ignore node what)) (and (not done) (= (incf n) k) (setf done t))))
                 (when (null phase) (return))
                 (push phase died)
                 (check (format nil "killed after step ~a, ~(~s~): its quorum began" k phase) (settled-p w win))
                 (check-equal (format nil "step ~a: the residue credited once" k) (types-since w win) '(:quorum-begin :deposit-open :onchain-credit))
                 (mine w 90) (new-update-of w win)
                 (check (format nil "step ~a: no proof 11 convicts it" k) (null (proof-11 w win (first dust)))))))
    (check "the acquire, every plan, the QuorumBegin and both of the residue's updates were among them"
           (subsetp '((:commit :dispute-acquire) (:plan) (:commit :quorum-begin) (:commit :deposit-open) (:commit :onchain-credit)) died :test #'equal))))

(with-gate ("a quorum that took most of the time leaves half of it for the residue")
  (multiple-value-bind (w win dust) (residue-world "late-quorum" :other t)
    (let* ((acq (up:update-block-height (nd::record-latest (chain-of w win) :dispute-acquire))) (srb (- (nd::acquisition-deadline (chain-of w win)) acq)))
      (setf (getf (nd::node-adversary win) :withhold-residue) t)
      (mine w (- srb 8))
      (loop repeat 6 until (settled-p w win) do (drive-all w 1))
      (let ((qb (up:update-block-height (nd::record-latest (base win w) :quorum-begin))))
        (check "its quorum began just within the deadline" (and (settled-p w win) (<= qb (+ acq srb))))
        (mine w (- (+ qb (ceiling srb 2)) *height* 1)) (new-update-of w win)
        (check "an update past the acquire's deadline does not convict it yet" (and (> *height* (+ acq srb)) (null (proof-11 w win (first dust)))))
        (mine w 1) (new-update-of w win)
        (check "one past half of it from the QuorumBegin does" (proof-11 w win (first dust)))
        (let ((m (find win (members-of w win) :test-not #'eq))) (nd::drive-obligation-watch m)
          (check "and a member of its quorum says so" (last-log m "UNHONOURED OBLIGATION")))
        (setf (getf (nd::node-adversary win) :withhold-residue) nil)))))

;; The records a winner must honour are those beneath the arms its lottery drew among (ruled 2026-12-16): any
;; member could sign a fork dated back, with a payment on it, and convict a winner that never saw it.
(defun loser-told-world (name)
  "RESIDUE-WORLD whose dust one member that did not win has on record, and nobody else: (values world winner dust member)."
  (loop for i below 12   ; the draw picks the told one in a world of three: with three worlds, one run in 27 had none
        do (multiple-value-bind (w win dust) (residue-world (format nil "~a-~a" name i) :unproven t :told (mod i 3) :other t)
             (let ((m (nth (1+ (mod i 3)) (w-nodes w)))) (unless (eq m win) (return (values w win dust m)))))))
(defun signed-again (w m payment &key (arm t))
  "A second fork M signs: its entry, PAYMENT (a JSON text) on record, then, with ARM, its own arm as it was."
  (let* ((f (nd:find-fork m (w-id w) (nd:node-pubkey m))) (enter (nd::fork-op f :dispute-enter)) (armed (nd::fork-op f :dispute-armed)) (prev nil))
    (flet ((sign (op height)
             (let ((u (up:make-signed-update :operator-id (nd:node-pubkey m) :ledger-id (hx (w-id w)) :seq (if prev (1+ (up:update-seq prev)) (up:update-seq enter))
                                             :prev-hash (if prev (up:chain-hash prev) (up:update-prev-hash enter)) :message (op:encode-operation op)
                                             :block-height height :block-hash (up:update-block-hash enter))))
               (up:sign-operator u (nd::node-priv m)) (setf prev u))))
      (remove nil (list (sign (op:update-op enter) (up:update-block-height enter))
                        (sign (list :type :obligation-record :uncredited-proof (u:ascii->bytes payment)) (up:update-block-height enter))
                        (and arm (sign (op:update-op armed) (up:update-block-height armed))))))))
(defun judged-records (w win) (nd::held-obligation-records (find win (w-nodes w) :test-not #'eq) (w-id w)))

(with-gate ("a winner owes what is beneath the arms its lottery counted, and no more")
  (multiple-value-bind (w win dust member) (loser-told-world "counted")
    (let ((json (w:json (fr:proof->json (first dust)))) (rec (chain-of w win)))
      (check "one that lost has it on record, the winner has not" (and member (not (member json (fr::recorded-payments (reverse (nd:record-history rec)) most-positive-fixnum) :test #'string=))))
      (check "a judge counts it" (member json (judged-records w win) :test #'string=))
      (check "and so does the winner, as its duty" (find-if (lambda (i) (and (eq (getf i :kind) :payment) (getf i :duty)))
                                                            (nd::residue-owed win rec (nd::record-latest rec :dispute-acquire) (nd::residue-confiscation win rec (nd::record-latest rec :dispute-acquire)))))
      (setf (getf (nd::node-adversary win) :withhold-residue) t)
      (drive-all w 10) (mine w 90) (new-update-of w win)
      (check "left uncredited, it convicts the winner" (proof-11 w win (first dust) :records (judged-records w win)))
      ;; the member, whose arm was counted, signs another fork without the record
      (dolist (u (signed-again w member "{}")) (bus:bus-publish (w-bus w) (w:update-event (nd::node-keypair member) u)))
      (check "until the one that recorded it signs the same arm on a fork without it" (not (member json (judged-records w win) :test #'string=)))))
  (multiple-value-bind (w win dust) (residue-world "backdated" :unproven t :other t)
    (let* ((json (w:json (fr:proof->json (first dust)))) (member (find win (rest (w-nodes w)) :test-not #'eq)) (rec (chain-of w win)))
      (dolist (u (signed-again w member json)) (bus:bus-publish (w-bus w) (w:update-event (nd::node-keypair member) u)))
      (check "a second fork under the arm's own commitment adds no duty" (not (member json (judged-records w win) :test #'string=)))
      (check "the winner is told of it all the same"
             (member json (nth-value 1 (nd::obligation-records win rec (nd::record-latest rec :dispute-acquire) :relays t)) :test #'string=))
      (let ((txs (w-txs w)) (claim (op:field (op:update-op (nd::record-latest rec :dispute-acquire)) :claim-txid)))
        (clrhash nd::*claimed-members*)
        (let ((held (gethash claim txs)))
          (remhash claim txs)
          (check-equal "a claim our chain does not show: no verdict, never no duty"
                       (handler-case (judged-records w win) (nd::chain-unread () :unread)) :unread)
          (setf (gethash claim txs) held))))))

;; One payment, two honest records of it in two texts (ruled 2026-12-23).  Each member keeps the text of a proof it
;; heard first (KEEP-OBLIGATION-PROOF), and a proof has many texts: its accused in the other form, a carried
;; update's copy, the same JSON written again.  Two that lost and heard different ones record one payment under two
;; texts.  The records of the counted arms are taken together (only the several arms of ONE key are intersected),
;; so both texts are on record; the winner owes the payment once, by its outpoint, and a judge convicts a winner
;; that withholds it on either text.
(defun other-form-text (proof)
  "PROOF's JSON text with its accused in the other parity form."
  (let* ((a (getf proof :accused)) (flipped (format nil "~a~a" (if (string= (subseq a 0 2) "02") "03" "02") (subseq a 2))))
    (w:json (fr:proof->json (list* :accused flipped (loop for (k v) on proof by #'cddr unless (eq k :accused) append (list k v)))))))
(defun two-texts-world (name second-text)
  "RESIDUE-WORLD whose dust the two members that did not win each have on record, the first as its proof is made
   and the other as SECOND-TEXT of the proof gives it: (values world winner dust texts)."
  (loop for i below 60   ; the winner is the third member one time in three: 12 tries ran out once in 130
        do (let ((texts nil))
             (multiple-value-bind (w win dust)
                 (residue-world (format nil "~a-~a" name i) :unproven t :other t
                                :told (lambda (w ms small)
                                        (let ((a (w:json (fr:proof->json (first small)))) (b (funcall second-text (first small))))
                                          (setf texts (list a b))
                                          (push a (gethash (w-id w) (nd::node-obligation-proofs (nth (mod i 3) ms))))
                                          (push b (gethash (w-id w) (nd::node-obligation-proofs (nth (mod (1+ i) 3) ms)))))))
               (let ((ms (rest (w-nodes w))))
                 (unless (or (eq win (nth (mod i 3) ms)) (eq win (nth (mod (1+ i) 3) ms))) (return (values w win dust texts))))))))

(with-gate ("one payment on record in two texts is owed once, and is on record under both")
  (multiple-value-bind (w win dust texts) (two-texts-world "two-forms" #'other-form-text)
    (let ((rec (chain-of w win)))
      (check "the two texts differ and prove one fault"
             (and (string/= (first texts) (second texts))
                  (equalp (fr:same-fault-key (fr:json->proof (w:parse-json (first texts)))) (fr:same-fault-key (fr:json->proof (w:parse-json (second texts)))))))
      (check-equal "a judge counts both records" (length (intersection texts (judged-records w win) :test #'string=)) 2)
      (check-equal "the winner owes the payment once, as its duty"
                   (length (remove-if-not (lambda (i) (and (eq (getf i :kind) :payment) (getf i :duty)))
                                          (nd::residue-owed win rec (nd::record-latest rec :dispute-acquire) (nd::residue-confiscation win rec (nd::record-latest rec :dispute-acquire)))))
                   1)
      (drive-all w 10)
      (check "and credits it" (credited-p w win (first dust)))
      (drive-all w 3)
      (check-equal "once" (count :onchain-credit (types-since w win)) 1)
      (mine w 90) (new-update-of w win)
      (check "credited, neither text convicts it" (notany (lambda (text) (proof-11-of-text w win text (judged-records w win))) texts))))
  ;; the same JSON written again: another text of the same proof, byte for byte the same once read
  (multiple-value-bind (w win dust texts) (two-texts-world "two-texts" (lambda (p) (format nil " ~a~%" (w:json (fr:proof->json p)))))
    (declare (ignorable dust))
    (check-equal "written again: a judge counts both records" (length (intersection texts (judged-records w win) :test #'string=)) 2)
    (setf (getf (nd::node-adversary win) :withhold-residue) t)
    (drive-all w 10) (mine w 90) (new-update-of w win)
    (check "left uncredited, the winner is convicted on the one text" (proof-11-of-text w win (first texts) (judged-records w win)))
    (check "and on the other" (proof-11-of-text w win (second texts) (judged-records w win)))))

;; One that armed and did not reveal is not named by the claim, so what it alone has on record binds nobody.  The
;; depositor of that payment did nothing wrong: our own winner pays it.
(with-gate ("what only an arm the claim does not name has on record is no duty, and our winner credits it")
  (multiple-value-bind (w win dust member) (loser-told-world "silent")
    (let* ((json (w:json (fr:proof->json (first dust)))) (rec (chain-of w win)) (acquire (nd::record-latest rec :dispute-acquire))
           (named (nd::claimed-members win acquire)) (silent (up:x-only (nd:node-pubkey member))))
      (check "its arm was among them" (find silent named :key #'car :test #'equalp))
      ;; as the claim of those that did reveal names them
      (setf (gethash (op:field (op:update-op acquire) :claim-txid) nd::*claimed-members*) (remove silent named :key #'car :test #'equalp))
      (check "no judge counts the record" (not (member json (judged-records w win) :test #'string=)))
      (drive-all w 10)
      (check "and the winner credits the payment" (credited-p w win (first dust))))))

(with-gate ("a payment proven only after the rotation convicts nobody, and is credited while there is room")
  (multiple-value-bind (w win dust) (residue-world "proven-late" :other t :unproven t :dust '(300 2500))
    (drive-all w 10)
    (check-equal "nothing on record, nothing credited" (types-since w win) '(:quorum-begin))
    (mine w 90) (new-update-of w win)
    (check "no proof 11 of it" (notany (lambda (p) (proof-11 w win p)) dust))
    (check "though one whose fork had it on record could not say so" (proof-11 w win (first dust) :records (list (w:json (fr:proof->json (first dust))))))
    (dolist (p dust) (pushnew (w:json (fr:proof->json p)) (gethash (w-id w) (nd::node-obligation-proofs win)) :test #'string=))
    (drive-all w 2)
    (check "the winner credits them once it has the proof" (every (lambda (p) (credited-p w win p)) dust))))

(defun credit-early (w win proof &key (msats (getf (fr::payment-entry proof) :amount)))
  "What cl and deposits-rust did until 2026-12: the credit right after the acquire, under WIN's signature alone."
  (let ((f (winner-fork w win)) (e (fr::payment-entry proof)))
    (flet ((commit (o) (let ((u (nd::new-update win f o)))
                         (nd::commit-update win f (nd::new-update win f (lg:fill-balance-commitments (nd:record-ledger f) o (up:update-block-height u) (up:update-seq u)))))))
      (commit (list :type :deposit-open :deposit-id (getf e :deposit-id) :descriptor (getf e :descriptor)))
      (commit (list :type :onchain-credit :txid (hx (fr::e proof :txid)) :vout (fr::e proof :vout) :deposit-id (getf e :deposit-id) :amount msats
                    :funding-address (fr::e proof :funding-address))))))

(with-gate ("a ledger an earlier release credited before its QuorumBegin is freed; a credit nobody is owed still is not")
  (multiple-value-bind (w win dust) (residue-world "early" :other t)
    (credit-early w win (first dust))
    (drive-all w 10)
    (check "its quorum begins over them" (settled-p w win))
    (check-equal "and credits nothing again" (types-since w win) '(:deposit-open :onchain-credit :quorum-begin)))
  (multiple-value-bind (w win dust) (residue-world "early-more" :other t)
    (credit-early w win (first dust) :msats 301000)
    (drive-all w 10)
    (check "a millisat more and its members refuse" (and (not (settled-p w win)) (some (lambda (m) (last-log m "recorded before the custodian's QuorumBegin")) (remove win (w-nodes w)))))))

(with-gate ("members hold the new reserves to the residue on record")
  (multiple-value-bind (w win) (residue-world "reserves" :other t :dust '(300 301))
    (let* ((m (find win (w-nodes w) :test-not #'eq :start 1)) (rec (progn (nd::ledger-updates-from-relays m (w-id w)) (nd::acquired-fork m (w-id w))))
           (acq (nd::record-latest rec :dispute-acquire)) (owed (lg:total-obligations (nd:record-ledger rec))))
      (check-equal "obligations and both payments" (- (nd::recorded-owed m rec acq) owed) 601000)
      (let ((*chain-read* nil)) (check-signals "unknown while the chain cannot show them" nd:node-error (nd::recorded-owed m rec acq)))
      ;; a winner that sizes its vault for the obligations alone
      (sb-int:encapsulate 'nd::size-vault 'mean (lambda (f vault r c o hold bps) (declare (ignore f r c o hold bps)) (values (+ owed 600999) (- vault owed 600999))))
      (unwind-protect (drive-all w 8) (sb-int:unencapsulate 'nd::size-vault 'mean))
      (check "a millisat short and they refuse" (and (not (settled-p w win)) (last-log m "its confiscation's residue included")))
      (drive-all w 4)
      (check "sized right, they do not" (settled-p w win))
      (check-equal "and both are credited" (count :onchain-credit (types-since w win)) 2))))
(with-gate ("what it has yet to credit is room it does not promise")
  (multiple-value-bind (w win) (residue-world "held" :other t)
    (setf (getf (nd::node-adversary win) :withhold-residue) t)
    (drive-all w 8)
    (setf (getf (nd::node-adversary win) :withhold-residue) nil)
    (let ((b (base win w)))
      (check-equal "held" (nd::accepted-msats win b) 300000)
      (let ((*chain-read* nil))
        (check-signals "its chain unread, the room is unknown, not free" nd:node-error (nd::accepted-msats win b))
        (nd::drive-residue win b))
      (check "and the residue still waits" (nd::residue-pending-p win b))
      (check-equal "uncredited" (count :onchain-credit (types-since w win)) 0)
      (nd::drive-residue win b)
      (check-equal "until it is credited" (nd::accepted-msats win b) 0))))
;;; What redteam/check-quorum-freeze.sh residue says of the same chains.
(with-gate ("quorum-freeze-residue check: it passes a residue credited whole, under the new quorum, in time, and nothing else")
  (multiple-value-bind (w win dust) (residue-world "verdict" :other t)
    (setf (getf (nd::node-adversary win) :withhold-residue) t)
    (drive-all w 8)
    (setf (getf (nd::node-adversary win) :withhold-residue) nil)
    (let* ((ev (getf (first dust) :evidence)) (txid (hx (getf ev :txid))) (vout (getf ev :vout)))
      (labels ((chain () (loop with r = (base win w) for s from 0 to (lg:ledger-sequence (nd:record-ledger r)) collect (nd::record-update-at r s)))
               (judge (&key (updates (chain)) (txid txid) (msats 300000))
                 (remove-if-not (lambda (p) (or (search "residue" p) (search "ERROR" p)))
                                (cl-deposits.quorum-freeze:quorum-freeze-problems
                                 updates :tx-fn (lambda (id) (first (gethash id (w-txs w)))) :utxo-fn (lambda (id v) (w-utxo w id v))
                                         :owed 72 :network (intern (string-upcase (nd::node-network win)) :keyword) :residue (list txid vout msats))))
               (says (text problems) (check (format nil "it says: ~a" text) (find-if (lambda (p) (search text p)) problems) problems)))
        (says "no OnchainCredit of the residue yet" (judge))
        (nd::drive-residue win (base win w))
        (check-equal "credited, it is content" (judge) nil)
        (says "400000" (judge :msats 400000))
        (says "NO RECORD" (judge :txid (u:sha256 (hx "77"))))
        (let* ((late (mapcar #'copy-structure (chain))) (c (find :onchain-credit late :key #'op:update-type :from-end t)))
          (incf (up:update-block-height c) 500)
          (says "was credited at" (judge :updates late)))))))

(with-gate ("a payment older than our custody is the residue's, whole, not an offer's, in part")
  (multiple-value-bind (w win) (residue-world "offer" :other t)
    (setf (getf (nd::node-adversary win) :withhold-residue) t)
    (drive-all w 8)
    (setf (getf (nd::node-adversary win) :withhold-residue) nil)
    (let* ((b (base win w)) (l (nd:record-ledger b)) (id (u:sha256 (hx "0ffe"))) (desc (format nil "pk(~a)" (u:bytes->hex (up:compressed-pubkey (tk 77))))) (height (nd::height win))
           (spk (lot:key-path-spk (up:x-only (nd:node-pubkey win)))) (address (cl-consensus.encoding:segwit-encode "tb" 1 (subseq spk 2)))
           (acq (nd::record-latest b :dispute-acquire)) (room (- (lg:ledger-reserves-amount l) (lg:total-obligations l))))
      (check "its reserves hold the residue and the slack beside what it owes" (>= room (+ 300000 nd::*repeat-credit-slack-msat*)))
      (setf (gethash id (nd::record-offers b))
            (list :offer-id id :descriptor desc :deposit-id (op:deposit-id desc) :address address :spk spk
                  :deadline (+ height 100) :min 1 :max 1 :status :open :created height))
      (let ((seq (lg:ledger-sequence l)))
        (check-signals "paid before the acquire: not yet" nd:node-error
                       (nd::credit-offer-output win b id (u:sha256 (hx "0a")) 0 400 (up:update-block-height acq)))
        (check-equal "and nothing is recorded" (lg:ledger-sequence (nd:record-ledger b)) seq))
      ;; a later payment past what the offer holds gets what the residue and the slack leave
      (setf (getf (gethash id (nd::record-offers b)) :max) 100000000)
      (check-equal "paid after it: the room beside the residue and the slack"
                   (nd::credit-offer-output win b id (w-fund w (hx "0b") 100000000 spk) 0 100000000 height) (- room 300000 nd::*repeat-credit-slack-msat*))
      (check-equal "then 1 msat of the slack" (nd::credit-offer-output win b id (w-fund w (hx "0c") 5000 spk) 0 5000 height) 1)
      (nd::drive-residue win b)
      (check-equal "and the residue is credited whole" (nd::accepted-msats win b) 0)
      (check "in an OnchainCredit of 300000 msats"
             (find-if (lambda (u) (and (eq (op:update-type u) :onchain-credit) (eql (op:field (op:update-op u) :amount) 300000))) (nd:record-history b))))))
;; DEP-08 §Receive Authorization: a confiscation's residue credit opens a deposit it finds unopened
;; without receive_requires_sig; one its depositor opened first, flagged, is credited as it stands.
(with-gate ("a residue credit keeps the flag of a deposit its depositor opened first")
  (multiple-value-bind (w win) (residue-world "res-flag" :other t :flagged t)
    (drive-all w 10)
    (check "its quorum began" (settled-p w win))
    (check-equal "the residue credited, no deposit opened for it" (types-since w win) '(:quorum-begin :onchain-credit))
    (let ((flagged (loop for d being the hash-values of (lg:ledger-deposits (nd:record-ledger (chain-of w win)))
                         when (lg::deposit-receive-requires-sig d) collect d)))
      (check-equal "one deposit is flagged on the winner's chain" (length flagged) 1)
      (check "and it holds the residue" (plusp (lg:deposit-balance (first flagged)))))))

(report)
