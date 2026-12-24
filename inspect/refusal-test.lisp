;;;; inspect/refusal-test.lisp — DEP-23 §4 "Duty to sign", §10 VaultSignatureRefusal: a key of a
;;;; vault that saw a final record, signed none of its move and went on signing is proven by its
;;;; own signatures, and removed from the other vaults it sits in.  A key that signs nothing
;;;; anywhere is absent: no evidence can be built against it.

(load (merge-pathnames "removal-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(in-package #:cl-deposits.test)

(setf nd::*rung-sign-timeout* 3)          ; a key that answers nothing is waited on this long

(defun rf-withhold (id &rest nodes)
  "NODES sign no move of ledger ID's vault from here on (ID NIL: they sign again)."
  (dolist (k nodes) (setf (getf (nd:node-adversary k) :withhold-rungs) id)))

(defun rf-xhex (node) (u:bytes->hex (up:x-only (nd:node-pubkey node))))
(defun rf-hex (u) (u:bytes->hex (up:encode-update u)))
(defun rf-refusals (bus) (rw-published bus :vault-signature-refusal))

(with-gate ("refusal: the proof type")
  (check-equal "wire discriminant 12 (DEP-06)" (fr:proof-discriminant :vault-signature-refusal) 12)
  (check "self-evident: no embedding" (not (fr:requires-embedding-p :vault-signature-refusal)))
  (check "the general verifier does not judge it without a chain" (not (fr:verify-proof (list :type :vault-signature-refusal)))))

(with-gate ("refusal: a key that signed a removal, signed none of its rungs and went on signing is proven, and removed where it still sits")
  (with-removal-world ()
    (let ((fraud (rw-equivocation a la)) (r0 (nd:find-record m0 id)))
      ;; M1, S0 and S1 sign no move of D's vault.  S1 is gone altogether: it signs nothing anywhere.
      (rf-withhold id m1 s0 s1)
      (setf (getf (nd:node-adversary s1) :refuse-cosign) t)
      (multiple-value-bind (r txid) (rw-without (s0) (nd:record-removal m0 r0 :reason 1 :proofs (rw-proofs-text fraud)))
        (let* ((o (op:update-op r)) (rungs (fr:rotation-rungs o)) (key (u:bytes->hex (up:content-hash r))))
          (check "the removal is final: M0 recorded it, M1 and M2 signed it"
                 (and (rw-cosigned-by-p r m0) (rw-cosigned-by-p r m1) (rw-cosigned-by-p r m2) (not (rw-cosigned-by-p r s0))))
          (check "its move has two signatures of three, and waits" (null txid))
          (check-equal "M0 keeps who signed its rungs"
                       (sort (mapcar #'u:bytes->hex (getf (gethash key (nd::node-rung-asks m0)) :signed)) #'string<)
                       (sort (list (rf-xhex m0) (rf-xhex m2)) #'string<))
          (check-equal "nobody is reported at once" (length (nd::report-refusals m0)) 0)
          (incf *height* 100)
          (let ((inside (rw-open m1 l1)))
            (nd::report-refusals m0)
            (check-equal "inside its 144 blocks nobody is reported" (length (rf-refusals bus)) 0)
            (incf *height* 44)
            (let ((active (rw-open m1 l1)))
              (rw-open s0 (nd::own-ledger s0))                       ; S0 goes on too, but signed nothing that reaches the record
              (nd::watch-pass m0)
              (let* ((ps (rf-refusals bus)) (p (first ps))
                     (all (copy-list (nd::defrauded-updates m0 r0))))
                (check-equal "the watch publishes one proof, against M1 on the ledger whose vault it froze"
                             (mapcar (lambda (p) (list (getf p :accused) (getf p :ledger-id))) ps) (list (list (nd:node-pubkey-hex m1) id)))
                (nd::report-refusals m0) (nd::watch-pass m0)
                (check-equal "once per key and record" (length (rf-refusals bus)) 1)
                (check "S0 refused as well, but none of its signatures reaches the record: no proof can be built"
                       (null (nd::build-refusal-proof m0 r0 r (nd:node-pubkey s0))))
                (check "S1 signed nothing anywhere: absent, and no proof can be built"
                       (null (nd::build-refusal-proof m0 r0 r (nd:node-pubkey s1))))
                (when p
                  (check-equal "the evidence is the record" (fr::e p :record-update) (rf-hex r))
                  (check-equal "the record itself as what M1 signed" (fr::e p :visibility-update) (rf-hex r))
                  (check-equal "and its update past the window" (fr::e p :active-update) (rf-hex active))
                  ;; ---- the JSON form, the hash, the history it rests on
                  (let* ((j (w:parse-json (w:json (fr:proof->json p)))) (ev (gethash "VaultSignatureRefusal" (w:jget j "evidence")))
                         (back (fr:json->proof j)))
                    (check-equal "JSON names the type" (w:jget j "proof_type") "VaultSignatureRefusal")
                    (check "and carries causal_path as an array" (and ev (vectorp (w:jget ev "causal_path")) (not (stringp (w:jget ev "causal_path")))))
                    (check "the proof's hash survives JSON" (equalp (fr:proof-hash back) (fr:proof-hash p)))
                    (check "and commits to every update of the evidence"
                           (every (lambda (k v) (not (equalp (fr:proof-hash p)
                                                             (fr:proof-hash (let ((q (copy-tree p))) (setf (getf (getf q :evidence) k) v) q)))))
                                  '(:record-update :visibility-update :active-update :causal-path)
                                  (list (rf-hex inside) (rf-hex inside) (rf-hex inside) (list (rf-hex inside)))))
                    (check-equal "it rests on the ledger named, at the update the record extends"
                                 (fr:proof-history-needs p) (list (cons id (1- (up:update-seq r))))))
                  ;; ---- the verifier's checks, each against its counterexample
                  (let* ((hr (up:update-block-height r)) (cr (up:content-hash r)) (far (u:sha256 (hx "0fa7"))))
                    (labels ((judge (p &key (history all) (confirmed (constantly nil)) answered signable)
                               (fr:verify-vault-signature-refusal p history :confirmed-fn confirmed :answered-fn answered :signable-fn signable))
                             (with (&rest kvs) (let ((q (copy-tree p))) (loop for (k v) on kvs by #'cddr do (setf (getf (getf q :evidence) k) v)) q))
                             (against (node &rest kvs) (let ((q (apply #'with kvs))) (setf (getf q :accused) (nd:node-pubkey-hex node)) q))
                             (rejects (name why-part p &rest args)
                               (multiple-value-bind (ok why) (apply #'judge p args)
                                 (check (format nil "~a: rejected" name) (and (not ok) (search why-part why) t) (format nil "~a / ~a" ok why))))
                             (accepts (name p &rest args)
                               (multiple-value-bind (ok why) (apply #'judge p args) (check name ok why)))
                             (record-by (node cosigners &key (message (up:update-message r)))      ; another record at R's place
                               (let ((u (up:make-signed-update :operator-id (nd:node-pubkey node) :ledger-id (hx id) :seq (up:update-seq r)
                                                               :prev-hash (up:update-prev-hash r) :block-height hr
                                                               :block-hash (up:update-block-hash r) :message message)))
                                 (dolist (c cosigners)
                                   (push (up:sign-cosignature u (nd::node-priv c) (nd:node-pubkey c) (nd::member-ledger-hash c)) (up:update-cosignatures u)))
                                 (up:sign-operator u (nd::node-priv node))
                                 u))
                             (on-l1 (cosigners &optional (signer m1)) (rw-signed signer l1-id 999 far hr (rw-close "0a") cosigners)))
                      (accepts "it verifies on M0's copy of D" p)
                      (check "and on M2's node, by its own copy and chain" (nd::verify-received-proof m2 p))
                      ;; 1: the record
                      (rejects "1: an update that is no record" "not a QuorumBegin or a QuorumRemoval" (with :record-update (rf-hex inside)))
                      (rejects "1: a record of another ledger than the one named" "not on the ledger named"
                               (let ((q (copy-tree p))) (setf (getf q :ledger-id) l1-id) q))
                      (multiple-value-bind (ok why unknown)
                          (judge p :history (remove-if (lambda (u) (= (up:update-seq u) (1- (up:update-seq r)))) all))
                        (check "1: by a verifier whose copy lacks the update the record extends: no verdict"
                               (and (not ok) (eq unknown :unknown) (search "not in our copy" why) t) why))
                      (rejects "1: a record short of the vault's signatures" "not final" (with :record-update (rf-hex (record-by m0 (list m0 m2)))))
                      (rejects "1: a removal recorded by no key of the vault" "not recorded by" (with :record-update (rf-hex (record-by a (list m0 m1 m2)))))
                      (rejects "1: a record the ledger's rules refuse" "does not conform"
                               (with :record-update
                                     (rf-hex (record-by m0 (list m0 m1 m2)
                                                        :message (op:encode-operation
                                                                  (lg::op-with o :quorum-members (reverse (op:field o :quorum-members))))))))
                      (rejects "1: a record whose move the verifier would not sign itself" "not one a key signs" p
                               :signable (constantly "the rungs are not the move the record names"))
                      ;; 2: the accused
                      (rejects "2: an accused that holds no key of the spent vault" "holds no key" (against a))
                      ;; 3: visibility
                      (rejects "3: a visibility update the accused did not sign" "visibility_update is not signed by the accused"
                               (with :visibility-update (rf-hex (on-l1 '() m0))))
                      (rejects "3: an update of the accused's that nothing links to the record" "causal chain"
                               (with :visibility-update (rf-hex (on-l1 (list m0)))))
                      (accepts "3: its update over a cosignature that cites the record reaches it (one link)"
                               (with :visibility-update (rf-hex (on-l1 (list (cons a cr))))))
                      (accepts "3: an update that extends the record, cosigned by the accused, reaches it"
                               (with :visibility-update (rf-hex (rw-signed s0 id (1+ (up:update-seq r)) (up:chain-hash r) hr (rw-close "0b") (list m1)))))
                      (rejects "3: a cosigner did not sign over another's cosignature: that link is not its own" "causal chain"
                               (with :visibility-update (rf-hex (on-l1 (list (cons a cr) m1) m0))))
                      (accepts "3: its own cosignature citing the record is" (with :visibility-update (rf-hex (on-l1 (list (cons m1 cr)) m0))))
                      (let* ((d (rw-signed s0 id (1+ (up:update-seq r)) (up:chain-hash r) hr (rw-close "0c")))
                             (x (on-l1 (list (cons a (up:content-hash d))))))
                        (accepts "3: a path of two links, each shown" (with :visibility-update (rf-hex x) :causal-path (list (rf-hex d))))
                        (rejects "3: the same without the update between" "causal chain" (with :visibility-update (rf-hex x)))
                        (rejects "3: a path that is not a chain" "causal chain" (with :causal-path (list (rf-hex d)) :visibility-update (rf-hex (on-l1 (list m0))))))
                      (rejects "3: a path from the record to itself" "to itself" (with :causal-path (list (rf-hex inside))))
                      ;; 4: activity past the window
                      (rejects "4: activity that is not the accused's" "active_update is not signed by the accused"
                               (with :active-update (rf-hex (rw-signed m0 l0-id 999 far (+ hr 500) (rw-close "0d")))))
                      (rejects "4: activity inside the window" "its window is 144" (with :active-update (rf-hex inside)))
                      (rejects "4: no activity at all: the record it signed is all there is" "its window is 144" (with :active-update (rf-hex r)))
                      (rejects "4: a key that signed nothing, accused with another key's updates" "not signed by the accused" (against s1))
                      ;; 5: answered
                      (rejects "5: the accused's signatures on the rungs are held" "answered" p :answered (constantly t))
                      ;; 6: lapsed
                      (rejects "6: a rung of the record's move confirmed" "lapsed" p :confirmed (lambda (txid) (equalp txid (second rungs))))
                      (let ((other (record-by m0 (list m0 m1 m2) :message (op:encode-operation (lg::op-with o :rotation-rungs far)))))
                        (rejects "6: another record's move of the same vault confirmed" "lapsed" p
                                 :history (cons other all) :confirmed (lambda (txid) (equalp txid far))))
                      (multiple-value-bind (ok why unknown) (judge p :confirmed nil)
                        (check "6: by a verifier with no chain view: no verdict" (and (not ok) (eq unknown :unknown)) why))))
                  ;; ---- what the keys do with it
                  (check "M0 entered the proof on its own ledger (it holds a key of D's vault)"
                         (find (fr:proof-hash p) (nd::record-updates-of l0 :dispute-enter)
                               :key (lambda (u) (op:field (op:update-op u) :fraud-proof-hash)) :test #'equalp))
                  (dolist (k (list m2 a s0)) (nd::dispatch-fraud k p))
                  (check "every key of L0's vault that follows D holds grounds against M1 on L0"
                         (every (lambda (k) (gethash l0-id (nd::node-pending-removals k))) (list m2 a s0)))
                  (check "and none on D, whose vault it froze"
                         (notany (lambda (k) (gethash id (nd::node-pending-removals k))) (list m0 m2 a s0)))
                  ;; §5: the refusal costs M1 the ledger it operates
                  (check "M1's cosigners sign nothing more of its own there" (handler-case (progn (rw-open m1 l1) nil) (error () t)))
                  ;; no window to wait out, as for an operator's own fraud: only the recorders' turns
                  (rw-drive (list m0 m2 a s0) (lambda () (nd::record-latest (nd:find-record m2 l1-id) :quorum-removal)))
                  (let* ((r1 (nd:find-record m2 l1-id)) (rm (nd::record-latest r1 :quorum-removal)) (ro (and rm (op:update-op rm)))
                         (l (nd:record-ledger r1)))
                    (check "L1 has a removal: its operator, for fraud, and no key"
                           (and rm (eql (op:field ro :vacate-reason) 1) (null (op:field ro :removed-keys))))
                    (when rm
                      (check-equal "it carries the refusal proof, which names D, the ledger whose vault M1 froze"
                                   (mapcar (lambda (q) (list (getf q :type) (getf q :accused) (getf q :ledger-id))) (nd::removal-proofs-of (op:field ro :removal-proofs)))
                                   (list (list :vault-signature-refusal (nd:node-pubkey-hex m1) id)))
                      (check "recorded by a key of L1's vault, and signed by three of its five"
                             (and (member (up:update-operator-id rm) (lg:vault-keys l) :test #'equalp) (>= (length (up:update-cosignatures rm)) 3)))
                      (check "L1 is vacant: M1 operates it no more"
                             (and (lg:ledger-vacant l) (null (lg:ledger-operator-key l)) (not (nd:record-owned-p l1))))
                      (check "its vault keeps its five keys" (= (length (lg:vault-keys l)) 5))
                      (check "its move is signed"
                             (some (lambda (k) (gethash (op:field ro :new-outpoint-txid) (nd::node-inflight-rotations k))) (list m0 m2 a s0)))))
                  (check "M1's own node does nothing with the proof against it"
                         (progn (nd::dispatch-fraud m1 p) (zerop (hash-table-count (nd::node-pending-removals m1)))))
                  (dolist (k (list m2 a s0)) (nd::drive-removals k))
                  (check "L0's operator is given its window to rotate the key out first" (null (nd::record-latest l0 :quorum-removal)))
                  (incf *height* 144)
                  (rw-drive (list m2 a s0) (lambda () (nd::record-latest l0 :quorum-removal)))
                  (let* ((rm (nd::record-latest l0 :quorum-removal)) (ro (and rm (op:update-op rm))) (l (nd:record-ledger l0)))
                    (check "M1 is removed from L0's vault" (and rm (equalp (op:field ro :removed-keys) (list (nd:node-pubkey m1)))))
                    (when rm
                      (check "a key removal: the operator is not vacated" (null (op:field ro :vacate-reason)))
                      (check "L0's operator stays" (and (nd:record-owned-p l0) (equalp (lg:ledger-operator-key l) (nd:node-pubkey m0))))
                      (check "the removal carries the refusal proof" (search "VaultSignatureRefusal" (op:field ro :removal-proofs)))
                      (check "recorded by a key of L0's vault" (member (up:update-operator-id rm) (mapcar #'nd:node-pubkey (list m2 a s0)) :test #'equalp))
                      (check "the vault is the four keys left" (and (= (length (lg:vault-keys l)) 4)
                                                                    (not (member (nd:node-pubkey m1) (lg:vault-keys l) :test #'equalp))))
                      (check "its move is signed"
                             (some (lambda (k) (gethash (op:field ro :new-outpoint-txid) (nd::node-inflight-rotations k))) (list m2 a s0)))))
                  (check "D's record is still the last on D: nothing extends a move that is not on chain"
                         (equalp (up:chain-hash (nd::latest-vault-record r0)) (up:chain-hash r)))
                  ;; ---- the answer, whenever it comes
                  (rf-withhold nil m1)
                  (nd::drive-removals m0)
                  (check "M1 signs after all, and the move has its number" (gethash (first rungs) (nd::node-inflight-rotations m0)))
                  (multiple-value-bind (ok why) (nd::verify-received-proof m2 p)
                    (check "answered: the proof verifies nowhere any more" (and (not ok) (search "answered" why) t) why))
                  (check "and M0 owes nobody a report" (zerop (hash-table-count (nd::node-rung-asks m0)))))))))))))

(with-gate ("refusal: a key that never signed the record is proven by what its own signatures reach; one that signed it and went silent is not")
  (with-removal-world ()
    (rf-withhold id m1 s0 s1)
    (funcall stage a la (list m0 m1 m2) (list s0 s1))
    (nd:rotate-vault a la :timeout 20 :ruleset "one-vault-v10")
    ;; the rotation's record is signed by M0, M2 and the standbys; its rungs by M0 and M2 alone
    (multiple-value-bind (r reserves txid) (rw-without (m1) (nd:begin-quorum a la :ruleset "one-vault-v10"))
      (declare (ignore reserves))
      (let ((rungs (fr:rotation-rungs (op:update-op r))))
        (check "the rotation is recorded, without M1" (and (eq (op:update-type r) :quorum-begin) (not (rw-cosigned-by-p r m1))))
        (check "a standby signed the record" (or (rw-cosigned-by-p r s0) (rw-cosigned-by-p r s1)))
        (check "its rungs wait for a third signature" (null txid))
        ;; the standbys go dark: they sign nothing from here on, anywhere
        (dolist (k (list s0 s1)) (nd:stop-node k))
        (incf *height*)
        ;; M1's next update takes A's cosignature, which cites D at the record
        (let ((link (rw-without (m0) (rw-open m1 l1))))
          (check "M1 signs over A's cosignature, which cites D at the record"
                 (fr:member-link-in link (nd:node-pubkey a) (fr:content-hashes (list r))))
          (incf *height* 150)
          (let ((active (rw-open m1 l1)))
            (nd::report-refusals a)
            (let* ((ps (rf-refusals bus)) (p (first ps)))
              (check-equal "the operator, which asked, publishes one proof: against M1"
                           (mapcar (lambda (p) (list (getf p :accused) (getf p :ledger-id))) ps) (list (list (nd:node-pubkey-hex m1) id)))
              (when p
                (check-equal "what M1 signed that reaches the record is its own ledger's update" (fr::e p :visibility-update) (rf-hex link))
                (check-equal "one link: no update between" (fr::e p :causal-path) '())
                (check-equal "and its activity" (fr::e p :active-update) (rf-hex active))
                (check "it verifies on M2's node" (nd::verify-received-proof m2 p))
                (check "the standbys signed the record and nothing since: absent, not proven"
                       (and (null (nd::build-refusal-proof a la r (nd:node-pubkey s0))) (null (nd::build-refusal-proof a la r (nd:node-pubkey s1)))))
                (check "a proof against one, made of the record alone, is refused: it shows no activity"
                       (let ((s (if (rw-cosigned-by-p r s0) s0 s1)))
                         (multiple-value-bind (ok why) (nd::verify-received-proof m2 (fr:make-vault-signature-refusal-proof (nd:node-pubkey s) r r r))
                           (and (not ok) (search "its window is 144" why) t))))
                (check "A holds a key of L0's vault, where M1 sits: it holds grounds there" (gethash l0-id (nd::node-pending-removals a)))
                ;; lapsed: the move confirms without M1
                (setf (gethash (first rungs) confirmed) *height*)
                (multiple-value-bind (ok why) (nd::verify-received-proof m2 p)
                  (check "once a rung confirms the proof has lapsed" (and (not ok) (search "lapsed" why) t) why))
                (nd::report-refusals a)
                (check "and the operator owes no report" (zerop (hash-table-count (nd::node-rung-asks a))))))))))))

;;; §10: "A verifier judges it on its own chain and its own copy of that ledger, and one that holds
;;; neither cannot judge it yet."  L1's standbys here hold keys of L1's vault and no copy of D.
(with-gate ("refusal: the refuser's own ledger is vacated by the keys that hold the frozen ledger; a key without a copy reaches no verdict")
  (with-removal-world (:own-standbys t)
    (let ((fraud (rw-equivocation a la)) (r0 (nd:find-record m0 id)))
      (rf-withhold id m1 s0 s1)
      (rw-without (s0 s1) (nd:record-removal m0 r0 :reason 1 :proofs (rw-proofs-text fraud)))
      (incf *height* 150)
      (rw-open m1 l1)
      (nd::watch-pass m0)
      (let ((p (first (rf-refusals bus))))
        (check "M1 is proven to have refused D's removal" (and p (equal (list (getf p :accused) (getf p :ledger-id)) (list (nd:node-pubkey-hex m1) id))))
        (when p
          (check "S2 and S3 hold keys of L1's vault, and no copy of D"
                 (every (lambda (k) (and (nd::serves-p k (nd:find-record k l1-id)) (null (nd:find-record k id)))) (list s2 s3)))
          (multiple-value-bind (ok why unknown) (nd::verify-received-proof s2 p)
            (check "S2 cannot judge the proof: no verdict" (and (not ok) (eq unknown :unknown)) why))
          (dolist (k (list m2 a s2 s3)) (nd::dispatch-fraud k p))
          (check "so neither holds grounds on L1" (notany (lambda (k) (gethash l1-id (nd::node-pending-removals k))) (list s2 s3)))
          (rw-drive (list m0 m2 a s2 s3) (lambda () (nd::record-latest (nd:find-record m2 l1-id) :quorum-removal)))
          (let* ((rm (nd::record-latest (nd:find-record m2 l1-id) :quorum-removal)) (ro (and rm (op:update-op rm))))
            (check "L1's operator is removed for fraud, by a key that holds D"
                   (and rm (eql (op:field ro :vacate-reason) 1)
                        (member (up:update-operator-id rm) (mapcar #'nd:node-pubkey (list m0 m2 a)) :test #'equalp) t))
            (when rm
              (check "S2 and S3 signed no record whose proof they cannot judge: the three that hold D are T"
                     (and (= (length (up:update-cosignatures rm)) 3) (notany (lambda (k) (rw-cosigned-by-p rm k)) (list s2 s3))))
              (check "they take the record the vault's keys signed: L1 is vacant on every replica"
                     (every (lambda (k) (let ((l (nd:record-ledger (nd:find-record k l1-id)))) (and (lg:ledger-vacant l) (null (lg:ledger-operator-key l)))))
                            (list m0 m2 a s2 s3)))
              (check "M1 is still a key of L0's vault until its operator's window has run" (null (nd::record-latest l0 :quorum-removal))))))))))

(report)
