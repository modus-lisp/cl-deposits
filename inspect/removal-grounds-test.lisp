;;;; inspect/removal-grounds-test.lisp — DEP-23 §5: the grounds for a removal that are not an
;;;; operator's fraud on its own ledger.  An operator silent for the inactivity period is removed
;;;; by its vault's keys (reason 2, its stake returned); the signers of an unauthorised vault spend
;;;; are removed wherever they sit, and vacated where they operate; and a key seated by a removal
;;;; answers for what it cosigns as one seated by a QuorumBegin does.

(load (merge-pathnames "removal-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(load (merge-pathnames "linked-world.lisp" (or *load-truename* *default-pathname-defaults*)))   ; LD-LAPSED-PROOF

(in-package #:cl-deposits.test)

(defun rg-removal (rec) (nd::record-latest rec :quorum-removal))

(with-gate ("removal grounds: an operator silent for the inactivity period is removed by its keys, and its stake returns")
  (with-removal-world ()
    (let* ((keys (list m0 m1 m2 s0 s1)) (last (lg:ledger-last-height (nd:record-ledger la)))
           (stake (lg:ledger-collateral-amount (nd:record-ledger la))))
      (check "the operator staked something" (plusp stake))
      (setf *height* (+ last lg:+inactivity-blocks+ -1))
      (dolist (k keys) (nd::note-inactive-operators k) (nd::drive-removals k))
      (check "a block short of the period nobody holds grounds"
             (and (notany (lambda (k) (gethash id (nd::node-pending-removals k))) keys) (null (rg-removal la))))
      ;; active just inside the period: its update's signed height restarts the count
      (let ((again (up:update-block-height (rw-open a la))))
        (check-equal "the operator records one block short of the period" again (+ last lg:+inactivity-blocks+ -1))
        (setf *height* (+ last lg:+inactivity-blocks+ 20))
        (dolist (k keys) (nd::watch-pass k))
        (check "past the first period nobody acts: the ledger was not silent for one"
               (and (notany (lambda (k) (gethash id (nd::node-pending-removals k))) keys) (null (rg-removal la))))
        (check-signals "a removal for inactivity recorded all the same is refused by the fold" error
          (nd:record-removal m0 (nd:find-record m0 id) :reason 2))
        (setf *height* (+ again lg:+inactivity-blocks+))
        ;; a single key cannot do it alone
        (dolist (k (list m1 m2 s0 s1)) (setf (getf (nd:node-adversary k) :refuse-cosign) t (getf (nd:node-adversary k) :ignore-fraud) t))
        (nd::watch-pass m0)
        (check "M0's watch holds the grounds" (getf (gethash id (nd::node-pending-removals m0)) :inactive))
        (rw-drive (list m0) (lambda () (rg-removal la)) :passes 6)
        (check "but one key's signature records nothing" (null (rg-removal la)))
        (dolist (k (list m1 m2 s0 s1)) (setf (getf (nd:node-adversary k) :refuse-cosign) nil (getf (nd:node-adversary k) :ignore-fraud) nil))
        (let ((before (lg:ledger-sequence (nd:record-ledger la))))
          (dolist (k keys) (nd::watch-pass k))
          (rw-drive keys (lambda () (rg-removal la)))
          (let* ((rm (rg-removal la)) (o (and rm (op:update-op rm))) (l (nd:record-ledger la)))
            (check "the keys record the removal" rm)
            (when rm
              (check-equal "one record, in turn" (lg:ledger-sequence l) (1+ before))
              (check-equal "reason 2, vacated at the height of the operator's last update"
                           (list (op:field o :vacate-reason) (op:field o :vacate-height)) (list 2 again))
              (check "by a key of the vault, over the vault's threshold"
                     (and (member (up:update-operator-id rm) (mapcar #'nd:node-pubkey keys) :test #'equalp)
                          (>= (count-if (lambda (k) (rw-cosigned-by-p rm k)) keys) 3)))
              (check "it removes no key and carries no proof: absence is attested" (and (null (op:field o :removed-keys)) (null (op:field o :removal-proofs))))
              (check "the ledger is vacant" (and (lg:ledger-vacant l) (null (lg:ledger-operator-key l))))
              (check-equal "the stake leaves the books: it returns to the operator, and nobody is paid from it" (lg:ledger-collateral-amount l) 0)
              (check "the move is signed, and pays the operator's own key"
                     (let* ((e (some (lambda (k) (gethash (op:field o :new-outpoint-txid) (nd::node-inflight-rotations k))) keys))
                            (tx (and e (first (getf e :rungs)) (btx:parse-tx (cl-consensus.wire:make-reader (first (getf e :rungs)))))))
                       (and tx (find (cl-deposits.onevault:pay-to-key-spk (nd:node-pubkey a)) (btx:tx-outputs tx)
                                     :key #'btx:txout-script :test #'equalp)
                            t)))
              (dolist (k keys) (nd::watch-pass k))
              (check-equal "and the watch records nothing more" (lg:ledger-sequence (nd:record-ledger la)) (1+ before)))))))))

;;; DEP-23 §10: an inactivity read is a whole read.  A relay that does not finish its answer says so (the second
;;; value of BUS-FETCH); *RG-CUT* makes every read of updates such a one.
(defvar *rg-cut* nil)
(defmethod bus:bus-fetch :around ((b bus:mock-bus) filter)
  (if (and *rg-cut* (member w:+kind-update+ (cl-nostr.filter::filter-kinds filter)))
      (values (call-next-method) :cut)
      (call-next-method)))

(with-gate ("removal grounds: a key whose replica is behind attests no absence")
  (with-removal-world ()
    (let ((last (lg:ledger-last-height (nd:record-ledger la))) (r2 (nd:find-record m2 id)))
      ;; M2 misses the operator's next update, which the relays hold
      (setf (getf (nd:node-adversary m2) :lag-replica) id)
      (incf *height* 50)
      (rw-open a la)
      (check "M2's replica is one update behind" (< (lg:ledger-sequence (nd:record-ledger r2)) (lg:ledger-sequence (nd:record-ledger la))))
      (setf *height* (+ last lg:+inactivity-blocks+ 3))
      (check "by its replica the operator has been silent for the period" (nd::inactive-operator-p m2 r2 *height*))
      (check-equal "the relays hold an update past its tip" (nd::absence-currency m2 r2) :behind)
      (nd::watch-pass m2)
      (rw-drive (list m2) (lambda () (rg-removal la)) :passes 6)
      (check "it records no removal" (and (null (rg-removal la)) (null (rg-removal r2))))
      (check-signals "and signs none: it does not attest the operator absent" error
        (nd::check-removal-absence m2 r2 (list :type :quorum-removal :vacate-reason 2)))
      (check "a removal for another reason is not this check's business"
             (nd::check-removal-absence m2 r2 (list :type :quorum-removal :vacate-reason 1)))
      (check-equal "a key whose replica is whole reads it current" (nd::absence-currency m0 (nd:find-record m0 id)) :current)
      (let ((*rg-cut* t))
        (check-equal "a read the relays did not finish is no answer, though it held our tip"
                     (nd::absence-currency m0 (nd:find-record m0 id)) :unknown)
        (check-signals "and no key attests an absence on it" error
          (nd::check-removal-absence m0 (nd:find-record m0 id) (list :type :quorum-removal :vacate-reason 2))))
      (check-equal "read whole again, it is current" (nd::absence-currency m0 (nd:find-record m0 id)) :current))))

(with-gate ("removal grounds: the signers of an unauthorised vault spend are vacated where they operate and removed where they sit")
  (with-removal-world (:own-standbys t)
    (let* ((r0 (nd:find-record m0 id)) (qb (up:update-seq (nd::latest-vault-record r0)))
           (thieves (list m1 s0 s1)))
      (multiple-value-bind (reserves rungs vvout) (fr:spent-vault (nd::spent-vault-updates r0) qb)
        (let* ((amount 39000) (prevouts (vector (cons amount (rs:reserves-spk reserves))))
               (ring (mapcar (lambda (k) (let ((p (w:even-y-privkey (nd::node-priv k)))) (cons (up:x-only (nd:node-pubkey k)) p))) thieves))
               (tx (let ((tx (rot:build-spend :prev-txid (first rungs) :prev-vout vvout :reserves-amount amount
                                              :destination-spk (u:octets 0 20 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20) :fee-rate 1)))
                     (rot:attach-witness tx 0 reserves (rot:sign-vault tx 0 prevouts reserves ring))))
               (spend (list :tx (u:bytes->hex (btx:serialize-tx tx)) :prevouts prevouts :block-hash (funcall bh *height*) :height *height*)))
          ;; every judge reads the spend from its own chain, in the block the proof names (DEP-06 §The spend)
          (let ((at *height*) (block (funcall bh *height*)) (txid (btx:tx-txid tx)))
            (dolist (k (list a m0 m1 m2 s0 s1 s2 s3))
              (setf (nd::node-output-in-block k)
                    (lambda (id vout b) (declare (ignore vout))
                      (cond ((not (equalp b block)) (values :no-block *height*))
                            ((equalp id txid) (values :paid at (u:octets) 0))
                            (t :absent))))))
          (check-equal "three of D's keys sign a spend of its vault that carries no anchor"
                       (length (fr:vault-spend-signers tx prevouts reserves rungs vvout)) 3)
          (check "M0's vault watch takes it for a theft" (nd::note-vault-spend m0 r0 spend))
          (nd::publish-owed-vault-spends m0)
          (let* ((ps (rw-published bus :unauthorized-vault-spend))
                 (p (find l1-id ps :key (lambda (p) (getf p :ledger-id)) :test #'string=)))
            (check "it publishes the proof against M1 on the ledger M1 operates"
                   (and p (string= (getf p :accused) (nd:node-pubkey-hex m1))))
            (when p
              (check "the proof verifies on another node" (nd::verify-received-proof m2 p))
              (check "L0's keys hold grounds against the key M1 holds there"
                     (every (lambda (k) (gethash l0-id (nd::node-pending-removals k))) (list m2 a)))
              (check "nobody holds grounds on D: its vault is gone, and no move can be built from it"
                     (notany (lambda (k) (gethash id (nd::node-pending-removals k))) (list a m0 m2 s2 s3)))
              (rw-drive (list m0 m2 a s2 s3) (lambda () (rg-removal l1)))
              (let* ((rm (rg-removal l1)) (o (and rm (op:update-op rm))) (l (nd:record-ledger l1)))
                (check "L1's keys record its removal" rm)
                (when rm
                  (check-equal "the operator is vacated for fraud" (op:field o :vacate-reason) 1)
                  (check "the removal carries the spend proof" (search "UnauthorizedVaultSpend" (op:field o :removal-proofs)))
                  (check "L1 is vacant" (and (lg:ledger-vacant l) (null (lg:ledger-operator-key l))))
                  (check "recorded by a key of L1's vault" (member (up:update-operator-id rm) (mapcar #'nd:node-pubkey (list m0 m2 a s2 s3)) :test #'equalp))))
              (check "L0's operator is given its window to rotate M1 out first" (null (rg-removal l0)))
              (incf *height* 144)
              (rw-drive (list m2 a s2 s3) (lambda () (rg-removal l0)))
              (let* ((rm (rg-removal l0)) (o (and rm (op:update-op rm))) (l (nd:record-ledger l0)))
                (check "M1 is removed from L0's vault" (and rm (equalp (op:field o :removed-keys) (list (nd:node-pubkey m1)))))
                (when rm
                  (check "a key removal: L0's operator stays" (and (null (op:field o :vacate-reason)) (equalp (lg:ledger-operator-key l) (nd:node-pubkey m0))))
                  (check "it carries the spend proof" (search "UnauthorizedVaultSpend" (op:field o :removal-proofs)))
                  ;; ---- a key the removal seats answers for what it cosigns (DEP-19 §5)
                  (let* ((tip (nd:tip l0)) (g (up:update-seq rm)) (old (up:update-seq (nd::record-latest l0 :quorum-begin)))
                         ;; the removal promoted one standby; the other is a standby still
                         (sb (find-if (lambda (k) (member (nd:node-pubkey k) (op:field o :quorum-standbys) :test #'equalp)) (list s2 s3)))
                         (fault (rw-signed m0 l0-id (1+ (up:update-seq tip)) (up:chain-hash tip) *height* (rw-close "0bad") (list m2 m1 sb)))
                         ;; a QuorumBegin that seats a key the vault does not have (M1 again) needs T + 1 = 4
                         ;; of its four keys (§4)
                         (record (rw-signed m0 l0-id (1+ (up:update-seq tip)) (up:chain-hash tip) *height*
                                            (op:update-op (nd::record-latest l0 :quorum-begin)) (list m2 a s2 s3)))
                         (draft (rw-signed m0 l0-id (1+ (up:update-seq tip)) (up:chain-hash tip) *height*
                                           (op:update-op (nd::record-latest l0 :quorum-begin)) (list m2 sb a)))
                         (target (lambda (k) (hx (nd::node-member-ledger-hex k))))
                         (judge (lambda (k u gov) (nd::verify-received-proof a (fr:make-non-conforming-cosignature-proof (nd:node-pubkey k) (funcall target k) u gov)))))
                    (check "M2 cosigned a non-conforming update under the removal's vault: proven" (funcall judge m2 fault g))
                    (multiple-value-bind (ok why) (funcall judge m1 fault g)
                      (check "M1, which the removal left out, is not a key under it" (and (not ok) (search "does not name the accused" why) t) why))
                    (check "under the QuorumBegin before it M1 was" (funcall judge m1 fault old))
                    (multiple-value-bind (ok why) (funcall judge sb fault g)
                      (check "a standby signs no ordinary update: its cosignature there is no key's" (and (not ok) (search "does not name the accused" why) t) why))
                    (check "a standby that cosigns a non-conforming record is proven" (funcall judge sb record g))
                    (multiple-value-bind (ok why) (funcall judge sb draft g)
                      (check "the same record with three of its four signatures is a draft: it proves nothing against who signed it"
                             (and (not ok) (search "draft" why) t) why))
                    (multiple-value-bind (ok why) (funcall judge m2 fault (1+ g))
                      (check "the governing sequence must hold a record" (and (not ok) (search "no governing QuorumBegin or QuorumRemoval" why) t) why))))))
            (check "D has no removal: nothing can be built from a vault that is gone" (null (rg-removal la)))))))))

(defvar *rg-answered* nil "The made-up spend of the gate below has an answer on the relays.")
(defvar *rg-judged* '() "How each verdict on it was asked for: :STANDING or :AS-RECEIVED, newest first.")

(with-gate ("removal grounds: a removal signed on a lapsed proof after the window stands, whatever is published afterwards")
  ;; The spend, its challenge and its blocks are made up: the proof's own verifier is replaced by one that
  ;; says what a judge of a true lapsed proof would, proven until an answer is published and rebutted after,
  ;; unless it is asked as a final removal's verifier asks (:STANDING).  Everything around it is the node's.
  (with-removal-world ()
    (sb-int:encapsulate 'fr:verify-unauthorized-vault-spend 'rg-given
                        (lambda (f proof history hob &key answered-fn answers-readable output-in-block standing)
                          (declare (ignore f proof history hob answered-fn answers-readable output-in-block))
                          (push (if standing :standing :as-received) *rg-judged*)
                          (if (and *rg-answered* (not standing)) (values nil "the spend is answered") (values t nil))))
    (unwind-protect
         (let* ((*rg-answered* nil)
                (x (ld-lapsed-proof a id l1-id (up:update-seq (nd::record-latest l1 :quorum-begin)) m0 "0a"))
                (keys (list m0 m1 m2 s0)) (w (nd::lapsed-spend-window m0 x)) (start *height*))
           ;; S1 will hear of the removal only after the answer
           (setf (getf (nd:node-adversary s1) :lag-replica) id)
           (dolist (k keys) (nd::handle-vault-spend-fraud k x))
           (check "shown the proof, no key holds grounds yet: each has its own window to wait"
                  (notany (lambda (k) (gethash id (nd::node-pending-removals k))) keys))
           (setf *height* (+ start w -1))
           (dolist (k keys) (nd::drive-accusations k))
           (rw-drive keys (lambda () (rg-removal la)) :passes 2 :step 0)
           (check "a block before its window ends no key has signed a removal" (null (rg-removal la)))
           (setf *height* (+ start w))
           (dolist (k keys) (nd::drive-accusations k))
           (rw-drive keys (lambda () (rg-removal la)))
           (let* ((rm (rg-removal la)) (o (and rm (op:update-op rm))))
             (check "once their windows have ended the keys record the operator's removal" rm)
             (when rm
               (check "it carries the lapsed proof" (search "challenge_update" (op:field o :removal-proofs)))
               (check "and the signatures of three keys of the vault"
                      (not (fr:record-draft-p (nd:record-ledger (nd::pre-update-view (nd:find-record m0 id) (up:update-seq rm))) rm)))
               (check "S1 has not seen it" (null (rg-removal (nd:find-record s1 id))))
               ;; ---- an answer is published afterwards
               (setf *rg-answered* t *rg-judged* '())
               (check-signals "a key asked now to sign such a record refuses: the proof is rebutted" nd:node-error
                 (nd::check-removal-proofs m2 (nd:find-record m2 id) o))
               (check-equal "that verdict was asked for as a received proof's is" (first *rg-judged*) :as-received)
               (setf (getf (nd:node-adversary s1) :lag-replica) nil *rg-judged* '())
               (let ((r1 (nd:find-record s1 id)))
                 ;; as a published record reaches a replica (HANDLE-UPDATE)
                 (let ((why (handler-case (progn (nd::take-vault-record s1 r1 rm) nil) (error (c) (princ-to-string c)))))
                   (check "a replica that meets the removal after the answer takes it: the removal stands"
                          (let ((got (rg-removal r1))) (and (null why) got (equalp (up:chain-hash got) (up:chain-hash rm))))
                          why))
                 (check "the ledger is vacant on it" (lg:ledger-vacant (nd:record-ledger r1)))
                 (check "it judged the proof as a final removal's" (member :standing *rg-judged*)))
               (dolist (k keys) (nd::drive-accusations k) (nd::watch-pass k))
               (check "the keys that signed keep it"
                      (every (lambda (k) (let ((got (rg-removal (nd:find-record k id)))) (and got (equalp (up:chain-hash got) (up:chain-hash rm))))) keys))
               ;; ---- and nobody is provable for having signed it
               (let ((before (reverse (nd:record-history (nd::pre-update-view (nd:find-record m0 id) (up:update-seq rm)))))
                     (qb (up:update-seq (nd::record-latest la :quorum-begin))))
                 (check "the removal is no fault of its recorder"
                        (not (fr:verify-non-conforming-update
                              (fr:make-non-conforming-update-proof (up:update-operator-id rm) (hx id) rm) before)))
                 (check "nor of a key that cosigned it"
                        (notany (lambda (c) (fr:verify-non-conforming-cosignature
                                             (fr:make-non-conforming-cosignature-proof (up:cosig-pubkey c) (u:sha256 (up:cosig-pubkey c)) rm qb) before))
                                (up:update-cosignatures rm)))
                 (check "no proof was published against a key of the vault"
                        (notany (lambda (type) (rw-published bus type)) '(:non-conforming-update :non-conforming-cosignature :dispute-dereliction)))))))
      (sb-int:unencapsulate 'fr:verify-unauthorized-vault-spend 'rg-given))))

(report)
