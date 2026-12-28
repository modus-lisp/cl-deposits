;;;; inspect/linked-dereliction-test.lisp — DEP-06 DisputeDereliction (DEP-23 §5, §10): a key is
;;;; derelict only once its own signatures reach the proof, whatever heights anyone wrote.
;;;;
;;;; The world: an operator A with ledger D, its vault M0 M1 M2 (members) and S0 S1 (standbys).
;;;; The members seat one another: each of L0 L1 L2 (M0's, M1's, M2's own ledger) has the other
;;;; two and A for members, S0 S1 for standbys.  A signs one slot of D twice.  M0, handed the
;;;; proof, discloses it on L0.  S0, S1 (and M1, when it is the derelict) drop every proof and
;;;; sign no removal, so D goes on.

(load (merge-pathnames "linked-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(in-package #:cl-deposits.test)

(with-gate ("linked dereliction: every key's own ledger is a one-vault ledger whose vault seats its co-keys")
  (with-ld-world ()
    (check "D, L0, L1 and L2 are one-vault ledgers" (every (lambda (r) (lg:one-vault-p (nd:record-ledger r))) (list la l0 l1 l2)))
    (let ((o (op:update-op (nd::record-latest la :quorum-begin))))
      (check-equal "D's QuorumBegin lists a ledger for each member and then each standby (DEP-23 §2)"
                   (op:field o :quorum-member-ledger-ids)
                   (mapcar #'nd::node-member-ledger-hex (list m0 m1 m2 s0 s1)))
      (check-equal "a standby's seat names its ledger" (nd::vault-seat-ledger (nd::record-latest la :quorum-begin) (nd:node-pubkey s1))
                   (nd::node-member-ledger-hex s1)))
    (check "a cosignature cites the ledger its key declared to that quorum"
           (equalp (nd::member-ledger-hash m1 (nd:find-record m1 id)) (up:content-hash (nd:tip l1))))
    (let ((fake (ld-signed m1 l1-id (1+ (up:update-seq (nd:tip l1))) (up:chain-hash (nd:tip l1)) *height* (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx "0f")) 0 16)))))
      (check "a cosignature that cites what the operator cannot find is not taken"
             (not (nd::cosignature-resolves-p a la (up:make-cosignature :pubkey (nd:node-pubkey m1) :signature (make-array 64 :element-type '(unsigned-byte 8))
                                                                         :member-ledger-hash (up:content-hash fake))
                                              (lg:ledger-quorum-members (nd:record-ledger la))))))
    (check "one that cites the member's tip is" (nd::cosignature-resolves-p a la (up:make-cosignature :pubkey (nd:node-pubkey m1) :signature (make-array 64 :element-type '(unsigned-byte 8))
                                                                                                    :member-ledger-hash (up:content-hash (nd:tip l1)))
                                                                         (lg:ledger-quorum-members (nd:record-ledger la))))))

(with-gate ("linked dereliction: a key that holds a proof records its DisputeEnter on its own ledger; who takes its cosignature has seen it")
  (with-ld-world ()
    (nd::handle-operator-fraud a proof)
    (check "the accused operator records nothing" (null (nd::record-updates-of la :dispute-enter)))
    (nd::handle-operator-fraud m0 proof)
    (let ((e (first (ld-enters m0 l0))))
      (check "M0's own ledger holds its DisputeEnter" (and e t))
      (check "it carries the proof (TLV 345) and its hash (TLV 344)"
             (and e (equalp (op:field (op:update-op e) :fraud-proof-hash) h) (equalp (fr:proof-hash (fr:disclosed-proof e)) h)))
      (check-equal "and names the proof's type" (and e (op:field (op:update-op e) :reason)) "equivocation")
      (check "cosigned as any update of that ledger: a majority of its members" (and e (>= (length (up:update-cosignatures e)) 2)))
      (check "L0 is not forked, and D is not" (and (not (nd::record-fork-p l0)) (null (nd::record-fork-base (nd:find-record m0 id))))))
    (nd::handle-operator-fraud m0 proof) (nd::drive-disclosures m0) (nd::watch-pass m0)
    (check-equal "once per proof" (length (ld-enters m0 l0)) 1)
    (check "M2 has been told nothing" (and (null (ld-enters m2 l2)) (not (disputing-p m2 id))))
    ;; M2's next update takes M0's cosignature, which cites L0 past the DisputeEnter
    (incf *height*)
    (let ((link (ld-without (a) (ld-open m2 l2))))
      (check "M2's update carries M0's cosignature" (ld-cosigned-by-p link m0))
      (check "it cites M0's ledger at or past the DisputeEnter"
             (fr:member-link-in link (nd:node-pubkey m0) (fr:content-hashes (nd::updates-from l0 (up:update-seq (first (ld-enters m0 l0))))))))
    (let ((e (first (ld-enters m2 l2))))
      (check "M2, shown the proof only by the cosignature, records its own DisputeEnter" (and e (equalp (fr:proof-hash (fr:disclosed-proof e)) h)))
      (check "and holds grounds against the operator" (disputing-p m2 id)))
    (incf *height*)
    (check-signals "D is extended no more: two of its three members hold the proof" nd:node-error (ld-open a la))
    (incf *height* 400) (ld-open m2 l2) (ld-open m1 l1)
    (dolist (k (list m0 m2)) (nd::drive-disclosures k))
    (check-equal "nobody is reported" (length (ld-derelictions bus)) 0)))

(with-gate ("linked dereliction: a disclosure never linked to a key convicts nobody")
  (with-ld-world ()
    (nd::handle-operator-fraud m0 proof)
    (check "M0 disclosed" (= (length (ld-enters m0 l0)) 1))
    ;; M0 cosigns nothing of L1 from here on: M1's signatures never reach the disclosure
    (incf *height*)
    (let ((u (ld-without (m0) (ld-open m1 l1))))
      (check "M1's update stands without M0" (not (ld-cosigned-by-p u m0)))
      (incf *height*)
      (let ((vis (ld-open a la)))
        (check "M1 cosigns D again" (ld-cosigned-by-p vis m1))
        (incf *height* 200)
        (let ((active (ld-without (m0) (ld-open m1 l1))))
          (nd::drive-disclosures m0) (nd::watch-pass m0)
          (check-equal "M0's watch reports nobody" (length (ld-derelictions bus)) 0)
          ;; and a proof built by hand from those updates is refused: nothing of M1's cites the disclosure
          (let ((p (fr:make-dispute-dereliction-proof (nd:node-pubkey m1) (hx l1-id) (hx l1-id) proof (first (ld-enters m0 l0)) '()
                                                      u (nd::record-latest la :quorum-begin) vis active))
                (r1 (nd:find-record m0 l1-id)) (rd (nd:find-record m0 id)))
            (multiple-value-bind (ok why) (fr:verify-dispute-dereliction p (nd:record-history r1) :declared-updates (nd:record-history r1)
                                                                           :defrauded-updates (nd::defrauded-updates m0 rd))
              (check "the verifier refuses it at the link (check 4)" (and (not ok) (search "link_sequence" why)) why))
            (check "and a node that receives it does nothing" (progn (nd::dispatch-fraud m2 p) (not (disputing-p m2 l1-id))))))))))

(with-gate ("linked dereliction: a key that signed over the disclosure, cosigned the operator again and did nothing is convicted")
  (multiple-value-bind (p proof disc link vis inside active theirs all bus nodes recs) (ld-convicts nil)
    (declare (ignorable bus))
    (destructuring-bind (a m0 m1 m2 s0 s1) nodes
      (destructuring-bind (la l0 l1 l2) recs
        (declare (ignorable l0 l2))
        (let* ((id (nd:record-id-hex la)) (l1-id (nd:record-id-hex l1)) (h (fr:proof-hash proof)))
          ;; ---- the JSON form
          (let* ((text (w:json (fr:proof->json p))) (j (w:parse-json text)) (ev (gethash "DisputeDereliction" (w:jget j "evidence")))
                 (back (fr:json->proof j)))
            (check "JSON carries record_path as an array of hex" (and (vectorp (w:jget ev "record_path")) (not (stringp (w:jget ev "record_path")))
                                                                      (every #'stringp (w:jget ev "record_path"))))
            (check-equal "and link_sequence" (w:jget ev "link_sequence") (up:update-seq link))
            (check "the proof's hash survives JSON" (equalp (fr:proof-hash back) (fr:proof-hash p)))
            (check "and commits to the link and the path"
                   (and (not (equalp (fr:proof-hash p) (fr:proof-hash (let ((q (copy-tree p))) (setf (getf (getf q :evidence) :link-sequence) 0) q))))
                        (not (equalp (fr:proof-hash p) (fr:proof-hash (let ((q (copy-tree p))) (setf (getf (getf q :evidence) :record-path) '()) q)))))))
          ;; ---- the verifier's seven checks, each against its counterexample
          (labels ((judge (p &key (declared theirs) (defrauded all) (history theirs))
                     (fr:verify-dispute-dereliction p history :declared-updates declared :defrauded-updates defrauded))
                   (with (&rest kvs) (let ((q (copy-tree p))) (loop for (k v) on kvs by #'cddr do (setf (getf (getf q :evidence) k) v)) q))
                   (hex (u) (u:bytes->hex (up:encode-update u)))
                   (rejects (name why-part p &rest args)
                     (multiple-value-bind (ok why) (apply #'judge p args)
                       (check (format nil "~a: rejected" name) (and (not ok) (search why-part why) t) (format nil "~a / ~a" ok why))))
                   (enter-by (node rec-id seq prev height &optional (carried proof) (cited h))
                     (ld-signed node rec-id seq prev height
                                (list :type :dispute-enter :last-valid-sequence 0 :reason "equivocation" :fraud-proof-hash cited
                                      :fraud-proof (w:json (fr:broadcast->json carried))))))
            (check "it verifies on M0's copies" (judge p))
            (check "and on M2's" (let ((r1 (nd:find-record m2 l1-id)) (rd (nd:find-record m2 id)))
                                   (fr:verify-dispute-dereliction p (nd:record-history r1) :declared-updates (nd:record-history r1) :defrauded-updates (nd::defrauded-updates m2 rd))))
            ;; 1
            (rejects "1: an original that is itself a DisputeDereliction" "itself a DisputeDereliction"
                     (with :original-proof p :original-fraud-hash (u:bytes->hex (fr:proof-hash p))))
            (rejects "1: by a verifier that holds nothing of D" "hold none" p :defrauded '())
            (rejects "1: by a verifier whose copy of D stops short of the visibility update" "not in our copy" p
                     :defrauded (remove-if (lambda (u) (>= (up:update-seq u) (up:update-seq vis))) all))
            (let* ((tip (find (1- (fr::e proof :sequence)) all :key #'up:update-seq))
                   (mkx (lambda (tag) (ld-signed a id (1+ (up:update-seq tip)) (u:sha256 (hx "0bad")) (up:update-block-height tip)
                                                 (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16)))))
                   (unbound (fr:make-equivocation-proof (nd:node-pubkey a) (hx id) (funcall mkx "01") (funcall mkx "02"))))
              (rejects "1: an original that does not verify against D" "does not verify"
                       (with :original-proof unbound :original-fraud-hash (u:bytes->hex (fr:proof-hash unbound)))))
            (rejects "1: an original_fraud_hash that is not the carried proof's" "original_fraud_hash" (with :original-fraud-hash (u:bytes->hex (u:sha256 (hx "00")))))
            ;; 2
            (rejects "2: a disclosure that is no DisputeEnter" "not a signed DisputeEnter" (with :disclosure-update (hex link)))
            (let ((other (let ((q (copy-tree proof))) (setf (getf (getf q :evidence) :update-b-hex) (getf (getf q :evidence) :update-a-hex)) q)))
              (rejects "2: a DisputeEnter that cites the hash and carries another proof" "does not carry"
                       (with :disclosure-update (hex (enter-by m0 (nd:record-id-hex l0) (up:update-seq disc) (up:update-prev-hash disc) (up:update-block-height disc) other h)))))
            (rejects "2: a disclosure the accused recorded" "accused recorded"
                     (with :disclosure-update (hex (enter-by m1 l1-id (up:update-seq disc) (up:update-prev-hash disc) (up:update-block-height disc)))))
            ;; 3
            (rejects "3: a record that is not D's" "not the record of D" (with :quorum-begin-update (hex (nd::record-latest l1 :quorum-begin))))
            (rejects "3: a discloser the vault does not seat" "discloser holds no seat"
                     (with :disclosure-update (hex (enter-by a id (up:update-seq disc) (up:update-prev-hash disc) (up:update-block-height disc)))))
            (rejects "3: another ledger than the one the record lists for the accused" "not the ledger that record lists"
                     (with :member-ledger-id (nd::node-member-ledger-hex m2)))
            (rejects "3: a key the vault does not seat" "accused holds no seat"
                     (let ((q (copy-tree p))) (setf (getf q :accused) (nd:node-pubkey-hex a) (getf (getf q :evidence) :member-pubkey) (nd:node-pubkey-hex a)) q))
            ;; 4
            (rejects "4: a record path that does not chain from the disclosure" "does not chain" (with :record-path (list (hex vis))))
            (rejects "4: a path that stops short of what the cosignature cites" "cites the record path" (with :record-path '()))
            (rejects "4: a link the discloser's cosignature is not on" "cites the record path" (with :link-sequence (1- (up:update-seq link))))
            (rejects "4: by a verifier whose copy of the declared ledger lacks the updates" "in our copy" p
                     :declared (remove-if (lambda (u) (>= (up:update-seq u) (up:update-seq link))) theirs))
            ;; 5
            (let ((early (find-if (lambda (u) (and (< (up:update-seq u) (up:update-seq vis)) (> (up:update-seq u) (1- (fr::e proof :sequence))))) all)))
              (rejects "5: a visibility update the accused cosigned before the link" "at or past link_sequence" (with :visibility-update (hex early))))
            ;; a record a vault key writes on D (its removal) is signed by keys that hold the proof and
            ;; have entered: it opens no window
            (let ((x (up:make-signed-update :operator-id (nd:node-pubkey m0) :ledger-id (hx id) :seq (up:update-seq vis) :prev-hash (up:update-prev-hash vis)
                                            :block-height (up:update-block-height vis) :message (up:update-message vis))))
              (push (up:sign-cosignature x (nd::node-priv m1) (nd:node-pubkey m1) (up:content-hash link)) (up:update-cosignatures x))
              (up:sign-operator x (nd::node-priv m0))
              (rejects "5: an update of D that its accused operator did not sign" "not an update of the operator" (with :visibility-update (hex x))
                       :defrauded (cons x (remove-if (lambda (u) (>= (up:update-seq u) (up:update-seq vis))) all))))
            ;; 6
            (rejects "6: activity inside the window" "its window is 144" (with :member-active-sequence (up:update-seq inside)))
            (rejects "6: activity that is not the accused's" "signed by the accused" (with :member-active-sequence (+ 1000 (up:update-seq active))))
            ;; 7: its answer, on its declared ledger, after it cosigned and before the activity
            (let* ((answer (enter-by m1 l1-id (up:update-seq inside) (up:update-prev-hash inside) (up:update-block-height inside)))
                   (on (ld-signed m1 l1-id (up:update-seq active) (up:chain-hash answer) (up:update-block-height active) (op:update-op active)))
                   (upto-link (remove-if (lambda (u) (> (up:update-seq u) (up:update-seq link))) theirs)))
              (rejects "7: a DisputeEnter the accused recorded within its window" "recorded a DisputeEnter" p :declared (list* on answer upto-link))
              (check "an answer signed beside its chain is none" (judge p :declared (cons answer theirs)))
              ;; dated back: recorded after the activity, at a height inside the window
              (let ((back (enter-by m1 l1-id (1+ (up:update-seq active)) (up:chain-hash active) (+ 5 (up:update-block-height vis)))))
                (check "a DisputeEnter recorded after the activity and dated back acquits nobody" (judge p :declared (cons back theirs)))))
            (check "a DisputeEnter of the accused on a fork of D, recorded nowhere it declared, is no answer"
                   (judge p :defrauded (cons (enter-by m1 id (up:update-seq vis) (up:update-prev-hash vis) (up:update-block-height vis)) all))))
          ;; ---- what the keys do with it
          (check "M0 recorded the dereliction proof on its own ledger too" (find (fr:proof-hash p) (ld-enters m0 l0) :key (lambda (u) (op:field (op:update-op u) :fraud-proof-hash)) :test #'equalp))
          (dolist (k (list m2 a)) (nd::dispatch-fraud k p))
          (loop repeat 8 until (lg:ledger-vacant (nd:record-ledger l1))
                do (incf *height* 3) (dolist (k (list m0 m2 a)) (nd::drive-removals k)))
          (let ((rm (nd::record-latest l1 :quorum-removal)))
            (check "M1's seat on its own ledger is vacated for fraud, by that ledger's vault keys"
                   (and rm (eql (op:field (op:update-op rm) :vacate-reason) 1) (lg:ledger-vacant (nd:record-ledger l1))))
            (check "the removal carries the dereliction proof" (and rm (search "DisputeDereliction" (op:field (op:update-op rm) :removal-proofs))))
            (check "recorded by one of the keys that do not hold removals"
                   (and rm (member (up:update-operator-id rm) (mapcar #'nd:node-pubkey (list m0 m2 a)) :test #'equalp) t)))
          (check "M1's own node did nothing with the proof against it" (progn (nd::dispatch-fraud m1 p) (zerop (hash-table-count (nd::node-pending-removals m1)))))
          ;; D: once its standbys stop holding removals, the operator goes for its fraud and M1 with it
          (dolist (k (list s0 s1)) (setf (nd:node-adversary k) '()) (nd::dispatch-fraud k p) (nd::handle-operator-fraud k proof))
          (loop repeat 8 until (lg:ledger-vacant (nd:record-ledger la))
                do (incf *height* 3) (dolist (k (list m0 m2 s0 s1)) (nd::drive-removals k)))
          (let ((rm (nd::record-latest la :quorum-removal)))
            (check "D's operator is removed for its fraud" (and rm (eql (op:field (op:update-op rm) :vacate-reason) 1)))
            (check "and M1, convicted, is removed from D's vault with it"
                   (and rm (member (nd:node-pubkey m1) (op:field (op:update-op rm) :removed-keys) :test #'equalp) t))
            (check "the keys left are listed with their ledgers (DEP-23 §5)"
                   (and rm (equal (op:field (op:update-op rm) :quorum-member-ledger-ids)
                                  (mapcar (lambda (k) (nd::vault-seat-ledger (nd::record-latest la :quorum-begin) k))
                                          (append (op:field (op:update-op rm) :quorum-members) (op:field (op:update-op rm) :quorum-standbys))))))))))))

(with-gate ("linked dereliction: on a lapsed proof the window opens when the key's own challenge window ends (DEP-23 §10)")
  (multiple-value-bind (x y w vis challenge a1 a2 a3 reported theirs all bus nodes recs enters) (ld-lapsed-road)
    (declare (ignorable bus))
    (destructuring-bind (a m0 m1 m2 s0 s1) nodes
      (declare (ignorable a m0 m2 s0 s1))
      (destructuring-bind (la l0 l1 l2) recs
        (declare (ignorable la l0 l2))
        (let* ((v (up:update-block-height vis)) (c (up:update-block-height challenge)))
          (check-equal "the spent ledger's window, as M0 reads it: the default" w 72)
          (check-equal "M1 challenged X itself 100 blocks after it cosigned the operator again" (- c v) 100)
          (check "its challenge is on its own ledger, and names X's spend, not Y's"
                 (and (equalp (up:encode-update (fr:own-challenge-of x theirs (nd:node-pubkey m1))) (up:encode-update challenge))
                      (null (fr:own-challenge-of y theirs (nd:node-pubkey m1)))))
          (check-equal "M1 entered neither proof" (length (ld-enters m1 l1)) 0)
          (check-equal "the heights it signed at: V + 144, own end + 143, own end + 144"
                       (mapcar #'up:update-block-height (list a1 a2 a3)) (list (+ v 144) (+ c w 143) (+ c w 144)))
          ;; ---- M0's watch
          (destructuring-bind (after-a1 after-a2 after-a3) reported
            (check-equal "at V + 144 nobody is reported: until its own challenge's window ended M1 could enter the proof nowhere" (length after-a1) 0)
            (check-equal "143 blocks after that window ended, still nobody" (length after-a2) 0)
            (check-equal "144 blocks after, M1 is reported, on the update it signed then"
                         (mapcar (lambda (p) (list (getf p :accused) (fr::e p :member-active-sequence) (fr::e p :original-fraud-hash))) after-a3)
                         (list (list (nd:node-pubkey-hex m1) (up:update-seq a3) (u:bytes->hex (fr:proof-hash x)))))
            ;; ---- the verifier, on the proof M0 published and on what could be made of it
            (let ((px (first after-a3)))
              (when px
                (labels ((judge (p &key (window (constantly w)))
                           (fr:verify-dispute-dereliction p theirs :declared-updates theirs :defrauded-updates all
                                                                   :verify-original (constantly t) :spend-window window))
                         (at (p u) (let ((q (copy-tree p))) (setf (getf (getf q :evidence) :member-active-sequence) (up:update-seq u)) q))
                         (verdict (p &rest args) (multiple-value-bind (ok why unknown) (apply #'judge p args) (list (and ok t) (and unknown t) why))))
                  (let ((py (ld-on-other px y (second enters))))
                    (check "the proof on X verifies" (judge px))
                    (check-equal "X with the update signed at V + 144: inside the window, which opened at the end of its own challenge's"
                                 (subseq (verdict (at px a1)) 0 2) '(nil nil))
                    (check "the verifier says which window" (search "own challenge window" (third (verdict (at px a1)))) (third (verdict (at px a1))))
                    (check-equal "X with the update signed 143 blocks after that end" (subseq (verdict (at px a2)) 0 2) '(nil nil))
                    (check "Y, a spend it never challenged, with the update signed at V + 144: that window opened at visibility"
                           (judge (at py a1)) (third (verdict (at py a1))))
                    (check-equal "a verifier that cannot tell the spent ledger's window has no verdict on X"
                                 (subseq (verdict px :window (constantly nil)) 0 2) '(nil t))
                    (check "and needs none for Y" (judge (at py a1) :window (constantly nil)))))))))))))

(with-gate ("linked dereliction: a lapsed proof the key never challenged itself opens its window at visibility")
  (multiple-value-bind (x y w vis challenge a1 a2 a3 reported) (ld-lapsed-road :challenge nil)
    (declare (ignore y w challenge a2 a3))
    (check-equal "M1 is reported at V + 144, on the update it signed then"
                 (mapcar (lambda (p) (list (fr::e p :member-active-sequence) (fr::e p :original-fraud-hash))) (first reported))
                 (list (list (up:update-seq a1) (u:bytes->hex (fr:proof-hash x)))))
    (check-equal "which is 144 blocks past visibility" (- (up:update-block-height a1) (up:update-block-height vis)) 144)))

(with-gate ("linked dereliction: a DisputeEnter recorded after the window closed does not acquit")
  (multiple-value-bind (p proof disc link vis inside active theirs all bus nodes recs) (ld-convicts t)
    (declare (ignorable proof disc link vis inside all bus))
    (destructuring-bind (a m0 m1 m2 s0 s1) nodes
      (declare (ignorable a s0 s1 m1))
      (let* ((l1 (third recs)) (l1-id (nd:record-id-hex l1)) (r1 (nd:find-record m2 l1-id)) (rd (nd:find-record m2 (nd:record-id-hex (first recs)))))
        (check "M1's late DisputeEnter is on its ledger, after the activity"
               (let ((e (first (ld-enters m1 l1)))) (and e (> (up:update-seq e) (up:update-seq active)))))
        (check "the proof M0 published verifies on M2's copies, which hold that DisputeEnter"
               (and p (fr:verify-dispute-dereliction p (nd:record-history r1) :declared-updates (nd:record-history r1) :defrauded-updates (nd::defrauded-updates m2 rd))))
        (check "M0's copy held it when it reported" (find-if (lambda (u) (eq (ignore-errors (op:update-type u)) :dispute-enter)) theirs))
        (dolist (k (list m2 a)) (nd::dispatch-fraud k p))
        (loop repeat 8 until (lg:ledger-vacant (nd:record-ledger l1))
              do (incf *height* 3) (dolist (k (list m0 m2 a)) (nd::drive-removals k)))
        (check "M1 is removed from its own ledger all the same" (lg:ledger-vacant (nd:record-ledger l1)))))))

(with-gate ("linked dereliction: the fraud a key sat on may be one judged off the defrauded ledger (a non-conforming cosignature)")
  (multiple-value-bind (p proof disc link vis inside active theirs all bus nodes recs) (ld-convicts nil t)
    (declare (ignorable disc link vis inside active bus))
    (destructuring-bind (a m0 m1 m2 s0 s1) nodes
      (declare (ignorable a s0 s1))
      (check "the proof M0 held is a NonConformingCosignature against D's operator" (eq (getf proof :type) :non-conforming-cosignature))
      (check "M0 reports M1's dereliction over it" (and p (equalp (fr::e p :original-proof) proof)))
      (when p
        (check "it verifies on M2's node, which judges the original on its copy of the fault ledger" (nd::verify-received-proof m2 p))
        (multiple-value-bind (ok why) (fr:verify-dispute-dereliction p theirs :declared-updates theirs :defrauded-updates all)
          (check "a verifier given nothing to judge such an original with rejects it" (and (not ok) (search "original proof does not verify" why) t) why))
        (multiple-value-bind (ok why)
            (fr:verify-dispute-dereliction p theirs :declared-updates theirs :defrauded-updates all
                                                    :verify-original (lambda (o) (declare (ignore o)) (values nil "not a fault")))
          (check "an original that does not verify convicts nobody of sitting on it" (and (not ok) (search "not a fault" why) t) why))
        (check "with the original judged, the rest of the seven checks pass"
               (fr:verify-dispute-dereliction p theirs :declared-updates theirs :defrauded-updates all
                                                       :verify-original (lambda (o) (nd::verify-received-proof m0 o))))
        (dolist (k (list m2 a)) (nd::dispatch-fraud k p))
        (check "L1's keys hold grounds against M1"
               (let ((l1-id (nd:record-id-hex (third recs))))
                 (or (lg:ledger-vacant (nd:record-ledger (third recs)))
                     (every (lambda (k) (gethash l1-id (nd::node-pending-removals k))) (list m2 a)))))
        (check "M1's own node does nothing with it" (progn (nd::dispatch-fraud m1 p) (zerop (hash-table-count (nd::node-pending-removals m1)))))))))

(report)
