;;;; inspect/fork-siblings.lisp — DEP-03 §"Siblings on a fork", "Conflicting arms" (confirmed-vault-v10):
;;;; the shared vector fork_siblings.json (written here with CL_DEPOSITS_WRITE_VECTORS; deposits-rust
;;;; reads the same updates and must say the same) and its gate.  Loaded after rotation-effect.lisp.
(in-package #:cl-deposits.test)

(defparameter *fs-armer* 3)

(defun fs-base (ruleset)
  "The disputed ledger: members 1-3 seated by a QuorumBegin at sequence 4, two more updates."
  (mapcar #'first (re-fold ruleset (append (loop for i from 1 to 3 collect (list 1001 (re-add i)))
                                           (list (list 1002 (re-qb '(1 2 3) ruleset))
                                                 (list 1003 (list :type :deposit-open :deposit-id (re-dep 1) :descriptor (format nil "pk(~a)" (u:bytes->hex (re-pub 11)))))
                                                 (list 1004 (re-credit "a" 1 400000000)))))))

(defun fs-up (parent height o &key (by *fs-armer*) aux cosigs)
  (let ((u (up:make-signed-update :operator-id (re-pub by) :ledger-id (re-lid) :seq (1+ (up:update-seq parent)) :prev-hash (up:chain-hash parent)
                                  :block-height height :block-hash (re-txid (format nil "re block ~a" height)) :message (op:encode-operation o)
                                  :cosignatures cosigs)))
    (up:sign-operator u (re-priv by) :aux (and aux (re-txid aux))) u))

(defun fs-enter (base lvs height &key (reason "fraud") (by *fs-armer*))
  (fs-up (nth lvs base) height (list :type :dispute-enter :last-valid-sequence lvs :reason reason) :by by))
(defun fs-arm (parent height &key (pledge "pledge") (round 1) aux cosigs (by *fs-armer*))
  (fs-up parent height (nd::%strip-nil-fields
                        (list :type :dispute-armed :armed-block height :commitment-hash (subseq (re-txid (format nil "fs commitment ~a" round)) 0 20)
                              :target-reserves "tb1qtarget" :replacement-collateral-txid (re-txid (format nil "fs ~a" pledge))
                              :replacement-collateral-vout 0 :replacement-collateral-amount 500000
                              :rearm-round (and (> round 1) round)))
         :aux aux :cosigs cosigs :by by))
(defun fs-yield (parent height why) (fs-up parent height (list :type :dispute-yield :lost-to (re-txid (format nil "fs claim ~a" why)))))
(defun fs-acquire (parent height)
  (fs-up parent height (list :type :dispute-acquire :new-custodian (re-pub *fs-armer*) :new-reserves-address "tb1qnew" :claim-txid (re-txid "fs claim"))))

(defun fs-cosig (u by hash)
  (up:make-cosignature :pubkey (re-pub by) :member-ledger-hash hash
                       :signature (secp:schnorr-sign (re-priv by) (up:cosign-digest u hash) (re-txid "fs aux"))))

(defun fs-lowest (updates) (first (sort (copy-list updates) #'u:bytes< :key #'up:operator-digest)))
(defun fs-ground-copy (u below)
  "A copy of the cosigned U an outsider made: the member_ledger_hash beside its cosignature altered until
   its content hash is under BELOW.  Its signer's signature still verifies."
  (loop for i from 0
        do (let ((copy (up:decode-update (up:encode-update u))))
             (setf (up:cosig-member-ledger-hash (first (up:update-cosignatures copy))) (re-txid (format nil "ground ~a" i)))
             (when (u:bytes< (up:content-hash copy) below)
               (assert (up:verify-operator-signature copy))
               (return copy)))))
(defun fs-others (updates u) (remove u updates))

(defun fs-cases ()
  "((name q updates :excluded arms|nil :proof (parent . siblings)|nil :counted updates) ...).  UPDATES
   are the armer's alone, the ledger's being the base's.  Q: the dispute's QuorumBegin sequence."
  (let* ((base (fs-base "confirmed-vault-v10")) (e (fs-enter base 6 1100)) (out '()))
    (flet ((c (name updates &key (q 4) excluded proof counted) (push (list name q updates excluded proof counted) out)))
      (let* ((a1 (fs-arm e 1101)) (a2 (fs-arm a1 1120 :pledge "fresh")) (r2 (fs-arm a2 1900 :round 2)))
        (c "one_chain" (list e a1 a2 r2) :counted (list e a1 a2 r2)))
      (let* ((x (fs-arm e 1101)) (y (fs-arm e 1101 :pledge "other")))
        (c "two_sibling_arms" (list e x y) :excluded (list x y) :proof (list (list e) x y) :counted (list e (fs-lowest (list x y)))))
      (let ((xs (loop for i below 6 collect (fs-arm e 1101 :pledge (format nil "held back ~a" i)))))
        (c "six_sibling_arms" (cons e xs) :excluded xs :proof (cons (list e) xs) :counted (list e (fs-lowest xs))))
      ;; The same statement again: signed with other randomness (another chain hash), or a cosigned
      ;; update copied with the member_ledger_hash beside its cosignature altered (another content hash).
      (let ((x (fs-arm e 1101)) (again (fs-arm e 1101 :aux "other randomness")))
        (assert (and (equalp (up:content-hash x) (up:content-hash again)) (not (equalp (up:chain-hash x) (up:chain-hash again)))))
        (c "one_statement_signed_twice" (list e x again) :counted (list e (if (u:bytes< (up:chain-hash x) (up:chain-hash again)) x again))))
      (let* ((plain (fs-arm e 1101)) (x (fs-arm e 1101 :cosigs (list (fs-cosig plain 1 (re-txid "tip")))))
             (copy (fs-ground-copy x (up:content-hash x))) (next (fs-arm x 1120 :pledge "fresh")))
        (c "altered_copy_excludes_nobody" (list e x copy) :counted (list e (if (u:bytes< (up:chain-hash x) (up:chain-hash copy)) x copy)))
        (c "altered_copy_hides_nothing" (list e x copy next) :counted (list e x next)))
      ;; Two real siblings, and a copy of the one that does not count, ground below the one that does.
      (let* ((ys (loop for i below 2 collect (let ((plain (fs-yield e 1101 i)))
                                               (fs-up e 1101 (op:update-op plain) :cosigs (list (fs-cosig plain 1 (re-txid "tip")))))))
             (low (fs-lowest ys)) (high (first (fs-others ys low))) (copy (fs-ground-copy high (up:content-hash low))))
        (c "a_ground_copy_moves_nothing" (list e low high copy) :proof (list (list e) low high copy) :counted (list e low)))
      ;; what follows either copy follows the statement
      (let* ((x (fs-arm e 1101)) (again (fs-arm e 1101 :aux "other randomness")) (low (if (u:bytes< (up:chain-hash x) (up:chain-hash again)) x again))
             (high (if (eq low x) again x)) (next (fs-arm high 1120 :pledge "fresh")))
        (c "the_chain_goes_on_from_the_other_copy" (list e low high next) :counted (list e high next)))
      (let* ((x (fs-arm e 1101)) (forged (fs-arm e 1101 :pledge "forged")))
        (setf (up:update-operator-sig forged) (up:update-operator-sig x))
        (c "forged_sibling" (list e x forged) :counted (list e x)))
      ;; Not siblings themselves, but behind two: the chain could be moved as freely.
      (let* ((y1 (fs-yield e 1101 "one")) (y2 (fs-yield e 1101 "two")) (x1 (fs-arm y1 1102)) (x2 (fs-arm y2 1103 :pledge "other")))
        (c "arms_behind_siblings" (list e y1 y2 x1 x2) :excluded (list x1 x2) :proof (list (list e) y1 y2)
           :counted (if (eq (fs-lowest (list y1 y2)) y1) (list e y1 x1) (list e y2 x2))))
      (let* ((x (fs-arm e 1101)) (y1 (fs-yield x 1110 "one")) (y2 (fs-yield x 1110 "two")))
        (c "two_yields_after_one_arm" (list e x y1 y2) :proof (list (list e x) y1 y2) :counted (list e x (fs-lowest (list y1 y2)))))
      (let* ((x (fs-arm e 1101)) (y (fs-yield e 1101 "one")))
        (c "an_arm_and_a_yield" (list e x y) :proof (list (list e) x y) :counted (list e (fs-lowest (list x y)))))
      ;; The chain with the acquire counts, whatever the hashes say.
      (let* ((x (fs-arm e 1101)) (ys (loop for i below 4 collect (fs-yield x 1200 i))) (low (fs-lowest ys)) (high (car (last (sort (copy-list ys) #'u:bytes< :key #'up:operator-digest))))
             (q (fs-acquire high 1201)))
        (c "the_acquire_s_chain_counts" (list e x low high q) :proof (list (list e x) low high) :counted (list e x high q)))
      ;; A new entry of the same dispute does not undo it; a dispute of an earlier vault does not count.
      (let* ((e5 (fs-enter base 5 1090)) (x (fs-arm e5 1091)) (y (fs-arm e5 1091 :pledge "other")) (again (fs-arm e 1101 :pledge "third")))
        (c "a_new_entry_undoes_nothing" (list e5 x y e again) :excluded (list x y) :proof (list (list e5) x y) :counted (list e again))
        (c "below_q" (list e5 x y e again) :q 6 :counted (list e again)))
      ;; Two entries that fork from the ledger are not siblings (open: DEP-18 "re-entry churn").
      (let* ((e2 (fs-enter base 6 1100 :reason "other ground")) (x (fs-arm e 1101)) (y (fs-arm e2 1101 :pledge "other")))
        (c "two_entries_at_one_sequence" (list e e2 x y) :counted (if (eq (fs-lowest (list e e2)) e) (list e x) (list e2 y))))
      (nreverse out))))

(defun fs-permutations (list)
  "LIST, reversed, and rotated each way: enough orders that a first- or last-wins reader fails."
  (cons (reverse list) (loop for i below (length list) collect (append (nthcdr i list) (subseq list 0 i)))))

(defun fs-judge (q updates)
  "(values excluded-p proof counted) of UPDATES as a reader holding them answers."
  (let* ((es (nd::author-siblings updates q))
         (enters (remove-if-not (lambda (u) (and (eq (op:update-type u) :dispute-enter) (>= (op:field (op:update-op u) :last-valid-sequence) q))) updates))
         (cur (nd::counted-entry enters (constantly nil))) (e (first es)))
    (values (and (some (lambda (e) (getf e :arms)) es) t)
            (and e (getf e :low) (list (getf e :chain) (getf e :low) (getf e :high)))
            (let ((good (nd::signed-updates updates))) (nd::counted-chain good (nd::chain-root good cur))))))

(defun fs-hashes (updates) (arr (mapcar (lambda (u) (u:bytes->hex (up:chain-hash u))) updates)))
(defun fs-hex (updates) (arr (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) updates)))

(defun fs-expected-proof (proof)
  "PROOF's (chain . siblings) with the two to show: those of the lowest operator digests, in that order,
   copies of one statement being one."
  (destructuring-bind (chain . siblings) proof
    (cons chain (subseq (remove-duplicates (sort (copy-list siblings) #'nd::%arm-order<) :test #'nd::one-statement-p :from-end t) 0 2))))

(defun fs-manifest-cases ()
  "((name updates manifest opens closes expected-arm|nil) ...): a named arm on any chain, its bound its
   own chain's."
  (let* ((base (fs-base "confirmed-vault-v10")) (e (fs-enter base 6 1100))
         (x (fs-arm e 1101)) (y (fs-arm e 1105 :pledge "other")) (low (fs-lowest (list x y))) (high (first (fs-others (list x y) low)))
         ;; a spend used one arm behind five other updates; a chain of five arms is released later
         (fill (loop with p = e for i below 5 collect (setf p (fs-yield p 1101 i)))) (late (fs-arm (car (last fill)) 1102))
         (five (loop with p = e for i below 5 collect (setf p (fs-arm p 1101 :pledge (format nil "late ~a" i)))))
         (key (re-pub *fs-armer*)))
    (flet ((m (u &optional (hash t)) (list (list* key (up:update-seq u) (and hash (list (up:operator-digest u)))))))
      (list (list "by_digest_the_low_one" (list e x y) (m low) 0 1200 low)
            (list "by_digest_the_high_one" (list e x y) (m high) 0 1200 high)
            (list "no_digest_names_the_lowest" (list e x y) (m high nil) 0 1200 low)
            (list "an_unknown_digest" (list e x y) (list (list key (up:update-seq x) (re-txid "no such arm"))) 0 1200 nil)
            (let* ((cx (fs-arm e 1101 :cosigs (list (fs-cosig x 1 (re-txid "tip"))))) (copy (fs-ground-copy cx (up:content-hash y))))
              (list "a_copy_of_the_named_arm" (list e copy cx y) (m cx) 0 1200 cx))
            (list "outside_the_window" (list e x y) (m y) 0 1104 nil)
            (list "the_bound_is_its_own_chain_s" (append (list e) fill (list late) five) (m late) 0 1200 late)
            (list "a_fifth_arm_of_its_own_chain" (append (list e) five) (m (fifth five)) 0 1200 nil)))))

(defun fs-rows (updates)
  "UPDATES' arms as ALL-CHAINS-ARMS gives them."
  (let* ((tree (first (nd::fork-trees (nd::signed-updates updates)))) (branched (nd::branched-p updates)))
    (loop for u in (nd::ftree-updates tree)
          when (eq (op:update-type u) :dispute-armed)
            collect (append (nd::arm-entry u) (and branched (list (nd::arm-position tree u)))))))

(defun fs-proof-cases ()
  "((name ruleset proof expected-ok) ...) against the ledger the accused operates."
  (let* ((v10 "confirmed-vault-v10") (v9 "yield-evidence-v9") (target (re-txid "fs the accused's ledger")) (me (re-pub *fs-armer*)))
    (flet ((on (ruleset f) (funcall f (fs-enter (fs-base ruleset) 6 1100))))
      (list (list "two_arms" v10 (on v10 (lambda (e) (fr:make-fork-equivocation-proof me target (list e) (fs-arm e 1101) (fs-arm e 1101 :pledge "other")))) t)
            (list "two_yields_below_an_arm" v10
                  (on v10 (lambda (e) (let ((a (fs-arm e 1101))) (fr:make-fork-equivocation-proof me target (list e a) (fs-yield a 1110 "one") (fs-yield a 1110 "two"))))) t)
            (list "one_statement_signed_twice" v10
                  (on v10 (lambda (e) (fr:make-fork-equivocation-proof me target (list e) (fs-arm e 1101) (fs-arm e 1101 :aux "other randomness")))) nil)
            (list "before_the_ruleset" v9 (on v9 (lambda (e) (fr:make-fork-equivocation-proof me target (list e) (fs-arm e 1101) (fs-arm e 1101 :pledge "other")))) nil)
            (list "not_on_one_parent" v10
                  (on v10 (lambda (e) (let ((a (fs-arm e 1101))) (fr:make-fork-equivocation-proof me target (list e) a (fs-arm a 1102 :pledge "other"))))) nil)
            (list "another_signed_one" v10
                  (on v10 (lambda (e) (fr:make-fork-equivocation-proof me target (list e) (fs-arm e 1101) (fs-arm e 1101 :by 2 :pledge "other")))) nil)
            (list "two_entries" v10
                  (let ((b (fs-base v10)))
                    (fr:make-fork-equivocation-proof me target (list (nth 6 b)) (fs-enter b 6 1100) (fs-enter b 6 1100 :reason "other ground"))) nil)
            (list "an_entry_of_no_such_ledger" v10
                  (let* ((b (fs-base v10)) (e (fs-up (nth 5 b) 1100 (list :type :dispute-enter :last-valid-sequence 6 :reason "fraud"))))
                    (fr:make-fork-equivocation-proof me target (list e) (fs-arm e 1101) (fs-arm e 1101 :pledge "other"))) nil)))))

(with-gate ("DEP-03 Conflicting arms: the shared fork_siblings vector")
  (let ((cases (fs-cases)) (manifests (fs-manifest-cases)) (proofs (fs-proof-cases)))
    (loop for (name q updates excluded proof counted) in cases
          for want = (and proof (fs-expected-proof proof))
          do (dolist (order (fs-permutations updates))
               (multiple-value-bind (got-excluded got-proof got-counted) (fs-judge q order)
                 (unless (and (eq got-excluded (and excluded t))
                              (equalp (mapcar #'up:chain-hash (alexandria:flatten got-proof)) (mapcar #'up:chain-hash (alexandria:flatten want)))
                              (equalp (mapcar #'up:chain-hash got-counted) (mapcar #'up:chain-hash counted)))
                   (check (format nil "~a, in the order ~a: excluded ~a, proof ~a, counted ~a" name
                                  (mapcar (lambda (u) (position u updates)) order) got-excluded
                                  (mapcar (lambda (u) (position (up:chain-hash u) updates :key #'up:chain-hash :test #'equalp)) (alexandria:flatten got-proof))
                                  (mapcar (lambda (u) (position (up:chain-hash u) updates :key #'up:chain-hash :test #'equalp)) got-counted))
                          nil))))
             (check (format nil "~a: ~a" name (if excluded "excluded" "not excluded")) t))
    (loop for (name updates manifest opens closes want) in manifests
          do (check-equal (format nil "manifest ~a" name)
                          (mapcar #'eighth (nd::manifest-arms (fs-rows updates) manifest 1 opens closes))
                          (and want (list (up:operator-digest want)))))
    (loop for (name ruleset proof want) in proofs
          do (multiple-value-bind (ok why) (fr:verify-fork-equivocation proof (fs-base ruleset))
               (check-equal (format nil "proof ~a~@[ (~a)~]" name why) (and ok t) want))
             (let ((back (fr:json->broadcast (w:parse-json (w::json (fr:broadcast->json proof))))))
               (check-bytes (format nil "proof ~a survives its JSON" name) (fr:proof-hash back) (fr:proof-hash proof))))
    (when (uiop:getenv "CL_DEPOSITS_WRITE_VECTORS")
      (with-open-file (o (vector-path "fork_siblings.json") :direction :output :if-exists :supersede)
        (flet ((rows (key items f)
                 (format o ",~%  ~s: [~%" key)
                 (loop for i in items for first = t then nil
                       do (unless first (format o ",~%")) (write-string "    " o) (re-json-value (funcall f i) o))
                 (format o "~%  ]")))
          (format o "{~%  \"description\": \"DEP-03 Siblings on a fork and Conflicting arms, DEP-06 A fork author's equivocation (confirmed-vault-v10), shared by cl-deposits and deposits-rust, generated by cl-deposits (inspect/fork-siblings.lisp with CL_DEPOSITS_WRITE_VECTORS). bases: the disputed ledger's own updates under each ruleset. cases: one armer's updates; q the sequence of the dispute's QuorumBegin; excluded: whether two of its arms conflict; proof: its Equivocation's chain (chain hashes) and siblings (operator digests), null when none; counted: the chain hashes of the updates that count, from the counted DisputeEnter. Every order of updates must give the same answer. manifests: round 1 in the window (opens, closes], the named arm's operator digest or null when the manifest is not valid. proofs: verified against the base of their ruleset.\"")
          (rows "bases" '("confirmed-vault-v10" "yield-evidence-v9")
                (lambda (rs) (list (cons "ruleset" rs) (cons "updates" (fs-hex (fs-base rs))))))
          (rows "cases" cases
                (lambda (c) (destructuring-bind (name q updates excluded proof counted) c
                              (list (cons "name" name) (cons "q" q) (cons "updates" (fs-hex updates)) (cons "excluded" (if excluded 1 0))
                                    (cons "proof" (and proof (destructuring-bind (chain low high) (fs-expected-proof proof)
                                                               (list (cons "chain" (fs-hashes chain)) (cons "low" (u:bytes->hex (up:operator-digest low)))
                                                                     (cons "high" (u:bytes->hex (up:operator-digest high)))))))
                                    (cons "counted" (fs-hashes counted))))))
          (rows "manifests" manifests
                (lambda (c) (destructuring-bind (name updates manifest opens closes want) c
                              (list (cons "name" name) (cons "updates" (fs-hex updates)) (cons "opens" opens) (cons "closes" closes)
                                    (cons "arms" (arr (loop for (k q h) in manifest
                                                            collect (append (list (cons "armer" (u:bytes->hex k)) (cons "seq" q))
                                                                            (and h (list (cons "digest" (u:bytes->hex h))))))))
                                    (cons "expect" (and want (u:bytes->hex (up:operator-digest want))))))))
          (rows "proofs" proofs
                (lambda (c) (destructuring-bind (name ruleset proof want) c
                              (list (cons "name" name) (cons "ruleset" ruleset) (cons "broadcast" (w::json (fr:broadcast->json proof)))
                                    (cons "proof_hash" (u:bytes->hex (fr:proof-hash proof))) (cons "valid" (if want 1 0))))))
          (format o "~%}~%"))))
    ;; The file read back says what this implementation says.
    (let ((j (w:parse-json (uiop:read-file-string (vector-path "fork_siblings.json")))) (n 0))
      (loop for c across (gethash "cases" j)
            do (incf n)
               (let ((updates (map 'list (lambda (h) (up:decode-update (u:hex->bytes h))) (gethash "updates" c))))
                 (multiple-value-bind (excluded proof counted) (fs-judge (gethash "q" c) updates)
                   (declare (ignore proof))
                   (check-equal (format nil "the file's ~a" (gethash "name" c))
                                (list (if excluded 1 0) (mapcar (lambda (u) (u:bytes->hex (up:chain-hash u))) counted))
                                (list (gethash "excluded" c) (coerce (gethash "counted" c) 'list))))))
      (check-equal "every case is in the file" n (length cases)))))
