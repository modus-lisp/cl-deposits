;;;; inspect/gen-confiscation-entries.lisp: writes two vectors shared with deposits-rust, what a
;;;; member signs after a confiscation confirmed, dated before it, against the manifest of the arms
;;;; it was built from (DEP-03 §Arm manifests):
;;;;   inspect/vectors/confiscation_entries.txt   from authorised_confiscation.txt's dispute
;;;;   inspect/vectors/confiscation_newcomer.txt  a fresh dispute of a five-member quorum, two of
;;;;                                              whose members had not entered
;;;; Run: sbcl --load inspect/harness.lisp --load inspect/gen-confiscation-entries.lisp

(in-package #:cl-deposits.test)

(defvar *height* 1000)
(setf nd::*drive-dispute-on-enter* nil)

(defun ge-update (like key &key seq prev op height)
  (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey key) :ledger-id (up:update-ledger-id like) :seq seq :prev-hash prev
                                  :block-height height :block-hash (up:update-block-hash like) :message (op:encode-operation op))))
    (up:sign-operator u key) u))
(defun ge-hex (u) (u:bytes->hex (up:encode-update u)))
(defun ge-type (u) (ignore-errors (op:update-type u)))
(defun ge-arm-op (arm &optional coin)
  "ARM's operation again, pledging COIN, a name for a coin nobody knows, when given."
  (let ((o (op:update-op arm)))
    (list :type :dispute-armed :armed-block (op:field o :armed-block) :commitment-hash (op:field o :commitment-hash)
          :target-reserves (op:field o :target-reserves)
          :replacement-collateral-txid (if coin (u:sha256 (u:ascii->bytes coin)) (op:field o :replacement-collateral-txid))
          :replacement-collateral-vout (op:field o :replacement-collateral-vout)
          :replacement-collateral-amount (op:field o :replacement-collateral-amount))))
(defun ge-manifest (arms)
  (format nil "~{~a~^,~}" (mapcar (lambda (u) (format nil "~a:~a:~a" (u:bytes->hex (up:update-operator-id u)) (up:update-seq u) (u:bytes->hex (up:operator-digest u))))
                                  (sort (copy-list arms) #'u:bytes< :key #'up:update-operator-id))))
(defparameter *ge-format*
  '("# `arms <case> <armer:seq:digest,...>`: the manifest that case was built from; a case without one"
    "# is judged by `exact`'s. `entry <name> <n> <m> <w> <update,...>`: updates one member signed after"
    "# the confiscation confirmed, dated before it, added to the rest (before them, and after them)."
    "# Judged by its manifest, every case holds as written, at fork point n. Read without one, the"
    "# dispute forks from m, the highest sequence an entry names on a chain its quorum stands behind, and"
    "# the cases hold as written (w 1) or none is excused (w 0: that member's latest entry is below the"
    "# fork point, so its arm no longer counts); `-`: not stated, since then the answer depends on which"
    "# of two arms at one sequence a judge takes. `open <name> <update,...>`: an entry nobody built the"
    "# confiscation from, turned up later. With it no case is excused without a manifest; by its"
    "# manifest a case holds as written where its tier needs two signers or more, and none is excused"
    "# where one is enough (decision 17, DEP-03 §Arm manifests; docs/ADVERSARIAL.md)."))

(defun ge-entries ()
  (let* ((lines (uiop:read-file-lines (vector-path "authorised_confiscation.txt")))
         (body (remove-if (lambda (l) (or (zerop (length l)) (char= (char l 0) #\#) (uiop:string-prefix-p "entry" l) (uiop:string-prefix-p "arms" l))) lines))
         (ups (loop for l in body when (uiop:string-prefix-p "update " l) collect (up:decode-update (u:hex->bytes (subseq l 7)))))
         (key (w:even-y-privkey (tk 22222222222222222222))) (me (up:compressed-pubkey key))
         (keys (mapcar (lambda (k) (w:even-y-privkey (tk k))) '(22222222222222222222 33333333333333333333 44444444444444444444)))
         (open (find 0 ups :key #'up:update-seq))
         (mine (sort (remove me ups :key #'up:update-operator-id :test-not #'equalp) #'< :key #'up:update-seq))
         (enter (find :dispute-enter mine :key #'ge-type)) (tip (car (last mine)))
         (chain-at (lambda (seq) (find-if (lambda (u) (and (= (up:update-seq u) seq) (equalp (up:update-operator-id u) (up:update-operator-id open)))) ups)))
         (arms (loop for k in keys for pk = (up:compressed-pubkey k)
                     collect (car (last (sort (remove-if-not (lambda (u) (and (equalp (up:update-operator-id u) pk) (eq (ge-type u) :dispute-armed))) ups) #'< :key #'up:update-seq)))))
         (lvs (op:field (op:update-op enter) :last-valid-sequence)) (h (up:update-block-height enter))
         (late (lambda (seq low) (ge-update enter key :seq seq :prev (up:chain-hash (funcall chain-at low)) :height h
                                                      :op (let ((o (copy-list (op:update-op enter)))) (setf (getf o :last-valid-sequence) low) o))))
         (after (funcall late (1+ (up:update-seq tip)) (1- lvs)))
         (sorted (sort (copy-list arms) #'u:bytes< :key #'up:update-operator-id)))
    (with-open-file (o "inspect/vectors/confiscation_entries.txt" :direction :output :if-exists :supersede)
      (format o "# DEP-06 \"Authorised confiscation\" (shared cl-deposits / deposits-rust), generated by cl-deposits~%")
      (format o "# (inspect/gen-confiscation-entries.lisp): authorised_confiscation.txt's dispute (three seated~%")
      (format o "# members entered naming sequence ~a), and what one of them signs afterwards.~%~{~a~%~}" lvs *ge-format*)
      (format o "#   lower_before_own: a further DisputeEnter naming ~a, at sequence ~a, below its own. Its latest counts.~%" (1- lvs) lvs)
      (format o "#   lower_after_own: the same above everything it signed. Read without a manifest it counts, its~%")
      (format o "#     arm does not, and the confiscation is not the rebuild; the manifest's arm chains to the first.~%")
      (format o "#   lower_after_own_armed: the same, and an arm on it.~%")
      (format o "#   arm_at_the_named_sequence: another arm at the sequence the manifest names, another coin.~%")
      (format o "#   arms_below_the_named: four arms beside its own chain, below the named arm.~%")
      (dolist (l body) (format o "~a~%" l))
      (format o "arms exact ~a~%arms subset ~a~%" (ge-manifest arms) (ge-manifest (subseq sorted 0 2)))
      (loop for (name n m w us)
              in (list (list "lower_before_own" lvs lvs 1 (list (funcall late lvs (1- lvs))))
                       (list "lower_after_own" lvs lvs 0 (list after))
                       (list "lower_after_own_armed" lvs lvs 0
                             (list after (ge-update enter key :seq (1+ (up:update-seq after)) :prev (up:chain-hash after) :height h :op (ge-arm-op (first arms)))))
                       (list "arm_at_the_named_sequence" lvs "-" "-"
                             (list (ge-update enter key :seq (up:update-seq (first arms)) :prev (up:update-prev-hash (first arms)) :height h :op (ge-arm-op (first arms) "a late coin"))))
                       (list "arms_below_the_named" lvs "-" "-"
                             (loop for i below 4 collect (ge-update enter key :seq (1+ (up:update-seq enter)) :prev (up:chain-hash enter) :height h
                                                                              :op (ge-arm-op (first arms) (format nil "low ~a" i))))))
            do (format o "entry ~a ~a ~a ~a ~{~a~^,~}~%" name n m w (mapcar #'ge-hex us))))
    (format t "~&ENTRIES written: named arm ~a/~a~%" (subseq (u:bytes->hex me) 0 8) (up:update-seq (first arms)))))

(defun ge-newcomer ()
  (let* ((*height* 1000) (bus (bus:make-mock-bus)) (hf (lambda () *height*))
         (pf (lambda (txid vout from) (declare (ignore txid vout from)) (list :created 1 :value-sats 10000000 :spend :unspent)))
         (mk (lambda (k) (nd:make-node :priv (tk k) :bus bus :height-fn hf :pledge-fn pf)))
         (a (funcall mk 11111111111111111111))
         (ms (mapcar mk '(22222222222222222222 33333333333333333333 44444444444444444444 12121212121212121212 13131313131313131313)))
         (in (subseq ms 0 3)) (new (fourth ms))
         (la (nd:open-ledger a :reserves-id "genesis:newcomer" :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (w1 (nd:make-wallet :priv (tk 55555555555555555555) :bus bus)) (w2 (nd:make-wallet :priv (tk 66666666666666666666) :bus bus)))
    (dolist (m ms)
      (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 100))
    (nd:begin-quorum a la :funding-txid (u:sha256 (hx "f00d7")) :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100)
    (nd:credit-onchain a la (nd:wallet-open-deposit w1 id) 2000000 :txid (u:sha256 (hx "c1")))
    (let ((low (lg:ledger-sequence (nd:record-ledger la))))
      (nd:credit-onchain a la (nd:wallet-open-deposit w2 id) 6000000 :txid (u:sha256 (hx "c2")))
      (let ((tip (lg:ledger-sequence (nd:record-ledger la))) (*height* (+ 5 (lg:ledger-quorum-expiry (nd:record-ledger la)))))
        (dolist (m in)
          (nd:enter-dispute m (nd:find-record m id) tip :reason "quorum_expired" :anchor-block-hash (u:sha256 (hx "01")) :anchor-block-height *height*)
          (nd:arm-dispute m (nd:find-fork m id (nd:node-pubkey m)) :replacement (list (u:sha256 (nd:node-pubkey m)) 0 10000000)))
        (let* ((b (first in)) (tx (nd:build-confiscation b id :respectful t))
               (ups (nd::ledger-updates-from-relays b id)) (key (nd::node-priv new))
               (arms (remove :dispute-armed ups :key #'ge-type :test-not #'eq))
               (enter (find-if (lambda (u) (and (eq (ge-type u) :dispute-enter) (equalp (up:update-operator-id u) (nd:node-pubkey b)))) ups))
               (chain-at (lambda (seq) (find-if (lambda (u) (and (= (up:update-seq u) seq) (equalp (up:update-operator-id u) (nd:node-pubkey a)))) ups)))
               (e (ge-update enter key :seq (1+ low) :prev (up:chain-hash (funcall chain-at low)) :height (up:update-block-height enter)
                                       :op (let ((o (copy-list (op:update-op enter)))) (setf (getf o :last-valid-sequence) low) o)))
               (arm (ge-update enter key :seq (+ 2 low) :prev (up:chain-hash e) :height (up:update-block-height enter) :op (ge-arm-op (first arms) "newcomer")))
               (at (funcall chain-at tip))
               ;; a skip: it claims a later sequence than the update it chains onto
               (fault (ge-update at (nd::node-priv a) :seq (+ tip 5) :prev (up:chain-hash at) :height (up:update-block-height at) :op (op:update-op at)))
               (proof (fr:make-non-conforming-update-proof (nd:node-pubkey a) (up:update-ledger-id at) fault))
               (punitive (lambda (&rest more)
                           (ge-update enter key :seq (1+ tip) :prev (up:chain-hash at) :height (up:update-block-height enter)
                                                :op (list* :type :dispute-enter :last-valid-sequence tip :reason "non_conforming_update" more))))
               (e2 (funcall punitive :fraud-proof-hash (fr:proof-hash proof) :fraud-proof (w:json (fr:broadcast->json proof))))
               (arm2 (ge-update enter key :seq (+ 2 tip) :prev (up:chain-hash e2) :height (up:update-block-height enter) :op (ge-arm-op (first arms))))
               (o1 (first (btx:tx-outputs tx)))
               (short (btx:make-tx :version (btx:tx-version tx) :locktime (btx:tx-locktime tx) :segwit-p t :inputs (btx:tx-inputs tx) :witnesses (list nil)
                                   :outputs (cons (btx:make-txout :value (1- (btx:txout-value o1)) :script (btx:txout-script o1)) (rest (btx:tx-outputs tx))))))
          (with-open-file (o "inspect/vectors/confiscation_newcomer.txt" :direction :output :if-exists :supersede)
            (format o "# DEP-06 \"Authorised confiscation\" (shared cl-deposits / deposits-rust), generated by cl-deposits~%")
            (format o "# (inspect/gen-confiscation-entries.lisp): an expired five-member quorum, three of whose members~%")
            (format o "# entered naming sequence ~a and confiscated; then a fourth, which had not, enters naming ~a.~%~{~a~%~}" tip low *ge-format*)
            (format o "#   late_punitive_unproven: it enters for a fault it does not prove.~%")
            (format o "#   late_punitive (open): the same with a proof, of an update the accused signs for it, and an arm~%")
            (format o "#     pledging a coin confirmed long before the window closed. Every grounded entry gives the~%")
            (format o "#     shape, so without its manifest the respectful confiscation is not the rebuild.~%")
            (format o "network signet~%ledger ~a~%spend_height ~a~%" id *height*)
            (dolist (u ups) (format o "update ~a~%" (ge-hex u)))
            (dolist (m in) (format o "pledge ~a 0 10000000 1~%" (u:bytes->hex (u:sha256 (nd:node-pubkey m)))))
            (format o "pledge ~a 0 10000000 1~%" (u:bytes->hex (u:sha256 (u:ascii->bytes "newcomer"))))
            (format o "case exact 1 ~a~%case a_sat_short 0 ~a~%" (u:bytes->hex (nd::unsigned-bytes tx)) (u:bytes->hex (nd::unsigned-bytes short)))
            (format o "arms exact ~a~%" (ge-manifest arms))
            (format o "entry newcomer_lower ~a ~a 1 ~a~%" tip tip (ge-hex e))
            (format o "entry newcomer_lower_armed ~a ~a 1 ~a,~a~%" tip tip (ge-hex e) (ge-hex arm))
            (format o "entry late_punitive_unproven ~a ~a 1 ~a~%" tip tip (ge-hex (funcall punitive)))
            (format o "open late_punitive ~a,~a~%" (ge-hex e2) (ge-hex arm2)))
          (format t "~&NEWCOMER written: ~a arms, outputs ~a~%" (length arms) (mapcar #'btx:txout-value (btx:tx-outputs tx))))))))

(ge-entries)
(ge-newcomer)
