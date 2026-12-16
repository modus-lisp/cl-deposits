;;;; inspect/sibling-node-test.lisp — DEP-03 "Conflicting arms" (confirmed-vault-v10) at whole nodes: an
;;;; armer that signs many arms at one fork sequence and shows each voter another one, or releases
;;;; them one per attempt, stalls a confiscation for good under yield-evidence-v9 and for one attempt
;;;; under confirmed-vault-v10.
(in-package #:cl-deposits.test)

(defvar *height* 1500)

(defstruct (sn (:conc-name sn-)) a b c e f d la id chain vault floor bus
  (hidden '())      ; ((event-author . node-pubkey) ...): what D publishes and a node's relays withhold from it
  ask)              ; called when a member is asked to sign, before it looks: where a released arm hurts most

(defvar *sn-author* nil ":D while D publishes one of its own arms.")

(defun sn-key (txid vout) (cons (coerce txid 'list) vout))

(defun sn-net (rs tag)
  "Operator A's ledger under RS with members B, C, E, F and D, each with a coin to pledge; past its expiry.
   A confiscation takes four signatures: all of B, C, E and F once D gives none."
  (let* ((bus (bus:make-mock-bus)) (hf (lambda () *height*)) (chain (make-hash-table :test #'equalp))
         (cf (lambda (txid vout) (let ((v (gethash (sn-key txid vout) chain))) (and v (list :value-sats (car v) :confirmations 1)))))
         (pf (lambda (txid vout from) (declare (ignore from))
               (let ((v (gethash (sn-key txid vout) chain))) (and v (list :created 1 :value-sats (car v) :spend :unspent)))))
         (bf (lambda (bytes)
               (let ((tx (btx:parse-tx (cl-consensus.wire:make-reader bytes))))
                 (dolist (in (btx:tx-inputs tx)) (remhash (sn-key (btx:txin-prev-hash in) (btx:txin-prev-index in)) chain))
                 (loop for o in (btx:tx-outputs tx) for i from 0
                       do (setf (gethash (sn-key (btx:tx-txid tx) i) chain) (cons (btx:txout-value o) (btx:txout-script o))))
                 (btx:tx-txid tx))))
         (mk (lambda (priv) (nd:make-node :priv (tk priv) :bus bus :height-fn hf :chain-fn cf :pledge-fn pf :broadcast-fn bf)))
         (a (nd:make-node :priv (tk 11111111111111111111) :bus bus :height-fn hf))
         (b (funcall mk 22222222222222222222)) (c (funcall mk 33333333333333333333)) (d (funcall mk 44444444444444444444))
         (e (funcall mk 66666666666666666666)) (f (funcall mk 77777777777777777777))
         (la (nd:open-ledger a :reserves-id (format nil "genesis:sn-~a-~a" rs tag) :reserves 15600000 :collateral 23400000)) (id (nd:record-id-hex la))
         (fund (re-txid (format nil "sn ~a ~a" rs tag))))
    (dolist (m (list b c e f d)) (nd:open-ledger m :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex m)))
      (nd:add-member a la (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
    (setf (gethash (sn-key fund 0) chain) (cons 39000 nil))
    (nd:begin-quorum a la :funding-txid fund :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 100 :ruleset rs)
    (let ((floor (nd:collateral-floor-sats la)))
      (dolist (m (list b c e f d)) (setf (gethash (sn-key (sn-coin m) 0) chain) (cons (+ floor 1000) nil)))
      (make-sn :a a :b b :c c :e e :f f :d d :la la :id id :chain chain :vault (sn-key fund 0) :floor floor :bus bus))))

(defun sn-fork (sn of at) "OF's fork as AT holds it." (nd:find-fork at (sn-id sn) (nd:node-pubkey of)))
(defun sn-honest (sn) (list (sn-b sn) (sn-c sn) (sn-e sn) (sn-f sn)))
(defun sn-taken (sn) (null (gethash (sn-vault sn) (sn-chain sn))))

(defun sn-coin (node) "The txid of NODE's coin." (u:sha256 (nd:node-pubkey node)))

(defmacro with-sn-relays ((sn) &body body)
  "D's own events reach only the nodes SN-HIDDEN does not name; what others publish reaches everyone.
   A member asked to sign runs SN-ASK first."
  `(progn
     (sb-int:encapsulate 'nd::ingest-member-update 'sn
                         (lambda (f node rec id signer update)
                           (unless (and (equalp signer (nd:node-pubkey (sn-d ,sn)))
                                        (eq *sn-author* :d) (member node (sn-hidden ,sn)))
                             (funcall f node rec id signer update))))
     (dolist (h '(nd::handle-confiscation-sign nd::handle-lottery-rearm-sign))
       (sb-int:encapsulate h 'sn (lambda (f node event params) (when (sn-ask ,sn) (funcall (sn-ask ,sn) node)) (funcall f node event params))))
     (unwind-protect (progn ,@body)
       (sb-int:unencapsulate 'nd::ingest-member-update 'sn)
       (dolist (h '(nd::handle-confiscation-sign nd::handle-lottery-rearm-sign)) (sb-int:unencapsulate h 'sn)))))

(defun sn-publish (sn u to)
  "D publishes U over relays only the nodes TO read."
  (setf (sn-hidden sn) (set-difference (sn-honest sn) to))
  (let ((*sn-author* :d)) (bus:bus-publish (nd::node-bus (sn-d sn)) (w:update-event (nd::node-keypair (sn-d sn)) u)))
  (setf (sn-hidden sn) '()))

(defun sn-enter-and-arm (sn)
  "Everyone enters on the lapsed quorum; B, C, E and F arm."
  (let ((lvs (lg:ledger-sequence (nd:record-ledger (sn-la sn)))) (nd::*drive-dispute-on-enter* nil))
    (dolist (m (cons (sn-d sn) (sn-honest sn))) (nd:enter-dispute m (nd:find-record m (sn-id sn)) lvs :reason "quorum_expired"))
    (dolist (m (sn-honest sn))
      (nd:arm-dispute m (sn-fork sn m m) :replacement (list (sn-coin m) 0 (+ (sn-floor sn) 1000))))))

(defun sn-arms (sn n)
  "N arms of D's at one sequence, the highest operator digest first: the coin each other one pledges does
   not exist, so whichever counts, the next changes the cut."
  (let* ((d (sn-d sn)) (tip (nd::tip (sn-fork sn d d))) (height *height*))
    (flet ((arm (i good) (let ((u (up:make-signed-update
                                   :operator-id (nd:node-pubkey d) :ledger-id (u:hex->bytes (sn-id sn)) :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip)
                                   :block-height height :block-hash (nd::block-hash-at d height)
                                   :message (op:encode-operation (list :type :dispute-armed :armed-block height :commitment-hash (subseq (re-txid (format nil "sn ~a" i)) 0 20)
                                                                       :target-reserves (nd::our-target-address d)
                                                                       :replacement-collateral-txid (if good (sn-coin d) (re-txid (format nil "no coin ~a" i)))
                                                                       :replacement-collateral-vout 0 :replacement-collateral-amount (+ (sn-floor sn) 1000))))))
                           (up:sign-operator u (nd::node-priv d)) u)))
      ;; alternately good and bad, each lower than the one before
      (let ((all (sort (loop for i below (* 5 n) collect (let ((good (evenp i))) (cons good (arm i good)))) (lambda (a b) (u:bytes< b a)) :key (lambda (x) (up:operator-digest (cdr x)))))
            (want t))
        (loop for (good . u) in all when (eq good want) collect u into out and do (setf want (not want))
              finally (assert (>= (length out) n)) (return (subseq out 0 n)))))))

(defun sn-vote-height (sn)
  "Sets the height at which the arm window closes."
  (setf *height* (nd:dispute-arm-closes (sn-b sn) (nd:find-record (sn-b sn) (sn-id sn)))))

(defun sn-attempts (sn max)
  "B, C, E and F drive the dispute once a block, until the vault is taken: the attempts it took, or NIL after MAX."
  (loop for i from 1 to max
        do (incf *height*)
           (dolist (m (sn-honest sn)) (ignore-errors (nd:drive-disputes m)))
        when (sn-taken sn) return i))

(defun sn-cut (sn node) (sort (mapcar (lambda (a) (u:bytes->hex (first a))) (nd:lottery-armers node (sn-id sn))) #'string<))
(defun sn-cuts (sn) "The cut each honest voter would build now, without repeats." (remove-duplicates (mapcar (lambda (m) (sn-cut sn m)) (sn-honest sn)) :test #'equal))
(defun sn-keys (nodes) (sort (mapcar #'nd:node-pubkey-hex nodes) #'string<))

(defmacro with-sn ((sn rs tag) &body body)
  `(let* ((lg:+current-ruleset+ ,rs) (*height* *height*) (nd::*confiscation-sign-timeout* 1) (,sn (sn-net ,rs ,tag)))
     (setf *height* (+ 4 (lg:ledger-quorum-expiry (nd:record-ledger (sn-la ,sn)))))
     (with-sn-relays (,sn) ,@body)))

(dolist (rs '("yield-evidence-v9" "confirmed-vault-v10"))
  (let ((v10 (string= rs "confirmed-vault-v10")))
    ;; The same silence of D's, one arm, both voters see it: what follows stalls on the arms alone.
    (with-gate ((format nil "conflicting arms, ~a: control, one arm seen by every voter" rs))
      (with-sn (sn rs "control")
        (sn-enter-and-arm sn)
        (setf (getf (nd:node-adversary (sn-d sn)) :hold-arm) t)
        (sn-publish sn (first (sn-arms sn 1)) (sn-honest sn))
        (sn-vote-height sn)
        (check-equal "everyone counts all five" (sn-cuts sn) (list (sn-keys (cons (sn-d sn) (sn-honest sn)))))
        (check-equal "the vault is confiscated at the first attempt" (sn-attempts sn 3) 1)))
    (with-gate ((format nil "conflicting arms, ~a: each voter is shown another arm, over relays the other does not read" rs))
      (with-sn (sn rs "split")
        (sn-enter-and-arm sn)
        (setf (getf (nd:node-adversary (sn-d sn)) :hold-arm) t)     ; D signs nothing
        (destructuring-bind (x y) (sn-arms sn 2)
          (sn-publish sn x (list (sn-b sn) (sn-e sn) (sn-f sn))) (sn-publish sn y (list (sn-c sn)))
          (check "the voters hold different arms and different cuts" (= 2 (length (sn-cuts sn))))
          (sn-vote-height sn)
          (let ((took (sn-attempts sn 8)))
            (if v10
                (progn (check (format nil "the vault is confiscated (attempt ~a)" took) (and took (<= took 2)))
                       (check-equal "over B, C, E and F alone, for each of them" (sn-cuts sn) (list (sn-keys (sn-honest sn)))))
                (check "control: eight attempts, and the vault is still there" (null took)))))))
    (with-gate ((format nil "conflicting arms, ~a: ten arms, one released to one voter at each attempt" rs))
      (with-sn (sn rs "held")
        (sn-enter-and-arm sn)
        (setf (getf (nd:node-adversary (sn-d sn)) :hold-arm) t)
        (let ((arms (sn-arms sn 10)) (asked 0))
          (let ((first (pop arms))) (sn-publish sn first (list (sn-b sn) (sn-e sn) (sn-f sn))) (sn-publish sn (pop arms) (list (sn-c sn))))
          (setf (sn-ask sn) (lambda (node) (unless (eq node (sn-d sn)) (incf asked) (when arms (sn-publish sn (pop arms) (list node))))))
          (sn-vote-height sn)
          (let ((took (sn-attempts sn 8)))
            (if v10
                (progn (check (format nil "the vault is confiscated (attempt ~a, ~a requests, ~a arms unreleased)" took asked (length arms)) (and took (<= took 3)))
                       (check-equal "over B, C, E and F alone, for each of them" (sn-cuts sn) (list (sn-keys (sn-honest sn)))))
                (check "control: eight attempts, and the vault is still there" (null took)))))))))

(with-gate ("conflicting arms: a spend signed before the pair was known stands; later rounds leave the armer out")
  (with-sn (sn "confirmed-vault-v10" "late")
    (sn-enter-and-arm sn)
    (progn
      (destructuring-bind (good other) (sn-arms sn 2)
        (sn-publish sn good (sn-honest sn))
        (setf (getf (nd:node-adversary (sn-d sn)) :hold-arm) t)
        (sn-vote-height sn)
        (check-equal "the confiscation lands over all five" (and (sn-attempts sn 2) (sn-cut sn (sn-b sn))) (sn-keys (cons (sn-d sn) (sn-honest sn))))
        (multiple-value-bind (conf lottery) (nd::fork-lottery (sn-b sn) (sn-id sn))
          (sn-publish sn other (sn-honest sn))
          (check-equal "a cut built now leaves the armer out" (sn-cuts sn) (list (sn-keys (sn-honest sn))))
          (check "the confiscation's lottery is still recognised, over all five"
                 (let ((l (nd::lottery-paid-by (sn-c sn) (sn-id sn) (btx:txout-script (first (btx:tx-outputs conf))))))
                   (and l (= 5 (length (lot:lottery-participants l))) (equalp (lot:lottery-spk l) (lot:lottery-spk lottery)))))
          ;; A judge that followed nothing, from everyone's updates and the published manifest.
          (let* ((updates (remove-duplicates (append (nd:record-history (sn-la sn)) (list good other)
                                                     (loop for m in (cons (sn-d sn) (sn-honest sn)) append (nd:record-history (sn-fork sn m m))))
                                             :test #'equalp :key #'up:chain-hash))
                 (b (sn-b sn))
                 (judge (nd:make-node :priv (tk 99999999999999999999) :bus (sn-bus sn) :height-fn (nd::node-height-fn b)
                                      :chain-fn (nd::node-chain-fn b) :pledge-fn (nd::node-pledge-fn b))))
            (check "its manifest names each arm by operator digest"
                   (let ((m (first (nd::arm-manifests-of b (sn-id sn) 1))))
                     (and (= 5 (length m)) (every #'third m) (find (up:operator-digest good) m :key #'third :test #'equalp))))
            (check "a judge excuses it" (nd::rebuilt-confiscation-p judge (sn-id sn) conf :updates updates)))
          ;; Round 2: D arms it too, on its chain.
          (flet ((arms-2 (node) (let ((in (nd::rearm-armers node (sn-id sn) 2 *height* (+ *height* 6)))) (sort (mapcar (lambda (a) (u:bytes->hex (first a))) in) #'string<))))
            (let ((open *height*))
              (dolist (m (sn-honest sn))
                (let ((*height* (1+ open))) (nd:arm-dispute m (sn-fork sn m m) :replacement (list (sn-coin m) 0 (+ (sn-floor sn) 1000)) :round 2)))
              (check-equal "round 2 is B, C, E and F for each of them" (remove-duplicates (mapcar #'arms-2 (sn-honest sn)) :test #'equal)
                           (list (sn-keys (sn-honest sn)))))))))))

(with-gate ("a fork author's equivocation: proved on the ledger it operates, and kept across a restart")
  (with-sn (sn "confirmed-vault-v10" "proof")
    (let* ((b (sn-b sn)) (c (sn-c sn)) (d (sn-d sn)) (*height* 1500)
           (ld (nd:open-ledger d :reserves-id "genesis:sn-d-own" :reserves 15600000 :collateral 23400000)) (ld-id (nd:record-id-hex ld)))
      (dolist (m (list b c (sn-e sn))) (nd:add-member d ld (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m)))
      (setf (gethash (sn-key (re-txid "sn d own") 0) (sn-chain sn)) (cons 39000 nil))
      (nd:begin-quorum d ld :funding-txid (re-txid "sn d own") :funding-vout 0 :amount-msats 15600000 :collateral-msats 23400000 :expiry-blocks 1000 :ruleset "confirmed-vault-v10")
      (setf *height* (+ 4 (lg:ledger-quorum-expiry (nd:record-ledger (sn-la sn)))))
      (sn-enter-and-arm sn)
      (destructuring-bind (x y) (sn-arms sn 2)
        (sn-publish sn x (sn-honest sn))
        (check "one arm: nobody disputes its author's ledger" (null (nd:find-fork c ld-id (nd:node-pubkey c))))
        (let ((nd::*drive-dispute-on-enter* nil)) (sn-publish sn y (list b)))
        (let ((fork (nd:find-fork c ld-id (nd:node-pubkey c))))
          (check "the second: a member of its author's ledger disputes it, shown the pair by another" fork)
          (when fork
            (let* ((o (nth-value 1 (nd::fork-op fork :dispute-enter))) (proof (fr:json->broadcast (w:parse-json (op:field o :fraud-proof)))))
              (check-equal "for equivocation" (op:field o :reason) "equivocation")
              (check "on a ForkEquivocation that names its ledger" (and (fr:fork-equivocation-p proof) (string= (getf proof :ledger-id) ld-id)))
              (check "which grounds its arm" (eq :grounded (nd::arm-grounds c ld-id fork)))
              (check "and accuses the author alone" (equalp (fr:proof-accused-keys proof) (list (up:x-only (nd:node-pubkey d))))))))
        ;; What a member holds of the pair outlives it.
        (let* ((dir (merge-pathnames (format nil "sn-~a/" (random 1000000000)) (uiop:temporary-directory)))
               (again (nd:make-node :priv (nd::node-priv b) :bus (sn-bus sn) :height-fn (nd::node-height-fn b))))
          (setf (nd:node-data-dir b) dir (nd:node-data-dir again) dir)
          (unwind-protect
               (progn (nd::save-siblings b) (nd::load-siblings again)
                      (check "the pair is read back after a restart"
                             (let ((e (first (gethash (nd::side-key (sn-id sn) (nd:node-pubkey d)) (nd::node-siblings again)))))
                               (and e (= 2 (length (getf e :arms))) (getf e :low) (getf e :chain)))))
            (setf (nd:node-data-dir b) nil)
            (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore)))))))
