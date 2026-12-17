;;;; inspect/short-read-node-test.lisp — what a node makes of a relay read that did not finish: never a
;;;; verdict.  A part of a ledger shows an honest spend unanswered, a migration uncredited, a replica
;;;; current, a ledger not ours.  With inspect/acquire-world.lisp.
(in-package #:cl-deposits.test)

(defclass part-bus (bus:mock-bus) ((cut-p :initform (constantly nil) :accessor cut-p)   ; which filters' reads are cut
   (keep :initform 1 :accessor keep-n)))                ; how many events, the newest, such a read still returns
(defmethod bus:bus-fetch ((b part-bus) filter)
  (let ((all (call-next-method)))
    (if (funcall (cut-p b) filter) (values (last all (keep-n b)) :cut) all)))
(defun kind-p (filter kind) (member kind (cl-nostr.filter::filter-kinds filter)))
(defun one-p (filter)
  "FILTER asks for one update by number: a read short enough to finish when no other does."
  (= 1 (length (cdr (assoc "n" (cl-nostr.filter::filter-tags filter) :test #'string=)))))
(defun signals-cut-p (thunk) "The reads of THUNK are cut, and it says so." (let ((nd::*cut-read* nil)) (funcall thunk) nd::*cut-read*))
(defmacro with-cut ((w test) &body body)
  `(unwind-protect (progn (setf (cut-p (w-bus ,w)) ,test) ,@body) (setf (cut-p (w-bus ,w)) (constantly nil))))

(defun claim-txid (w)
  (op:field (op:update-op (nd::record-latest (or (winner-fork w (winner w)) (base (winner w) w)) :dispute-acquire)) :claim-txid))

(defun spent-world (name)
  "An ACQUIRED-WORLD over a PART-BUS: (values world confiscation prevouts judge), JUDGE one that followed
   the ledger to its dispute and has heard nothing since."
  (let* ((j nil)
         (w (acquired-world name :before-confiscation
                            (lambda (w ms) (declare (ignore ms))
                              (setf j (w-node w (gen-priv w 77)))
                              (nd:follow-ledger j (w-id w))
                              (nd:stop-node j))))
         (claim (first (gethash (claim-txid w) (w-txs w))))
         (conf (first (gethash (btx:txin-prev-hash (first (btx:tx-inputs claim))) (w-txs w))))
         (prevouts (loop for in in (btx:tx-inputs conf)
                         for u = (gethash (okey (btx:txin-prev-hash in) (btx:txin-prev-index in)) (w-utxos w))
                         collect (cons (second u) (third u)))))
    (change-class (w-bus w) 'part-bus)
    (values w conf prevouts j)))

(with-gate ("an honest confiscation is never found unanswered on a part of its ledger")
  (multiple-value-bind (w conf prevouts j) (spent-world "part-judge")
    (declare (ignore prevouts))
    (let ((id (w-id w)) (h (second (gethash (btx:tx-txid conf) (w-txs w)))))
      (clrhash nd::*rebuilt-confiscations*)
      (with-cut (w (lambda (f) (not (one-p f))))
        (check "its updates cut: no verdict" (signals-cut-p (lambda () (nd::rebuilt-confiscation-p j id conf :spend-height h))))
        (check-equal "asked again at once: still none" (multiple-value-list (nd::rebuilt-confiscation-p j id conf :spend-height h)) '(nil :unknown)))
      (clrhash nd::*rebuilt-misses*)   ; a minute later
      (check "the whole read excuses it" (nd::rebuilt-confiscation-p j id conf :spend-height h))
      ;; a spend nothing rebuilds: with the manifests unread it may yet be one
      (let ((other (first (gethash (claim-txid w) (w-txs w)))))
        (with-cut (w (lambda (f) (kind-p f w:+kind-challenge-answer+)))
          (clrhash nd::*rebuilt-misses*)
          (check "its manifests cut: no verdict" (signals-cut-p (lambda () (nd::rebuilt-confiscation-p j id other :spend-height h)))))
        (clrhash nd::*rebuilt-misses*)
        (check-equal "read whole: none" (multiple-value-list (nd::rebuilt-confiscation-p j id other :spend-height h)) '(nil nil))))))

(with-gate ("a lapsed challenge of an honest confiscation proves nothing while answers are read in part")
  (multiple-value-bind (w conf prevouts j) (spent-world "part-lapse")
    (let* ((id (w-id w)) (rec (nd:find-record j id)) (h (second (gethash (btx:tx-txid conf) (w-txs w))))
           (gseq (nd::latest-quorum-begin-seq rec)) (signer (second (w-nodes w)))
           (cu (let ((u (up:make-signed-update :operator-id (nd:node-pubkey j) :ledger-id (u:sha256 (hx "acc5")) :seq 7
                                               :prev-hash (u:sha256 (hx "7e")) :block-height h :block-hash (w-block h)
                                               :message (op:encode-operation
                                                         (list :type :quorum-challenge :challenged-ledger-id (u:hex->bytes id)
                                                               :challenged-txid (btx:tx-txid conf) :challenged-anchor (rot:anchor-of conf))))))
                 (up:sign-operator u (nd::node-priv j)) u))
           (key (nd::vault-spend-key id (btx:tx-txid conf)))
           (proofs (lambda () (count w:+kind-fraud-proof+ (bus:mock-bus-events (w-bus w)) :key #'cl-nostr.event:event-kind)))
           (before (funcall proofs)))
      (bus:bus-publish (w-bus w) (w:advertisement-event (nd::node-keypair signer)
                                                        (w:json-object "ledger_id" (nd::node-member-ledger-hex signer)
                                                                       "operator_pubkey" (nd:node-pubkey-hex signer))))
      (setf (nd::node-block-hash-fn j) #'w-block *height* (+ h 200)
            (gethash key (nd::node-reported-vault-spend j))
            (list :id id :qb gseq :tx (u:bytes->hex (btx:serialize-tx conf)) :height h :block-hash (u:bytes->hex (w-block h))
                  :prevouts (loop for (sats . spk) in prevouts collect (format nil "~a:~a" sats (u:bytes->hex spk)))
                  :form :challenge :tier 0 :challenge (u:bytes->hex (up:encode-update cu))
                  :signers (list (u:bytes->hex (up:x-only (nd:node-pubkey signer)))) :published '()))
      ;; by its own replica and the operator's update at GSEQ it can read where answers go, and finds none
      (clrhash nd::*rebuilt-confiscations*)   ; this process's members have judged it
      (clrhash (nd::node-arm-manifests j)) (clrhash (nd::node-spend-answers j))   ; nor has J heard an answer yet
      (setf (keep-n (w-bus w)) 0)
      (with-cut (w (lambda (f) (not (one-p f))))
        (nd::publish-owed-vault-spends j)
        (check-equal "its updates and answers cut: nobody is accused" (funcall proofs) before)
        (check "and it is still owed a judgement" (not (getf (gethash key (nd::node-reported-vault-spend j)) :done))))
      (nd::publish-owed-vault-spends j)
      (check "read whole: answered" (getf (gethash key (nd::node-reported-vault-spend j)) :answered))
      (check-equal "and nobody is accused" (funcall proofs) before)
      ;; the same accusation made by another, received
      (let ((proof (fr:make-unauthorized-vault-spend-proof (nd:node-pubkey signer) (u:hex->bytes (nd::node-member-ledger-hex signer)) (u:hex->bytes id) gseq
                                                           conf (coerce prevouts 'vector) (w-block h)
                                                           :challenge-update cu :lapse-block-hash (w-block (+ h 150)))))
        (setf (nd::node-height-of-block j) (lambda (b) (position b (loop for i to *height* collect (w-block i)) :test #'equalp)))
        (clrhash nd::*rebuilt-confiscations*) (clrhash (nd::node-arm-manifests j)) (clrhash (nd::node-spend-answers j))
        (with-cut (w (lambda (f) (not (one-p f))))
          (check-equal "a proof of it received meanwhile: not judged yet" (nth-value 2 (nd::vault-spend-proof-verdict j proof)) :unknown))
        (clrhash nd::*rebuilt-misses*)
        (check-equal "read whole: refuted" (multiple-value-list (nd::vault-spend-proof-verdict j proof)) '(nil "the spend is answered"))))))

(with-gate ("what is read in part is not the chain, nor its end, nor somebody else's")
  (let* ((w (acquired-world "part-chain")) (id (w-id w)) (m (second (w-nodes w))) (j (w-node w (gen-priv w 78))))
    (change-class (w-bus w) 'part-bus)
    (let ((updates (lambda (f) (kind-p f w:+kind-update+))))
      (with-cut (w updates)
        (check "a chain we hold no replica of" (signals-cut-p (lambda () (nd::relay-chain j id))))
        (check "the updates past a sequence" (signals-cut-p (lambda () (nd::relay-updates-past j id 0))))
        (check-equal "whether our replica is current" (nd::replica-currency m (nd:find-record m id)) :unknown)
        (check "whether answers can be read" (not (nd::answers-readable-p j id 1)))
        (check "a ledger that may be ours is not followed" (null (nd::refollow-if-member m "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")))
        (check "nor remembered as not ours" (zerop (hash-table-count (nd::node-not-ours m)))))
      (with-cut (w (lambda (f) (kind-p f w:+kind-advertisement+)))
        (check "the ledgers a key operates: incomplete" (not (nth-value 1 (nd::ledgers-operated-by j (nd:node-pubkey m))))))
      (check "read whole, the chain is there" (nd::relay-chain j id)))))

(with-gate ("a replica takes what it can of a part")
  (multiple-value-bind (w a ms) (offer-world "part-catch-up")
    (change-class (w-bus w) 'part-bus)
    (let* ((m (first ms)) (rec (nd:find-record m (w-id w))) (j (w-node w (gen-priv w 79))) (copy (nd:follow-ledger j (w-id w)))
           (was (lg:ledger-sequence (nd:record-ledger copy))))
      (declare (ignorable m rec))
      (nd:credit-onchain a (w-la w) (w-dep w) 1000 :txid (u:sha256 (hx "c7")))
      (with-cut (w (lambda (f) (kind-p f w:+kind-update+)))
        (nd:catch-up j copy)
        (check-equal "the one update that came" (lg:ledger-sequence (nd:record-ledger copy)) (1+ was))))))

(with-gate ("a stranger's events under a ledger's tag stop nobody reading it")
  (multiple-value-bind (w a ms) (offer-world "strangers")
    (declare (ignore a))
    (let* ((id (w-id w)) (m (first ms)) (all (length (nd::ledger-updates-from-relays m id))) (stranger (w:nostr-keypair (tk 818181818181)))
           (tags (list (list "d" (subseq id 0 16)) (list "n" "1"))))
      (check "a member is named by its quorum" (nd::quorum-names-us-p m id))
      (flet ((say (content &optional tag)
               (bus:bus-publish (w-bus w) (cl-nostr.event:sign-event
                                           (cl-nostr.event:make-event :kind w:+kind-update+ :content content :created-at 4102444800
                                                                      :tags (append tags (and tag (list (list "t" tag)))))
                                           stranger))))
        (say "00")
        (check-equal "one that does not decode" (length (nd::ledger-updates-from-relays m id)) all)
        ;; a QuorumBegin of its own, dated last of all
        (let* ((qb (nd::record-latest (nd:find-record m id) :quorum-begin))
               (u (up:make-signed-update :operator-id (up:compressed-pubkey (tk 818181818181)) :ledger-id (u:hex->bytes id) :seq 900
                                         :prev-hash (u:sha256 (hx "7e")) :block-height 1000 :block-hash (w-block 1000)
                                         :message (op:encode-operation (let ((o (copy-list (op:update-op qb)))) (setf (getf o :quorum-members) (list (up:compressed-pubkey (tk 81)))) o)))))
          (up:sign-operator u (tk 818181818181))
          (say (w::base64-encode (up:encode-update u)) (princ-to-string (op:discriminant :quorum-begin))))
        (say "00" (princ-to-string (op:discriminant :quorum-begin)))
        (check "a QuorumBegin that names others hides no member" (nd::quorum-names-us-p m id))))))

(with-gate ("with no relay connected nothing is known")
  (check-equal "a read is cut" (nth-value 1 (bus:bus-fetch (cl-deposits.nostr-bus:make-nostr-bus '()) (cl-nostr.filter:make-filter :kinds '(1)))) :cut))
(report)
