;;;; inspect/proposer-shape-test.lisp — a member that entered for the expiry, alone at the one-signer tier,
;;;; in a dispute another member proved punitive: it confiscates in the dispute's shape, and is not
;;;; convicted for it (2026-12-16).  So does the spend it held ready since before the tier opened, which
;;;; nobody else signs (2026-12-17).  Run after harness.lisp.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defvar *shape-world* nil)
(defvar *shape-entered* nil)
(defun third-member (w) (car (last (w-nodes w))))
(defun shape-punitive (w)
  "The third member's one act: a DisputeEnter on a proof every node here is told verifies (below)."
  (let* ((id (w-id w)) (m (third-member w))
         (like (find :dispute-enter (nd::ledger-updates-from-relays (second (w-nodes w)) id) :key #'op:update-type))
         (proof (list :type :uncredited-onchain-payment :accused (nd:node-pubkey-hex (first (w-nodes w))) :ledger-id (u:bytes->hex (u:sha256 (hx "0bad")))
                      :evidence (list :source-notice-update "" :source-qb-update "00" :proof-update "" :confirmed-at-block-hash (w-block 1))))
         (u (up:make-signed-update :operator-id (nd:node-pubkey m) :ledger-id (hx id) :seq (up:update-seq like) :prev-hash (up:update-prev-hash like)
                                   :block-height (up:update-block-height like) :block-hash (up:update-block-hash like)
                                   :message (op:encode-operation (list :type :dispute-enter :last-valid-sequence (op:field (op:update-op like) :last-valid-sequence) :reason "uncredited_onchain_payment"
                                                                       :fraud-proof-hash (fr:proof-hash proof) :fraud-proof (w:json (w:json-object "proof" (fr:proof->json proof))))))))
    (up:sign-operator u (nd::node-priv m))
    (bus:bus-publish (w-bus w) (w:update-event (w:nostr-keypair (nd::node-priv m)) u))))

(defun alone-in-a-punitive-dispute (then)
  "THEN, a function of the world and its second member, which entered for the expiry and alone armed, 720
   blocks short of where one signature is enough; the third entered on a proof.  Then the spend is judged."
  (setf *shape-world* nil *shape-entered* nil)
  ;; the same keys and ledger as the world before: what was held of that one is not this one's
  (clrhash nd::*confiscation-ladders*) (clrhash nd::*prepared-confiscations*)
  (let ((advices '((make-world . world) (nd:dispute-expired-quorums . third) (nd::enter-dispute . third) (nd:drive-disputes . third)
                   (nd::verify-received-proof . told) (nd::send-request . quick))))
    (flet ((third-p (n) (and *shape-world* (eq n (third-member *shape-world*)))))
      (sb-int:encapsulate 'make-world 'world (lambda (f &rest r) (setf *shape-world* (apply f r))))
      ;; the third member enters on its proof, and does nothing else: no arm, no signature
      (sb-int:encapsulate 'nd:dispute-expired-quorums 'third
                          (lambda (f n &rest r) (cond ((not (third-p n)) (apply f n r)) ((not *shape-entered*) (setf *shape-entered* t) (shape-punitive *shape-world*)))))
      (sb-int:encapsulate 'nd::enter-dispute 'third (lambda (f n &rest r) (if (third-p n) (error "it has entered") (apply f n r))))
      (sb-int:encapsulate 'nd:drive-disputes 'third (lambda (f n &rest r) (unless (third-p n) (apply f n r))))
      ;; a proof's own verification is tested elsewhere; here everybody has judged this one, and found it good
      (sb-int:encapsulate 'nd::verify-received-proof 'told
                          (lambda (f n &rest r) (multiple-value-bind (ok why unknown) (apply f n r) (if unknown (values t "told so") (values ok why unknown)))))
      (sb-int:encapsulate 'nd::send-request 'quick
                          (lambda (f a b c d &rest r) (apply f a b c d (if (getf r :timeout) (list* :timeout 1 (loop for (k v) on r by #'cddr unless (eq k :timeout) append (list k v))) r)))))
    (unwind-protect
         (progn
           (handler-case (acquired-world "proposer-shape") (error () nil))
           (let* ((w *shape-world*) (alone (second (w-nodes w))) (id (w-id w))
                  (vault (let ((qb (op:update-op (nd::record-latest (w-la w) :quorum-begin)))) (okey (op:field qb :new-outpoint-txid) (op:field qb :new-outpoint-vout)))))
             (check "before that tier it cannot confiscate alone" (null (gethash vault (w-spent w))))
             (funcall then w alone id vault)
             (mine w 1)
             (let ((e (gethash (gethash vault (w-spent w)) (w-txs w))))
               (check "then it does" e)
               (when e
                 (let ((judge (nd:make-node :priv (tk 88888888888888888886) :bus (w-bus w) :height-fn (lambda () *height*) :output-in-block (w-output w)
                                            :tx-fn (lambda (txid) (let ((e (gethash txid (w-txs w)))) (and e (values (first e) (confs w txid)))))
                                            :chain-fn (lambda (txid vout &optional m) (declare (ignore m)) (w-utxo w txid vout)))))
                   (check-equal "in the punitive shape: the lottery and the anchor, nothing back to the operator" (length (btx:tx-outputs (first e))) 2)
                   (clrhash nd::*rebuilt-confiscations*) (clrhash nd::*rebuilt-misses*)
                   (check "and a judge that never followed the ledger excuses it" (nd::rebuilt-confiscation-p judge id (first e) :spend-height (second e))))))))
      (loop for (f . tag) in advices do (sb-int:unencapsulate f tag)))))

(with-gate ("alone at the one-signer tier, a member confiscates in the dispute's shape, not its own entry's")
  (alone-in-a-punitive-dispute
   (lambda (w alone id vault)
     (declare (ignore id))
     ;; 720 blocks past the expiry, and a few more
     (setf *height* (+ (w-expiry w) 730))
     (loop repeat 4 until (gethash vault (w-spent w)) do (nd:drive-disputes alone) (mine w 1)))))

(with-gate ("the spend it holds ready for that tier has the dispute's shape too")
  (alone-in-a-punitive-dispute
   (lambda (w alone id vault)
     (setf *height* (+ (w-expiry w) 716))
     (loop repeat 2 do (nd:drive-disputes alone))
     (let ((ready (gethash (cons (nd:node-pubkey alone) id) nd::*prepared-confiscations*)))
       (check "it is ready before the tier opens" (and ready (> (first ready) *height*)))
       (check "and not sent" (null (gethash vault (w-spent w))))
       (setf *height* (+ (w-expiry w) 720))
       (check-equal "sent with the block that opens it" (nd::send-prepared-confiscations alone) (list id))
       (mine w 1)
       (check "it is the one held ready that confirms"
              (and ready (find (gethash vault (w-spent w)) (second ready) :test #'equalp :key #'btx:tx-txid)))))))
(report)
