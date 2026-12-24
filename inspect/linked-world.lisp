;;;; inspect/linked-world.lisp — the world the linked-dereliction gate and its vector share: whole
;;;; nodes over a mock bus (see linked-dereliction-test.lisp), and the road to a conviction.

(in-package #:cl-deposits.test)


(defvar *height* 1000)
(defvar *ld-tag* 0)

(defun ld-open (node rec)
  "An ordinary update of REC (a deposit opened), cosigned as any."
  (let ((desc (format nil "pk(~a)" (u:bytes->hex (up:compressed-pubkey (tk (+ 910000 (incf *ld-tag*))))))))
    (nd:append-operation node rec (list :type :deposit-open :deposit-id (op:deposit-id desc) :descriptor desc :receive-requires-sig nil))))

(defun ld-signed (node id seq prev height o &optional cosigners)
  "An update of ledger ID signed by NODE's key, COSIGNERS' cosignatures under it."
  (let ((u (up:make-signed-update :operator-id (nd:node-pubkey node) :ledger-id (hx id) :seq seq :prev-hash prev
                                  :block-height height :message (op:encode-operation o))))
    (dolist (c cosigners) (push (up:sign-cosignature u (nd::node-priv c) (nd:node-pubkey c) (nd::member-ledger-hash c)) (up:update-cosignatures u)))
    (up:sign-operator u (nd::node-priv node))
    u))

(defun ld-derelictions (bus)
  (loop for e in (bus:bus-fetch bus (cl-nostr.filter:make-filter :kinds (list w:+kind-fraud-proof+)))
        for p = (fr:json->broadcast (w:parse-json (cl-nostr.event:event-content e)))
        when (eq (getf p :type) :dispute-dereliction) collect p))

(defun ld-cosigned-by-p (u node) (and (find (nd:node-pubkey node) (up:update-cosignatures u) :key #'up:cosig-pubkey :test #'equalp) t))

(defun ld-enters (node rec)
  "NODE's DisputeEnters on REC that carry a proof, newest first."
  (remove-if-not (lambda (u) (and (equalp (up:update-operator-id u) (nd:node-pubkey node)) (fr:disclosed-proof u)))
                 (nd::record-updates-of rec :dispute-enter)))

(defmacro ld-without ((node) &body body)
  "BODY while NODE answers no cosign request (so the cosignatures taken are the others')."
  `(progn (setf (getf (nd:node-adversary ,node) :refuse-cosign) t)
          (unwind-protect (progn ,@body) (setf (getf (nd:node-adversary ,node) :refuse-cosign) nil))))

(defmacro with-ld-world ((&key (derelict t)) &body body)
  `(let* ((bus (progn (setf *height* 1000) (bus:make-mock-bus))) (hf (lambda () *height*)) (n 0)
          (bh (lambda (h) (u:sha256 (u:int->be (+ 778000 h) 4))))
          (mk (lambda (k) (nd:make-node :priv (tk k) :bus bus :height-fn hf :tx-height-fn (constantly nil) :block-hash-fn bh)))
          (a (funcall mk 11111111111111117741)) (m0 (funcall mk 22222222222222227742)) (m1 (funcall mk 33333333333333337743))
          (m2 (funcall mk 44444444444444447744)) (s0 (funcall mk 55555555555555557745)) (s1 (funcall mk 66666666666666667746))
          (la (nd:open-ledger a :reserves-id "genesis:ld-a" :reserves 15600000 :collateral 23400000))
          (l0 (nd:open-ledger m0 :reserves-id "genesis:ld-m0" :reserves 15600000 :collateral 23400000))
          (l1 (nd:open-ledger m1 :reserves-id "genesis:ld-m1" :reserves 15600000 :collateral 23400000))
          (l2 (nd:open-ledger m2 :reserves-id "genesis:ld-m2" :reserves 15600000 :collateral 23400000))
          (id (nd:record-id-hex la)) (l0-id (nd:record-id-hex l0)) (l1-id (nd:record-id-hex l1)) (l2-id (nd:record-id-hex l2))
          (seat (lambda (o rec members)
                  (dolist (m members)
                    (nd:add-member o rec (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                             :succession-max 100000000000))
                  (dolist (m (list s0 s1))
                    (nd:add-member o rec (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                             :role 1 :succession-max 100000000000))
                  (nd:begin-quorum o rec :funding-txid (u:sha256 (hx (format nil "7d~2,'0x" (incf n)))) :funding-vout 1
                                         :amount-msats 15600000 :collateral-msats 23400000 :ruleset "one-vault-v10"))))
     (declare (ignorable l0-id l1-id l2-id l2))
     (dolist (s (list s0 s1)) (nd:open-ledger s :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex s))))
     (funcall seat a la (list m0 m1 m2))
     (funcall seat m0 l0 (list m1 m2 a)) (funcall seat m1 l1 (list m0 m2 a)) (funcall seat m2 l2 (list m0 m1 a))
     (incf *height* 10) (ld-open a la)
     (dolist (k (list s0 s1)) (setf (getf (nd:node-adversary k) :ignore-fraud) t (getf (nd:node-adversary k) :hold-removals) t))
     (when ,derelict (setf (getf (nd:node-adversary m1) :ignore-fraud) t (getf (nd:node-adversary m1) :hold-removals) t))
     ;; A signs the slot after its tip twice
     (let* ((tip (nd:tip la))
            (twin (lambda (tag) (ld-signed a id (1+ (up:update-seq tip)) (up:chain-hash tip) *height*
                                           (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16)))))
            (proof (fr:make-equivocation-proof (nd:node-pubkey a) (hx id) (funcall twin "01") (funcall twin "02")))
            (h (fr:proof-hash proof)))
       (declare (ignorable h proof))
       (incf *height*)
       ,@body)))

(defun ld-convicts (late-enter &optional cosigned)
  "The whole road: disclosure, link, visibility, activity past the window.  With LATE-ENTER the
   derelict records a DisputeEnter of its own after that activity.  With COSIGNED the fraud is not
   an equivocation on D but D's operator's cosignature on a non-conforming update of L2."
  (with-ld-world ()
    (when cosigned
      (let* ((tip (nd:tip l2))
             (fault (ld-signed m2 l2-id (1+ (up:update-seq tip)) (up:chain-hash tip) *height*
                               (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx "0bad")) 0 16)) (list a))))
        (setf proof (fr:make-non-conforming-cosignature-proof (nd:node-pubkey a) (hx id) fault (up:update-seq (nd::record-latest l2 :quorum-begin))))))
    (if cosigned (nd::handle-cosigner-fraud m0 proof) (nd::handle-operator-fraud m0 proof))
    (let ((disc (first (ld-enters m0 l0))))
      (incf *height*)
      (let ((early (ld-open a la)))            ; D goes on: M0 refuses, M1 and M2 cosign; M1 cites L1 before any link
        (check "D is extended without M0" (and (ld-cosigned-by-p early m1) (not (ld-cosigned-by-p early m0))))
        (ld-open m0 l0)                        ; L0 moves on: the record path will not be empty
        (incf *height*)
        (let ((link (ld-without (a) (ld-open m1 l1))))
          (check "M1 signs over M0's cosignature, which cites L0 past the DisputeEnter" (ld-cosigned-by-p link m0))
          (check "M1 does nothing with what it was shown" (null (ld-enters m1 l1)))
          (incf *height*)
          (let ((vis (ld-open a la)))
            (check "M1 cosigns the operator again, citing its ledger at the link"
                   (eql (fr:member-link-in vis (nd:node-pubkey m1) (fr:content-hashes (list link))) (up:update-seq link)))
            (incf *height* 100)
            (let ((inside (ld-open m1 l1)))
              (nd::drive-disclosures m0)
              (check-equal "inside its 144 blocks nobody is reported" (length (ld-derelictions bus)) 0)
              (incf *height* 44)
              (let ((active (ld-open m1 l1)))
                (when late-enter
                  ;; M1 wakes up after the window closed and enters: too late
                  (setf (getf (nd:node-adversary m1) :ignore-fraud) nil)
                  (nd::handle-operator-fraud m1 proof)
                  (check "M1 records a DisputeEnter, late" (= (length (ld-enters m1 l1)) 1)))
                (let ((theirs (copy-list (nd:record-history (nd:find-record m0 l1-id))))
                      (all (copy-list (nd::defrauded-updates m0 (nd:find-record m0 id)))))
                  (nd::drive-disclosures m0)
                  (let* ((ps (ld-derelictions bus)) (p (first ps)))
                    (check-equal "one proof, against M1 on the ledger it operates"
                                 (mapcar (lambda (p) (list (getf p :accused) (getf p :ledger-id))) ps) (list (list (nd:node-pubkey-hex m1) l1-id)))
                    (nd::drive-disclosures m0) (nd::watch-pass m0)
                    (check-equal "once per key and proof" (length (ld-derelictions bus)) 1)
                    (when p
                      (check-equal "its evidence names the link" (fr::e p :link-sequence) (up:update-seq link))
                      (check-equal "the activity" (fr::e p :member-active-sequence) (up:update-seq active))
                      (check-equal "and a record path of one update" (length (fr::e p :record-path)) 1)
                      (values p proof disc link vis inside active theirs all bus (list a m0 m1 m2 s0 s1) (list la l0 l1 l2)))))))))))))
