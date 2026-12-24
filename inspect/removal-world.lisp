;;;; inspect/removal-world.lisp — the world the removal gates share: whole nodes over a mock bus.
;;;;
;;;; An operator A with ledger D, its vault M0 M1 M2 (members) and S0 S1 (standbys).  M0 and M1
;;;; operate ledgers of their own, L0 and L1: each has the other two members and A for members,
;;;; and for standbys S0 S1, or (:OWN-STANDBYS) S2 S3, which hold no key of D.  M2 and the standbys
;;;; have plain ledgers to vouch with.

(in-package #:cl-deposits.test)

(defvar *height* 1000)
(defvar *rw-tag* 0)

(defun rw-open (node rec)
  "An ordinary update of REC (a deposit opened), cosigned as any."
  (let ((desc (format nil "pk(~a)" (u:bytes->hex (up:compressed-pubkey (tk (+ 920000 (incf *rw-tag*))))))))
    (nd:append-operation node rec (list :type :deposit-open :deposit-id (op:deposit-id desc) :descriptor desc :receive-requires-sig nil))))

(defun rw-signed (node id seq prev height o &optional cosigners)
  "An update of ledger ID signed by NODE's key, over COSIGNERS: each a node (it cites its own
   ledger's tip) or (node . hash) (it cites HASH)."
  (let ((u (up:make-signed-update :operator-id (nd:node-pubkey node) :ledger-id (hx id) :seq seq :prev-hash prev
                                  :block-height height :message (op:encode-operation o))))
    (dolist (c cosigners)
      (let ((n (if (consp c) (car c) c)))
        (push (up:sign-cosignature u (nd::node-priv n) (nd:node-pubkey n) (if (consp c) (cdr c) (nd::member-ledger-hash n)))
              (up:update-cosignatures u))))
    (up:sign-operator u (nd::node-priv node))
    u))

(defun rw-close (tag) (list :type :deposit-close :deposit-id (subseq (u:sha256 (hx tag)) 0 16)))

(defun rw-equivocation (a la)
  "A signs the slot after LA's tip twice: the proof."
  (let* ((tip (nd:tip la)) (id (nd:record-id-hex la))
         (twin (lambda (tag) (rw-signed a id (1+ (up:update-seq tip)) (up:chain-hash tip) *height* (rw-close tag)))))
    (fr:make-equivocation-proof (nd:node-pubkey a) (hx id) (funcall twin "01") (funcall twin "02"))))

(defun rw-proofs-text (&rest proofs) (format nil "[~{~a~^,~}]" (mapcar (lambda (p) (w:json (fr:proof->json p))) proofs)))

(defun rw-published (bus type)
  "The proofs of TYPE published on BUS, oldest first."
  (reverse (loop for e in (bus:bus-fetch bus (cl-nostr.filter:make-filter :kinds (list w:+kind-fraud-proof+)))
                 for p = (fr:json->broadcast (w:parse-json (cl-nostr.event:event-content e)))
                 when (eq (getf p :type) type) collect p)))

(defun rw-cosigned-by-p (u node) (and (find (nd:node-pubkey node) (up:update-cosignatures u) :key #'up:cosig-pubkey :test #'equalp) t))

(defmacro rw-without ((&rest nodes) &body body)
  "BODY while NODES answer no cosign request."
  `(progn (dolist (n (list ,@nodes)) (setf (getf (nd:node-adversary n) :refuse-cosign) t))
          (unwind-protect (progn ,@body) (dolist (n (list ,@nodes)) (setf (getf (nd:node-adversary n) :refuse-cosign) nil)))))

(defun rw-drive (nodes done &key (passes 12) (step 3))
  "The watch's removal step on NODES, a few blocks at a time, until DONE."
  (loop repeat passes until (funcall done)
        do (incf *height* step) (dolist (k nodes) (nd::drive-removals k))))

(defmacro with-removal-world ((&key own-standbys) &body body)
  `(let* ((bus (progn (setf *height* 1000) (bus:make-mock-bus))) (hf (lambda () *height*)) (n 0)
          (confirmed (make-hash-table :test #'equalp))                 ; txid -> the height it confirmed at
          (bh (lambda (h) (u:sha256 (u:int->be (+ 779000 h) 4))))
          (mk (lambda (k) (nd:make-node :priv (tk k) :bus bus :height-fn hf :tx-height-fn (lambda (txid) (gethash txid confirmed))
                                        :block-hash-fn bh)))
          (a (funcall mk 11111111111111118841)) (m0 (funcall mk 22222222222222228842)) (m1 (funcall mk 33333333333333338843))
          (m2 (funcall mk 44444444444444448844)) (s0 (funcall mk 55555555555555558845)) (s1 (funcall mk 66666666666666668846))
          (s2 (funcall mk 77777777777777778847)) (s3 (funcall mk 88888888888888888848))
          (la (nd:open-ledger a :reserves-id "genesis:rw-a" :reserves 15600000 :collateral 23400000))
          (l0 (nd:open-ledger m0 :reserves-id "genesis:rw-m0" :reserves 15600000 :collateral 23400000))
          (l1 (nd:open-ledger m1 :reserves-id "genesis:rw-m1" :reserves 15600000 :collateral 23400000))
          (id (nd:record-id-hex la)) (l0-id (nd:record-id-hex l0)) (l1-id (nd:record-id-hex l1))
          (stage (lambda (o rec members standbys)
                   (dolist (m members)
                     (nd:add-member o rec (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                              :succession-max 100000000000))
                   (dolist (m standbys)
                     (nd:add-member o rec (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :ruleset "one-vault-v10"
                                                              :role 1 :succession-max 100000000000))))
          (seat (lambda (o rec members standbys)
                  (funcall stage o rec members standbys)
                  (nd:begin-quorum o rec :funding-txid (u:sha256 (hx (format nil "7e~2,'0x" (incf n)))) :funding-vout 1
                                         :amount-msats 15600000 :collateral-msats 23400000 :ruleset "one-vault-v10"))))
     (declare (ignorable confirmed l0-id l1-id s2 s3 stage))
     (dolist (k (list m2 s0 s1 s2 s3)) (nd:open-ledger k :reserves-id (format nil "genesis:~a" (nd:node-pubkey-hex k))))
     (funcall seat a la (list m0 m1 m2) (list s0 s1))
     (let ((standbys (if ,own-standbys (list s2 s3) (list s0 s1))))
       (funcall seat m0 l0 (list m1 m2 a) standbys) (funcall seat m1 l1 (list m0 m2 a) standbys))
     (incf *height* 10) (rw-open a la)
     ,@body))
