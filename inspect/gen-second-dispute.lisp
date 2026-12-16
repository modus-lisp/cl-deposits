;;;; inspect/gen-second-dispute.lisp — writes inspect/vectors/second_dispute.json, shared with
;;;; deposits-rust: a ledger that has changed hands once and is disputed again (DEP-06 §Phase 4 "The
;;;; acquirer's rotation").  Run after harness.lisp:
;;;;   sbcl --load inspect/harness.lisp --load inspect/gen-second-dispute.lisp
;;;; Whole nodes make it (inspect/acquire-world.lisp): every expectation of a dispute is what its own
;;;; members build from their replicas, before any judge has read the updates back from a relay.
;;;; And inspect/vectors/custodian_dereliction.json: the same ledger had its custodian equivocated
;;;; after its rotation, with a member of its quorum that did nothing (DEP-19 §6).
;;;; And inspect/vectors/custodian_cycle.json: such a custodian rotated again, then equivocated, and
;;;; its quorum confiscated the vault of that second rotation.
;;;; The first two were recorded before a stranger had to show collateral to be seated: run today, this
;;;; writes the same ledgers with other signatures and txids, so keep the recorded files.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defvar *sd-drawn* 0)
(defun nd::random-aux () (u:sha256 (hx (format nil "~8,'0x" (incf *sd-drawn*)))))   ; a vector, not a wallet

(defvar *sd-updates* (make-array 64 :adjustable t :fill-pointer 0) "Every update the relays have held, as they came.")
(defun sd-hex (b) (u:bytes->hex b))
(defun sd-txid (b) (u:bytes->hex (reverse b)))
(defun sd-publish (u)
  (unless (find (up:encode-update u) *sd-updates* :key #'up:encode-update :test #'equalp) (vector-push-extend u *sd-updates*)))
(defun sd-collect (w)
  "Note what the relays hold now; how many updates that makes."
  (dolist (u (nd::ledger-updates-from-relays (first (w-nodes w)) (w-id w))) (sd-publish u))
  (length *sd-updates*))
(defun sd-keys (list) (coerce (sort (mapcar #'sd-hex list) #'string<) 'vector))

(defun sd-dispute (w m)
  "What member M builds for the dispute it has armed in, as (key value ...)."
  (let* ((id (w-id w)) (b (base m w)) (n (sd-collect w)))
    (multiple-value-bind (tx lottery prevouts reserves tier rungs) (nd::build-confiscation m id :respectful (nd::dispute-respectful-p m id))
      (declare (ignore prevouts))
      (multiple-value-bind (r txid vout sats operator) (nd::disputed-reserves m b)
        (declare (ignore r))
        (multiple-value-bind (voters threshold) (nd::lottery-voters m id)
          (list "updates" n "height" *height* "operator" (sd-hex operator)
                "accused" (sd-keys (nd::dispute-accused-keys m id))
                "fork_point" (nd::dispute-last-valid-seq m id)
                "quorum_begin" (up:update-seq (nd::record-latest b :quorum-begin))
                "vault" (w:json-object "txid" (sd-txid txid) "vout" vout "sats" sats "script" (sd-hex (rs:reserves-spk reserves)))
                "voters" (sd-keys voters) "threshold" threshold
                "armers" (sd-keys (mapcar #'lot:participant-pubkey (lot:lottery-participants lottery)))
                "respectful" (if (nd::dispute-respectful-p m id) t :false)
                "tier" tier "anchor" (sd-hex (nd::dispute-anchor m id))
                "confiscation" (nd::unsigned-tx-hex tx)
                "confiscation_txids" (map 'vector (lambda (x) (sd-txid (btx:tx-txid x))) rungs)))))))

(defun sd-landed (w facts vault)
  "FACTS with the confiscation that confirmed: the spend of VAULT (txid . vout) and its block."
  (let ((txid (gethash (okey (car vault) (cdr vault)) (w-spent w))))
    (append facts (list "landed" (w:json-object "txid" (sd-txid txid) "height" (second (gethash txid (w-txs w))))))))

(defun sd-sign (key ledger seq prev op height)
  (let ((u (up:make-signed-update :operator-id (up:compressed-pubkey key) :ledger-id ledger :seq seq :prev-hash prev
                                  :message (op:encode-operation op) :block-height height :block-hash (u:sha256 (hx (format nil "~8,'0x" height))))))
    (up:sign-operator u key) u))

(defun sd-write (name json)
  (with-open-file (o (vector-path name) :direction :output :if-exists :supersede) (write-string (w:json json) o) (terpri o)))

(defun sd-txs (w)
  "Every confirmed transaction of W, by block and txid."
  (map 'vector (lambda (e) (w:json-object "height" (second e) "hex" (sd-hex (btx:serialize-tx (first e)))))
       (sort (loop for e being the hash-values of (w-txs w) when (second e) collect e)
             (lambda (a b) (or (< (second a) (second b))
                               (and (= (second a) (second b)) (u:bytes< (btx:tx-txid (first a)) (btx:tx-txid (first b)))))))))

(defun sd-dereliction (w win idle other)
  "Write custodian_dereliction.json: WIN's two updates after its latest QuorumBegin, one of them
   cosigned by its member IDLE, that member's silence, and its member OTHER's disclosure."
  (let* ((id (w-id w)) (lid (u:hex->bytes id)) (qb (nd::record-latest (base win w) :quorum-begin)) (seq (1+ (up:update-seq qb)))
         (held (nd::ledger-updates-from-relays (first (w-nodes w)) id)) (far (+ *height* 2016))
         (pair (loop for n in '(1 2) collect (sd-sign (nd::node-priv win) lid seq (up:chain-hash qb)
                                                      (list :type :quorum-join :operator-id (nd:node-pubkey other) :ledger-id "x" :membership-expires (+ *height* n)) *height*)))
         (seen (first pair))
         (enter (lambda (m proof) (sd-sign (nd::node-priv m) lid seq (up:chain-hash qb)
                                           (append (list :type :dispute-enter :last-valid-sequence (up:update-seq qb) :reason "fraud_proof")
                                                   (and proof (list :fraud-proof-hash proof)))
                                           *height*))))
    (setf (up:update-cosignatures seen) (list (up:sign-cosignature seen (nd::node-priv idle) (nd:node-pubkey idle) (make-array 32 :element-type '(unsigned-byte 8)))))
    (up:sign-operator seen (nd::node-priv win))
    (let* ((fraud (fr:make-equivocation-proof (nd:node-pubkey win) lid seen (second pair))) (disclosure (funcall enter other (fr:proof-hash fraud)))
           (own-id (make-array 32 :element-type '(unsigned-byte 8) :initial-element 8))
           (own (sd-sign (nd::node-priv idle) own-id 0 (make-array 32 :element-type '(unsigned-byte 8)) (list :type :ledger-close) far))
           (proof (fr:make-dispute-dereliction-proof (nd:node-pubkey idle) own-id fraud disclosure qb seen own))
           (held (append held pair (list disclosure))))
      (unless (find-if (lambda (u) (fr::acted-on-p u (nd:node-pubkey idle) lid)) held) (error "~a did not act in the first dispute" idle))
      (flet ((hexes (us) (map 'vector (lambda (u) (sd-hex (up:encode-update u))) us)))
        (sd-write "custodian_dereliction.json"
                  (w:json-object
                   "description" "DEP-19 6 on a ledger that has changed hands: the custodian equivocated after its QuorumBegin and a member of its quorum that cosigned one side did not dispute it. That member fought the operator before, which is no answer. Generated by cl-deposits inspect/gen-second-dispute.lisp."
                   "cases" (map 'vector (lambda (c) (destructuring-bind (name expect held) c
                                                      (w:json-object "name" name "expect" expect "proof" (fr:proof->json proof)
                                                                     "proof_hash" (sd-hex (fr:proof-hash proof))
                                                                     "member_ledger" (hexes (list own)) "defrauded_updates" (hexes held))))
                                (list (list "fought only the operator before" "ok" held)
                                      (list "disputed the custodian too" "reject" (append held (list (funcall enter idle nil))))))))))))

(let* ((nd::*acquisition-membership-blocks* 100) (nd::*acquisition-consent-margin* 72)
       (first-facts nil) (first-vault nil)
       (w (acquired-world "again" :before-confiscation
                          (lambda (w ms)
                            (multiple-value-bind (r txid vout) (nd::disputed-reserves (first ms) (base (first ms) w)) (declare (ignore r))
                              (setf first-vault (cons txid vout)))
                            (setf first-facts (sd-dispute w (first ms))))))
       (out (add-outsider w 50)) (win (winner w)) (id (w-id w)) (lid (u:hex->bytes id)))
  (setf first-facts (sd-landed w first-facts first-vault))
  ;; The window: a member of the quorum the dispute ended disputes the custodian, which has seated none.
  (let* ((fork (winner-fork w win)) (acq (nd::fork-op fork :dispute-acquire)) (n (sd-collect w))
         (loser (find-if (lambda (m) (not (eq m win))) (rest (w-nodes w))))
         (enter (sd-sign (nd::node-priv loser) lid (1+ (up:update-seq acq)) (up:chain-hash acq)
                         (list :type :dispute-enter :last-valid-sequence (up:update-seq acq) :reason "auto_dispute") *height*))
         (window (list "updates" n "acquire" (up:update-seq acq) "operator" (sd-hex (nd:node-pubkey win)) "enter" (sd-hex (up:encode-update enter))))
         ;; The impostor: that loser says it acquired too, naming the winner's own claim, and "seats" a quorum.
         (lfork (nd:find-fork loser id (nd:node-pubkey loser)))
         (armed (find-if (lambda (u) (equalp (up:update-operator-id u) (nd:node-pubkey loser))) (nd::record-updates-of lfork :dispute-armed)))
         (false-acquire (sd-sign (nd::node-priv loser) lid (1+ (up:update-seq armed)) (up:chain-hash armed)
                                 (append (list :type :dispute-acquire :new-custodian (nd:node-pubkey loser))
                                         (loop for k in '(:claim-txid :new-reserves-address :confiscation-txid)
                                               for v = (op:field (op:update-op acq) k) when v append (list k v)))
                                 (up:update-block-height acq))))
    (drive-all w 4)
    (unless (settled-p w win) (error "the first winner did not rotate"))
    (push out (w-nodes w))
    (let* ((qb1 (nd::record-latest (base win w) :quorum-begin))
           (false-qb (sd-sign (nd::node-priv loser) lid (1+ (up:update-seq false-acquire)) (up:chain-hash false-acquire)
                              (append (op:update-op qb1) nil) (up:update-block-height qb1)))
           (rotation nil))
      ;; The custodian rotates its vault, as any operator does.
      (let* ((b (base win w)))
        (dolist (m (members-of w win)) (nd:add-member win b (nd:node-pubkey m) :member-ledger-id (nd::node-member-ledger-hex m) :membership-blocks 120))
        (nd:rotate-vault win b :expiry-blocks 110)
        (let ((q (nd:begin-quorum win b)))
          (mine w 1)
          (let ((qo (op:update-op q)))
            (setf rotation (list "quorum_begin" (up:update-seq q) "governing" (up:update-seq qb1) "operator" (sd-hex (nd:node-pubkey win))
                                 "rungs" (map 'vector #'sd-txid (fr:rotation-rungs qo))
                                 "spend" (let ((e (gethash (op:field qo :new-outpoint-txid) (w-txs w)))) (sd-hex (btx:serialize-tx (first e)))))))))
      (sd-dereliction w win loser (find-if (lambda (m) (not (eq m loser))) (members-of w win)))
      (let* ((ms (members-of w win)) (ignored (lapse-and-arm w ms)) (vault nil) (facts nil))
        (declare (ignore ignored))
        (multiple-value-bind (r txid vout) (nd::disputed-reserves (first ms) (base (first ms) w)) (declare (ignore r)) (setf vault (cons txid vout)))
        (setf facts (sd-dispute w (first ms)))
        (add-outsider w 52 :quorum ms)   ; the third member of the second winner's quorum
        (let ((next (or (second-winner w ms) (error "no second winner"))))
          (setf facts (sd-landed w facts vault))
          (drive-all w 5)
          (unless (settled-p w next) (error "the second winner did not rotate"))
          (let ((json (w:json-object
                       "description" "A ledger that has changed hands once and is disputed again (DEP-06 Phase 4, the acquirer's rotation), then a second time. updates: every signer's, TLV hex, in the order the relays got them; a dispute's `updates` is how many of them existed when its arms had closed, and its expectations hold over that prefix and over all of them. txs: every transaction that confirmed, with its block; an output is unspent at a height unless one confirmed at or below it spends it. txids are as RPC prints them, keys x-only but for operator. window: `enter` on top of its prefix disputes a custodian that has seated no quorum: no vault, no voters. impostor: a loser's DisputeAcquire naming the winner's claim, and its QuorumBegin: added to either prefix they change nothing. Generated by cl-deposits inspect/gen-second-dispute.lisp."
                       "ledger_id" id "network" (nd::node-network win)
                       "custodians" (map 'vector (lambda (n) (sd-hex (nd:node-pubkey n))) (list (find id (w-nodes w) :test (lambda (i n) (declare (ignore i)) (equalp (nd:node-pubkey n) (up:update-operator-id (aref *sd-updates* 0))))) win next))
                       "acquires" (map 'vector #'up:update-seq (reverse (nd::record-updates-of (base next w) :dispute-acquire)))
                       "first" (apply #'w:json-object first-facts) "second" (apply #'w:json-object facts)
                       "rotation" (apply #'w:json-object rotation) "window" (apply #'w:json-object window)
                       "impostor" (vector (sd-hex (up:encode-update false-acquire)) (sd-hex (up:encode-update false-qb)))
                       "updates" (progn (sd-collect w) (map 'vector (lambda (u) (sd-hex (up:encode-update u))) *sd-updates*))
                       "txs" (sd-txs w))))
            (sd-write "second_dispute.json" json)
            (format t "~&wrote ~a updates~%" (length *sd-updates*))))))))

;;; The custodian that cheats: the same shape of facts, for the one dispute of it.
(setf *sd-updates* (make-array 64 :adjustable t :fill-pointer 0))
(let* ((w (acquired-world "cycle")) (out (add-outsider w 50)) (win (winner w)) (id (w-id w)))
  (drive-all w 4)
  (push out (w-nodes w))
  (let* ((qb1 (nd::record-latest (base win w) :quorum-begin)) (qb (rotate-again w win)) (ms (cheat-and-arm w win)) (facts (sd-dispute w (first ms)))
         (vault (cons (op:field (op:update-op qb) :new-outpoint-txid) 0)))
    (push (add-outsider w 52 :quorum ms :stake 40000000) (w-nodes w))
    (let ((next (or (second-winner w ms) (error "no second winner"))))
      (setf facts (sd-landed w facts vault))
      (drive-all w 6)
      (unless (settled-p w next) (error "the second winner did not rotate"))
      (sd-collect w)
      (sd-write "custodian_cycle.json"
                (w:json-object
                 "description" "A ledger acquired by a disputant, whose new custodian seated a quorum, rotated its vault into the next (quorum_begins), equivocated, and was disputed for it: dispute holds what each member builds, in the terms of second_dispute.json, its vault the second rotation's. The last custodian is that dispute's winner, whose own quorum began. updates and txs: as in second_dispute.json. Generated by cl-deposits inspect/gen-second-dispute.lisp."
                 "ledger_id" id "network" (nd::node-network win)
                 "custodians" (map 'vector (lambda (u) (sd-hex (up:update-operator-id u))) (reverse (nd::record-updates-of (base next w) :dispute-acquire)))
                 "acquires" (map 'vector #'up:update-seq (reverse (nd::record-updates-of (base next w) :dispute-acquire)))
                 "quorum_begins" (vector (up:update-seq qb1) (up:update-seq qb))
                 "dispute" (let ((d (apply #'w:json-object facts))) (setf (gethash "respectful" d) nil) d)   ; NIL is JSON false
                 "updates" (map 'vector (lambda (u) (sd-hex (up:encode-update u))) *sd-updates*)
                 "txs" (sd-txs w)))
      (format t "~&wrote ~a updates~%" (length *sd-updates*)))))
(uiop:quit 0)
