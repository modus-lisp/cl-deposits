;;;; inspect/gen-acquire-author.lisp — writes inspect/vectors/acquire_author.json, shared with
;;;; deposits-rust: whose DisputeAcquire a confirmed claim binds (DEP-06 §Phase 4 "An acquire binds
;;;; once its claim confirms").  Run after harness.lisp:
;;;;   sbcl --load inspect/harness.lisp --load inspect/gen-acquire-author.lisp
;;;; Every claim is a real one: its input 0 verifies under consensus against the lottery it spends.
(in-package #:cl-deposits.test)
(load (merge-pathnames "acquire-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(defvar *aa-drawn* 0)
(defun nd::random-aux () (u:sha256 (hx (format nil "~8,'0x" (incf *aa-drawn*)))))   ; a vector, not a wallet

(defun aa-priv (i) (tk (w:even-y-privkey (tk (+ 515151515151 (* i 1000000007))))))
(defun aa-pub (i) (up:compressed-pubkey (aa-priv i)))
(defun aa-x (i) (up:x-only (aa-pub i)))
(defun aa-spk (i) (lot:key-path-spk (aa-x i)))
(defun aa-hash (name) (u:sha256 (u:ascii->bytes name)))
(defun aa-parse (tx) (btx:parse-tx (cl-consensus.wire:make-reader (btx:serialize-tx tx))))
(defun aa-txid (b) (u:bytes->hex (reverse b)))
(defun aa-preimage (i) (lot:derive-preimage (aa-hash (format nil "preimage ~a" i))))

(defun aa-tx (inputs outputs &optional stacks)
  "INPUTS: (txid vout sequence); OUTPUTS: (sats . spk); STACKS: input witnesses."
  (aa-parse (btx:make-tx :version 2 :locktime 0 :segwit-p t
                         :inputs (loop for (id vout seq) in inputs collect (btx:make-txin :prev-hash id :prev-index vout :script (u:octets) :sequence seq))
                         :outputs (loop for (v . spk) in outputs collect (btx:make-txout :value v :script spk))
                         :witnesses (loop for i from 0 below (length inputs) collect (or (nth i stacks) (list (make-array 64 :element-type '(unsigned-byte 8) :initial-element 1)))))))

(defvar *aa-vault* (aa-hash "vault"))
(defvar *aa-voters* '(101 102 103))
(defvar *aa-sats* 1000000)

(defun aa-lottery (members)
  (lot:build-lottery (loop for i in members collect (lot:make-participant :pubkey (aa-x i) :commitment (lot:commitment-of (aa-preimage i)) :target "t"))
                     (mapcar #'aa-x *aa-voters*) 2))
(defun aa-who (l) "The members of L by number, in its order."
  (loop for p in (lot:lottery-participants l) collect (find (lot:participant-pubkey p) '(1 2 3 4 5 6 7) :key #'aa-x :test #'equalp)))
(defun aa-sigs (tx prevouts leaf signers)
  (loop for k in (lot::sorted-keys (mapcar #'aa-x *aa-voters*))
        for v = (find k *aa-voters* :key #'aa-x :test #'equalp)
        collect (and (member v signers) (secp:schnorr-sign (aa-priv v) (rot:tier-sighash tx 0 prevouts leaf)))))
(defun aa-confiscation (l) (aa-tx (list (list *aa-vault* 0 #xfffffffd)) (list (cons *aa-sats* (lot:lottery-spk l)))))

(defun aa-spend (l from &key revealers target (coll t) tier extra (sequence nil))
  "A spend of output 0 of FROM, lottery L's: by its draw over REVEALERS (default all its members), or
   through recovery TIER.  (values tx claimant).  TARGET: output 0's script (default: the claimant's)."
  (let* ((who (aa-who l)) (idx (if revealers (loop for m in who for i from 0 when (member m revealers) collect i) (loop for i below (length who) collect i)))
         (full (= (length idx) (length who))) (pre (loop for i in idx collect (aa-preimage (nth i who))))
         (winner (if tier nil (nth (nth (if (= (length who) 1) 0 (lot:calculate-winner pre)) idx) who)))
         (leaf (nth (cond (tier (lot::recovery-leaf-index l tier)) (full 0) (t (lot:subset-leaf-index l idx))) (lot:lottery-leaves l)))
         (pledge (aa-hash (format nil "pledge ~a" winner)))
         (inputs (cons (list (btx:tx-txid from) 0 (or sequence (if full #xfffffffd 72))) (and coll (list (list pledge 0 #xfffffffd)))))
         (outputs (cons (cons (- *aa-sats* 5000) (or target (aa-spk winner))) extra))
         (prevouts (coerce (cons (cons *aa-sats* (lot:lottery-spk l)) (and coll (list (cons 50000 (aa-spk (or winner 1)))))) 'vector))
         (bare (aa-tx inputs outputs))
         (sig (and winner (secp:schnorr-sign (aa-priv winner) (rot:tier-sighash bare 0 prevouts leaf))))
         (stack (cond (tier (lot:recovery-witness l tier (aa-sigs bare prevouts leaf (subseq *aa-voters* 0 2))))
                      (full (lot:claim-witness l sig pre))
                      (t (lot:subset-witness l idx sig pre (aa-sigs bare prevouts leaf (subseq *aa-voters* 0 2))))))
         (signed (aa-tx inputs outputs (list stack))))
    (unless (rot:verify-spend signed 0 prevouts) (error "the spend does not verify under consensus"))
    (values signed winner pledge)))

(defvar *aa-cases* '())
(defun aa-flag (object key value)
  "OBJECT with KEY true or false (JSON-OBJECT omits NIL)."
  (setf (gethash key object) (and value t))
  object)
(defun aa-case (name txs claim author expect &key (round 0) custodian claimant (min-round 0) targets pledges unconfirmed strip (vaults (list *aa-vault*)))
  "AUTHOR's DisputeAcquire names CLAIM, with TXS what the judge's chain shows."
  (push (aa-flag (w:json-object
         "name" name
         "vaults" (map 'vector (lambda (v) (w:json-object "txid" (aa-txid v) "vout" 0)) vaults)
         "txs" (map 'vector (lambda (tx) (aa-flag (w:json-object "hex" (u:bytes->hex (btx:serialize-tx tx :witness (not (eq tx strip))))) "confirmed" (not (eq tx unconfirmed)))) txs)
         "claim_txid" (aa-txid (btx:tx-txid claim))
         "author" (u:bytes->hex (aa-pub author)) "new_custodian" (u:bytes->hex (aa-pub (or custodian author)))
         "declared_targets" (map 'vector (lambda (s) (u:bytes->hex s)) targets)
         "declared_pledges" (map 'vector (lambda (p) (format nil "~a:0" (aa-txid p))) pledges)
         "claimant" (if claimant (u:bytes->hex (aa-x claimant)) "")
         "min_round" min-round "reason" expect "round" round)
         "moves_custody" (and (string= expect "binds") (>= round min-round)))
        *aa-cases*))

(let* ((l (aa-lottery '(1 2 3))) (c (aa-confiscation l)))
  (multiple-value-bind (claim w pledge) (aa-spend l c)
    (let ((loser (first (remove w '(1 2 3)))) (txs (list c claim)))
      (aa-case "own claim, every participant revealed" txs claim w "binds" :round 1 :claimant w :targets (list (aa-spk w)) :pledges (list pledge))
      (aa-case "another's claim: a loser names the winner's" txs claim loser "others-claim" :claimant w :targets (list (aa-spk loser)))
      (aa-case "copied address: the loser's later arm declared the winner's target_reserves" txs claim loser "others-claim" :claimant w :targets (list (aa-spk loser) (aa-spk w)))
      (aa-case "copied collateral: the loser's later arm declared the winner's outpoint" txs claim loser "others-claim" :claimant w :targets (list (aa-spk loser)) :pledges (list pledge))
      (aa-case "copied both" txs claim loser "others-claim" :claimant w :targets (list (aa-spk w)) :pledges (list pledge))
      (aa-case "someone in no lottery" txs claim 9 "others-claim" :claimant w)
      (aa-case "the winner's claim, naming another custodian" txs claim w "others-claim" :claimant w :custodian loser)
      (aa-case "own claim after its own yield" txs claim w "binds" :round 1 :claimant w :min-round 1)
      (aa-case "another's claim after its own yield" txs claim loser "others-claim" :claimant w :min-round 1)
      (aa-case "own claim of round 1 after its own yield of round 2" txs claim w "binds" :round 1 :claimant w :min-round 2)
      (aa-case "own claim, unconfirmed" txs claim w "unconfirmed" :claimant w :unconfirmed claim)
      (aa-case "own claim, its witness unknown to the judge" txs claim w "unconfirmed" :strip claim)
      (aa-case "own claim of another dispute's lottery" txs claim w "not-this-lottery" :claimant w :vaults (list (aa-hash "another vault")))
      ;; what the claim pays and spends is its signer's choice: neither says who it is
      (multiple-value-bind (odd w2) (aa-spend l c :target (aa-spk loser) :coll nil)
        (aa-case "own claim paying a loser's address, with no collateral" (list c odd) odd w2 "binds" :round 1 :claimant w2)
        (aa-case "that loser, whose address it pays" (list c odd) odd loser "others-claim" :claimant w2 :targets (list (aa-spk loser))))))
  (multiple-value-bind (claim w) (aa-spend l c :revealers '(1 3))
    (aa-case "own claim through a revealer-subset leaf" (list c claim) claim w "binds" :round 1 :claimant w)
    (aa-case "the other revealer" (list c claim) claim (first (remove w '(1 3))) "others-claim" :claimant w)
    (aa-case "the one that withheld" (list c claim) claim 2 "others-claim" :claimant w))
  (let ((claim (aa-spend l c :revealers '(2))))
    (aa-case "own claim, the sole revealer" (list c claim) claim 2 "binds" :round 1 :claimant 2)
    (aa-case "a withholder names the sole revealer's" (list c claim) claim 1 "others-claim" :claimant 2))
  ;; round 2: nobody revealed, the voters moved the output on, others armed
  (let* ((l2 (aa-lottery '(2 3 4 5))) (r (aa-spend l c :tier 0 :coll nil :target (lot:lottery-spk l2) :sequence 144)))
    (aa-case "the re-arm spend itself" (list c r) r 1 "not-a-claim")
    (setf *aa-sats* (- *aa-sats* 5000))
    (multiple-value-bind (claim w) (aa-spend l2 r)
      (aa-case "later round: own claim of round 2" (list c r claim) claim w "binds" :round 2 :claimant w)
      (aa-case "later round: own claim of round 2 after its own yield of it" (list c r claim) claim w "binds" :round 2 :claimant w :min-round 2)
      (aa-case "later round: a loser of round 2" (list c r claim) claim (first (remove w '(2 3 4 5))) "others-claim" :claimant w)
      (aa-case "later round: an armer of round 1 alone" (list c r claim) claim 1 "others-claim" :claimant w))
    (incf *aa-sats* 5000))
  ;; spends of the lottery output by no participant
  (let ((s (aa-spend l c :tier 0 :coll nil :target (aa-spk 1) :sequence 200)))
    (aa-case "the voters' recovery leaf pays a participant: no claim" (list c s) s 1 "not-a-claim"))
  (let ((s (aa-spend l c :tier 0 :coll nil :target (aa-spk 1) :extra (list (cons 1000 (aa-spk 2))) :sequence 144)))
    (aa-case "the same with a second output" (list c s) s 1 "not-a-claim")))
;; a sole participant takes it by its signature alone
(let* ((l (aa-lottery '(6))) (c (aa-confiscation l)) (claim (aa-spend l c)) (bare (aa-spend l c :coll nil)))
  (aa-case "sole participant: own claim" (list c claim) claim 6 "binds" :round 1 :claimant 6)
  (aa-case "sole participant: own claim, no collateral" (list c bare) bare 6 "binds" :round 1 :claimant 6)
  (aa-case "sole participant: another's" (list c claim) claim 1 "others-claim" :claimant 6))
(let* ((l (aa-lottery '(1 2 3 4 5 6 7))) (c (aa-confiscation l)))
  (multiple-value-bind (claim w) (aa-spend l c)
    (aa-case "seven participants: own claim" (list c claim) claim w "binds" :round 1 :claimant w)
    (aa-case "seven participants: another's" (list c claim) claim (first (remove w '(1 2 3 4 5 6 7))) "others-claim" :claimant w))
  (multiple-value-bind (claim w) (aa-spend l c :revealers '(1 2 4 5 7))
    (aa-case "seven participants, five revealers: own claim" (list c claim) claim w "binds" :round 1 :claimant w)))
;; The operator rotated the vault, twice: output 0 of a spend of the vault, spent in turn, and no lottery.
(let* ((v1 (aa-tx (list (list *aa-vault* 0 #xfffffffd)) (list (cons *aa-sats* (aa-spk 8)))))
       (v2 (aa-tx (list (list (btx:tx-txid v1) 0 #xfffffffd)) (list (cons *aa-sats* (aa-spk 8)))
                  (list (list (make-array 64 :element-type '(unsigned-byte 8) :initial-element 1)
                              (u:cat (lot::pushb (aa-x 8)) (u:octets #xac #x69) (lot::pushb (aa-x 101)) (u:octets #xac)) (make-array 33 :element-type '(unsigned-byte 8) :initial-element #xc0))))))
  (aa-case "a rotation of the rotated vault, named as a claim" (list v1 v2) v2 1 "not-a-claim"))

;;; The theft whole: every update the relays hold of a ledger whose lottery a member lost, yielded
;;; and then "acquired" by naming the winner's claim, its branch the deeper.
(defvar *aa-ledger*
  (let* ((nd::*acquisition-membership-blocks* 100) (nd::*acquisition-consent-margin* 72) (w (acquired-world "thief")) (win (winner w)) (id (w-id w)) (lid (u:hex->bytes id)) (thief (first (remove win (rest (w-nodes w)))))
         (acq (nd::fork-op (nd:find-fork win id (nd:node-pubkey win)) :dispute-acquire)) (o (op:update-op acq))
         (tf (nd:find-fork thief id (nd:node-pubkey thief))) (tip (nd::tip tf))
         (ops (cons (append (list :type :dispute-acquire :new-custodian (nd:node-pubkey thief))
                            (loop for k in '(:claim-txid :new-reserves-address :confiscation-txid) append (list k (op:field o k))))
                    (loop for i from 1 to 12 collect (list :type :quorum-join :operator-id (nd:node-pubkey win) :ledger-id "x" :membership-expires (+ *height* i)))))
         (false (loop for op in ops
                      collect (let ((u (up:make-signed-update :operator-id (nd:node-pubkey thief) :ledger-id lid :seq (1+ (up:update-seq tip)) :prev-hash (up:chain-hash tip)
                                                              :message (op:encode-operation op) :block-height *height* :block-hash (aa-hash (format nil "block ~a" *height*)))))
                                (up:sign-operator u (nd::node-priv thief)) (setf tip u))))
         (at-acquire (nd::ledger-updates-from-relays (first (w-nodes w)) id))
         (held (let ((out (add-outsider w 50)))
                 (declare (ignore out)) (drive-all w 5) (unless (settled-p w win) (error "the winner did not rotate"))
                 (append at-acquire (remove-if (lambda (u) (find (up:encode-update u) at-acquire :key #'up:encode-update :test #'equalp))
                                               (nd::ledger-updates-from-relays (first (w-nodes w)) id))))))
    (w:json-object "ledger_id" id "custodian" (u:bytes->hex (nd:node-pubkey win)) "thief" (u:bytes->hex (nd:node-pubkey thief))
                   "acquire_sequence" (up:update-seq acq) "at_acquire" (length at-acquire)
                   "updates" (map 'vector (lambda (u) (u:bytes->hex (up:encode-update u))) held)
                   "false_updates" (map 'vector (lambda (u) (u:bytes->hex (up:encode-update u))) false)
                   "txs" (coerce (loop for e in (sort (loop for e being the hash-values of (w-txs w) when (second e) collect e)
                                                      (lambda (a b) (or (< (second a) (second b)) (and (= (second a) (second b)) (u:bytes< (btx:tx-txid (first a)) (btx:tx-txid (first b)))))))
                                       collect (w:json-object "height" (second e) "hex" (u:bytes->hex (btx:serialize-tx (first e)))))
                                 'vector))))

(with-open-file (o (vector-path "acquire_author.json") :direction :output :if-exists :supersede)
  (write-string (w:json (w:json-object
                         "description" "DEP-06 Phase 4, whose DisputeAcquire a confirmed claim binds: its author's, read from the claim's own witness (the revealed leaf names its members, and with the preimages the one that could sign). cases: author signed an acquire naming claim_txid and new_custodian; txs are what the judge's chain shows (consensus serialisation, each claim's input 0 valid), vaults the disputed vault's outpoints; declared_targets and declared_pledges are what the author's arms declared, which nothing reads; claimant is the x-only key the witness gives; min_round the bound an own earlier yield sets. ledger: every update the relays hold of a won dispute (the first at_acquire of them before the winner rotated its vault), and false_updates a loser signs after its own yield: whoever judges them follows custodian, whichever branch is the deeper. Generated by cl-deposits inspect/gen-acquire-author.lisp."
                         "cases" (coerce (reverse *aa-cases*) 'vector) "ledger" *aa-ledger*)) o)
  (terpri o))
(format t "~&wrote ~a cases~%" (length *aa-cases*))
(uiop:quit 0)
