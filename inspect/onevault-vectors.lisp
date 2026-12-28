;;;; inspect/onevault-vectors.lisp — what the DEP-23 fold vectors are made of: one ledger, built
;;;; update by update with fixed keys and nonces, so the same bytes come out of every run.
;;;; gen-onevault-vectors.lisp writes the files from it; onevault-vector-test.lisp checks the files
;;;; against the fold and against what this file would write today.
;;;;
;;;; The ledger: an operator, members 1 2 3, standbys 4 5.  One deposit holds 50,000 sats.  The
;;;; operator falls silent at height 120 and is removed as inactive at 264.  The round's deciding
;;;; block is at D = 270, so D + s = 414 and D + 2s + w = 702.  Each expectation below is written
;;;; out by hand, never asked of the fold.

(in-package #:cl-deposits.test)

(defstruct (vv (:constructor %vv)) (ledger (lg:make-ledger)) (updates '()) id)

(defun vv-priv (n) (tk (+ 4100000007 (* n 123456791))))
(defun vv-pub (n) (up:compressed-pubkey (vv-priv n)))
(defun vv-hex (b) (u:bytes->hex b))
(defun vv-block (h) (u:sha256 (u:int->be (+ 23000000 h) 4)))
(defun vv-fork (w) (%vv :ledger (lg:copy-ledger (vv-ledger w)) :updates (copy-list (vv-updates w)) :id (vv-id w)))
(defun vv-tip-hash (w) (lg:ledger-chain-tip (vv-ledger w)))

(defun vv-update (w by height o &optional cosigners)
  "The next update of W's ledger, not applied: O signed by key BY at HEIGHT over COSIGNERS, each
   citing a ledger of its own."
  (let ((u (up:make-signed-update :operator-id (vv-pub by) :ledger-id (vv-id w) :seq (1+ (lg:ledger-sequence (vv-ledger w)))
                                  :prev-hash (vv-tip-hash w) :block-height height :block-hash (vv-block height)
                                  :message (op:encode-operation o))))
    (dolist (c cosigners) (push (up:sign-cosignature u (vv-priv c) (vv-pub c) (u:sha256 (vv-pub c))) (up:update-cosignatures u)))
    (up:sign-operator u (vv-priv by))
    u))

(defun vv-take (w u) (lg:apply-update (vv-ledger w) u) (push u (vv-updates w)) u)
(defun vv-do (w by height o &optional cosigners) (vv-take w (vv-update w by height o cosigners)))

(defun vv-add (key role)
  (list :type :quorum-add-member :quorum-member (vv-pub key) :quorum-member-signature (u:cat (u:sha256 (vv-pub key)) (u:sha256 (vv-pub key)))
        :member-ledger-id (vv-hex (u:sha256 (vv-pub key))) :role role :succession-max 100000000000
        :member-response (tlv:encode (list (cons 7 (let ((n "one-vault-v10")) (u:cat (u:octets (length n)) (u:ascii->bytes n))))))))
(defun vv-drop (key)
  (list :type :quorum-remove-member :quorum-member (vv-pub key) :operator-signature (u:cat (u:sha256 (vv-pub key)) (u:sha256 (vv-pub key)))))
(defun vv-begin (w members standbys amount collateral)
  (list :type :quorum-begin :reserves-id "vault" :spending-txid (u:sha256 (vv-tip-hash w)) :new-outpoint-txid (u:sha256 (vv-tip-hash w))
        :new-outpoint-vout 0 :amount amount :quorum-expiry 5000 :ledger-hash (vv-tip-hash w) :quorum-members (mapcar #'vv-pub members)
        :collateral-amount collateral :protocol-version "one-vault-v10" :quorum-standbys (mapcar #'vv-pub standbys)))
(defun vv-seat (removal deciding)
  (list :type :operator-seat :removal-hash (up:content-hash removal) :deciding-block-hash (vv-block deciding) :deciding-block-height deciding))
(defun vv-inactive (w splice-msats)
  "The removal of W's operator as inactive, as its books stand; a vault with no collateral splices its fee in."
  (let* ((l (vv-ledger w)) (plan (ov:ledger-removal-plan l :absent nil 5 splice-msats)))
    (append (list :type :quorum-removal :reserves-id "vault after the removal" :spending-txid (u:sha256 (vv-tip-hash w))
                  :new-outpoint-txid (u:sha256 (vv-tip-hash w)) :new-outpoint-vout 0
                  :amount (ov:plan-reserves-msats plan) :collateral-amount (ov:plan-collateral-msats plan) :ledger-hash (vv-tip-hash w)
                  :quorum-members (mapcar #'lg:member-pubkey (lg:ledger-quorum-members l))
                  :quorum-standbys (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys l))
                  :vacate-reason 2 :vacate-height (lg:ledger-last-height l))
            (when (plusp splice-msats)
              (list :splice-in-outpoint (u:cat (u:sha256 (hx "5911ce")) (u:int->be 0 4)) :splice-in-amount splice-msats)))))

(defun vv-world ()
  "(values vacant seated four-staged full-staged winner others removal): the ledger at four points
   of its life, the key the draw seats, the other two members, and the removal that vacated it."
  (let* ((w (%vv :id (op:compute-ledger-id (vv-pub 0) "genesis:onevault-vectors" 100)))
         (desc (format nil "pk(~a)" (vv-hex (vv-pub 9)))) (dep (op:deposit-id desc)))
    (vv-do w 0 100 (list :type :ledger-open :operator-id (vv-pub 0) :reserves-id "genesis:onevault-vectors" :genesis-block 100
                         :reserves-amount 0 :collateral-amount 0))
    (loop for k in '(1 2 3 4 5) for role in '(0 0 0 1 1) do (vv-do w 0 100 (vv-add k role)))
    (vv-do w 0 110 (vv-begin w '(1 2 3) '(4 5) 80000000 20000000) '(1 2 3))
    (flet ((filled (o height) (lg:fill-balance-commitments (vv-ledger w) o height (1+ (lg:ledger-sequence (vv-ledger w))))))
      (vv-do w 0 120 (filled (list :type :deposit-open :deposit-id dep :descriptor desc) 120) '(1 2))
      (vv-do w 0 120 (filled (list :type :onchain-credit :txid (u:sha256 (hx "c0ffee")) :vout 0 :deposit-id dep :amount 50000000
                                   :funding-address (cl-consensus.encoding:segwit-encode "tb" 1 (up:x-only (vv-pub 9))))
                             120)
             '(1 2)))
    (let* ((removal (vv-do w 1 264 (vv-inactive w 0) '(1 2 3)))
           (vacant (vv-fork w))
           (winner (position (ov:draw-winner (vv-id w) (vv-block 270) (mapcar #'vv-pub '(1 2 3))) (mapcar #'vv-pub '(0 1 2 3)) :test #'equalp))
           (others (remove winner '(1 2 3))))
      (vv-do w winner 273 (vv-seat removal 270) (cons winner others))
      (let ((seated (vv-fork w)))
        ;; the winner stages the other two members, a key new to the vault and one standby
        (loop for k in (append others '(6 4)) for role in '(0 0 0 1) do (vv-do w winner 280 (vv-add k role) others))
        (let ((four (vv-fork w)))
          (vv-do w winner 413 (vv-add 5 1) (cons winner others))
          (values vacant seated four w winner others removal))))))

;;; ---------------------------------------------------------------------------
;;; The cases

(defun vv-passed-over-cases ()
  "DEP-23 §8.1, §8.5 as the fold's rule: ((name prefix update conforming) ...)."
  (multiple-value-bind (vacant seated four full winner others removal) (vv-world)
    (declare (ignore seated))
    (let* ((rotation-keys (append others '(6))) (a (first others)) (b (second others))
           (all (list* winner 4 5 others))
           (completed-late (let ((w (vv-fork four))) (vv-do w winner 413 (vv-add 5 1) (cons winner others)) (vv-do w winner 413 (vv-drop 5) others) w)))
      (flet ((c (name prefix w u ok) (list name prefix (vv-updates w) u ok)))
        (list (c "the winner's OperatorSeat, signed a block before D + s" "vacant" vacant (vv-update vacant winner 413 (vv-seat removal 270) (cons winner others)) t)
              (c "its OperatorSeat signed at D + s: the round had ended" "vacant" vacant (vv-update vacant winner 414 (vv-seat removal 270) (cons winner others)) nil)
              (c "the key that completes its staging, signed a block before D + s" "four_staged" four (vv-update four winner 413 (vv-add 5 1) (cons winner others)) t)
              (c "the same key signed at D + s: by D + s is exclusive" "four_staged" four (vv-update four winner 414 (vv-add 5 1) (cons winner others)) nil)
              (c "a staging update at D + s by a winner with four keys staged" "four_staged" four (vv-update four winner 414 (vv-drop 4) others) nil)
              (c "a staging complete and undone below D + s, completed again at D + s" "completed_and_undone" completed-late
                 (vv-update completed-late winner 414 (vv-add 5 1) (cons winner others)) nil)
              (c "staged in time, the winner stages on past D + s" "full_staged" full (vv-update full winner 500 (vv-drop 5) others) t)
              (c "and records its rotation a block before D + 2s + w" "full_staged" full
                 (vv-update full winner 701 (vv-begin full rotation-keys '(4 5) 50000000 12500000) all) t)
              (c "its rotation signed at D + 2s + w" "full_staged" full
                 (vv-update full winner 702 (vv-begin full rotation-keys '(4 5) 50000000 12500000) all) nil)
              (c "a staging update at D + 2s + w" "full_staged" full (vv-update full winner 702 (vv-drop 5) others) nil)
              (c "the next round's OperatorSeat, over a winner passed over at D + s" "four_staged" four
                 (vv-update four a 417 (vv-seat removal 414) (list a b 4)) t)
              (c "a removal of the passed-over winner as inactive, recorded by a key of the vault" "four_staged" four
                 (vv-update four a 500 (vv-inactive four 5000000) (list a b 4)) t))))))

(defun vv-staging-cases ()
  "DEP-23 §8.4, who signs a drawn operator's staging: ((name prefix update required signers final) ...).
   SIGNERS is :vault (its five keys) or :members (the three)."
  (multiple-value-bind (vacant seated four full winner others) (vv-world)
    (declare (ignore vacant))
    (let ((a (first others)) (b (second others)))
      (flet ((c (name prefix w o cosigners required signers final)
               (list name prefix (vv-updates w) (vv-update w winner 300 o cosigners) required signers final)))
        (list (c "the key that completes the staging, signed by the other two members" "four_staged" four (vv-add 5 1) (list a b) 3 :vault nil)
              (c "by them and the winner's own key" "four_staged" four (vv-add 5 1) (list winner a b) 3 :vault t)
              (c "by the winner and the two standbys: no member but itself" "four_staged" four (vv-add 5 1) (list winner 4 5) 3 :vault t)
              (c "by a member and a standby" "four_staged" four (vv-add 5 1) (list a 4) 3 :vault nil)
              (c "by two members and a key that is not the vault's" "four_staged" four (vv-add 5 1) (list a b 6) 3 :vault nil)
              (c "a fifth key that is the winner's own completes nothing: the members sign it" "four_staged" four (vv-add winner 1) (list a b) 2 :members t)
              (c "the first key staged: the members" "seated" seated (vv-add a 0) (list a b) 2 :members t)
              (c "the first key staged, signed by the two standbys" "seated" seated (vv-add a 0) (list 4 5) 2 :members nil)
              (c "a key staged again in a full quorum completes it again" "full_staged" full (vv-add 5 1) (list a b) 3 :vault nil)
              (c "an update that leaves a full quorum short: the members" "full_staged" full (vv-drop 5) (list a b) 2 :members t))))))

;;; DEP-23 §4, §10: a record short of its signatures is a draft, and a record that has them and
;;; breaks a rule is non-conforming.

(defun vv-draft-world ()
  "(values operating restaged vacant removal winner others): the ledger with its first vault and one
   deposit; the same after its operator staged the five keys again at height 400, key 6 in the place
   of standby 5; and the ledger vacated at 264, with the removal that vacated it."
  (let* ((w (%vv :id (op:compute-ledger-id (vv-pub 0) "genesis:onevault-vectors" 100)))
         (desc (format nil "pk(~a)" (vv-hex (vv-pub 9)))) (dep (op:deposit-id desc)))
    (vv-do w 0 100 (list :type :ledger-open :operator-id (vv-pub 0) :reserves-id "genesis:onevault-vectors" :genesis-block 100
                         :reserves-amount 0 :collateral-amount 0))
    (loop for k in '(1 2 3 4 5) for role in '(0 0 0 1 1) do (vv-do w 0 100 (vv-add k role)))
    (vv-do w 0 110 (vv-begin w '(1 2 3) '(4 5) 80000000 20000000) '(1 2 3))
    (flet ((filled (o height) (lg:fill-balance-commitments (vv-ledger w) o height (1+ (lg:ledger-sequence (vv-ledger w))))))
      (vv-do w 0 120 (filled (list :type :deposit-open :deposit-id dep :descriptor desc) 120) '(1 2))
      (vv-do w 0 120 (filled (list :type :onchain-credit :txid (u:sha256 (hx "c0ffee")) :vout 0 :deposit-id dep :amount 50000000
                                   :funding-address (cl-consensus.encoding:segwit-encode "tb" 1 (up:x-only (vv-pub 9))))
                             120)
             '(1 2)))
    (let ((operating (vv-fork w)) (restaged (vv-fork w)))
      (loop for k in '(1 2 3 4 6) for role in '(0 0 0 1 1) do (vv-do restaged 0 400 (vv-add k role) '(1 2)))
      (let* ((removal (vv-do w 1 264 (vv-inactive w 0) '(1 2 3)))
             (winner (position (ov:draw-winner (vv-id w) (vv-block 270) (mapcar #'vv-pub '(1 2 3))) (mapcar #'vv-pub '(0 1 2 3)) :test #'equalp)))
        (values operating restaged w removal winner (remove winner '(1 2 3)))))))

(defun vv-draft-cases ()
  "((name prefix prefix-updates update required final conforming accused-cosigner) ...).  REQUIRED is
   the number of signatures the record needs, FINAL whether it carries them, CONFORMING whether
   the ledger's rules take it; ACCUSED-COSIGNER (QuorumBegin cases) a key whose cosignature it carries."
  (multiple-value-bind (operating restaged vacant removal winner others) (vv-draft-world)
    (progn
      (flet ((c (name prefix w u required final conforming &optional cosigner)
               (list name prefix (vv-updates w) u required final conforming cosigner))
             (rotation (height cosigners) (vv-update restaged 0 height (vv-begin restaged '(1 2 3) '(4 6) 80000000 20000000) cosigners))
             (over (o) (let ((o (copy-list o))) (incf (getf o :amount) 1000) o)))
        (list (c "a QuorumBegin that seats a new key, with its notice and its four signatures" "restaged" restaged (rotation 700 '(1 2 3 4)) 4 t t 2)
              (c "the same with three signatures: a draft" "restaged" restaged (rotation 700 '(1 2 3)) 4 nil t 2)
              (c "a QuorumBegin whose new key was staged 56 blocks before the exit cutoff, with its four signatures" "restaged" restaged
                 (rotation 600 '(1 2 3 4)) 4 t nil 2)
              (c "the same with three signatures: a draft, whatever else is wrong with it" "restaged" restaged (rotation 600 '(1 2 3)) 4 nil nil 2)
              (c "the same with the operator's signature alone" "restaged" restaged (rotation 600 '()) 4 nil nil)
              (c "the same signed by three keys of the vault and one that is not" "restaged" restaged (rotation 600 '(1 2 3 7)) 4 nil nil 2)
              (c "a QuorumRemoval of the inactive operator with its three signatures" "operating" operating
                 (vv-update operating 1 264 (vv-inactive operating 0) '(1 2 3)) 3 t t)
              (c "the same with two: a draft" "operating" operating (vv-update operating 1 264 (vv-inactive operating 0) '(1 2)) 3 nil t)
              (c "a QuorumRemoval that names 1000 msat more than its vault holds, with its three signatures" "operating" operating
                 (vv-update operating 1 264 (over (vv-inactive operating 0)) '(1 2 3)) 3 t nil)
              (c "the same with two: a draft" "operating" operating (vv-update operating 1 264 (over (vv-inactive operating 0)) '(1 2)) 3 nil nil)
              (c "the drawn key's OperatorSeat with its three signatures" "vacant" vacant
                 (vv-update vacant winner 273 (vv-seat removal 270) (cons winner others)) 3 t t)
              (c "its OperatorSeat signed at D + s = 414, when its round had ended, with three signatures" "vacant" vacant
                 (vv-update vacant winner 414 (vv-seat removal 270) (cons winner others)) 3 t nil)
              (c "the same with two: a draft" "vacant" vacant (vv-update vacant winner 414 (vv-seat removal 270) others) 3 nil nil))))))

(defun vv-draft-verdicts (prefix-updates u cosigner)
  "(values operator-proof cosigner-proof): whether U, after PREFIX-UPDATES (newest first), proves its
   recorder a NonConformingUpdate, and COSIGNER a NonConformingCosignature under the vault's record."
  (let ((history (reverse prefix-updates))
        (governing (find-if (lambda (p) (member (op:update-type p) '(:quorum-begin :quorum-removal))) prefix-updates)))
    (values (and (fr:verify-non-conforming-update (fr:make-non-conforming-update-proof (up:update-operator-id u) (up:update-ledger-id u) u) history) t)
            (and cosigner
                 (fr:verify-non-conforming-cosignature
                  (fr:make-non-conforming-cosignature-proof (vv-pub cosigner) (u:sha256 (vv-pub cosigner)) u (up:update-seq governing)) history)
                 t))))

(defun vv-draft-text ()
  (let ((cases (vv-draft-cases)))
    (format nil "{~%  \"description\": ~s,~%  \"ruleset\": \"one-vault-v10\", \"key_notice_blocks\": 144,~%  \"prefixes\": ~a,~%  \"cases\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
            "DEP-23 4 and 10 (one-vault-v10): a record short of its signatures is a draft, and a record that has them and breaks a rule is non-conforming. Each case is one record (DEP-02 TLV, hex) after the updates of its prefix (oldest first). required is the number of signatures DEP-23 4 asks of it, by distinct keys of the vault (a cosignature by any other key counts for nothing, and the record is refused); final is whether it carries them; conforming is whether the ledger's rules take it. A replica takes a record only if it is final and conforming. A record that is not final is refused and nobody is accused: it is no evidence against its recorder or against a key that cosigned it, whatever else is wrong with it. operator_proof (QuorumBegin cases) is the verdict on a NonConformingUpdate against the recorder with the record as its fault, and cosigner_proof the verdict on a NonConformingCosignature against cosigner, a key of the vault whose cosignature the record carries, under the vault's record at governing_seq: proven only when the record is final and breaks a rule. The QuorumBegins seat key 6, new to the vault and staged at height 400: with no exit_cutoff_height the cutoff is block_height less 144, so one signed at 600 gives 56 blocks' notice and one signed at 700 gives 156. The QuorumRemoval and OperatorSeat cases carry no proof verdict: their recorder is a key of the vault, and a NonConformingUpdate accuses a ledger's operator. cl-deposits inspect/gen-onevault-vectors.lisp."
            (vv-prefixes-json cases)
            (loop for (name prefix updates u required final conforming cosigner) in cases
                  collect (let* ((op-proof (and final (not conforming))) (co-proof op-proof))   ; by hand, never asked of the verifier
                            (format nil "{\"name\": ~s, \"prefix\": ~s, \"record\": \"~(~a~)\", \"block_height\": ~a, \"required\": ~a, \"final\": ~:[false~;true~], \"conforming\": ~:[false~;true~]~@[~a~], \"update\": \"~a\"}"
                                    name prefix (substitute #\_ #\- (symbol-name (op:update-type u))) (up:update-block-height u) required final conforming
                                    (and (eq (op:update-type u) :quorum-begin)
                                         (format nil ", \"governing_seq\": ~a, \"operator_proof\": \"~:[invalid~;proven~]\"~@[~a~]"
                                                 (up:update-seq (find-if (lambda (p) (member (op:update-type p) '(:quorum-begin :quorum-removal))) updates))
                                                 op-proof
                                                 (and cosigner (format nil ", \"cosigner\": \"~a\", \"cosigner_proof\": \"~:[invalid~;proven~]\""
                                                                       (vv-hex (vv-pub cosigner)) co-proof))))
                                    (vv-hex (up:encode-update u))))))))

;;; DEP-23 §5, §8.4, §10; DEP-06 "For NonConformingUpdate": a QuorumRemoval or an OperatorSeat that
;;; carries its signatures and breaks a rule convicts its recorder and every key that signed it.

(defun vv-removal (w case &key removed reason proofs (splice 0) vacate-height (over 0))
  "A QuorumRemoval of W's vault as its books stand: CASE is §6's, REMOVED the keys that leave,
   REASON its vacate_reason, PROOFS its removal_proofs text.  OVER: msats added to what it names."
  (let* ((l (vv-ledger w))
         (members (mapcar #'lg:member-pubkey (lg:ledger-quorum-members l)))
         (standbys (mapcar #'lg:member-pubkey (lg:ledger-quorum-standbys l)))
         (plan (ov:ledger-removal-plan l case nil (- (+ (length members) (length standbys)) (length removed)) splice)))
    (multiple-value-bind (ms ss) (lg:keys-left members standbys removed)
      (append (list :type :quorum-removal :reserves-id "vault after the removal" :spending-txid (u:sha256 (vv-tip-hash w))
                    :new-outpoint-txid (u:sha256 (vv-tip-hash w)) :new-outpoint-vout 0
                    :amount (+ over (ov:plan-reserves-msats plan)) :collateral-amount (ov:plan-collateral-msats plan) :ledger-hash (vv-tip-hash w)
                    :quorum-members ms :quorum-standbys ss)
              (when removed (list :removed-keys removed))
              (when proofs (list :removal-proofs proofs))
              (when reason (list :vacate-reason reason))
              (when vacate-height (list :vacate-height vacate-height))
              (when (plusp splice)
                (list :splice-in-outpoint (u:cat (u:sha256 (hx "5911ce")) (u:int->be 0 4)) :splice-in-amount splice))))))

(defun vv-proofs-text (&rest proofs) (format nil "[~{~a~^,~}]" (mapcar (lambda (p) (w:json (fr:proof->json p))) proofs)))

(defun vv-lapsed-proof (accused challenge-height)
  "A proof that a challenge of a spend lapsed, against key ACCUSED: its challenge is a QuorumChallenge
   that key 5 signed on a ledger of its own at CHALLENGE-HEIGHT.  Only the challenge is real: the
   cases that carry it turn on the height of the removal, never on whether the proof holds."
  (let* ((spent (u:sha256 (hx "5be9d1ed9e"))) (anchor (u:sha256 (hx "a9c402")))
         ;; version 2; one input, replaceable; one output, the anchor; no witness
         (tx (u:cat (hx "02000000") (hx "01") (u:sha256 (hx "7a0170")) (hx "00000000") (hx "00") (hx "fdffffff")
                    (hx "01") (hx "0000000000000000") (hx "22") (hx "6a20") anchor (hx "00000000")))
         (challenge (let ((u (up:make-signed-update
                              :operator-id (vv-pub 5) :ledger-id (u:sha256 (vv-pub 5)) :seq 7 :prev-hash (u:sha256 (hx "0c7a11e9"))
                              :block-height challenge-height :block-hash (vv-block challenge-height)
                              :message (op:encode-operation (list :type :quorum-challenge :challenged-ledger-id spent
                                                                  :challenged-txid (u:sha256 (u:sha256 tx)) :challenged-anchor anchor)))))
                      (up:sign-operator u (vv-priv 5))
                      u)))
    (list :type :unauthorized-vault-spend :accused (vv-hex (vv-pub accused)) :ledger-id (vv-hex (u:sha256 (vv-pub accused)))
          :evidence (list :spent-ledger-id (vv-hex spent) :governing-quorumbegin-seq 6 :spend-tx-hex (vv-hex tx)
                          :spend-block-hash (vv-block (- challenge-height 2)) :prevouts (list (format nil "100000:5120~a" (vv-hex anchor)))
                          :challenge-update (vv-hex (up:encode-update challenge)) :lapse-block-hash (vv-block (+ challenge-height 72))))))

(defun vv-fault-cases ()
  "((name prefix prefix-updates update fold rule recorder-proof window cosigner) ...).  FOLD: whether
   the ledger's fold takes the record; RULE the rule of the fold it breaks; RECORDER-PROOF the
   verdict on a NonConformingUpdate against its recorder (:proven :invalid :unknown); WINDOW, when
   given, the spent ledger's window as the verifier knows it (:none: it cannot tell); COSIGNER a key
   whose cosignature it carries."
  (multiple-value-bind (operating restaged gone removal) (vv-draft-world)
    (declare (ignore restaged gone removal))
    (multiple-value-bind (vacant seated four full winner others vacating) (vv-world)
      (declare (ignore full))
      (let* ((a (first others)) (b (second others))
             (credit (first (vv-updates operating)))
             ;; the operator signs two updates onto its tip
             (twice (fr:make-equivocation-proof (vv-pub 0) (vv-id operating) (vv-update operating 0 130 (vv-add 6 1)) (vv-update operating 0 130 (vv-add 7 1))))
             ;; an update of the operator's that conforms, called a fault
             (honest (fr:make-non-conforming-update-proof (vv-pub 0) (vv-id operating) credit))
             ;; the same two, by an operator that never operated this ledger
             (stranger (fr:make-equivocation-proof (vv-pub 7) (vv-id operating) (vv-update operating 7 130 (vv-add 6 1)) (vv-update operating 7 130 (vv-add 7 1))))
             (lapsed (vv-lapsed-proof 3 300))
             ;; the seated winner signs two updates onto its seat
             (winner-twice (fr:make-equivocation-proof (vv-pub winner) (vv-id seated) (vv-update seated winner 280 (vv-add a 0)) (vv-update seated winner 280 (vv-add b 0)))))
        (flet ((c (name prefix w u fold rule proof &optional window cosigner) (list name prefix (vv-updates w) u fold rule proof window cosigner))
               (inactive (&rest keys) (apply #'vv-removal operating :absent :reason 2 :vacate-height 120 keys))
               (key-3 (height) (vv-update operating 1 height (vv-removal operating :stays :removed (list (vv-pub 3)) :proofs (vv-proofs-text lapsed)) '(1 2 4)))
               (fraud (proof) (vv-update operating 1 130 (vv-removal operating :fraud :reason 1 :proofs (vv-proofs-text proof)) '(1 2 3))))
          (list
           ;; ---- the rules of the fold
           (c "a QuorumRemoval of the inactive operator, signed at 264 by three keys of the vault" "operating" operating
              (vv-update operating 1 264 (inactive) '(1 2 3)) t nil :invalid nil 2)
           (c "the same signed at 263: the operator's last update is at 120, and 143 blocks are not the inactivity period" "operating" operating
              (vv-update operating 1 263 (inactive) '(1 2 3)) nil "not-inactive" :proven nil 2)
           (c "the same at 263 with two signatures: a draft" "operating" operating
              (vv-update operating 1 263 (inactive) '(1 2)) nil "not-inactive" :invalid nil 2)
           (c "a QuorumRemoval that names 1000 msat more than its vault holds" "operating" operating
              (vv-update operating 1 264 (inactive :over 1000) '(1 2 3)) nil "removal-amounts" :proven nil 3)
           (c "a QuorumRemoval of key 3 with no proof against it" "operating" operating
              (vv-update operating 1 130 (vv-removal operating :stays :removed (list (vv-pub 3))) '(1 2 4)) nil "removal-proofs" :proven nil 4)
           (c "a QuorumRemoval of the operator for fraud whose proof accuses another key" "operating" operating
              (fraud stranger) nil "removal-proofs" :proven nil 2)
           (c "a QuorumRemoval recorded by the key it removes" "operating" operating
              (vv-update operating 3 130 (vv-removal operating :stays :removed (list (vv-pub 3)) :proofs (vv-proofs-text lapsed)) '(1 2 4))
              nil "removal-recorder" :proven nil 2)
           (c "an OperatorSeat signed at D + s = 414, when its round had ended" "vacant" vacant
              (vv-update vacant winner 414 (vv-seat vacating 270) (cons winner others)) nil "passed-over" :proven nil a)
           (c "the same signed a block before" "vacant" vacant
              (vv-update vacant winner 413 (vv-seat vacating 270) (cons winner others)) t nil :invalid nil a)
           (c "an OperatorSeat on a ledger that has its operator" "operating" operating
              (vv-update operating 1 273 (vv-seat credit 270) '(1 2 3)) nil "not-vacant" :proven nil 2)
           ;; ---- a proof the removal carries, judged on the chain the removal extends
           (c "a QuorumRemoval of the operator for fraud that carries an Equivocation of two updates it signed onto the tip" "operating" operating
              (fraud twice) t nil :invalid)
           (c "one that carries a NonConformingUpdate whose update is on that chain and conforms" "operating" operating
              (fraud honest) t nil :proven)
           ;; ---- a removal on a lapsed spend proof: challenged at 300, the spent ledger's window 72
           (c "a QuorumRemoval of key 3 on a proof that a challenge signed at 300 lapsed, signed at 372: the end of the window" "operating" operating
              (key-3 372) t nil :invalid 72)
           (c "the same signed at 371, a block before the window ends" "operating" operating (key-3 371) t nil :proven 72)
           (c "the same at 371, judged by a verifier that cannot tell the spent ledger's window" "operating" operating (key-3 371) t nil :unknown :none)
           (c "the same at 371 with two signatures: a draft" "operating" operating
              (vv-update operating 1 371 (vv-removal operating :stays :removed (list (vv-pub 3)) :proofs (vv-proofs-text lapsed)) '(1 2)) t nil :invalid 72)
           ;; ---- a seated winner convicted before it is passed over (D + s = 414)
           (c "a QuorumRemoval for fraud (vacate_reason 1) of the seated winner, which removes its key; no stake, a splice-in pays the fee" "seated" seated
              (vv-update seated a 300 (vv-removal seated :vacant :removed (list (vv-pub winner)) :reason 1 :proofs (vv-proofs-text winner-twice) :splice 5000000)
                         (list a b 4))
              t nil :invalid)
           (c "the same with no vacate_reason: a seated winner's key leaves by a removal for fraud" "seated" seated
              (vv-update seated a 300 (vv-removal seated :vacant :removed (list (vv-pub winner)) :proofs (vv-proofs-text winner-twice) :splice 5000000)
                         (list a b 4))
              nil "seated-winner" :proven nil b)
           (c "a QuorumRemoval for fraud of the seated winner that leaves its key in the vault" "seated" seated
              (vv-update seated a 300 (vv-removal seated :vacant :reason 1 :proofs (vv-proofs-text winner-twice) :splice 5000000) (list a b 4))
              nil "seated-winner" :proven nil b)
           (c "the winner passed over at 414: its key leaves as any key does, with no vacate_reason" "four_staged" four
              (vv-update four a 500 (vv-removal four :vacant :removed (list (vv-pub winner)) :proofs (vv-proofs-text winner-twice) :splice 5000000)
                         (list a b 4))
              t nil :invalid)
           (c "and a removal for fraud of it then finds no operator to remove" "four_staged" four
              (vv-update four a 500 (vv-removal four :vacant :removed (list (vv-pub winner)) :reason 1 :proofs (vv-proofs-text winner-twice) :splice 5000000)
                         (list a b 4))
              nil "ledger-vacant" :proven nil b)))))))

(defun vv-signers (u)
  "The x-only keys of U's recorder and of every key whose cosignature on it verifies, sorted: whom a proven record convicts."
  (sort (remove-duplicates
         (cons (vv-hex (up:x-only (up:update-operator-id u)))
               (loop for c in (up:update-cosignatures u)
                     when (ignore-errors (up:verify-cosignature u c)) collect (vv-hex (up:x-only (up:cosig-pubkey c)))))
         :test #'string=)
        #'string<))

(defun vv-fault-text ()
  (let ((cases (vv-fault-cases)))
    (format nil "{~%  \"description\": ~s,~%  \"ruleset\": \"one-vault-v10\", \"inactivity_blocks\": 144, \"succession_blocks\": 144,~%  \"prefixes\": ~a,~%  \"cases\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
            "DEP-23 5, 8.4 and 10, DEP-06 (For NonConformingUpdate), one-vault-v10: a QuorumRemoval or an OperatorSeat that carries its signatures and breaks a rule is non-conforming, and a NonConformingUpdate against its recorder (accused_pubkey the vault key that recorded it, ledger_id its ledger, the record as the fault update) convicts the recorder and every key whose cosignature on it verifies. Each case is one record (DEP-02 TLV, hex) after the updates of its prefix (oldest first). fold is whether the ledger's fold takes it, and rule the rule it breaks. recorder_proof is the verdict on that proof by a verifier that holds the prefix: proven; invalid (rejected: the record is a draft, or it conforms, or nothing this proof may judge is false); no verdict (it cannot be judged yet). A record convicts only on what is judged from the prefix and the record's own bytes: a rule of the fold; a NonConformingUpdate or an Equivocation it carries, on its own ledger, whose updates follow updates of the prefix and that does not verify there; and a block_height below the end of the window a lapsed spend proof it carries states, its challenge's signed block_height plus the spent ledger's window, given here as spend_window (null: the verifier cannot tell it). Any other proof it carries is not judged with it. cosigner_proof is the verdict on a NonConformingCosignature against cosigner under the record at governing_seq, and convicts the x-only keys a proven recorder_proof convicts. The second half is DEP-23 5 for a winner seated at D = 270 and not yet rotated (D + s = 414): convicted before it is passed over it is removed as the operator it is, by a removal with vacate_reason 1 that removes its key and takes the amounts of a ledger already vacant."
            (vv-prefixes-json cases)
            (loop for (name prefix updates u fold rule proof window cosigner) in cases
                  collect (format nil "{\"name\": ~s, \"prefix\": ~s, \"record\": \"~(~a~)\", \"block_height\": ~a, \"fold\": ~:[false~;true~]~@[, \"rule\": ~s~]~@[, \"spend_window\": ~a~], \"recorder_proof\": ~s~@[~a~]~@[~a~], \"update\": \"~a\"}"
                                  name prefix (substitute #\_ #\- (symbol-name (op:update-type u))) (up:update-block-height u) fold rule
                                  (case window ((nil) nil) (:none "null") (t window))
                                  (ecase proof (:proven "proven") (:invalid "invalid") (:unknown "no verdict"))
                                  (and (eq proof :proven) (format nil ", \"convicts\": [~{\"~a\"~^, ~}]" (vv-signers u)))
                                  (and cosigner
                                       (format nil ", \"governing_seq\": ~a, \"cosigner\": \"~a\", \"cosigner_proof\": ~s"
                                               (up:update-seq (find-if (lambda (p) (member (op:update-type p) '(:quorum-begin :quorum-removal))) updates))
                                               (vv-hex (vv-pub cosigner)) (if (eq proof :proven) "proven" "invalid")))
                                  (vv-hex (up:encode-update u)))))))

;;; ---------------------------------------------------------------------------
;;; The files' text

(defun vv-updates-json (updates) (format nil "[~{\"~a\"~^, ~}]" (mapcar (lambda (u) (vv-hex (up:encode-update u))) (reverse updates))))

(defun vv-prefixes-json (cases)
  "The prefixes CASES name, each once, as a JSON object of update arrays."
  (let ((seen '()))
    (dolist (c cases) (unless (assoc (second c) seen :test #'string=) (push (cons (second c) (third c)) seen)))
    (format nil "{~%~{    ~a~^,~%~}~%  }" (mapcar (lambda (p) (format nil "~s: ~a" (car p) (vv-updates-json (cdr p)))) (reverse seen)))))

(defun vv-passed-over-text ()
  (let ((cases (vv-passed-over-cases)))
    (format nil "{~%  \"description\": ~s,~%  \"ruleset\": \"one-vault-v10\", \"deciding_block_height\": 270, \"succession_blocks\": 144, \"key_notice_blocks\": 144,~%  \"prefixes\": ~a,~%  \"cases\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
            "DEP-23 8.1 and 8.5 as a ledger rule (one-vault-v10). A drawn operator is seated for the round decided at D = 270: D + s = 414, D + 2s + w = 702. Each case is one update (DEP-02 TLV, hex) put to the fold after the updates of its prefix: conforming is whether the ledger takes it, and rule the rule it breaks. What the seated winner signs at D + s or later is non-conforming unless a full quorum without its own key stood staged by its updates signed below D + s, and whatever it signs at D + 2s + w or later is non-conforming. By D + s is exclusive: an update signed at exactly D + s is late. An OperatorSeat signed at or past D + s of its own round is late too. The next round's OperatorSeat and a QuorumRemoval are taken while a passed-over winner sits. Heights are the updates' signed block_height. cl-deposits inspect/gen-onevault-vectors.lisp."
            (vv-prefixes-json cases)
            (loop for (name prefix nil u ok) in cases
                  collect (format nil "{\"name\": ~s, \"prefix\": ~s, \"block_height\": ~a, \"conforming\": ~:[false, \"rule\": \"passed-over\"~;true~], \"update\": \"~a\"}"
                                  name prefix (up:update-block-height u) ok (vv-hex (up:encode-update u)))))))

(defun vv-staging-text ()
  (let ((cases (vv-staging-cases)))
    (format nil "{~%  \"description\": ~s,~%  \"ruleset\": \"one-vault-v10\",~%  \"members\": [~{\"~a\"~^, ~}],~%  \"standbys\": [~{\"~a\"~^, ~}],~%  \"winner\": \"~a\",~%  \"prefixes\": ~a,~%  \"cases\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
            "DEP-23 8.4, who signs a drawn operator's staging before its first rotation (one-vault-v10). The QuorumAddMember or QuorumRemoveMember that leaves a full quorum staged (a shape of DEP-23 2 without the winner's own key) needs T = 3 cosignatures by keys of the current vault, members and standbys, the winner's own counting; any other staging update needs a majority of the vault's members, as any operator update. Each case is one update (DEP-02 TLV, hex) of the seated winner after the updates of its prefix: required is the number of cosignatures it needs, signers who may give them (vault: the five keys; members: the three), and final whether the cosignatures it carries meet that. cl-deposits inspect/gen-onevault-vectors.lisp."
            (mapcar (lambda (k) (vv-hex (vv-pub k))) '(1 2 3)) (mapcar (lambda (k) (vv-hex (vv-pub k))) '(4 5))
            (vv-hex (vv-pub (nth-value 4 (vv-world))))
            (vv-prefixes-json cases)
            (loop for (name prefix nil u required signers final) in cases
                  collect (format nil "{\"name\": ~s, \"prefix\": ~s, \"required\": ~a, \"signers\": \"~(~a~)\", \"final\": ~:[false~;true~], \"update\": \"~a\"}"
                                  name prefix required signers final (vv-hex (up:encode-update u)))))))

(defun vv-seat-text ()
  "An OperatorSeat and its draw (§8.2-8.4), and round 2's after the winner is passed over at D + s."
  (multiple-value-bind (vacant seated four full winner others removal) (vv-world)
    (declare (ignore four full))
    (flet ((draw (height candidates)
             (let ((seed (ov:succession-seed (vv-id vacant) (vv-block height))))
               (format nil "{\"deciding_block_height\": ~a, \"deciding_block_hash\": \"~a\", \"seed\": \"~a\",~%     \"candidates\": [~{\"~a\"~^, ~}],~%     \"scores\": [~{\"~a\"~^, ~}],~%     \"winner\": \"~a\"}"
                       height (vv-hex (vv-block height)) (vv-hex seed)
                       (mapcar (lambda (k) (vv-hex (vv-pub k))) candidates)
                       (mapcar (lambda (k) (vv-hex (ov:succession-score seed (vv-pub k)))) candidates)
                       (vv-hex (ov:draw-winner (vv-id vacant) (vv-block height) (mapcar #'vv-pub candidates)))))))
      (format nil "{~%  \"description\": ~s,~%  \"ledger_id\": \"~a\",~%  \"removal_hash\": \"~a\",~%  \"removal_block_height\": 264, \"final_depth\": 6, \"succession_blocks\": 144,~%  \"members\": [~{\"~a\"~^, ~}],~%  \"standbys\": [~{\"~a\"~^, ~}],~%  \"round_1\": ~a,~%  \"round_2\": ~a,~%  \"ledger\": ~a,~%  \"operator_seat\": \"~a\"~%}~%"
              "DEP-23 8.2 to 8.4: an OperatorSeat and its draw. The ledger (updates as DEP-02 TLV, hex, oldest first) ends at the QuorumRemoval that vacated it, signed at height 264; its move is taken as confirmed at that height, so with final_depth 6 round 1's deciding block is at D = 270. seed = tagged_hash(\"deposits/succession\", ledger_id || deciding_block_hash) and score(k) = tagged_hash(\"deposits/succession/score\", seed || k), tagged_hash(t, m) = SHA256(SHA256(t) || SHA256(t) || m); the block hash is in header byte order and k is the 33-byte key. The candidates are the vault's members (every key's succession_max_msats covers the floor); scores run parallel to candidates and the winner has the lowest, as a big-endian number. operator_seat is the winner's update, signed at height 273 by T = 3 keys of the vault, its own among them, and the ledger takes it after the removal. round_2 is the draw at D + s = 414, were the winner passed over there: it is no candidate again. cl-deposits inspect/gen-onevault-vectors.lisp."
              (vv-hex (vv-id vacant)) (vv-hex (up:content-hash removal))
              (mapcar (lambda (k) (vv-hex (vv-pub k))) '(1 2 3)) (mapcar (lambda (k) (vv-hex (vv-pub k))) '(4 5))
              (draw 270 '(1 2 3)) (draw 414 others)
              (vv-updates-json (vv-updates vacant))
              (vv-hex (up:encode-update (first (vv-updates seated))))))))

(defparameter *vv-files*
  '(("fold_passed_over.json" . vv-passed-over-text) ("fold_staging_cosign.json" . vv-staging-text) ("operator_seat.json" . vv-seat-text)
    ("record_drafts.json" . vv-draft-text) ("record_faults.json" . vv-fault-text))
  "The vectors that are a function of this file alone.")
