;;; The key of a custodian in a script is the one its DisputeAcquire names (review 2026-12-23).
;;;
;;; A read gives every header key its party's one form (KEY-FORMS, ONE-PER-UPDATE): of a whole ledger, a key the
;;; ledger seats nowhere comes back even.  A DisputeAcquire names its new_custodian inside the hash and under the
;;; signature, in the form the winner wrote.  Wherever the operator's 33 bytes go into a script (the respectful
;;; confiscation's change is P2WPKH of them; the vault's own script holds the key by x), the key is the one the
;;; ledger's operations name: the LedgerOpen's operator_id, then the latest DisputeAcquire's new_custodian below the
;;; vault's QuorumBegin; never a header's.  A header's restored form says whose an update is, and nothing else.
;;; deposits-rust took the custodian from the restored header: for a winner with an odd key that the ledger seats
;;; nowhere the two programs paid the operator's change to two scripts.
;;;
;;; Vector inspect/vectors/acquirer_form.json, shared with deposits-rust and the spec, byte for byte.
;;; CL_DEPOSITS_WRITE_ACQUIRER_FORM_VECTORS=1 rewrites it (test keys; the updates are signed but are no valid ledger:
;;; only their signers, sequences and the keys their operations name matter here).  Loaded after key-forms-test.lisp.
(in-package #:cl-deposits.test)

(defun af-update (id priv seq prev op &key header)
  "An update of ledger ID at SEQ on PREV (an update, or NIL at sequence 0) carrying OP, signed by PRIV; its header
   key HEADER (default: PRIV's own).  The header key is under no hash, so a copy chains as its original does."
  (let ((u (up:make-signed-update :operator-id (or header (up:compressed-pubkey priv)) :ledger-id id :seq seq
                                  :prev-hash (if prev (up:chain-hash prev) (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0))
                                  :block-height (+ 100 seq) :block-hash (u:sha256 (hx "b10c"))
                                  :message (op:encode-operation op))))
    (up:sign-operator u priv)
    (let ((c (up:decode-update (up:encode-update u)))) (assert (up:authentic-p c)) c)))

(defun af-ledger (res opener-priv opener-key winner-priv winner-names &key seat copies open-copy)
  "A ledger RES opened by OPENER-PRIV as OPENER-KEY, one member seated and a quorum begun at 2; then, with
   WINNER-PRIV, its dispute off sequence 2: DisputeEnter 3, DisputeAcquire 4 naming WINNER-NAMES, QuorumBegin 5.
   SEAT: a key the operator seats at 1 beside the member (the winner in some form).  COPIES: the winner's updates
   carry its other form in their headers.  OPEN-COPY: the opener's do.  (values base won)."
  (let* ((id (op:compute-ledger-id opener-key res 1))
         (mk (up:compressed-pubkey (kf-priv "member" nil)))
         (sig (make-array 64 :element-type '(unsigned-byte 8) :initial-element 7))
         (oh (and open-copy (kf-flip opener-key)))
         (wh (and copies winner-priv (kf-flip (up:compressed-pubkey winner-priv))))
         (qb (lambda (priv seq prev header)
               (af-update id priv seq prev (list :type :quorum-begin :reserves-id "bcrt1qx" :spending-txid (u:sha256 (hx "5e")) :new-outpoint-txid (u:sha256 (hx "5e"))
                                                 :new-outpoint-vout 0 :amount 0 :collateral-amount 0 :quorum-expiry 9000 :ledger-hash id :quorum-members (list mk))
                          :header header)))
         (u0 (af-update id opener-priv 0 nil (list :type :ledger-open :operator-id opener-key :reserves-id res :genesis-block 1 :reserves-amount 1000 :collateral-amount 1000) :header oh))
         (u1 (af-update id opener-priv 1 u0 (list :type :quorum-add-member :quorum-member (or seat mk) :quorum-member-signature sig :member-ledger-id "ab") :header oh))
         (u2 (funcall qb opener-priv 2 u1 oh)))
    (values (list u0 u1 u2)
            (when winner-priv
              (let* ((e (af-update id winner-priv 3 u2 (list :type :dispute-enter :last-valid-sequence 2 :reason "quorum_expired") :header wh))
                     (a (af-update id winner-priv 4 e (list :type :dispute-acquire :new-custodian winner-names :claim-txid (u:sha256 (hx "c1")) :new-reserves-address "bcrt1qx") :header wh))
                     (b (funcall qb winner-priv 5 a wh)))
                (list e a b))))))

(defun af-cases ()
  "((name updates governing-seq) ...): UPDATES as handed over, the vault that of the QuorumBegin at GOVERNING-SEQ.
   Each ledger chains by previous_hash and its dispute forks off sequence 2, so a reader of custody takes the
   acquire as a custody change (no chain view is asked: whether the claim binds is not this vector's)."
  (let* ((o (kf-priv "operator" nil)) (ok (up:compressed-pubkey o))
         (o3 (kf-priv "odd operator" t)) (o3k (up:compressed-pubkey o3))
         (n (kf-priv "second member" t)) (nk (up:compressed-pubkey n))      ; an odd key
         (s (kf-priv "stranger" nil)) (sk (up:compressed-pubkey s))          ; an even key
         (out '()))
    (flet ((c (name updates seq) (push (list name updates seq) out)))
      (multiple-value-bind (base won) (af-ledger "genesis:af-a" o ok n nk)
        (c "an odd-keyed winner the ledger seats nowhere, read whole: the key its acquire names" (append base won) 5)
        (c "the same, a part of the ledger without its LedgerOpen" won 5)
        (c "the same ledger, the vault before the acquire: the opener's" (append base won) 2))
      (multiple-value-bind (base won) (af-ledger "genesis:af-a" o ok n nk :copies t)
        (c "the same, read whole, the winner's updates held only as their copies" (append base won) 5))
      (multiple-value-bind (base won) (af-ledger "genesis:af-b" o ok s sk)
        (c "an even-keyed winner the ledger seats nowhere" (append base won) 5))
      (multiple-value-bind (base won) (af-ledger "genesis:af-c" o ok n nk :seat (kf-form nk 2))
        (c "a winner seated in one form that names itself in the other: the one its acquire names" (append base won) 5))
      (c "an odd-keyed opener, only the copy of its LedgerOpen: the key its LedgerOpen names"
         (af-ledger "genesis:af-d" o3 o3k nil nil :open-copy t) 2))
    (nreverse out)))

(defun af-custodian (updates)
  "The x-only key (hex) of the ledger's custodian as CUSTODY-OF reads UPDATES; \"\" where it reads none (no LedgerOpen)."
  (let ((c (nd::custody-of (nd::one-per-update updates))))
    (if c (u:bytes->hex (up:x-only (nd::custody-operator c))) "")))

(defun af-answer (updates seq)
  "(operator33-hex change-script-hex vault-script-hex) of the vault of the QuorumBegin at SEQ, from UPDATES as a reader holds them."
  (multiple-value-bind (reserves rungs vout operator) (fr::spent-vault (nd::one-per-update updates) seq)
    (declare (ignore rungs vout))
    (list (u:bytes->hex operator)
          ;; the respectful confiscation's change (LOT:CONFISCATION-OUTPUTS): P2WPKH of the operator's 33 bytes
          (u:bytes->hex (car (second (lot::confiscation-outputs (hx "0020") 100000 1000 :respectful t :obligations-sats 1000 :operator-pubkey33 operator))))
          (u:bytes->hex (rs:reserves-spk reserves)))))

(when (uiop:getenv "CL_DEPOSITS_WRITE_ACQUIRER_FORM_VECTORS")
  (with-open-file (o (vector-path "acquirer_form.json") :direction :output :if-exists :supersede)
    (write-string
     (w:json
      (w:json-object
       "description" "The operator key a vault's scripts hold, from a ledger's updates as a reader holds them (DEP-06; shared cl-deposits / deposits-rust; generated by cl-deposits, inspect/acquirer-form-test.lisp). updates: hex TLV, in the order handed over, read as every reader reads them (each header key in its party's one form, key_forms.json). governing_seq: the sequence of the QuorumBegin whose vault is asked for. operator: the 33-byte key of the ledger's operator at that vault: the operator_id its LedgerOpen names, or the new_custodian of the latest DisputeAcquire below governing_seq, as written there; never a header's. custodian_x: the x-only key of the ledger's custodian after all of updates, read as custody is read (each ledger chains by previous_hash, its dispute forks off sequence 2 and its winner begins a quorum; no chain view is asked), empty where the set does not hold its LedgerOpen. change_script: the respectful confiscation's change output, 0014 || hash160(operator). vault_script: the vault's scriptPubKey with that operator and the QuorumBegin's members, ruleset cltv-offset-v2."
       "cases" (coerce (loop for (name updates seq) in (af-cases)
                             collect (destructuring-bind (op change vault) (af-answer updates seq)
                                       (w:json-object "name" name "governing_seq" seq
                                                      "updates" (coerce (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) updates) 'vector)
                                                      "operator" op "change_script" change "vault_script" vault
                                                      "custodian_x" (af-custodian updates))))
                       'vector)))
     o)
    (terpri o)))

(with-gate ("acquirer_form.json: the operator key a vault's scripts hold is the one the ledger's operations name")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "acquirer_form.json")))) (cases (coerce (gethash "cases" v) 'list))
         (nk (up:compressed-pubkey (kf-priv "second member" t))))
    (check-equal "seven cases" (length cases) 7)
    (dolist (c cases)
      (let* ((name (gethash "name" c)) (seq (gethash "governing_seq" c))
             (updates (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c)))
             (want (list (gethash "operator" c) (gethash "change_script" c) (gethash "vault_script" c))))
        (check (format nil "~a: every update is authentic" name) (every #'up:authentic-p updates))
        (check-equal (format nil "~a: operator, change script, vault script" name) (af-answer updates seq) want)
        (check-equal (format nil "~a: the same from the updates reversed" name) (af-answer (reverse updates) seq) want)
        (check-equal (format nil "~a: the custodian, by x" name) (af-custodian updates) (gethash "custodian_x" c))
        (check-equal (format nil "~a: the same from the updates reversed" name) (af-custodian (reverse updates)) (gethash "custodian_x" c))
        (check-equal (format nil "~a: the change script is P2WPKH of that key" name)
                     (gethash "change_script" c) (u:bytes->hex (u:cat (hx "0014") (lot::hash160 (hx (gethash "operator" c))))))))
    ;; what the cases are for, stated once against the vector itself
    (flet ((op-of (prefix) (gethash "operator" (find-if (lambda (c) (uiop:string-prefix-p prefix (gethash "name" c))) cases))))
      (check-equal "the odd-keyed winner's key is odd" (aref nk 0) 3)
      (check-equal "read whole: the odd key its acquire names" (op-of "an odd-keyed winner") (u:bytes->hex nk))
      (check-equal "read in part: the same" (op-of "the same, a part") (u:bytes->hex nk))
      (check-equal "held as copies: the same" (op-of "the same, read whole, the winner's updates held only") (u:bytes->hex nk))
      (check-equal "and custody is that winner's, by x"
                   (gethash "custodian_x" (find-if (lambda (c) (uiop:string-prefix-p "an odd-keyed winner" (gethash "name" c))) cases)) (u:bytes->hex (up:x-only nk)))
      (check-equal "seated even, names itself odd: odd" (op-of "a winner seated in one form") (u:bytes->hex nk))
      ;; and the read does give that winner's headers the even form: the two are different questions
      (let* ((c (find-if (lambda (c) (uiop:string-prefix-p "an odd-keyed winner" (gethash "name" c))) cases))
             (read (nd::one-per-update (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c)))))
        (check-equal "its headers, read whole, are even"
                     (remove-duplicates (loop for u in read when (nd::same-party-p (up:update-operator-id u) nk) collect (aref (up:update-operator-id u) 0)))
                     '(2))))))
