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

(defun af-cases ()
  "((name updates governing-seq) ...): UPDATES as handed over, the vault that of the QuorumBegin at GOVERNING-SEQ."
  (let* ((o (kf-priv "operator" nil)) (ok (up:compressed-pubkey o))
         (o3 (kf-priv "odd operator" t)) (o3k (up:compressed-pubkey o3))
         (m (kf-priv "member" nil)) (mk (up:compressed-pubkey m))
         (n (kf-priv "second member" t)) (nk (up:compressed-pubkey n))      ; an odd key
         (s (kf-priv "stranger" nil)) (sk (up:compressed-pubkey s))          ; an even key
         (sig (make-array 64 :element-type '(unsigned-byte 8) :initial-element 7))
         (out '()))
    (labels ((id-of (k res) (op:compute-ledger-id k res 1))
             (lopen (priv k res &key header) (kf-update (id-of k res) priv 0 (list :type :ledger-open :operator-id k :reserves-id res :genesis-block 1
                                                                                  :reserves-amount 1000 :collateral-amount 1000)
                                                        :header header))
             (add (id priv seq key) (kf-update id priv seq (list :type :quorum-add-member :quorum-member key :quorum-member-signature sig :member-ledger-id "ab")))
             (begin (id priv seq &key header)
               (kf-update id priv seq (list :type :quorum-begin :reserves-id "bcrt1qx" :spending-txid (u:sha256 (hx "5e")) :new-outpoint-txid (u:sha256 (hx "5e"))
                                            :new-outpoint-vout 0 :amount 0 :collateral-amount 0 :quorum-expiry 9000 :ledger-hash id :quorum-members (list mk))
                          :header header))
             (enter (id priv seq &key header) (kf-update id priv seq (list :type :dispute-enter :last-valid-sequence 2 :reason "quorum_expired") :header header))
             (acq (id priv seq key &key header) (kf-update id priv seq (list :type :dispute-acquire :new-custodian key :claim-txid (u:sha256 (hx "c1"))
                                                                             :new-reserves-address "bcrt1qx")
                                                           :header header))
             (c (name updates seq) (push (list name updates seq) out)))
      (let* ((id (id-of ok "genesis:af-a"))
             (base (list (lopen o ok "genesis:af-a") (add id o 1 mk) (begin id o 2)))
             (won (list (enter id n 3) (acq id n 4 nk) (begin id n 5))))
        (c "an odd-keyed winner the ledger seats nowhere, read whole: the key its acquire names" (append base won) 5)
        (c "the same, a part of the ledger without its LedgerOpen" won 5)
        (c "the same, read whole, the winner's updates held only as their copies"
           (append base (list (enter id n 3 :header (kf-flip nk)) (acq id n 4 nk :header (kf-flip nk)) (begin id n 5 :header (kf-flip nk)))) 5)
        (c "the same ledger, the vault before the acquire: the opener's" (append base won) 2))
      (let* ((id (id-of ok "genesis:af-b")))
        (c "an even-keyed winner the ledger seats nowhere"
           (list (lopen o ok "genesis:af-b") (add id o 1 mk) (begin id o 2) (enter id s 3) (acq id s 4 sk) (begin id s 5)) 5))
      (let* ((id (id-of ok "genesis:af-c")))
        (c "a winner seated in one form that names itself in the other: the one its acquire names"
           (list (lopen o ok "genesis:af-c") (add id o 1 (kf-form nk 2)) (begin id o 2) (enter id n 3) (acq id n 4 nk) (begin id n 5)) 5))
      (let* ((id (id-of o3k "genesis:af-d")))
        (c "an odd-keyed opener, only the copy of its LedgerOpen: the key its LedgerOpen names"
           (list (lopen o3 o3k "genesis:af-d" :header (kf-flip o3k)) (add id o3 1 mk) (begin id o3 2 :header (kf-flip o3k))) 2)))
    (nreverse out)))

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
       "description" "The operator key a vault's scripts hold, from a ledger's updates as a reader holds them (DEP-06; shared cl-deposits / deposits-rust; generated by cl-deposits, inspect/acquirer-form-test.lisp). updates: hex TLV, in the order handed over, read as every reader reads them (each header key in its party's one form, key_forms.json). governing_seq: the sequence of the QuorumBegin whose vault is asked for. operator: the 33-byte key of the ledger's operator at that vault: the operator_id its LedgerOpen names, or the new_custodian of the latest DisputeAcquire below governing_seq, as written there; never a header's. change_script: the respectful confiscation's change output, 0014 || hash160(operator). vault_script: the vault's scriptPubKey with that operator and the QuorumBegin's members, ruleset cltv-offset-v2."
       "cases" (coerce (loop for (name updates seq) in (af-cases)
                             collect (destructuring-bind (op change vault) (af-answer updates seq)
                                       (w:json-object "name" name "governing_seq" seq
                                                      "updates" (coerce (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) updates) 'vector)
                                                      "operator" op "change_script" change "vault_script" vault)))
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
        (check-equal (format nil "~a: the change script is P2WPKH of that key" name)
                     (gethash "change_script" c) (u:bytes->hex (u:cat (hx "0014") (lot::hash160 (hx (gethash "operator" c))))))))
    ;; what the cases are for, stated once against the vector itself
    (flet ((op-of (prefix) (gethash "operator" (find-if (lambda (c) (uiop:string-prefix-p prefix (gethash "name" c))) cases))))
      (check-equal "the odd-keyed winner's key is odd" (aref nk 0) 3)
      (check-equal "read whole: the odd key its acquire names" (op-of "an odd-keyed winner") (u:bytes->hex nk))
      (check-equal "read in part: the same" (op-of "the same, a part") (u:bytes->hex nk))
      (check-equal "held as copies: the same" (op-of "the same, read whole, the winner's updates held only") (u:bytes->hex nk))
      (check-equal "seated even, names itself odd: odd" (op-of "a winner seated in one form") (u:bytes->hex nk))
      ;; and the read does give that winner's headers the even form: the two are different questions
      (let* ((c (find-if (lambda (c) (uiop:string-prefix-p "an odd-keyed winner" (gethash "name" c))) cases))
             (read (nd::one-per-update (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c)))))
        (check-equal "its headers, read whole, are even"
                     (remove-duplicates (loop for u in read when (nd::same-party-p (up:update-operator-id u) nk) collect (aref (up:update-operator-id u) 0)))
                     '(2))))))
