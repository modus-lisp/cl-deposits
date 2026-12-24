;;; What is on record beneath the arms a lottery counted, when one payment is recorded in more than one text
;;; (DEP-06 §Residue; ruled 2026-12-23).
;;;
;;; A member keeps the text of a proof it heard first, and one proof has many texts.  FR::FORK-RECORDED-PAYMENTS
;;; takes the records of the counted armers together, text by text, and intersects only the several arms ONE key
;;; signed under one commitment.  So two members that recorded two texts of one payment leave both on record (the
;;; winner owes the payment once, by its outpoint: gate winner-residue), and one member that signed two forks under
;;; one commitment with two texts has cancelled its own record.  Both programs do this; the vector pins it.
;;;
;;; Vector inspect/vectors/recorded_texts.json, shared with deposits-rust and the spec, byte for byte.
;;; CL_DEPOSITS_WRITE_RECORDED_TEXTS_VECTORS=1 rewrites it (test keys; the updates are signed and chain by
;;; previous_hash, the texts are not proofs: nothing here reads them).  Loaded after key-forms-test.lisp.
(in-package #:cl-deposits.test)

(defun rt-commitment (n) (make-array 20 :element-type '(unsigned-byte 8) :initial-element n))
(defun rt-cases ()
  "((name vault-qb aseq counted updates) ...): COUNTED ((x-only . commitment) ...), UPDATES the other forks' updates."
  (let* ((o (kf-priv "operator" nil)) (ok (up:compressed-pubkey o))
         (a (kf-priv "member" nil)) (ak (up:compressed-pubkey a))
         (b (kf-priv "second member" t)) (bk (up:compressed-pubkey b))
         (s (kf-priv "stranger" nil)) (sk (up:compressed-pubkey s))
         (id (op:compute-ledger-id ok "genesis:rt" 1))
         (sig (make-array 64 :element-type '(unsigned-byte 8) :initial-element 7))
         (u0 (af-update id o 0 nil (list :type :ledger-open :operator-id ok :reserves-id "genesis:rt" :genesis-block 1 :reserves-amount 1000 :collateral-amount 1000)))
         (u1 (af-update id o 1 u0 (list :type :quorum-add-member :quorum-member ak :quorum-member-signature sig :member-ledger-id "ab")))
         (qb (af-update id o 2 u1 (list :type :quorum-begin :reserves-id "bcrt1qx" :spending-txid (u:sha256 (hx "5e")) :new-outpoint-txid (u:sha256 (hx "5e"))
                                        :new-outpoint-vout 0 :amount 0 :collateral-amount 0 :quorum-expiry 9000 :ledger-hash id :quorum-members (list ak bk))))
         (text-1 "{\"proof\":\"one payment\",\"accused\":\"02aa\"}") (text-2 "{\"proof\":\"one payment\",\"accused\":\"03aa\"}")
         (text-3 " {\"proof\":\"one payment\",\"accused\":\"02aa\"}") (other "{\"proof\":\"another payment\"}")
         (out '()))
    (labels ((fork (priv commitment texts &key header (tag 0))
               ;; PRIV's fork off the QuorumBegin: its entry, TEXTS on record, its arm under COMMITMENT; TAG tells two forks of one key apart
               (let* ((e (af-update id priv 3 qb (list :type :dispute-enter :last-valid-sequence 2 :reason (format nil "quorum_expired~[~:;-~:*~a~]" tag)) :header header))
                      (prev e) (seq 3)
                      (recs (loop for text in texts
                                  collect (setf prev (af-update id priv (incf seq) prev (list :type :obligation-record :uncredited-proof (u:ascii->bytes text)) :header header))))
                      (arm (af-update id priv (incf seq) prev (list :type :dispute-armed :armed-block 110 :commitment-hash (rt-commitment commitment) :target-reserves "bcrt1qx")
                                      :header header)))
                 (append (list e) recs (list arm))))
             (counted (&rest keys-commitments) (loop for (k c) on keys-commitments by #'cddr collect (cons (up:x-only k) (rt-commitment c))))
             (c (name counted updates) (push (list name qb 9 counted updates) out)))
      (c "two counted members, each with another text of one payment: both texts"
         (counted ak 1 bk 2) (append (fork a 1 (list text-1)) (fork b 2 (list text-2))))
      (c "the same, the second member's text the same JSON written again: both texts"
         (counted ak 1 bk 2) (append (fork a 1 (list text-1)) (fork b 2 (list text-3))))
      (c "two counted members with one text: that text"
         (counted ak 1 bk 2) (append (fork a 1 (list text-1)) (fork b 2 (list text-1))))
      (c "one member, two forks under one commitment, a text of the payment on each: neither"
         (counted ak 1) (append (fork a 1 (list text-1)) (fork a 1 (list text-2) :tag 1)))
      (c "one member, two forks under one commitment, one text on both and another on one: the one on both"
         (counted ak 1) (append (fork a 1 (list text-1 other)) (fork a 1 (list text-1) :tag 1)))
      (c "one member, both texts on one fork: both"
         (counted ak 1) (fork a 1 (list text-1 text-2)))
      (c "a counted member's fork held only as its parity copy: its text all the same"
         (counted ak 1 bk 2) (append (fork a 1 (list text-1)) (fork b 2 (list text-2) :header (kf-flip bk))))
      (c "an arm the claim does not count, and a stranger's that it does: neither's text"
         (counted ak 1 sk 3) (append (fork a 1 (list text-1)) (fork b 2 (list text-2)) (fork s 3 (list other)))))
    (nreverse out)))

(defun rt-records (qb aseq counted updates)
  "The texts on record, each once, sorted."
  (sort (remove-duplicates (fr::fork-recorded-payments updates qb aseq counted) :test #'string=) #'string<))

(when (uiop:getenv "CL_DEPOSITS_WRITE_RECORDED_TEXTS_VECTORS")
  (with-open-file (o (vector-path "recorded_texts.json") :direction :output :if-exists :supersede)
    (write-string
     (w:json
      (w:json-object
       "description" "What is on record beneath the arms a lottery counted (DEP-06 Residue; shared cl-deposits / deposits-rust; generated by cl-deposits, inspect/recorded-texts-test.lisp). vault_quorum_begin: the QuorumBegin of the confiscated vault (hex TLV); acquire_seq: the sequence of the custody change; counted: the arms the claim's leaf names, each [x-only key, commitment]; updates: the updates of the ledger's other forks, hex TLV, in the order handed over (each fork: a DisputeEnter off the QuorumBegin, ObligationRecords carrying uncredited_proof texts, a DisputeArmed). records: the uncredited_proof texts on record, each once, sorted by their bytes: those beneath a counted arm of a member of the vault's quorum; of several arms one key signed under one commitment, only what is beneath each of them; the counted armers' records taken together, text by text (two texts of one payment are two records; the winner owes the payment once, by its outpoint). The texts here are not proofs: nothing in this reading parses them."
       "cases" (coerce (loop for (name qb aseq counted updates) in (rt-cases)
                             collect (w:json-object "name" name "vault_quorum_begin" (u:bytes->hex (up:encode-update qb)) "acquire_seq" aseq
                                                    "counted" (coerce (loop for (k . c) in counted collect (vector (u:bytes->hex k) (u:bytes->hex c))) 'vector)
                                                    "updates" (coerce (mapcar (lambda (u) (u:bytes->hex (up:encode-update u))) updates) 'vector)
                                                    "records" (coerce (rt-records qb aseq counted updates) 'vector)))
                       'vector)))
     o)
    (terpri o)))

(with-gate ("recorded_texts.json: what is on record beneath the counted arms, text by text")
  (let* ((v (json-simple:parse (uiop:read-file-string (vector-path "recorded_texts.json")))) (cases (coerce (gethash "cases" v) 'list)))
    (check-equal "eight cases" (length cases) 8)
    (dolist (c cases)
      (let* ((name (gethash "name" c)) (qb (up:decode-update (hx (gethash "vault_quorum_begin" c)))) (aseq (gethash "acquire_seq" c))
             (counted (map 'list (lambda (p) (cons (hx (aref p 0)) (hx (aref p 1)))) (gethash "counted" c)))
             (updates (map 'list (lambda (h) (up:decode-update (hx h))) (gethash "updates" c)))
             (want (coerce (gethash "records" c) 'list)))
        (check (format nil "~a: every update is authentic" name) (every #'up:authentic-p updates))
        (check-equal (format nil "~a" name) (rt-records qb aseq counted updates) want)
        (check-equal (format nil "~a: the same from the updates reversed" name) (rt-records qb aseq counted (reverse updates)) want)))
    ;; what the cases are for, stated once against the vector itself
    (flet ((n (prefix) (length (gethash "records" (find-if (lambda (c) (uiop:string-prefix-p prefix (gethash "name" c))) cases)))))
      (check-equal "two members, two texts: two records" (n "two counted members, each with another text") 2)
      (check-equal "written again: two records" (n "the same, the second member's text") 2)
      (check-equal "one text: one record" (n "two counted members with one text") 1)
      (check-equal "one member's two forks, two texts: none" (n "one member, two forks under one commitment, a text of the payment on each") 0)
      (check-equal "the one on both" (n "one member, two forks under one commitment, one text on both") 1)
      (check-equal "a copy of the fork: still two" (n "a counted member's fork held only as its parity copy") 2)
      (check-equal "uncounted and stranger: only the member's own" (n "an arm the claim does not count") 1))))
