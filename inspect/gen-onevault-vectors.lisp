;;;; inspect/gen-onevault-vectors.lisp — writes the DEP-23 vectors of inspect/vectors/:
;;;;   fold_passed_over.json, fold_staging_cosign.json, operator_seat.json, record_drafts.json,
;;;;   record_faults.json                                                    (onevault-vectors.lisp)
;;;;   vault_signature_refusal.json, removal_fraud.json                      (the removal world)
;;;;   linked_dereliction.json, lapsed_dereliction.json                      (the linked world)
;;;;   answered_dereliction.json                                             (the linked world)
;;;;   removal_splice.json                                                   (the first-rotation world)
;;;;   removal_bumped_rung.json                                              (the bumped-rung world)
;;;; Run after harness.lisp:  inspect/run-onevault.sh inspect/gen-onevault-vectors.lisp
;;;; The first five are a function of their source alone.  The others come from whole nodes over
;;;; a mock bus, whose signatures differ from run to run: they are written once and checked from
;;;; the file (onevault-vector-test.lisp).  Each expectation is written out by hand below.
;;;; GV_ONLY names the files to write (comma-separated), to add one and leave the others as they are.

(load (merge-pathnames "onevault-vectors.lisp" (or *load-truename* *default-pathname-defaults*)))
(load (merge-pathnames "removal-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(load (merge-pathnames "linked-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(load (merge-pathnames "first-rotation-world.lisp" (or *load-truename* *default-pathname-defaults*)))
(load (merge-pathnames "bumped-rung-world.lisp" (or *load-truename* *default-pathname-defaults*)))

(in-package #:cl-deposits.test)

(setf nd::*rung-sign-timeout* 3)

(defvar *gv-only* (let ((e (uiop:getenv "GV_ONLY"))) (and e (plusp (length e)) (uiop:split-string e :separator ","))))

(defun gv-write (name text)
  (when (or (null *gv-only*) (member name *gv-only* :test #'string=))
    (with-open-file (s (vector-path name) :direction :output :if-exists :supersede) (write-string text s))
    (format t "wrote ~a~%" (vector-path name))))

(defun gv-hex (u) (u:bytes->hex (up:encode-update u)))
(defun gv-ledger (updates) (format nil "[~{\"~a\"~^, ~}]" (mapcar #'gv-hex (sort (copy-list updates) #'< :key #'up:update-seq))))
(defun gv-with (proof &rest kvs) (let ((q (copy-tree proof))) (loop for (k v) on kvs by #'cddr do (setf (getf (getf q :evidence) k) v)) q))
(defun gv-case (name verdict proof &rest more)
  "MORE: further members, as JSON text after their names."
  (format nil "{\"name\": ~s, \"verdict\": ~s~{, ~s: ~a~}, \"hash\": \"~a\",~%     \"proof\": ~a}"
          name (ecase verdict (:proven "proven") (:invalid "invalid") (:unknown "no verdict")) more
          (u:bytes->hex (fr:proof-hash proof)) (w:json (fr:proof->json proof))))

;;; ---------------------------------------------------------------------------
;;; A removal for fraud, its move, and the key that signs none of it

(defun gv-removal-world ()
  (with-removal-world ()
    (let ((fraud (rw-equivocation a la)) (r0 (nd:find-record m0 id)))
      ;; M1, S0 and S1 sign no move of D's vault, and S1 nothing anywhere
      (dolist (k (list m1 s0 s1)) (setf (getf (nd:node-adversary k) :withhold-rungs) id))
      (setf (getf (nd:node-adversary s1) :refuse-cosign) t)
      (let* ((before (copy-list (nd::defrauded-updates m0 r0)))
             (r (rw-without (s0) (nd:record-removal m0 r0 :reason 1 :proofs (rw-proofs-text fraud))))
             (o (op:update-op r)))
        ;; ---- removal_fraud.json
        (multiple-value-bind (rungs prevouts cur next plan) (nd::removal-ladder m0 (nd::pre-update-view r0 (up:update-seq r)) o (up:update-prev-hash r))
          (declare (ignore cur next))
          (let ((in (first (btx:tx-inputs (first rungs)))))
            (gv-write "removal_fraud.json"
                      (format nil "{~%  \"description\": ~s,~%  \"ledger_id\": \"~a\",~%  \"ledger\": ~a,~%  \"removal\": \"~a\",~%  \"recorder\": \"~a\", \"vacate_reason\": 1, \"removed_keys\": [],~%  \"quorum_members\": [~{\"~a\"~^, ~}],~%  \"quorum_standbys\": [~{\"~a\"~^, ~}],~%  \"spent_vault\": {\"txid\": \"~a\", \"vout\": ~a, \"sats\": ~a, \"script\": \"~a\"},~%  \"reserves_amount_msats\": ~a, \"collateral_amount_msats\": ~a,~%  \"rungs\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
                              "DEP-23 5 and 6: a QuorumRemoval that removes a ledger's operator for fraud (vacate_reason 1, an Equivocation in removal_proofs), and its move. ledger is every update before it (DEP-02 TLV, hex, oldest first); removal extends the last of them, the update before the fault, and carries the cosignatures of T = 3 of the vault's five keys, the recorder's own among them. The ledger takes it. Its move spends spent_vault (the vault of the ledger's QuorumBegin) into the vault of the keys left, which holds what the ledger owes (nothing here, so the dust floor), and splits the forfeited stake equally among the five keys, none convicted, in the order of their x-only keys, the remainder to the first. rungs are the fee ladder, unsigned: tx is each rung without witnesses, txid its id in the byte order of rotation_rungs (type 286), which lists them in this order; new_outpoint_txid is rung 0's. Output 0 of each rung is the next vault, the same script on every rung; the last output is the anchor, which carries the chain hash the removal extends. The removal names reserves_amount_msats and collateral_amount_msats (0: a vacant ledger has no collateral). cl-deposits inspect/gen-onevault-vectors.lisp."
                              id (gv-ledger before) (gv-hex r) (u:bytes->hex (up:update-operator-id r))
                              (mapcar #'u:bytes->hex (op:field o :quorum-members)) (mapcar #'u:bytes->hex (op:field o :quorum-standbys))
                              (u:bytes->hex (btx:txin-prev-hash in)) (btx:txin-prev-index in) (car (aref prevouts 0)) (u:bytes->hex (cdr (aref prevouts 0)))
                              (ov:plan-reserves-msats plan) (ov:plan-collateral-msats plan)
                              (loop for tx in rungs
                                    collect (format nil "{\"txid\": \"~a\", \"outputs\": [~{~a~^, ~}],~%     \"tx\": \"~a\"}"
                                                    (u:bytes->hex (btx:tx-txid tx))
                                                    (mapcar (lambda (out) (format nil "{\"sats\": ~a, \"script\": \"~a\"}" (btx:txout-value out) (u:bytes->hex (btx:txout-script out))))
                                                            (btx:tx-outputs tx))
                                                    (u:bytes->hex (btx:serialize-tx tx :witness nil))))))))
        ;; ---- vault_signature_refusal.json
        (incf *height* 100)
        (let ((inside (rw-open m1 l1)))
          (incf *height* 44)
          (rw-open m1 l1)
          (nd::watch-pass m0)
          (let* ((p (or (first (rw-published bus :vault-signature-refusal)) (error "no refusal was reported")))
                 (all (copy-list (nd::defrauded-updates m0 r0)))
                 (rungs (fr:rotation-rungs o)))
            (gv-write "vault_signature_refusal.json"
                      (format nil "{~%  \"description\": ~s,~%  \"ledger_id\": \"~a\",~%  \"accused\": \"~a\",~%  \"dispute_response_blocks\": 144,~%  \"ledger\": ~a,~%  \"cases\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
                              "DEP-06 proof type 12, VaultSignatureRefusal (DEP-23 10). ledger is the verifier's copy of the ledger the proof names (DEP-02 TLV, hex, oldest first): it ends at a QuorumRemoval for fraud, final with the cosignatures of T = 3 keys of the vault, the accused's among them, whose move has two signatures of three and has not confirmed. The accused signed the record (so visibility_update is the record and causal_path is empty) and, 144 blocks later, an update of a ledger it operates (active_update); it declared no dispute_response_blocks, so its window is the default. Each case is a proof, its DEP-06 hash, and the verdict of a verifier whose chain shows the transactions in confirmed (txids as in rotation_rungs) and that holds the accused's signatures on the record's rungs when answered is true: proven, invalid, or no verdict (it cannot be judged yet, which is no reason to reject it). without_sequence: the verifier's copy lacks the update at that sequence. A proven refusal is ground to remove the accused from every other vault it sits in and, as operator, from every ledger of its own (vacate_reason 1); never on the ledger it names. cl-deposits inspect/gen-onevault-vectors.lisp."
                              id (getf p :accused) (gv-ledger all)
                              (list (gv-case "the accused signed the record, none of its rungs, and an update past its window" :proven p
                                             "confirmed" "[]" "answered" "false")
                                    (gv-case "its only later update is inside the window" :invalid (gv-with p :active-update (gv-hex inside))
                                             "confirmed" "[]" "answered" "false")
                                    (gv-case "no later update at all: the record it signed is given as its activity" :invalid (gv-with p :active-update (gv-hex r))
                                             "confirmed" "[]" "answered" "false")
                                    (gv-case "a rung of the record's move has confirmed: lapsed" :invalid p
                                             "confirmed" (format nil "[\"~a\"]" (u:bytes->hex (second rungs))) "answered" "false")
                                    (gv-case "the accused's signatures on the rungs are held: answered" :invalid p
                                             "confirmed" "[]" "answered" "true")
                                    (gv-case "the same evidence against a key that signed none of it" :invalid
                                             (let ((q (copy-tree p))) (setf (getf q :accused) (nd:node-pubkey-hex s1)) q)
                                             "confirmed" "[]" "answered" "false")
                                    (gv-case "a verifier whose copy lacks the update the record extends" :unknown p
                                             "confirmed" "[]" "answered" "false" "without_sequence" (format nil "~a" (1- (up:update-seq r)))))))))))))

;;; ---------------------------------------------------------------------------
;;; A linked dereliction

(defun gv-linked-world ()
  (multiple-value-bind (p proof disc link vis inside active theirs all bus nodes recs) (ld-convicts nil)
    (declare (ignore proof disc active bus nodes))
    (destructuring-bind (la l0 l1 l2) recs
      (declare (ignore l0 l2))
      (gv-write "linked_dereliction.json"
                (format nil "{~%  \"description\": ~s,~%  \"defrauded_ledger\": \"~a\",~%  \"member_ledger\": \"~a\",~%  \"accused\": \"~a\",~%  \"dispute_response_blocks\": 144,~%  \"ledgers\": {~%    \"~a\": ~a,~%    \"~a\": ~a~%  },~%  \"cases\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
                        "DEP-06 proof type 4, DisputeDereliction, in its linked form (DEP-06 Proof Construction; DEP-23 5 and 10). ledgers holds the verifier's copies (DEP-02 TLV, hex, oldest first) of the defrauded ledger D, whose operator signed one sequence twice (the Equivocation the proof carries as original_proof), and of member_ledger, the ledger the accused operates and declared to D's vault. A co-key recorded a DisputeEnter carrying the proof on its own ledger (disclosure_update; record_path is what followed it there). The accused signed an update of its own ledger over that co-key's cosignature, which cites the end of the record path (link_sequence); it then cosigned an update of D's operator citing its own ledger at or past the link (visibility_update), and 144 blocks later signed again (member_active_sequence) without a DisputeEnter of its own. It declared no dispute_response_blocks. The proof's ledger_id is member_ledger: the ledger it is convicted on is one it operates. Each case is a proof, its DEP-06 hash and the verdict: proven, invalid, or no verdict (it cannot be judged yet). defrauded_below: the verifier's copy of D holds only the updates below that sequence. cl-deposits inspect/gen-onevault-vectors.lisp."
                        (nd:record-id-hex la) (nd:record-id-hex l1) (getf p :accused)
                        (nd:record-id-hex la) (gv-ledger all) (nd:record-id-hex l1) (gv-ledger theirs)
                        (list (gv-case "the accused signed over the disclosure, cosigned the operator again, and signed past its window without entering" :proven p)
                              (gv-case "its later update is inside the window" :invalid (gv-with p :member-active-sequence (up:update-seq inside)))
                              (gv-case "original_fraud_hash is not the hash of the proof carried" :invalid
                                       (gv-with p :original-fraud-hash (u:bytes->hex (u:sha256 (hx "00")))))
                              (gv-case "the disclosure is no DisputeEnter" :invalid (gv-with p :disclosure-update (gv-hex link)))
                              (gv-case "the link is given a sequence earlier: no cosignature there cites the disclosure" :invalid
                                       (gv-with p :link-sequence (1- (up:update-seq link))))
                              (gv-case "a verifier whose copy of D stops short of the visibility update" :unknown p
                                       "defrauded_below" (format nil "~a" (up:update-seq vis)))))))))

;;; ---------------------------------------------------------------------------
;;; A linked dereliction whose accused had entered the proof in its other form

(defun gv-answered-world ()
  (flet ((world (answer name verdict)
           (multiple-value-bind (p theirs all id l1-id) (ld-answered-road answer)
             (gv-case name verdict p "defrauded_ledger" (gv-ledger all) "member_ledger" (gv-ledger theirs)
                      "ledger_ids" (format nil "[\"~a\", \"~a\"]" id l1-id)))))
    (gv-write "answered_dereliction.json"
              (format nil "{~%  \"description\": ~s,~%  \"cases\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
                      "DEP-06, The accused is a party (one fault earns one entry), for the answer to a DisputeDereliction (type 4, DEP-23 10). In both cases the disclosure carries an Equivocation proof whose accused is written with the other parity byte: another proof_hash, the same same_fault. In the first the accused entered that proof, in the form it was made in, in time: it has answered. In the second it entered nothing. defrauded_ledger and member_ledger are the verifier's copies (DEP-02 TLV, hex, oldest first), ledger_ids their ids; hash is the proof's proof_hash."
                      (list (world t "the accused entered the proof in its other form" :invalid)
                            (world nil "the accused entered nothing" :proven))))))

;;; ---------------------------------------------------------------------------
;;; A linked dereliction on a lapsed vault-spend proof: when its window opens

(defun gv-lapsed-world ()
  (multiple-value-bind (x y w vis challenge a1 a2 a3 reported theirs all bus nodes recs enters) (ld-lapsed-road)
    (declare (ignore x bus nodes))
    (destructuring-bind (la l0 l1 l2) recs
      (declare (ignore l0 l2))
      (let* ((px (or (first (third reported)) (error "no dereliction was reported")))
             (py (ld-on-other px y (second enters))))
        (flet ((at (p u) (gv-with p :member-active-sequence (up:update-seq u))))
          (gv-write "lapsed_dereliction.json"
                    (format nil "{~%  \"description\": ~s,~%  \"defrauded_ledger\": \"~a\",~%  \"member_ledger\": \"~a\",~%  \"accused\": \"~a\",~%  \"dispute_response_blocks\": 144, \"spend_window\": ~a,~%  \"visibility_height\": ~a, \"own_challenge_height\": ~a,~%  \"ledgers\": {~%    \"~a\": ~a,~%    \"~a\": ~a~%  },~%  \"cases\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
                            "DEP-06 proof type 4, DisputeDereliction (DEP-23 10), when the proof the accused sat on says that a spend challenge lapsed (an UnauthorizedVaultSpend in its lapsed form). A key has no verdict on such a proof, and enters it nowhere, before the end of its own challenge's window, so the window of its dereliction opens then, not at visibility_update: at the later of visibility_update's signed height and, when the accused's own ledger holds a QuorumChallenge it signed that names the proof's spend (spent ledger, txid, anchor) at or below member_active_sequence, the first such update's signed height plus spend_window, the spent ledger's window. Every height is one the accused signed. This vector judges that clock and nothing else: the verdict on original_proof is given as proven (its spend, its challenge and its blocks are made up, and are not to be verified), and spend_window is given, as a verifier reads it from its own copy of the spent ledger. ledgers holds the verifier's copies (DEP-02 TLV, hex, oldest first) of the defrauded ledger D and of member_ledger, the ledger the accused operates and declared to D's vault. A co-key entered two such proofs on its own ledger, of spends X and Y. The accused signed over that co-key's cosignature, cosigned D's operator again at visibility_height, and at own_challenge_height recorded its own challenge of X on member_ledger; Y it never challenged. It then signed at visibility_height + 144, at own_challenge_height + spend_window + 143 and at own_challenge_height + spend_window + 144, and entered neither proof. Each case is a proof, its DEP-06 hash and the verdict: proven, invalid, or no verdict. A case with spend_window null is judged by a verifier that cannot tell the spent ledger's window. cl-deposits inspect/gen-onevault-vectors.lisp."
                            (nd:record-id-hex la) (nd:record-id-hex l1) (getf px :accused) w
                            (up:update-block-height vis) (up:update-block-height challenge)
                            (nd:record-id-hex la) (gv-ledger all) (nd:record-id-hex l1) (gv-ledger theirs)
                            (list (gv-case "X, which it challenged itself: it signed 144 blocks after its own challenge's window ended, and entered nothing" :proven px)
                                  (gv-case "X with its update signed 144 blocks after visibility: its own challenge's window had not ended" :invalid (at px a1))
                                  (gv-case "X with its update signed 143 blocks after its own challenge's window ended" :invalid (at px a2))
                                  (gv-case "Y, which it never challenged, with its update signed 144 blocks after visibility: that window opened at visibility" :proven (at py a1))
                                  (gv-case "X, judged by a verifier that cannot tell the spent ledger's window" :unknown px "spend_window" "null")
                                  (gv-case "Y, judged by the same verifier: it needs no window" :proven (at py a1) "spend_window" "null")))))))))

;;; ---------------------------------------------------------------------------
;;; A removal from a vacant ledger with no stake: its move takes a splice-in

(defun gv-splice-world ()
  (let* ((*height* 13000) (w (fr-world 7900000 "v")) (id (getf w :id)) (keys (getf w :keys))
         (bad (third keys)) (rest (remove bad keys))
         (proof (fr-cosigned-twice w bad))
         (rk (find 0 rest :key (lambda (n) (nd::removal-turn n (nd:find-record n id) (list (nd:node-pubkey bad))))))
         (rrec (nd:find-record rk id))
         (before (copy-list (nd:record-history rrec)))
         (splice (u:sha256 (hx "5911ce0c"))) (splice-spk (ov:pay-to-key-spk (nd:node-pubkey rk))))
    (funcall (getf w :fund) splice 0 2000 splice-spk)
    (nd::set-removal-splice rk rrec splice 0)
    (dolist (n (remove rk rest)) (nd::handle-operator-fraud n proof))
    (nd::handle-operator-fraud rk proof)
    (let* ((r (nd::record-latest rrec :quorum-removal)) (o (op:update-op r)))
      (unless (op:field o :splice-in-outpoint) (error "no removal with a splice-in was recorded"))
      (multiple-value-bind (rungs prevouts cur next plan)
          (nd::removal-ladder rk (nd::pre-update-view rrec (up:update-seq r)) o (up:update-prev-hash r) :recorder (up:update-operator-id r))
        (declare (ignore cur next))
        (let ((in (first (btx:tx-inputs (first rungs)))))
          (gv-write "removal_splice.json"
                    (format nil "{~%  \"description\": ~s,~%  \"ledger_id\": \"~a\",~%  \"ledger\": ~a,~%  \"removal\": \"~a\",~%  \"recorder\": \"~a\", \"removed_keys\": [\"~a\"],~%  \"quorum_members\": [~{\"~a\"~^, ~}],~%  \"quorum_standbys\": [~{\"~a\"~^, ~}],~%  \"spent_vault\": {\"txid\": \"~a\", \"vout\": ~a, \"sats\": ~a, \"script\": \"~a\"},~%  \"splice_in\": {\"txid\": \"~a\", \"vout\": ~a, \"sats\": ~a, \"script\": \"~a\"},~%  \"reserves_amount_msats\": ~a, \"collateral_amount_msats\": ~a,~%  \"rungs\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
                            "DEP-23 5 and 6: a QuorumRemoval on a vacant ledger with no stake (no vacate_reason; an Equivocation in removal_proofs of two updates that extend different updates, both cosigned by the removed key), and its move, whose fee a splice-in pays. ledger is every update before it (DEP-02 TLV, hex, oldest first) and ends vacant, its vault holding what is owed and no more; removal extends the last of them, is recorded by a key of the vault and carries splice_in_outpoint (txid in internal byte order, then vout as u32 big-endian) and splice_in_amount_msats. splice_in is that outpoint as the signers find it on chain: a BIP-86 output of the recorder's key. txids here are in internal byte order. The move has one rung: input 0 the vault, input 1 the splice-in, both nSequence 0xfffffffd; output 0 the vault of the four keys left, holding V + X - fee_0, then the anchor; fee_0 is 2 sat/vB over DEP-03's rotation_vsize with a key-path splice-in (46 + 30 x 5 + 43 + 43 + 68). tx is the rung unsigned (no witness)."
                            id (gv-ledger before) (gv-hex r) (u:bytes->hex (up:update-operator-id r)) (nd:node-pubkey-hex bad)
                            (mapcar #'u:bytes->hex (op:field o :quorum-members)) (mapcar #'u:bytes->hex (op:field o :quorum-standbys))
                            (u:bytes->hex (btx:txin-prev-hash in)) (btx:txin-prev-index in) (car (aref prevouts 0)) (u:bytes->hex (cdr (aref prevouts 0)))
                            (u:bytes->hex splice) 0 (car (aref prevouts 1)) (u:bytes->hex (cdr (aref prevouts 1)))
                            (ov:plan-reserves-msats plan) (ov:plan-collateral-msats plan)
                            (loop for tx in rungs
                                  collect (format nil "{\"txid\": \"~a\", \"outputs\": [~{~a~^, ~}],~%     \"tx\": \"~a\"}"
                                                  (u:bytes->hex (btx:tx-txid tx))
                                                  (mapcar (lambda (out) (format nil "{\"sats\": ~a, \"script\": \"~a\"}" (btx:txout-value out) (u:bytes->hex (btx:txout-script out))))
                                                          (btx:tx-outputs tx))
                                                  (u:bytes->hex (btx:serialize-tx tx :witness nil)))))))))))

;;; ---------------------------------------------------------------------------
;;; A removal from the vault a higher rung made: the operator stays, a key leaves

(defun gv-bumped-world ()
  (let* ((*height* 21000) (w (br-world 990000 "vector")) (a (getf w :a)) (keys (getf w :keys)) (la (getf w :la)) (id (getf w :id))
         (m0 (first keys)) (m2 (third keys)))
    (funcall (getf w :stage))
    (nd:rotate-vault a la :timeout 20 :ruleset "one-vault-v10")
    (let* ((u1 (nd:begin-quorum a la :ruleset "one-vault-v10")) (o1 (op:update-op u1))
           (rungs1 (funcall (getf w :held) (op:field o1 :new-outpoint-txid)))
           (made (second rungs1)))
      ;; rung 0 goes six blocks unconfirmed; rung 1 confirms
      (incf *height* 7)
      (funcall (getf w :mine) made *height*)
      (let* ((r0 (nd:find-record m0 id)) (l (nd:record-ledger r0))
             (before (copy-list (nd:record-history r0)))
             (books (floor (+ (lg:ledger-reserves-amount l) (lg:ledger-collateral-amount l)) 1000))
             (fees (copy-list (lg:ledger-vault-rung-fees l)))
             (proofs (format nil "[~a]" (w:json (fr:proof->json (br-equivocation a la id (list m2))))))
             (r (nd:record-removal m0 r0 :removed (list (nd:node-pubkey m2)) :proofs proofs))
             (o (op:update-op r)))
        (multiple-value-bind (rungs prevouts cur next plan) (nd::removal-ladder m0 (nd::pre-update-view r0 (up:update-seq r)) o (up:update-prev-hash r))
          (declare (ignore cur next))
          (let ((in (first (btx:tx-inputs (first rungs)))))
            (unless (equalp (btx:txin-prev-hash in) (btx:tx-txid made)) (error "the removal does not spend rung 1"))
            (gv-write "removal_bumped_rung.json"
                      (format nil "{~%  \"description\": ~s,~%  \"ledger_id\": \"~a\",~%  \"ledger\": ~a,~%  \"removal\": \"~a\",~%  \"recorder\": \"~a\", \"removed_keys\": [\"~a\"],~%  \"quorum_members\": [~{\"~a\"~^, ~}],~%  \"quorum_standbys\": [~{\"~a\"~^, ~}],~%  \"recorded_vault_sats\": ~a, \"rung_fees_sats\": [~{~a~^, ~}], \"confirmed_rung\": 1,~%  \"spent_vault\": {\"txid\": \"~a\", \"vout\": ~a, \"sats\": ~a, \"script\": \"~a\"},~%  \"reserves_amount_msats\": ~a, \"collateral_amount_msats\": ~a,~%  \"rung_fees_after_sats\": [~{~a~^, ~}],~%  \"rungs\": [~%~{    ~a~^,~%~}~%  ]~%}~%"
                              "DEP-03 Fee ladder, DEP-23 5 and 6: a QuorumRemoval that removes one key of a vault a higher rung made, the operator staying (no vacate_reason; an Equivocation in removal_proofs whose two updates the removed key cosigned), and its move. ledger is every update before it (DEP-02 TLV, hex, oldest first). Its last QuorumBegin rotated the vault and names four rungs (type 286); its amounts are rung 0's, so its books say the vault holds recorded_vault_sats. rung_fees_sats is what each of those rungs pays above rung 0, in rung order, as every replica works it out from the ledger alone: (2^i - 1) x fee_0, fee_0 the ledger's feerate (2 sat/vB) times rotation_vsize (46 + 30 x 5 + 43 + 43). Rung 0 never confirmed and rung confirmed_rung did: spent_vault is its output 0 (txid in the byte order of rotation_rungs), which holds recorded_vault_sats less that rung's fee. removal extends the last update of ledger and carries the cosignatures of T = 3 of the vault's five keys. Its amounts are those of DEP-23 6 with V = spent_vault.sats: reserves unchanged, collateral 1000 x (V - fee_0) less the reserves. A replica that reads no chain takes it because those are the amounts of the books less one of rung_fees_sats, the lowest such, and with V = recorded_vault_sats they are not. rungs are the removal's own fee ladder, unsigned: each spends spent_vault into the vault of the four keys left (output 0), then the anchor, which carries the chain hash the removal extends; tx is each rung without witnesses and txid its id as rotation_rungs lists it. rung_fees_after_sats is what the fold keeps for the vault the removal makes. cl-deposits inspect/gen-onevault-vectors.lisp."
                              id (gv-ledger before) (gv-hex r) (u:bytes->hex (up:update-operator-id r)) (nd:node-pubkey-hex m2)
                              (mapcar #'u:bytes->hex (op:field o :quorum-members)) (mapcar #'u:bytes->hex (op:field o :quorum-standbys))
                              books fees
                              (u:bytes->hex (btx:txin-prev-hash in)) (btx:txin-prev-index in) (car (aref prevouts 0)) (u:bytes->hex (cdr (aref prevouts 0)))
                              (ov:plan-reserves-msats plan) (ov:plan-collateral-msats plan)
                              (ov:plan-rung-fees plan)
                              (loop for tx in rungs
                                    collect (format nil "{\"txid\": \"~a\", \"outputs\": [~{~a~^, ~}],~%     \"tx\": \"~a\"}"
                                                    (u:bytes->hex (btx:tx-txid tx))
                                                    (mapcar (lambda (out) (format nil "{\"sats\": ~a, \"script\": \"~a\"}" (btx:txout-value out) (u:bytes->hex (btx:txout-script out))))
                                                            (btx:tx-outputs tx))
                                                    (u:bytes->hex (btx:serialize-tx tx :witness nil))))))))))))


(loop for (name . fn) in *vv-files* do (gv-write name (funcall fn)))
(gv-removal-world)
(gv-linked-world)
(gv-answered-world)
(gv-lapsed-world)
(gv-splice-world)
(gv-bumped-world)
(uiop:quit 0)
